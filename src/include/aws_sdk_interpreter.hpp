#pragma once

#include "aws_sdk_call.hpp"
#include "aws_sdk_models.hpp"
#include "duckdb/common/case_insensitive_map.hpp"
#include "duckdb/common/pair.hpp"
#include "duckdb/common/types/value.hpp"
#include "duckdb/main/http/http_retry_budget.hpp"
#include "duckdb/main/http/http_util.hpp"

#include "aws_sigv4.hpp"
#include "aws_json.hpp"

#include <chrono>

namespace duckdb {
class ClientContext;
class DatabaseInstance;

//! The retry budget and clock of ONE logical page, shared by every send the page makes -
//! admitted retries AND corrected re-sends (the S3 region redirect). Attempts keep
//! numbering across a correction, call_status.elapsed spans the whole page from `start`,
//! and the retry allowance never restarts mid-page. Admission and the host-quota books are
//! core's HTTPRetryBudget (coordinator-owned); the backoff WAITS are run by the
//! interpreter itself, in slices, so options.interrupt_check can stop a cancelled query
//! mid-backoff - the budget's own wait is configured to zero.
struct AwsCallAttemptBudget {
	AwsCallAttemptBudget(DatabaseInstance &db, const AwsCallOptions &options);

	//! The schedule the budget reads; waits are zero by design (see above).
	HTTPParams params;
	HTTPRetryBudget budget;
	std::chrono::steady_clock::time_point start;

	int64_t ElapsedMs() const;
	int64_t ElapsedMicros() const;
};

//===--------------------------------------------------------------------===//
// aws_sdk_call: the interpreter internals under the AwsSdkCall API (aws_sdk_call.hpp).
// This header carries the AWS SDK types (JsonValue, credentials provider); consumers
// outside the interpreter should stay on aws_sdk_call.hpp.
//===--------------------------------------------------------------------===//

//! Parse the options STRUCT/MAP (or JSON string) of aws_sdk_call. Unknown keys throw.
AwsCallOptions ParseAwsSdkCallOptions(const Value &options);

//! Resolve '<service> <kebab-case-operation>' (CLI vocabulary; the model's PascalCase also accepted).
AwsSdkOp ResolveAwsSdkOp(ClientContext &context, const string &op, const string &models_source);

//! Validate `inputs` (a STRUCT/MAP value, or a VARCHAR holding --cli-input-json JSON) against the
//! operation's input shape and return the canonical JSON tree, keyed by exact model member names.
//! Throws InvalidInputException on unknown members, missing required members, enum or type mismatches.
//! `payload_out` (optional): the input's blob payload member (AwsInputBlobPayloadMember) is
//! taken OUT of the tree into it - a BLOB, or a VARCHAR for a streaming member, by reference; a
//! base64 VARCHAR / JSON string decoded once - and the tree keeps "" in its place, so presence,
//! required-member and trait-gate checks are unchanged. Without it the member stays in the
//! tree as base64 text.
aws_json::JsonValue NormalizeAwsSdkInputs(const AwsServiceModel &model, const AwsOperation &operation,
                                          const Value &inputs, AwsPayload *payload_out = nullptr);

//! The tree marker that stands in for a blob payload member whose bytes travel beside the
//! tree (BuildAwsSdkRequest's `payload`). A caller that builds the input tree itself and
//! passes the payload separately must put this in the member's place, so presence checks
//! (and the serializers' payload branch) still see the member.
const char *AwsBlobPayloadPlaceholder();

//! The trait gate, scoped to the members a call actually passes: operation-level tokens
//! and the full output tree unconditionally, input-side tokens only for the members the
//! normalized input tree contains (recursively - an absent member has no wire effect, so
//! its traits cannot make the request non-conformant). Run after NormalizeAwsSdkInputs on
//! every path that could serialize; throws like CheckAwsSdkTraitGate.
void CheckAwsSdkTraitGateForInputs(const AwsServiceModel &model, const AwsOperation &operation,
                                   aws_json::JsonView inputs);

//! The DuckDB type a model shape maps to (structure->STRUCT, list->LIST, map->MAP, union->UNION,
//! document->JSON, blob->BLOB, timestamp->TIMESTAMPTZ, enum->VARCHAR, ...). Recursive shapes
//! degrade to JSON at the point of recursion.
LogicalType AwsShapeToLogicalType(const AwsServiceModel &model, const string &shape_name);

//! STRUCT(ok BOOLEAN, http_status INTEGER, code VARCHAR, message VARCHAR, request_id VARCHAR,
//!        attempts INTEGER, elapsed INTERVAL) - always the first output column.
LogicalType AwsCallStatusType();
//! STRUCT(method VARCHAR, url VARCHAR, headers MAP(VARCHAR, VARCHAR), body VARCHAR) - dry_run's payload.
LogicalType AwsCallRequestType();

struct AwsResolvedEndpoint;

//! Whether SigV4 signing re-encodes the already-encoded wire path into the canonical
//! request ("double encoding" - true for every service except s3 and s3control, which sign
//! the single encoding). Decided by the resolved endpoint's authSchemes
//! disableDoubleEncoding when present, else by metadata signatureVersion ("s3"/"s3v4" =
//! botocore's S3SigV4Auth = no re-encode). Never by the signing name: s3tables/s3outposts
//! sign as "s3tables"/"s3-outposts" but double-encode like plain SigV4.
bool AwsSigningDoubleEncodesPath(const AwsServiceModel &model, const AwsResolvedEndpoint *resolved);

//! Build the operation's HTTP request from the normalized input tree and sign it with SigV4.
//! `resolved` (optional) carries the endpoint rules' signing overrides and extra headers.
//! `payload`: the input's blob payload taken out of the tree by NormalizeAwsSdkInputs; it is
//! sent and signed by reference. `options` (optional) carries what shapes the serialized
//! body - request compression; without it botocore's defaults apply.
AwsSdkSignedRequest BuildAwsSdkRequest(const AwsServiceModel &model, const AwsOperation &operation,
                                       aws_json::JsonView inputs, const string &region, const string &endpoint_url,
                                       const AwsCredentialsSource &credentials,
                                       const AwsResolvedEndpoint *resolved = nullptr,
                                       const AwsPayload *payload = nullptr, const AwsCallOptions *options = nullptr);

//! options.endpoint, else the AWS_ENDPOINT_URL_<SERVICE-ID> / AWS_ENDPOINT_URL environment
//! overrides, else "" - the SDK::Endpoint builtin of the endpoint rules.
string ResolveAwsSdkEndpointOverride(const AwsServiceModel &model, const AwsCallOptions &options);

//! Parse-only entry (the protocol conformance vectors, and response debugging): interpret a
//! response the way Execute would - the operation's protocol decides how `body` becomes the
//! canonical output tree; header-, headers- and statusCode-located output members are
//! injected from `headers`/`status`. Success returns {"output": tree}; an error status
//! returns {"error_code", "error_message"} the way call_status would report them.
aws_json::JsonValue AwsSdkParseResponse(ClientContext &context, const string &op, int32_t status,
                                        const case_insensitive_map_t<string> &headers, const string &body,
                                        const string &models_source);

//! One finished HTTP exchange: the status fields plus the parsed body and response headers.
struct AwsSdkCallResult {
	AwsCallStatus status;
	//! The parsed response body as the canonical JSON tree; '{}' stands in for an empty body.
	//! For the XML protocols this is the model-driven conversion of the XML response.
	aws_json::JsonValue body;
	//! Event-stream responses only: the raw (binary) body for the frame decoder; the JSON
	//! tree stays '{}' for those.
	string raw_body;
	//! With ExecuteAwsSdkCall's raw_payload_out: the received body of a blob-payload output,
	//! moved here instead of into the tree as base64 (the tree then lacks that member).
	AwsPayload raw_payload;
	case_insensitive_map_t<string> response_headers;
};

//! Sign, send and parse one call, retrying throttled/5xx/transport failures (re-signing each attempt).
//! `s3_listing_encoding_auto`: the input customizations set EncodingType=url themselves, so the
//! response customizations must URL-decode the listing (botocore's encoding_type_auto_set).
//! `payload`: the input blob payload (see BuildAwsSdkRequest). `raw_payload_out`: deliver a
//! blob-payload output in AwsSdkCallResult::raw_payload (no copy, no base64) instead of the tree.
//! `attempt_budget` is the LOGICAL PAGE's budget and clock: the caller constructs one per page
//! and keeps it across a corrected re-send, so attempts, elapsed and the retry allowance
//! describe every send the page made.
AwsSdkCallResult ExecuteAwsSdkCall(DatabaseInstance &db, const AwsServiceModel &model, const AwsOperation &operation,
                                   aws_json::JsonView inputs, const AwsCallOptions &options, const string &region,
                                   const string &endpoint_url, const AwsCredentialsSource &credentials,
                                   AwsCallAttemptBudget &attempt_budget, const AwsResolvedEndpoint *resolved = nullptr,
                                   bool s3_listing_encoding_auto = false, const AwsPayload *payload = nullptr,
                                   bool raw_payload_out = false);

//! The call_request value for a dry_run row.
Value AwsCallRequestValue(const AwsSdkSignedRequest &request);

//! Convert a JSON response node to a Value of the type AwsShapeToLogicalType chose for the shape.
Value AwsJsonToValue(const AwsServiceModel &model, const string &shape_name, const LogicalType &type,
                     aws_json::JsonView json, bool present);

//! Throw the exception on_error='raise' maps a failed call to.
[[noreturn]] void ThrowAwsSdkCallError(const string &op_label, const AwsCallStatus &status);

//! Serialize a JSON view back to text (for VARIANT output and JSON-typed columns).
string AwsJsonToString(aws_json::JsonView json);

//! JSON text with object keys sorted recursively, so two serializations compare structurally.
string AwsCanonicalJson(const string &json_text);

//! Resolve the region for a call: options.region, else the secret's region, else DuckDB/env/profile.
string ResolveAwsSdkRegion(ClientContext &context, const AwsCallOptions &options, const string &secret_region);

//! The endpoint URL: options.endpoint, else the AWS_ENDPOINT_URL_<SERVICE-ID> / AWS_ENDPOINT_URL
//! environment overrides, else https://<endpointPrefix>.<region>.<partition dnsSuffix>.
string ResolveAwsSdkEndpoint(const AwsServiceModel &model, const AwsCallOptions &options, const string &region);

} // namespace duckdb
