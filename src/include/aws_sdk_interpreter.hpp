#pragma once

#include "aws_sdk_call.hpp"
#include "aws_sdk_models.hpp"
#include "duckdb/common/case_insensitive_map.hpp"
#include "duckdb/common/pair.hpp"
#include "duckdb/common/types/value.hpp"

#include <aws/core/auth/AWSCredentialsProvider.h>
#include <aws/core/utils/json/JsonSerializer.h>

namespace duckdb {
class ClientContext;

//===--------------------------------------------------------------------===//
// aws_sdk_call: the interpreter internals under the AwsSdkCall API (aws_sdk_call.hpp).
// This header carries the AWS SDK types (JsonValue, credentials provider); consumers
// outside the interpreter should stay on aws_sdk_call.hpp.
//===--------------------------------------------------------------------===//

//! Parse the options STRUCT/MAP (or JSON string) of aws_sdk_call. Unknown keys throw.
AwsCallOptions ParseAwsSdkCallOptions(const Value &options);

//! Resolve '<service> <kebab-case-operation>' (CLI vocabulary; the model's PascalCase also accepted).
AwsSdkOp ResolveAwsSdkOp(ClientContext &context, const string &op, const string &models_path);

//! Validate `inputs` (a STRUCT/MAP value, or a VARCHAR holding --cli-input-json JSON) against the
//! operation's input shape and return the canonical JSON tree, keyed by exact model member names.
//! Throws InvalidInputException on unknown members, missing required members, enum or type mismatches.
Aws::Utils::Json::JsonValue NormalizeAwsSdkInputs(const AwsServiceModel &model, const AwsOperation &operation,
                                                  const Value &inputs);

//! The trait gate, scoped to the members a call actually passes: operation-level tokens
//! and the full output tree unconditionally, input-side tokens only for the members the
//! normalized input tree contains (recursively - an absent member has no wire effect, so
//! its traits cannot make the request non-conformant). Run after NormalizeAwsSdkInputs on
//! every path that could serialize; throws like CheckAwsSdkTraitGate.
void CheckAwsSdkTraitGateForInputs(const AwsServiceModel &model, const AwsOperation &operation,
                                   Aws::Utils::Json::JsonView inputs);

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
AwsSdkSignedRequest BuildAwsSdkRequest(const AwsServiceModel &model, const AwsOperation &operation,
                                       Aws::Utils::Json::JsonView inputs, const string &region,
                                       const string &endpoint_url,
                                       const std::shared_ptr<Aws::Auth::AWSCredentialsProvider> &credentials,
                                       const AwsResolvedEndpoint *resolved = nullptr);

//! options.endpoint, else the AWS_ENDPOINT_URL_<SERVICE-ID> / AWS_ENDPOINT_URL environment
//! overrides, else "" - the SDK::Endpoint builtin of the endpoint rules.
string ResolveAwsSdkEndpointOverride(const AwsServiceModel &model, const AwsCallOptions &options);

//! botocore-parity input rewrites (handlers.py): base64 UserData members, etc.
void ApplyAwsInputCustomizations(const AwsServiceModel &model, const AwsOperation &operation,
                                 Aws::Utils::Json::JsonValue &inputs);

//! Parse-only entry (the protocol conformance vectors, and response debugging): interpret a
//! response the way Execute would - the operation's protocol decides how `body` becomes the
//! canonical output tree; header-, headers- and statusCode-located output members are
//! injected from `headers`/`status`. Success returns {"output": tree}; an error status
//! returns {"error_code", "error_message"} the way call_status would report them.
Aws::Utils::Json::JsonValue AwsSdkParseResponse(ClientContext &context, const string &op, int32_t status,
                                                const case_insensitive_map_t<string> &headers, const string &body,
                                                const string &models_path);

//! One finished HTTP exchange: the status fields plus the parsed body and response headers.
struct AwsSdkCallResult {
	AwsCallStatus status;
	//! The parsed response body as the canonical JSON tree; '{}' stands in for an empty body.
	//! For the XML protocols this is the model-driven conversion of the XML response.
	Aws::Utils::Json::JsonValue body;
	//! Event-stream responses only: the raw (binary) body for the frame decoder; the JSON
	//! tree stays '{}' for those.
	string raw_body;
	case_insensitive_map_t<string> response_headers;
};

//! Sign, send and parse one call, retrying throttled/5xx/transport failures (re-signing each attempt).
AwsSdkCallResult ExecuteAwsSdkCall(DatabaseInstance &db, const AwsServiceModel &model, const AwsOperation &operation,
                                   Aws::Utils::Json::JsonView inputs, const AwsCallOptions &options,
                                   const string &region, const string &endpoint_url,
                                   const std::shared_ptr<Aws::Auth::AWSCredentialsProvider> &credentials,
                                   const AwsResolvedEndpoint *resolved = nullptr);

//! The call_request value for a dry_run row.
Value AwsCallRequestValue(const AwsSdkSignedRequest &request);

//! Convert a JSON response node to a Value of the type AwsShapeToLogicalType chose for the shape.
Value AwsJsonToValue(const AwsServiceModel &model, const string &shape_name, const LogicalType &type,
                     Aws::Utils::Json::JsonView json, bool present);

//! Throw the exception on_error='raise' maps a failed call to.
[[noreturn]] void ThrowAwsSdkCallError(const string &op_label, const AwsCallStatus &status);

//! Serialize a JSON view back to text (for VARIANT output and JSON-typed columns).
string AwsJsonToString(Aws::Utils::Json::JsonView json);

//! JSON text with object keys sorted recursively, so two serializations compare structurally.
string AwsCanonicalJson(const string &json_text);

//! Resolve the region for a call: options.region, else the secret's region, else DuckDB/env/profile.
string ResolveAwsSdkRegion(ClientContext &context, const AwsCallOptions &options, const string &secret_region);

//! The endpoint URL: options.endpoint, else the AWS_ENDPOINT_URL_<SERVICE-ID> / AWS_ENDPOINT_URL
//! environment overrides, else https://<endpointPrefix>.<region>.<partition dnsSuffix>.
string ResolveAwsSdkEndpoint(const AwsServiceModel &model, const AwsCallOptions &options, const string &region);

} // namespace duckdb
