#pragma once

#include "aws_sdk_models.hpp"
#include "duckdb/common/case_insensitive_map.hpp"
#include "duckdb/common/pair.hpp"
#include "duckdb/common/types/value.hpp"

#include <aws/core/auth/AWSCredentialsProvider.h>
#include <aws/core/utils/json/JsonSerializer.h>

namespace duckdb {
class ClientContext;

//===--------------------------------------------------------------------===//
// aws_sdk_call: a model-driven interpreter for AWS 'json' and 'rest-json' calls
//===--------------------------------------------------------------------===//

//! How a call is made - never what is sent (that is `inputs`).
struct AwsSdkCallOptions {
	string region;
	string endpoint;
	string secret;
	string models_path;
	//! Attempts beyond the first; -1 keeps the default
	int64_t retries = -1;
	//! Wall-clock retry budget; <= 0 means "count-based only"
	int64_t retry_budget_ms = 0;
	//! Per-request transport timeout; 0 keeps the transport default
	idx_t timeout_seconds = 0;
	bool paginate = true;
	bool raise_on_error = false;
	bool dry_run = false;

	static constexpr int64_t DEFAULT_RETRIES = 2;

	idx_t MaxAttempts() const {
		return NumericCast<idx_t>((retries < 0 ? DEFAULT_RETRIES : retries) + 1);
	}
};

//! Parse the options STRUCT/MAP (or JSON string) of aws_sdk_call. Unknown keys throw.
AwsSdkCallOptions ParseAwsSdkCallOptions(const Value &options);

struct AwsSdkOp {
	shared_ptr<const AwsServiceModel> model;
	//! Points into *model
	const AwsOperation *operation;
};

//! Resolve '<service> <kebab-case-operation>' (CLI vocabulary; the model's PascalCase also accepted).
AwsSdkOp ResolveAwsSdkOp(ClientContext &context, const string &op, const string &models_path);

//! Validate `inputs` (a STRUCT/MAP value, or a VARCHAR holding --cli-input-json JSON) against the
//! operation's input shape and return the canonical JSON tree, keyed by exact model member names.
//! Throws InvalidInputException on unknown members, missing required members, enum or type mismatches.
Aws::Utils::Json::JsonValue NormalizeAwsSdkInputs(const AwsServiceModel &model, const AwsOperation &operation,
                                                  const Value &inputs);

//! The DuckDB type a model shape maps to (structure->STRUCT, list->LIST, map->MAP, union->UNION,
//! document->JSON, blob->BLOB, timestamp->TIMESTAMPTZ, enum->VARCHAR, ...). Recursive shapes
//! degrade to JSON at the point of recursion.
LogicalType AwsShapeToLogicalType(const AwsServiceModel &model, const string &shape_name);

//! STRUCT(ok BOOLEAN, http_status INTEGER, code VARCHAR, message VARCHAR, request_id VARCHAR,
//!        attempts INTEGER, elapsed INTERVAL) - always the first output column.
LogicalType AwsCallStatusType();
//! STRUCT(method VARCHAR, url VARCHAR, headers MAP(VARCHAR, VARCHAR), body VARCHAR) - dry_run's payload.
LogicalType AwsCallRequestType();

//! A request built from the model and signed, ready to send (or to show, for dry_run).
struct AwsSdkSignedRequest {
	string method;
	string url;
	vector<pair<string, string>> headers;
	string body;
};

//! Build the operation's HTTP request from the normalized input tree and sign it with SigV4.
//! Protocols 'json' and 'rest-json' are interpreted; anything else throws NotImplementedException.
AwsSdkSignedRequest BuildAwsSdkRequest(const AwsServiceModel &model, const AwsOperation &operation,
                                       Aws::Utils::Json::JsonView inputs, const string &region,
                                       const string &endpoint_url,
                                       const std::shared_ptr<Aws::Auth::AWSCredentialsProvider> &credentials);

//! One finished call: transport outcome, parsed body, and the fields call_status reports.
struct AwsSdkCallResult {
	bool ok = false;
	//! <0 when no HTTP status came back (transport failure)
	int32_t http_status = -1;
	string error_code;
	string error_message;
	string request_id;
	int32_t attempts = 0;
	int64_t elapsed_micros = 0;
	//! The parsed response body; '{}' stands in for an empty body
	Aws::Utils::Json::JsonValue body;
	case_insensitive_map_t<string> response_headers;
};

//! Sign, send and parse one call, retrying throttled/5xx/transport failures (re-signing each attempt).
AwsSdkCallResult ExecuteAwsSdkCall(ClientContext &context, const AwsServiceModel &model, const AwsOperation &operation,
                                   Aws::Utils::Json::JsonView inputs, const AwsSdkCallOptions &options,
                                   const string &region, const string &endpoint_url,
                                   const std::shared_ptr<Aws::Auth::AWSCredentialsProvider> &credentials);

//! The call_status value for a result (ok=true with NULL http_status for dry_run: pass http_status < 0).
Value AwsCallStatusValue(const AwsSdkCallResult &result);
//! The call_request value for a dry_run row.
Value AwsCallRequestValue(const AwsSdkSignedRequest &request);

//! Convert a JSON response node to a Value of the type AwsShapeToLogicalType chose for the shape.
Value AwsJsonToValue(const AwsServiceModel &model, const string &shape_name, const LogicalType &type,
                     Aws::Utils::Json::JsonView json, bool present);

//! Throw the exception on_error='raise' maps a failed call to.
[[noreturn]] void ThrowAwsSdkCallError(const string &op_label, const AwsSdkCallResult &result);

//! Serialize a JSON view back to text (for VARIANT output and JSON-typed columns).
string AwsJsonToString(Aws::Utils::Json::JsonView json);

//! JSON text with object keys sorted recursively, so two serializations compare structurally.
string AwsCanonicalJson(const string &json_text);

//! Resolve the region for a call: options.region, else the secret's region, else DuckDB/env/profile.
string ResolveAwsSdkRegion(ClientContext &context, const AwsSdkCallOptions &options, const string &secret_region);

//! The endpoint URL: options.endpoint, else https://<endpointPrefix>.<region>.<partition dnsSuffix>.
string ResolveAwsSdkEndpoint(const AwsServiceModel &model, const AwsSdkCallOptions &options, const string &region);

} // namespace duckdb
