#pragma once

//===--------------------------------------------------------------------===//
// AwsSdkCall: the model-driven AWS call interpreter as a C++ building block.
//
// The SQL surface (aws_sdk_call / aws_sdk_call_variant) is a thin wrapper over
// this API; the rest of this extension - and other extensions - can call any
// operation of an AWS 'json' or 'rest-json' protocol service without going
// through SQL. This header is deliberately free of AWS SDK includes, so a
// consumer only needs the model types (plain structs) and DuckDB headers.
//===--------------------------------------------------------------------===//

#include "aws_sdk_models.hpp"
#include "duckdb/common/types/value.hpp"

#include <memory>

namespace Aws {
namespace Auth {
class AWSCredentialsProvider;
} // namespace Auth
} // namespace Aws

namespace duckdb {
class ClientContext;
class DatabaseInstance;

//! How a call is made - never what is sent (that is `inputs`). SQL's output_format parameter
//! has no counterpart here: AwsCallResult always carries both forms (typed pages and raw JSON).
struct AwsCallOptions {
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

//! A resolved '<service> <operation>' pair.
struct AwsSdkOp {
	shared_ptr<const AwsServiceModel> model;
	//! Points into *model
	const AwsOperation *operation = nullptr;
};

//! A request built from the model and signed, ready to send (or to show, for dry_run).
struct AwsSdkSignedRequest {
	string method;
	string url;
	vector<pair<string, string>> headers;
	string body;
};

//! How one call went: the fields SQL's call_status column reports.
struct AwsCallStatus {
	bool ok = false;
	//! <0 when no HTTP status came back (transport failure, or dry_run)
	int32_t http_status = -1;
	string error_code;
	string error_message;
	string request_id;
	int32_t attempts = 0;
	int64_t elapsed_micros = 0;

	//! The call_status STRUCT Value (type AwsCallStatusType()).
	Value ToValue() const;
};

//! One finished call (or dry_run) through AwsSdkCall::Execute.
struct AwsCallResult {
	AwsCallStatus status;
	//! dry_run only: the signed request that would have been sent.
	AwsSdkSignedRequest request;
	//! The modelled output of every page fetched, as a Value typed by the operation's output
	//! shape (header-located response members included); NULL for an operation without a
	//! modelled output. Exactly one entry for an unpaginated call; one per page when a
	//! modelled paginator was followed to the end; empty on dry_run and on an error before
	//! the first page.
	vector<Value> pages;
	//! The same pages as raw response-body JSON text, preserving fields the model does not
	//! know (what SQL's VARIANT output is built from). Same indexing as `pages`.
	vector<string> pages_json;
	//! Each page's own status (attempts, elapsed, request id of that page's call). Same
	//! indexing as `pages`; `status` is the final call's - the failed one on an error.
	vector<AwsCallStatus> page_status;
	//! Convenience: the first page, NULL when there is none.
	Value output;
};

class AwsSdkCall {
public:
	//! Resolve '<service> <kebab-case-operation>' (CLI vocabulary; the model's PascalCase also
	//! accepted). With an empty models_path the aws_sdk_models_path setting, then the baked
	//! models, decide what resolves. Throws InvalidInputException with candidates.
	static AwsSdkOp Resolve(ClientContext &context, const string &op, const string &models_path = string());

	//! Execute one operation: validate `inputs` (a STRUCT/MAP Value or a --cli-input-json
	//! VARCHAR; NULL for operations without required members) against the model, resolve
	//! credentials from `options.secret` (or the default AWS secret) and the region from
	//! options/secret/settings, sign, send, parse, retrying throttled/5xx/transport failures.
	//! Service errors land in result.status unless options.raise_on_error. Runs inside the
	//! caller's context: secret lookup, settings and HTTP/logging all come from it.
	static AwsCallResult Execute(ClientContext &context, const string &op, const Value &inputs,
	                             const AwsCallOptions &options);

	//! Same, for an already-resolved op (saves the lookup when the caller binds once).
	static AwsCallResult Execute(ClientContext &context, const AwsSdkOp &op, const Value &inputs,
	                             const AwsCallOptions &options);

	//! Lower-level entry: the caller supplies the resolved credentials provider and region
	//! (options.secret/region are ignored), and `db` provides the HTTP transport and logging.
	//! For callers that hold a credential but no ClientContext, like the redshift/rds lookups.
	static AwsCallResult Execute(DatabaseInstance &db, const AwsSdkOp &op, const Value &inputs,
	                             const AwsCallOptions &options,
	                             const std::shared_ptr<Aws::Auth::AWSCredentialsProvider> &credentials,
	                             const string &region);
};

} // namespace duckdb
