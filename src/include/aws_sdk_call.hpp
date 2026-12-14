#pragma once

//===--------------------------------------------------------------------===//
// AwsSdkCall: the model-driven AWS call interpreter as a C++ building block.
//
// The SQL surface (the aws_sdk_call table and scalar functions) is a thin wrapper over
// this API; the rest of this extension - and other extensions - can call any
// operation of an AWS 'json' or 'rest-json' protocol service without going
// through SQL. This header is deliberately free of AWS SDK includes, so a
// consumer only needs the model types (plain structs) and DuckDB headers.
//===--------------------------------------------------------------------===//

#include "aws_sdk_models.hpp"
#include "aws_sigv4.hpp"
#include "duckdb/common/case_insensitive_map.hpp"
#include "duckdb/common/types/value.hpp"

#include <functional>
#include <memory>

namespace duckdb {
class ClientContext;
class DatabaseInstance;

//! How retry delays are computed. STANDARD is botocore's standard retry mode: full-jitter
//! exponential backoff, delay = min(cap, rand() * base * 2^(attempt-1)), base 1 s, cap 20 s.
//! LEGACY is the schedule earlier releases used: the same curve without jitter, base 100 ms,
//! cap 1.6 s. botocore's adaptive mode (standard + a client-side rate limiter) is not
//! implemented; the option parser refuses it by name.
enum class AwsRetryMode : uint8_t { STANDARD, LEGACY };

//! How a call is made - never what is sent (that is `inputs`).
struct AwsCallOptions {
	string region;
	//! Endpoint precedence: this field, else the AWS-standard environment overrides
	//! (AWS_ENDPOINT_URL_<SERVICE-ID>, then AWS_ENDPOINT_URL), else the model's default
	//! endpoint for the region - see ResolveAwsSdkEndpoint.
	string endpoint;
	string secret;
	//! options.unsigned (awscli --no-sign-request): credentials are never resolved and the
	//! request is sent anonymous (no SigV4). Exclusive with `secret` - a named identity
	//! contradicts "anonymous".
	bool unsigned_request = false;
	//! Where service models come from: "" (the aws_sdk_models_source setting decides, default
	//! 'baked'), 'baked' (the models compiled into the extension), 'cli' (the AWS CLI /
	//! botocore model search path), or a botocore-layout folder; whatever is configured is
	//! the ONLY model source.
	string models_source;
	//! Attempts beyond the first; -1 keeps the default (2, so 3 attempts - botocore standard
	//! mode's max_attempts)
	int64_t retries = -1;
	//! Wall-clock retry budget; <= 0 means "count-based only"
	int64_t retry_budget_ms = 0;
	//! The backoff schedule (see AwsRetryMode); SQL spells it options.retry.mode.
	AwsRetryMode retry_mode = AwsRetryMode::STANDARD;
	//! Backoff base/cap in milliseconds; < 0 keeps the mode's default
	//! (standard 1000/20000, legacy 100/1600).
	int64_t retry_base_ms = -1;
	int64_t retry_cap_ms = -1;
	//! The jitter source for STANDARD-mode backoff, returning [0, 1). Unset, a real RNG is
	//! used - unless the DUCKDB_AWS_SDK_RETRY_JITTER test seam (a fixed value, read once per
	//! process) overrides it. Injectable so the schedule is testable.
	std::function<double()> retry_random;
	//! Checked before every send and periodically during backoff waits; it THROWS to stop
	//! the operation (the SQL entry points install ClientContext::BlockingInterruptCheck,
	//! so a cancelled query never backs off further or starts another send). Unset, sends
	//! and waits are not interruptible.
	std::function<void()> interrupt_check;
	//! Per-request transport timeout; 0 keeps the transport default
	idx_t timeout_seconds = 0;
	//! Response bodies are buffered whole (streaming blob outputs included); a body larger
	//! than this is an error row instead of an unbounded allocation. Bytes; default 64 MiB.
	//! Must be positive: the transport reads 0 as "unbounded receive", so the SQL option
	//! parser refuses 0 - a direct C++ caller must not pass it either.
	idx_t max_body_size = DEFAULT_MAX_BODY_SIZE;
	bool paginate = true;
	//! CLI parity --max-items: stop after this many items of the primary result key, with
	//! mid-page truncation and a trailing status row carrying continuation_token/page_offset.
	//! Interpreted by the aws_sdk_call TABLE function's row stream alone (0 = no limit);
	//! Execute() and the scalar form refuse it rather than silently ignoring it.
	int64_t max_items = 0;
	//! CLI parity --page-size: injected as the paginator's limit key into every page request
	//! (0 = service default). Requires an operation with a paginator limit key.
	int64_t page_size = 0;
	bool raise_on_error = false;
	bool dry_run = false;
	//! SQL layer: an OK call whose unnested listing is empty emits one row with NULL
	//! output columns (ok=true), so call_status stays observable - an empty paginated
	//! listing otherwise returns zero rows.
	bool empty_status = false;
	//! Endpoint-rules builtins (AWS::UseFIPS, AWS::UseDualStack, AWS::S3::ForcePathStyle,
	//! AWS::S3::Accelerate): how the endpoint is resolved, never what is sent.
	bool use_fips = false;
	bool use_dualstack = false;
	bool s3_force_path_style = false;
	bool s3_accelerate = false;
	//! requestcompression (botocore's disable_request_compression /
	//! request_min_compression_size_bytes): a body of an operation modelling the trait is
	//! gzipped when it is at least this many bytes. -1 / unset keep the defaults: the
	//! AWS_DISABLE_REQUEST_COMPRESSION / AWS_REQUEST_MIN_COMPRESSION_SIZE_BYTES environment
	//! variables, else enabled with 10240 bytes.
	int8_t disable_request_compression = -1;
	int64_t request_min_compression_size_bytes = -1;
	//! AWS::S3::UseGlobalEndpoint forced on (else only AWS_S3_US_EAST_1_REGIONAL_ENDPOINT=legacy
	//! sets it). Not a SQL option.
	bool s3_use_global_endpoint = false;
	//! Which representation Execute materializes for each page. `typed_pages` fills
	//! AwsCallResult::pages (and `output`): one Value per page, typed by the operation's output
	//! shape - what the C++ consumers and SQL's columns mode read. `json_pages` fills
	//! AwsCallResult::pages_json: the raw response-body text, which preserves fields the model
	//! does not know - what SQL's variant mode is built from. Each form is built only when its
	//! flag is set, so a caller never pays for a representation it throws away.
	bool typed_pages = true;
	bool json_pages = false;
	//! Whether the caller renders one row per decoded event-stream frame (the table form's
	//! variant mode). Only such a caller may execute an event-stream operation: any other
	//! surface would collapse the stream to its first frame and lose exception frames.
	bool event_stream_rows = false;
	//! The output's blob payload member (s3 get-object's Body: the member the whole response
	//! body is bound to) is delivered in AwsCallResult::payloads - the received buffer itself,
	//! shared, never copied - and is left NULL in `pages` and absent from `pages_json`. Off,
	//! typed pages carry it as a BLOB Value (one copy) and page JSON as base64 (JSON text
	//! cannot carry raw bytes).
	bool raw_payload_pages = false;

	static constexpr int64_t DEFAULT_RETRIES = 2;
	static constexpr idx_t DEFAULT_MAX_BODY_SIZE = 64ULL * 1024 * 1024;

	idx_t MaxAttempts() const {
		return NumericCast<idx_t>((retries < 0 ? DEFAULT_RETRIES : retries) + 1);
	}
};

//! The delay before the next attempt, after `attempt` attempts have been made (1-based),
//! following options.retry_mode/retry_base_ms/retry_cap_ms. STANDARD jitters through
//! options.retry_random (or the process RNG); LEGACY is deterministic.
int64_t AwsRetryBackoffMs(const AwsCallOptions &options, idx_t attempt);

//! A resolved '<service> <operation>' pair.
struct AwsSdkOp {
	shared_ptr<const AwsServiceModel> model;
	//! Points into *model
	const AwsOperation *operation = nullptr;
};

//! Installs ClientContext::BlockingInterruptCheck as options.interrupt_check (no-op when the
//! caller set one), so sends and backoff waits stop when the query is cancelled or its
//! max_execution_time deadline passes. Every SQL entry point calls this.
void AwsInstallInterruptCheck(AwsCallOptions &options, ClientContext &context);

//! The S3 path a call acts on ("s3://<bucket>[/<key>]"), from the operation's modeled Bucket
//! (and Key) input members - what scope-aware unnamed-secret lookup scores secrets against.
//! "" for non-S3 services, ARN buckets and operations without a Bucket input (those calls
//! have no narrower target than the secret type's root path).
string AwsSdkCallTargetPath(const AwsSdkOp &op, const Value &inputs);

//! HTTP payload bytes held by reference: the bytes of a BLOB (or raw VARCHAR) input member, or
//! a received response body. Copying an AwsPayload shares the bytes - normalization, signing,
//! retries, the transport and the output vector all read the same buffer. Unset (IsSet()
//! false) means "no payload", which is distinct from a set, empty payload.
class AwsPayload {
public:
	AwsPayload() = default;
	//! The string of a BLOB or VARCHAR Value, referenced: the Value's buffer is shared, not copied.
	static AwsPayload FromValue(const Value &value);
	//! Takes ownership of `bytes`.
	static AwsPayload FromString(string bytes);

	bool IsSet() const {
		return bytes != nullptr;
	}
	//! The bytes; an unset payload reads as the empty string.
	const string &Bytes() const;

private:
	//! FromValue: keeps the Value's string buffer alive.
	Value value;
	//! FromString: the owned bytes.
	shared_ptr<const string> owned;
	const string *bytes = nullptr;
};

//! A request body: an owned string (what the serializers produce), or a shared AwsPayload (an
//! input payload sent as is, never copied). Reads as a `const string &` either way.
class AwsRequestBody {
public:
	AwsRequestBody() = default;
	AwsRequestBody(string text) : owned(std::move(text)) { // NOLINT: implicit, like the string it replaces
	}
	AwsRequestBody(const char *text) : owned(text) { // NOLINT: implicit
	}
	explicit AwsRequestBody(AwsPayload payload_p) : payload(std::move(payload_p)) {
	}
	AwsRequestBody &operator=(string text) {
		payload = AwsPayload();
		owned = std::move(text);
		return *this;
	}
	AwsRequestBody &operator=(const char *text) {
		return *this = string(text);
	}

	const string &Get() const {
		return payload.IsSet() ? payload.Bytes() : owned;
	}
	operator const string &() const { // NOLINT: implicit
		return Get();
	}
	const char *data() const { // NOLINT: std::string vocabulary
		return Get().data();
	}
	idx_t size() const { // NOLINT
		return Get().size();
	}
	bool empty() const { // NOLINT
		return Get().empty();
	}
	//! True when the body is a shared input payload rather than serializer output.
	bool IsSharedPayload() const {
		return payload.IsSet();
	}

private:
	string owned;
	AwsPayload payload;
};

//! A request built from the model and signed, ready to send (or to show, for dry_run).
struct AwsSdkSignedRequest {
	string method;
	string url;
	vector<pair<string, string>> headers;
	AwsRequestBody body;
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
	//! Trailing rows of the aws_sdk_call table function only (NULL everywhere else): the
	//! continuation token that fetches the page where the stream stopped - the failed page
	//! of a later-page failure, or the page a max_items truncation cut - and how many of
	//! that page's items were already emitted. Together they rebuild awscli's composite
	//! resume token ("" token = the first page; page_offset < 0 = not set).
	string continuation_token;
	int64_t page_offset = -1;

	//! The call_status STRUCT Value (type AwsCallStatusType()).
	Value ToValue() const;
};

//! One finished call (or dry_run) through AwsSdkCall::Execute.
//! TODO: pages are buffered until the call (pagination included) finishes; a streaming
//! per-page callback entry would let high-volume listings emit rows before the last page.
struct AwsCallResult {
	AwsCallStatus status;
	//! dry_run only: the signed request that would have been sent.
	AwsSdkSignedRequest request;
	//! options.typed_pages only: the modelled output of every page fetched, as a Value typed
	//! by the operation's output shape (header-located response members included); NULL for an
	//! operation without a modelled output, raw JSON for an output shape whose type is not a
	//! STRUCT (memberless/recursive degrade to JSON, a union-typed output maps to UNION).
	//! Exactly one entry for an unpaginated call; one per page when a modelled paginator was
	//! followed to the end. EMPTY on dry_run and on ANY error: a later-page failure discards
	//! the earlier pages (partial listings are indistinguishable from complete ones), with
	//! status.error_message naming the failed page and its continuation token. A caller that
	//! wants page-at-a-time results sets options.paginate = false and drives the token.
	vector<Value> pages;
	//! options.json_pages only: the same pages as raw response-body JSON text, preserving
	//! fields the model does not know (what SQL's VARIANT output is built from). Indexed like
	//! `pages` when both flags are set.
	vector<string> pages_json;
	//! Event-stream responses only (options.event_stream_rows): one VARIANT-typed Value per
	//! decoded frame, shaped {event_type, message_type, headers, payload} - the payload
	//! keeps its kind (decoded structure for JSON frames, VARCHAR for text, BLOB for
	//! binary). The stream's single page fills this instead of pages_json.
	vector<Value> event_rows;
	//! Each page's own status (attempts, elapsed, request id of that page's call), always
	//! built; `status` is the final call's - the failed one on an error.
	vector<AwsCallStatus> page_status;
	//! options.raw_payload_pages only: each page's output payload (indexed like page_status),
	//! unset for an operation whose output has no blob payload member.
	vector<AwsPayload> payloads;
	//! The last response's headers (the failed one on an error) - how callers read
	//! header-only answers off a refusal, like S3's x-amz-bucket-region redirect hint.
	case_insensitive_map_t<string> response_headers;
	//! Convenience (typed_pages only): the first page, NULL when there is none.
	Value output;
};

class AwsSdkCall {
public:
	//! Resolve '<service> <kebab-case-operation>' (CLI vocabulary; the model's PascalCase also
	//! accepted). With an empty models_source the aws_sdk_models_source setting decides
	//! (default 'baked'); the configured source is the only one consulted. Throws
	//! InvalidInputException with candidates.
	static AwsSdkOp Resolve(ClientContext &context, const string &op, const string &models_source = string());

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

	//! Lower-level entry: the caller supplies the resolved credentials source and region
	//! (options.secret/region are ignored), and `db` provides the HTTP transport and logging.
	//! For callers that hold a credential but no ClientContext, like the redshift/rds lookups.
	//! An SDK provider wraps through AwsCredentialsFromProvider (aws_client.hpp).
	static AwsCallResult Execute(DatabaseInstance &db, const AwsSdkOp &op, const Value &inputs,
	                             const AwsCallOptions &options, const AwsCredentialsSource &credentials,
	                             const string &region);

	//! The credential + region resolution the context-taking Execute performs, exposed for
	//! callers that split resolution (query thread) from the db-level Execute (worker
	//! threads): options.secret, else the scoped lookup against the call's modeled target
	//! (AwsSdkCallTargetPath over `inputs`), else the default AWS secret -> credentials
	//! source; authtype-none operations without a named secret fetch no credentials at all;
	//! region from options/secret/settings. Returns {credentials, region}. The source may
	//! still walk a lazy provider chain when invoked - snapshot it on the resolving thread
	//! before handing it to another.
	static std::pair<AwsCredentialsSource, string> ResolveCredentialsAndRegion(ClientContext &context,
	                                                                           const AwsSdkOp &op, const Value &inputs,
	                                                                           const AwsCallOptions &options);

	//! The two entries above with the input's blob payload member supplied separately, by
	//! reference (a set `payload` replaces whatever `inputs` holds for that member - callers
	//! that validated the inputs once and kept the payload aside, like the SQL bind).
	static AwsCallResult Execute(ClientContext &context, const AwsSdkOp &op, const Value &inputs,
	                             const AwsPayload &payload, const AwsCallOptions &options);
	static AwsCallResult Execute(DatabaseInstance &db, const AwsSdkOp &op, const Value &inputs,
	                             const AwsPayload &payload, const AwsCallOptions &options,
	                             const AwsCredentialsSource &credentials, const string &region);
};

//! Pull-based page cursor over one operation: one HTTP round trip per NextPage(), built for
//! streaming consumers (the aws_sdk_call table function). LIMIT stops fetching, and a
//! later-page failure arrives AFTER the earlier pages' rows instead of discarding them; the
//! eager Execute() keeps the discard-all contract for whole-result consumers. dry_run never
//! constructs a pager (nothing is fetched) - callers keep using Execute for it.
class AwsSdkCallPager {
public:
	//! Like Execute(context, op, inputs, payload, options): resolves credentials
	//! (options.secret or the default AWS secret) and the region from the caller's context.
	//! Applies options.page_size to the paginator's limit key (throws when the operation has
	//! no limit key). Nothing is sent until the first NextPage().
	static unique_ptr<AwsSdkCallPager> Start(ClientContext &context, const AwsSdkOp &op, const Value &inputs,
	                                         const AwsPayload &payload, const AwsCallOptions &options);
	~AwsSdkCallPager();

	//! Fetch ONE page into `page` (freshly assigned; its page_status / pages / pages_json /
	//! event_rows / payloads carry at most this page's entry). False when the stream is
	//! exhausted - nothing was fetched. A failed page fills page.status and ends the stream;
	//! it does NOT throw: the consumer owns the failure contract (on_error := 'raise'
	//! included), so partial rows it already delivered stay delivered.
	bool NextPage(AwsCallResult &page);
	//! The continuation token that fetched the page NextPage returned last ("" for the first
	//! page): with the count of that page's items a consumer kept, enough to rebuild
	//! awscli's composite resume token after a mid-page max_items truncation.
	const string &CurrentPageToken() const;
	//! Pages fetched so far.
	idx_t PagesFetched() const;
	//! True once the stream ended: the last page failed, the listing ran out of tokens, or
	//! pagination was off and the single page was fetched.
	bool Finished() const;
	//! "<service> <cli-operation>", for error messages.
	const string &OpLabel() const;

	//! The shared preparation + page loop body; public so Execute() can wrap the same
	//! machinery eagerly, opaque outside aws_sdk_call_api.cpp either way.
	struct Impl;

private:
	AwsSdkCallPager();
	unique_ptr<Impl> impl;
};

} // namespace duckdb
