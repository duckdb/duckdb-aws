#pragma once

#include "duckdb/common/case_insensitive_map.hpp"
#include "duckdb/common/optional_ptr.hpp"
#include "duckdb/common/pair.hpp"
#include "duckdb/common/shared_ptr.hpp"
#include "duckdb/common/string.hpp"
#include "duckdb/common/vector.hpp"

namespace duckdb {
class DatabaseInstance;

//! Default of the aws_network_calls_via_duckdb setting. Opt-in on native, where the AWS
//! SDK's own HTTP client stays the default. Under wasm the bridge is the only transport,
//! so the setting defaults to (and is effectively pinned at) true.
#if defined(__EMSCRIPTEN__)
static constexpr bool AWS_NETWORK_VIA_DUCKDB_DEFAULT = true;
#else
static constexpr bool AWS_NETWORK_VIA_DUCKDB_DEFAULT = false;
#endif

//! Install an AWS SDK HttpClientFactory routing all AWS SDK HTTP through DuckDB's
//! HTTPUtil, whichever transport the DatabaseInstance has registered (httpfs curl on
//! native, browser fetch under wasm). Lets the extension build for wasm without
//! libcurl, and unifies proxy, CA certs and logging everywhere. Call once at
//! extension load, BEFORE any AWS client is constructed.
void RegisterDuckDBAwsHttpClientFactory(DatabaseInstance &db);

//! Binds AWS SDK client construction on the current thread to a DatabaseInstance.
//!
//! Aws::Http::SetHttpClientFactory is process-global and CreateHttpClient() is handed
//! nothing but a ClientConfiguration, so the factory cannot tell which instance an AWS
//! client belongs to. Without a binding it falls back to whichever instance most
//! recently loaded the extension, which means that with several DatabaseInstances in
//! one process every instance's AWS traffic follows the last-loaded one's transport and
//! settings -- and breaks outright once that instance is closed.
//!
//! Hold one of these across the construction of any AWS SDK client (or across a whole
//! operation, so clients built underneath it, credential providers included, inherit
//! it). The binding is thread-local and does NOT propagate to scheduler tasks: a task
//! that builds its own AWS client has to establish its own.
class AwsInstanceBinding {
public:
	explicit AwsInstanceBinding(DatabaseInstance &db);
	~AwsInstanceBinding();
	AwsInstanceBinding(const AwsInstanceBinding &) = delete;
	AwsInstanceBinding &operator=(const AwsInstanceBinding &) = delete;

private:
	weak_ptr<DatabaseInstance> previous;
};

//! A caller-provided destination for a GET response body: the bytes of a 2xx body are
//! written straight into `dest` as they arrive, so a large object read costs no transport
//! allocation and no final copy. A non-2xx body (an S3 XML error, a 301 region redirect)
//! still buffers into AwsRawHttpResponse::body, so error parsing is unaffected. `written`
//! is reset at the start of every attempt (a retry replays the body from the start); a
//! body larger than `capacity` stops the transfer and fails the request.
struct AwsHttpBodySink {
	data_ptr_t dest = nullptr;
	idx_t capacity = 0;
	idx_t written = 0;
};

//! One HTTP exchange performed over DuckDB's HTTP layer, outside the AWS SDK's client stack.
//! Used by aws_sdk_call, whose requests are built from service models and signed directly.
struct AwsRawHttpResponse {
	//! False when no HTTP exchange happened at all (connect/DNS/TLS failure); `error` says why.
	//! A non-empty `error` with request_made true is a terminal failure a retry cannot fix
	//! (the body overflowed the caller's sink because the server ignored Range).
	bool request_made = false;
	int32_t status = 0;
	case_insensitive_map_t<string> headers;
	string body;
	string error;
	//! True when receiving was stopped early because the body passed max_response_bytes;
	//! `body` holds what arrived before the stop, `status`/`headers` are the real ones.
	bool body_overflow = false;
	//! True when a 2xx body went into the caller's AwsHttpBodySink; `body` is empty and
	//! `sink_bytes` is what arrived (= the sink's `written`).
	bool body_in_sink = false;
	idx_t sink_bytes = 0;
};

//! Performs `method` on `url` through DuckDB's HTTP transport (httpfs). Does not throw on HTTP
//! errors: a response with any status is returned as-is, a transport failure has request_made
//! false. `timeout_seconds` 0 keeps the transport's default. `max_response_bytes` (0 = unbounded)
//! stops GET receives early once the body passes the bound (body_overflow is set); the other
//! methods buffer through the transport's own path, which has no streaming hook, so their bound
//! is applied by the caller after the fact. `body_sink` (GET only) streams a 2xx body straight
//! into the caller's buffer; see AwsHttpBodySink.
AwsRawHttpResponse PerformAwsHttpRequest(DatabaseInstance &db, const string &method, const string &url,
                                         const vector<pair<string, string>> &headers, const string &body,
                                         idx_t timeout_seconds, idx_t max_response_bytes = 0,
                                         optional_ptr<AwsHttpBodySink> body_sink = nullptr);

} // namespace duckdb
