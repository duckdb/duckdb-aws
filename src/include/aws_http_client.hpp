#pragma once

#include "duckdb/common/case_insensitive_map.hpp"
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

//! One HTTP exchange performed over DuckDB's HTTP layer, outside the AWS SDK's client stack.
//! Used by aws_sdk_call, whose requests are built from service models and signed directly.
struct AwsRawHttpResponse {
	//! False when no HTTP exchange happened at all (connect/DNS/TLS failure); `error` says why.
	bool request_made = false;
	int32_t status = 0;
	case_insensitive_map_t<string> headers;
	string body;
	string error;
};

//! Performs `method` on `url` through DuckDB's HTTP transport (httpfs). Does not throw on HTTP
//! errors: a response with any status is returned as-is, a transport failure has request_made
//! false. `timeout_seconds` 0 keeps the transport's default.
AwsRawHttpResponse PerformAwsHttpRequest(DatabaseInstance &db, const string &method, const string &url,
                                         const vector<pair<string, string>> &headers, const string &body,
                                         idx_t timeout_seconds);

//! A copy of an SDK-built HTTP request, captured instead of sent.
struct AwsCapturedRequest {
	bool captured = false;
	string method;
	string url;
	vector<pair<string, string>> headers;
	string body;
};

//! While in scope, AWS SDK HTTP requests made on this thread are captured into Captured() and
//! answered with a fabricated 200 '{}' response instead of touching the network. The SDK client
//! must be CONSTRUCTED inside the scope, since clients bind their HTTP client at construction.
//! Test support for aws_sdk_call's serializer-parity fixtures.
class AwsRequestCaptureScope {
public:
	AwsRequestCaptureScope();
	~AwsRequestCaptureScope();
	AwsRequestCaptureScope(const AwsRequestCaptureScope &) = delete;
	AwsRequestCaptureScope &operator=(const AwsRequestCaptureScope &) = delete;

	AwsCapturedRequest &Captured() {
		return captured;
	}

private:
	AwsCapturedRequest captured;
	AwsCapturedRequest *previous;
};

} // namespace duckdb
