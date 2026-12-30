#include "aws_http_client.hpp"
#include "aws_client.hpp"
#include "aws_body_stats.hpp"
#include "duckdb/common/mutex.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/http_util.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/value.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/http/http_transport_manager.hpp"
#include "duckdb/logging/log_manager.hpp"
#include "duckdb/main/extension_helper.hpp"

#include <aws/core/Aws.h>
#include <aws/core/client/ClientConfiguration.h>
#include <aws/core/http/HttpClient.h>
#include <aws/core/http/HttpClientFactory.h>
#include <aws/core/http/HttpRequest.h>
#include <aws/core/http/HttpTypes.h>
#include <aws/core/http/standard/StandardHttpRequest.h>
#include <aws/core/http/standard/StandardHttpResponse.h>

// The default path hands back the SDK's own transport, and which one that is depends on how
// the SDK was built rather than on the host OS: a Windows SDK built with FORCE_CURL uses
// curl, and keying this on _WIN32 would leave WinHttpSyncHttpClient unresolved at link time.
// The SDK's own selection macros (ENABLE_CURL_CLIENT etc.) are not exported to consumers,
// but it installs only the headers for the transport it was compiled with, so probe for
// those. Where neither is present (emscripten) the bridge is the only path and the setting
// is ignored.
#if defined(__EMSCRIPTEN__)
#define AWS_HTTP_SDK_FALLBACK      0
#define AWS_HTTP_SDK_FALLBACK_CURL 0
#elif defined(_WIN32) && __has_include(<aws/core/http/windows/WinHttpSyncHttpClient.h>)
#define AWS_HTTP_SDK_FALLBACK      1
#define AWS_HTTP_SDK_FALLBACK_CURL 0
#include <aws/core/http/windows/WinHttpSyncHttpClient.h>
#elif __has_include(<aws/core/http/curl/CurlHttpClient.h>)
#define AWS_HTTP_SDK_FALLBACK      1
#define AWS_HTTP_SDK_FALLBACK_CURL 1
#include <aws/core/http/curl/CurlHttpClient.h>
#else
#define AWS_HTTP_SDK_FALLBACK      0
#define AWS_HTTP_SDK_FALLBACK_CURL 0
#endif

#include <atomic>
#include <mutex>
#include <sstream>

namespace duckdb {

static constexpr const char *NETWORK_VIA_DUCKDB_SETTING = "aws_network_calls_via_duckdb";

//! Set by AwsInstanceBinding for the duration of an operation, so the process-global
//! factory can tell which DatabaseInstance an AWS client is being built for.
static thread_local weak_ptr<DatabaseInstance> bound_instance;
namespace {
extern mutex fallback_db_mutex;
extern weak_ptr<DatabaseInstance> fallback_db;
} // namespace

AwsInstanceBinding::AwsInstanceBinding(DatabaseInstance &db) : previous(bound_instance) {
	bound_instance = weak_ptr<DatabaseInstance>(db.shared_from_this());
}

AwsInstanceBinding::~AwsInstanceBinding() {
	bound_instance = previous;
}

namespace {

//! Falls back to AWS_NETWORK_VIA_DUCKDB_DEFAULT (false on native, so the SDK's own transport
//! stays in use unless the bridge is explicitly enabled; true under wasm). Registered as a
//! GLOBAL-scoped option, since this is read off the DatabaseInstance rather than a
//! ClientContext and a session-scoped value would never be seen here.
bool NetworkCallsViaDuckDB(DatabaseInstance &db) {
	Value value;
	if (db.TryGetCurrentSetting(NETWORK_VIA_DUCKDB_SETTING, value) && !value.IsNull()) {
		return BooleanValue::Get(value);
	}
	return AWS_NETWORK_VIA_DUCKDB_DEFAULT;
}

#if AWS_HTTP_SDK_FALLBACK_CURL
std::atomic<bool> curl_global_initialized {false};

//! Aws::Http::SetHttpClientFactory() calls CleanupHttp(), which tears down curl's global
//! state through the default factory, and nothing ever re-initializes it: a later
//! Aws::InitAPI() finds a non-null factory and only calls our InitStaticState(). So the
//! fallback client has to bring curl back up itself before the first curl_easy_init().
void EnsureCurlGlobalState() {
	bool expected = false;
	if (curl_global_initialized.compare_exchange_strong(expected, true)) {
		Aws::Http::CurlHttpClient::InitGlobalState();
	}
}
#endif

bool TryGetRequestType(Aws::Http::HttpMethod method, RequestType &result) {
	switch (method) {
	case Aws::Http::HttpMethod::HTTP_GET:
		result = RequestType::GET_REQUEST;
		return true;
	case Aws::Http::HttpMethod::HTTP_PUT:
		result = RequestType::PUT_REQUEST;
		return true;
	case Aws::Http::HttpMethod::HTTP_HEAD:
		result = RequestType::HEAD_REQUEST;
		return true;
	case Aws::Http::HttpMethod::HTTP_DELETE:
		result = RequestType::DELETE_REQUEST;
		return true;
	case Aws::Http::HttpMethod::HTTP_POST:
		result = RequestType::POST_REQUEST;
		return true;
	case Aws::Http::HttpMethod::HTTP_OPTIONS:
		result = RequestType::OPTIONS_REQUEST;
		return true;
	case Aws::Http::HttpMethod::HTTP_PATCH:
		result = RequestType::PATCH_REQUEST;
		return true;
	default:
		return false;
	}
}

//! Core HTTPUtil implements only GET; Put/Head/Delete/Post all throw NotImplemented. Some
//! AWS calls use POST, so an httpfs-provided transport is required.
//! Auto-load it rather than surfacing an opaque "POST request not implemented".
//! `suggest_sdk_fallback`: only the SDK-bridge path may point at the
//! aws_network_calls_via_duckdb opt-out - aws_sdk_call always uses DuckDB's HTTP layer, so
//! its failure must never suggest a setting that does not apply to it.
HTTPUtil &GetTransport(DatabaseInstance &db, bool suggest_sdk_fallback = false) {
	auto &http_util = HTTPUtil::Get(db);
	if (http_util.GetName() != "Built-In") {
		return http_util;
	}
	if (ExtensionHelper::TryAutoLoadExtension(db, "httpfs")) {
		auto &loaded = HTTPUtil::Get(db);
		if (loaded.GetName() != "Built-In") {
			return loaded;
		}
	}
#if AWS_HTTP_SDK_FALLBACK
	if (suggest_sdk_fallback) {
		throw InvalidConfigurationException(
		    "AWS network calls are routed through DuckDB's HTTP layer, which only supports GET without the httpfs "
		    "extension. Run 'INSTALL httpfs; LOAD httpfs;', or 'SET GLOBAL %s = false' to use the AWS SDK's own "
		    "HTTP client",
		    NETWORK_VIA_DUCKDB_SETTING);
	}
#else
	(void)suggest_sdk_fallback;
#endif
	throw InvalidConfigurationException(
	    "AWS network calls are routed through DuckDB's HTTP layer, which only supports GET without the httpfs "
	    "extension. Run 'INSTALL httpfs; LOAD httpfs;'");
}

//! HTTPUtil::DecomposeURL throws unless a '/' follows the authority, but the SDK
//! serializes query-protocol endpoints as a bare host ("https://cloudformation.
//! us-east-1.amazonaws.com"). SigV4 canonicalizes an empty path to "/" as well, so
//! adding it keeps the URL consistent with what was signed.
string EnsureUrlHasPath(string url) {
	auto scheme_pos = url.find("://");
	idx_t authority_start = (scheme_pos == string::npos) ? 0 : scheme_pos + 3;
	auto sep_pos = url.find_first_of("/?#", authority_start);
	if (sep_pos == string::npos) {
		return url + "/";
	}
	if (url[sep_pos] != '/') {
		// "https://host?a=b" -> "https://host/?a=b"
		url.insert(sep_pos, "/");
	}
	return url;
}

string ReadRequestBody(const std::shared_ptr<Aws::Http::HttpRequest> &request) {
	const auto &body = request->GetContentBody();
	if (!body) {
		return string();
	}
	// Rewind BEFORE reading: SigV4 hashes this same stream when signing, leaving it at
	// end-of-stream. Reading from there sends an empty body and AWS answers
	// <UnknownOperationException/>. Rewind afterwards too, for any later consumer.
	body->clear();
	body->seekg(0, std::ios_base::beg);
	std::stringstream ss;
	ss << body->rdbuf();
	body->clear();
	body->seekg(0, std::ios_base::beg);
	return ss.str();
}

class DuckDBAwsHttpClient : public Aws::Http::HttpClient {
public:
	explicit DuckDBAwsHttpClient(weak_ptr<DatabaseInstance> db_p) : db(std::move(db_p)) {
	}

	std::shared_ptr<Aws::Http::HttpResponse>
	MakeRequest(const std::shared_ptr<Aws::Http::HttpRequest> &request,
	            Aws::Utils::RateLimits::RateLimiterInterface *,                  // read limiter unused
	            Aws::Utils::RateLimits::RateLimiterInterface *) const override { // write limiter unused
		auto aws_response = Aws::MakeShared<Aws::Http::Standard::StandardHttpResponse>("DuckDBAwsHttp", request);

		try {
			// The AWS client factory is process-global, so this outlives the instance it was
			// registered for. Fail cleanly instead of using a destroyed DatabaseInstance.
			auto db_instance = db.lock();
			if (!db_instance) {
				throw InvalidConfigurationException(
				    "The DuckDB instance this AWS client was created for has been closed");
			}

			RequestType request_type;
			if (!TryGetRequestType(request->GetMethod(), request_type)) {
				throw NotImplementedException(
				    "HTTP method %s is not supported when AWS network calls are routed through DuckDB's HTTP layer",
				    Aws::Http::HttpMethodMapper::GetNameForHttpMethod(request->GetMethod()));
			}

			auto &http_util = GetTransport(*db_instance, /*suggest_sdk_fallback=*/true);
			string url = EnsureUrlHasPath(request->GetUri().GetURIString(true).c_str());

			auto params = http_util.InitializeParameters(*db_instance, url);
			// HTTPParams only picks up a logger from a ClientContext, and there is none here:
			// the SDK creates its HTTP client per AWS client, not per query. Attach the
			// database-wide logger so these requests still show up in duckdb_logs.
			if (!params->logger) {
				params->logger = db_instance->GetLogManager().GlobalLoggerReference();
			}

			HTTPHeaders headers(*db_instance);
			for (const auto &header : request->GetHeaders()) {
				// Fetch forbids scripts from setting these and derives them itself (host from
				// the URL, content-length from the body). SigV4 signs 'host', but the browser
				// reproduces the same value, so the signature still validates.
				auto lower = StringUtil::Lower(header.first.c_str());
				if (lower == "host" || lower == "content-length") {
					continue;
				}
				// The SDK's User-Agent takes precedence over DuckDB's default.
				headers.Set(header.first.c_str(), header.second.c_str());
			}

			unique_ptr<HTTPClient> client;
			unique_ptr<HTTPResponse> response;
			string body_buffer;   // request body storage, kept alive across the call
			string response_body; // collected once, then written to the SDK response below

			// Going through HTTPUtil::Request (rather than calling client->Get/Post/... directly)
			// applies the error policy, retry backoff and LogRequest, and it
			// initializes the client for us, including the null-transport check.
			switch (request_type) {
			case RequestType::GET_REQUEST: {
				GetRequestInfo info(
				    url, headers, *params,
				    [&](const HTTPResponse &) {
					    // Reset per attempt: a retry replays the content handler from the start.
					    response_body.clear();
					    return true;
				    },
				    [&](const_data_ptr_t data, idx_t len) {
					    response_body.append(const_char_ptr_cast(data), len);
					    return true;
				    });
				info.error_policy = HTTPErrorPolicy::RETURN_ERRORS;
				response = http_util.Request(info, client);
				break;
			}
			case RequestType::POST_REQUEST: {
				body_buffer = ReadRequestBody(request);
				PostRequestInfo info(url, headers, *params, const_data_ptr_cast(body_buffer.c_str()),
				                     body_buffer.size());
				info.error_policy = HTTPErrorPolicy::RETURN_ERRORS;
				response = http_util.Request(info, client);
				// POST is the one method that buffers into buffer_out; the transports fill both
				// this and response->body, so take exactly one of them.
				response_body = std::move(info.buffer_out);
				break;
			}
			case RequestType::PUT_REQUEST: {
				body_buffer = ReadRequestBody(request);
				string content_type = request->GetContentType().c_str();
				PutRequestInfo info(url, headers, *params, const_data_ptr_cast(body_buffer.c_str()), body_buffer.size(),
				                    content_type);
				info.error_policy = HTTPErrorPolicy::RETURN_ERRORS;
				response = http_util.Request(info, client);
				break;
			}
			case RequestType::PATCH_REQUEST: {
				body_buffer = ReadRequestBody(request);
				string content_type = request->GetContentType().c_str();
				PatchRequestInfo info(url, headers, *params, const_data_ptr_cast(body_buffer.c_str()),
				                      body_buffer.size(), content_type);
				info.error_policy = HTTPErrorPolicy::RETURN_ERRORS;
				response = http_util.Request(info, client);
				break;
			}
			case RequestType::HEAD_REQUEST: {
				HeadRequestInfo info(url, headers, *params);
				info.error_policy = HTTPErrorPolicy::RETURN_ERRORS;
				response = http_util.Request(info, client);
				break;
			}
			case RequestType::DELETE_REQUEST: {
				DeleteRequestInfo info(url, headers, *params);
				info.error_policy = HTTPErrorPolicy::RETURN_ERRORS;
				response = http_util.Request(info, client);
				break;
			}
			default: {
				OptionsRequestInfo info(url, headers, *params);
				info.error_policy = HTTPErrorPolicy::RETURN_ERRORS;
				response = http_util.Request(info, client);
				break;
			}
			}

			// Hand the client back so httpfs can put the connection in its cache.
			http_util.CloseClient(std::move(client));

			if (!response) {
				aws_response->SetResponseCode(Aws::Http::HttpResponseCode::REQUEST_NOT_MADE);
				aws_response->SetClientErrorType(Aws::Client::CoreErrors::NETWORK_CONNECTION);
				aws_response->SetClientErrorMessage("No response received");
				return aws_response;
			}
			// The transfer can fail while reading the response body after the HTTP status has arrived.
			if (response->HasRequestError() || response->status == HTTPStatusCode::INVALID) {
				aws_response->SetResponseCode(Aws::Http::HttpResponseCode::REQUEST_NOT_MADE);
				aws_response->SetClientErrorType(Aws::Client::CoreErrors::NETWORK_CONNECTION);
				aws_response->SetClientErrorMessage(response->GetError().c_str());
				return aws_response;
			}

			aws_response->SetResponseCode(static_cast<Aws::Http::HttpResponseCode>(static_cast<int>(response->status)));
			for (const auto &header : response->headers) {
				aws_response->AddHeader(header.first.c_str(), header.second.c_str());
			}
			if (response_body.empty()) {
				response_body = std::move(response->body);
			}
			if (!response_body.empty()) {
				aws_response->GetResponseBody().write(response_body.data(), NumericCast<int64_t>(response_body.size()));
			}
		} catch (std::exception &ex) {
			aws_response->SetResponseCode(Aws::Http::HttpResponseCode::REQUEST_NOT_MADE);
			// Keep setup and processing failures terminal to prevent the SDK from repeating the request.
			aws_response->SetClientErrorType(Aws::Client::CoreErrors::UNKNOWN);
			aws_response->SetClientErrorMessage(ex.what());
		}
		return aws_response;
	}

private:
	weak_ptr<DatabaseInstance> db;
};

class DuckDBAwsHttpClientFactory : public Aws::Http::HttpClientFactory {
public:
	DuckDBAwsHttpClientFactory() = default;

	void InitStaticState() override {
#if AWS_HTTP_SDK_FALLBACK_CURL
		EnsureCurlGlobalState();
#endif
	}

	void CleanupStaticState() override {
#if AWS_HTTP_SDK_FALLBACK_CURL
		if (curl_global_initialized.exchange(false)) {
			Aws::Http::CurlHttpClient::CleanupGlobalState();
		}
#endif
	}

	//! Prefer the instance bound for this operation; fall back to the one that registered
	//! this factory, which is all we have for AWS clients built outside any binding (the
	//! SDK's own internal clients, say).
	weak_ptr<DatabaseInstance> ResolveInstance() const {
		if (!bound_instance.expired()) {
			return bound_instance;
		}
		lock_guard<mutex> guard(fallback_db_mutex);
		return fallback_db;
	}

	std::shared_ptr<Aws::Http::HttpClient>
	CreateHttpClient(const Aws::Client::ClientConfiguration &config) const override {
		auto resolved = ResolveInstance();
#if AWS_HTTP_SDK_FALLBACK
		auto db_instance = resolved.lock();
		if (!db_instance || !NetworkCallsViaDuckDB(*db_instance)) {
			// Not opted in, or no live instance to read the setting from (native only): behave
			// exactly as the SDK's default factory would.
#if AWS_HTTP_SDK_FALLBACK_CURL
			EnsureCurlGlobalState();
			return Aws::MakeShared<Aws::Http::CurlHttpClient>("DuckDBAwsHttp", config);
#else
			return Aws::MakeShared<Aws::Http::WinHttpSyncHttpClient>("DuckDBAwsHttp", config);
#endif
		}
#else
		(void)config;
#endif
		// The bridge deliberately ignores ClientConfiguration. Every config in this extension
		// comes from BuildClientConfigWithCa(), i.e. SDK defaults plus a caFile detected for
		// the SDK's statically linked curl -- none of it is user intent expressed through
		// DuckDB. On this path the transport is httpfs, which owns its own CA store, timeouts
		// and proxy, configured by DuckDB's http settings. Forwarding the SDK's values would
		// override those with defaults nobody asked for (its requestTimeoutMs of 3000 would
		// cut DuckDB's 30s timeout to 3s) and point TLS at a CA path we guessed.
		return Aws::MakeShared<DuckDBAwsHttpClient>("DuckDBAwsHttp", resolved);
	}

	std::shared_ptr<Aws::Http::HttpRequest>
	CreateHttpRequest(const Aws::String &uri, Aws::Http::HttpMethod method,
	                  const Aws::IOStreamFactory &streamFactory) const override {
		return CreateHttpRequest(Aws::Http::URI(uri), method, streamFactory);
	}

	std::shared_ptr<Aws::Http::HttpRequest>
	CreateHttpRequest(const Aws::Http::URI &uri, Aws::Http::HttpMethod method,
	                  const Aws::IOStreamFactory &streamFactory) const override {
		auto request = Aws::MakeShared<Aws::Http::Standard::StandardHttpRequest>("DuckDBAwsHttp", uri, method);
		request->SetResponseStreamFactory(streamFactory);
		return request;
	}

private:
	weak_ptr<DatabaseInstance> db;
};

//! The database whose settings AWS clients built outside any binding follow: the last one to LOAD the extension.
//! Process state, written by every LOAD and read by the factory, so it lives behind a mutex.
mutex fallback_db_mutex;
weak_ptr<DatabaseInstance> fallback_db;

//! A parseable Content-Length value (digits only, within int64).
bool TryParseContentLength(const string &text, idx_t &length) {
	if (text.empty() || text.size() > 19 || text.find_first_not_of("0123456789") != string::npos) {
		return false;
	}
	length = static_cast<idx_t>(std::stoull(text));
	return true;
}

//! A body SHORTER than the Content-Length the server promised is a connection that died
//! mid-body, not a success: urllib3 raises it (botocore retries it as a connection error),
//! and acting on the truncated bytes would be silent data corruption. Detected here, in the
//! one place every response passes, so the interpreter's retry loop and the SDK both see a
//! retryable transport failure. The check only runs when the expected length is knowable:
//! a HEAD response and the bodyless statuses carry a Content-Length they never send, and a
//! Content-Encoding the transport may have decoded changes the byte count legitimately.
bool AwsResponseBodyTruncated(const string &method, int32_t status, const string &content_length,
                              bool has_content_encoding, idx_t body_size, idx_t &expected) {
	expected = 0;
	if (method == "HEAD" || status == 204 || status == 304 || status < 200 || has_content_encoding) {
		return false;
	}
	return TryParseContentLength(content_length, expected) && body_size < expected;
}

} // namespace

static std::atomic<bool> sdk_initialized {false};

void EnsureAwsSdkInitialized() {
	// LOAD can run for several databases of one process at the same time (duckdb/duckdb#28518).
	// The SDK's initialization is process state and is not thread safe, so it happens exactly
	// once per process - on the first SDK-needing code path rather than at LOAD - and the
	// extension never shuts it down. The HTTP client factory may already be installed by then
	// (RegisterDuckDBAwsHttpClientFactory runs at LOAD): InitAPI finds a non-null factory and
	// only calls its InitStaticState (see EnsureCurlGlobalState above).
	static std::once_flag initialized;
	std::call_once(initialized, [] {
		Aws::SDKOptions options;
		// Without these two overrides InitAPI builds its default CRT io stack: an event loop
		// group with one thread PER CORE plus an 8-thread host resolver (each thread spawn and
		// handshake is serial blocked time - ~100 ms on a 64-core box) and a default TLS client
		// context (~12 ms). No CRT-based client runs in this build (the SDK's curl client and
		// DuckDB's transport carry every request), so a 1-thread group and resolver keep the
		// SDK's invariants at ~1% of the cost and the TLS context is skipped (docs/init_cost.md).
		options.ioOptions.clientBootstrap_create_fn = []() {
			Aws::Crt::Io::EventLoopGroup event_loop_group(1);
			Aws::Crt::Io::DefaultHostResolver resolver(event_loop_group, 1, 1);
			auto bootstrap =
			    Aws::MakeShared<Aws::Crt::Io::ClientBootstrap>("DuckDBAwsInit", event_loop_group, resolver);
			bootstrap->EnableBlockingShutdown();
			return bootstrap;
		};
		options.ioOptions.tlsConnectionOptions_create_fn = []() {
			return std::shared_ptr<Aws::Crt::Io::TlsConnectionOptions>();
		};
		Aws::InitAPI(options);
		sdk_initialized.store(true);
	});
}

bool IsAwsSdkInitialized() {
	return sdk_initialized.load();
}

void RegisterDuckDBAwsHttpClientFactory(DatabaseInstance &db) {
	// NOTE: Aws::Http::SetHttpClientFactory is process-global, so with several DatabaseInstances
	// in one process the last LOAD wins and all AWS traffic follows that instance's HTTP
	// settings. The weak_ptr keeps that from becoming a use-after-free when it is closed.
	//
	// LOAD can run for several databases at the same time (duckdb/duckdb#28518). SetHttpClientFactory tears down and
	// rebuilds SDK state and is not thread safe, so the factory is installed exactly once per process; later LOADs
	// only move the fallback database it reads.
	{
		lock_guard<mutex> guard(fallback_db_mutex);
		fallback_db = db.shared_from_this();
	}
	static std::once_flag installed;
	std::call_once(installed, [] {
		Aws::Http::SetHttpClientFactory(Aws::MakeShared<DuckDBAwsHttpClientFactory>("DuckDBAwsHttp"));
	});
}

//! Size the receive buffer once from Content-Length, so a large body is appended without
//! regrowth (each regrowth moves everything received so far). Capped at the caller's bound - a
//! hostile or wrong Content-Length must not force an allocation the bound would refuse.
static void ReserveForContentLength(const HTTPResponse &response, idx_t max_response_bytes, string &buffer) {
	static constexpr idx_t UNBOUNDED_RESERVE_CAP = 1ULL << 30;
	if (!response.HasHeader("content-length")) {
		return;
	}
	auto text = response.GetHeaderValue("content-length");
	if (text.empty() || text.size() > 19 || text.find_first_not_of("0123456789") != string::npos) {
		return;
	}
	auto length = static_cast<idx_t>(std::stoull(text));
	auto cap = max_response_bytes > 0 ? max_response_bytes : UNBOUNDED_RESERVE_CAP;
	buffer.reserve(MinValue<idx_t>(length, cap));
}

AwsRawHttpResponse PerformAwsHttpRequest(DatabaseInstance &db, const string &method, const string &url_p,
                                         const vector<pair<string, string>> &request_headers, const string &body,
                                         idx_t timeout_seconds, idx_t max_response_bytes) {
	// Transport failures (DNS, connect, TLS, a stopped transfer) come back as INVALID
	// responses because every request runs with error_policy RETURN_ERRORS - those are what request_made
	// = false (and the caller's retry loop) is for. Any exception that still escapes here
	// is a local, permanent condition - permission, configuration, interrupt, bad input -
	// and propagates: retrying it cannot succeed, and swallowing it into a "TransportError"
	// row would both relabel and retry it.
	AwsRawHttpResponse result;
	{
		GetTransport(db); // autoload httpfs (or fail with the actionable error)
		string url = EnsureUrlHasPath(url_p);

		// A transport-manager session: requests through it lease pooled clients keyed by
		// (host, transport config), so sequential calls - and the pages of one paginated
		// call - reuse connections when the provider allows it (httpfs: the
		// httpfs_connection_caching setting, default on).
		auto session = db.config.GetHTTPTransportManager().CreateSession(db, url);
		auto &params = session.Parameters();
		if (!params.logger) {
			params.logger = db.GetLogManager().GlobalLoggerReference();
		}
		if (timeout_seconds > 0) {
			params.timeout = timeout_seconds;
			params.timeout_usec = 0;
		}
		// aws_sdk_call re-signs and retries itself (call_status.attempts counts them), so the
		// transport must not add its own retry rounds underneath.
		params.retries = 0;
		params.retry_quota_throttled = false;
		// Never follow Location: a signed request must not be silently replayed against a
		// host the signature was not made for (and the redirected request would carry the
		// original Authorization header). A 3xx comes back as a visible status; the only
		// redirect handled is S3's 301 region correction, which re-signs for the right
		// region in the caller.
		params.follow_location = false;

		HTTPHeaders headers(db);
		string content_type;
		bool has_expect = false;
		for (const auto &header : request_headers) {
			// Same exclusions as DuckDBAwsHttpClient::MakeRequest: the transport (and under wasm
			// the browser) derives these itself.
			auto lower = StringUtil::Lower(header.first);
			if (lower == "host" || lower == "content-length") {
				continue;
			}
			if (lower == "content-type") {
				content_type = header.second;
			}
			if (lower == "expect") {
				has_expect = true;
			}
			headers[header.first] = header.second;
		}
		// botocore - the wire oracle - never sends Expect: 100-continue for an in-memory body
		// (only for file-like S3 bodies), but libcurl adds it to a POST/PUT at or above its
		// EXPECT_100_THRESHOLD (1 MiB) and then waits up to a second for a 100 that a server
		// may never send. An empty value keeps curl from adding its own while a modelled or
		// caller-set Expect header still wins; below the threshold the wire stays untouched.
		static constexpr idx_t CURL_EXPECT_100_THRESHOLD = 1024 * 1024;
		if (!has_expect && body.size() >= CURL_EXPECT_100_THRESHOLD &&
		    (method == "POST" || method == "PUT" || method == "PATCH")) {
			headers["expect"] = "";
		}

		unique_ptr<HTTPResponse> response;
		string response_body;
		AwsBodyPhase transport_phase("transport");
		case_insensitive_map_t<string> seen_headers;

		if (method == "GET") {
			// The response callback runs before any body bytes, so status and headers survive
			// an early stop of the transfer (the client reports an aborted receive as an
			// error, not as this response).
			bool body_overflow = false;
			int32_t seen_status = 0;
			GetRequestInfo info(
			    url, headers, params,
			    [&](const HTTPResponse &server_response) {
				    // Reset per attempt: a retry replays the body from the start.
				    response_body.clear();
				    seen_status = static_cast<int32_t>(server_response.status);
				    ReserveForContentLength(server_response, max_response_bytes, response_body);
				    for (const auto &header : server_response.headers) {
					    // A repeated response header is one ", "-joined value - the view
					    // urllib3 gives botocore, which the error-code parity relies on.
					    seen_headers[header.first] =
					        StringUtil::Join(server_response.headers.GetHeaderValues(header.first), ", ");
				    }
				    return true;
			    },
			    [&](const_data_ptr_t data, idx_t len) {
				    if (max_response_bytes > 0 && response_body.size() + len > max_response_bytes) {
					    // Over the caller's bound: stop the transfer instead of buffering
					    // the rest of an arbitrarily large body.
					    body_overflow = true;
					    return false;
				    }
				    if (response_body.size() + len > response_body.capacity()) {
					    AwsBodyStats::Copy("response.receive_regrow", response_body.size());
				    }
				    response_body.append(const_char_ptr_cast(data), len);
				    return true;
			    });
			info.error_policy = HTTPErrorPolicy::RETURN_ERRORS;
			try {
				response = session.Request(info);
			} catch (std::exception &) {
				// A deliberately stopped transfer may surface as a client error; it is not one.
				if (!body_overflow) {
					throw;
				}
				response.reset();
			}
			if (body_overflow) {
				result.request_made = true;
				result.body_overflow = true;
				result.status = seen_status;
				result.headers = std::move(seen_headers);
				result.body = std::move(response_body);
				return result;
			}
		} else if (method == "POST") {
			PostRequestInfo info(url, headers, params, const_data_ptr_cast(body.c_str()), body.size());
			info.error_policy = HTTPErrorPolicy::RETURN_ERRORS;
			response = session.Request(info);
			response_body = std::move(info.buffer_out);
		} else if (method == "PUT") {
			PutRequestInfo info(url, headers, params, const_data_ptr_cast(body.c_str()), body.size(), content_type);
			info.error_policy = HTTPErrorPolicy::RETURN_ERRORS;
			response = session.Request(info);
		} else if (method == "PATCH") {
			PatchRequestInfo info(url, headers, params, const_data_ptr_cast(body.c_str()), body.size(), content_type);
			info.error_policy = HTTPErrorPolicy::RETURN_ERRORS;
			response = session.Request(info);
		} else if (method == "DELETE") {
			DeleteRequestInfo info(url, headers, params);
			info.error_policy = HTTPErrorPolicy::RETURN_ERRORS;
			response = session.Request(info);
		} else if (method == "HEAD") {
			HeadRequestInfo info(url, headers, params);
			info.error_policy = HTTPErrorPolicy::RETURN_ERRORS;
			response = session.Request(info);
		} else {
			throw NotImplementedException("HTTP method %s is not supported for aws_sdk_call", method);
		}

		if (!response) {
			result.error = "No response received";
			return result;
		}
		// A transfer error with a status already received is still a transport failure:
		// curl reports a connection that died mid-body as CURLE_PARTIAL_FILE on a response
		// that carries the 200 it saw first (and the bytes received so far).
		if (response->status == HTTPStatusCode::INVALID || response->HasRequestError()) {
			result.error = response->GetError();
			return result;
		}
		if (response_body.empty()) {
			response_body = std::move(response->body);
		}
		{
			idx_t expected = 0;
			// GET collects its headers in the response callback; the final response of a
			// streamed transfer need not repeat them.
			string content_length;
			if (response->HasHeader("content-length")) {
				content_length = response->GetHeaderValue("content-length");
			} else if (seen_headers.count("content-length")) {
				content_length = seen_headers["content-length"];
			}
			// content-encoding must come from the same source as content-length: a transport
			// that decoded the body would otherwise be misreported as died-mid-body.
			bool has_content_encoding =
			    response->HasHeader("content-encoding") || seen_headers.count("content-encoding");
			auto received = response_body.size();
			if (AwsResponseBodyTruncated(method, static_cast<int32_t>(response->status), content_length,
			                             has_content_encoding, received, expected)) {
				// request_made stays false: the retry loop treats a mid-body death like any
				// other transport failure and re-signs a fresh attempt.
				result.error = StringUtil::Format("the connection died mid-body: received %llu of the %llu bytes the "
				                                  "response's Content-Length promised",
				                                  received, expected);
				return result;
			}
		}
		result.request_made = true;
		result.status = static_cast<int32_t>(response->status);
		for (const auto &header : response->headers) {
			// A repeated response header is one ", "-joined value - the view urllib3 gives
			// botocore, which the error-code parity relies on.
			result.headers[header.first] = StringUtil::Join(response->headers.GetHeaderValues(header.first), ", ");
		}
		AwsBodyStats::Copy("response.receive", response_body.size());
		result.body = std::move(response_body);
	}
	return result;
}

} // namespace duckdb
