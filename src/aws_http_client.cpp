#include "aws_http_client.hpp"
#include "duckdb/common/mutex.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/http_util.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/value.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/logging/log_manager.hpp"
#include "duckdb/main/extension_helper.hpp"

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
#include <sstream>

namespace duckdb {

static constexpr const char *NETWORK_VIA_DUCKDB_SETTING = "aws_network_calls_via_duckdb";

//! Set by AwsInstanceBinding for the duration of an operation, so the process-global
//! factory can tell which DatabaseInstance an AWS client is being built for.
static thread_local weak_ptr<DatabaseInstance> bound_instance;

//! Set by AwsRequestCaptureScope: when non-null, SDK HTTP requests on this thread are
//! captured here and answered with a fabricated response instead of being sent.
static thread_local AwsCapturedRequest *capture_sink = nullptr;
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
	default:
		// PATCH has no HTTPUtil equivalent. Refuse it rather than silently issuing it as a
		// POST, which a server would act on with different semantics.
		return false;
	}
}

//! Core HTTPUtil implements only GET; Put/Head/Delete/Post all throw NotImplemented. Some
//! AWS calls use POST, so an httpfs-provided transport is required.
//! Auto-load it rather than surfacing an opaque "POST request not implemented".
HTTPUtil &GetTransport(DatabaseInstance &db) {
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
	throw InvalidConfigurationException(
	    "AWS network calls are routed through DuckDB's HTTP layer, which only supports GET without the httpfs "
	    "extension. Run 'INSTALL httpfs; LOAD httpfs;'"
#if AWS_HTTP_SDK_FALLBACK
	    ", or 'SET GLOBAL %s = false' to use the AWS SDK's own HTTP client",
	    NETWORK_VIA_DUCKDB_SETTING);
#else
	);
#endif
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

			auto &http_util = GetTransport(*db_instance);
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
				// Assign rather than Insert(): HTTPHeaders pre-seeds DuckDB's User-Agent and
				// Insert() does not overwrite, which would drop the SDK's own user-agent.
				headers[header.first.c_str()] = header.second.c_str();
			}

			unique_ptr<HTTPClient> client;
			unique_ptr<HTTPResponse> response;
			string body_buffer;   // request body storage, kept alive across the call
			string response_body; // collected once, then written to the SDK response below

			// Going through HTTPUtil::Request (rather than calling client->Get/Post/... directly)
			// is what activates try_request, RunRequestWithRetry's backoff and LogRequest, and it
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
				info.try_request = true;
				response = http_util.Request(info, client);
				break;
			}
			case RequestType::POST_REQUEST: {
				body_buffer = ReadRequestBody(request);
				PostRequestInfo info(url, headers, *params, const_data_ptr_cast(body_buffer.c_str()),
				                     body_buffer.size());
				info.try_request = true;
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
				info.try_request = true;
				response = http_util.Request(info, client);
				break;
			}
			case RequestType::HEAD_REQUEST: {
				HeadRequestInfo info(url, headers, *params);
				info.try_request = true;
				response = http_util.Request(info, client);
				break;
			}
			case RequestType::DELETE_REQUEST: {
				DeleteRequestInfo info(url, headers, *params);
				info.try_request = true;
				response = http_util.Request(info, client);
				break;
			}
			default: {
				OptionsRequestInfo info(url, headers, *params);
				info.try_request = true;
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
			if (response->status == HTTPStatusCode::INVALID) {
				// No HTTP status came back at all: a connect/DNS/TLS failure, which try_request
				// returns as a response carrying request_error instead of throwing. Report it as
				// REQUEST_NOT_MADE with the message, so the SDK sees a retryable network error
				// rather than an unknown status 0 with no explanation.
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
			aws_response->SetClientErrorType(Aws::Client::CoreErrors::NETWORK_CONNECTION);
			aws_response->SetClientErrorMessage(ex.what());
		}
		return aws_response;
	}

private:
	weak_ptr<DatabaseInstance> db;
};

//! Records the request into the thread's capture sink and fabricates a 200 '{}' response.
//! Serves AwsRequestCaptureScope; never touches the network.
class CapturingHttpClient : public Aws::Http::HttpClient {
public:
	std::shared_ptr<Aws::Http::HttpResponse>
	MakeRequest(const std::shared_ptr<Aws::Http::HttpRequest> &request, Aws::Utils::RateLimits::RateLimiterInterface *,
	            Aws::Utils::RateLimits::RateLimiterInterface *) const override {
		auto response = Aws::MakeShared<Aws::Http::Standard::StandardHttpResponse>("DuckDBAwsHttp", request);
		if (capture_sink) {
			capture_sink->captured = true;
			capture_sink->method = Aws::Http::HttpMethodMapper::GetNameForHttpMethod(request->GetMethod());
			capture_sink->url = request->GetUri().GetURIString(true).c_str();
			capture_sink->headers.clear();
			for (const auto &header : request->GetHeaders()) {
				capture_sink->headers.emplace_back(header.first.c_str(), header.second.c_str());
			}
			capture_sink->body = ReadRequestBody(request);
		}
		response->SetResponseCode(Aws::Http::HttpResponseCode::OK);
		response->AddHeader("content-type", "application/json");
		response->GetResponseBody() << "{}";
		return response;
	}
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
		if (capture_sink) {
			return Aws::MakeShared<CapturingHttpClient>("DuckDBAwsHttp");
		}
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

} // namespace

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

AwsRequestCaptureScope::AwsRequestCaptureScope() : previous(capture_sink) {
	capture_sink = &captured;
}

AwsRequestCaptureScope::~AwsRequestCaptureScope() {
	capture_sink = previous;
}

AwsRawHttpResponse PerformAwsHttpRequest(DatabaseInstance &db, const string &method, const string &url_p,
                                         const vector<pair<string, string>> &request_headers, const string &body,
                                         idx_t timeout_seconds) {
	AwsRawHttpResponse result;
	try {
		auto &http_util = GetTransport(db);
		string url = EnsureUrlHasPath(url_p);

		auto params = http_util.InitializeParameters(db, url);
		if (!params->logger) {
			params->logger = db.GetLogManager().GlobalLoggerReference();
		}
		if (timeout_seconds > 0) {
			params->timeout = timeout_seconds;
			params->timeout_usec = 0;
		}
		// aws_sdk_call re-signs and retries itself (call_status.attempts counts them), so the
		// transport must not add its own retry rounds underneath.
		params->retries = 0;
		params->retry_quota_throttled = false;

		HTTPHeaders headers(db);
		string content_type;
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
			headers[header.first] = header.second;
		}

		unique_ptr<HTTPClient> client;
		unique_ptr<HTTPResponse> response;
		string response_body;

		if (method == "GET") {
			GetRequestInfo info(
			    url, headers, *params,
			    [&](const HTTPResponse &) {
				    response_body.clear();
				    return true;
			    },
			    [&](const_data_ptr_t data, idx_t len) {
				    response_body.append(const_char_ptr_cast(data), len);
				    return true;
			    });
			info.try_request = true;
			response = http_util.Request(info, client);
		} else if (method == "POST") {
			PostRequestInfo info(url, headers, *params, const_data_ptr_cast(body.c_str()), body.size());
			info.try_request = true;
			response = http_util.Request(info, client);
			response_body = std::move(info.buffer_out);
		} else if (method == "PUT") {
			PutRequestInfo info(url, headers, *params, const_data_ptr_cast(body.c_str()), body.size(), content_type);
			info.try_request = true;
			response = http_util.Request(info, client);
		} else if (method == "DELETE") {
			DeleteRequestInfo info(url, headers, *params);
			info.try_request = true;
			response = http_util.Request(info, client);
		} else if (method == "HEAD") {
			HeadRequestInfo info(url, headers, *params);
			info.try_request = true;
			response = http_util.Request(info, client);
		} else {
			throw NotImplementedException("HTTP method %s is not supported for aws_sdk_call", method);
		}
		http_util.CloseClient(std::move(client));

		if (!response) {
			result.error = "No response received";
			return result;
		}
		if (response->status == HTTPStatusCode::INVALID) {
			result.error = response->GetError();
			return result;
		}
		result.request_made = true;
		result.status = static_cast<int32_t>(response->status);
		for (const auto &header : response->headers) {
			result.headers[header.first] = header.second;
		}
		if (response_body.empty()) {
			response_body = std::move(response->body);
		}
		result.body = std::move(response_body);
	} catch (InterruptException &) {
		// A cancelled query must stop, not spend MaxAttempts rounds in the caller's backoff loop.
		throw;
	} catch (FatalException &) {
		throw;
	} catch (NotImplementedException &) {
		// A programmer error (unsupported method/feature), not a transport failure: retrying it
		// can never succeed and the message would be buried in a "TransportError" row.
		throw;
	} catch (InvalidConfigurationException &) {
		// "Install httpfs" guidance: actionable immediately, pointless to retry.
		throw;
	} catch (std::exception &ex) {
		result.request_made = false;
		result.error = ex.what();
	}
	return result;
}

} // namespace duckdb
