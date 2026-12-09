#include "aws_sigv4.hpp"
#include "aws_sha256.hpp"

#include <algorithm>
#include <map>

namespace aws_sigv4 {

namespace {

const char *ALGORITHM = "AWS4-HMAC-SHA256";
const char *EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

std::string Lower(const std::string &value) {
	std::string out = value;
	for (auto &c : out) {
		if (c >= 'A' && c <= 'Z') {
			c = char(c - 'A' + 'a');
		}
	}
	return out;
}

bool IsSpace(char c) {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v';
}

std::string Trim(const std::string &value) {
	size_t begin = 0, end = value.size();
	while (begin < end && IsSpace(value[begin])) {
		begin++;
	}
	while (end > begin && IsSpace(value[end - 1])) {
		end--;
	}
	return value.substr(begin, end - begin);
}

//! SigV4 header value canonicalization: trim, fold continuation lines into single spaces,
//! collapse runs of spaces.
std::string CanonicalHeaderValue(const std::string &value) {
	std::string folded;
	size_t start = 0;
	bool first = true;
	while (start <= value.size()) {
		auto nl = value.find('\n', start);
		auto line = Trim(value.substr(start, nl == std::string::npos ? std::string::npos : nl - start));
		if (!line.empty() || first) {
			if (!first && !line.empty()) {
				folded += ' ';
			}
			folded += line;
		}
		first = false;
		if (nl == std::string::npos) {
			break;
		}
		start = nl + 1;
	}
	std::string out;
	out.reserve(folded.size());
	for (char c : folded) {
		if (c == '\t') {
			c = ' ';
		}
		if (c == ' ' && !out.empty() && out.back() == ' ') {
			continue;
		}
		out.push_back(c);
	}
	return out;
}

//! RFC 3986 section 5.2.4 dot-segment removal plus empty-segment collapsing, the
//! normalization SigV4 prescribes for every service but S3.
std::string NormalizePath(const std::string &path) {
	std::vector<std::string> out;
	size_t start = 0;
	bool trailing_slash = false;
	while (start <= path.size()) {
		auto slash = path.find('/', start);
		auto segment = path.substr(start, slash == std::string::npos ? std::string::npos : slash - start);
		bool last = slash == std::string::npos;
		if (segment == "..") {
			if (!out.empty()) {
				out.pop_back();
			}
			trailing_slash = last;
		} else if (segment == ".") {
			trailing_slash = last;
		} else if (segment.empty()) {
			trailing_slash = last && !out.empty();
		} else {
			out.push_back(segment);
			trailing_slash = false;
		}
		if (last) {
			break;
		}
		start = slash + 1;
	}
	std::string result;
	for (auto &segment : out) {
		result += "/" + segment;
	}
	if (result.empty() || trailing_slash) {
		result += "/";
	}
	return result;
}

std::string CanonicalPath(const std::string &wire_path, PathEncoding encoding) {
	std::string path = wire_path.empty() ? "/" : wire_path;
	if (encoding == PathEncoding::DOUBLE) {
		return UriEncode(NormalizePath(path), true);
	}
	std::string out;
	size_t start = 0;
	while (start <= path.size()) {
		auto slash = path.find('/', start);
		auto segment = path.substr(start, slash == std::string::npos ? std::string::npos : slash - start);
		out += UriEncode(UriDecode(segment), false);
		if (slash == std::string::npos) {
			break;
		}
		out += '/';
		start = slash + 1;
	}
	return out;
}

std::string CanonicalQuery(const std::vector<QueryParam> &query) {
	std::vector<std::pair<std::string, std::string>> encoded;
	encoded.reserve(query.size());
	for (auto &param : query) {
		encoded.emplace_back(UriEncode(param.key, false), UriEncode(param.value, false));
	}
	std::sort(encoded.begin(), encoded.end());
	std::string out;
	for (auto &kv : encoded) {
		if (!out.empty()) {
			out += '&';
		}
		out += kv.first + "=" + kv.second;
	}
	return out;
}

//! What goes on the wire: aws-sdk-cpp canonicalizes the request's own query string before
//! signing, so the sent order is the canonical one - except a query of only bare keys,
//! which it leaves untouched.
std::string WireQuery(const std::vector<QueryParam> &query) {
	bool any_value = false;
	for (auto &param : query) {
		if (!param.bare) {
			any_value = true;
		}
	}
	if (any_value) {
		return CanonicalQuery(query);
	}
	std::string out;
	for (auto &param : query) {
		if (!out.empty()) {
			out += '&';
		}
		out += UriEncode(param.key, false);
	}
	return out;
}

struct HeaderSet {
	//! lower-case name -> raw values in order
	std::map<std::string, std::vector<std::string>> values;

	//! Values are stored trimmed: surrounding whitespace is not part of an HTTP field value
	//! (RFC 9110 5.5), and aws-sdk-cpp sends them trimmed too.
	void Add(const std::string &name, const std::string &value) {
		values[Lower(Trim(name))].push_back(Trim(value));
	}
	void Set(const std::string &name, const std::string &value) {
		values[Lower(name)] = {value};
	}
	bool Has(const std::string &name) const {
		return values.find(Lower(name)) != values.end();
	}
	std::vector<std::pair<std::string, std::string>> Wire() const {
		std::vector<std::pair<std::string, std::string>> out;
		for (auto &entry : values) {
			std::string joined;
			for (size_t i = 0; i < entry.second.size(); i++) {
				joined += (i ? "," : "") + entry.second[i];
			}
			out.emplace_back(entry.first, joined);
		}
		return out;
	}
};

void Canonicalize(const HeaderSet &headers, const std::set<std::string> &unsigned_headers, std::string &canonical,
                  std::string &signed_headers) {
	canonical.clear();
	signed_headers.clear();
	for (auto &entry : headers.values) {
		if (unsigned_headers.count(entry.first)) {
			continue;
		}
		std::string joined;
		for (size_t i = 0; i < entry.second.size(); i++) {
			joined += (i ? "," : "") + CanonicalHeaderValue(entry.second[i]);
		}
		canonical += entry.first + ":" + joined + "\n";
		signed_headers += (signed_headers.empty() ? "" : ";") + entry.first;
	}
}

std::string PayloadHash(const SigV4Request &request, const SigV4Config &config) {
	switch (config.payload) {
	case PayloadMode::UNSIGNED:
		return "UNSIGNED-PAYLOAD";
	case PayloadMode::STREAMING_UNSIGNED_TRAILER:
		return "STREAMING-UNSIGNED-PAYLOAD-TRAILER";
	case PayloadMode::PRECOMPUTED:
		return config.precomputed_payload_hash;
	case PayloadMode::HASH_BODY:
	default:
		return request.Body().empty() ? std::string(EMPTY_SHA256) : ToHex(Sha256Of(request.Body()));
	}
}

std::string Scope(const SigV4Config &config) {
	return config.amz_date.substr(0, 8) + "/" + config.region + "/" + config.service + "/aws4_request";
}

void Finish(SigV4Result &result, const std::string &canonical_request, const Credentials &credentials,
            const SigV4Config &config) {
	result.canonical_request = canonical_request;
	result.string_to_sign = std::string(ALGORITHM) + "\n" + config.amz_date + "\n" + Scope(config) + "\n" +
	                        ToHex(Sha256Of(canonical_request));
	auto key =
	    DeriveSigningKey(credentials.secret_access_key, config.amz_date.substr(0, 8), config.region, config.service);
	result.signature = ToHex(HmacSha256(key, result.string_to_sign));
}

} // namespace

std::string UriEncode(const std::string &value, bool keep_slash) {
	static const char *hex = "0123456789ABCDEF";
	std::string out;
	out.reserve(value.size() * 3);
	for (unsigned char c : value) {
		if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
		    c == '.' || c == '~' || (keep_slash && c == '/')) {
			out.push_back(char(c));
		} else {
			out.push_back('%');
			out.push_back(hex[c >> 4]);
			out.push_back(hex[c & 0xf]);
		}
	}
	return out;
}

std::string UriDecode(const std::string &value) {
	auto from_hex = [](char c) -> int {
		if (c >= '0' && c <= '9') {
			return c - '0';
		}
		if (c >= 'a' && c <= 'f') {
			return c - 'a' + 10;
		}
		if (c >= 'A' && c <= 'F') {
			return c - 'A' + 10;
		}
		return -1;
	};
	std::string out;
	out.reserve(value.size());
	for (size_t i = 0; i < value.size(); i++) {
		if (value[i] == '%' && i + 2 < value.size()) {
			int hi = from_hex(value[i + 1]);
			int lo = from_hex(value[i + 2]);
			if (hi >= 0 && lo >= 0) {
				out.push_back(char(hi * 16 + lo));
				i += 2;
				continue;
			}
		}
		out.push_back(value[i]);
	}
	return out;
}

std::string DeriveSigningKey(const std::string &secret_access_key, const std::string &date, const std::string &region,
                             const std::string &service) {
	auto k_date = DigestToString(HmacSha256("AWS4" + secret_access_key, date));
	auto k_region = DigestToString(HmacSha256(k_date, region));
	auto k_service = DigestToString(HmacSha256(k_region, service));
	return DigestToString(HmacSha256(k_service, "aws4_request"));
}

std::string AmzDate(int64_t epoch_seconds) {
	int64_t days = epoch_seconds >= 0 ? epoch_seconds / 86400 : (epoch_seconds - 86399) / 86400;
	int64_t secs = epoch_seconds - days * 86400;
	// civil_from_days (H. Hinnant)
	int64_t z = days + 719468;
	int64_t era = (z >= 0 ? z : z - 146096) / 146097;
	int64_t doe = z - era * 146097;
	int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
	int64_t y = yoe + era * 400;
	int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
	int64_t mp = (5 * doy + 2) / 153;
	int64_t d = doy - (153 * mp + 2) / 5 + 1;
	int64_t m = mp < 10 ? mp + 3 : mp - 9;
	y += (m <= 2);
	// No <cstdio>: the library's include profile forbids it (it is also where popen lives).
	auto pad = [](int64_t v, int width) {
		std::string s = std::to_string(v);
		return s.size() < size_t(width) ? std::string(size_t(width) - s.size(), '0') + s : s;
	};
	return pad(y, 4) + pad(m, 2) + pad(d, 2) + "T" + pad(secs / 3600, 2) + pad((secs / 60) % 60, 2) +
	       pad(secs % 60, 2) + "Z";
}

PayloadMode PresignPayloadFor(const std::string &service) {
	return (service == "s3" || service == "s3-object-lambda") ? PayloadMode::UNSIGNED : PayloadMode::HASH_BODY;
}

SigV4Result SignRequest(const SigV4Request &request, const Credentials &credentials, const SigV4Config &config) {
	SigV4Result result;
	HeaderSet headers;
	for (auto &h : request.headers) {
		headers.Add(h.first, h.second);
	}
	result.wire_query = WireQuery(request.query);
	if (credentials.Empty()) {
		// Anonymous: sent unsigned, like aws-sdk-cpp and botocore do with no credentials.
		result.headers = headers.Wire();
		return result;
	}
	if (!credentials.session_token.empty() && config.sign_security_token) {
		headers.Set("x-amz-security-token", credentials.session_token);
	}
	auto payload_hash = PayloadHash(request, config);
	if (config.add_content_sha256_header) {
		headers.Set("x-amz-content-sha256", payload_hash);
	}
	headers.Set("x-amz-date", config.amz_date);

	std::string canonical_headers;
	Canonicalize(headers, config.unsigned_headers, canonical_headers, result.signed_headers);
	auto canonical_request = request.method + "\n" + CanonicalPath(request.path, config.path_encoding) + "\n" +
	                         CanonicalQuery(request.query) + "\n" + canonical_headers + "\n" + result.signed_headers +
	                         "\n" + payload_hash;
	Finish(result, canonical_request, credentials, config);
	result.authorization = std::string(ALGORITHM) + " Credential=" + credentials.access_key_id + "/" + Scope(config) +
	                       ", SignedHeaders=" + result.signed_headers + ", Signature=" + result.signature;
	headers.Set("authorization", result.authorization);
	if (!credentials.session_token.empty() && !config.sign_security_token) {
		headers.Set("x-amz-security-token", credentials.session_token);
	}
	result.headers = headers.Wire();
	result.signed_request = true;
	return result;
}

SigV4Result PresignRequest(const SigV4Request &request_p, const Credentials &credentials, const SigV4Config &config,
                           int64_t expires_seconds) {
	SigV4Result result;
	HeaderSet headers;
	for (auto &h : request_p.headers) {
		headers.Add(h.first, h.second);
	}
	if (credentials.Empty()) {
		result.wire_query = WireQuery(request_p.query);
		result.headers = headers.Wire();
		return result;
	}
	std::string canonical_headers;
	Canonicalize(headers, config.unsigned_headers, canonical_headers, result.signed_headers);

	auto query = request_p.query;
	query.push_back({"X-Amz-Expires", std::to_string(expires_seconds), false});
	if (!credentials.session_token.empty()) {
		query.push_back({"X-Amz-Security-Token", credentials.session_token, false});
	}
	query.push_back({"X-Amz-Date", config.amz_date, false});
	query.push_back({"X-Amz-SignedHeaders", result.signed_headers, false});
	query.push_back({"X-Amz-Algorithm", ALGORITHM, false});
	query.push_back({"X-Amz-Credential", credentials.access_key_id + "/" + Scope(config), false});

	auto canonical_query = CanonicalQuery(query);
	auto canonical_request = request_p.method + "\n" + CanonicalPath(request_p.path, config.path_encoding) + "\n" +
	                         canonical_query + "\n" + canonical_headers + "\n" + result.signed_headers + "\n" +
	                         PayloadHash(request_p, config);
	Finish(result, canonical_request, credentials, config);
	result.wire_query = canonical_query + "&X-Amz-Signature=" + result.signature;
	result.headers = headers.Wire();
	result.signed_request = true;
	return result;
}

} // namespace aws_sigv4
