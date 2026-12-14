#pragma once

//===--------------------------------------------------------------------===//
// Request URIs of the interpreter.
//
// Replaces aws-sdk-cpp's Aws::Http::URI with the same observable behaviour, because the dry_run
// suite pins the URLs the interpreter sends: path segments are kept decoded and written with the
// SDK's legacy RFC 3986 encoding (unreserved characters plus $ & , : = @ stay literal), empty
// segments are dropped, a URI without segments is written without a path, query parameters are
// appended strictly percent-encoded, default ports are omitted. No I/O.
//===--------------------------------------------------------------------===//

#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <stdexcept>
#include <string>
#include <vector>

namespace duckdb {

class AwsUri {
public:
	AwsUri() = default;
	explicit AwsUri(const std::string &uri) {
		Parse(uri);
	}

	const std::string &GetScheme() const {
		return scheme;
	}
	const std::string &GetAuthority() const {
		return authority;
	}
	uint16_t GetPort() const {
		return port;
	}
	bool IsDefaultPort() const {
		return (scheme == "https" && port == 443) || (scheme != "https" && port == 80);
	}
	bool HasSegments() const {
		return !segments.empty();
	}
	//! The decoded path segments, and whether the path ends in '/'.
	const std::vector<std::string> &Segments() const {
		return segments;
	}
	bool TrailingSlash() const {
		return trailing_slash;
	}

	//! One segment, taken literally (leading/trailing '/' stripped, inner ones kept).
	void AddPathSegment(const std::string &segment_p) {
		auto segment = segment_p;
		auto first = segment.find_first_not_of('/');
		segment.erase(0, first == std::string::npos ? segment.size() : first);
		auto last = segment.find_last_not_of('/');
		segment.erase(last == std::string::npos ? 0 : last + 1);
		segments.push_back(segment);
		trailing_slash = false;
	}
	//! '/'-separated segments; empty ones are dropped, a trailing '/' is remembered.
	void AddPathSegments(const std::string &path) {
		size_t start = 0;
		while (start <= path.size()) {
			auto slash = path.find('/', start);
			auto part = path.substr(start, slash == std::string::npos ? std::string::npos : slash - start);
			if (!part.empty()) {
				segments.push_back(part);
			}
			if (slash == std::string::npos) {
				break;
			}
			start = slash + 1;
		}
		trailing_slash = !path.empty() && path.back() == '/';
	}
	void SetPath(const std::string &path) {
		segments.clear();
		AddPathSegments(path);
	}

	//! "?k=v&..." or "".
	const std::string &GetQueryString() const {
		return query;
	}
	void SetQueryString(const std::string &value) {
		query.clear();
		if (value.empty()) {
			return;
		}
		query = value[0] == '?' ? value : "?" + value;
	}
	void AddQueryStringParameter(const std::string &key, const std::string &value) {
		query += query.empty() ? "?" : "&";
		query += StrictEncode(key) + "=" + StrictEncode(value);
	}

	//! The path as sent: legacy RFC 3986 encoding of each segment.
	std::string GetURLEncodedPathRFC3986() const {
		std::string out;
		for (auto &segment : segments) {
			out += "/" + LegacyEncode(segment);
		}
		if (segments.empty() || trailing_slash) {
			out += "/";
		}
		return out;
	}
	//! The decoded path ("/" when there are no segments).
	std::string GetPath() const {
		std::string out;
		for (auto &segment : segments) {
			out += "/" + segment;
		}
		if (segments.empty() || trailing_slash) {
			out += "/";
		}
		return out;
	}
	std::string GetURIString(bool include_query = true) const {
		std::string out = scheme + "://" + authority;
		if (!IsDefaultPort()) {
			out += ":" + std::to_string(port);
		}
		if (!segments.empty()) {
			out += GetURLEncodedPathRFC3986();
		}
		if (include_query) {
			out += query;
		}
		return out;
	}

	//! Everything but A-Z a-z 0-9 - _ . ~ percent-encoded, upper-case hex.
	static std::string StrictEncode(const std::string &value) {
		return Encode(value, false);
	}

private:
	static std::string LegacyEncode(const std::string &value) {
		return Encode(value, true);
	}
	static std::string Encode(const std::string &value, bool legacy_path) {
		static const char *hex = "0123456789ABCDEF";
		std::string out;
		for (unsigned char c : value) {
			bool keep = std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~';
			if (legacy_path && (c == '$' || c == '&' || c == ',' || c == ':' || c == '=' || c == '@')) {
				keep = true;
			}
			if (keep && c < 0x80) {
				out.push_back(char(c));
			} else {
				out.push_back('%');
				out.push_back(hex[c >> 4]);
				out.push_back(hex[c & 0xf]);
			}
		}
		return out;
	}

	void Parse(const std::string &uri_p) {
		// No AWS URL carries a fragment; one in an endpoint override must not end up signed and
		// sent inside the query string (aws-sdk-cpp kept it, another silent oddity).
		auto uri = uri_p;
		auto fragment = uri.find('#');
		if (fragment != std::string::npos) {
			uri.resize(fragment);
		}
		auto separator = uri.find("://");
		size_t authority_start = 0;
		if (separator != std::string::npos) {
			auto s = uri.substr(0, separator);
			for (auto &c : s) {
				c = char(std::tolower(static_cast<unsigned char>(c)));
			}
			scheme = s == "https" ? "https" : "http";
			authority_start = separator + 3;
		} else {
			scheme = "http";
		}
		port = scheme == "https" ? 443 : 80;
		size_t end_of_authority;
		if (authority_start < uri.size() && uri[authority_start] == '[') {
			end_of_authority = uri.find(']', authority_start);
			end_of_authority = end_of_authority == std::string::npos ? uri.size() : end_of_authority + 1;
		} else {
			end_of_authority = uri.find_first_of(":/?", authority_start);
			if (end_of_authority == std::string::npos) {
				end_of_authority = uri.size();
			}
		}
		authority = uri.substr(authority_start, end_of_authority - authority_start);
		if (end_of_authority < uri.size() && uri[end_of_authority] == ':') {
			size_t i = end_of_authority + 1;
			std::string digits;
			while (i < uri.size() && std::isdigit(static_cast<unsigned char>(uri[i]))) {
				digits.push_back(uri[i++]);
			}
			if (!digits.empty()) {
				// Range-checked: aws-sdk-cpp's atoi cast silently wrapped ":70000" to 4464.
				auto value = std::strtoul(digits.c_str(), nullptr, 10);
				if (value == 0 || value > 65535) {
					throw std::invalid_argument("invalid port '" + digits + "' in URI " + uri);
				}
				port = static_cast<uint16_t>(value);
			}
		}
		auto query_start = uri.find('?');
		auto path_end = query_start == std::string::npos ? uri.size() : query_start;
		auto authority_and_path = uri.substr(authority_start, path_end - authority_start);
		auto path_start = authority_and_path.find('/');
		SetPath(path_start == std::string::npos ? std::string("/") : authority_and_path.substr(path_start));
		if (query_start != std::string::npos) {
			query = uri.substr(query_start);
		}
	}

	std::string scheme = "http";
	std::string authority;
	uint16_t port = 80;
	std::vector<std::string> segments;
	bool trailing_slash = false;
	std::string query;
};

} // namespace duckdb
