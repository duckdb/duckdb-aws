#pragma once

//===--------------------------------------------------------------------===//
// AWS Signature Version 4: header signing and query-string presigning.
//
// Part of the aws_sdk_models library (it signs its own requests). No I/O, no DuckDB or
// aws-sdk-cpp types; the
// signing time is an input so results are reproducible. Conformance oracles:
//   - botocore tests/unit/auth/aws4_testsuite (vendored under test/aws_sigv4/aws4_testsuite),
//     run by test/aws_sigv4/aws_sigv4_tests.cpp without a DuckDB build (make test-native-suites);
//   - botocore's signer on every request shape the extension sends, compared byte-for-byte
//     by scripts/aws_sdk_call_conformance/run_sigv4_parity.py (make conformance-sigv4).
//
// SigV4a (ECDSA P-256) is not implemented; see the report for why it is not worth it yet.
//===--------------------------------------------------------------------===//

#include <cstdint>
#include <functional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace aws_sigv4 {

//! The credential material SigV4 needs. (The removal branch keeps this in its shared
//! component interfaces; here the signer is self-contained inside the library.)
struct Credentials {
	std::string access_key_id;
	std::string secret_access_key;
	std::string session_token;

	bool Empty() const {
		return access_key_id.empty() || secret_access_key.empty();
	}
};

//! How the canonical URI is derived from the path as sent.
enum class PathEncoding {
	//! Every service but S3: the already-encoded wire path is URI-encoded again ("double
	//! encoding"), after RFC 3986 dot-segment removal and empty-segment collapsing.
	DOUBLE,
	//! S3: the canonical path is the single URI encoding of the decoded path, unnormalized.
	SINGLE
};

enum class PayloadMode {
	//! Hex SHA-256 of the body (the empty-body hash when there is none).
	HASH_BODY,
	//! The literal UNSIGNED-PAYLOAD (S3 over TLS, and every S3 presigned URL).
	UNSIGNED,
	//! The literal STREAMING-UNSIGNED-PAYLOAD-TRAILER (aws-chunked upload with a trailing
	//! checksum; the body is not hashed).
	STREAMING_UNSIGNED_TRAILER,
	//! A hash the caller already computed (`precomputed_payload_hash`).
	PRECOMPUTED
};

struct QueryParam {
	QueryParam() = default;
	QueryParam(std::string key_p, std::string value_p, bool bare_p = false)
	    : key(std::move(key_p)), value(std::move(value_p)), bare(bare_p) {
	}
	//! Decoded (not percent-encoded) key and value.
	std::string key;
	std::string value;
	//! Sent without '=' ("?tagging"). Canonicalized as "key=" either way.
	bool bare = false;
};

struct SigV4Request {
	std::string method;
	//! The path as it goes on the wire, percent-encoded, starting with '/'.
	std::string path;
	std::vector<QueryParam> query;
	//! Must include `host`. Repeated names are joined with ',' in order, as SigV4 specifies.
	std::vector<std::pair<std::string, std::string>> headers;
	std::string body;
	//! When set, the body to hash instead of `body`, borrowed (a large payload is not copied
	//! into the request just to be signed). Must outlive the SignRequest call.
	const std::string *body_ref = nullptr;

	const std::string &Body() const {
		return body_ref ? *body_ref : body;
	}
};

struct SigV4Config {
	std::string service;
	std::string region;
	//! ISO 8601 basic UTC timestamp, YYYYMMDD'T'HHMMSS'Z' (see AmzDate()).
	std::string amz_date;
	PathEncoding path_encoding = PathEncoding::DOUBLE;
	PayloadMode payload = PayloadMode::HASH_BODY;
	std::string precomputed_payload_hash;
	//! Add x-amz-content-sha256 (S3 requires it; aws-sdk-cpp adds it for every service).
	bool add_content_sha256_header = true;
	//! Sign X-Amz-Security-Token (true: the token is part of the canonical request, what
	//! every current AWS SDK does). False appends it after signing - the legacy
	//! "post-sts-header-after" variant some old services required.
	bool sign_security_token = true;
	//! Lower-case header names that are never signed.
	std::set<std::string> unsigned_headers = {"user-agent", "x-amzn-trace-id", "transfer-encoding", "expect"};
};

struct SigV4Result {
	std::string canonical_request;
	std::string string_to_sign;
	std::string signature;
	//! Header signing: the Authorization header value. Empty for presign.
	std::string authorization;
	std::string signed_headers;
	//! The query string to send, without '?': canonical order, as aws-sdk-cpp sends it
	//! (presign: including the X-Amz-* parameters and the trailing X-Amz-Signature).
	std::string wire_query;
	//! Every header of the request as it must be sent: the input headers plus the ones
	//! signing adds (x-amz-date, x-amz-content-sha256, x-amz-security-token, authorization),
	//! names lower-cased, sorted by name.
	std::vector<std::pair<std::string, std::string>> headers;
	//! False when the credentials were empty: nothing was signed (anonymous request).
	bool signed_request = false;
};

//! Sign with an Authorization header.
SigV4Result SignRequest(const SigV4Request &request, const Credentials &credentials, const SigV4Config &config);

//! Presign: signature and credentials go into the query string, valid for `expires_seconds`.
//! `config.payload` is honoured as given; S3 presigned URLs use UNSIGNED (see
//! PresignPayloadFor()), everything else the empty-body hash.
SigV4Result PresignRequest(const SigV4Request &request, const Credentials &credentials, const SigV4Config &config,
                           int64_t expires_seconds);

//! The payload mode a presigned URL of `service` uses: UNSIGNED for s3 / s3-object-lambda,
//! the empty-body hash otherwise (what the SigV4 specification and RDS/Redshift expect).
PayloadMode PresignPayloadFor(const std::string &service);

//! YYYYMMDD'T'HHMMSS'Z' for a Unix time in seconds.
std::string AmzDate(int64_t epoch_seconds);

//! SigV4 URI encoding: everything but A-Z a-z 0-9 - _ . ~ as upper-case %XX; '/' kept when
//! `keep_slash`.
std::string UriEncode(const std::string &value, bool keep_slash);

//! Percent-decoding of a path segment or query component ('+' is NOT a space here).
std::string UriDecode(const std::string &value);

//! The derived signing key (kSigning) - exposed for tests and for callers that cache it.
std::string DeriveSigningKey(const std::string &secret_access_key, const std::string &date, const std::string &region,
                             const std::string &service);

} // namespace aws_sigv4

namespace duckdb {
//! The credentials seam of the library: the caller supplies a callable producing the
//! material to sign with (an SDK provider wrapped by the extension, a static key, ...).
//! The library never resolves credentials itself.
using AwsCredentialsSource = std::function<aws_sigv4::Credentials()>;
} // namespace duckdb
