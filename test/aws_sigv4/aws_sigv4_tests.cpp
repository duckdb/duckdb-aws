// Standalone conformance runner for component b (aws secret provider): builds and runs with
// no DuckDB and no aws-sdk-cpp. Usage: aws_sigv4_tests <path to test/aws_sigv4>
//
// Suites:
//   sha256      FIPS 180-4 / RFC 4231 known-answer vectors for the portable SHA-256/HMAC.
//   aws4        botocore tests/unit/auth/aws4_testsuite (vendored; botocore commit
//               68dc87f17df7e9645bd73eb81db04c4b956ec865), the AWS SigV4 test suite: the
//               canonical request, string to sign and Authorization header must all match.
//   s3-doc      The worked examples of the S3 SigV4 documentation ("Signature Calculations for
//               the Authorization Header" and "Query String Authentication"): single path
//               encoding, x-amz-content-sha256, a bare subresource key, a presigned URL.

#include "aws_sha256.hpp"
#include "aws_sigv4.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

using namespace aws_sigv4;

namespace {

int failures = 0;
int passes = 0;

void Check(const std::string &name, const std::string &expected, const std::string &actual) {
	if (expected == actual) {
		passes++;
		return;
	}
	failures++;
	std::cout << "FAIL " << name << "\n--- expected\n" << expected << "\n--- actual\n" << actual << "\n";
}

bool ReadAll(const std::string &path, std::string &out) {
	std::ifstream in(path, std::ios::binary);
	if (!in) {
		return false;
	}
	std::stringstream ss;
	ss << in.rdbuf();
	out = ss.str();
	// The vectors are LF files; a checkout with autocrlf must not change what is signed
	std::string lf;
	lf.reserve(out.size());
	for (size_t i = 0; i < out.size(); i++) {
		if (out[i] == '\r' && i + 1 < out.size() && out[i + 1] == '\n') {
			continue;
		}
		lf.push_back(out[i]);
	}
	out = std::move(lf);
	return true;
}

void Sha256Suite() {
	Check("sha256-empty", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", ToHex(Sha256Of("")));
	Check("sha256-abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", ToHex(Sha256Of("abc")));
	Check("sha256-448", "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
	      ToHex(Sha256Of("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")));
	Check("sha256-million-a", "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
	      ToHex(Sha256Of(std::string(1000000, 'a'))));
	// RFC 4231 test cases 2 and 6 (key longer than the block size)
	Check("hmac-rfc4231-2", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
	      ToHex(HmacSha256("Jefe", "what do ya want for nothing?")));
	Check("hmac-rfc4231-6", "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
	      ToHex(HmacSha256(std::string(131, '\xaa'), "Test Using Larger Than Block-Size Key - Hash Key First")));
}

//! Parses an aws4_testsuite .req file into a request (X-Amz-Date and X-Amz-Security-Token
//! headers are lifted out: the signer adds them itself).
bool ParseReq(const std::string &text, SigV4Request &request, std::string &session_token) {
	std::vector<std::string> lines;
	size_t start = 0;
	while (true) {
		auto nl = text.find('\n', start);
		lines.push_back(text.substr(start, nl == std::string::npos ? std::string::npos : nl - start));
		if (nl == std::string::npos) {
			break;
		}
		start = nl + 1;
	}
	if (lines.empty()) {
		return false;
	}
	auto &request_line = lines[0];
	auto first_space = request_line.find(' ');
	auto http_pos = request_line.rfind(" HTTP/");
	if (first_space == std::string::npos || http_pos == std::string::npos) {
		return false;
	}
	request.method = request_line.substr(0, first_space);
	auto target = request_line.substr(first_space + 1, http_pos - first_space - 1);
	auto qpos = target.find('?');
	request.path = target.substr(0, qpos);
	if (qpos != std::string::npos) {
		auto query = target.substr(qpos + 1);
		size_t qs = 0;
		while (qs <= query.size()) {
			auto amp = query.find('&', qs);
			auto part = query.substr(qs, amp == std::string::npos ? std::string::npos : amp - qs);
			if (!part.empty()) {
				auto eq = part.find('=');
				QueryParam param;
				param.key = UriDecode(part.substr(0, eq));
				param.value = eq == std::string::npos ? "" : UriDecode(part.substr(eq + 1));
				param.bare = eq == std::string::npos;
				request.query.push_back(param);
			}
			if (amp == std::string::npos) {
				break;
			}
			qs = amp + 1;
		}
	}
	size_t i = 1;
	std::vector<std::pair<std::string, std::string>> headers;
	for (; i < lines.size(); i++) {
		auto &line = lines[i];
		if (line.empty()) {
			i++;
			break;
		}
		if ((line[0] == ' ' || line[0] == '\t') && !headers.empty()) {
			headers.back().second += "\n" + line;
			continue;
		}
		auto colon = line.find(':');
		headers.emplace_back(line.substr(0, colon), line.substr(colon + 1));
	}
	for (auto &h : headers) {
		std::string lower;
		for (char c : h.first) {
			lower.push_back(char(tolower(static_cast<unsigned char>(c))));
		}
		if (lower == "x-amz-date") {
			continue;
		}
		if (lower == "x-amz-security-token") {
			session_token = h.second;
			continue;
		}
		request.headers.push_back(h);
	}
	for (; i < lines.size(); i++) {
		request.body += lines[i];
		if (i + 1 < lines.size()) {
			request.body += "\n";
		}
	}
	return true;
}

void ListCases(const std::string &dir, const std::string &prefix, std::vector<std::string> &out) {
	std::error_code ec;
	std::vector<std::string> names;
	for (auto &entry : std::filesystem::directory_iterator(dir, ec)) {
		names.push_back(entry.path().filename().string());
	}
	std::sort(names.begin(), names.end());
	for (auto &name : names) {
		std::string path = dir + "/" + name;
		std::string probe;
		if (ReadAll(path + "/" + name + ".req", probe)) {
			out.push_back(prefix + name);
		} else if (std::filesystem::is_directory(path, ec)) {
			ListCases(path, prefix + name + "/", out);
		}
	}
}

void Aws4Suite(const std::string &root) {
	std::vector<std::string> cases;
	ListCases(root, "", cases);
	if (cases.empty()) {
		failures++;
		std::cout << "FAIL aws4: no test cases found under " << root << "\n";
		return;
	}
	int ran = 0;
	for (auto &name : cases) {
		auto leaf = name.substr(name.rfind('/') == std::string::npos ? 0 : name.rfind('/') + 1);
		auto base = root + "/" + name + "/" + leaf;
		std::string req_text, creq, sts, authz;
		if (!ReadAll(base + ".req", req_text) || !ReadAll(base + ".creq", creq) || !ReadAll(base + ".sts", sts) ||
		    !ReadAll(base + ".authz", authz)) {
			failures++;
			std::cout << "FAIL aws4/" << name << ": missing vector file\n";
			continue;
		}
		SigV4Request request;
		std::string token;
		if (!ParseReq(req_text, request, token)) {
			failures++;
			std::cout << "FAIL aws4/" << name << ": unparseable request\n";
			continue;
		}
		if (leaf == "get-vanilla-with-session-token") {
			// botocore's harness supplies this token out of band (the .req carries none).
			token = "6e86291e8372ff2a2260956d9b8aae1d763fbf315fa00fa31553b73ebf194267";
		}
		Credentials creds;
		creds.access_key_id = "AKIDEXAMPLE";
		creds.secret_access_key = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
		creds.session_token = token;
		SigV4Config config;
		config.service = "service";
		config.region = "us-east-1";
		config.amz_date = "20150830T123600Z";
		config.add_content_sha256_header = false;
		auto result = SignRequest(request, creds, config);
		Check("aws4/" + name + " creq", creq, result.canonical_request);
		Check("aws4/" + name + " sts", sts, result.string_to_sign);
		Check("aws4/" + name + " authz", authz, result.authorization);
		ran++;
	}
	std::cout << "aws4: " << ran << " vectors\n";
}

void S3DocSuite() {
	Credentials creds;
	creds.access_key_id = "AKIAIOSFODNN7EXAMPLE";
	creds.secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
	SigV4Config config;
	config.service = "s3";
	config.region = "us-east-1";
	config.amz_date = "20130524T000000Z";
	config.path_encoding = PathEncoding::SINGLE;
	auto sig = [&](const SigV4Request &r, const SigV4Config &c) {
		return SignRequest(r, creds, c).signature;
	};
	{
		SigV4Request r;
		r.method = "GET";
		r.path = "/test.txt";
		r.headers = {{"Host", "examplebucket.s3.amazonaws.com"}, {"Range", "bytes=0-9"}};
		Check("s3-doc GET object", "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41", sig(r, config));
	}
	{
		SigV4Request r;
		r.method = "PUT";
		r.path = "/test$file.text";
		r.headers = {{"Host", "examplebucket.s3.amazonaws.com"},
		             {"Date", "Fri, 24 May 2013 00:00:00 GMT"},
		             {"x-amz-storage-class", "REDUCED_REDUNDANCY"}};
		r.body = "Welcome to Amazon S3.";
		Check("s3-doc PUT object", "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd", sig(r, config));
	}
	{
		SigV4Request r;
		r.method = "GET";
		r.path = "/";
		r.query = {{"lifecycle", "", true}};
		r.headers = {{"Host", "examplebucket.s3.amazonaws.com"}};
		Check("s3-doc GET ?lifecycle", "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543",
		      sig(r, config));
	}
	{
		SigV4Request r;
		r.method = "GET";
		r.path = "/";
		r.query = {{"max-keys", "2", false}, {"prefix", "J", false}};
		r.headers = {{"Host", "examplebucket.s3.amazonaws.com"}};
		Check("s3-doc GET list", "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7", sig(r, config));
	}
	{
		SigV4Request r;
		r.method = "GET";
		r.path = "/test.txt";
		r.headers = {{"Host", "examplebucket.s3.amazonaws.com"}};
		auto presign_config = config;
		presign_config.payload = PresignPayloadFor("s3");
		auto result = PresignRequest(r, creds, presign_config, 86400);
		Check("s3-doc presign signature", "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404",
		      result.signature);
		Check("s3-doc presign query",
		      "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%"
		      "2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-"
		      "Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404",
		      result.wire_query);
	}
	Check("amz-date", "20130524T000000Z", AmzDate(1369353600));
	Check("amz-date-leap", "20240229T235959Z", AmzDate(1709251199));
}

} // namespace

int main(int argc, char **argv) {
	std::string root = argc > 1 ? argv[1] : "test/aws_sigv4";
	Sha256Suite();
	Aws4Suite(root + "/aws4_testsuite");
	S3DocSuite();
	std::cout << passes << " passed, " << failures << " failed\n";
	return failures == 0 ? 0 : 1;
}
