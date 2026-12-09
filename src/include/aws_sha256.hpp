#pragma once

// Portable SHA-256 (FIPS 180-4) and HMAC-SHA256 (RFC 2104). Self-contained so the signer
// links no crypto library: the same code builds natively, under wasm, and in the standalone
// conformance runner. SigV4 needs nothing else from a crypto library.

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace aws_sigv4 {

using Sha256Digest = std::array<uint8_t, 32>;

class Sha256 {
public:
	Sha256();
	void Update(const void *data, size_t len);
	void Update(const std::string &data) {
		Update(data.data(), data.size());
	}
	Sha256Digest Finish();

	//! Test seam: true forces the portable rounds even where SHA instructions exist, so the
	//! two implementations can be compared in one process. Not for production use.
	static bool &PortableOnly();

private:
	void Transform(const uint8_t *block);
	void TransformBlocks(const uint8_t *data, size_t blocks);
	uint32_t state[8];
	uint64_t bit_count;
	uint8_t buffer[64];
	size_t buffer_len;
};

Sha256Digest Sha256Of(const std::string &data);
Sha256Digest HmacSha256(const std::string &key, const std::string &message);
std::string ToHex(const uint8_t *data, size_t len);
inline std::string ToHex(const Sha256Digest &digest) {
	return ToHex(digest.data(), digest.size());
}
inline std::string DigestToString(const Sha256Digest &digest) {
	return std::string(reinterpret_cast<const char *>(digest.data()), digest.size());
}

} // namespace aws_sigv4
