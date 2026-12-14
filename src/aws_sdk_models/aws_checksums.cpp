#include "aws_checksums.hpp"

#include "aws_crc.hpp"
#include "aws_sha256.hpp"

#include "duckdb/common/crypto/md5.hpp"

#include <cstdint>
#include <vector>

#include <zlib.h>

namespace duckdb {
namespace aws_checksums {

namespace {

inline uint32_t Rotl(uint32_t x, uint32_t n) {
	return (x << n) | (x >> (32 - n));
}

std::string BigEndian4(uint32_t v) {
	std::string out(4, '\0');
	out[0] = static_cast<char>((v >> 24) & 0xff);
	out[1] = static_cast<char>((v >> 16) & 0xff);
	out[2] = static_cast<char>((v >> 8) & 0xff);
	out[3] = static_cast<char>(v & 0xff);
	return out;
}

} // namespace

std::string Crc32(const std::string &data) {
	// crc32_z takes a size_t length; plain crc32's uInt would silently truncate a >4 GiB
	// body (S3 parts are modeled to 5 GiB) and yield a wrong checksum with no error.
	auto value =
	    static_cast<uint32_t>(::crc32_z(0L, reinterpret_cast<const unsigned char *>(data.data()), data.size()));
	return BigEndian4(value);
}

std::string Crc32c(const std::string &data) {
	return BigEndian4(aws_crc::Crc32c(0, data.data(), data.size()));
}

// SHA-1 (FIPS 180-4); the SSO-cache-naming implementation of the SDK-confinement line,
// returning the raw 20-byte digest.
std::string Sha1(const std::string &data) {
	uint32_t h[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
	std::string msg = data;
	uint64_t bit_len = uint64_t(data.size()) * 8;
	msg.push_back(char(0x80));
	while (msg.size() % 64 != 56) {
		msg.push_back('\0');
	}
	for (int i = 7; i >= 0; i--) {
		msg.push_back(char((bit_len >> (i * 8)) & 0xff));
	}
	for (size_t chunk = 0; chunk < msg.size(); chunk += 64) {
		uint32_t w[80];
		for (int i = 0; i < 16; i++) {
			auto p = reinterpret_cast<const unsigned char *>(msg.data() + chunk + i * 4);
			w[i] = (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
		}
		for (int i = 16; i < 80; i++) {
			w[i] = Rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
		}
		uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
		for (int i = 0; i < 80; i++) {
			uint32_t f, k;
			if (i < 20) {
				f = (b & c) | ((~b) & d);
				k = 0x5A827999;
			} else if (i < 40) {
				f = b ^ c ^ d;
				k = 0x6ED9EBA1;
			} else if (i < 60) {
				f = (b & c) | (b & d) | (c & d);
				k = 0x8F1BBCDC;
			} else {
				f = b ^ c ^ d;
				k = 0xCA62C1D6;
			}
			uint32_t temp = Rotl(a, 5) + f + e + k + w[i];
			e = d;
			d = c;
			c = Rotl(b, 30);
			b = a;
			a = temp;
		}
		h[0] += a;
		h[1] += b;
		h[2] += c;
		h[3] += d;
		h[4] += e;
	}
	std::string out(20, '\0');
	for (int i = 0; i < 5; i++) {
		out[i * 4] = static_cast<char>((h[i] >> 24) & 0xff);
		out[i * 4 + 1] = static_cast<char>((h[i] >> 16) & 0xff);
		out[i * 4 + 2] = static_cast<char>((h[i] >> 8) & 0xff);
		out[i * 4 + 3] = static_cast<char>(h[i] & 0xff);
	}
	return out;
}

std::string Md5(const std::string &data) {
	MD5Context context;
	context.Add(data);
	std::string out(MD5Context::MD5_HASH_LENGTH_BINARY, '\0');
	context.Finish(data_ptr_cast(&out[0]));
	return out;
}

std::string Sha256(const std::string &data) {
	auto digest = aws_sigv4::Sha256Of(data);
	return std::string(reinterpret_cast<const char *>(digest.data()), digest.size());
}

std::string Sha256TreeHash(const std::string &body) {
	// SHA256 of each 1 MiB chunk (an empty body is one empty chunk), then pairwise combine.
	// Chunks hash in place through the streaming Update - a substr per chunk would copy the
	// whole body once over.
	static constexpr size_t CHUNK = 1024 * 1024;
	auto chunk_digest = [](const char *data, size_t size) {
		aws_sigv4::Sha256 hasher;
		hasher.Update(data, size);
		auto digest = hasher.Finish();
		return std::string(reinterpret_cast<const char *>(digest.data()), digest.size());
	};
	std::vector<std::string> level;
	size_t offset = 0;
	do {
		auto size = body.size() - offset < CHUNK ? body.size() - offset : CHUNK;
		level.push_back(chunk_digest(body.data() + offset, size));
		offset += size;
	} while (offset < body.size());
	while (level.size() > 1) {
		std::vector<std::string> next;
		for (size_t i = 0; i < level.size(); i += 2) {
			if (i + 1 < level.size()) {
				next.push_back(Sha256(level[i] + level[i + 1]));
			} else {
				next.push_back(level[i]);
			}
		}
		level = std::move(next);
	}
	return level[0];
}

} // namespace aws_checksums
} // namespace duckdb
