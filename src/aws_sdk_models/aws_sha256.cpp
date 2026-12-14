#include "aws_sha256.hpp"

#include <cstring>

// The ARMv8 SHA-256 instructions, selected at runtime: a 100 MB payload hash is ~0.54 s of CPU
// in the portable code and ~0.06 s with them. Only aarch64 Linux/macOS with clang or gcc;
// every other target (x86, wasm, MSVC) uses the portable rounds.
#if defined(__aarch64__) && !defined(_MSC_VER) && (defined(__linux__) || defined(__APPLE__))
#define AWS_SHA256_ARMV8 1
#include <arm_neon.h>
#if defined(__linux__)
#include <sys/auxv.h>
#ifndef HWCAP_SHA2
#define HWCAP_SHA2 (1 << 6)
#endif
#endif
#if defined(__clang__)
#define AWS_SHA256_ARMV8_TARGET __attribute__((target("sha2")))
#else
#define AWS_SHA256_ARMV8_TARGET __attribute__((target("+sha2")))
#endif
#endif

namespace aws_sigv4 {

namespace {

const uint32_t K[64] = {0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
                        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
                        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
                        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
                        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
                        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
                        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
                        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

inline uint32_t Rotr(uint32_t x, uint32_t n) {
	return (x >> n) | (x << (32 - n));
}

#ifdef AWS_SHA256_ARMV8
bool CpuHasSha2() {
#if defined(__APPLE__)
	return true; // every Apple arm64 core implements FEAT_SHA256
#else
	static const bool has_sha2 = (getauxval(AT_HWCAP) & HWCAP_SHA2) != 0;
	return has_sha2;
#endif
}

//! `blocks` 64-byte blocks through the ARMv8 SHA256H/H2/SU0/SU1 instructions. The four
//! message vectors rotate: group g consumes msg[g % 4] and, while the schedule still needs
//! words (g < 12), replaces it with W[4g+16 .. 4g+19].
AWS_SHA256_ARMV8_TARGET void TransformBlocksArmv8(uint32_t state[8], const uint8_t *data, size_t blocks) {
	uint32x4_t abcd = vld1q_u32(&state[0]);
	uint32x4_t efgh = vld1q_u32(&state[4]);
	while (blocks-- > 0) {
		const uint32x4_t abcd_saved = abcd;
		const uint32x4_t efgh_saved = efgh;
		uint32x4_t msg[4];
		for (int i = 0; i < 4; i++) {
			msg[i] = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(data + 16 * i)));
		}
#if defined(__clang__)
#pragma unroll
#else
#pragma GCC unroll 16
#endif
		for (int g = 0; g < 16; g++) {
			const uint32x4_t wk = vaddq_u32(msg[g % 4], vld1q_u32(&K[4 * g]));
			if (g < 12) {
				msg[g % 4] =
				    vsha256su1q_u32(vsha256su0q_u32(msg[g % 4], msg[(g + 1) % 4]), msg[(g + 2) % 4], msg[(g + 3) % 4]);
			}
			const uint32x4_t abcd_round = abcd;
			abcd = vsha256hq_u32(abcd, efgh, wk);
			efgh = vsha256h2q_u32(efgh, abcd_round, wk);
		}
		abcd = vaddq_u32(abcd, abcd_saved);
		efgh = vaddq_u32(efgh, efgh_saved);
		data += 64;
	}
	vst1q_u32(&state[0], abcd);
	vst1q_u32(&state[4], efgh);
}
#endif

} // namespace

Sha256::Sha256() : bit_count(0), buffer_len(0) {
	state[0] = 0x6a09e667;
	state[1] = 0xbb67ae85;
	state[2] = 0x3c6ef372;
	state[3] = 0xa54ff53a;
	state[4] = 0x510e527f;
	state[5] = 0x9b05688c;
	state[6] = 0x1f83d9ab;
	state[7] = 0x5be0cd19;
}

void Sha256::Transform(const uint8_t *block) {
	uint32_t w[64];
	for (int i = 0; i < 16; i++) {
		w[i] = (uint32_t(block[i * 4]) << 24) | (uint32_t(block[i * 4 + 1]) << 16) | (uint32_t(block[i * 4 + 2]) << 8) |
		       uint32_t(block[i * 4 + 3]);
	}
	for (int i = 16; i < 64; i++) {
		uint32_t s0 = Rotr(w[i - 15], 7) ^ Rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
		uint32_t s1 = Rotr(w[i - 2], 17) ^ Rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}
	uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
	uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
	for (int i = 0; i < 64; i++) {
		uint32_t s1 = Rotr(e, 6) ^ Rotr(e, 11) ^ Rotr(e, 25);
		uint32_t ch = (e & f) ^ (~e & g);
		uint32_t t1 = h + s1 + ch + K[i] + w[i];
		uint32_t s0 = Rotr(a, 2) ^ Rotr(a, 13) ^ Rotr(a, 22);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t t2 = s0 + maj;
		h = g;
		g = f;
		f = e;
		e = d + t1;
		d = c;
		c = b;
		b = a;
		a = t1 + t2;
	}
	state[0] += a;
	state[1] += b;
	state[2] += c;
	state[3] += d;
	state[4] += e;
	state[5] += f;
	state[6] += g;
	state[7] += h;
}

void Sha256::TransformBlocks(const uint8_t *data, size_t blocks) {
#ifdef AWS_SHA256_ARMV8
	if (CpuHasSha2() && !PortableOnly()) {
		TransformBlocksArmv8(state, data, blocks);
		return;
	}
#endif
	for (size_t i = 0; i < blocks; i++) {
		Transform(data + 64 * i);
	}
}

bool &Sha256::PortableOnly() {
	static bool portable_only = false;
	return portable_only;
}

void Sha256::Update(const void *data_p, size_t len) {
	auto data = static_cast<const uint8_t *>(data_p);
	bit_count += uint64_t(len) * 8;
	if (buffer_len == 0 && len >= 64) {
		// Whole blocks straight from the input: no staging copy through `buffer`.
		auto blocks = len / 64;
		TransformBlocks(data, blocks);
		data += blocks * 64;
		len -= blocks * 64;
	}
	while (len > 0) {
		size_t take = 64 - buffer_len;
		if (take > len) {
			take = len;
		}
		memcpy(buffer + buffer_len, data, take);
		buffer_len += take;
		data += take;
		len -= take;
		if (buffer_len == 64) {
			Transform(buffer);
			buffer_len = 0;
		}
	}
}

Sha256Digest Sha256::Finish() {
	uint64_t total_bits = bit_count;
	uint8_t pad = 0x80;
	Update(&pad, 1);
	uint8_t zero = 0;
	while (buffer_len != 56) {
		Update(&zero, 1);
	}
	uint8_t length_be[8];
	for (int i = 0; i < 8; i++) {
		length_be[i] = uint8_t(total_bits >> (56 - 8 * i));
	}
	Update(length_be, 8);
	Sha256Digest out;
	for (int i = 0; i < 8; i++) {
		out[i * 4] = uint8_t(state[i] >> 24);
		out[i * 4 + 1] = uint8_t(state[i] >> 16);
		out[i * 4 + 2] = uint8_t(state[i] >> 8);
		out[i * 4 + 3] = uint8_t(state[i]);
	}
	return out;
}

Sha256Digest Sha256Of(const std::string &data) {
	Sha256 hasher;
	hasher.Update(data);
	return hasher.Finish();
}

Sha256Digest HmacSha256(const std::string &key_p, const std::string &message) {
	std::string key = key_p;
	if (key.size() > 64) {
		key = DigestToString(Sha256Of(key));
	}
	key.resize(64, '\0');
	std::string inner_pad(64, '\0'), outer_pad(64, '\0');
	for (size_t i = 0; i < 64; i++) {
		inner_pad[i] = char(uint8_t(key[i]) ^ 0x36);
		outer_pad[i] = char(uint8_t(key[i]) ^ 0x5c);
	}
	Sha256 inner;
	inner.Update(inner_pad);
	inner.Update(message);
	auto inner_digest = inner.Finish();
	Sha256 outer;
	outer.Update(outer_pad);
	outer.Update(inner_digest.data(), inner_digest.size());
	return outer.Finish();
}

std::string ToHex(const uint8_t *data, size_t len) {
	static const char *digits = "0123456789abcdef";
	std::string out;
	out.reserve(len * 2);
	for (size_t i = 0; i < len; i++) {
		out.push_back(digits[data[i] >> 4]);
		out.push_back(digits[data[i] & 0xf]);
	}
	return out;
}

} // namespace aws_sigv4
