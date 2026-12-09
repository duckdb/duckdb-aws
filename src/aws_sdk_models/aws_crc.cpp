#include "aws_crc.hpp"

// Portable fast CRC32C / CRC-64-NVMe. Design notes, since every choice here was
// measured on the way in (scripts/aws_crc_bench.sh regenerates the numbers):
//
//  - A CRC is a serial recurrence: each step needs the previous register, so the
//    autovectorizer cannot vectorize the table form at all (the 16 lookups are
//    gathers, and the register carries a loop dependency). What a compiler CAN
//    exploit is instruction-level parallelism: slicing-by-16 makes the 16 table
//    lookups of one iteration independent of each other, and running several
//    streams in one loop gives the out-of-order core several independent
//    dependency chains to overlap.
//  - Slicing-by-16: process 16 message bytes per iteration with 16 independent
//    256-entry tables; table k advances a byte by k+1 zero bytes, so XORing all
//    16 lookups advances the register 16 bytes at once.
//  - Multi-stream: split the buffer into N contiguous blocks, run N slicing
//    recurrences interleaved in ONE loop (independent chains), then merge the
//    partial CRCs with crc_combine. Lane count was chosen by measurement.
//  - crc_combine: appending n zero bytes is linear over GF(2), so it is a
//    matrix power. The matrices for "advance 2^k zero bytes" are precomputed
//    (first use, thread-safe magic static); a combine is popcount(n)
//    matrix-vector products. Because init == xorout == all-ones for both CRCs,
//    combine works directly on finalized values: crc(AB) = M^|B| * crc(A) ^ crc(B).
//
// Everything is plain C++17 - no intrinsics, no feature detection, no includes
// beyond <cstddef>/<cstdint> - so the unit builds for any target, including wasm.

namespace aws_crc {
namespace {

constexpr uint32_t CRC32C_POLY = 0x82F63B78u;              // Castagnoli, reflected
constexpr uint64_t CRC64NVME_POLY = 0x9A6C9329AC4BC9B5ull; // CRC-64/NVMe, reflected

// How many interleaved streams the public entry points use, and from what size
// on. Measured on this aarch64 box (gcc 11 and clang 23, -O3, 100 MB, best of
// 15): CRC32C 2 streams 26.9-30.9 ms, 3 streams 28.1-31.3 ms; CRC64 3 streams
// 28.7-31.8 ms, 2 streams 29.4-32.0 ms - so 2 for the 32-bit register, 3 for
// the 64-bit one. 4 streams loses for both. The combine overhead amortizes
// well before 1 KiB.
constexpr int MULTI_LANES_32 = 2;
constexpr int MULTI_LANES_64 = 3;
constexpr size_t MULTI_THRESHOLD = 1024;

//===--------------------------------------------------------------------===//
// Slicing tables, generated at compile time
//===--------------------------------------------------------------------===//

struct Tables32 {
	uint32_t t[16][256];
};

constexpr Tables32 MakeTables32() {
	Tables32 T {};
	for (uint32_t i = 0; i < 256; i++) {
		uint32_t c = i;
		for (int b = 0; b < 8; b++) {
			c = (c >> 1) ^ ((c & 1) ? CRC32C_POLY : 0);
		}
		T.t[0][i] = c;
	}
	for (int k = 1; k < 16; k++) {
		for (int i = 0; i < 256; i++) {
			T.t[k][i] = (T.t[k - 1][i] >> 8) ^ T.t[0][T.t[k - 1][i] & 0xFF];
		}
	}
	return T;
}

struct Tables64 {
	uint64_t t[16][256];
};

constexpr Tables64 MakeTables64() {
	Tables64 T {};
	for (uint32_t i = 0; i < 256; i++) {
		uint64_t c = i;
		for (int b = 0; b < 8; b++) {
			c = (c >> 1) ^ ((c & 1) ? CRC64NVME_POLY : 0);
		}
		T.t[0][i] = c;
	}
	for (int k = 1; k < 16; k++) {
		for (int i = 0; i < 256; i++) {
			T.t[k][i] = (T.t[k - 1][i] >> 8) ^ T.t[0][T.t[k - 1][i] & 0xFF];
		}
	}
	return T;
}

constexpr Tables32 T32 = MakeTables32();
constexpr Tables64 T64 = MakeTables64();

//! Little-endian 64-bit load, written as shifts so it is endian-correct
//! everywhere; gcc and clang fold it to one load on little-endian targets.
inline uint64_t Load64LE(const unsigned char *p) {
	return uint64_t(p[0]) | (uint64_t(p[1]) << 8) | (uint64_t(p[2]) << 16) | (uint64_t(p[3]) << 24) |
	       (uint64_t(p[4]) << 32) | (uint64_t(p[5]) << 40) | (uint64_t(p[6]) << 48) | (uint64_t(p[7]) << 56);
}

//===--------------------------------------------------------------------===//
// Register-domain kernels (register = value ^ all-ones at the boundaries)
//===--------------------------------------------------------------------===//

inline uint32_t Step16Reg32(uint32_t r, const unsigned char *p) {
	uint64_t a = Load64LE(p) ^ r;
	uint64_t b = Load64LE(p + 8);
	return T32.t[15][a & 0xFF] ^ T32.t[14][(a >> 8) & 0xFF] ^ T32.t[13][(a >> 16) & 0xFF] ^
	       T32.t[12][(a >> 24) & 0xFF] ^ T32.t[11][(a >> 32) & 0xFF] ^ T32.t[10][(a >> 40) & 0xFF] ^
	       T32.t[9][(a >> 48) & 0xFF] ^ T32.t[8][a >> 56] ^ T32.t[7][b & 0xFF] ^ T32.t[6][(b >> 8) & 0xFF] ^
	       T32.t[5][(b >> 16) & 0xFF] ^ T32.t[4][(b >> 24) & 0xFF] ^ T32.t[3][(b >> 32) & 0xFF] ^
	       T32.t[2][(b >> 40) & 0xFF] ^ T32.t[1][(b >> 48) & 0xFF] ^ T32.t[0][b >> 56];
}

inline uint64_t Step16Reg64(uint64_t r, const unsigned char *p) {
	uint64_t a = Load64LE(p) ^ r;
	uint64_t b = Load64LE(p + 8);
	return T64.t[15][a & 0xFF] ^ T64.t[14][(a >> 8) & 0xFF] ^ T64.t[13][(a >> 16) & 0xFF] ^
	       T64.t[12][(a >> 24) & 0xFF] ^ T64.t[11][(a >> 32) & 0xFF] ^ T64.t[10][(a >> 40) & 0xFF] ^
	       T64.t[9][(a >> 48) & 0xFF] ^ T64.t[8][a >> 56] ^ T64.t[7][b & 0xFF] ^ T64.t[6][(b >> 8) & 0xFF] ^
	       T64.t[5][(b >> 16) & 0xFF] ^ T64.t[4][(b >> 24) & 0xFF] ^ T64.t[3][(b >> 32) & 0xFF] ^
	       T64.t[2][(b >> 40) & 0xFF] ^ T64.t[1][(b >> 48) & 0xFF] ^ T64.t[0][b >> 56];
}

uint32_t SlicedReg32(uint32_t r, const unsigned char *p, size_t len) {
	while (len >= 16) {
		r = Step16Reg32(r, p);
		p += 16;
		len -= 16;
	}
	while (len--) {
		r = T32.t[0][(r ^ *p++) & 0xFF] ^ (r >> 8);
	}
	return r;
}

uint64_t SlicedReg64(uint64_t r, const unsigned char *p, size_t len) {
	while (len >= 16) {
		r = Step16Reg64(r, p);
		p += 16;
		len -= 16;
	}
	while (len--) {
		r = T64.t[0][(r ^ *p++) & 0xFF] ^ (r >> 8);
	}
	return r;
}

//===--------------------------------------------------------------------===//
// crc_combine: GF(2) zero-advance matrices, precomputed per 2^k bytes
//===--------------------------------------------------------------------===//

struct Mat32 {
	uint32_t col[32]; // col[j] = operator applied to basis vector 1<<j
};

inline uint32_t Apply(const Mat32 &m, uint32_t v) {
	uint32_t s = 0;
	for (int j = 0; j < 32; j++) {
		s ^= m.col[j] & (0u - ((v >> j) & 1u));
	}
	return s;
}

struct Mat64 {
	uint64_t col[64];
};

inline uint64_t Apply(const Mat64 &m, uint64_t v) {
	uint64_t s = 0;
	for (int j = 0; j < 64; j++) {
		s ^= m.col[j] & (0ull - ((v >> j) & 1ull));
	}
	return s;
}

// 64 matrices cover every bit of a uint64_t byte count: the public Combine
// entry points take any length, so bit 63 must index a real matrix even though
// no real buffer reaches 2^63 bytes (one extra squaring is cheap).
struct ShiftMats32 {
	Mat32 m[64];
	ShiftMats32() {
		// One zero byte on the reflected register: r' = T0[r & 0xFF] ^ (r >> 8).
		for (int j = 0; j < 32; j++) {
			uint32_t e = 1u << j;
			m[0].col[j] = T32.t[0][e & 0xFF] ^ (e >> 8);
		}
		for (int k = 1; k < 64; k++) {
			for (int j = 0; j < 32; j++) {
				m[k].col[j] = Apply(m[k - 1], m[k - 1].col[j]);
			}
		}
	}
};

struct ShiftMats64 {
	Mat64 m[64];
	ShiftMats64() {
		for (int j = 0; j < 64; j++) {
			uint64_t e = 1ull << j;
			m[0].col[j] = T64.t[0][e & 0xFF] ^ (e >> 8);
		}
		for (int k = 1; k < 64; k++) {
			for (int j = 0; j < 64; j++) {
				m[k].col[j] = Apply(m[k - 1], m[k - 1].col[j]);
			}
		}
	}
};

const ShiftMats32 &Shift32() {
	static const ShiftMats32 mats;
	return mats;
}

const ShiftMats64 &Shift64() {
	static const ShiftMats64 mats;
	return mats;
}

//! Advance a (finalized-value or register, it is the same linear operator)
//! CRC32C state over n zero bytes.
uint32_t ZeroAdvance32(uint32_t v, uint64_t n) {
	const ShiftMats32 &S = Shift32();
	for (int k = 0; n; k++, n >>= 1) {
		if (n & 1) {
			v = Apply(S.m[k], v);
		}
	}
	return v;
}

uint64_t ZeroAdvance64(uint64_t v, uint64_t n) {
	const ShiftMats64 &S = Shift64();
	for (int k = 0; n; k++, n >>= 1) {
		if (n & 1) {
			v = Apply(S.m[k], v);
		}
	}
	return v;
}

//===--------------------------------------------------------------------===//
// Multi-stream slicing: LANES independent chains in one loop
//===--------------------------------------------------------------------===//

template <int LANES>
uint32_t MultiReg32(uint32_t r, const unsigned char *p, size_t len) {
	size_t block = (len / (LANES * 16)) * 16; // bytes per stream, 16-aligned
	if (block == 0) {
		return SlicedReg32(r, p, len);
	}
	uint32_t reg[LANES];
	reg[0] = r;
	for (int k = 1; k < LANES; k++) {
		reg[k] = 0xFFFFFFFFu; // a fresh stream: value 0 -> register all-ones
	}
	for (size_t i = 0; i < block; i += 16) {
		for (int k = 0; k < LANES; k++) {
			reg[k] = Step16Reg32(reg[k], p + k * block + i);
		}
	}
	uint32_t v = reg[0] ^ 0xFFFFFFFFu;
	for (int k = 1; k < LANES; k++) {
		v = Crc32cCombine(v, reg[k] ^ 0xFFFFFFFFu, block);
	}
	return SlicedReg32(v ^ 0xFFFFFFFFu, p + LANES * block, len - LANES * block);
}

template <int LANES>
uint64_t MultiReg64(uint64_t r, const unsigned char *p, size_t len) {
	size_t block = (len / (LANES * 16)) * 16;
	if (block == 0) {
		return SlicedReg64(r, p, len);
	}
	uint64_t reg[LANES];
	reg[0] = r;
	for (int k = 1; k < LANES; k++) {
		reg[k] = ~0ull;
	}
	for (size_t i = 0; i < block; i += 16) {
		for (int k = 0; k < LANES; k++) {
			reg[k] = Step16Reg64(reg[k], p + k * block + i);
		}
	}
	uint64_t v = reg[0] ^ ~0ull;
	for (int k = 1; k < LANES; k++) {
		v = Crc64NvmeCombine(v, reg[k] ^ ~0ull, block);
	}
	return SlicedReg64(v ^ ~0ull, p + LANES * block, len - LANES * block);
}

//===--------------------------------------------------------------------===//
// The lane-parallel bit-serial EXPERIMENT (see aws_crc.hpp)
//===--------------------------------------------------------------------===//

// K independent branchless bit-serial recurrences in straight-line form: fixed
// trip counts, no tables, no early exits - the shape loop vectorizers accept.
// Each lane owns a contiguous block; iteration i feeds byte i of every block,
// so the arithmetic (8 shift/mask/xor steps) vectorizes across lanes even
// though the K loads come from K separate streams.

template <int K>
uint32_t BitLanesReg32(uint32_t r, const unsigned char *p, size_t len) {
	size_t block = len / K;
	if (block == 0) {
		return SlicedReg32(r, p, len);
	}
	uint32_t reg[K];
	reg[0] = r;
	for (int k = 1; k < K; k++) {
		reg[k] = 0xFFFFFFFFu;
	}
	for (size_t i = 0; i < block; i++) {
		uint32_t x[K];
		for (int k = 0; k < K; k++) {
			x[k] = reg[k] ^ p[size_t(k) * block + i];
		}
		for (int b = 0; b < 8; b++) {
			for (int k = 0; k < K; k++) {
				x[k] = (x[k] >> 1) ^ ((0u - (x[k] & 1u)) & CRC32C_POLY);
			}
		}
		for (int k = 0; k < K; k++) {
			reg[k] = x[k];
		}
	}
	uint32_t v = reg[0] ^ 0xFFFFFFFFu;
	for (int k = 1; k < K; k++) {
		v = Crc32cCombine(v, reg[k] ^ 0xFFFFFFFFu, block);
	}
	return SlicedReg32(v ^ 0xFFFFFFFFu, p + size_t(K) * block, len - size_t(K) * block);
}

template <int K>
uint64_t BitLanesReg64(uint64_t r, const unsigned char *p, size_t len) {
	size_t block = len / K;
	if (block == 0) {
		return SlicedReg64(r, p, len);
	}
	uint64_t reg[K];
	reg[0] = r;
	for (int k = 1; k < K; k++) {
		reg[k] = ~0ull;
	}
	for (size_t i = 0; i < block; i++) {
		uint64_t x[K];
		for (int k = 0; k < K; k++) {
			x[k] = reg[k] ^ p[size_t(k) * block + i];
		}
		for (int b = 0; b < 8; b++) {
			for (int k = 0; k < K; k++) {
				x[k] = (x[k] >> 1) ^ ((0ull - (x[k] & 1ull)) & CRC64NVME_POLY);
			}
		}
		for (int k = 0; k < K; k++) {
			reg[k] = x[k];
		}
	}
	uint64_t v = reg[0] ^ ~0ull;
	for (int k = 1; k < K; k++) {
		v = Crc64NvmeCombine(v, reg[k] ^ ~0ull, block);
	}
	return SlicedReg64(v ^ ~0ull, p + size_t(K) * block, len - size_t(K) * block);
}

} // namespace

//===--------------------------------------------------------------------===//
// Public entry points
//===--------------------------------------------------------------------===//

uint32_t Crc32c(uint32_t crc, const void *data, size_t len) {
	auto p = static_cast<const unsigned char *>(data);
	uint32_t r = crc ^ 0xFFFFFFFFu;
	r = len >= MULTI_THRESHOLD ? MultiReg32<MULTI_LANES_32>(r, p, len) : SlicedReg32(r, p, len);
	return r ^ 0xFFFFFFFFu;
}

uint64_t Crc64Nvme(uint64_t crc, const void *data, size_t len) {
	auto p = static_cast<const unsigned char *>(data);
	uint64_t r = ~crc;
	r = len >= MULTI_THRESHOLD ? MultiReg64<MULTI_LANES_64>(r, p, len) : SlicedReg64(r, p, len);
	return ~r;
}

uint32_t Crc32cCombine(uint32_t crc_a, uint32_t crc_b, uint64_t len_b) {
	return ZeroAdvance32(crc_a, len_b) ^ crc_b;
}

uint64_t Crc64NvmeCombine(uint64_t crc_a, uint64_t crc_b, uint64_t len_b) {
	return ZeroAdvance64(crc_a, len_b) ^ crc_b;
}

namespace detail {

uint32_t Crc32cBitwise(uint32_t crc, const void *data, size_t len) {
	auto p = static_cast<const unsigned char *>(data);
	uint32_t r = ~crc;
	while (len--) {
		r ^= *p++;
		for (int b = 0; b < 8; b++) {
			r = (r >> 1) ^ ((r & 1) ? CRC32C_POLY : 0);
		}
	}
	return ~r;
}

uint64_t Crc64NvmeBitwise(uint64_t crc, const void *data, size_t len) {
	auto p = static_cast<const unsigned char *>(data);
	uint64_t r = ~crc;
	while (len--) {
		r ^= *p++;
		for (int b = 0; b < 8; b++) {
			r = (r >> 1) ^ ((r & 1) ? CRC64NVME_POLY : 0);
		}
	}
	return ~r;
}

uint32_t Crc32cSliced(uint32_t crc, const void *data, size_t len) {
	return ~SlicedReg32(~crc, static_cast<const unsigned char *>(data), len);
}

uint64_t Crc64NvmeSliced(uint64_t crc, const void *data, size_t len) {
	return ~SlicedReg64(~crc, static_cast<const unsigned char *>(data), len);
}

uint32_t Crc32cMultiStream(uint32_t crc, const void *data, size_t len, int lanes) {
	auto p = static_cast<const unsigned char *>(data);
	uint32_t r = ~crc;
	switch (lanes) {
	case 2:
		r = MultiReg32<2>(r, p, len);
		break;
	case 3:
		r = MultiReg32<3>(r, p, len);
		break;
	default:
		r = MultiReg32<4>(r, p, len);
		break;
	}
	return ~r;
}

uint64_t Crc64NvmeMultiStream(uint64_t crc, const void *data, size_t len, int lanes) {
	auto p = static_cast<const unsigned char *>(data);
	uint64_t r = ~crc;
	switch (lanes) {
	case 2:
		r = MultiReg64<2>(r, p, len);
		break;
	case 3:
		r = MultiReg64<3>(r, p, len);
		break;
	default:
		r = MultiReg64<4>(r, p, len);
		break;
	}
	return ~r;
}

uint32_t Crc32cBitLanes(uint32_t crc, const void *data, size_t len, int lanes) {
	auto p = static_cast<const unsigned char *>(data);
	uint32_t r = ~crc;
	switch (lanes) {
	case 4:
		r = BitLanesReg32<4>(r, p, len);
		break;
	case 8:
		r = BitLanesReg32<8>(r, p, len);
		break;
	default:
		r = BitLanesReg32<16>(r, p, len);
		break;
	}
	return ~r;
}

uint64_t Crc64NvmeBitLanes(uint64_t crc, const void *data, size_t len, int lanes) {
	auto p = static_cast<const unsigned char *>(data);
	uint64_t r = ~crc;
	switch (lanes) {
	case 4:
		r = BitLanesReg64<4>(r, p, len);
		break;
	case 8:
		r = BitLanesReg64<8>(r, p, len);
		break;
	default:
		r = BitLanesReg64<16>(r, p, len);
		break;
	}
	return ~r;
}

} // namespace detail

} // namespace aws_crc
