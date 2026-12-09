// Conformance and property tests for aws_crc.hpp (CRC32C + CRC-64/NVMe), built
// with no DuckDB and no aws-sdk-cpp (see CMakeLists.txt; `make test-native-suites`).
//
// The known-answer vectors and the test shapes (residue, chaining, one byte at
// a time, offset/length sweep) are ported from awslabs/aws-checksums
// tests/crc_test.c and tests/crc64_test.c, pinned at commit
// bbdc308d5488e8fb09c04c0d17ac6268e6b725d3 (2026-11-02).
#include "aws_crc.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace aws_crc;

static int fails = 0;

#define CHECK(cond, ...)                                                                                               \
	do {                                                                                                               \
		if (!(cond)) {                                                                                                 \
			fails++;                                                                                                   \
			std::printf("FAIL %s:%d: ", __FILE__, __LINE__);                                                           \
			std::printf(__VA_ARGS__);                                                                                  \
			std::printf("\n");                                                                                         \
		}                                                                                                              \
	} while (0)

// Deterministic xorshift so failures reproduce.
static uint64_t rng_state = 0x9E3779B97F4A7C15ull;
static uint64_t Rng() {
	rng_state ^= rng_state << 13;
	rng_state ^= rng_state >> 7;
	rng_state ^= rng_state << 17;
	return rng_state;
}

// aws-checksums' known-answer data (crc_test.c / crc64_test.c at the pin).
static const uint32_t KNOWN_CRC32C_32_ZEROES = 0x8A9136AA;
static const uint32_t KNOWN_CRC32C_32_VALUES = 0x46DD794E;
static const uint32_t KNOWN_CRC32C_TEST_VECTOR = 0xE3069283; // "123456789"
static const uint32_t RESIDUE_CRC32C = ~0xB798B438u;
static const uint64_t KNOWN_CRC64NVME_32_ZEROES = 0xCF3473434D4ECF3Bull;
static const uint64_t KNOWN_CRC64NVME_32_VALUES = 0xB9D9D4A8492CBD7Full;
static const uint64_t KNOWN_CRC64NVME_TEST_VECTOR = 0xAE8B14860A799888ull; // "123456789"
static const uint64_t RESIDUE_CRC64NVME = ~0xF310303B2B6F6E42ull;

// aws-checksums' known-CRC shape: value, residue (crc of data+crc, little-endian
// appended), 2-chunk chaining, and one byte at a time.
static void KnownCrc32c(const char *name, const uint8_t *input, size_t length, uint32_t expected) {
	uint32_t result = Crc32c(0, input, length);
	CHECK(result == expected, "crc32c(%s) = %08x, want %08x", name, result, expected);

	uint8_t le[4];
	for (int i = 0; i < 4; i++) {
		le[i] = uint8_t(result >> (8 * i));
	}
	uint32_t residue = Crc32c(result, le, 4);
	CHECK(residue == RESIDUE_CRC32C, "crc32c residue(%s) = %08x", name, residue);

	uint32_t chained = Crc32c(Crc32c(0, input, length / 2), input + length / 2, length - length / 2);
	CHECK(chained == expected, "crc32c chained(%s) = %08x", name, chained);

	uint32_t byte_wise = 0;
	for (size_t i = 0; i < length; i++) {
		byte_wise = Crc32c(byte_wise, input + i, 1);
	}
	CHECK(byte_wise == expected, "crc32c byte-at-a-time(%s) = %08x", name, byte_wise);
}

static void KnownCrc64(const char *name, const uint8_t *input, size_t length, uint64_t expected) {
	uint64_t result = Crc64Nvme(0, input, length);
	CHECK(result == expected, "crc64(%s) = %016llx, want %016llx", name, (unsigned long long)result,
	      (unsigned long long)expected);

	uint8_t le[8];
	for (int i = 0; i < 8; i++) {
		le[i] = uint8_t(result >> (8 * i));
	}
	uint64_t residue = Crc64Nvme(result, le, 8);
	CHECK(residue == RESIDUE_CRC64NVME, "crc64 residue(%s) = %016llx", name, (unsigned long long)residue);

	uint64_t chained = Crc64Nvme(Crc64Nvme(0, input, length / 2), input + length / 2, length - length / 2);
	CHECK(chained == expected, "crc64 chained(%s)", name);

	uint64_t byte_wise = 0;
	for (size_t i = 0; i < length; i++) {
		byte_wise = Crc64Nvme(byte_wise, input + i, 1);
	}
	CHECK(byte_wise == expected, "crc64 byte-at-a-time(%s)", name);
}

static void TestKnownAnswers() {
	uint8_t zeros[32] = {0};
	uint8_t values[32];
	for (int i = 0; i < 32; i++) {
		values[i] = uint8_t(i);
	}
	const uint8_t *nine = reinterpret_cast<const uint8_t *>("123456789");

	KnownCrc32c("32 zeros", zeros, 32, KNOWN_CRC32C_32_ZEROES);
	KnownCrc32c("32 values", values, 32, KNOWN_CRC32C_32_VALUES);
	KnownCrc32c("123456789", nine, 9, KNOWN_CRC32C_TEST_VECTOR);
	KnownCrc64("32 zeros", zeros, 32, KNOWN_CRC64NVME_32_ZEROES);
	KnownCrc64("32 values", values, 32, KNOWN_CRC64NVME_32_VALUES);
	KnownCrc64("123456789", nine, 9, KNOWN_CRC64NVME_TEST_VECTOR);

	CHECK(Crc32c(0, "", 0) == 0, "crc32c of empty");
	CHECK(Crc64Nvme(0, "", 0) == 0, "crc64 of empty");
}

// Every kernel equals the bit-serial reference for every length 0..1024 at a
// rotating misaligned offset. This also proves the slicing tables against the
// bitwise recurrence: a single wrong table entry shifts every CRC it touches.
static void TestAllLengthsAllKernels() {
	std::vector<uint8_t> buf(2048);
	for (auto &b : buf) {
		b = uint8_t(Rng());
	}
	for (size_t len = 0; len <= 1024; len++) {
		const uint8_t *p = buf.data() + (len % 16);
		uint32_t ref32 = detail::Crc32cBitwise(0, p, len);
		uint64_t ref64 = detail::Crc64NvmeBitwise(0, p, len);
		CHECK(Crc32c(0, p, len) == ref32, "public crc32c len %zu", len);
		CHECK(Crc64Nvme(0, p, len) == ref64, "public crc64 len %zu", len);
		CHECK(detail::Crc32cSliced(0, p, len) == ref32, "sliced crc32c len %zu", len);
		CHECK(detail::Crc64NvmeSliced(0, p, len) == ref64, "sliced crc64 len %zu", len);
		for (int lanes : {2, 3, 4}) {
			CHECK(detail::Crc32cMultiStream(0, p, len, lanes) == ref32, "multi%d crc32c len %zu", lanes, len);
			CHECK(detail::Crc64NvmeMultiStream(0, p, len, lanes) == ref64, "multi%d crc64 len %zu", lanes, len);
		}
		for (int lanes : {4, 8, 16}) {
			CHECK(detail::Crc32cBitLanes(0, p, len, lanes) == ref32, "bitlanes%d crc32c len %zu", lanes, len);
			CHECK(detail::Crc64NvmeBitLanes(0, p, len, lanes) == ref64, "bitlanes%d crc64 len %zu", lanes, len);
		}
		if (fails > 20) {
			return; // one corrupt table floods every length; stop early
		}
	}
}

// Large buffer: misaligned slices of every offset 0..15 against the reference,
// far across the multi-stream threshold.
static void TestLargeMisalignedSlices() {
	std::vector<uint8_t> buf(1 << 20);
	for (auto &b : buf) {
		b = uint8_t(Rng());
	}
	for (size_t off = 0; off < 16; off++) {
		size_t len = buf.size() - 16 * 1024 - off - (off * 131 % 16);
		const uint8_t *p = buf.data() + off;
		uint32_t ref32 = detail::Crc32cSliced(0, p, len); // sliced is reference-checked above
		uint64_t ref64 = detail::Crc64NvmeSliced(0, p, len);
		CHECK(Crc32c(0, p, len) == ref32, "large misaligned crc32c off %zu", off);
		CHECK(Crc64Nvme(0, p, len) == ref64, "large misaligned crc64 off %zu", off);
		for (int lanes : {2, 3, 4}) {
			CHECK(detail::Crc32cMultiStream(0, p, len, lanes) == ref32, "large multi%d crc32c off %zu", lanes, off);
			CHECK(detail::Crc64NvmeMultiStream(0, p, len, lanes) == ref64, "large multi%d crc64 off %zu", lanes, off);
		}
	}
}

// The streaming update API: random chunkings equal one-shot (chunks cross the
// multi-stream threshold in both directions).
static void TestChunkedEqualsOneShot() {
	std::vector<uint8_t> buf(1 << 20);
	for (auto &b : buf) {
		b = uint8_t(Rng());
	}
	uint32_t one32 = Crc32c(0, buf.data(), buf.size());
	uint64_t one64 = Crc64Nvme(0, buf.data(), buf.size());
	for (int trial = 0; trial < 20; trial++) {
		uint32_t c32 = 0;
		uint64_t c64 = 0;
		size_t pos = 0;
		while (pos < buf.size()) {
			size_t n = Rng() % ((buf.size() - pos) / 3 + 1) + 1;
			if (pos + n > buf.size()) {
				n = buf.size() - pos;
			}
			c32 = Crc32c(c32, buf.data() + pos, n);
			c64 = Crc64Nvme(c64, buf.data() + pos, n);
			pos += n;
		}
		CHECK(c32 == one32, "chunked crc32c trial %d", trial);
		CHECK(c64 == one64, "chunked crc64 trial %d", trial);
	}
}

// Combine: the aws-checksums combine shapes plus random splits.
static void TestCombine() {
	CHECK(Crc32cCombine(Crc32c(0, "aaaa", 4), Crc32c(0, "bbbb", 4), 4) == Crc32c(0, "aaaabbbb", 8),
	      "combine32 aaaa+bbbb");
	CHECK(Crc64NvmeCombine(Crc64Nvme(0, "cccccccccccccccccccc", 20), Crc64Nvme(0, "dd", 2), 2) ==
	          Crc64Nvme(0, "ccccccccccccccccccccdd", 22),
	      "combine64 c*20+dd");
	CHECK(Crc64NvmeCombine(0, Crc64Nvme(0, "ffff", 4), 4) == Crc64Nvme(0, "ffff", 4), "combine64 empty prefix");
	CHECK(Crc32cCombine(Crc32c(0, "gg", 2), 0, 0) == Crc32c(0, "gg", 2), "combine32 empty suffix");

	std::vector<uint8_t> buf(300000);
	for (auto &b : buf) {
		b = uint8_t(Rng());
	}
	uint32_t whole32 = Crc32c(0, buf.data(), buf.size());
	uint64_t whole64 = Crc64Nvme(0, buf.data(), buf.size());
	for (int trial = 0; trial < 200; trial++) {
		size_t split = Rng() % (buf.size() + 1);
		uint32_t a32 = Crc32c(0, buf.data(), split);
		uint32_t b32 = Crc32c(0, buf.data() + split, buf.size() - split);
		CHECK(Crc32cCombine(a32, b32, buf.size() - split) == whole32, "combine32 split %zu", split);
		uint64_t a64 = Crc64Nvme(0, buf.data(), split);
		uint64_t b64 = Crc64Nvme(0, buf.data() + split, buf.size() - split);
		CHECK(Crc64NvmeCombine(a64, b64, buf.size() - split) == whole64, "combine64 split %zu", split);
	}

	// Every bit of len_b must index a real shift matrix, bit 63 included: a combine with
	// crc_b == 0 is a pure zero-advance, which is linear, so advancing by 2^63 must equal
	// advancing by 2^62 twice (reads past a 63-entry matrix array would return garbage).
	uint32_t seed32 = Crc32c(0, "hh", 2);
	CHECK(Crc32cCombine(seed32, 0, 1ull << 63) == Crc32cCombine(Crc32cCombine(seed32, 0, 1ull << 62), 0, 1ull << 62),
	      "combine32 length bit 63");
	uint64_t seed64 = Crc64Nvme(0, "hh", 2);
	CHECK(Crc64NvmeCombine(seed64, 0, 1ull << 63) ==
	          Crc64NvmeCombine(Crc64NvmeCombine(seed64, 0, 1ull << 62), 0, 1ull << 62),
	      "combine64 length bit 63");
}

// aws-checksums' offset/length sweep (crc64_test.c s_test_known_crc64nvme): spin
// through 16 offsets and growing lengths, tracking the expected value one byte
// at a time with the bit-serial reference.
static void TestOffsetLengthSweep() {
	const size_t TEST_BUFFER_SIZE = 2048 + 64;
	std::vector<uint8_t> buf(TEST_BUFFER_SIZE);
	for (size_t off = 0; off < 16; off++) {
		for (size_t i = 0; i < buf.size(); i++) {
			buf[i] = uint8_t(off + 129);
		}
		uint32_t expected32 = 0;
		uint64_t expected64 = 0;
		for (size_t i = 0; off + i < TEST_BUFFER_SIZE; i++) {
			buf[off + i] = uint8_t((i + 1) * 131);
			expected32 = detail::Crc32cBitwise(expected32, &buf[off + i], 1);
			expected64 = detail::Crc64NvmeBitwise(expected64, &buf[off + i], 1);
			CHECK(Crc32c(0, &buf[off], i + 1) == expected32, "sweep crc32c off %zu len %zu", off, i + 1);
			CHECK(Crc64Nvme(0, &buf[off], i + 1) == expected64, "sweep crc64 off %zu len %zu", off, i + 1);
			if (fails > 20) {
				return;
			}
		}
	}
}

int main() {
	TestKnownAnswers();
	TestAllLengthsAllKernels();
	TestLargeMisalignedSlices();
	TestChunkedEqualsOneShot();
	TestCombine();
	TestOffsetLengthSweep();
	if (fails) {
		std::printf("aws_crc tests: %d FAILED\n", fails);
		return 1;
	}
	std::printf("aws_crc tests: all passed\n");
	return 0;
}
