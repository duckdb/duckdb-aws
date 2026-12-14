// Micro-benchmark for aws_crc.hpp: ms per 100 MB per kernel, including the
// byte-wise tables the library shipped with ("before") and the lane-parallel
// bit-serial experiment. Driven by scripts/aws_crc_bench.sh, which builds it at
// -O3 with and without -march=native to show the numbers do not depend on
// target flags.
//
// Times are CPU time (CLOCK_PROCESS_CPUTIME_ID), not wall clock, so the numbers
// are stable on a loaded shared box; best-of-N is printed.
#include "aws_crc.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <chrono>
#include <vector>

using namespace aws_crc;

static double NowMs() {
	using namespace std::chrono;
	return duration<double, std::milli>(steady_clock::now().time_since_epoch()).count();
}

// The "before" kernels: the byte-at-a-time tables this component used until the
// fast-crc round (aws_checksums.cpp / aws_sdk_xml_protocols.cpp).
static uint32_t Crc32cByteTable(uint32_t crc, const unsigned char *p, size_t len) {
	static const auto table = [] {
		std::vector<uint32_t> t(256);
		for (uint32_t i = 0; i < 256; i++) {
			uint32_t c = i;
			for (int b = 0; b < 8; b++) {
				c = (c >> 1) ^ ((c & 1) ? 0x82F63B78u : 0);
			}
			t[i] = c;
		}
		return t;
	}();
	uint32_t r = ~crc;
	while (len--) {
		r = table[(r ^ *p++) & 0xFF] ^ (r >> 8);
	}
	return ~r;
}

static uint64_t Crc64ByteTable(uint64_t crc, const unsigned char *p, size_t len) {
	static const auto table = [] {
		std::vector<uint64_t> t(256);
		for (uint32_t i = 0; i < 256; i++) {
			uint64_t c = i;
			for (int b = 0; b < 8; b++) {
				c = (c >> 1) ^ ((c & 1) ? 0x9A6C9329AC4BC9B5ull : 0);
			}
			t[i] = c;
		}
		return t;
	}();
	uint64_t r = ~crc;
	while (len--) {
		r = table[(r ^ *p++) & 0xFF] ^ (r >> 8);
	}
	return ~r;
}

template <class F>
static void Bench(const char *name, const std::vector<unsigned char> &buf, int reps, F f) {
	volatile uint64_t sink = f(buf.data(), buf.size()); // warm tables and pages
	double best = 1e18;
	for (int r = 0; r < reps; r++) {
		double t0 = NowMs();
		sink = sink + f(buf.data(), buf.size());
		double t1 = NowMs();
		double ms = (t1 - t0) * (100.0 * 1024 * 1024 / double(buf.size()));
		if (ms < best) {
			best = ms;
		}
	}
	std::printf("%-30s %8.1f ms/100MB\n", name, best);
	(void)sink;
}

int main(int argc, char **argv) {
	size_t mb = argc > 1 ? size_t(std::atoi(argv[1])) : 100;
	int reps = argc > 2 ? std::atoi(argv[2]) : 7;
	bool skip_slow = argc > 3 && std::atoi(argv[3]) != 0;
	std::vector<unsigned char> buf(mb * 1024 * 1024);
	for (size_t i = 0; i < buf.size(); i++) {
		buf[i] = (unsigned char)(i * 131 + 17);
	}

	using P = const unsigned char *;
	Bench("crc32c byte-table (before)", buf, reps, [](P p, size_t n) { return uint64_t(Crc32cByteTable(0, p, n)); });
	Bench("crc32c sliced16 x1", buf, reps, [](P p, size_t n) { return uint64_t(detail::Crc32cSliced(0, p, n)); });
	for (int lanes : {2, 3, 4}) {
		char name[64];
		std::snprintf(name, sizeof(name), "crc32c sliced16 x%d", lanes);
		Bench(name, buf, reps, [lanes](P p, size_t n) { return uint64_t(detail::Crc32cMultiStream(0, p, n, lanes)); });
	}
	if (!skip_slow) {
		for (int lanes : {4, 8, 16}) {
			char name[64];
			std::snprintf(name, sizeof(name), "crc32c bitlanes x%d (exp)", lanes);
			Bench(name, buf, reps, [lanes](P p, size_t n) { return uint64_t(detail::Crc32cBitLanes(0, p, n, lanes)); });
		}
	}
	Bench("crc32c PUBLIC (after)", buf, reps, [](P p, size_t n) { return uint64_t(Crc32c(0, p, n)); });
	std::printf("\n");
	Bench("crc64 byte-table (before)", buf, reps, [](P p, size_t n) { return Crc64ByteTable(0, p, n); });
	Bench("crc64 sliced16 x1", buf, reps, [](P p, size_t n) { return detail::Crc64NvmeSliced(0, p, n); });
	for (int lanes : {2, 3, 4}) {
		char name[64];
		std::snprintf(name, sizeof(name), "crc64 sliced16 x%d", lanes);
		Bench(name, buf, reps, [lanes](P p, size_t n) { return detail::Crc64NvmeMultiStream(0, p, n, lanes); });
	}
	if (!skip_slow) {
		for (int lanes : {4, 8, 16}) {
			char name[64];
			std::snprintf(name, sizeof(name), "crc64 bitlanes x%d (exp)", lanes);
			Bench(name, buf, reps, [lanes](P p, size_t n) { return detail::Crc64NvmeBitLanes(0, p, n, lanes); });
		}
	}
	Bench("crc64 PUBLIC (after)", buf, reps, [](P p, size_t n) { return Crc64Nvme(0, p, n); });
	return 0;
}
