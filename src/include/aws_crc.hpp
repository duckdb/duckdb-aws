#pragma once

//===--------------------------------------------------------------------===//
// Portable fast CRC32C (Castagnoli) and CRC-64/NVMe - the two checksums S3's
// default integrity protection puts on every upload (x-amz-checksum-crc32c /
// x-amz-checksum-crc64nvme) - with no intrinsics, no runtime feature detection
// and no table gathers the autovectorizer would choke on: slicing-by-16 tables
// driven over several independent interleaved streams whose partial CRCs are
// merged with precomputed GF(2) shift matrices (the zlib-ng / Linux kernel
// multi-stream approach). Plain C++17, self-contained (no DuckDB, no aws-sdk),
// so the standalone component tests, httpfs or a vendoring extension can link
// it as-is.
//
// API convention is zlib's: value-in/value-out with 0 as the starting value,
// so `crc = Crc32c(crc, p, n)` over consecutive chunks IS the streaming update
// API, and one-shot equals chunked by construction (init/xorout are folded in
// at the call boundaries).
//===--------------------------------------------------------------------===//

#include <cstddef>
#include <cstdint>

namespace aws_crc {

//! CRC32C (Castagnoli, reflected polynomial 0x82F63B78). Pass 0 to start, the
//! previous return value to continue.
uint32_t Crc32c(uint32_t crc, const void *data, size_t len);
//! CRC-64/NVMe (reflected polynomial 0x9A6C9329AC4BC9B5, init/xorout all-ones).
//! Pass 0 to start, the previous return value to continue.
uint64_t Crc64Nvme(uint64_t crc, const void *data, size_t len);

//! CRC of concat(A, B) from crc(A), crc(B) and |B| - O(log |B|) GF(2)
//! matrix-vector products over the precomputed zero-advance matrices.
uint32_t Crc32cCombine(uint32_t crc_a, uint32_t crc_b, uint64_t len_b);
uint64_t Crc64NvmeCombine(uint64_t crc_a, uint64_t crc_b, uint64_t len_b);

namespace detail {

// Test and benchmark seams - the individual kernels behind the public entry
// points, each with the same value-in/value-out contract. Not for production
// use: the public functions pick between them by length.

//! Bit-serial reference (the aws-checksums test reference formulation).
uint32_t Crc32cBitwise(uint32_t crc, const void *data, size_t len);
uint64_t Crc64NvmeBitwise(uint64_t crc, const void *data, size_t len);

//! Single-stream slicing-by-16.
uint32_t Crc32cSliced(uint32_t crc, const void *data, size_t len);
uint64_t Crc64NvmeSliced(uint64_t crc, const void *data, size_t len);

//! Multi-stream slicing-by-16 over `lanes` interleaved streams (lanes in
//! 2..4), merged with the shift matrices.
uint32_t Crc32cMultiStream(uint32_t crc, const void *data, size_t len, int lanes);
uint64_t Crc64NvmeMultiStream(uint64_t crc, const void *data, size_t len, int lanes);

//! The lane-parallel bit-serial EXPERIMENT (gather-free, written for the
//! autovectorizer): `lanes` (4/8/16) independent branchless bit-serial
//! recurrences over contiguous blocks, merged with the shift matrices.
uint32_t Crc32cBitLanes(uint32_t crc, const void *data, size_t len, int lanes);
uint64_t Crc64NvmeBitLanes(uint64_t crc, const void *data, size_t len, int lanes);

} // namespace detail

} // namespace aws_crc
