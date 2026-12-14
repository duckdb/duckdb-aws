#pragma once

//===--------------------------------------------------------------------===//
// Request/response checksums of the aws_sdk_models library, with no aws-sdk-cpp: CRC32 (zlib),
// CRC32C (aws_crc.hpp's portable multi-stream slicing; that header also has the
// streaming value-in/value-out form and CRC-64/NVMe), SHA-1 (FIPS 180-4, for the
// x-amz-checksum-sha1 trait - not used for security, left byte-wise on purpose),
// MD5 (DuckDB's), SHA-256 (the signer's), and glacier's SHA-256 tree hash.
// Raw digests; callers base64/hex them with DuckDB's Blob helpers.
//===--------------------------------------------------------------------===//

#include <string>

namespace duckdb {
namespace aws_checksums {

//! Big-endian 4-byte CRC32 (the x-amz-checksum-crc32 wire form, pre-base64).
std::string Crc32(const std::string &data);
//! Big-endian 4-byte CRC32C (Castagnoli).
std::string Crc32c(const std::string &data);
//! 20-byte SHA-1 digest.
std::string Sha1(const std::string &data);
//! 16-byte MD5 digest.
std::string Md5(const std::string &data);
//! 32-byte SHA-256 digest.
std::string Sha256(const std::string &data);
//! Glacier's x-amz-sha256-tree-hash: SHA-256 over 1 MiB chunks, digests combined pairwise
//! until one remains; the final 32-byte digest.
std::string Sha256TreeHash(const std::string &body);

} // namespace aws_checksums
} // namespace duckdb
