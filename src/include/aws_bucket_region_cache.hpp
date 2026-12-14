#pragma once

//===--------------------------------------------------------------------===//
// AwsBucketRegionCache: the per-DatabaseInstance bucket -> region cache behind
// S3's region redirect (botocore's S3RegionRedirectorv2 cache). Bucket names
// are global but every request must be signed for the bucket's own region;
// once a 301 (or a HeadBucket answer) names it, every later call to the same
// bucket starts in the right region instead of paying the redirect round trip
// again. Entries expire (a bucket CAN move by delete + recreate) and the map
// is bounded, so a listing-driven workload cannot grow it without limit.
// Entries are keyed by Key(endpoint_override, bucket), never the bare bucket
// name: names are only global within ONE S3 deployment, and the same database
// can talk to several (real S3 plus a custom endpoint - MinIO, a test stub,
// another partition), each entitled to its own region for the same name.
//===--------------------------------------------------------------------===//

#include "duckdb/common/common.hpp"
#include "duckdb/common/mutex.hpp"
#include "duckdb/common/string.hpp"
#include "duckdb/common/unordered_map.hpp"

namespace duckdb {
class DatabaseInstance;

class AwsBucketRegionCache {
public:
	//! The instance of `db` (created on first use, lives in the database's object cache).
	static AwsBucketRegionCache &Get(DatabaseInstance &db);

	//! The cache key of `bucket` as reached through `endpoint_override` ("" = real AWS).
	//! Neither part can contain '\n', so the composition cannot collide.
	static string Key(const string &endpoint_override, const string &bucket) {
		return endpoint_override + "\n" + bucket;
	}

	//! The cached region of `key`, when a live (unexpired) entry exists.
	bool TryGet(const string &key, string &region);
	//! Record (or replace) the keyed bucket's region - from a 301's x-amz-bucket-region
	//! hint or a HeadBucket answer. Evicts the oldest entry when the bound is reached.
	void Put(const string &key, const string &region);
	//! Drop the keyed bucket's entry: a later 301 proved whatever was cached wrong.
	void Invalidate(const string &key);
	//! The shared fill/invalidate rules, applied to one observed response - the aws_sdk_call
	//! pager and any other caller go through here so the rules cannot drift:
	//! an unresolved redirect status invalidates; a success carrying the region header
	//! (`region_hint`) fills from it; a success reached through a redirect retry
	//! (`redirected`) fills with the `region` that finally worked.
	void ObserveResponse(const string &key, bool ok, int32_t http_status, int32_t redirect_status,
	                     const string &region_hint, bool redirected, const string &region);

	//! Bounds. The TTL is overridable (smaller OR larger) through the
	//! DUCKDB_AWS_BUCKET_REGION_TTL_MS environment variable, read once per process -
	//! a test seam, like DUCKDB_AWS_SDK_RETRY_JITTER.
	static constexpr idx_t MAX_ENTRIES = 1024;
	static constexpr int64_t DEFAULT_TTL_MS = 60 * 60 * 1000;

private:
	struct Entry {
		string region;
		//! Steady-clock expiry and insertion stamp (for oldest-first eviction).
		int64_t expires_at_ms = 0;
		uint64_t stamp = 0;
	};

	mutex lock;
	unordered_map<string, Entry> entries;
	uint64_t next_stamp = 0;
};

} // namespace duckdb
