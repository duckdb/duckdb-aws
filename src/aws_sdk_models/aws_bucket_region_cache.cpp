#include "aws_bucket_region_cache.hpp"

#include "duckdb/main/database.hpp"
#include "duckdb/storage/object_cache.hpp"

#include <chrono>
#include <cstdlib>

namespace duckdb {

namespace {

//! The non-evictable object-cache entry that ties one AwsBucketRegionCache to its
//! DatabaseInstance (the same pattern as the access-grants storage handle).
struct BucketRegionCacheHandle : public ObjectCacheEntry {
	AwsBucketRegionCache cache;

	static string ObjectType() {
		return "aws_bucket_region_cache";
	}
	string GetObjectType() override {
		return ObjectType();
	}
	optional_idx GetEstimatedCacheMemory() const override {
		return optional_idx();
	}
};

int64_t SteadyNowMs() {
	return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
	    .count();
}

int64_t BucketRegionTtlMs() {
	// Read once per process, like DUCKDB_AWS_SDK_RETRY_JITTER: a test seam, so the offline
	// battery can prove expiry without waiting an hour.
	static const int64_t ttl = [] {
		auto value = std::getenv("DUCKDB_AWS_BUCKET_REGION_TTL_MS"); // NOLINT(concurrency-mt-unsafe)
		if (value) {
			char *end = nullptr;
			auto parsed = std::strtoll(value, &end, 10);
			if (end && *end == '\0' && parsed > 0) {
				return static_cast<int64_t>(parsed);
			}
		}
		return AwsBucketRegionCache::DEFAULT_TTL_MS;
	}();
	return ttl;
}

} // namespace

AwsBucketRegionCache &AwsBucketRegionCache::Get(DatabaseInstance &db) {
	// GetOrCreate, not Get + Put: two first callers racing here must end on ONE instance.
	// The handle is non-evictable, so the reference stays valid for the database's lifetime.
	auto handle = db.GetObjectCache().GetOrCreate<BucketRegionCacheHandle>(BucketRegionCacheHandle::ObjectType());
	return handle->cache;
}

bool AwsBucketRegionCache::TryGet(const string &key, string &region) {
	lock_guard<mutex> guard(lock);
	auto entry = entries.find(key);
	if (entry == entries.end()) {
		return false;
	}
	if (SteadyNowMs() >= entry->second.expires_at_ms) {
		entries.erase(entry);
		return false;
	}
	region = entry->second.region;
	return true;
}

void AwsBucketRegionCache::Put(const string &key, const string &region) {
	auto now_ms = SteadyNowMs();
	lock_guard<mutex> guard(lock);
	if (entries.size() >= MAX_ENTRIES && entries.find(key) == entries.end()) {
		// Full: drop expired entries, and when none were, the oldest one. A linear scan
		// bounded by MAX_ENTRIES, paid only on insertions past the bound.
		auto oldest = entries.end();
		for (auto it = entries.begin(); it != entries.end();) {
			if (now_ms >= it->second.expires_at_ms) {
				it = entries.erase(it);
				continue;
			}
			if (oldest == entries.end() || it->second.stamp < oldest->second.stamp) {
				oldest = it;
			}
			++it;
		}
		if (entries.size() >= MAX_ENTRIES && oldest != entries.end()) {
			entries.erase(oldest);
		}
	}
	auto &entry = entries[key];
	entry.region = region;
	entry.expires_at_ms = now_ms + BucketRegionTtlMs();
	entry.stamp = next_stamp++;
}

void AwsBucketRegionCache::Invalidate(const string &key) {
	lock_guard<mutex> guard(lock);
	entries.erase(key);
}

void AwsBucketRegionCache::ObserveResponse(const string &key, bool ok, int32_t http_status, int32_t redirect_status,
                                           const string &region_hint, bool redirected, const string &region) {
	if (!ok) {
		if (http_status == redirect_status) {
			// An unresolved redirect: whatever the cache believed about this bucket is wrong.
			Invalidate(key);
		}
		return;
	}
	if (!region_hint.empty()) {
		// A success naming the bucket's region outright (HeadBucket answers always do).
		Put(key, region_hint);
	} else {
		// A success with no hint still proves the region it was sent to works for this
		// bucket (the redirect-retry case is the same rule: the region that finally
		// worked). The cache is advisory and self-corrects through the one 301 retry, so
		// recording plain successes is safe - and it is what lets a large read skip the
		// serialize-one-chunk-first redirect probe from the second call on, even against
		// endpoints that never send a region header (MinIO, moto).
		Put(key, region);
	}
}

} // namespace duckdb
