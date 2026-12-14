#include "aws_body_stats.hpp"

#include "duckdb/common/map.hpp"
#include "duckdb/common/mutex.hpp"
#include "duckdb/common/printer.hpp"
#include "duckdb/common/string_util.hpp"

#include <chrono>
#include <cstdlib>
#include <ctime>

namespace duckdb {

namespace {

struct Counter {
	uint64_t count = 0;
	uint64_t amount = 0;
};

struct BodyStatsState {
	mutex lock;
	map<string, Counter> copies;
	map<string, Counter> phases;

	~BodyStatsState() {
		if (!AwsBodyStats::Enabled()) {
			return;
		}
		string report;
		for (auto &entry : copies) {
			report += StringUtil::Format("aws_body_stats copy %s count=%llu bytes=%llu\n", entry.first,
			                             static_cast<unsigned long long>(entry.second.count),
			                             static_cast<unsigned long long>(entry.second.amount));
		}
		for (auto &entry : phases) {
			report += StringUtil::Format("aws_body_stats phase %s calls=%llu cpu_ms=%.3f\n", entry.first,
			                             static_cast<unsigned long long>(entry.second.count),
			                             static_cast<double>(entry.second.amount) / 1e6);
		}
		if (report.empty()) {
			report = "aws_body_stats (nothing recorded)\n";
		}
		Printer::RawPrint(OutputStream::STREAM_STDERR, report);
	}
};

BodyStatsState &State() {
	static BodyStatsState state;
	return state;
}

int64_t ThreadCpuNanos() {
#if defined(CLOCK_THREAD_CPUTIME_ID)
	timespec now;
	if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &now) == 0) {
		return static_cast<int64_t>(now.tv_sec) * 1000000000 + now.tv_nsec;
	}
#endif
	return std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch())
	    .count();
}

} // namespace

bool AwsBodyStats::Enabled() {
	static const bool enabled = std::getenv("DUCKDB_AWS_BODY_STATS") != nullptr;
	return enabled;
}

void AwsBodyStats::Copy(const char *site, idx_t bytes) {
	if (!Enabled() || bytes < BODY_SIZED_BYTES) {
		return;
	}
	auto &state = State();
	lock_guard<mutex> guard(state.lock);
	auto &counter = state.copies[site];
	counter.count++;
	counter.amount += bytes;
}

void AwsBodyStats::Phase(const char *name, int64_t cpu_nanos) {
	if (!Enabled()) {
		return;
	}
	auto &state = State();
	lock_guard<mutex> guard(state.lock);
	auto &counter = state.phases[name];
	counter.count++;
	counter.amount += static_cast<uint64_t>(cpu_nanos > 0 ? cpu_nanos : 0);
}

AwsBodyPhase::AwsBodyPhase(const char *name_p) : name(name_p) {
	if (AwsBodyStats::Enabled()) {
		start_nanos = ThreadCpuNanos();
	}
}

AwsBodyPhase::~AwsBodyPhase() {
	if (start_nanos >= 0) {
		AwsBodyStats::Phase(name, ThreadCpuNanos() - start_nanos);
	}
}

} // namespace duckdb
