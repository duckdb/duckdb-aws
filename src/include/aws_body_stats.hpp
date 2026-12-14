#pragma once

//===--------------------------------------------------------------------===//
// Body-path instrumentation for aws_sdk_call: how many times a request or response payload
// is copied, and how much thread CPU each body phase costs. Off unless the environment
// variable DUCKDB_AWS_BODY_STATS is set (read once per process); then the totals print to
// stderr at exit, one line each:
//
//   aws_body_stats copy <site> count=<n> bytes=<b>
//   aws_body_stats phase <name> calls=<n> cpu_ms=<t>
//
// Copy counts are deterministic for a given query, which is what the copy-count test
// (scripts/aws_sdk_call_test/body_copy_count_test.py) asserts on; phase CPU is for the
// attribution tables in the benchmark report. A disabled counter costs one branch.
//===--------------------------------------------------------------------===//

#include "duckdb/common/types.hpp"

namespace duckdb {

struct AwsBodyStats {
	//! Copies below this size are ordinary member values, not payload copies, and are not
	//! counted (a test that wants counts uses a payload at least this large).
	static constexpr idx_t BODY_SIZED_BYTES = 1 << 20;

	//! Whether DUCKDB_AWS_BODY_STATS is set.
	static bool Enabled();
	//! One copy of `bytes` payload bytes at `site` (ignored below BODY_SIZED_BYTES).
	static void Copy(const char *site, idx_t bytes);
	//! Accumulated thread CPU of a phase (AwsBodyPhase calls this).
	static void Phase(const char *name, int64_t cpu_nanos);
};

//! Scoped thread-CPU timer for one body phase; a no-op when stats are disabled.
class AwsBodyPhase {
public:
	explicit AwsBodyPhase(const char *name);
	~AwsBodyPhase();
	AwsBodyPhase(const AwsBodyPhase &) = delete;
	AwsBodyPhase &operator=(const AwsBodyPhase &) = delete;

private:
	const char *name;
	int64_t start_nanos = -1;
};

} // namespace duckdb
