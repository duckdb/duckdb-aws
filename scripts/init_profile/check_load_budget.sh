#!/usr/bin/env bash
# Regression guard for extension init cost (docs/init_cost.md): fails when the median
# LOAD aws wall time over N fresh processes exceeds the budget.
#
#   scripts/init_profile/check_load_budget.sh [BUILD_DIR] [BUDGET_MS]
#
# Defaults: build/release, 50 ms. Measured ~3 ms after the init-cost fixes (idle
# 64-core box); the budget is generous for slow or loaded machines but far below the
# ~156 ms regression mode this guards against (an eager Aws::InitAPI with its default
# per-core event loop group). One fresh process per sample: an in-process loop would
# amortize exactly the cost this is guarding.
set -euo pipefail

BUILD_DIR=${1:-build/release}
BUDGET_MS=${2:-50}
SAMPLES=9
DUCKDB="$BUILD_DIR/duckdb"
EXT="$BUILD_DIR/extension/aws/aws.duckdb_extension"

[ -x "$DUCKDB" ] || { echo "no duckdb CLI at $DUCKDB" >&2; exit 2; }
[ -f "$EXT" ] || { echo "no loadable at $EXT" >&2; exit 2; }

median=$(for _ in $(seq 1 "$SAMPLES"); do
	printf '.timer on\nLOAD "%s";\n' "$EXT" | "$DUCKDB" -unsigned 2>/dev/null | grep "Run Time"
done | awk '{print $5}' | sort -n | awk '{v[NR]=$1} END {printf "%.1f", 1000*v[int((NR+1)/2)]}')

echo "LOAD aws median over $SAMPLES fresh processes: ${median} ms (budget ${BUDGET_MS} ms)"
awk -v m="$median" -v b="$BUDGET_MS" 'BEGIN {exit !(m <= b)}' || {
	echo "FAIL: LOAD aws exceeded the ${BUDGET_MS} ms budget." >&2
	echo "Profile it: DUCKDB_AWS_INIT_PROFILE=1 prints per-stage times;" >&2
	echo "scripts/init_profile/measure_load.sh gives the full breakdown." >&2
	exit 1
}
echo "OK"
