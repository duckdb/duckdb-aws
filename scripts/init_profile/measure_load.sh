#!/usr/bin/env bash
# Measures what LOAD aws costs, with one fresh process per sample (a startup cost
# amortized over an in-process loop would disappear from the numbers).
#
#   scripts/init_profile/measure_load.sh [BUILD_DIR] [SAMPLES]
#
# BUILD_DIR defaults to build/release, SAMPLES to 15. Prints three blocks:
#   1. the LOAD statement's wall/user time over SAMPLES fresh CLI processes,
#   2. the LoadInternal stage profile (duckdb_logs rows of type 'aws'; logging must be enabled
#      for all types before the LOAD, since the 'aws' log type is registered by the LOAD itself),
#   3. bare dlopen() of the loadable (dynamic loader + static initializers only),
#      skipped when no C compiler is available.
set -euo pipefail

BUILD_DIR=${1:-build/release}
SAMPLES=${2:-15}
# A CLI that has aws linked in statically makes LOAD a no-op, so measure with a plain CLI:
# DUCKDB_CLI=/path/to/duckdb (same DuckDB version as the loadable) overrides the build's.
DUCKDB="${DUCKDB_CLI:-$BUILD_DIR/duckdb}"
EXT="$(cd "$BUILD_DIR" && pwd)/extension/aws/aws.duckdb_extension"   # absolute: a hardened CLI refuses relative dlopen paths

[ -x "$DUCKDB" ] || { echo "no duckdb CLI at $DUCKDB" >&2; exit 2; }
[ -f "$EXT" ] || { echo "no loadable at $EXT" >&2; exit 2; }
if [ "$("$DUCKDB" -noheader -list -c "SELECT loaded FROM duckdb_extensions() WHERE extension_name = 'aws'" 2>/dev/null)" = "true" ]; then
	echo "$DUCKDB already has aws linked in: LOAD would be a no-op. Point DUCKDB_CLI at a plain CLI of the same version." >&2
	exit 2
fi

echo "== LOAD statement, $SAMPLES fresh processes (CLI .timer) =="
for _ in $(seq 1 "$SAMPLES"); do
	printf '.timer on\nLOAD "%s";\n' "$EXT" | "$DUCKDB" -unsigned 2>/dev/null | grep "Run Time"
done | awk '{print $5, $7}' | sort -n | awk '
	{real[NR]=$1; user_sum+=$2}
	END {
		printf "  n=%d  real: median %.1f ms  min %.1f  max %.1f   user: mean %.1f ms\n",
		       NR, 1000*real[int((NR+1)/2)], 1000*real[1], 1000*real[NR], 1000*user_sum/NR
	}'

echo "== LoadInternal stage profile (median of 5) =="
for _ in 1 2 3 4 5; do
	printf 'CALL enable_logging(level = '"'"'info'"'"', storage = '"'"'memory'"'"');\nLOAD "%s";\nSELECT message FROM duckdb_logs WHERE type = '"'"'aws'"'"' ORDER BY timestamp;\n' "$EXT" | "$DUCKDB" -unsigned -list -noheader 2>/dev/null | grep 'LoadInternal stage' 
done | python3 -c '
import sys, re
from collections import OrderedDict
vals = OrderedDict()
for line in sys.stdin:
    m = re.match(r"LoadInternal stage (.+?): ([\d.]+) ms", line.strip())
    if m:
        vals.setdefault(m.group(1), []).append(float(m.group(2)))
for name, v in vals.items():
    v.sort()
    print(f"  {name:35s} median {v[len(v)//2]:8.3f} ms  (min {v[0]:.3f} max {v[-1]:.3f})")
'

CC=$(command -v cc || command -v gcc || true)
if [ -n "$CC" ]; then
	echo "== bare dlopen (loader + static initializers, 3 samples) =="
	TMP=$(mktemp -d)
	trap 'rm -rf "$TMP"' EXIT
	cat > "$TMP/dlopen_time.c" <<'EOF'
#include <dlfcn.h>
#include <stdio.h>
#include <time.h>
static double now_ms(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1e3 + ts.tv_nsec / 1e6;
}
int main(int argc, char **argv) {
	(void)argc;
	double t0 = now_ms();
	void *handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
	double t1 = now_ms();
	if (!handle) {
		fprintf(stderr, "dlopen failed: %s\n", dlerror());
		return 1;
	}
	printf("  dlopen %.2f ms\n", t1 - t0);
	return 0;
}
EOF
	"$CC" -O2 -o "$TMP/dlopen_time" "$TMP/dlopen_time.c" -ldl
	for _ in 1 2 3; do "$TMP/dlopen_time" "$EXT"; done
else
	echo "== bare dlopen: skipped (no C compiler) =="
fi
