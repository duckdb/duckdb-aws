#!/usr/bin/env bash
# Micro-benchmark for the portable CRC32C / CRC-64/NVMe kernels (aws_crc.hpp):
# ms per 100 MB per algorithm, before (byte-wise table) and after (slicing-by-16
# multi-stream), plus the lane-parallel bit-serial experiment.
#
# Builds test/aws_crc/aws_crc_bench.cpp standalone (no DuckDB, no aws-sdk-cpp)
# at -O3 WITH and WITHOUT -march=native, for every compiler found of g++/clang++,
# to show the result does not depend on target flags. CPU-time clock, best-of-N.
#
#   scripts/aws_crc_bench.sh [MB] [reps] [skip_slow]
#
# skip_slow=1 drops the deliberately slow bit-serial experiment rows (~0.3-0.9 s
# per rep each). Runs serially.
set -euo pipefail

cd "$(dirname "$0")/.."
MB="${1:-100}"
REPS="${2:-7}"
SKIP_SLOW="${3:-0}"
WORK="${TMPDIR:-/tmp}/aws_crc_bench.$$"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK"

SRC="src/aws_sdk_models/aws_crc.cpp test/aws_crc/aws_crc_bench.cpp"
for CXX in g++ clang++; do
  command -v "$CXX" >/dev/null || continue
  for FLAGS in "-O3" "-O3 -march=native"; do
    OUT="$WORK/bench_$(echo "$CXX$FLAGS" | tr -dc 'a-z3')"
    if ! $CXX -std=c++17 $FLAGS -I src/include $SRC -o "$OUT" 2>/dev/null; then
      echo "== $CXX $FLAGS: build failed (flag unsupported?) - skipped"
      continue
    fi
    echo "== $CXX $FLAGS ($MB MB, best of $REPS, CPU time) =="
    "$OUT" "$MB" "$REPS" "$SKIP_SLOW"
    echo
  done
done
