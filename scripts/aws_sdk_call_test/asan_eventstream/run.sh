#!/bin/bash
# ASAN run of the event-stream frame decoder over crafted + seeded-fuzz frames.
# Compiles src/aws_sdk_eventstream.cpp (or $1) with -fsanitize=address against the
# release build's libduckdb and vcpkg archives; no ASAN build of DuckDB is needed. Each
# frame is copied into an exactly-sized heap buffer, so any over-read hits a redzone.
# Prereq: `make release` done. Usage: run.sh [decoder.cpp] [fuzz-count]
set -euo pipefail
R="$(cd "$(dirname "$0")/../../.." && pwd)"
V="$(ls -d "$R"/build/release/vcpkg_installed/*-release | head -1)"
SRC="${1:-$R/src/aws_sdk_models/aws_sdk_eventstream.cpp}"
FUZZ="${2:-5000}"
OUT="$(mktemp -d)"
"${CXX:-clang++}" -std=c++17 -g -O1 -fsanitize=address -fno-omit-frame-pointer \
  -I"$R/src/include" -I"$R/duckdb/src/include" -I"$R/duckdb/third_party/utf8proc/include" -I"$V/include" \
  "$SRC" "$R/src/aws_sdk_models/aws_json.cpp" "$R/src/aws_sdk_models/aws_body_stats.cpp" \
  "$R/scripts/aws_sdk_call_test/asan_eventstream/harness.cpp" -o "$OUT/harness" \
  -L"$R/build/release/src" -lduckdb -Wl,-rpath,"$R/build/release/src" \
  -Wl,--start-group "$V"/lib/*.a -Wl,--end-group -lpthread -ldl
python3 "$R/scripts/aws_sdk_call_test/eventstream_frames.py" --fuzz "$FUZZ" > "$OUT/frames.tsv"
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 "$OUT/harness" < "$OUT/frames.tsv"
