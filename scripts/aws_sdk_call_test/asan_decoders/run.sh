#!/bin/bash
# ASAN run of the three response decoders (JSON aws_json.cpp, XML aws_xml.cpp, CBOR
# aws_sdk_cbor.cpp) over crafted hostile documents + seeded-fuzz mutations - the sibling of
# asan_eventstream/run.sh. Compiles the decoder TUs with -fsanitize=address against the
# release build's libduckdb; each input lands in an exactly-sized heap buffer. Accept or
# reject are both fine; ASAN hunts the third outcome (overflow / UaF / crash).
# Prereq: `make release` done. Usage: run.sh [fuzz-count]
set -euo pipefail
R="$(cd "$(dirname "$0")/../../.." && pwd)"
V="$(ls -d "$R"/build/release/vcpkg_installed/*-release | head -1)"
FUZZ="${1:-3000}"
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT
"${CXX:-clang++}" -std=c++17 -g -O1 -fsanitize=address -fno-omit-frame-pointer \
  -I"$R/src/include" -I"$R/duckdb/src/include" -I"$R/duckdb/third_party/utf8proc/include" -I"$V/include" \
  "$R/src/aws_sdk_models/aws_json.cpp" "$R/src/aws_sdk_models/aws_body_stats.cpp" "$R/src/aws_sdk_models/aws_xml.cpp" "$R/src/aws_sdk_models/aws_sdk_cbor.cpp" \
  "$R/scripts/aws_sdk_call_test/asan_decoders/harness.cpp" -o "$OUT/harness" \
  -L"$R/build/release/src" -lduckdb -Wl,-rpath,"$R/build/release/src" \
  -lpthread -ldl
python3 "$R/scripts/aws_sdk_call_test/asan_decoders/decoder_inputs.py" --fuzz "$FUZZ" > "$OUT/inputs.tsv"
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 "$OUT/harness" < "$OUT/inputs.tsv"
