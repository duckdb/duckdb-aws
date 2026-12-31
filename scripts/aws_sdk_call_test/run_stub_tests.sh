#!/usr/bin/env bash
# The documented flow for the stub-backed sqllogictests: a FRESH stub on an EPHEMERAL
# port, the endpoint exported from the stub's ready line, every stub-gated test file,
# teardown. An orphaned fixed-port stub from an earlier run once served STALE scenarios
# to a newer checkout's tests (the fresh launch died on bind into a background log);
# an ephemeral port makes that impossible, at zero cost - the tests read the endpoint
# from the environment anyway.
#
#   scripts/aws_sdk_call_test/run_stub_tests.sh [unittest-binary]
set -euo pipefail

cd "$(dirname "$0")/../.."
UNITTEST="${1:-build/release/test/unittest}"

ready_file=$(mktemp)
ready_file_b=$(mktemp)
python3 scripts/aws_sdk_call_test/stub_server.py 0 > "$ready_file" &
server_pid=$!
# A SECOND, independent stub: the endpoint-scope test needs two "S3 deployments" whose
# same-named buckets live in different regions (state is per process).
python3 scripts/aws_sdk_call_test/stub_server.py 0 > "$ready_file_b" &
server_pid_b=$!
cleanup() {
    kill "$server_pid" "$server_pid_b" 2>/dev/null || true
    rm -f "$ready_file" "$ready_file_b"
}
trap cleanup EXIT

wait_for_endpoint() {
    local file=$1 pid=$2 endpoint=""
    for _ in $(seq 1 50); do
        endpoint=$(sed -n 's/^stub_server ready on //p' "$file")
        [ -n "$endpoint" ] && break
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "stub_server died before becoming ready:" >&2
            cat "$file" >&2
            exit 2
        fi
        sleep 0.1
    done
    if [ -z "$endpoint" ]; then
        echo "stub_server did not print its ready line within 5s" >&2
        exit 2
    fi
    printf '%s' "$endpoint"
}

AWS_SDK_CALL_STUB_ENDPOINT=$(wait_for_endpoint "$ready_file" "$server_pid")
AWS_SDK_CALL_STUB_ENDPOINT_B=$(wait_for_endpoint "$ready_file_b" "$server_pid_b")
export AWS_SDK_CALL_STUB_ENDPOINT AWS_SDK_CALL_STUB_ENDPOINT_B
# A required suite must EXECUTE: unittest exits 0 for an all-skipped (or matched-nothing)
# run, which would turn a renamed test file or a lost require-env into a vacuous pass.
run_required() {
    local file=$1 output="" status=0
    output=$("$UNITTEST" "$file" 2>&1) || status=$?
    printf '%s\n' "$output"
    if [ "$status" -ne 0 ]; then
        exit "$status"
    fi
    # The raw catch2 binary prints "All tests passed"; the run_tests.py wrapper the
    # extension-ci-tools Makefile builds prints a per-file summary instead, where a
    # skipped required file shows up in the "skipped" count.
    if ! printf '%s' "$output" | grep -qE 'All tests passed|ran tests: [1-9][0-9]* passed, 0 skipped'; then
        echo "FAIL: required stub suite $file executed no assertions (skipped or matched nothing)" >&2
        exit 3
    fi
}

run_required "test/sql/env/aws_sdk_lazy_init.test"
run_required "test/sql/env/aws_sdk_call_stub.test"
# Runs only against a build with -DAWS_SDK_CALL_TEST_FUNCTIONS=ON; such builds export
# DUCKDB_AWS_TEST_FUNCTIONS, which both un-gates the file and makes it REQUIRED here.
if [ -n "${DUCKDB_AWS_TEST_FUNCTIONS:-}" ]; then
    run_required "test/sql/env/aws_sdk_call_api_tests_stub.test"
else
    "$UNITTEST" "test/sql/env/aws_sdk_call_api_tests_stub.test"
fi
run_required "test/sql/env/aws_sdk_call_xml_stub.test"
run_required "test/sql/env/aws_sdk_call_unsigned_stub.test"
run_required "test/sql/env/aws_bucket_region_cache_stub.test"
run_required "test/sql/env/aws_bucket_region_cache_endpoint_scope.test"
