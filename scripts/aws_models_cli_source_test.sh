#!/usr/bin/env bash
# The documented flow for the aws_sdk_models_source='cli' sqllogictests: build the fixture
# environment the search path reads - a fake HOME with ~/.aws/models, AWS_DATA_PATH with an
# absolute and a RELATIVE entry, and a fake AWS CLI v2 install reached through a symlinked
# `aws` on PATH - run test/sql/aws_sdk_models_cli.test under it, then run
# test/sql/aws_sdk_models_cli_absent.test with a PATH holding no `aws` at all. Everything is
# offline and self-contained; nothing outside the fixture directory is read.
#
#   scripts/aws_models_cli_source_test.sh [unittest-binary]
set -euo pipefail

cd "$(dirname "$0")/.."
UNITTEST="${1:-build/release/test/unittest}"

fixture=$(mktemp -d)
# The relative AWS_DATA_PATH entry resolves against the unittest's working directory (the
# repo root, where this script cd's the runs below); keep it under build/ so a crashed run
# leaves no stray tree in the checkout.
rel_entry="build/aws_cli_fixture_rel"
cleanup() {
    rm -rf "$fixture" "$rel_entry"
}
trap cleanup EXIT

# One tiny json-protocol service per searched location; the targetPrefix names where the
# model came from, so the tests can see which folder won.
write_service() { # <dir> <service> <targetPrefix>
    local dir="$1/$2/2024-01-01"
    mkdir -p "$dir"
    cat > "$dir/service-2.json" <<EOF
{
 "version": "2.0",
 "metadata": {
  "apiVersion": "2024-01-01",
  "endpointPrefix": "$2",
  "jsonVersion": "1.1",
  "protocol": "json",
  "serviceFullName": "CLI-source fixture service $2",
  "serviceId": "$3",
  "signatureVersion": "v4",
  "targetPrefix": "$3",
  "uid": "$2-2024-01-01"
 },
 "operations": {
  "GetThing": {
   "name": "GetThing",
   "http": {"method": "POST", "requestUri": "/"},
   "input": {"shape": "GetThingRequest"}
  }
 },
 "shapes": {
  "GenericString": {"type": "string"},
  "GetThingRequest": {"type": "structure", "members": {"Name": {"shape": "GenericString"}}}
 }
}
EOF
}

# ~/.aws/models under the fixture HOME: its own service, plus the copy of 'shadowed' that
# must win over the CLI's (first folder carrying a service wins).
write_service "$fixture/home/.aws/models" homesvc HomeSvc
write_service "$fixture/home/.aws/models" shadowed FromHome

# AWS_DATA_PATH: one absolute entry - shaped like a git CHECKOUT of botocore, so the
# aws_sdk_models_sources() botocore_version probe has a HEAD to read - and one relative
# entry.
write_service "$fixture/checkout/botocore/data" datasvc DataSvc
mkdir -p "$fixture/checkout/.git/refs/heads"
printf 'ref: refs/heads/main\n' > "$fixture/checkout/.git/HEAD"
printf '0123456789abcdef0123456789abcdef01234567\n' > "$fixture/checkout/.git/refs/heads/main"
write_service "$rel_entry" relsvc RelSvc

# The fake CLI v2 install: the binary and its data directory live in dist/, and the `aws`
# on PATH is a symlink into it - exactly the official installer layout, so the resolver's
# symlink handling is exercised. The binary is never executed; it only needs to exist.
mkdir -p "$fixture/cli/dist" "$fixture/cli/bin"
printf '#!/bin/sh\nexit 0\n' > "$fixture/cli/dist/aws"
chmod +x "$fixture/cli/dist/aws"
ln -s ../dist/aws "$fixture/cli/bin/aws"
write_service "$fixture/cli/dist/awscli/botocore/data" clionly CliOnly
write_service "$fixture/cli/dist/awscli/botocore/data" shadowed FromCli

run_required() { # <test file> [env...]
    local file=$1
    shift
    local output="" status=0
    output=$(env "$@" "$UNITTEST" "$file" 2>&1) || status=$?
    printf '%s\n' "$output"
    if [ "$status" -ne 0 ]; then
        exit "$status"
    fi
    # unittest exits 0 for an all-skipped run; a lost require-env must not pass vacuously.
    # The raw catch2 binary prints "All tests passed"; duckdb's run_tests.py wrapper prints
    # a per-file summary instead, where a skipped required file shows up in the "skipped" count.
    if ! printf '%s' "$output" | grep -qE 'All tests passed|ran tests: [1-9][0-9]* passed, 0 skipped'; then
        echo "required suite $file did not pass (skipped or matched nothing)" >&2
        exit 3
    fi
}

echo "== cli source against the fixture environment"
run_required test/sql/aws_sdk_models_cli.test \
    AWS_SDK_CLI_MODELS_FIXTURE="$fixture" \
    HOME="$fixture/home" \
    AWS_DATA_PATH="$fixture/checkout/botocore/data:$rel_entry" \
    PATH="$fixture/cli/bin:$PATH"

echo "== cli source with no CLI on PATH"
# Only the test runner's own interpreter stays reachable: duckdb's unittest is a Python
# script, so PATH must still resolve python3, while no directory on it may hold an `aws`.
mkdir -p "$fixture/nobin"
python_dir=$(dirname "$(command -v python3)")
if [ -x "$python_dir/aws" ]; then
    echo "python3 shares its directory with an aws executable; cannot isolate the no-CLI case" >&2
    exit 4
fi
run_required test/sql/aws_sdk_models_cli_absent.test \
    AWS_SDK_CLI_MODELS_ABSENT=1 \
    HOME="$fixture/home" \
    AWS_DATA_PATH="" \
    PATH="$fixture/nobin:$python_dir"

echo "aws_models_cli_source_test: all suites passed"
