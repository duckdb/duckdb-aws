#!/usr/bin/env python3
"""Run the official smithy endpoint-rules test vectors against the aws_sdk_call rules
engine.

The vectors (trait smithy.rules#endpointTests) are not in botocore's data; they ship with
the Smithy JSON AST models of aws-sdk-js-v3 (codegen/sdk-codegen/aws-models/<service>.json).
Each case gives raw ruleset parameters and the expected endpoint URL (plus properties/
headers) or the expected error message. The engine is driven through the
aws_sdk_resolve_endpoint() scalar with the SAME ruleset revision the vectors were written
for? No - with the botocore checkout's ruleset; a handful of mismatches from revision skew
between the two repositories is possible and reported as such.

Usage:
  python3 run_endpoint_tests.py --models /path/to/aws-sdk-js-v3/codegen/sdk-codegen/aws-models \
      --data /path/to/botocore/botocore/data \
      --duckdb build/release/duckdb --extension build/release/extension/aws/aws.duckdb_extension \
      [--services sts,s3] [--details out.json]
"""

import argparse
import collections
import json
import os
import subprocess
import sys

from duckdb_runner import BATCH_COMPLETE, run_checked_cli

MARKER = "###ENDPOINT-CASE### "


def _sql_quote(text):
    return "'" + text.replace("'", "''") + "'"


def load_cases(models_dir, only=None):
    """[(service, case_dict)] for every endpointTests case; service = botocore dir name."""
    cases = []
    for filename in sorted(os.listdir(models_dir)):
        if not filename.endswith(".json"):
            continue
        service = filename[: -len(".json")]
        if only and service not in only:
            continue
        try:
            with open(os.path.join(models_dir, filename)) as f:
                doc = json.load(f)
        except ValueError:
            continue
        for shape in doc.get("shapes", {}).values():
            if shape.get("type") != "service":
                continue
            tests = shape.get("traits", {}).get("smithy.rules#endpointTests")
            if tests:
                for case in tests.get("testCases", []):
                    cases.append((service, case))
    return cases


def compare_auth_schemes(properties, got):
    """Assert the expected sigv4 authScheme's signing properties against the engine's
    output. The engine reports the scheme it would sign with (sigv4 preferred), so a
    sigv4a-only expectation is checked via the sigv4aOnly flag."""
    schemes = properties.get("authSchemes") or []
    if not schemes:
        return []
    sigv4 = next((s for s in schemes if s.get("name") == "sigv4"), None)
    diffs = []
    if sigv4 is None:
        if all(s.get("name") == "sigv4a" for s in schemes) and not got.get("sigv4aOnly"):
            diffs.append("expected a sigv4a-only resolution, engine did not flag it")
        return diffs
    for vector_key, engine_key in (("signingName", "signingName"), ("signingRegion", "signingRegion")):
        want = sigv4.get(vector_key)
        if want is not None and got.get(engine_key) != want:
            diffs.append(f"authSchemes {vector_key}: expected {want!r} got {got.get(engine_key)!r}")
    want_dde = sigv4.get("disableDoubleEncoding")
    if want_dde is not None and bool(got.get("disableDoubleEncoding")) != want_dde:
        diffs.append(f"authSchemes disableDoubleEncoding: expected {want_dde} "
                     f"got {got.get('disableDoubleEncoding')}")
    return diffs


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--models", required=True, help="aws-sdk-js-v3 codegen/sdk-codegen/aws-models")
    parser.add_argument("--data", required=True, help="botocore/botocore/data (the rulesets the engine reads)")
    parser.add_argument("--duckdb", default="build/release/duckdb")
    parser.add_argument("--extension", default="build/release/extension/aws/aws.duckdb_extension")
    parser.add_argument("--services", help="comma-separated subset")
    parser.add_argument("--inject-known-bad", action="store_true", help="META-TEST SUPPORT: corrupt the ORACLE side of the first compared case, so the comparator, the report and the nonzero exit can be verified end to end (scripts/aws_sdk_call_conformance/run_meta_tests.py)")
    parser.add_argument("--details", help="write the per-case JSON here")
    args = parser.parse_args()
    injected = False

    only = set(args.services.split(",")) if args.services else None
    cases = load_cases(args.models, only)
    data_path = os.path.abspath(args.data)

    # The engine resolves a service through its botocore model dir; skip vector services
    # that have no counterpart in the botocore checkout.
    known = {name for name in os.listdir(data_path) if os.path.isdir(os.path.join(data_path, name))}

    lines = [
        ".bail off",
        ".mode list",
        ".headers off",
        f"LOAD {_sql_quote(os.path.abspath(args.extension))};",
    ]
    runnable = []
    skipped = 0
    for index, (service, case) in enumerate(cases):
        if service not in known:
            skipped += 1
            continue
        params = case.get("params")
        if params is None:
            # operationInputs-style cases need full client/operation binding; out of scope.
            skipped += 1
            continue
        runnable.append((index, service, case))
        lines.append(f".print {MARKER}{index}")
        lines.append(
            f"SELECT aws_sdk_resolve_endpoint({_sql_quote(service)}, {_sql_quote(json.dumps(params))}, "
            f"{_sql_quote(data_path)});"
        )
    stdout = run_checked_cli(args.duckdb, lines, MARKER, "endpoint-vector batch")
    outputs = {}
    current = None
    for line in stdout.splitlines():
        if line.startswith(MARKER):
            key = line[len(MARKER):].strip()
            if key == BATCH_COMPLETE:
                current = None
                continue
            current = int(key)
            outputs[current] = []
        elif current is not None:
            outputs[current].append(line)

    results = []
    counts = collections.Counter()
    per_service = collections.defaultdict(collections.Counter)
    for index, service, case in runnable:
        raw = "\n".join(outputs.get(index, [])).strip()
        got = None
        for line in raw.splitlines():
            line = line.strip()
            if line.startswith("{"):
                try:
                    got = json.loads(line)
                    break
                except ValueError:
                    continue
        record = {"service": service, "documentation": case.get("documentation", ""), "params": case.get("params")}
        expect = case.get("expect", {})
        if got is None:
            record.update(verdict="FAIL", reason=f"no engine output: {raw[:200]}")
        elif "error" in expect:
            if "error" in got and expect["error"] in got["error"]:
                record["verdict"] = "PASS"
            else:
                record.update(verdict="FAIL", reason=f"expected error {expect['error']!r}, got {got}")
        elif "endpoint" in expect:
            want_url = expect["endpoint"].get("url")
            if args.inject_known_bad and not injected:
                injected = True
                want_url = (want_url or "") + "/meta-known-bad"
                record["meta_injected"] = True
            if got.get("url") == want_url:
                record["verdict"] = "PASS"
                # The expected authSchemes properties (signingName, signingRegion,
                # disableDoubleEncoding) are part of the contract: a URL can match while
                # the request would be mis-signed (a regression the suite once caught).
                diffs = compare_auth_schemes(expect["endpoint"].get("properties", {}), got)
                # Expected headers are part of the contract too; the engine reports every
                # value of a repeated name as a list, exactly the vectors' shape.
                want_headers = expect["endpoint"].get("headers") or {}
                got_headers = got.get("headers") or {}
                for name, values in want_headers.items():
                    if got_headers.get(name) != values:
                        diffs.append(f"header {name}: expected {values!r} got {got_headers.get(name)!r}")
                if diffs:
                    record.update(verdict="FAIL", reason="; ".join(diffs))
            else:
                record.update(verdict="FAIL", reason=f"expected {want_url}, got {got.get('url') or got.get('error')}")
        else:
            record.update(verdict="SKIP", reason="no expectation")
        counts[record["verdict"]] += 1
        per_service[service][record["verdict"]] += 1
        results.append(record)

    print(f"cases: {len(cases)} runnable: {len(runnable)} skipped(no-params/unknown-service): {skipped}")
    print(dict(counts))
    failing_services = {s: dict(c) for s, c in per_service.items() if c["FAIL"]}
    for service in sorted(failing_services):
        print(" ", service, failing_services[service])
    if args.details:
        with open(args.details, "w") as f:
            json.dump(results, f, indent=1)
    # Fail-closed: green CI must mean zero FAILs, never a runner that always exits 0 -
    # and zero runnable cases proves nothing, so it fails too.
    if not runnable:
        print("FAIL: zero endpoint-vector cases were runnable - check --models/--data", file=sys.stderr)
        return 1
    return 1 if counts.get("FAIL") else 0


if __name__ == "__main__":
    sys.exit(main())
