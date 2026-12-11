#!/usr/bin/env python3
"""botocore's smoke-test call list as an aws_sdk_call live canary.

tests/integration/test_smoke.py holds botocore's own "can we talk to every service"
matrix: one cheap read-only operation per service (SMOKE_TESTS) and one call that must
produce a MODELED error (ERROR_TESTS). This runner lifts both tables from the checkout at
runtime (ast parse - no execution of the test module, no botocore session) and drives the
same calls through aws_sdk_call.

LIVE-GATED: it sends real requests with the ambient credential chain, so it only runs
with AWS_SDK_CALL_SMOKE_LIVE=1 (and an optional AWS_SMOKE_TEST_SERVICES CSV subset);
otherwise it prints the inventory and exits 0. --list dumps the operations (the
emulator sweep's success-payload subset is picked from this list).
"""
import ast
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "aws_sdk_call_test"))
from adv_lib import Suite, default_paths, parse_rows, require_paths, run_duckdb_batch, sql_quote  # noqa: E402


def load_tables(checkout):
    """SMOKE_TESTS / ERROR_TESTS from the checkout, via git (sparse worktrees lack the
    file) and ast.literal_eval (never execute test code)."""
    source = subprocess.run(
        ["git", "-C", checkout, "show", "HEAD:tests/integration/test_smoke.py"],
        capture_output=True, text=True, check=True).stdout
    tree = ast.parse(source)
    tables = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                and isinstance(node.targets[0], ast.Name) \
                and node.targets[0].id in ("SMOKE_TESTS", "ERROR_TESTS"):
            tables[node.targets[0].id] = _safe_eval(node.value)
    return tables.get("SMOKE_TESTS", {}), tables.get("ERROR_TESTS", {})


def _safe_eval(node):
    """literal_eval plus constant-folded binary ops ('x' * 40 appears in the table)."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mult, ast.Add)):
        left, right = _safe_eval(node.left), _safe_eval(node.right)
        return left * right if isinstance(node.op, ast.Mult) else left + right
    if isinstance(node, ast.Dict):
        return {_safe_eval(k): _safe_eval(v) for k, v in zip(node.keys, node.values)}
    if isinstance(node, ast.List):
        return [_safe_eval(v) for v in node.elts]
    return ast.literal_eval(node)


def kebab(name):
    out = []
    for index, ch in enumerate(name):
        if ch.isupper() and index and (not name[index - 1].isupper()
                                       or (index + 1 < len(name) and name[index + 1].islower())):
            out.append("-")
        out.append(ch.lower())
    return "".join(out)


def main():
    checkout = os.environ.get("BOTOCORE_CHECKOUT", "botocore")
    smoke, errors = load_tables(checkout)
    subset = os.environ.get("AWS_SMOKE_TEST_SERVICES", "")
    if subset:
        wanted = set(subset.split(","))
        smoke = {k: v for k, v in smoke.items() if k in wanted}
        errors = {k: v for k, v in errors.items() if k in wanted}

    if "--list" in sys.argv:
        for service, ops in sorted(smoke.items()):
            for op, inputs in sorted(ops.items()):
                print(f"{service} {kebab(op)}\t{json.dumps(inputs)}")
        return 0

    total_ops = sum(len(ops) for ops in smoke.values()) + sum(len(ops) for ops in errors.values())
    if os.environ.get("AWS_SDK_CALL_SMOKE_LIVE") != "1":
        print(f"SKIP: live smoke canary ({len(smoke)} services, {total_ops} operations) - "
              "set AWS_SDK_CALL_SMOKE_LIVE=1 in a credentialed environment to run")
        return 0

    duckdb_cli, extension, httpfs = default_paths()
    if not require_paths((duckdb_cli, extension, httpfs)):
        return 2
    region = os.environ.get("AWS_SMOKE_TEST_REGION", "us-east-1")
    suite = Suite()
    batch = []
    for service, ops in sorted(smoke.items()):
        for op, inputs in sorted(ops.items()):
            key = f"smoke:{service}:{op}"
            batch.append((key, f"SELECT to_json(t)::VARCHAR FROM (SELECT aws_sdk_call("
                               f"'{service} {kebab(op)}', inputs := {sql_quote(json.dumps(inputs))}, options := "
                               f"{{region: {sql_quote(region)}, retry: 1, paginate: false}})::JSON AS v) t"))
    for service, ops in sorted(errors.items()):
        for op, inputs in sorted(ops.items()):
            key = f"error:{service}:{op}"
            batch.append((key, f"SELECT to_json(t)::VARCHAR FROM (SELECT aws_sdk_call("
                               f"'{service} {kebab(op)}', inputs := {sql_quote(json.dumps(inputs))}, options := "
                               f"{{region: {sql_quote(region)}, retry: 1, paginate: false}})::JSON AS v) t"))
    # the LIVE canary signs with the ambient chain: the default lazy secret handles it
    outputs = run_duckdb_batch(duckdb_cli, extension, httpfs,
                               batch, create_secret=False,
                               extra_setup=["SET GLOBAL aws_default_credentials=true;"])
    for key, _ in batch:
        rows = parse_rows(outputs.get(key, []))
        status = ((rows[0].get("v") or {}).get("call_status") or {}) if rows else {}
        text = " ".join(outputs.get(key, []))[:200]
        # The stable capability-reason contract (see duckdb_runner.py).
        gated = "[gated:" in text or "Not implemented Error" in text
        if gated:
            print(f"GATED {key}")
            continue
        if key.startswith("smoke:"):
            suite.check(key, status.get("ok") is True, f"expected ok, got {text}")
        else:
            suite.check(key, status.get("ok") is False and status.get("code"),
                        f"expected a MODELED error, got {text}")
    return suite.finish()


if __name__ == "__main__":
    sys.exit(main())
