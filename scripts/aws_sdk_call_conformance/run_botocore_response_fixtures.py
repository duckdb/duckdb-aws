#!/usr/bin/env python3
"""botocore's own response-parsing corpus as a decoder oracle.

botocore ships ~200 captured XML service responses and a set of XML/JSON error documents
(tests/unit/response_parsing/) that pin ITS parser. This runner feeds every fixture through
BOTH parsers - botocore's (at runtime, from the installed package, using the checkout's
service model) and aws_sdk_parse_response - and the canonicalized trees must agree. This
is the response-side analogue of the request sweep: real captured documents over real
models, not synthetic shapes.

The fixtures live in the botocore checkout; when the sparse worktree does not include
them they are extracted READ-ONLY via `git archive` into a temp dir.

Canonicalization bridges the two representations, never the semantics: botocore datetimes
become epoch seconds (our canonical tree carries epoch numbers), bytes become base64 text
(ours already is), ResponseMetadata is botocore-only, absent == null == empty container
on both sides (the moto sweep's rule).

    BOTOCORE_CHECKOUT=/path/to/botocore python3 run_botocore_response_fixtures.py
Exits nonzero on any unexplained mismatch; a skip needs a reason in SKIP_CASES.
"""
import argparse
import base64
import glob
import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "aws_sdk_call_test"))

from adv_lib import default_paths, parse_rows, require_paths, run_duckdb_batch, sql_quote  # noqa: E402
from common import latest_api_version  # noqa: E402

#: botocore's own skips, plus fixtures whose expectation depends on botocore-only
#: machinery; every entry carries its reason.
SKIP_CASES = {
    "s3-get-bucket-location": "botocore special-cases the payload-root LocationConstraint",
    "cloudformation-get-template": "botocore JSON-decodes TemplateBody in a handler",
}

#: The suite must stay this big (it currently compares 204 fixtures): silently dropped
#: fixtures (operation_for -> None on a model-layout change) otherwise erode it toward
#: "0 PASS, 0 FAIL" with exit 0.
MIN_COMPARED_CASES = 150


def ensure_fixtures(checkout):
    fixture_dir = os.path.join(checkout, "tests", "unit", "response_parsing")
    if os.path.isdir(fixture_dir):
        return fixture_dir, None
    tmp = tempfile.mkdtemp(prefix="botocore_fixtures_")
    # List args end to end (no shell): SQL quoting is not shell quoting - a checkout path
    # with a space or quote broke the old shell=True pipeline.
    git = subprocess.Popen(["git", "-C", checkout, "archive", "HEAD", "tests/unit/response_parsing"],
                           stdout=subprocess.PIPE)
    tar = subprocess.run(["tar", "-x", "-C", tmp], stdin=git.stdout, check=True)
    git.stdout.close()
    if git.wait() != 0:
        raise subprocess.CalledProcessError(git.returncode, "git archive")
    assert tar.returncode == 0
    return os.path.join(tmp, "tests", "unit", "response_parsing"), tmp


def load_service_model(checkout, service):
    import botocore.model
    service_dir = os.path.join(checkout, "botocore", "data", service)
    version = latest_api_version(service_dir)
    with open(os.path.join(service_dir, version, "service-2.json")) as f:
        return botocore.model.ServiceModel(json.load(f), service_name=service)


def operation_for(service_model, kebab_op):
    import botocore
    wanted = kebab_op.split("#")[0].replace("-", "_")
    for name in service_model.operation_names:
        if botocore.xform_name(name) == wanted:
            return service_model.operation_model(name)
    return None


def botocore_parse(service_model, operation_model, status, headers, body):
    from botocore import parsers
    protocol = service_model.resolved_protocol
    # identity timestamp parser, like botocore's own fixture harness: several fixtures
    # carry placeholder timestamps no parser accepts; the string survives and the
    # comparison bridges string-vs-epoch per value
    parser = parsers.PROTOCOL_PARSERS[protocol](timestamp_parser=lambda x: x)
    response = {"body": body, "status_code": status, "headers": headers}
    return parser.parse(response, operation_model.output_shape)


def canonical(node):
    """Representation-free tree: datetimes -> epoch, bytes -> b64, numbers by value,
    empty containers and nulls dropped (absent == null == empty)."""
    import datetime
    import decimal
    if isinstance(node, dict):
        out = {}
        for key, value in node.items():
            if key == "ResponseMetadata":
                continue
            rendered = canonical(value)
            if rendered is None or rendered == {} or rendered == []:
                continue
            out[key] = rendered
        return out
    if isinstance(node, list):
        return [canonical(v) for v in node]
    if isinstance(node, bytes):
        return base64.b64encode(node).decode()
    if isinstance(node, datetime.datetime):
        return round(node.timestamp(), 3)
    if isinstance(node, decimal.Decimal):
        return float(node)
    if isinstance(node, bool):
        return node
    if isinstance(node, float):
        return round(node, 6) if node == node else "NaN"
    if isinstance(node, int):
        return node
    if isinstance(node, str):
        # our tree renders timestamps as epoch NUMBERS; botocore as datetimes - both end
        # up numeric. A numeric string stays a string (it is data).
        return node
    return node

def match(expected, ours, path=""):
    """Every botocore-parsed key/value must appear in OUR tree with the same canonical
    value. OUR tree may carry EXTRA dict keys (unknown wire fields pass through where
    botocore drops them); missing or differing values are failures."""
    diffs = []
    if isinstance(expected, dict) and isinstance(ours, dict):
        for key, value in expected.items():
            if key not in ours:
                diffs.append(f"{path}.{key}: missing (botocore={json.dumps(canonical_json(value))[:120]})")
            else:
                diffs.extend(match(value, ours[key], f"{path}.{key}"))
        return diffs
    if isinstance(expected, list) and isinstance(ours, list):
        if len(expected) != len(ours):
            diffs.append(f"{path}: list length botocore={len(expected)} duckdb={len(ours)}")
            return diffs
        for index, (evalue, ovalue) in enumerate(zip(expected, ours)):
            diffs.extend(match(evalue, ovalue, f"{path}[{index}]"))
        return diffs
    evalue, ovalue = normalize_scalar(expected), normalize_scalar(ours)
    if evalue != ovalue:
        # botocore carried the raw timestamp STRING (identity parser); our canonical tree
        # carries epoch numbers - bridge when the string parses to the same instant
        if isinstance(evalue, str) and isinstance(ovalue, (int, float)):
            epoch = parse_epoch(evalue)
            if epoch is not None and abs(epoch - float(ovalue)) < 0.001:
                return diffs
        diffs.append(f"{path}: botocore={json.dumps(canonical_json(expected))[:120]} "
                     f"duckdb={json.dumps(canonical_json(ours))[:120]}")
    return diffs


def parse_epoch(text):
    try:
        from dateutil.parser import parse as dparse
        value = dparse(text)
        if value.tzinfo is None:
            import datetime
            value = value.replace(tzinfo=datetime.timezone.utc)
        return value.timestamp()
    except (ValueError, OverflowError, ImportError):
        return None


def normalize_scalar(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, float) and value == int(value):
        return int(value)
    if isinstance(value, (int, float)):
        return value
    return value


def canonical_json(value):
    try:
        json.dumps(value)
        return value
    except TypeError:
        return str(value)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--checkout", default=os.environ.get("BOTOCORE_CHECKOUT", "botocore"))
    parser.add_argument("--details", help="write per-case JSON here")
    parser.add_argument("--inject-known-bad", action="store_true",
                        help="META-TEST SUPPORT: corrupt the ORACLE side of the first "
                             "compared case, so the comparator, the report and the nonzero "
                             "exit can be verified end to end (run_meta_tests.py)")
    args = parser.parse_args()
    duckdb_cli, extension, httpfs = default_paths()
    if not require_paths((duckdb_cli, extension, httpfs)):
        return 2
    data_path = os.path.join(args.checkout, "botocore", "data")
    if not os.path.isdir(data_path):
        print(f"not a botocore checkout: {args.checkout}", file=sys.stderr)
        return 2
    fixtures, _tmp = ensure_fixtures(args.checkout)

    cases = []  # (key, service, op_model, status, headers, body)
    models = {}
    # json error documents (status 400, __headers__ key carries response headers)
    for jsonfile in sorted(glob.glob(os.path.join(fixtures, "json", "errors", "*.json"))):
        stem = os.path.splitext(os.path.basename(jsonfile))[0]
        service, _, kebab = stem.partition("-")
        if service not in models:
            models[service] = load_service_model(args.checkout, service)
        operation = operation_for(models[service], kebab)
        if operation is None:
            continue
        with open(jsonfile, "rb") as f:
            body = f.read()
        headers = {}
        if b"__headers__" in body:
            loaded = json.loads(body.decode())
            headers = loaded.pop("__headers__")
            body = json.dumps(loaded).encode()
        cases.append((f"jsonerr:{stem}", service, operation, 400, headers, body))
    for kind, status in (("responses", 200), ("errors", 400)):
        for xmlfile in sorted(glob.glob(os.path.join(fixtures, "xml", kind, "*.xml"))):
            stem = os.path.splitext(os.path.basename(xmlfile))[0]
            service, _, kebab = stem.partition("-")
            if stem.split("#")[0] in SKIP_CASES:
                continue
            if service not in models:
                models[service] = load_service_model(args.checkout, service)
            operation = operation_for(models[service], kebab)
            if operation is None:
                continue
            with open(xmlfile, "rb") as f:
                body = f.read()
            headers = {}
            cases.append((f"{kind}:{stem}", service, operation, status, headers, body))

    # our side: one CLI batch over every fixture
    batch = []
    for stem, service, operation, status, headers, body in cases:
        # the fixture filename carries botocore's own kebab spelling (DescribeDBInstances
        # -> describe-db-instances); deriving it from PascalCase gets runs of capitals wrong
        kebab_op = stem.split(":", 1)[1].partition("-")[2].split("#")[0]
        sql = (f"SELECT to_json(t)::VARCHAR FROM (SELECT aws_sdk_parse_response("
               f"'{service} {kebab_op}', {status}, {sql_quote(json.dumps(headers))}, "
               f"{sql_quote(base64.b64encode(body).decode())}, true, "
               f"{sql_quote(data_path)})::JSON AS p) t")
        batch.append((stem, sql))
    outputs = run_duckdb_batch(duckdb_cli, extension, httpfs, batch, create_secret=False)

    passed, failed, skipped = 0, 0, 0
    injected = False
    records = []
    for stem, service, operation, status, headers, body in cases:
        reason = SKIP_CASES.get(stem.split(":", 1)[1].split("#")[0])
        if reason:
            skipped += 1
            continue
        expected = canonical(botocore_parse(models[service], operation, status, headers, body))
        rows = parse_rows(outputs.get(stem, []))
        tree = (rows[0].get("p") if rows else None) or {}
        error_text = "" if rows else "\n".join(outputs.get(stem, []))[:300]
        if status >= 300:
            ours = {"Error": {"Code": tree.get("error_code"), "Message": tree.get("error_message")}}
            expected = {"Error": {k: v for k, v in (expected.get("Error") or {}).items()
                                  if k in ("Code", "Message")}}
        else:
            ours = canonical(tree.get("output") if isinstance(tree, dict) else {})
        if args.inject_known_bad and not injected and isinstance(expected, dict):
            # Injected AFTER the error-case reshaping above, so the corruption reaches the
            # comparator whatever the fixture kind (META-injected wrong oracle expectation).
            injected = True
            expected = dict(expected)
            expected["MetaKnownBad"] = "injected"
        diffs = match(expected, ours) if rows else [f"no parse output: {error_text}"]
        records.append({"case": stem, "diffs": diffs})
        if diffs:
            failed += 1
            print(f"FAIL {stem}")
            for diff in diffs[:6]:
                print(f"     {diff}")
        else:
            passed += 1
    print(f"\nbotocore response fixtures: {passed} PASS, {failed} FAIL, {skipped} SKIP "
          f"(of {len(cases)})")
    if args.details:
        with open(args.details, "w") as f:
            json.dump(records, f, indent=1)
    # A minimum-case floor: operation_for() returning None silently drops a fixture, so a
    # model-layout or naming change could erode the suite to "0 PASS, 0 FAIL" and exit 0.
    # The corpus currently yields 204 comparable fixtures.
    if passed + failed < MIN_COMPARED_CASES:
        print(f"FAIL: only {passed + failed} comparable fixtures (floor {MIN_COMPARED_CASES}) - "
              f"fixture discovery or operation mapping eroded", file=sys.stderr)
        return 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
