#!/usr/bin/env python3
"""Run the official AWS protocol test suites against the aws_sdk_call interpreter.

botocore ships the suites as data (tests/unit/protocols/{input,output}/*.json): each case
carries a self-contained model, the call parameters, and the exact expected request
(method/uri/headers/body) or the expected parsed result for a given response. This runner
writes every suite's model as a service-2.json under a temp models directory, drives the
interpreter through the DuckDB CLI - dry_run for the input direction,
aws_sdk_parse_response() for the output direction - and compares.

Verdicts: PASS, FAIL, GATED (the trait gate refused: the case uses a trait the interpreter
does not implement - correct behavior, counted separately), SKIP (cases botocore itself
ignores via protocol-tests-ignore-list.json, or case forms the runner does not drive).

Usage:
  python3 run_protocol_vectors.py --vectors /path/to/botocore/tests/unit/protocols \
      [--duckdb build/release/duckdb] [--extension .../aws.duckdb_extension] \
      [--protocols rest-json,query] [--details out.json]
"""

import argparse
import base64
import collections
import json
import os
import subprocess
import sys
import tempfile
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from common import canonical_xml, decode_cbor, _normalize_numbers  # noqa: E402
from duckdb_runner import BATCH_COMPLETE, run_checked_cli  # noqa: E402

MARKER = "###VECTOR-CASE### "

# Stable capability-reason contract (see duckdb_runner.py): "[gated: ...]" for trait-gate
# refusals, the "Not implemented Error" type prefix for every other capability refusal.
GATED_MARKER = "[gated:"
NOT_IMPLEMENTED_MARKER = "Not implemented Error"


def _sql_quote(text):
    return "'" + text.replace("'", "''") + "'"


# ---------------------------------------------------------------------------
# Shape-aware parameter/result conversion
# ---------------------------------------------------------------------------


def params_to_cli_json(shapes, shape_name, value):
    """Vector params -> the interpreter's --cli-input-json forms (blobs base64)."""
    if value is None:
        return None
    shape = shapes[shape_name]
    stype = shape.get("type")
    if shape.get("document"):
        return value
    if stype == "structure":
        members = shape.get("members", {})
        return {
            name: params_to_cli_json(shapes, members[name]["shape"], child)
            for name, child in value.items()
            if name in members
        }
    if stype == "list":
        return [params_to_cli_json(shapes, shape["member"]["shape"], item) for item in value]
    if stype == "map":
        return {k: params_to_cli_json(shapes, shape["value"]["shape"], v) for k, v in value.items()}
    if stype == "blob":
        return base64.b64encode(value.encode() if isinstance(value, str) else value).decode()
    return value


def normalize_result(shapes, shape_name, value, from_wire):
    """Both sides of an output comparison into one space: blobs as raw text, timestamps as
    floats, numbers normalized. from_wire marks the interpreter's canonical tree (blobs are
    base64, timestamps may still be ISO/rfc822 strings)."""
    if value is None:
        return None
    shape = shapes.get(shape_name, {})
    stype = shape.get("type")
    if shape.get("document"):
        return _normalize_numbers(value)
    if stype == "structure":
        if not isinstance(value, dict):
            return value  # degraded wire form; compare raw
        members = shape.get("members", {})
        result = {}
        for name, child in value.items():
            if name in members:
                result[name] = normalize_result(shapes, members[name]["shape"], child, from_wire)
        return result
    if stype == "list":
        if not isinstance(value, list):
            return value
        return [normalize_result(shapes, shape["member"]["shape"], item, from_wire) for item in value]
    if stype == "map":
        if not isinstance(value, dict):
            return value
        return {k: normalize_result(shapes, shape["value"]["shape"], v, from_wire) for k, v in value.items()}
    if stype == "blob":
        if from_wire:
            try:
                return base64.b64decode(value).decode("utf-8", "replace")
            except Exception:  # noqa: BLE001
                return value
        return value if isinstance(value, str) else value.decode("utf-8", "replace")
    if stype == "timestamp":
        return _parse_timestamp(value)
    if stype == "boolean":
        if isinstance(value, str):
            return value == "true"
        return value
    if stype in ("integer", "long", "short", "byte"):
        return int(value) if not isinstance(value, bool) else value
    if stype in ("float", "double", "bigdecimal"):
        import math
        number = float(value)
        if math.isnan(number):
            return "NaN"
        if math.isinf(number):
            return "Infinity" if number > 0 else "-Infinity"
        return _normalize_numbers(number)
    if stype in ("string", "character") and shape.get("jsonvalue"):
        pass
    return _normalize_numbers(value)


def _parse_timestamp(value):
    import email.utils
    from datetime import datetime, timezone

    if isinstance(value, (int, float)):
        return _normalize_numbers(float(value))
    text = str(value)
    try:
        return _normalize_numbers(float(text))
    except ValueError:
        pass
    try:
        dt = datetime.strptime(text.replace("+00:00", "Z"), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return _normalize_numbers(dt.timestamp())
    except ValueError:
        pass
    try:
        dt = datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
        return _normalize_numbers(dt.timestamp())
    except ValueError:
        pass
    try:
        return _normalize_numbers(datetime.fromisoformat(text).timestamp())
    except ValueError:
        pass
    try:
        parsed = email.utils.parsedate_to_datetime(text)
        return _normalize_numbers(parsed.timestamp())
    except ValueError:
        return text  # not a recognized timestamp rendering: compare as-is


# ---------------------------------------------------------------------------
# Body comparison for the input direction
# ---------------------------------------------------------------------------


def compare_body(expected, actual, content_type, protocol):
    if expected is None:
        expected = ""
    exp = expected if isinstance(expected, bytes) else expected.encode()
    act = actual if isinstance(actual, bytes) else actual.encode()
    if not exp and not act:
        return None
    ct = (content_type or "").lower()
    if protocol in ("query", "ec2") or "x-www-form-urlencoded" in ct:
        pe = sorted(urllib.parse.parse_qsl(exp.decode(), keep_blank_values=True))
        pa = sorted(urllib.parse.parse_qsl(act.decode(), keep_blank_values=True))
        if pe != pa:
            return f"form body: expected {pe[:6]} got {pa[:6]}"
        return None
    if "cbor" in ct or protocol == "smithy-rpc-v2-cbor":
        de = json.dumps(_normalize_numbers(decode_cbor(exp)), sort_keys=True) if exp else ""
        da = json.dumps(_normalize_numbers(decode_cbor(act)), sort_keys=True) if act else ""
        if de != da:
            return f"cbor body: expected {de[:200]} got {da[:200]}"
        return None
    if "json" in ct or (exp[:1] == b"{"):
        try:
            je = json.dumps(_normalize_numbers(json.loads(exp)), sort_keys=True) if exp.strip() else ""
            ja = json.dumps(_normalize_numbers(json.loads(act)), sort_keys=True) if act.strip() else ""
            if je != ja:
                return f"json body: expected {je[:200]} got {ja[:200]}"
            return None
        except ValueError:
            pass
    if exp.lstrip()[:1] == b"<":
        xe, xa = canonical_xml(exp), canonical_xml(act)
        if xe != xa:
            return f"xml body: expected {str(xe)[:200]} got {str(xa)[:200]}"
        return None
    if exp != act:
        return f"raw body: expected {exp[:120]!r} got {act[:120]!r}"
    return None


def compare_input_case(case, result, protocol):
    serialized = case["serialized"]
    request = result["request"]
    diffs = []
    if serialized.get("method") and serialized["method"] != request["method"]:
        diffs.append(f"method: expected {serialized['method']} got {request['method']}")
    # The expected uri is path(+query); the interpreter URL carries scheme://host too.
    parts = urllib.parse.urlsplit(request["url"])
    got_path = parts.path or "/"
    want = serialized.get("uri", "/")
    want_split = urllib.parse.urlsplit(want)
    if want_split.path != got_path:
        diffs.append(f"path: expected {want_split.path} got {got_path}")
    want_query = sorted(want_split.query.split("&")) if want_split.query else []
    got_query = sorted(parts.query.split("&")) if parts.query else []
    if want_query != got_query:
        diffs.append(f"query: expected {want_query[:6]} got {got_query[:6]}")
    headers = {k.lower(): v for k, v in request.get("headers", {}).items()}

    def _norm_ct(value):
        # Current botocore (the real-wire oracle) sends '; charset=utf-8' on form bodies;
        # the vectors predate it.
        return value.replace("; charset=utf-8", "") if isinstance(value, str) else value

    for name, value in (serialized.get("headers") or {}).items():
        got = headers.get(name.lower())
        if isinstance(value, str) and isinstance(got, str) and "," in value:
            # botocore joins header lists with ',' while the vectors write ', '; its own
            # runner normalizes list headers the same way before comparing.
            value = value.replace(", ", ",")
            got = got.replace(", ", ",")
        if name.lower() == "content-type":
            # The same exemptions botocore's own vector runner applies: it sends no
            # Content-Type for rest-xml, and none for non-JSON rest-json payloads - the
            # interpreter mirrors the real wire (the all-services sweep), not the vectors.
            if protocol == "rest-xml":
                continue
            if protocol == "rest-json" and value != "application/json":
                continue
            value, got = _norm_ct(value), _norm_ct(got)
        if got != value:
            diffs.append(f"header {name}: expected {value!r} got {got!r}")
    for name in serialized.get("forbidHeaders", []):
        if name.lower() in headers:
            diffs.append(f"forbidden header present: {name}")
    for name in serialized.get("requireHeaders", []):
        if name.lower() not in headers:
            diffs.append(f"required header missing: {name}")
    if "body" in serialized:
        body = request.get("body", "")
        if "cbor" in headers.get("content-type", "") and body:
            body = base64.b64decode(body)
            expected_body = base64.b64decode(serialized.get("body") or "")
        else:
            expected_body = serialized.get("body") or ""
        body_diff = compare_body(expected_body, body, headers.get("content-type"), protocol)
        if body_diff:
            diffs.append(body_diff)
    return diffs


# ---------------------------------------------------------------------------
# Driving the CLI
# ---------------------------------------------------------------------------


def classify_error(text):
    if GATED_MARKER in text or NOT_IMPLEMENTED_MARKER in text:
        return "GATED"
    return "FAIL"


def run_cli(duckdb_cli, extension, statements):
    # Never fall back to the host's real credential chain: the fake-key secret signs everything.
    lines = [".bail off", ".mode list", ".headers off", f"LOAD {_sql_quote(os.path.abspath(extension))};",
             "SET GLOBAL aws_default_credentials=false;",
             "CREATE SECRET vector_secret (TYPE aws, KEY_ID 'AKIDEXAMPLE', "
             "SECRET 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY');"]
    for key, sql in statements:
        lines.append(f".print {MARKER}{key}")
        lines.append(sql)
    stdout = run_checked_cli(duckdb_cli, lines, MARKER, "protocol-vector batch")
    outputs = collections.defaultdict(list)
    current = None
    for line in stdout.splitlines():
        if line.startswith(MARKER):
            current = line[len(MARKER):].strip()
            if current == BATCH_COMPLETE:
                current = None
        elif current is not None:
            outputs[current].append(line)
    return outputs


def extract_json(lines):
    for line in lines:
        line = line.strip()
        if line.startswith("{"):
            try:
                return json.loads(line)
            except ValueError:
                continue
    return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--vectors", required=True, help="botocore tests/unit/protocols directory")
    parser.add_argument("--duckdb", default="build/release/duckdb")
    parser.add_argument("--extension", default="build/release/extension/aws/aws.duckdb_extension")
    parser.add_argument("--protocols", help="comma-separated subset (file stems, e.g. rest-json,query)")
    parser.add_argument("--details", help="write per-case JSON here")
    args = parser.parse_args()

    with open(os.path.join(args.vectors, "protocol-tests-ignore-list.json")) as f:
        ignore = json.load(f)
    ignored_suites = {d: set() for d in ("input", "output")}
    ignored_cases = {d: set() for d in ("input", "output")}
    general = ignore.get("general", {})
    for direction in ("input", "output"):
        ignored_suites[direction].update(general.get(direction, {}).get("suites", []))
        ignored_cases[direction].update(general.get(direction, {}).get("cases", []))
    for proto_ignore in ignore.get("protocols", {}).values():
        for direction in ("input", "output"):
            ignored_suites[direction].update(proto_ignore.get(direction, {}).get("suites", []))
            ignored_cases[direction].update(proto_ignore.get(direction, {}).get("cases", []))

    only = set(args.protocols.split(",")) if args.protocols else None
    results = []
    counts = collections.Counter()
    per_file = collections.defaultdict(collections.Counter)

    with tempfile.TemporaryDirectory(prefix="aws_sdk_vectors_") as tmp:
        models_dir = os.path.join(tmp, "models")
        statements = []
        case_index = {}

        for direction in ("input", "output"):
            directory = os.path.join(args.vectors, direction)
            for filename in sorted(os.listdir(directory)):
                if not filename.endswith(".json"):
                    continue
                stem = filename[: -len(".json")]
                if only and stem not in only:
                    continue
                with open(os.path.join(directory, filename)) as f:
                    suites = json.load(f)
                for suite_idx, suite in enumerate(suites):
                    service = f"vt{direction[0]}{stem.replace('-', '').replace('_', '').replace('.', '')}{suite_idx:03d}".lower()
                    metadata = dict(suite.get("metadata", {}))
                    metadata.setdefault("endpointPrefix", "vectors")
                    metadata.setdefault("apiVersion", "2020-01-01")
                    operations = {}
                    for case in suite.get("cases", []):
                        given = dict(case.get("given", {}))
                        if metadata.get("protocol") == "query" and "output" in given:
                            # Real C2J query models always declare a resultWrapper; the
                            # vectors' responses are wrapped the same way but omit the key.
                            output = dict(given["output"])
                            output.setdefault("resultWrapper", given.get("name", "Op") + "Result")
                            given["output"] = output
                        operations.setdefault(given.get("name", "Op"), given)
                    model = {
                        "version": "2.0",
                        "metadata": metadata,
                        "operations": operations,
                        "shapes": suite.get("shapes", {}),
                    }
                    service_dir = os.path.join(models_dir, service, "2020-01-01")
                    os.makedirs(service_dir, exist_ok=True)
                    with open(os.path.join(service_dir, "service-2.json"), "w") as f:
                        json.dump(model, f)

                    suite_ignored = suite.get("description", "") in ignored_suites[direction]
                    for case_idx, case in enumerate(suite.get("cases", [])):
                        key = f"{direction}:{stem}:{suite_idx}:{case_idx}"
                        record = {
                            "direction": direction,
                            "file": stem,
                            "id": case.get("id", ""),
                            "description": case.get("description", ""),
                        }
                        case_index[key] = (record, suite, case)
                        if suite_ignored or case.get("id") in ignored_cases[direction]:
                            record["verdict"] = "SKIP"
                            record["reason"] = "on botocore's protocol-tests-ignore-list"
                            continue
                        op_name = case.get("given", {}).get("name", "Op")
                        if direction == "input":
                            params = params_to_cli_json(suite.get("shapes", {}),
                                                        case["given"].get("input", {}).get("shape", ""),
                                                        case.get("params")) if case["given"].get("input") else None
                            inputs_sql = _sql_quote(json.dumps(params)) if params is not None else "NULL"
                            sql = (f"SELECT aws_sdk_call({_sql_quote(service + ' ' + op_name)}, inputs := {inputs_sql}, options := "
                                   f"{{dry_run: true, region: 'us-west-2', models_source: {_sql_quote(models_dir)}, "
                                   f"endpoint: 'https://example.com'}})::JSON::VARCHAR;")
                        else:
                            response = case.get("response", {})
                            body = response.get("body", "")
                            headers = response.get("headers", {})
                            ct = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
                            is_binary = "cbor" in ct.lower() or "cbor" in stem
                            body_sql = _sql_quote(body if is_binary else body)
                            sql = (f"SELECT aws_sdk_parse_response({_sql_quote(service + ' ' + op_name)}, "
                                   f"{response.get('status_code', 200)}, {_sql_quote(json.dumps(headers))}, "
                                   f"{body_sql}, {'true' if is_binary else 'false'}, {_sql_quote(models_dir)});")
                        statements.append((key, sql))

        outputs = run_cli(args.duckdb, args.extension, statements)

        for key, (record, suite, case) in case_index.items():
            if record.get("verdict") == "SKIP":
                pass
            else:
                lines = outputs.get(key, [])
                payload = extract_json(lines)
                direction = record["direction"]
                protocol = suite.get("metadata", {}).get("protocol", record["file"])
                if direction == "input":
                    if payload and "call_request" in payload:
                        diffs = compare_input_case(case, {"request": payload["call_request"]}, protocol)
                        if diffs:
                            record.update(verdict="FAIL", reason="; ".join(diffs)[:500])
                        else:
                            record["verdict"] = "PASS"
                    else:
                        text = "\n".join(lines).strip()
                        record.update(verdict=classify_error(text), reason=text[:300])
                else:
                    if payload is None:
                        text = "\n".join(lines).strip()
                        record.update(verdict=classify_error(text), reason=text[:300])
                    elif "error" in case or "errorCode" in case:
                        want = case.get("errorCode", "")
                        got = payload.get("error_code", "")
                        if want and want == got:
                            record["verdict"] = "PASS"
                        else:
                            record.update(verdict="FAIL", reason=f"expected error code {want!r} got {payload}"[:300])
                    elif "output" in payload:
                        shapes = suite.get("shapes", {})
                        out_shape = case.get("given", {}).get("output", {}).get("shape", "")
                        want = normalize_result(shapes, out_shape, case.get("result", {}), from_wire=False)
                        got = normalize_result(shapes, out_shape, payload["output"], from_wire=True)
                        if json.dumps(want, sort_keys=True) == json.dumps(got, sort_keys=True):
                            record["verdict"] = "PASS"
                        else:
                            record.update(verdict="FAIL",
                                          reason=f"expected {json.dumps(want, sort_keys=True)[:200]} "
                                                 f"got {json.dumps(got, sort_keys=True)[:200]}")
                    else:
                        record.update(verdict=classify_error(json.dumps(payload)), reason=str(payload)[:300])
            counts[record["verdict"]] += 1
            per_file[f"{record['direction']}/{record['file']}"][record["verdict"]] += 1
            results.append(record)

    print(dict(counts))
    for name in sorted(per_file):
        print(f"  {name}: {dict(per_file[name])}")
    if args.details:
        with open(args.details, "w") as f:
            json.dump(results, f, indent=1)
    # Fail-closed: green CI must mean zero FAILs, never a runner that always exits 0 -
    # and a suite that DISCOVERED zero cases proves nothing, so it fails too (a vectors
    # checkout path or layout change must not erode this suite to a vacuous pass).
    if not results:
        print("FAIL: zero protocol-vector cases discovered - check --vectors", file=sys.stderr)
        return 1
    return 1 if counts.get("FAIL") else 0


if __name__ == "__main__":
    sys.exit(main())
