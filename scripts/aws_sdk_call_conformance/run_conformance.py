#!/usr/bin/env python3
"""aws_sdk_call conformance sweep: botocore as the oracle.

For every operation of every service in a botocore data directory, generate a
deterministic valid input, build the request on both sides - botocore (hook-captured,
nothing sent) and aws_sdk_call dry_run through the DuckDB CLI - canonicalize, and compare
method, URL, headers (minus signature-dependent ones) and body.

Verdicts per operation:
  PASS      the requests match
  FAIL      they differ (the first differing field is recorded)
  GATED     aws_sdk_call refused up front (trait gate / unsupported transport feature)
  EXCLUDED  neither side applies: request event streams (bidirectional), inputs the
            generator cannot build, operations botocore itself cannot serialize

Usage:
  python3 run_conformance.py --data /path/to/botocore/botocore/data \
      --duckdb build/release/duckdb --extension build/release/extension/aws/aws.duckdb_extension \
      [--services s3,sts,...] [--details out.json] [--report out.md]

AWS_DATA_PATH is set to --data so the pip-installed botocore reads the same models.
"""

import argparse
import collections
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import common  # noqa: E402
from common import (  # noqa: E402
    Unbuildable,
    canonical_body,
    canonical_headers,
    canonical_url,
    generate_inputs,
    input_has_eventstream,
    iter_services,
    load_model,
    resolved_protocol,
    unwrap_aws_chunked,
)


def _structured_body(model, operation):
    """True when the operation's HTTP body is a MODELED document the service parses: the
    serialized input shape, or a structure/document payload member. False for blob/string
    payloads, whose bytes are the caller's and must compare exactly."""
    input_ref = operation.get("input")
    if not input_ref:
        return True
    input_shape = model["shapes"].get(input_ref["shape"], {})
    payload = input_shape.get("payload")
    if not payload:
        return True
    member = input_shape.get("members", {}).get(payload, {})
    payload_shape = model["shapes"].get(member.get("shape", ""), {})
    return payload_shape.get("type") not in ("blob", "string")


def compare_requests(expected, actual, structured_body=False):
    """Every differing field between the canonicalized oracle and duckdb requests
    (one entry per header), or an empty list when they match. `structured_body` marks a
    modeled (service-parsed) body, where encoder whitespace is representation."""
    diffs = []
    if expected["method"] != actual["method"]:
        diffs.append(f"method: botocore={expected['method']} duckdb={actual['method']}")
    url_e, url_a = canonical_url(expected["url"]), canonical_url(actual["url"])
    if url_e != url_a:
        diffs.append(f"url: botocore={url_e} duckdb={url_a}")
    headers_e = canonical_headers(expected["headers"])
    headers_a = canonical_headers(actual["headers"])
    for name in sorted(set(headers_e) | set(headers_a)):
        if headers_e.get(name) != headers_a.get(name):
            diffs.append(f"header {name}: botocore={headers_e.get(name)!r} duckdb={headers_a.get(name)!r}")
    body_e = canonical_body(expected["body"], headers_e.get("content-type"), structured=structured_body)
    body_a = canonical_body(actual["body"], headers_a.get("content-type"), structured=structured_body)
    if body_e != body_a:
        diffs.append(f"body: botocore={body_e[:400]!r} duckdb={body_a[:400]!r}")
    return diffs


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", required=True, help="botocore/botocore/data directory (a checkout; the "
                        "installed package gzips its data files, which the DuckDB side cannot read)")
    parser.add_argument("--duckdb", default="build/release/duckdb")
    parser.add_argument("--extension", default="build/release/extension/aws/aws.duckdb_extension")
    parser.add_argument("--services", help="comma-separated subset")
    parser.add_argument("--inject-known-bad", action="store_true", help="META-TEST SUPPORT: corrupt the ORACLE side of the first compared case, so the comparator, the report and the nonzero exit can be verified end to end (scripts/aws_sdk_call_conformance/run_meta_tests.py)")
    parser.add_argument("--details", help="write the full per-operation JSON here")
    parser.add_argument("--report", help="write the markdown coverage tables here")
    parser.add_argument("--max-ops", type=int, help="cap operations per service (smoke runs)")
    parser.add_argument(
        "--baked",
        action="store_true",
        help="resolve models on the DuckDB side from the baked-in set (no models_source); "
        "--data must be the same botocore checkout the baked models were generated from, "
        "or differences are model-revision skew, not conformance bugs",
    )
    args = parser.parse_args()
    injected = False

    data_path = os.path.abspath(args.data)
    # Both sides read the same models: the oracle through AWS_DATA_PATH, DuckDB through
    # models_source. botocore_oracle.make_client undoes the SDK::Endpoint side effect this
    # has on endpoint resolution.
    os.environ["AWS_DATA_PATH"] = data_path

    import botocore_oracle

    session = botocore_oracle.make_session()
    only = set(args.services.split(",")) if args.services else None

    details = []
    totals = collections.Counter()
    per_protocol = collections.defaultdict(collections.Counter)
    per_service = collections.defaultdict(collections.Counter)
    gated_traits = collections.Counter()
    protocol_of = {}

    for service, version, model_path in iter_services(data_path, only):
        model = load_model(model_path)
        protocol = resolved_protocol(model)
        protocol_of[service] = protocol
        operations = sorted(model.get("operations", {}))
        if args.max_ops:
            operations = operations[: args.max_ops]

        client = None
        client_error = None
        try:
            client = botocore_oracle.make_client(session, service)
        except Exception as ex:  # noqa: BLE001
            client_error = f"{type(ex).__name__}: {ex}"

        oracle_results = {}
        duckdb_calls = []
        for op_name in operations:
            operation = model["operations"][op_name]
            record = {"service": service, "protocol": protocol, "operation": op_name}
            if input_has_eventstream(model, operation):
                record.update(verdict="EXCLUDED", reason="request event stream (bidirectional)")
                oracle_results[op_name] = record
                continue
            try:
                inputs = generate_inputs(model, operation)
            except Unbuildable as ex:
                record.update(verdict="EXCLUDED", reason=f"input not constructible: {ex}")
                oracle_results[op_name] = record
                continue
            if client_error:
                record.update(verdict="EXCLUDED", reason=f"botocore client: {client_error}")
                oracle_results[op_name] = record
                continue
            try:
                expected = botocore_oracle.oracle_request(client, model, op_name, inputs)
                # Streaming uploads: botocore's aws-chunked framing is a transport choice
                # the interpreter deliberately does not make; unwrap it for comparison.
                unwrap_aws_chunked(expected)
            except botocore_oracle.OracleError as ex:
                record.update(verdict="EXCLUDED", reason=f"botocore could not build: {ex}")
                oracle_results[op_name] = record
                continue
            record["expected"] = {
                "method": expected["method"],
                "url": expected["url"],
            }
            record["_expected_raw"] = expected
            inputs_json = json.dumps(inputs) if operation.get("input") else None
            duckdb_calls.append((op_name, f"{service} {op_name}", inputs_json))
            oracle_results[op_name] = record

        duckdb_results = {}
        if duckdb_calls:
            duckdb_results = __import__("duckdb_runner").run_batch(
                args.duckdb, os.path.abspath(args.extension), None if args.baked else data_path, duckdb_calls
            )

        for op_name in operations:
            record = oracle_results[op_name]
            expected = record.pop("_expected_raw", None)
            if record.get("verdict") is None:
                result = duckdb_results.get(op_name, {"error": "(missing)", "kind": "error"})
                if "request" in result:
                    if args.inject_known_bad and not injected:
                        injected = True
                        expected["url"] = expected["url"].rstrip("/") + "/meta-known-bad"
                        record["meta_injected"] = True
                    actual_headers = result["request"].get("headers", {})
                    actual_body = result["request"].get("body", "")
                    content_type = next((v for k, v in actual_headers.items() if k.lower() == "content-type"), "")
                    if "cbor" in content_type.lower() and actual_body:
                        # Binary bodies are base64 in call_request.body.
                        import base64 as _b64
                        actual_body = _b64.b64decode(actual_body)
                    diffs = compare_requests(expected, {
                        "method": result["request"]["method"],
                        "url": result["request"]["url"],
                        "headers": actual_headers,
                        "body": actual_body,
                    }, structured_body=_structured_body(model, model["operations"][op_name]))
                    if not diffs:
                        record["verdict"] = "PASS"
                    else:
                        record.update(verdict="FAIL", diff=diffs[0], diffs=diffs)
                else:
                    kind = result.get("kind")
                    record.update(verdict="GATED" if kind in ("gated", "unsupported") else "FAIL",
                                  reason=result.get("error", ""))
                    if kind == "gated":
                        for token in _extract_traits(result.get("error", "")):
                            gated_traits[token] += 1
                    elif kind == "unsupported":
                        gated_traits["(transport: " + _transport_reason(result.get("error", "")) + ")"] += 1
            verdict = record["verdict"]
            totals[verdict] += 1
            per_protocol[record["protocol"]][verdict] += 1
            per_protocol[record["protocol"]]["TOTAL"] += 1
            per_service[record["service"]][verdict] += 1
            per_service[record["service"]]["TOTAL"] += 1
            details.append(record)

        counts = per_service[service]
        print(f"{service} [{protocol}]: total {counts['TOTAL']} pass {counts['PASS']} "
              f"fail {counts['FAIL']} gated {counts['GATED']} excluded {counts['EXCLUDED']}",
              flush=True)

    print("\n=== totals ===")
    print(dict(totals))

    if args.details:
        with open(args.details, "w") as f:
            json.dump(details, f, indent=1)
    if args.report:
        with open(args.report, "w") as f:
            f.write(render_report(per_protocol, per_service, protocol_of, gated_traits, details))
    # Fail-closed: green CI must mean zero FAILs, never a runner that always exits 0 -
    # and a sweep that discovered zero operations proves nothing, so it fails too.
    if not totals:
        print("FAIL: zero operations discovered - check the service selection", file=sys.stderr)
        return 1
    return 1 if totals.get("FAIL") else 0


def _extract_traits(message):
    # The stable "[gated: tok1 tok2 ...]" block the trait gate appends (see
    # duckdb_runner.py); the surrounding prose is not part of the contract.
    start = message.rfind("[gated:")
    if start < 0:
        return []
    end = message.find("]", start)
    if end < 0:
        return []
    return [t for t in message[start + len("[gated:") : end].split() if t]


def _transport_reason(message):
    if "request body on HTTP" in message:
        return "body on " + message.split("request body on HTTP ")[1].split(",")[0]
    return message.splitlines()[-1][:60] if message else "?"


def render_report(per_protocol, per_service, protocol_of, gated_traits, details):
    lines = ["# aws_sdk_call conformance sweep", ""]
    lines.append("| protocol | total | pass | fail | gated | excluded |")
    lines.append("|---|---|---|---|---|---|")
    for protocol in sorted(per_protocol):
        c = per_protocol[protocol]
        lines.append(f"| {protocol} | {c['TOTAL']} | {c['PASS']} | {c['FAIL']} | {c['GATED']} | {c['EXCLUDED']} |")
    lines.append("")
    lines.append("## services with failures")
    lines.append("")
    lines.append("| service | protocol | total | pass | fail | gated | excluded |")
    lines.append("|---|---|---|---|---|---|---|")
    for service in sorted(per_service):
        c = per_service[service]
        if c["FAIL"]:
            lines.append(f"| {service} | {protocol_of[service]} | {c['TOTAL']} | {c['PASS']} | "
                         f"{c['FAIL']} | {c['GATED']} | {c['EXCLUDED']} |")
    lines.append("")
    lines.append("## gated operations by trait")
    lines.append("")
    lines.append("| trait | operations |")
    lines.append("|---|---|")
    for trait, count in gated_traits.most_common():
        lines.append(f"| `{trait}` | {count} |")
    lines.append("")
    lines.append("## first failures per service (up to 3)")
    lines.append("")
    by_service = collections.defaultdict(list)
    for record in details:
        if record["verdict"] == "FAIL":
            by_service[record["service"]].append(record)
    for service in sorted(by_service):
        for record in by_service[service][:3]:
            reason = record.get("diff") or record.get("reason", "")
            lines.append(f"- `{service} {record['operation']}`: {reason[:500]}")
    lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    sys.exit(main())
