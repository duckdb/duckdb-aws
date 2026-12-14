"""Blob-payload signature parity: one payload, three input forms, botocore as the oracle.

A blob payload (the member a REST operation binds the whole body to) travels outside the
canonical tree: by reference when the caller passes a BLOB, decoded once from base64 when it
comes as JSON text. This runner proves the forms are interchangeable on the wire, byte for
byte, for payloads that are binary (NUL, 0xff, invalid UTF-8) and large:

  blob     aws_sdk_call(op, inputs := {..., <member>: from_hex('...')})   (the SQL form)
  json     aws_sdk_call(op, inputs := '{..., "<member>": "<base64>"}')     (--cli-input-json)
  variant  aws_sdk_call(op, inputs := '<same JSON>')                         (the scalar path
           the SigV4 parity harness drives)

For every form (dry_run, nothing sent): the body is exactly the payload, content-length its
size, x-amz-content-sha256 its SHA-256 (unless the operation signs UNSIGNED-PAYLOAD), and
botocore's own signer (SigV4Auth / S3SigV4Auth), re-signing the identical wire request at the
request's own x-amz-date, produces the identical Authorization header. Across forms the URL,
the headers and the body are identical (signature-time headers aside), and the signatures
are identical whenever two forms signed within the same second.

Usage:
    python3 run_blob_payload_parity.py --duckdb build/release/duckdb \\
        --extension build/release/extension/aws/aws.duckdb_extension
"""

import argparse
import base64
import datetime
import hashlib
import json
import sys
from urllib.parse import urlsplit

import botocore.auth
from botocore.auth import S3SigV4Auth, SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials

from common import ACCESS_KEY, REGION, SECRET_KEY
from duckdb_runner import ANSI_ESCAPE, MARKER, _sql_quote, httpfs_path, run_checked_cli

#: (name, 'service kebab-op', other inputs, payload member, signer mode, signing name)
CASES = [
    # rest-xml, a streaming blob payload, the S3 family's single-encoding canonical path.
    ("s3 put-object (streaming payload)", "s3 put-object",
     {"Bucket": "examplebucket", "Key": "dir with space/payload.bin"}, "Body", "single", "s3"),
    # rest-json, a NON-streaming blob payload, double encoding.
    ("lambda invoke (payload blob)", "lambda invoke", {"FunctionName": "parity-fn"}, "Payload", "double",
     "lambda"),
    # rest-json, a streaming payload whose customization hashes the body (glacier's tree hash).
    ("glacier upload-archive (streaming payload + tree hash)", "glacier upload-archive",
     {"vaultName": "parity-vault", "accountId": "-"}, "body", "double", "glacier"),
]

#: Two payloads: every byte value (binary, invalid UTF-8), and a 3 MiB pseudo-random one.
PAYLOADS = [
    ("all-bytes", bytes(range(256)) * 4),
    ("3MiB", hashlib.sha256(b"seed").digest() * (3 * 1024 * 1024 // 32)),
]

SIGNATURE_TIME_HEADERS = {"authorization", "x-amz-date"}


def body_text(payload):
    """How call_request.body renders the payload: as is when it is UTF-8 text, else base64."""
    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError:
        return base64.b64encode(payload).decode()


def botocore_auth(request, payload, mode, signing_name):
    """botocore's Authorization for the wire request, at the request's own x-amz-date."""
    headers = {k: v for k, v in request["headers"].items() if k.lower() != "authorization"}
    url = request["url"]
    if not urlsplit(url).path:
        base, sep, query = url.partition("?")
        url = base + "/" + sep + query
    aws_request = AWSRequest(method=request["method"], url=url, headers=headers, data=payload)
    signer_cls = S3SigV4Auth if mode == "single" else SigV4Auth
    signer = signer_cls(Credentials(ACCESS_KEY, SECRET_KEY), signing_name, REGION)
    amz_date = headers["x-amz-date"]
    frozen = datetime.datetime.strptime(amz_date, "%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.timezone.utc)
    saved = botocore.auth.get_current_datetime
    botocore.auth.get_current_datetime = lambda: frozen
    try:
        signer.add_auth(aws_request)
    finally:
        botocore.auth.get_current_datetime = saved
    return aws_request.headers["Authorization"]


def struct_literal(inputs, member, payload):
    parts = [f"{k}: {_sql_quote(v)}" for k, v in inputs.items()]
    parts.append(f"{member}: from_hex('{payload.hex()}')")
    return "{" + ", ".join(parts) + "}"


def json_inputs(inputs, member, payload):
    document = dict(inputs)
    document[member] = base64.b64encode(payload).decode()
    return json.dumps(document)


def build_script(extension):
    options = f"{{dry_run: true, region: {_sql_quote(REGION)}}}"
    lines = [
        ".bail on",
        ".mode list",
        ".headers off",
        f"LOAD {_sql_quote(extension)};",
        f"LOAD {_sql_quote(httpfs_path(extension))};",
        "SET autoinstall_known_extensions=false; SET autoload_known_extensions=false;",
        "SET GLOBAL aws_default_credentials=false;",
        f"CREATE SECRET parity (TYPE aws, KEY_ID {_sql_quote(ACCESS_KEY)}, SECRET {_sql_quote(SECRET_KEY)}, "
        f"REGION {_sql_quote(REGION)});",
        ".bail off",
    ]
    keys = []
    for case_index, (_, op, inputs, member, _, _) in enumerate(CASES):
        for payload_index, (_, payload) in enumerate(PAYLOADS):
            text = json_inputs(inputs, member, payload)
            forms = {
                "blob": f"SELECT to_json(call_request)::VARCHAR FROM aws_sdk_call({_sql_quote(op)}, "
                        f"inputs := {struct_literal(inputs, member, payload)}, options := {options});",
                "json": f"SELECT to_json(call_request)::VARCHAR FROM aws_sdk_call({_sql_quote(op)}, "
                        f"inputs := {_sql_quote(text)}, options := {options});",
                "variant": f"SELECT (aws_sdk_call({_sql_quote(op)}, inputs := {_sql_quote(text)}, options := {options})"
                           f"::JSON->'call_request')::VARCHAR;",
            }
            for form, sql in forms.items():
                key = f"{case_index}/{payload_index}/{form}"
                keys.append(key)
                lines.append(f".print {MARKER}{key}")
                lines.append(sql)
    return lines, keys


def parse(stdout):
    results, current, buffer = {}, None, []

    def flush():
        if current is None:
            return
        for line in buffer:
            line = ANSI_ESCAPE.sub("", line).strip()
            if line.startswith("{"):
                try:
                    results[current] = json.loads(line)
                    return
                except ValueError:
                    pass
        results[current] = {"error": "\n".join(buffer).strip()[:600]}

    for line in stdout.splitlines():
        if line.startswith(MARKER):
            flush()
            current, buffer = line[len(MARKER):].strip(), []
        else:
            buffer.append(line)
    flush()
    return results


def lower_headers(request):
    return {k.lower(): v for k, v in request["headers"].items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--duckdb", required=True)
    parser.add_argument("--extension", required=True)
    args = parser.parse_args()

    lines, keys = build_script(args.extension)
    results = parse(run_checked_cli(args.duckdb, lines, MARKER, "blob payload parity"))

    checks, failures = 0, []

    def check(ok, label):
        nonlocal checks
        checks += 1
        if not ok:
            failures.append(label)
            print(f"FAIL {label}")

    for case_index, (name, op, _, _, mode, signing_name) in enumerate(CASES):
        for payload_index, (payload_name, payload) in enumerate(PAYLOADS):
            label = f"{name} / {payload_name}"
            requests = {}
            for form in ("blob", "json", "variant"):
                result = results.get(f"{case_index}/{payload_index}/{form}", {})
                if "error" in result or "url" not in result:
                    check(False, f"{label} [{form}]: {result.get('error', result)}")
                    continue
                requests[form] = result
                headers = lower_headers(result)
                check(result.get("body") == body_text(payload), f"{label} [{form}]: body differs from the payload")
                check(headers.get("content-length") == str(len(payload)), f"{label} [{form}]: content-length")
                sha = headers.get("x-amz-content-sha256")
                check(sha in (hashlib.sha256(payload).hexdigest(), "UNSIGNED-PAYLOAD"),
                      f"{label} [{form}]: x-amz-content-sha256 {sha} is not the payload's hash")
                expected = botocore_auth(result, payload, mode, signing_name)
                check(headers.get("authorization") == expected,
                      f"{label} [{form}]: authorization differs from botocore's\n"
                      f"    duckdb:   {headers.get('authorization')}\n    botocore: {expected}")
            if len(requests) == 3:
                reference = requests["blob"]
                for form in ("json", "variant"):
                    other = requests[form]
                    stable = lambda r: {k: v for k, v in lower_headers(r).items()
                                        if k not in SIGNATURE_TIME_HEADERS}
                    check(other["url"] == reference["url"] and other["method"] == reference["method"],
                          f"{label}: {form} url/method differs from blob")
                    check(stable(other) == stable(reference), f"{label}: {form} headers differ from blob")
                    check(other["body"] == reference["body"], f"{label}: {form} body differs from blob")
                    if lower_headers(other)["x-amz-date"] == lower_headers(reference)["x-amz-date"]:
                        check(lower_headers(other)["authorization"] == lower_headers(reference)["authorization"],
                              f"{label}: {form} signature differs from blob at the same x-amz-date")
            if not any(f.startswith(label) for f in failures):
                print(f"PASS {label} (blob = json = variant = botocore)")

    print(f"\nblob payload parity: {checks - len(failures)}/{checks} checks")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
