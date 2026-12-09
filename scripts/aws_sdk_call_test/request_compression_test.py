#!/usr/bin/env python3
"""requestcompression test (offline: dry_run plus the local stub; nothing leaves 127.0.0.1).

cloudwatch PutMetricData models `requestcompression: {encodings: [gzip]}`. botocore's
rules (compress.py), which the interpreter mirrors:
  - gzip when the serialized body is at least request_min_compression_size_bytes
    (default 10240, valid 0..1048576) and disable_request_compression is not set;
  - Content-Encoding: gzip (appended to an existing value);
  - compression runs before checksums and signing, so the signature covers the gzip bytes;
  - AWS_DISABLE_REQUEST_COMPRESSION / AWS_REQUEST_MIN_COMPRESSION_SIZE_BYTES configure it
    when the call does not.

Cases: the decompressed dry_run body must equal the uncompressed one byte-for-byte; the
threshold is inclusive; both options and both env variables work; and an executed call
reaches the stub gzipped, where it decodes to the full MetricData list.

Usage: python3 scripts/aws_sdk_call_test/request_compression_test.py [duckdb] [aws-extension]
Exit 0 = all assertions hold.
"""
import base64
import gzip
import json
import os
import subprocess
import sys
import tempfile
import urllib.request

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DUCKDB = sys.argv[1] if len(sys.argv) > 1 else os.path.join(REPO, "build/release/duckdb")
EXTENSION = sys.argv[2] if len(sys.argv) > 2 else os.path.join(
    REPO, "build/release/extension/aws/aws.duckdb_extension")
STUB = os.path.join(REPO, "scripts/aws_sdk_call_test/stub_server.py")

PRELUDE = f"""
LOAD '{EXTENSION}';
SET allow_persistent_secrets=false;
CREATE SECRET s (TYPE aws, KEY_ID 'AKIDEXAMPLE', SECRET 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY', REGION 'us-east-1');
"""


def inputs(metrics):
    """A PutMetricData input with `metrics` datapoints (~70 serialized bytes each)."""
    items = ", ".join(f"{{MetricName: 'm{i:05d}', \"Value\": {i}.5}}" for i in range(metrics))
    return f"{{Namespace: 'Duck/Test', MetricData: [{items}]}}"


def run(sql, env=None):
    with tempfile.NamedTemporaryFile("w", suffix=".sql", delete=False) as handle:
        handle.write(PRELUDE + sql)
        path = handle.name
    try:
        proc = subprocess.run([DUCKDB, "-unsigned", "-no-agent", "-json", "-no-stdin", "-init", "/dev/null",
                               "-f", path], capture_output=True, text=True, timeout=300,
                              env=dict(os.environ, **(env or {})))
    finally:
        os.unlink(path)
    if proc.returncode != 0:
        raise AssertionError(f"duckdb failed:\n{proc.stdout[-2000:]}\n{proc.stderr[-2000:]}")
    rows = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line.startswith("["):
            # Only the query's own rows: the prelude's CREATE SECRET prints a Success row.
            rows.extend(row for row in json.loads(line) if "Success" not in row)
    return rows


def dry_run(metrics, options="", env=None):
    rows = run("SELECT call_request.headers AS headers, call_request.body AS body "
               f"FROM aws_sdk_call('cloudwatch put-metric-data', inputs := {inputs(metrics)}, "
               f"options := {{dry_run: true, region: 'us-east-1'{options}}});", env)
    headers = rows[0]["headers"]
    encoding = headers.get("content-encoding")
    body = rows[0]["body"]
    raw = base64.b64decode(body) if encoding == "gzip" else body.encode()
    return encoding, raw, int(headers.get("content-length", "0"))


def main():
    failures = 0

    def check(label, condition, detail=""):
        nonlocal failures
        print(f"{'ok  ' if condition else 'FAIL'} {label}{'' if condition else ': ' + detail}")
        failures += not condition

    # The uncompressed reference body and its size decide the threshold cases below.
    _, plain, _ = dry_run(400, ", disable_request_compression: true")
    big = len(plain)
    check("400 datapoints serialize above the 10240-byte default", big >= 10240, f"{big} bytes")

    encoding, wire, length = dry_run(400)
    check("over the threshold: Content-Encoding gzip", encoding == "gzip", f"encoding={encoding}")
    check("the gzip body decompresses to the uncompressed body byte-for-byte",
          encoding == "gzip" and gzip.decompress(wire) == plain)
    check("Content-Length is the compressed size", length == len(wire) and length < big,
          f"content-length={length} wire={len(wire)} plain={big}")

    encoding, _, _ = dry_run(5)
    check("under the threshold: sent as is", encoding is None, f"encoding={encoding}")

    # The threshold is inclusive (botocore: min_size <= body_size).
    _, small_plain, _ = dry_run(5, ", disable_request_compression: true")
    exact = len(small_plain)
    encoding, _, _ = dry_run(5, f", request_min_compression_size_bytes: {exact}")
    check("min size == body size compresses (inclusive)", encoding == "gzip", f"encoding={encoding}")
    encoding, _, _ = dry_run(5, f", request_min_compression_size_bytes: {exact + 1}")
    check("min size == body size + 1 does not", encoding is None, f"encoding={encoding}")

    encoding, _, _ = dry_run(400, ", disable_request_compression: true")
    check("options.disable_request_compression", encoding is None, f"encoding={encoding}")
    encoding, _, _ = dry_run(400, env={"AWS_DISABLE_REQUEST_COMPRESSION": "true"})
    check("AWS_DISABLE_REQUEST_COMPRESSION=true", encoding is None, f"encoding={encoding}")
    encoding, _, _ = dry_run(5, env={"AWS_REQUEST_MIN_COMPRESSION_SIZE_BYTES": "0"})
    check("AWS_REQUEST_MIN_COMPRESSION_SIZE_BYTES=0", encoding == "gzip", f"encoding={encoding}")
    encoding, _, _ = dry_run(400, ", disable_request_compression: false",
                             env={"AWS_DISABLE_REQUEST_COMPRESSION": "true"})
    check("the option outranks the environment", encoding == "gzip", f"encoding={encoding}")

    # An invalid env threshold errors like botocore's InvalidConfigError - a typo'd
    # value must not silently keep the default.
    def expect_env_error(value, fragment):
        try:
            dry_run(400, env={"AWS_REQUEST_MIN_COMPRESSION_SIZE_BYTES": value})
        except AssertionError as error:
            return fragment in str(error)
        return False

    check("non-integer env threshold errors",
          expect_env_error("10kb", "must be an integer"))
    check("out-of-range env threshold errors",
          expect_env_error("2000000", "must be between 0 and 1048576"))
    check("negative env threshold errors",
          expect_env_error("-1", "must be between 0 and 1048576"))

    # An operation WITHOUT the trait is never compressed, whatever the size.
    rows = run("SELECT call_request.headers AS headers FROM aws_sdk_call('cloudwatch list-metrics', "
               f"inputs := {{Namespace: '{'x' * 20000}'}}, "
               "options := {dry_run: true, region: 'us-east-1', request_min_compression_size_bytes: 0});")
    check("no trait, no compression", "content-encoding" not in rows[0]["headers"], str(rows[0]["headers"]))

    # Executed against the stub: the gzipped body arrives and decodes to every datapoint.
    stub = subprocess.Popen([sys.executable, STUB, "0"], stdout=subprocess.PIPE, text=True)
    try:
        endpoint = stub.stdout.readline().split()[-1].strip()
        rows = run("SELECT call_status.ok AS ok, call_status.http_status AS status "
                   f"FROM aws_sdk_call('cloudwatch put-metric-data', inputs := {inputs(400)}, "
                   f"options := {{endpoint: '{endpoint}', region: 'us-east-1'}});")
        with urllib.request.urlopen(endpoint + "/stub-last-metric-data", timeout=10) as reply:
            seen = json.loads(reply.read())
        check("executed call ok", rows[0]["ok"] is True, str(rows))
        check("the stub received gzip and decoded all 400 datapoints",
              seen.get("content_encoding") == "gzip" and seen.get("metric_count") == 400
              and seen.get("decoded_bytes") == big and seen.get("wire_bytes", big) < big, str(seen))
    finally:
        stub.terminate()
        stub.wait()

    if failures:
        sys.exit(1)
    print("request_compression_test: all cases passed")


if __name__ == "__main__":
    main()
