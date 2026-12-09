#!/usr/bin/env python3
"""Copy-count test for the aws_sdk_call body path (offline: a local moto, the release build).

With DUCKDB_AWS_BODY_STATS=1 the extension counts every payload-sized (>= 1 MiB) copy by site
(src/include/aws_body_stats.hpp); the JSON document model counts its own payload-sized string
copies. Counts are deterministic, so this asserts the EXACT set of copies each path may make
for a 4 MiB payload - any new copy, and any payload that slips back into the canonical JSON
tree (a json.* site), fails the test:

  put (BLOB input, sent)          no payload copy at all (the query's own value is sent)
  put (JSON text, base64, sent)   json.parse_string x1 (reading the input text) and
                                  request.base64_decode x1 (decoded once, into the body)
  put (BLOB input, dry_run)       request.dry_run_value x1 (the displayed call_request.body)
  get (columns)                   response.receive x1 (the transport's receive buffer - the
                                  floor; no regrowth, no base64, no tree, no Value, no vector
                                  copy: the BLOB column points into that buffer)
  get (variant)                   response.receive x1 and response.variant_value x1 (the BLOB
                                  the VARIANT is built from); no tree, no base64

Usage: python3 scripts/aws_sdk_call_test/body_copy_count_test.py [duckdb] [aws-extension]
Exit 0 = every count is as expected.
"""
import base64
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DUCKDB = sys.argv[1] if len(sys.argv) > 1 else os.path.join(REPO, "build/release/duckdb")
EXTENSION = sys.argv[2] if len(sys.argv) > 2 else os.path.join(
    REPO, "build/release/extension/aws/aws.duckdb_extension")
PAYLOAD_BYTES = 4 * 1024 * 1024


def repository_extension(name):
    for root, _, files in os.walk(os.path.join(REPO, "build/release/repository")):
        if f"{name}.duckdb_extension" in files:
            return os.path.join(root, f"{name}.duckdb_extension")
    raise RuntimeError(f"{name}.duckdb_extension not found; run make release")


def start_moto():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    proc = subprocess.Popen([sys.executable, "-m", "moto.server", "-p", str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    endpoint = f"http://127.0.0.1:{port}"
    for _ in range(200):
        try:
            urllib.request.urlopen(endpoint + "/moto-api/data.json", timeout=1).read()
            return proc, endpoint
        except Exception:
            time.sleep(0.05)
    proc.terminate()
    raise RuntimeError("moto did not come up")


def run(sql, stats):
    with tempfile.NamedTemporaryFile("w", suffix=".sql", delete=False) as handle:
        handle.write(sql)
        path = handle.name
    env = dict(os.environ)
    env.pop("DUCKDB_AWS_BODY_STATS", None)
    if stats:
        env["DUCKDB_AWS_BODY_STATS"] = "1"
    try:
        proc = subprocess.run([DUCKDB, "-no-agent", "-csv", "-unsigned", "-no-stdin", "-init", "/dev/null",
                               "-f", path], capture_output=True, text=True, env=env, timeout=300)
    finally:
        os.unlink(path)
    if proc.returncode != 0 or "false" in proc.stdout:
        raise AssertionError(f"query failed:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}")
    copies = {}
    for line in proc.stderr.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] == "aws_body_stats" and parts[1] == "copy":
            fields = dict(p.split("=", 1) for p in parts[3:])
            copies[parts[2]] = int(fields["count"])
    return proc.stdout, copies


def main():
    moto, endpoint = start_moto()
    prelude = "\n".join([
        f"LOAD '{repository_extension('httpfs')}';",
        f"LOAD '{repository_extension('json')}';",
        f"LOAD '{EXTENSION}';",
        "SET allow_persistent_secrets = false;",
        "CREATE SECRET s (TYPE aws, KEY_ID 'AKIDEXAMPLE', SECRET 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY', "
        "REGION 'us-east-1');", ""])
    opts = f"{{endpoint: '{endpoint}', region: 'us-east-1', force_path_style: true, max_body_size: 100000000}}"
    blob = f"repeat('x', {PAYLOAD_BYTES})::BLOB"
    b64 = base64.b64encode(b"x" * PAYLOAD_BYTES).decode()
    json_inputs = '{"Bucket": "copies", "Key": "json", "Body": "' + b64 + '"}'
    cases = [
        ("put (BLOB input, sent)",
         f"SELECT call_status.ok FROM aws_sdk_call('s3 put-object', inputs := {{Bucket: 'copies', Key: 'blob', "
         f"Body: {blob}}}, options := {opts});", {}),
        ("put (JSON text, base64, sent)",
         f"SELECT call_status.ok FROM aws_sdk_call('s3 put-object', inputs := '{json_inputs}', options := {opts});",
         {"json.parse_string": 1, "request.base64_decode": 1}),
        ("put (BLOB input, dry_run)",
         f"SELECT call_status.ok FROM aws_sdk_call('s3 put-object', inputs := {{Bucket: 'copies', Key: 'dry', "
         f"Body: {blob}}}, options := {{region: 'us-east-1', dry_run: true}});", {"request.dry_run_value": 1}),
        ("get (columns)",
         f"SELECT call_status.ok, octet_length(Body) FROM aws_sdk_call('s3 get-object', "
         f"inputs := {{Bucket: 'copies', Key: 'blob'}}, options := {opts});", {"response.receive": 1}),
        ("get (variant)",
         f"SELECT call_status.ok FROM aws_sdk_call('s3 get-object', output_format := 'variant', "
         f"inputs := {{Bucket: 'copies', Key: 'blob'}}, options := {opts});",
         {"response.receive": 1, "response.variant_value": 1}),
    ]
    failures = 0
    try:
        run(prelude + f"SELECT call_status.ok FROM aws_sdk_call('s3 create-bucket', inputs := {{Bucket: 'copies'}}, "
            f"options := {opts});", stats=False)
        for label, sql, expected in cases:
            out, copies = run(prelude + sql, stats=True)
            if label == "get (columns)" and str(PAYLOAD_BYTES) not in out:
                print(f"FAIL {label}: the body did not round-trip ({out.strip()[-200:]})")
                failures += 1
            if copies == expected:
                print(f"ok   {label}: {expected or 'no payload copies'}")
            else:
                print(f"FAIL {label}: payload copies {copies}, expected {expected}")
                failures += 1
    finally:
        moto.terminate()
        moto.wait()
    if failures:
        sys.exit(1)
    print("body_copy_count_test: all paths at their expected copy counts")


if __name__ == "__main__":
    main()
