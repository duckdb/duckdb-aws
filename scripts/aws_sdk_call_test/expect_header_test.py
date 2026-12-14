#!/usr/bin/env python3
"""Expect: 100-continue policy test (offline: a raw socket sink, the release build).

botocore - the wire oracle - never sends Expect: 100-continue for an in-memory body, but
libcurl adds it to any POST/PUT body over its 1 MiB threshold and then stalls up to a second
waiting for a 100 the server may never send (observed as +1 s wall per large put against
servers and proxies that do not answer, and an extra round trip against ones that do). The
transport suppresses it with an empty Expect header for bodies >= 1 MiB and leaves smaller
requests byte-for-byte untouched (curl adds nothing there).

Asserts, against a sink that never answers 100:
  put 4 MiB   no 'Expect: 100-continue' on the wire, and the body follows the headers
              immediately (no ~1 s expect stall)
  put 4 KiB   no expect header of any kind (the small-call wire is unchanged)

Usage: python3 scripts/aws_sdk_call_test/expect_header_test.py [duckdb] [aws-extension]
Exit 0 = both hold.
"""
import os
import socket
import subprocess
import sys
import threading
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DUCKDB = sys.argv[1] if len(sys.argv) > 1 else os.path.join(REPO, "build/release/duckdb")
EXTENSION = sys.argv[2] if len(sys.argv) > 2 else os.path.join(
    REPO, "build/release/extension/aws/aws.duckdb_extension")


def repository_extension(name):
    for root, _, files in os.walk(os.path.join(REPO, "build/release/repository")):
        if f"{name}.duckdb_extension" in files:
            return os.path.join(root, f"{name}.duckdb_extension")
    raise RuntimeError(f"{name}.duckdb_extension not found; run make release")


HTTPFS = repository_extension("httpfs")


def run_put(size):
    """One put-object of `size` bytes into a sink that never sends 100 Continue.

    Returns (header lines, seconds between the end of the request headers and the first
    body byte)."""
    seen = {}
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve():
        conn, _ = srv.accept()
        data = b""
        while b"\r\n\r\n" not in data:
            data += conn.recv(65536)
        head, rest = data.split(b"\r\n\r\n", 1)
        seen["head"] = head.decode()
        length = int([line.split(":", 1)[1] for line in seen["head"].split("\r\n")
                      if line.lower().startswith("content-length")][0])
        got = len(rest)
        t0 = time.monotonic()
        seen["body_wait_s"] = 0.0
        while got < length:
            chunk = conn.recv(1 << 20)
            if not chunk:
                break
            if got == 0:
                seen["body_wait_s"] = time.monotonic() - t0
            got += len(chunk)
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nx-amz-request-id: t\r\n\r\n")
        conn.close()
        srv.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    sql = f"""LOAD '{HTTPFS}'; LOAD '{EXTENSION}';
SET allow_persistent_secrets=false;
CREATE SECRET s (TYPE aws, KEY_ID 'AKIDEXAMPLE', SECRET 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY', REGION 'us-east-1');
SELECT call_status.ok FROM aws_sdk_call('s3 put-object',
    inputs := {{Bucket: 'b', Key: 'k', Body: repeat('x', {size})::BLOB}},
    options := {{endpoint: 'http://127.0.0.1:{port}', region: 'us-east-1',
                 force_path_style: true, retry: 0}});"""
    result = subprocess.run(
        [DUCKDB, "-no-agent", "-csv", "-unsigned", "-no-stdin", "-init", "/dev/null", "-c", sql],
        capture_output=True, text=True, timeout=120)
    thread.join(timeout=30)
    if "head" not in seen:
        raise RuntimeError(f"sink saw no request; duckdb said: {result.stderr[-500:]}")
    if result.stdout.strip().splitlines()[-1:] != ["true"]:
        raise RuntimeError(f"put failed: {result.stdout[-200:]} {result.stderr[-500:]}")
    return seen["head"].split("\r\n"), seen["body_wait_s"]


failures = []

large_headers, large_wait = run_put(4 * 1024 * 1024)
large_expect = [line for line in large_headers if line.lower().startswith("expect")]
if any("100-continue" in line for line in large_expect):
    failures.append(f"4 MiB put sent Expect: 100-continue: {large_expect}")
# The expect stall is curl's 1 s wait for a 100 that never comes; without the header the
# body must follow the request headers within the connection's own latency.
if large_wait > 0.5:
    failures.append(f"4 MiB put body stalled {large_wait:.2f}s after the headers "
                    "(expect-100 wait still in effect?)")
print(f"4 MiB put: expect header lines {large_expect or '(none)'}, body after {large_wait * 1000:.0f} ms")

small_headers, _ = run_put(4 * 1024)
small_expect = [line for line in small_headers if line.lower().startswith("expect")]
if small_expect:
    failures.append(f"4 KiB put carries an expect header (small-call wire changed): {small_expect}")
print(f"4 KiB put: expect header lines {small_expect or '(none)'}")

if failures:
    print("FAIL")
    for failure in failures:
        print(" -", failure)
    sys.exit(1)
print("OK")
