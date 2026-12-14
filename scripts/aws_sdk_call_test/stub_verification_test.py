#!/usr/bin/env python3
"""The stub's signature verification must FAIL closed on the s3tables surface.

It used to answer requests whose Authorization was missing, malformed, scoped to another
service or signed with an unknown key id as if they were verified - so a client that
stopped signing (or signed with the wrong scope) kept every s3tables stub test green.
This check starts the stub and asserts each of those is a 403, that a non-s3tables route
stays lenient, and that /stub-reset clears scenario state.

Usage: python3 scripts/aws_sdk_call_test/stub_verification_test.py [port]
Exits 0 on PASS, 1 on FAIL.
"""
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 18969
BASE = f"http://127.0.0.1:{PORT}"

stub = subprocess.Popen([sys.executable, "scripts/aws_sdk_call_test/stub_server.py", str(PORT)])
try:
    for _ in range(50):
        try:
            urllib.request.urlopen(BASE + "/stub-reset", timeout=1)
            break
        except OSError:
            time.sleep(0.1)

    failures = []

    def expect(name, url, headers, want_status, want_substring=""):
        request = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                status, body = response.status, response.read().decode()
        except urllib.error.HTTPError as error:
            status, body = error.code, error.read().decode()
        if status != want_status or want_substring not in body:
            failures.append(f"{name}: got {status} {body[:200]!r}, wanted {want_status} "
                            f"containing {want_substring!r}")

    auth = ("AWS4-HMAC-SHA256 Credential={key}/20240101/us-east-1/{service}/aws4_request, "
            "SignedHeaders=host, Signature=" + "0" * 64)
    expect("missing auth", BASE + "/buckets", {}, 403, "missing or malformed Authorization")
    expect("malformed auth", BASE + "/buckets", {"Authorization": "Bearer nope"}, 403,
           "missing or malformed Authorization")
    expect("wrong scope", BASE + "/buckets",
           {"Authorization": auth.format(key="AKIDEXAMPLE", service="execute-api")}, 403,
           "not s3tables")
    expect("unknown key id", BASE + "/buckets",
           {"Authorization": auth.format(key="AKIDUNKNOWN", service="s3tables")}, 403,
           "unknown access key id")
    # A correctly-scoped known key with a wrong signature is still rejected.
    expect("bad signature", BASE + "/buckets",
           {"Authorization": auth.format(key="AKIDEXAMPLE", service="s3tables"),
            "x-amz-date": "20240101T000000Z"}, 403, "signature mismatch")
    # Non-s3tables routes stay lenient: the query/rest-xml/json surfaces are reachable
    # unsigned (their tests sign anyway; verification there is out of this stub's scope).
    expect("lenient elsewhere", BASE + "/workgroups", {}, 200, "WorkGroups")
    expect("reset", BASE + "/stub-reset", {}, 200, "reset")

    if failures:
        print("FAIL:")
        for failure in failures:
            print(" ", failure)
        sys.exit(1)
    print("PASS: stub signature verification fails closed on the s3tables surface")
    sys.exit(0)
finally:
    stub.terminate()
    stub.wait()
