#!/usr/bin/env python3
"""Backoff-schedule test for the aws_sdk_call retry loop (offline, stub-backed).

The default schedule is botocore's STANDARD retry mode: full-jitter exponential backoff,
delay = min(cap, rand() * base * 2^(attempt-1)) with base 1 s and cap 20 s, 3 attempts.
'legacy' keeps the fixed (jitterless) schedule earlier releases used: base 100 ms, cap
1.6 s. Both are configurable through options.retry := {mode, max_attempts, base, cap}.

The schedule is observable because (a) the jitter source is injectable - the
DUCKDB_AWS_SDK_RETRY_JITTER env seam pins rand() to a fixed factor - and (b) the stub
records the monotonic arrival time of every request (stub-transport-stats.request_times).
Each case drives the stub's 'throttle-<k>' GetCredentials scenario (k 429s, then 200) and
asserts the inter-request gaps, with wide tolerances: what distinguishes the modes is the
curve (200/400 ms vs 100/200 ms vs ~0), not millisecond precision.

Usage: python3 scripts/aws_sdk_call_test/retry_backoff_test.py \
           [duckdb-binary] [aws-extension-path]
Exit 0 = all assertions hold.
"""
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

PRELUDE = """
LOAD '{extension}';
SET allow_persistent_secrets=false;
CREATE SECRET fixture_secret (
    TYPE aws,
    KEY_ID 'AKIDEXAMPLE',
    SECRET 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY',
    REGION 'us-east-1'
);
"""

CALL = ("SELECT call_status.ok, call_status.attempts "
        "FROM aws_sdk_call('redshift-serverless get-credentials', "
        "inputs := {{workgroupName: '{workgroup}'}}, "
        "options := {{endpoint: '{endpoint}', region: 'us-east-1', retry: {retry}}});")


def run_sql(sql, jitter):
    with tempfile.NamedTemporaryFile("w", suffix=".sql", delete=False) as handle:
        handle.write(sql)
        path = handle.name
    env = dict(os.environ)
    env["DUCKDB_AWS_SDK_RETRY_JITTER"] = jitter
    try:
        proc = subprocess.run([DUCKDB, "-unsigned", "-no-stdin", "-init", "/dev/null",
                               "-f", path], capture_output=True, text=True, timeout=300,
                              env=env)
        if proc.returncode != 0:
            raise AssertionError(f"duckdb failed:\n{proc.stdout}\n{proc.stderr}")
        return proc.stdout
    finally:
        os.unlink(path)


def stats(endpoint):
    with urllib.request.urlopen(endpoint + "/stub-transport-stats", timeout=10) as reply:
        return json.loads(reply.read())


def reset(endpoint):
    with urllib.request.urlopen(endpoint + "/stub-reset", timeout=10) as reply:
        reply.read()


def check_gaps(label, endpoint, expected):
    """Assert the gaps between consecutive request arrivals, ±(50% + 80 ms)."""
    times = stats(endpoint)["request_times"]
    if len(times) != len(expected) + 1:
        print(f"FAIL: {label}: {len(times)} requests arrived, expected {len(expected) + 1}")
        return 1
    gaps = [times[i + 1] - times[i] for i in range(len(times) - 1)]
    for gap, want in zip(gaps, expected):
        if abs(gap - want) > want * 0.5 + 0.08:
            print(f"FAIL: {label}: gaps {['%.3f' % g for g in gaps]}, expected ~{expected}")
            return 1
    print(f"ok: {label}: gaps {['%.3f' % g for g in gaps]} ~ {expected}")
    return 0


def main():
    stub = subprocess.Popen([sys.executable, STUB, "0"], stdout=subprocess.PIPE, text=True)
    try:
        line = stub.stdout.readline()
        if not line.startswith("stub_server ready on "):
            raise AssertionError(f"stub did not become ready: {line!r}")
        endpoint = line.split()[-1].strip()
        prelude = PRELUDE.format(extension=EXTENSION)
        failures = 0

        def case(label, workgroup, retry, jitter, expected_gaps, expected_attempts):
            nonlocal failures
            reset(endpoint)
            out = run_sql(prelude + CALL.format(endpoint=endpoint, workgroup=workgroup,
                                                retry=retry), jitter)
            if f"| {expected_attempts} " not in out and f"| {expected_attempts} |" not in out:
                print(f"FAIL: {label}: attempts != {expected_attempts}:\n{out}")
                failures += 1
            failures += check_gaps(label, endpoint, expected_gaps)

        # Standard mode, pinned jitter 1.0: the full curve min(cap, base * 2^(n-1)).
        case("standard base=200ms jitter=1", "throttle-2",
             "{mode: 'standard', max_attempts: 3, base: '200ms', cap: '20s'}",
             "1.0", [0.2, 0.4], 3)

        # Full jitter means jitter 0 collapses every delay to ~0.
        case("standard base=200ms jitter=0", "throttle-2",
             "{mode: 'standard', max_attempts: 3, base: '200ms', cap: '20s'}",
             "0.0", [0.0, 0.0], 3)

        # The cap bounds the second delay (400 ms curve, 250 ms cap).
        case("standard cap=250ms", "throttle-2",
             "{mode: 'standard', max_attempts: 3, base: '200ms', cap: '250ms'}",
             "1.0", [0.2, 0.25], 3)

        # The DEFAULT schedule is standard with base 1 s: jitter 0.25 -> 250/500 ms.
        # (The pre-parity schedule was a fixed 100/200 ms here - 'standard' must scale
        # from botocore's 1 s base, not from the legacy 100 ms one.)
        case("default mode, default base", "throttle-2",
             "{max_attempts: 3}", "0.25", [0.25, 0.5], 3)

        # Legacy mode reproduces the old fixed schedule and ignores the jitter seam.
        case("legacy", "throttle-2",
             "{mode: 'legacy', max_attempts: 3}", "1.0", [0.1, 0.2], 3)

        # max_attempts is botocore counting: 2 = one retry only; the stub then answers
        # the second call of the pair, so the call still ends ok with attempts=2.
        case("max_attempts=2", "throttle-1",
             "{mode: 'standard', max_attempts: 2, base: '100ms', cap: '20s'}",
             "1.0", [0.1], 2)

        # The plain integer form `retry: N` means N retries BEYOND the first attempt =
        # N+1 attempts, on the default standard schedule (base 1 s; jitter 0.5 -> 500 ms,
        # 1 s). The bench's attempt accounting depends on this.
        case("retry: 2 = 3 attempts", "throttle-2", 2, "0.5", [0.5, 1.0], 3)

        # retry: 0 = exactly one attempt, no backoff: the throttled first answer is final.
        case("retry: 0 = 1 attempt", "throttle-1", 0, "1.0", [], 1)

        # A retried PUT re-signs (fresh X-Amz-Date) but must not re-buffer its body: the
        # 4 MiB BLOB input is the shared payload every attempt sends by reference, so the
        # body-stats counters (DUCKDB_AWS_BODY_STATS) report NO payload-sized copy even
        # across a 503 SlowDown -> 200 retry, and the stub's ETag proves the retry carried
        # every byte.
        reset(endpoint)
        payload = 4 * 1024 * 1024
        sql = (prelude + "SELECT call_status.ok, call_status.attempts, ETag "
               "FROM aws_sdk_call('s3 put-object', inputs := {Bucket: 'pool-bucket', "
               f"Key: 'slowdown-once.bin', Body: repeat('x', {payload})::BLOB}}, "
               f"options := {{endpoint: '{endpoint}', region: 'us-east-1', "
               "force_path_style: true});")
        with tempfile.NamedTemporaryFile("w", suffix=".sql", delete=False) as handle:
            handle.write(sql)
            path = handle.name
        env = dict(os.environ, DUCKDB_AWS_SDK_RETRY_JITTER="0.0", DUCKDB_AWS_BODY_STATS="1")
        try:
            proc = subprocess.run([DUCKDB, "-unsigned", "-no-agent", "-csv", "-no-stdin", "-init",
                                   "/dev/null", "-f", path], capture_output=True, text=True,
                                  timeout=300, env=env)
        finally:
            os.unlink(path)
        copies = [line for line in proc.stderr.splitlines() if line.startswith("aws_body_stats copy")]
        if proc.returncode != 0 or f"true,2,\"\"\"len-{payload}\"\"\"" not in proc.stdout:
            print(f"FAIL: retried put: expected ok, attempts=2, ETag len-{payload}:\n"
                  f"{proc.stdout[-500:]}\n{proc.stderr[-500:]}")
            failures += 1
        elif copies:
            print(f"FAIL: retried put made payload copies: {copies}")
            failures += 1
        else:
            print("ok: retried 4 MiB put: attempts=2, full body re-sent, no payload copies")

        if failures:
            sys.exit(1)
        print("retry_backoff_test: all cases passed")
    finally:
        stub.terminate()
        stub.wait()


if __name__ == "__main__":
    main()
