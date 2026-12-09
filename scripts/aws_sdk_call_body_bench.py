#!/usr/bin/env python3
"""aws_sdk_call body-path benchmark: large request and response payloads, offline.

Reproduces the large-body numbers of the aws-via-duckdb benchmark without a network: every
arm is a fresh DuckDB CLI process (the release build), its CPU (user + sys) read from the
child's rusage, the arms interleaved so machine load drifts across all of them alike.

  put_dry_blob   dry-run s3 put-object, Body a BLOB inside a STRUCT input (the SQL form)
  put_dry_json   dry-run s3 put-object, inputs as JSON text with a base64 Body (the
                 --cli-input-json form the botocore shim sends)
  put_live_blob  the same BLOB put-object sent to a local moto server
  get_typed      s3 get-object from moto, columns mode (the Body column)
  get_variant    the same object, output_format := 'variant'
  read_blob      httpfs read_blob of the same object (the floor a get should approach)
  small_dry      N dry-run sts get-caller-identity calls (the small-call path)
  small_live     N sts get-caller-identity calls to moto

Put arms are reported net of a control process that builds the same constant (the BLOB,
or the JSON text with its base64), so only the call's own cost remains; get arms net of a
control that loads the extension and creates the secret.

    python3 scripts/aws_sdk_call_body_bench.py [--mb 100] [--reps 3] [--small-calls 200]
        [--stats] [--json out.json] [--arms put_dry_blob,get_typed,...]

--stats additionally runs each arm once with DUCKDB_AWS_BODY_STATS=1 and prints the copy
counts and phase CPU the extension reports (src/include/aws_body_stats.hpp).

Needs: build/release (duckdb CLI + aws extension, httpfs in build/release/repository) and
pip moto. Binds only 127.0.0.1. Run it under a memory ceiling on a shared machine, e.g.
`ulimit -v 12000000` (the 100 MB arms peak at a few hundred MB).
"""
import argparse
import json
import os
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DUCKDB = os.path.join(REPO, "build/release/duckdb")
EXTENSION = os.path.join(REPO, "build/release/extension/aws/aws.duckdb_extension")
LOCAL_REPO = os.path.join(REPO, "build/release/repository")

ALL_ARMS = ["put_dry_blob", "put_dry_json", "put_live_blob", "get_typed", "get_variant", "read_blob",
            "small_dry", "small_live"]


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Moto:
    def __init__(self):
        self.port = free_port()
        self.endpoint = f"http://127.0.0.1:{self.port}"
        self.proc = subprocess.Popen([sys.executable, "-m", "moto.server", "-p", str(self.port)],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(200):
            try:
                urllib.request.urlopen(self.endpoint + "/moto-api/data.json", timeout=1).read()
                return
            except Exception:
                time.sleep(0.05)
        raise RuntimeError("moto did not come up")

    def close(self):
        self.proc.terminate()
        self.proc.wait()


def repository_extension(name):
    """The freshly built loadable of a support extension (never an installed copy)."""
    for root, _, files in os.walk(LOCAL_REPO):
        if f"{name}.duckdb_extension" in files:
            return os.path.join(root, f"{name}.duckdb_extension")
    raise RuntimeError(f"{name}.duckdb_extension not found under {LOCAL_REPO}; run make release")


def prelude(endpoint):
    lines = [
        "SET autoinstall_known_extensions = false;",
        f"LOAD '{repository_extension('httpfs')}';",
        f"LOAD '{repository_extension('json')}';",
        f"LOAD '{EXTENSION}';",
        "SET allow_persistent_secrets = false;",
        "CREATE SECRET bench_aws (TYPE aws, KEY_ID 'AKIDEXAMPLE', "
        "SECRET 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY', REGION 'us-east-1');",
    ]
    if endpoint:
        host = endpoint.split("://", 1)[1]
        lines.append(f"CREATE SECRET bench_s3 (TYPE s3, KEY_ID 'AKIDEXAMPLE', "
                     f"SECRET 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY', REGION 'us-east-1', "
                     f"ENDPOINT '{host}', URL_STYLE 'path', USE_SSL false);")
    return "\n".join(lines) + "\n"


def options(endpoint, dry_run=False):
    parts = ["region: 'us-east-1'", "max_body_size: 2000000000"]
    if endpoint:
        parts += [f"endpoint: '{endpoint}'", "force_path_style: true"]
    if dry_run:
        parts.append("dry_run: true")
    return "{" + ", ".join(parts) + "}"


def blob_expr(nbytes):
    return f"repeat('x', {nbytes})::BLOB"


def json_expr(nbytes):
    return (f"'{{\"Bucket\": \"bench\", \"Key\": \"big\", \"Body\": \"' || "
            f"to_base64({blob_expr(nbytes)}) || '\"}}'")


def arm_sql(arm, nbytes, endpoint, small_calls):
    """(sql, control_sql) for one arm."""
    pre = prelude(endpoint)
    if arm == "put_dry_blob":
        call = (f"SELECT call_status.ok, strlen(call_request.body) FROM aws_sdk_call('s3 put-object', "
                f"inputs := {{Bucket: 'bench', Key: 'big', Body: {blob_expr(nbytes)}}}, "
                f"options := {options(None, dry_run=True)});")
        return pre + call, pre + f"SELECT octet_length({blob_expr(nbytes)});"
    if arm == "put_dry_json":
        call = (f"SELECT call_status.ok, strlen(call_request.body) FROM aws_sdk_call('s3 put-object', "
                f"inputs := {json_expr(nbytes)}, options := {options(None, dry_run=True)});")
        return pre + call, pre + f"SELECT length({json_expr(nbytes)});"
    if arm == "put_live_blob":
        call = (f"SELECT call_status.ok FROM aws_sdk_call('s3 put-object', "
                f"inputs := {{Bucket: 'bench', Key: 'put-arm', Body: {blob_expr(nbytes)}}}, "
                f"options := {options(endpoint)});")
        return pre + call, pre + f"SELECT octet_length({blob_expr(nbytes)});"
    if arm == "get_typed":
        call = (f"SELECT call_status.ok, octet_length(Body) FROM aws_sdk_call('s3 get-object', "
                f"inputs := {{Bucket: 'bench', Key: 'big'}}, options := {options(endpoint)});")
        return pre + call, pre
    if arm == "get_variant":
        # Only call_status is selected: rendering the VARIANT as text would measure the query, not
        # the call (the table function produces the output column either way).
        call = (f"SELECT call_status.ok FROM aws_sdk_call('s3 get-object', "
                f"output_format := 'variant', inputs := {{Bucket: 'bench', Key: 'big'}}, "
                f"options := {options(endpoint)});")
        return pre + call, pre
    if arm == "read_blob":
        return pre + "SELECT octet_length(content) FROM read_blob('s3://bench/big');", pre
    if arm == "small_dry":
        one = (f"SELECT call_status.ok FROM aws_sdk_call('sts get-caller-identity', "
               f"options := {options(None, dry_run=True)});")
        return pre + "\n".join([one] * small_calls), pre
    if arm == "small_live":
        one = (f"SELECT call_status.ok FROM aws_sdk_call('sts get-caller-identity', "
               f"options := {options(endpoint)});")
        return pre + "\n".join([one] * small_calls), pre
    raise ValueError(arm)


def run_cli(sql, stats=False):
    """(cpu_seconds, wall_seconds, stdout, stderr) of one fresh CLI process."""
    with tempfile.NamedTemporaryFile("w", suffix=".sql", delete=False) as handle:
        handle.write(sql)
        path = handle.name
    env = dict(os.environ, LOCAL_EXTENSION_REPO=LOCAL_REPO)
    env.pop("DUCKDB_AWS_BODY_STATS", None)
    if stats:
        env["DUCKDB_AWS_BODY_STATS"] = "1"
    try:
        start = time.monotonic()
        # -no-agent: the CLI's agent mode (on whenever stdout is not a terminal) binds every
        # statement twice, which would double the bind-time share of every arm.
        proc = subprocess.Popen([DUCKDB, "-no-agent", "-csv", "-unsigned", "-no-stdin", "-init", "/dev/null",
                                 "-f", path],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        out, err = proc.communicate()
        wall = time.monotonic() - start
        # communicate() reaped the child; its rusage is in the RUSAGE_CHILDREN delta.
        return proc.returncode, wall, out.decode(errors="replace"), err.decode(errors="replace")
    finally:
        os.unlink(path)


def cpu_of(sql, stats=False):
    import resource
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    code, wall, out, err = run_cli(sql, stats)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    if code != 0 or "false" in out:
        raise RuntimeError(f"arm failed (exit {code}):\n{out[-2000:]}\n{err[-2000:]}")
    cpu = (after.ru_utime - before.ru_utime) + (after.ru_stime - before.ru_stime)
    return cpu, wall, out, err


def parse_stats(stderr):
    copies, phases = {}, {}
    for line in stderr.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[0] != "aws_body_stats":
            continue
        fields = dict(p.split("=", 1) for p in parts[3:])
        if parts[1] == "copy":
            copies[parts[2]] = (int(fields["count"]), int(fields["bytes"]))
        elif parts[1] == "phase":
            phases[parts[2]] = (int(fields["calls"]), float(fields["cpu_ms"]))
    return copies, phases


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--mb", type=int, default=100, help="payload size in MB (10^6 bytes)")
    parser.add_argument("--reps", type=int, default=3)
    parser.add_argument("--small-calls", type=int, default=200)
    parser.add_argument("--arms", default=",".join(ALL_ARMS))
    parser.add_argument("--stats", action="store_true")
    parser.add_argument("--json", help="write the results here")
    parser.add_argument("--extension", help="the aws extension to load (default: the release build's)")
    args = parser.parse_args()
    if args.extension:
        global EXTENSION
        EXTENSION = os.path.abspath(args.extension)
    arms = [a for a in args.arms.split(",") if a]
    nbytes = args.mb * 1000 * 1000

    moto = Moto()
    try:
        # Seed: the bucket and the object the get arms read.
        seed = prelude(moto.endpoint) + "\n".join([
            f"SELECT call_status.ok FROM aws_sdk_call('s3 create-bucket', inputs := {{Bucket: 'bench'}}, "
            f"options := {options(moto.endpoint)});",
            f"SELECT call_status.ok FROM aws_sdk_call('s3 put-object', "
            f"inputs := {{Bucket: 'bench', Key: 'big', Body: {blob_expr(nbytes)}}}, "
            f"options := {options(moto.endpoint)});"])
        cpu_of(seed)

        results = {arm: {"cpu": [], "control": [], "wall": []} for arm in arms}
        for rep in range(args.reps):
            for arm in arms:
                sql, control = arm_sql(arm, nbytes, moto.endpoint, args.small_calls)
                cpu, wall, out, _ = cpu_of(sql)
                control_cpu, _, _, _ = cpu_of(control)
                results[arm]["cpu"].append(cpu)
                results[arm]["control"].append(control_cpu)
                results[arm]["wall"].append(wall)
                print(f"rep {rep} {arm:14s} cpu {cpu:7.3f} s  control {control_cpu:6.3f} s  "
                      f"net {cpu - control_cpu:7.3f} s  wall {wall:6.2f} s", file=sys.stderr)

        summary = {}
        print(f"\n{args.mb} MB payload, {args.reps} reps, median of (arm CPU - control CPU), "
              f"load {os.getloadavg()[0]:.1f}\n")
        print("| arm | net CPU s | MB/s (CPU) | wall s | per call ms |")
        print("|---|---|---|---|---|")
        for arm in arms:
            nets = [c - k for c, k in zip(results[arm]["cpu"], results[arm]["control"])]
            net = statistics.median(nets)
            wall = statistics.median(results[arm]["wall"])
            small = arm.startswith("small")
            per_call = net / args.small_calls * 1e3 if small else float("nan")
            rate = float("nan") if small or net <= 0 else args.mb / net
            summary[arm] = {"net_cpu_s": net, "nets": nets, "wall_s": wall, "mb_per_cpu_s": rate,
                            "per_call_ms": per_call}
            print(f"| {arm} | {net:.3f} | {'' if small else f'{rate:.0f}'} | {wall:.2f} | "
                  f"{f'{per_call:.3f}' if small else ''} |")

        if args.stats:
            print("\nDUCKDB_AWS_BODY_STATS (one run per arm):")
            for arm in arms:
                sql, _ = arm_sql(arm, nbytes, moto.endpoint, args.small_calls)
                _, _, _, err = cpu_of(sql, stats=True)
                copies, phases = parse_stats(err)
                summary[arm]["copies"] = copies
                summary[arm]["phases"] = phases
                print(f"\n[{arm}]")
                for site, (count, nbytes_copied) in sorted(copies.items()):
                    print(f"  copy  {site:32s} x{count:<3d} {nbytes_copied / 1e6:9.1f} MB")
                for name, (calls, cpu_ms) in sorted(phases.items()):
                    print(f"  phase {name:32s} x{calls:<3d} {cpu_ms:9.1f} ms")
        if args.json:
            with open(args.json, "w") as handle:
                json.dump({"mb": args.mb, "reps": args.reps, "arms": summary}, handle, indent=1)
    finally:
        moto.close()


if __name__ == "__main__":
    main()
