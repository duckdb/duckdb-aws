"""Shared plumbing for the adversarial / consistency test drivers
(run_adversarial.py, run_entrypoint_consistency.py): stub lifecycle, a DuckDB CLI
batch runner with per-case markers and a completion sentinel, and tiny helpers."""
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
MODELS = os.path.join(HERE, "adversarial_models")

ACCESS_KEY = "AKIDEXAMPLE"
SECRET_KEY = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
REGION = "us-east-1"
MARKER = "###ADVERSARIAL-CASE### "
ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*m")

MB = 1024 * 1024


def default_paths():
    duckdb_cli = os.environ.get("ADV_DUCKDB", os.path.join(ROOT, "build/release/duckdb"))
    extension = os.environ.get(
        "ADV_AWS_EXTENSION", os.path.join(ROOT, "build/release/extension/aws/aws.duckdb_extension"))
    httpfs = os.environ.get(
        "ADV_HTTPFS_EXTENSION", os.path.join(ROOT, "build/release/extension/httpfs/httpfs.duckdb_extension"))
    return duckdb_cli, extension, httpfs


def require_paths(paths):
    missing = [p for p in paths if not os.path.exists(p)]
    if missing:
        for path in missing:
            print(f"missing prerequisite: {path} (run `make release` first)", file=sys.stderr)
        return False
    return True


def sql_quote(text):
    return "'" + text.replace("'", "''") + "'"


class Stub:
    """One adversarial_server.py instance.

    The server binds an EPHEMERAL port by default (port 0) and reports the real bound
    address on its ready line, which this driver parses. A fixed port invited a silent
    race: an orphaned server from an earlier run (or a concurrent run of another checkout)
    could hold it, the new child died on bind, and the readiness ping reached the ORPHAN -
    the suite then ran against a stale server binary.
    """

    def __init__(self, port=0, other_base=None):
        args = [sys.executable, os.path.join(HERE, "adversarial_server.py"), str(port)]
        if other_base:
            args += ["--other-base", other_base]
        self.proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     text=True)
        ready = (self.proc.stdout.readline() or "").strip()
        match = re.search(r"http://127\.0\.0\.1:(\d+)$", ready)
        if not match:
            self.proc.kill()
            raise RuntimeError(f"adversarial stub did not report its address (got {ready!r})")
        self.port = int(match.group(1))
        self.base = f"http://127.0.0.1:{self.port}"

    def wait_ready(self, deadline=10.0):
        end = time.time() + deadline
        while time.time() < end:
            if self.proc.poll() is not None:
                raise RuntimeError(f"adversarial stub on {self.base} exited before becoming ready")
            try:
                with urllib.request.urlopen(self.base + "/__ping", timeout=1) as reply:
                    if reply.status == 200:
                        return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError(f"adversarial stub on {self.base} never became ready")

    def log(self, scenario):
        with urllib.request.urlopen(f"{self.base}/__log/{scenario}", timeout=5) as reply:
            return json.loads(reply.read())["requests"]

    def prime(self, scenario, body, status=200, content_type="application/json"):
        """Store a response for /__prime: every later request of `scenario` serves it."""
        request = urllib.request.Request(
            f"{self.base}/__prime/{scenario}", data=body, method="POST",
            headers={"x-prime-status": str(status), "x-prime-content-type": content_type})
        with urllib.request.urlopen(request, timeout=5) as reply:
            assert reply.status == 200

    def fetch(self, path):
        """GET a scenario URL directly (unsigned); returns (status, headers dict, body bytes)."""
        try:
            with urllib.request.urlopen(f"{self.base}{path}", timeout=10) as reply:
                return reply.status, dict(reply.headers), reply.read()
        except urllib.error.HTTPError as err:
            return err.code, dict(err.headers), err.read()

    def stop(self):
        self.proc.terminate()
        self.proc.wait(timeout=5)


def run_duckdb_batch(duckdb_cli, extension, httpfs, cases, create_secret=True, extra_setup=()):
    """cases: [(key, sql)] run in ONE CLI process; returns {key: [output lines]}. The
    '__end__' key present means the batch reached its completion sentinel (no crash)."""
    lines = [
        ".bail on",
        ".mode list",
        ".headers off",
        f"LOAD {sql_quote(extension)};",
        f"LOAD {sql_quote(httpfs)};",
        "SET autoinstall_known_extensions=false; SET autoload_known_extensions=false;",
        "SET GLOBAL aws_default_credentials=false;",
    ]
    if create_secret:
        lines.append(
            f"CREATE SECRET adversarial (TYPE aws, KEY_ID {sql_quote(ACCESS_KEY)}, "
            f"SECRET {sql_quote(SECRET_KEY)}, REGION {sql_quote(REGION)});")
    lines.extend(extra_setup)
    lines.append(".bail off")
    for key, sql in cases:
        lines.append(f".print {MARKER}{key}")
        lines.append(sql if sql.rstrip().endswith(";") else sql + ";")
    lines.append(f".print {MARKER}__end__")
    script = "\n".join(lines) + "\n"
    proc = subprocess.run(
        ["stdbuf", "-oL", "-eL", duckdb_cli, "-unsigned", "-no-agent", "-batch"],
        input=script, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
    outputs = {}
    current = None
    for line in proc.stdout.splitlines():
        line = ANSI_ESCAPE.sub("", line)
        if line.startswith(MARKER):
            current = line[len(MARKER):].strip()
            outputs[current] = []
        elif current is not None:
            outputs[current].append(line)
    return outputs


def parse_rows(lines):
    rows = []
    for line in lines:
        line = line.strip()
        if line.startswith("{"):
            try:
                rows.append(json.loads(line))
            except ValueError:
                pass
    return rows


class Suite:
    def __init__(self):
        self.failures = []
        self.findings = []
        self.cases = 0

    def check(self, case, condition, detail, known_finding=None):
        """known_finding: the check encodes the INTENDED contract but a tracked finding
        keeps it red - report it loudly without failing the run, and FAIL the run once it
        starts passing (the marker must then be removed: a ratchet, never a blind spot)."""
        self.cases += 1
        if condition:
            if known_finding:
                print(f"FAIL  {case}: now PASSES - the tracked finding ({known_finding}) is "
                      "fixed; remove the known_finding marker so this check enforces again")
                self.failures.append(f"{case}: stale known_finding marker ({known_finding})")
            else:
                print(f"PASS  {case}")
        elif known_finding:
            print(f"FINDING  {case} [{known_finding}]: {detail}")
            self.findings.append(f"{case} [{known_finding}]")
        else:
            print(f"FAIL  {case}: {detail}")
            self.failures.append(f"{case}: {detail}")

    def finish(self):
        print(f"\n{self.cases} checks, {len(self.failures)} failed, "
              f"{len(self.findings)} known findings")
        for finding in self.findings:
            print("  FINDING " + finding)
        if self.failures:
            for failure in self.failures:
                print("  FAIL " + failure)
            return 1
        return 0
