#!/usr/bin/env python3
"""aws_sdk_call response-conformance sweep, backend-selectable: AWS Emulator first, moto second.

Same comparison as run_moto_sweep.py (whose core this reuses): both botocore and
aws_sdk_call call the same local server with the same generated inputs, and the parsed
results are diffed through the model - typed row, variant tree, full paginated result.

  --backend emulator  (default) AWS Emulator (https://github.com/aws/aws-emulator), a local
                      HTTPS server driven by the Smithy models. Every service it serves runs
                      against it; operations the emulator's own published fidelity scores
                      fail are EXCLUDED(emulator-fidelity) and - with --fallback moto, the
                      default - re-run against moto when moto implements the service, as are
                      the services the emulator does not serve. Everything else is EXCLUDED.
  --backend moto      moto only (identical to run_moto_sweep.py).

Emulator mechanics: it serves HTTPS on 127.0.0.1 with a certificate it creates per run and
requires SigV4 with keys it generates per run; on startup it writes config, credentials and
ca.pem under $HOME/.aws/emulator/<port>/. This driver starts it with HOME pointed at a
private directory (--emulator-home) so the user's own ~/.aws is never written, telemetry
off, and reads the endpoint/CA/credentials from its startup log line. botocore trusts the
certificate through `verify=<ca.pem>`, the interpreter through httpfs's `SET GLOBAL
ca_cert_file` (no interpreter option needed: its transport reads the database's httpfs
settings). Both sides sign with the emulator's keys.

Fidelity scores: --scores is the release asset scores.json.gz (units[] with services as
Smithy namespaces, outcome pass|fail, detail.operation); an operation with ANY failing
unit is excluded from the emulator leg and reported separately.

Request-side signals: whenever the server refuses the request the interpreter built
(ValidationException, SerializationException, UnknownOperation, ...) the record carries
`request_rejected`, reported in its own table whatever the verdict - the emulator is
model-driven from Smithy, the interpreter from C2J, so a refusal is interesting both ways.
For an output FAIL, check the emulator's Smithy model
(services/service-<name>/smithy-model/<name>.json in its repository; --smithy-repo points
at a clone and the report then carries the output shape's Smithy members) before blaming
the parser.

Usage:
  python3 run_emulator_sweep.py --data /path/to/botocore/botocore/data \
      --scores scores.json.gz [--backend emulator|moto] [--fallback moto|none] \
      [--emulator-bin aws-emulator] [--emulator-home DIR] [--port 19297] \
      [--moto-port 19210] [--services ...] [--ops ...] [--details out.json] [--report out.md]
"""

import argparse
import atexit
import collections
import configparser
import gzip
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import ssl

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import common  # noqa: E402
import run_moto_sweep as core  # noqa: E402


def normalize(name):
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


def botocore_index(data_path):
    """normalized alias -> botocore service directory (serviceId, directory name,
    endpointPrefix, signingName - the namespaces Smithy uses are one of these)."""
    index = {}
    weak = {}
    for service in sorted(os.listdir(data_path)):
        service_dir = os.path.join(data_path, service)
        version = common.latest_api_version(service_dir) if os.path.isdir(service_dir) else None
        if not version:
            continue
        model_path = os.path.join(service_dir, version, "service-2.json")
        if not os.path.exists(model_path):
            continue
        with open(model_path) as f:
            metadata = json.load(f).get("metadata", {})
        for strong in (metadata.get("serviceId"), service):
            index.setdefault(normalize(strong), service)
        for alias in (metadata.get("endpointPrefix"), metadata.get("signingName")):
            weak.setdefault(normalize(alias), service)
    for key, service in weak.items():
        index.setdefault(key, service)
    # Smithy namespaces that match none of the model's own names.
    for namespace, service in SMITHY_ALIASES.items():
        if os.path.isdir(os.path.join(data_path, service)):
            index.setdefault(namespace, service)
    return index


# (transcribestreaming has no botocore model: its operations are bidirectional streams.)
SMITHY_ALIASES = {"cloudwatchevents": "events"}


def load_scores(path, data_path):
    """-> (meta, {botocore_service: {op: Counter(outcome)}}, unmapped namespaces)"""
    with gzip.open(path) as f:
        doc = json.load(f)
    index = botocore_index(data_path)
    per_op = collections.defaultdict(lambda: collections.defaultdict(collections.Counter))
    examples = {}
    unmapped = set()
    for unit in doc.get("units", []):
        detail = unit.get("detail") or {}
        operation = detail.get("operation")
        for namespace in unit.get("services") or []:
            smithy_ns = namespace.split("#")[0]
            short = smithy_ns[len("com.amazonaws."):] if smithy_ns.startswith("com.amazonaws.") else smithy_ns
            service = index.get(normalize(short))
            if service is None:
                unmapped.add(smithy_ns)
                continue
            per_op[service][operation][unit.get("outcome")] += 1
            if unit.get("outcome") == "fail" and (service, operation) not in examples:
                examples[(service, operation)] = detail.get("mismatch") or unit.get("cause") or ""
    meta = {k: doc.get(k) for k in ("commit", "schemaVersion", "scoredAt")}
    return meta, per_op, examples, sorted(unmapped)


class EmulatorBackend:
    name = "emulator"

    def __init__(self, binary, home, port, scores_path, data_path):
        self.binary = binary
        self.home = os.path.abspath(home)
        self.port = port
        self.data_path = data_path
        self.scores_meta, self.scores, self.score_examples, self.unmapped = load_scores(scores_path, data_path)
        self.version = None
        self.proc = None
        self.endpoint = None
        self.ca_bundle = None
        self.access_key = None
        self.secret_key = None

    # -- lifecycle ---------------------------------------------------------
    def start(self):
        real_aws = os.path.realpath(os.path.expanduser("~/.aws"))
        if os.path.realpath(os.path.join(self.home, ".aws")) == real_aws:
            raise SystemExit("--emulator-home must not be the real home directory (the emulator writes ~/.aws)")
        os.makedirs(self.home, exist_ok=True)
        env = dict(os.environ)
        env["HOME"] = self.home
        env["EMULATOR_TELEMETRY"] = "off"
        for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE"):
            env.pop(name, None)
        version = subprocess.run([self.binary, "--version"], env=env, capture_output=True, text=True, check=False)
        self.version = (version.stdout or version.stderr).strip().splitlines()[0] if (version.stdout or version.stderr) else "?"
        self.proc = subprocess.Popen(
            [self.binary, "--telemetry", "off", "-p", str(self.port), "--idle-timeout", "3600"],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, start_new_session=True,
        )
        atexit.register(self.stop)
        info = {}
        ready = threading.Event()

        def pump():
            for line in self.proc.stdout:
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                # Older emulator releases log flat JSON ({"message": ...}); newer ones
                # (>= 1.0.1046) nest the record under "fields". Accept both.
                message = entry.get("message") or entry.get("fields", {}).get("message")
                if message == "emulator server information" and not ready.is_set():
                    info.update(entry)
                    ready.set()
            ready.set()

        threading.Thread(target=pump, daemon=True).start()
        if not ready.wait(60) or not info:
            raise RuntimeError("the emulator did not print its startup line")
        fields = info.get("fields", info)
        self.endpoint = fields["endpoint_url"]
        self.ca_bundle = fields["ca_file"]
        if os.path.realpath(self.ca_bundle).startswith(real_aws + os.sep):
            raise RuntimeError("the emulator wrote into the real ~/.aws; refusing to continue")
        credentials = configparser.ConfigParser()
        credentials.read(os.path.join(os.path.dirname(fields["config_file"]), "emulator_credentials"))
        section = credentials["default"] if "default" in credentials else credentials[credentials.sections()[0]]
        self.access_key = section["aws_access_key_id"]
        self.secret_key = section["aws_secret_access_key"]
        context = ssl.create_default_context(cafile=self.ca_bundle)
        for _ in range(60):
            try:
                with urllib.request.urlopen(self.endpoint + "/__admin/health", timeout=2, context=context) as r:
                    if r.status == 200:
                        return
            except urllib.error.HTTPError as ex:
                # Served over TLS with the run's CA, but not healthy (or a test double
                # without the route): say so and go on - per-call errors will show it.
                print(f"warning: emulator health route answered HTTP {ex.code}", file=sys.stderr)
                return
            except Exception:  # noqa: BLE001
                time.sleep(0.5)
        raise RuntimeError("the emulator health route never answered")

    def stop(self):
        if self.proc is not None and self.proc.poll() is None:
            os.killpg(self.proc.pid, signal.SIGTERM)
            try:
                self.proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                os.killpg(self.proc.pid, signal.SIGKILL)

    # -- backend protocol ----------------------------------------------------
    def services(self, data_path):
        return sorted(self.scores)

    def duckdb_setup(self):
        return [f"SET GLOBAL ca_cert_file={core.sql_quote(self.ca_bundle)};"]

    def pre_exclude(self, model_raw, service, op_name):
        outcomes = self.scores.get(service, {}).get(op_name)
        if outcomes and outcomes["fail"]:
            example = self.score_examples.get((service, op_name), "")
            return (f"emulator-fidelity: {outcomes['fail']} of {sum(outcomes.values())} scored units fail"
                    + (f" (first mismatch: {example})" if example else ""))
        return None

    def classify_refusal(self, status, code, message):
        if code == "UnknownService" or (status == 404 and "UnknownService" in message):
            raise core.ServerUnusable("emulator does not serve the service (UnknownService)")
        if code in ("UnknownOperation", "UnknownOperationException") and "emulator" in (message or "").lower():
            raise core.ServerUnusable("emulator refused the call (UnknownOperation)")
        if status >= 500:
            raise core.ServerUnusable(f"emulator 5xx: {code} {message[:200]}")

    def seed(self, session, service, model_raw):
        core.run_seeds(session, service, self, model_raw)


def smithy_output_members(smithy_repo, service, model_raw, op_name):
    """The Smithy output structure's members for an operation, from the emulator repo's
    model (services/service-<name>/smithy-model/<name>.json), or None."""
    if not smithy_repo:
        return None
    candidates = [service, service.replace("-", ""), normalize(model_raw.get("metadata", {}).get("serviceId"))]
    for name in candidates:
        path = os.path.join(smithy_repo, "services", f"service-{name}", "smithy-model", f"{name}.json")
        if not os.path.exists(path):
            continue
        with open(path) as f:
            shapes = json.load(f).get("shapes", {})
        for shape_id, shape in shapes.items():
            if shape_id.endswith("#" + op_name) and shape.get("type") == "operation":
                output = (shape.get("output") or {}).get("target")
                if output and output in shapes:
                    return {m: v.get("target") for m, v in shapes[output].get("members", {}).items()}
        return None
    return None


def main():
    parser = argparse.ArgumentParser()
    core.add_common_arguments(parser)
    parser.add_argument("--backend", choices=("emulator", "moto"), default="emulator")
    parser.add_argument("--fallback", choices=("moto", "none"), default="moto",
                        help="where emulator-excluded operations and unserved services go (default moto)")
    parser.add_argument("--scores", help="the emulator release's scores.json.gz (required for --backend emulator)")
    parser.add_argument("--emulator-bin", default="aws-emulator")
    parser.add_argument("--emulator-home", default=None,
                        help="private HOME for the emulator (default: <clone>/../<clone>.emulator_home)")
    parser.add_argument("--port", type=int, default=19297, help="emulator port")
    parser.add_argument("--moto-port", type=int, default=19210)
    parser.add_argument("--smithy-repo", help="a clone of aws/aws-emulator, to annotate FAILs with the Smithy members")
    args = parser.parse_args()

    # core's main() sets this global from the flag; this driver calls core.run_sweep
    # directly, so without this line --inject-known-bad was silently inert on the
    # emulator leg and its fail-closed plumbing was unproven.
    core.INJECT_KNOWN_BAD = args.inject_known_bad

    data_path = os.path.abspath(args.data)
    only_services = set(args.services.split(",")) if args.services else None
    only_ops, scoped_ops = core.parse_op_filter(args.ops)

    if args.backend == "moto":
        backend = core.MotoBackend(core.start_moto(args.moto_port))
        details = core.run_sweep(backend, args, only_services, only_ops, scoped_ops)
        core.write_outputs(args, details)
        return 1 if any(r["verdict"] == "FAIL" for r in details) else 0

    if not args.scores:
        parser.error("--backend emulator needs --scores (the release asset scores.json.gz)")
    clone = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
    home = args.emulator_home or clone + ".emulator_home"
    emulator = EmulatorBackend(args.emulator_bin, home, args.port, args.scores, data_path)
    emulator.start()
    print(f"emulator {emulator.version} at {emulator.endpoint}; scores commit {emulator.scores_meta.get('commit')} "
          f"scored {emulator.scores_meta.get('scoredAt')}; {len(emulator.scores)} services mapped, "
          f"{len(emulator.unmapped)} namespaces unmapped", flush=True)
    try:
        details = core.run_sweep(emulator, args, only_services, only_ops, scoped_ops)
    finally:
        emulator.stop()

    if args.smithy_repo:
        for record in details:
            if record["verdict"] == "FAIL":
                model_raw = core.load_model(os.path.join(
                    data_path, record["service"],
                    common.latest_api_version(os.path.join(data_path, record["service"])), "service-2.json"))
                record["smithy_output_members"] = smithy_output_members(
                    args.smithy_repo, record["service"], model_raw, record["operation"])

    # Fallback: the emulator's fidelity exclusions and server refusals, plus services it
    # does not serve, go to moto where moto implements them.
    if args.fallback == "moto":
        moto_backend_services = set(service for service, _ in core.moto_services(data_path))
        retry = collections.defaultdict(set)
        kept = []
        for record in details:
            reason = record.get("reason", "")
            if record["verdict"] == "EXCLUDED" and record["service"] in moto_backend_services and (
                    reason.startswith("emulator-fidelity") or reason.startswith("emulator ")):
                retry[record["service"]].add(record["operation"])
                record["fallback"] = "moto"
            kept.append(record)
        emulator_services = set(r["service"] for r in details)
        unserved = sorted(s for s in moto_backend_services - emulator_services
                          if only_services is None or s in only_services)
        if retry or unserved:
            moto_backend = core.MotoBackend(core.start_moto(args.moto_port))
            moto_details = []
            if retry:
                moto_details += core.run_sweep(moto_backend, args, set(retry), only_ops, dict(retry))
            if unserved:
                moto_details += core.run_sweep(moto_backend, args, set(unserved), only_ops, scoped_ops)
            replaced = {(r["service"], r["operation"]) for r in moto_details}
            details = [r for r in kept if (r["service"], r["operation"]) not in replaced]
            for r in moto_details:
                origin = next((k for k in kept if (k["service"], k["operation"]) == (r["service"], r["operation"])),
                              None)
                if origin is not None:
                    r["emulator_reason"] = origin.get("reason")
                details.append(r)

    fidelity = [r for r in details if r.get("emulator_reason", r.get("reason", "")).startswith("emulator-fidelity")]
    preamble = (f"Primary backend: AWS Emulator {emulator.version} (scores: commit "
                f"{emulator.scores_meta.get('commit')}, scored {emulator.scores_meta.get('scoredAt')}); "
                f"fallback: {args.fallback}. {len(fidelity)} operations were excluded from the emulator "
                f"leg by its own fidelity scores (re-run on moto where moto implements them).")
    core.write_outputs(args, details, title="aws_sdk_call response-conformance sweep (AWS Emulator + moto)",
                       preamble=preamble)
    return 1 if any(r["verdict"] == "FAIL" for r in details) else 0


if __name__ == "__main__":
    sys.exit(main())
