#!/usr/bin/env python3
"""aws_sdk_call response-conformance sweep: moto as the server, botocore as the parse oracle.

The request sweep (run_conformance.py) proves the interpreter SENDS the same bytes as
botocore; nothing there reads a single response byte - and the live bugs have all been
response-side. This sweep closes that: for every operation of every service moto
implements, both sides call the SAME moto server with the same deterministic generated
inputs, and the PARSED results are diffed through the model - botocore's response dict
against the interpreter's typed row (columns mode, header/statusCode members included)
and against its variant tree (the raw body JSON), plus the full paginated result when the
operation has a paginator the interpreter follows.

State: operations run in sorted order with the same input values everywhere, so Create*
operations naturally seed what Describe*/Get*/List* read; a small per-service seed list
adds a second resource so paginated listings really paginate. Because each side's call
can mutate state (the oracle's create succeeds, the interpreter's repeat returns
AlreadyExists), a mismatch triggers one more oracle call: if the interpreter matches that
steady-state response the operation PASSes; only a mismatch that reproduces against a
stable oracle response is a FAIL; an oracle that disagrees with itself is EXCLUDED as
non-idempotent. Continuation-token members compare by presence, not value (opaque).

Verdicts per operation:
  PASS      typed row, variant tree (and the paginated result when applicable) match
  FAIL      a real response-path difference (every differing field recorded)
  GATED     the trait gate / transport limit refused up front (nothing was sent)
  EXCLUDED  no comparable response: moto does not implement the operation (500
            NotImplementedError) or serves the service under routes botocore no longer
            uses (HTML 404), moto itself crashes, botocore cannot build the request, the
            generator cannot build the input, or the response is unstable across calls

Usage (starts its own moto server unless --endpoint is given):
  python3 run_moto_sweep.py --data /path/to/botocore/botocore/data \
      [--duckdb build/release/duckdb] [--extension .../aws.duckdb_extension] \
      [--services s3,sqs,...] [--ops CreateBucket,...] [--max-ops N] \
      [--endpoint http://127.0.0.1:19005 | --port 19210] \
      [--details out.json] [--report out.md]
"""

import argparse
import atexit
import base64
import collections
import datetime
import json
import math
import os
import queue
import re
import signal
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import common  # noqa: E402
from common import (  # noqa: E402
    Unbuildable,
    generate_inputs,
    input_has_eventstream,
    load_model,
    resolved_protocol,
)

REGION = "us-east-1"  # moto's default; several backends special-case it
ACCESS_KEY = "testing"
SECRET_KEY = "testing"
TIMESTAMP_TOLERANCE_SECONDS = 120  # covers call latency between the two sides' calls
QUERY_TIMEOUT_SECONDS = 120

# moto module -> botocore service directory, where inserting hyphens is not enough.
MOTO_ALIASES = {
    "acmpca": "acm-pca",
    "applicationautoscaling": "application-autoscaling",
    "awslambda": "lambda",
    "bedrockagent": "bedrock-agent",
    "bedrockagentcore": "bedrock-agentcore",
    "bedrockagentcorecontrol": "bedrock-agentcore-control",
    "bedrockruntime": "bedrock-runtime",
    "cognitoidentity": "cognito-identity",
    "cognitoidp": "cognito-idp",
    "devopsagent": "devops-agent",
    "ec2instanceconnect": "ec2-instance-connect",
    "emrcontainers": "emr-containers",
    "emrserverless": "emr-serverless",
    "iotdata": "iot-data",
    "kinesisvideoarchivedmedia": "kinesis-video-archived-media",
    "lexv2models": "lexv2-models",
    "mediastoredata": "mediastore-data",
    "networkfirewall": "network-firewall",
    "paymentcryptography": "payment-cryptography",
    "rdsdata": "rds-data",
    "redshiftdata": "redshift-data",
    "resourcegroups": "resource-groups",
    "sagemakermetrics": "sagemaker-metrics",
    "sagemakerruntime": "sagemaker-runtime",
    "servicecatalogappregistry": "servicecatalog-appregistry",
    "servicequotas": "service-quotas",
    "ssoadmin": "sso-admin",
    "timestreaminfluxdb": "timestream-influxdb",
    "timestreamquery": "timestream-query",
    "timestreamwrite": "timestream-write",
    "vpclattice": "vpc-lattice",
    "workspacesweb": "workspaces-web",
}
# moto modules that are not AWS services (or duplicate one under a legacy protocol).
MOTO_SKIP = {
    "core",
    "moto_api",
    "moto_proxy",
    "moto_server",
    "instance_metadata",
    "utilities",
    "awslambda_simple",
    "batch_simple",
    "dynamodb_v20111205",
    "s3bucket_path",
}

# A second resource per flagship service, so paginated listings really paginate (the
# in-sweep Create* call seeds the first). Errors here are ignored: a seed is best-effort.
SEEDS = {
    "apigateway": [("CreateRestApi", {"name": "x2"})],
    "cloudwatch": [("PutMetricAlarm", {"AlarmName": "x2", "ComparisonOperator": "GreaterThanThreshold",
                                       "EvaluationPeriods": 1, "MetricName": "m", "Namespace": "n",
                                       "Period": 60, "Statistic": "Sum", "Threshold": 1.0})],
    "dynamodb": [("CreateTable", {"TableName": "x2", "BillingMode": "PAY_PER_REQUEST",
                                  "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}],
                                  "AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}]})],
    "ec2": [("RunInstances", {"ImageId": "ami-12c6146b", "MinCount": 1, "MaxCount": 1})],
    "events": [("PutRule", {"Name": "x2", "ScheduleExpression": "rate(5 minutes)"})],
    "glue": [("CreateDatabase", {"DatabaseInput": {"Name": "x2"}})],
    "iam": [("CreateUser", {"UserName": "x2"}),
            ("CreateRole", {"RoleName": "x2", "AssumeRolePolicyDocument": "{}"})],
    "kinesis": [("CreateStream", {"StreamName": "x2", "ShardCount": 1})],
    "kms": [("CreateKey", {})],
    "logs": [("CreateLogGroup", {"logGroupName": "x2"})],
    "route53": [("CreateHostedZone", {"Name": "x2.example.com", "CallerReference": "seed-x2"})],
    "s3": [("CreateBucket", {"Bucket": "sweep-bucket"}),
           ("PutObject", {"Bucket": "sweep-bucket", "Key": "k1", "Body": b"hello sweep", "ContentType": "text/plain",
                          "Metadata": {"team": "data", "env": "test"}}),
           ("PutObject", {"Bucket": "sweep-bucket", "Key": "k2", "Body": b"\x00\x01\xffbinary"}),
           ("PutObjectTagging", {"Bucket": "sweep-bucket", "Key": "k1",
                                 "Tagging": {"TagSet": [{"Key": "team", "Value": "data"}]}}),
           ("PutBucketTagging", {"Bucket": "sweep-bucket",
                                 "Tagging": {"TagSet": [{"Key": "owner", "Value": "sweep"}]}}),
           ("PutBucketVersioning", {"Bucket": "sweep-bucket",
                                    "VersioningConfiguration": {"Status": "Enabled"}})],
    "secretsmanager": [("CreateSecret", {"Name": "x2"})],
    "sns": [("CreateTopic", {"Name": "x2"})],
    "sqs": [("CreateQueue", {"QueueName": "x2"})],
    "ssm": [("PutParameter", {"Name": "x2", "Value": "v", "Type": "String"})],
}

REQUEST_REJECTION_CODES = {
    "ValidationException", "ValidationError", "SerializationException", "UnknownOperationException",
    "UnknownOperation", "InvalidParameterValue", "InvalidParameterException", "MissingParameter",
    "InvalidAction", "MalformedXML", "InvalidRequest", "InvalidArgument", "BadRequestException",
}

# Curated inputs (canonical JSON form: blobs base64, timestamps ISO) that replace the
# generated ones on BOTH sides, for operations whose generated input can only produce an
# error - every optional member is set (S3's IfMatch 'x1' -> 412), or the generated name is
# invalid for the service (bucket 'x1' is shorter than S3 accepts) - so their SUCCESS
# payloads get compared: header members, rfc822 timestamps, payload blobs, header-prefix
# maps, flattened lists. The seeds below create what they read.
SWEEP_BUCKET = "sweep-bucket"
CURATED_INPUTS = {
    ("s3", "GetObject"): {"Bucket": SWEEP_BUCKET, "Key": "k1"},
    ("s3", "HeadObject"): {"Bucket": SWEEP_BUCKET, "Key": "k1"},
    ("s3", "GetObjectTagging"): {"Bucket": SWEEP_BUCKET, "Key": "k1"},
    ("s3", "GetObjectAcl"): {"Bucket": SWEEP_BUCKET, "Key": "k1"},
    ("s3", "HeadBucket"): {"Bucket": SWEEP_BUCKET},
    ("s3", "GetBucketLocation"): {"Bucket": SWEEP_BUCKET},
    ("s3", "GetBucketTagging"): {"Bucket": SWEEP_BUCKET},
    ("s3", "GetBucketVersioning"): {"Bucket": SWEEP_BUCKET},
    ("s3", "GetBucketAcl"): {"Bucket": SWEEP_BUCKET},
    ("s3", "ListObjects"): {"Bucket": SWEEP_BUCKET},
    ("s3", "ListObjectsV2"): {"Bucket": SWEEP_BUCKET, "MaxKeys": 1},
    ("s3", "ListObjectVersions"): {"Bucket": SWEEP_BUCKET},
    ("s3", "ListMultipartUploads"): {"Bucket": SWEEP_BUCKET},
}

# Stable capability-reason contract (see duckdb_runner.py): "[gated: ...]" for trait-gate
# refusals, the "Not implemented Error" type prefix for every other capability refusal.
GATED_MARKER = "[gated:"
NOT_IMPLEMENTED_MARKER = "Not implemented Error"
ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*m")
MARKER = "###MOTO-SWEEP###"


def moto_services(data_path):
    """sorted (botocore_service, moto_module) pairs for every service moto implements."""
    import moto.backends

    result = []
    for module in moto.backends.list_of_moto_modules():
        if module in MOTO_SKIP:
            continue
        service = MOTO_ALIASES.get(module, module)
        if os.path.isdir(os.path.join(data_path, service)):
            result.append((service, module))
        else:
            print(f"warning: no botocore model for moto module '{module}'", file=sys.stderr)
    return sorted(result)


#===----------------------------------------------------------------------===#
# The DuckDB side: one long-lived CLI co-process, one statement per call
#===----------------------------------------------------------------------===#


class DuckDBSession:
    """Drives the DuckDB CLI interactively: write a statement, read lines up to the
    marker. Interleaving with the oracle's calls is what keeps both sides looking at the
    same moto state. The process is restarted on a crash or a timed-out statement."""

    def __init__(self, cli, extension, httpfs, backend=None):
        self.cli = cli
        self.extension = extension
        self.httpfs = httpfs
        self.backend = backend or MotoBackend(None)
        self.proc = None
        self.restarts = 0

    def start(self):
        self.proc = subprocess.Popen(
            ["stdbuf", "-oL", "-eL", self.cli, "-unsigned", "-no-agent", "-batch"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1,
        )
        # A reader thread owns the (buffered) stdout: select() on the raw fd would miss
        # lines already sitting in the Python-side buffer and block forever.
        self.lines = queue.Queue()
        stdout = self.proc.stdout

        def pump(q=self.lines, fd=stdout):
            for line in fd:
                q.put(line)
            q.put(None)  # EOF sentinel

        threading.Thread(target=pump, daemon=True).start()
        setup = "\n".join([
            ".bail on",
            ".mode list",
            ".headers off",
            f"LOAD {sql_quote(self.extension)};",
            f"LOAD {sql_quote(self.httpfs)};",
            "SET autoinstall_known_extensions=false; SET autoload_known_extensions=false;",
            "SET GLOBAL aws_default_credentials=false;",
            *self.backend.duckdb_setup(),
            f"CREATE SECRET response_sweep (TYPE aws, KEY_ID {sql_quote(self.backend.access_key)}, "
            f"SECRET {sql_quote(self.backend.secret_key)}, REGION {sql_quote(REGION)});",
            ".bail off",
        ])
        lines = self._send(setup)
        text = "".join(lines)
        if "Error" in text:
            raise RuntimeError("DuckDB session setup failed:\n" + text)

    def _send(self, sql, timeout=QUERY_TIMEOUT_SECONDS):
        self.proc.stdin.write(sql + f"\n.print {MARKER}\n")
        self.proc.stdin.flush()
        lines = []
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("statement timed out:\n" + sql[:300])
            try:
                line = self.lines.get(timeout=min(remaining, 1.0))
            except queue.Empty:
                continue
            if line is None:
                raise EOFError("CLI exited:\n" + "".join(lines[-20:]))
            if line.strip() == MARKER:
                return lines
            lines.append(line)

    def query(self, sql):
        """-> {'rows': [parsed-json, ...]} or {'error': text, 'kind': gated|unsupported|error}.
        A crash or timeout restarts the CLI and reports kind 'crash'/'timeout'."""
        if self.proc is None or self.proc.poll() is not None:
            self.start()
        try:
            lines = self._send(sql)
        except (TimeoutError, EOFError, BrokenPipeError) as ex:
            kind = "timeout" if isinstance(ex, TimeoutError) else "crash"
            try:
                self.proc.kill()
            except Exception:  # noqa: BLE001
                pass
            self.proc = None
            self.restarts += 1
            self.start()
            return {"error": f"{type(ex).__name__}: {ex}", "kind": kind}
        rows = []
        error_lines = []
        for line in lines:
            line = ANSI_ESCAPE.sub("", line).rstrip("\n")
            if line.startswith("{"):
                try:
                    rows.append(json.loads(line))
                    continue
                except ValueError:
                    pass
            if line.strip():
                error_lines.append(line)
        if rows or not error_lines:
            # No lines at all is a legal empty result (a paginated listing with no items
            # emits zero rows); CLI errors always print text.
            return {"rows": rows}
        text = "\n".join(error_lines).strip()
        kind = "error"
        if GATED_MARKER in text:
            kind = "gated"
        elif NOT_IMPLEMENTED_MARKER in text:
            kind = "unsupported"
        return {"error": text or "(no output)", "kind": kind}

    def close(self):
        if self.proc is not None:
            try:
                self.proc.stdin.close()
                self.proc.wait(timeout=10)
            except Exception:  # noqa: BLE001
                self.proc.kill()
            self.proc = None


def sql_quote(text):
    return "'" + str(text).replace("'", "''") + "'"


def call_sql(service, operation, inputs_json, options_sql, output_format=None):
    op = sql_quote(f"{service} {kebab(operation)}")
    inputs_sql = sql_quote(inputs_json) if inputs_json is not None else "NULL"
    fmt = f", output_format := {sql_quote(output_format)}" if output_format else ""
    return (f"SELECT to_json(t) FROM aws_sdk_call({op}, inputs := {inputs_sql}{fmt}, "
            f"options := {options_sql}) t;")


def kebab(name):
    out = []
    for i, ch in enumerate(name):
        if ch.isupper() and i and (not name[i - 1].isupper() or (i + 1 < len(name) and name[i + 1].islower())):
            out.append("-")
        out.append(ch.lower())
    return "".join(out)


#===----------------------------------------------------------------------===#
# The oracle side: botocore against the same moto server
#===----------------------------------------------------------------------===#


class OracleUnusable(Exception):
    """botocore could not make the call at all (client build / serialization)."""


class MotoUnusable(Exception):
    """The server (moto, or the emulator) cannot serve this operation (route mismatch /
    NotImplemented / 500): there is no service response to compare."""


ServerUnusable = MotoUnusable


def make_client(session, service, backend):
    from botocore.config import Config

    config = Config(
        parameter_validation=False,
        retries={"max_attempts": 1},
        connect_timeout=10,
        read_timeout=QUERY_TIMEOUT_SECONDS,
        inject_host_prefix=False,
        request_checksum_calculation="when_required",
        response_checksum_validation="when_required",
    )
    return session.create_client(
        service, region_name=REGION, endpoint_url=backend.endpoint,
        aws_access_key_id=backend.access_key, aws_secret_access_key=backend.secret_key,
        verify=backend.ca_bundle if backend.ca_bundle else None, config=config,
    )


#===----------------------------------------------------------------------===#
# Backends: the server both sides call
#===----------------------------------------------------------------------===#


class MotoBackend:
    """moto in server mode: plain HTTP, fixed fake credentials, no fidelity data."""

    name = "moto"
    access_key = ACCESS_KEY
    secret_key = SECRET_KEY
    ca_bundle = None

    def __init__(self, endpoint):
        self.endpoint = endpoint

    def services(self, data_path):
        return [service for service, _module in moto_services(data_path)]

    def duckdb_setup(self):
        return []

    def pre_exclude(self, model_raw, service, op_name):
        return None

    def classify_refusal(self, status, code, message):
        classify_moto_refusal(status, code, message)

    def seed(self, session, service, model_raw):
        run_seeds(session, service, self, model_raw)

    def unusable(self):
        return (MotoUnusable,)


def read_streams(node):
    """Replace StreamingBody-ish objects with their bytes, in place where possible."""
    if hasattr(node, "read"):
        return node.read()
    if isinstance(node, dict):
        return {k: read_streams(v) for k, v in node.items()}
    if isinstance(node, list):
        return [read_streams(v) for v in node]
    return node


def oracle_call(client, model, op_name, inputs, py_inputs, backend=None):
    """-> {'ok': True, 'status': int, 'parsed': dict} or
          {'ok': False, 'status': int, 'code': str, 'message': str}
    Raises MotoUnusable / OracleUnusable when there is no comparable response."""
    classify = backend.classify_refusal if backend is not None else classify_moto_refusal
    from botocore import xform_name
    from botocore.exceptions import ClientError

    try:
        method = getattr(client, xform_name(op_name))
    except AttributeError as ex:
        raise OracleUnusable(f"botocore has no method for {op_name}: {ex}")
    try:
        parsed = method(**py_inputs)
    except ClientError as ex:
        error = ex.response.get("Error", {})
        meta = ex.response.get("ResponseMetadata", {})
        status = meta.get("HTTPStatusCode", 0)
        code = error.get("Code", "")
        message = error.get("Message", "") or ""
        classify(status, code, message)
        return {"ok": False, "status": status, "code": code, "message": message}
    except Exception as ex:  # noqa: BLE001
        if type(ex).__name__ == "ResponseParserError":
            # moto answers an unimplemented action on XML/query wires with a 500 plain-text
            # page; botocore chokes on it before any error shape forms.
            server = backend.name if backend is not None else "moto"
            raise MotoUnusable(f"{server} response unparseable by botocore (unimplemented action)")
        raise OracleUnusable(f"{type(ex).__name__}: {str(ex)[:300]}")
    meta = parsed.pop("ResponseMetadata", {})
    parsed = read_streams(parsed)
    return {"ok": True, "status": meta.get("HTTPStatusCode", 200), "parsed": parsed}


def classify_moto_refusal(status, code, message):
    """A response that is moto declining to be a server, not a service response."""
    text = f"{code} {message}"
    is_html = "<!doctype html>" in text.lower()
    if "has not been implemented" in text:
        raise MotoUnusable("moto does not implement the operation")
    if status >= 500 or code in ("500", "502"):
        # An uncaught NotImplementedError surfaces as werkzeug's HTML 500 page.
        if is_html:
            raise MotoUnusable("moto does not implement the operation")
        raise MotoUnusable(f"moto 5xx: {text[:200]}")
    if is_html:
        raise MotoUnusable("moto route mismatch (HTML 404: the model's routes moved past moto's)")


def oracle_paginate(client, op_name, py_inputs, result_keys):
    """All pages' result-key items, in order, via botocore's own paginator."""
    from botocore import xform_name

    paginator = client.get_paginator(xform_name(op_name))
    items = {key: [] for key in result_keys}
    pages = 0
    for page in paginator.paginate(**py_inputs):
        pages += 1
        for key in result_keys:
            items[key].extend(read_streams(page.get(key) or []))
        if pages > 10000:
            raise OracleUnusable("oracle pagination did not terminate")
    return items, pages


DEFAULT_TIMESTAMP_FORMAT = {
    "json": "unixTimestamp", "rest-json": "unixTimestamp", "smithy-rpc-v2-cbor": "unixTimestamp",
    "rest-xml": "iso8601", "query": "iso8601", "ec2": "iso8601",
}


def shape_classes(model, operation, protocol):
    """The response shape classes an operation's output exercises (for picking the CI
    subset): flat, nested-struct, list-of-structs, map, timestamp:<format>, blob,
    payload-root, flattened-list, headers-only, header-members."""
    output_ref = operation.get("output")
    if not output_ref:
        return ["no-output"]
    shapes = model["shapes"]
    root = shapes[output_ref["shape"]]
    classes = set()
    members = root.get("members", {})
    if members and all(m.get("location") in ("header", "headers", "statusCode") for m in members.values()):
        classes.add("headers-only")
    elif any(m.get("location") in ("header", "headers") for m in members.values()):
        classes.add("header-members")
    if root.get("payload"):
        classes.add("payload-root")
    seen = set()

    def walk(name, depth, member=None):
        shape = shapes.get(name, {})
        stype = shape.get("type")
        if stype == "timestamp":
            where = (member or {}).get("location")
            fmt = (member or {}).get("timestampFormat") or shape.get("timestampFormat") or \
                ("rfc822" if where == "header" else DEFAULT_TIMESTAMP_FORMAT.get(protocol, "iso8601"))
            classes.add(f"timestamp:{fmt}")
        elif stype == "blob":
            classes.add("blob")
        if name in seen:
            return
        seen.add(name)
        if stype == "structure":
            if depth >= 1:
                classes.add("nested-struct")
            for m in shape.get("members", {}).values():
                walk(m["shape"], depth + 1, m)
        elif stype == "list":
            item = shapes.get(shape["member"]["shape"], {})
            if item.get("type") == "structure":
                classes.add("list-of-structs")
            if shape.get("flattened") or (member or {}).get("flattened"):
                classes.add("flattened-list")
            walk(shape["member"]["shape"], depth + 1, shape["member"])
        elif stype == "map":
            classes.add("map")
            walk(shape["value"]["shape"], depth + 1, shape["value"])

    walk(output_ref["shape"], 0)
    if not classes & {"nested-struct", "list-of-structs", "map", "headers-only"}:
        classes.add("flat")
    return sorted(classes)


def output_has_eventstream(model, operation):
    output_ref = operation.get("output")
    if not output_ref:
        return False
    shapes = model["shapes"]
    for member in shapes[output_ref["shape"]].get("members", {}).values():
        if shapes.get(member["shape"], {}).get("eventstream"):
            return True
    return False


AWS_TIMESTAMP_TEXT = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?"
    r"|[A-Z][a-z]{2}, \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT"
    r"|-?\d+(\.\d+)?)$"
)
UNPARSEABLE_TIMESTAMP = re.compile(r"cannot parse response timestamp '([^']*)'")


def moto_wire_violation(record_error):
    """An interpreter error caused by moto sending a value no AWS wire carries (a
    timestamp in a locale rendering): moto fidelity, not an interpreter bug."""
    m = UNPARSEABLE_TIMESTAMP.search(record_error or "")
    if m and not AWS_TIMESTAMP_TEXT.match(m.group(1)):
        return f"moto fidelity: non-AWS timestamp rendering {m.group(1)!r}"
    return None


def to_python_inputs(model, operation, inputs):
    """JSON canonical input tree -> python values botocore's serializer expects."""
    import botocore_oracle

    if not operation.get("input"):
        return {}
    return botocore_oracle._to_python(model, operation["input"]["shape"], inputs, [])


#===----------------------------------------------------------------------===#
# Model-driven canonicalization: both sides into one comparable tree
#===----------------------------------------------------------------------===#

ABSENT = object()


def is_integral(x):
    return isinstance(x, float) and math.isfinite(x) and x == int(x) and abs(x) < 2**53


def canon_number(x):
    if isinstance(x, bool):
        return x
    try:
        import decimal

        if isinstance(x, decimal.Decimal):
            x = float(x)
    except ImportError:
        pass
    if is_integral(x):
        return int(x)
    return x


def parse_epoch(text):
    """Any wire/typed timestamp rendering -> epoch seconds (float), or None."""
    if isinstance(text, (int, float)) and not isinstance(text, bool):
        return float(text)
    if not isinstance(text, str) or not text:
        return None
    t = text.strip()
    # DuckDB typed: '2026-12-03 11:24:48.698+00'; wire ISO: '2026-12-03T11:24:48.000Z'
    iso = t.replace(" ", "T", 1)
    if iso.endswith("Z"):
        iso = iso[:-1] + "+00:00"
    if re.search(r"[+-]\d\d$", iso):
        iso += ":00"
    try:
        return datetime.datetime.fromisoformat(iso).timestamp()
    except ValueError:
        pass
    try:  # RFC822: 'Thu, 03 Dec 2026 11:24:48 GMT'
        return datetime.datetime.strptime(t, "%a, %d %b %Y %H:%M:%S %Z").replace(
            tzinfo=datetime.timezone.utc).timestamp()
    except ValueError:
        return None


DUCK_BLOB_ESCAPE = re.compile(r"\\x([0-9A-Fa-f]{2})")


def duck_blob_bytes(text):
    """DuckDB's BLOB-in-JSON rendering (raw bytes, \\xHH for non-printables) -> bytes."""
    out = bytearray()
    i = 0
    while i < len(text):
        m = DUCK_BLOB_ESCAPE.match(text, i)
        if m:
            out.append(int(m.group(1), 16))
            i = m.end()
        else:
            out.extend(text[i].encode("utf-8"))
            i += 1
    return bytes(out)


class Canonicalizer:
    """Walks a value against the raw C2J model, producing one canonical tree per side so
    the comparer never needs to know which side a tree came from. Canonical leaves:
    {'__ts__': epoch}, {'__blob__': base64}, int/float/str/bool; absent == NULL == dropped."""

    def __init__(self, model, token_members):
        self.model = model
        self.shapes = model["shapes"]
        self.token_members = token_members  # paginator tokens: compare by presence only
        self.wire_violations = []  # string-shaped members the server filled with a non-string

    def shape(self, name):
        return self.shapes[name]

    # -- botocore's parsed dict ------------------------------------------------
    def from_boto(self, node, shape_name, depth=0):
        if node is None or depth > 24:
            return ABSENT
        shape = self.shape(shape_name)
        stype = shape.get("type")
        if shape.get("document"):
            return canon_doc(node)
        if stype == "structure":
            members = shape.get("members", {})
            out = {}
            for name, member in members.items():
                if name not in node:
                    continue
                value = self.from_boto(node[name], member["shape"], depth + 1)
                if value is not ABSENT:
                    out[name] = self.tokenize(name, value)
            return out
        if stype == "list":
            return [self.from_boto(v, shape["member"]["shape"], depth + 1) for v in node]
        if stype == "map":
            return {str(k): self.from_boto(v, shape["value"]["shape"], depth + 1) for k, v in node.items()}
        if stype == "blob":
            if isinstance(node, str):
                node = node.encode()
            return {"__blob__": base64.b64encode(node).decode()}
        if stype == "timestamp":
            if hasattr(node, "timestamp"):
                return {"__ts__": node.timestamp()}
            epoch = parse_epoch(node)
            return {"__ts__": epoch} if epoch is not None else str(node)
        if stype in ("integer", "long", "short", "byte", "float", "double", "bigdecimal"):
            return canon_number(node)
        if stype == "boolean":
            return bool(node)
        if stype in ("string", "character") and not isinstance(node, str):
            # botocore passes JSON wire values through untyped; a number/object here is the
            # server breaking the model (moto does), recorded so a resulting diff is
            # classified as server fidelity rather than an interpreter bug.
            self.wire_violations.append(shape_name)
        return node if not isinstance(node, (int, float)) or isinstance(node, bool) else canon_number(node)

    # -- the typed row (columns mode, to_json) ---------------------------------
    def from_typed(self, node, shape_name, depth=0):
        if node is None or depth > 24:
            return ABSENT
        shape = self.shape(shape_name)
        stype = shape.get("type")
        if shape.get("document"):
            return canon_doc(parse_degraded(node))
        if stype == "structure":
            # Recursion/memberless outputs degrade to a JSON string column; a union's
            # to_json renders the active alternative. Walk whatever keys are present.
            node = parse_degraded(node)
            if not isinstance(node, dict):
                return canon_doc(node)
            members = shape.get("members", {})
            out = {}
            for name, member in members.items():
                if name not in node:
                    continue
                value = self.from_typed(node[name], member["shape"], depth + 1)
                if value is not ABSENT:
                    out[name] = self.tokenize(name, value)
            return out
        if stype == "list":
            node = parse_degraded(node)
            if not isinstance(node, list):
                return canon_doc(node)
            return [self.from_typed(v, shape["member"]["shape"], depth + 1) for v in node]
        if stype == "map":
            node = parse_degraded(node)
            if not isinstance(node, dict):
                return canon_doc(node)
            return {str(k): self.from_typed(v, shape["value"]["shape"], depth + 1) for k, v in node.items()}
        if stype == "blob":
            return {"__blob__": base64.b64encode(duck_blob_bytes(str(node))).decode()}
        if stype == "timestamp":
            epoch = parse_epoch(node)
            return {"__ts__": epoch} if epoch is not None else str(node)
        if stype in ("integer", "long", "short", "byte", "float", "double", "bigdecimal"):
            return canon_number(node)
        if stype == "boolean":
            return bool(node)
        return node

    # -- the variant tree (raw body JSON; member names on XML wires, wire names on JSON wires)
    def from_variant(self, node, shape_name, depth=0, raw_blob=False):
        """`raw_blob`: the node is the output's blob PAYLOAD member, which variant mode carries
        as the BLOB itself (rendered by to_json like a BLOB column); every other blob is base64
        text inside the body tree."""
        if node is None or depth > 24:
            return ABSENT
        shape = self.shape(shape_name)
        stype = shape.get("type")
        if shape.get("document"):
            return canon_doc(node)
        if stype == "structure":
            if not isinstance(node, dict):
                return canon_doc(node)
            members = shape.get("members", {})
            out = {}
            for name, member in members.items():
                if member.get("location") in ("header", "headers", "statusCode"):
                    continue  # the variant tree is the body only
                key = name if name in node else member.get("locationName")
                if key is None or key not in node:
                    continue
                is_blob_payload = (shape.get("payload") == name and
                                   self.shape(member["shape"]).get("type") == "blob")
                value = self.from_variant(node[key], member["shape"], depth + 1, raw_blob=is_blob_payload)
                if value is not ABSENT:
                    out[name] = self.tokenize(name, value)
            return out
        if stype == "list":
            if not isinstance(node, list):
                return canon_doc(node)
            return [self.from_variant(v, shape["member"]["shape"], depth + 1) for v in node]
        if stype == "map":
            if not isinstance(node, dict):
                return canon_doc(node)
            return {str(k): self.from_variant(v, shape["value"]["shape"], depth + 1) for k, v in node.items()}
        if stype == "blob":
            if raw_blob:
                return {"__blob__": base64.b64encode(duck_blob_bytes(str(node))).decode()}
            return {"__blob__": str(node)}
        if stype == "timestamp":
            epoch = parse_epoch(node)
            return {"__ts__": epoch} if epoch is not None else str(node)
        if stype in ("integer", "long", "short", "byte", "float", "double", "bigdecimal"):
            if isinstance(node, str):  # XML wires carry numbers as text
                try:
                    node = float(node)
                except ValueError:
                    return node
            return canon_number(node)
        if stype == "boolean":
            if isinstance(node, str):
                return node.lower() == "true"
            return bool(node)
        return node

    def tokenize(self, member_name, value):
        if member_name in self.token_members and value is not ABSENT:
            return {"__token__": True}
        return value

    def body_only(self, canon, shape_name):
        """Drop header/headers/statusCode members from a canonical structure, for
        comparing against the variant tree."""
        shape = self.shape(shape_name)
        if shape.get("type") != "structure" or not isinstance(canon, dict):
            return canon
        out = dict(canon)
        for name, member in shape.get("members", {}).items():
            if member.get("location") in ("header", "headers", "statusCode"):
                out.pop(name, None)
        return out


def parse_degraded(node):
    """A structure/list/map that DuckDB degraded to a JSON string parses back."""
    if isinstance(node, str):
        try:
            return json.loads(node)
        except ValueError:
            return node
    return node


def canon_doc(node):
    if isinstance(node, dict):
        return {str(k): canon_doc(v) for k, v in node.items()}
    if isinstance(node, list):
        return [canon_doc(v) for v in node]
    if isinstance(node, (int, float)) and not isinstance(node, bool):
        return canon_number(node)
    return node


def diff_canon(expected, actual, path, diffs, limit=8):
    """Every differing field between two canonical trees (bounded)."""
    if len(diffs) >= limit:
        return
    if isinstance(expected, dict) and isinstance(actual, dict):
        if "__ts__" in expected and "__ts__" in actual:
            a, b = expected["__ts__"], actual["__ts__"]
            if a is None or b is None or abs(a - b) > TIMESTAMP_TOLERANCE_SECONDS:
                diffs.append(f"{path}: timestamp botocore={a} duckdb={b}")
            return
        if "__token__" in expected or "__token__" in actual:
            if expected != actual:
                diffs.append(f"{path}: token presence botocore={expected} duckdb={actual}")
            return
        for key in sorted(set(expected) | set(actual)):
            if key not in expected:
                diff_canon(ABSENT, actual[key], f"{path}.{key}", diffs, limit)
            elif key not in actual:
                diff_canon(expected[key], ABSENT, f"{path}.{key}", diffs, limit)
            else:
                diff_canon(expected[key], actual[key], f"{path}.{key}", diffs, limit)
        return
    if isinstance(expected, list) and isinstance(actual, list):
        if len(expected) != len(actual):
            diffs.append(f"{path}: length botocore={len(expected)} duckdb={len(actual)}")
            return
        for i, (e, a) in enumerate(zip(expected, actual)):
            diff_canon(e, a, f"{path}[{i}]", diffs, limit)
        return
    if expected is ABSENT and empty_equivalent(actual):
        return
    if actual is ABSENT and empty_equivalent(expected):
        return
    if isinstance(expected, float) and isinstance(actual, (int, float)) and not isinstance(actual, bool):
        if math.isclose(expected, float(actual), rel_tol=1e-9, abs_tol=1e-12):
            return
    if isinstance(actual, float) and isinstance(expected, (int, float)) and not isinstance(expected, bool):
        if math.isclose(float(expected), actual, rel_tol=1e-9, abs_tol=1e-12):
            return
    if expected != actual:
        diffs.append(f"{path}: botocore={render(expected)} duckdb={render(actual)}")


def empty_equivalent(value):
    """ABSENT vs {} / []: botocore materializes empty containers some wires leave out
    (and vice versa); presence-of-emptiness is below this harness's resolution."""
    return value is ABSENT or value == {} or value == []


def render(value):
    if value is ABSENT:
        return "(absent)"
    text = json.dumps(value, default=str) if not isinstance(value, str) else value
    return text[:200]


#===----------------------------------------------------------------------===#
# Paginator shapes (read from paginators-1.json directly, tokens included)
#===----------------------------------------------------------------------===#


def load_paginators(data_path, service, version):
    path = os.path.join(data_path, service, version, "paginators-1.json")
    if not os.path.exists(path):
        return {}
    with open(path) as f:
        return json.load(f).get("pagination", {})


def plain_token(value):
    return isinstance(value, str) and value and "." not in value and "[" not in value and "||" not in value


def token_member_names(paginators):
    """Every token-ish member name, for presence-only comparison (tokens are opaque and
    may embed nondeterministic ids)."""
    names = set()
    for config in paginators.values():
        for key in ("input_token", "output_token", "more_results"):
            value = config.get(key)
            values = value if isinstance(value, list) else [value]
            for v in values:
                if isinstance(v, str) and v:
                    names.add(v.split(".")[0].split("[")[0])
    return names


def duckdb_paginator(model_raw, paginators, op_name):
    """Mirror of the interpreter's FindPaginator + unnest decision: the plain-token
    paginator whose result_key is a list member of the output shape; None otherwise."""
    config = paginators.get(op_name)
    if not config:
        return None
    if not (plain_token(config.get("input_token")) and plain_token(config.get("output_token"))
            and plain_token(config.get("result_key"))):
        return None
    operation = model_raw["operations"][op_name]
    if not operation.get("output"):
        return None
    output_shape = model_raw["shapes"][operation["output"]["shape"]]
    member = output_shape.get("members", {}).get(config["result_key"])
    if not member:
        return None
    if model_raw["shapes"][member["shape"]].get("type") != "list":
        return None
    return config


#===----------------------------------------------------------------------===#
# Per-operation comparison
#===----------------------------------------------------------------------===#


def status_of(row):
    return row.get("call_status") or {}


INJECT_KNOWN_BAD = False


def compare_status(oracle, row, diffs):
    status = status_of(row)
    if oracle["ok"]:
        if not status.get("ok"):
            diffs.append(f"call_status: botocore ok duckdb error "
                         f"{status.get('code')!r} {str(status.get('message'))[:200]!r} "
                         f"(http {status.get('http_status')})")
        return
    if status.get("ok"):
        diffs.append(f"call_status: botocore error {oracle['code']!r} (http {oracle['status']}) duckdb ok")
        return
    if status.get("http_status") != oracle["status"]:
        diffs.append(f"call_status.http_status: botocore={oracle['status']} duckdb={status.get('http_status')}")
    if (status.get("code") or "") != oracle["code"]:
        diffs.append(f"call_status.code: botocore={oracle['code']!r} duckdb={status.get('code')!r}")
    expected_message = " ".join((oracle["message"] or "").split())
    actual_message = " ".join((status.get("message") or "").split())
    if expected_message != actual_message:
        diffs.append(f"call_status.message: botocore={expected_message[:200]!r} duckdb={actual_message[:200]!r}")


def compare_typed(canonicalizer, oracle, rows, output_shape_name, diffs):
    if len(rows) != 1:
        diffs.append(f"typed: expected 1 row, got {len(rows)}")
        return
    row = rows[0]
    compare_status(oracle, row, diffs)
    if diffs or not oracle["ok"]:
        return
    if not output_shape_name:
        return
    expected = canonicalizer.from_boto(oracle["parsed"], output_shape_name)
    if INJECT_KNOWN_BAD and isinstance(expected, dict):
        # STICKY by design: the sweep re-asks the oracle on a mismatch, which would heal
        # a one-shot corruption; corrupting every typed expectation proves the FAIL
        # plumbing end to end (META-injected).
        expected = dict(expected)
        expected["MetaKnownBad"] = "injected"
    actual = dict(row)
    actual.pop("call_status", None)
    actual = canonicalizer.from_typed(actual, output_shape_name)
    diff_canon(expected, actual, "typed", diffs)


def compare_variant(canonicalizer, oracle, rows, output_shape_name, diffs):
    if len(rows) != 1:
        diffs.append(f"variant: expected 1 row, got {len(rows)}")
        return
    row = rows[0]
    compare_status(oracle, row, diffs)
    if diffs or not oracle["ok"]:
        return
    if not output_shape_name:
        return
    expected = canonicalizer.body_only(canonicalizer.from_boto(oracle["parsed"], output_shape_name),
                                       output_shape_name)
    output = row.get("output")
    if output is None:
        output = {}
    if isinstance(output, str):
        try:
            output = json.loads(output)
        except ValueError:
            diffs.append(f"variant: output is not JSON: {output[:200]!r}")
            return
    actual = canonicalizer.from_variant(output, output_shape_name)
    diff_canon(expected, actual, "variant", diffs)


def compare_paginated(canonicalizer, model_raw, oracle_items, rows, paginator, output_shape_name, diffs):
    """Oracle's merged result-key items vs the interpreter's unnested rows."""
    result_key = paginator["result_key"]
    output_shape = model_raw["shapes"][output_shape_name]
    member = output_shape["members"][result_key]
    list_shape = model_raw["shapes"][member["shape"]]
    item_shape_name = list_shape["member"]["shape"]
    item_shape = model_raw["shapes"][item_shape_name]
    expected_items = [canonicalizer.from_boto(item, item_shape_name) for item in oracle_items]

    data_rows = [row for row in rows if status_of(row).get("ok")]
    failed = [row for row in rows if not status_of(row).get("ok")]
    if failed:
        status = status_of(failed[0])
        diffs.append(f"pagination: a page failed: {status.get('code')!r} "
                     f"{str(status.get('message'))[:200]!r}")
        return
    structured = item_shape.get("type") == "structure" and not item_shape.get("union") \
        and item_shape.get("members")
    actual_items = []
    for row in data_rows:
        if structured:
            item = {k: v for k, v in row.items() if k != "call_status"}
        else:
            item = row.get(result_key)
        actual_items.append(canonicalizer.from_typed(item, item_shape_name))
    if len(expected_items) != len(actual_items):
        diffs.append(f"pagination: item count botocore={len(expected_items)} duckdb={len(actual_items)}")
        return
    for i, (e, a) in enumerate(zip(expected_items, actual_items)):
        diff_canon(e, a, f"pagination[{i}]", diffs)


#===----------------------------------------------------------------------===#
# The sweep
#===----------------------------------------------------------------------===#


def start_moto(port):
    proc = subprocess.Popen(
        [sys.executable, "-m", "moto.server", "-p", str(port)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    atexit.register(lambda: proc.poll() is None and os.killpg(proc.pid, signal.SIGTERM))
    endpoint = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            with urllib.request.urlopen(endpoint + "/moto-api/data.json", timeout=1):
                return endpoint
        except Exception:  # noqa: BLE001
            time.sleep(0.2)
    raise RuntimeError("moto server did not come up on " + endpoint)


def run_seeds(session, service, backend, model_raw):
    from botocore import xform_name

    for op_name, params in SEEDS.get(service, []):
        try:
            client = make_client(session, service, backend)
            getattr(client, xform_name(op_name))(**params)
        except Exception:  # noqa: BLE001
            pass


def add_common_arguments(parser):
    parser.add_argument("--data", required=True, help="botocore/botocore/data checkout directory")
    parser.add_argument("--duckdb", default="build/release/duckdb")
    parser.add_argument("--extension", default="build/release/extension/aws/aws.duckdb_extension")
    parser.add_argument("--services", help="comma-separated subset of botocore service names")
    parser.add_argument("--ops", help="comma-separated subset of operation names (PascalCase), "
                        "or service:Operation pairs")
    parser.add_argument("--max-ops", type=int, help="cap operations per service (smoke runs)")
    parser.add_argument("--inject-known-bad", action="store_true", help="META-TEST SUPPORT: corrupt the ORACLE side of the first compared operation, so the comparator, the report and the nonzero exit can be verified end to end (scripts/aws_sdk_call_conformance/run_meta_tests.py)")
    parser.add_argument("--details", help="write the full per-operation JSON here")
    parser.add_argument("--report", help="write the markdown report here")


def parse_op_filter(text):
    """'A,B' -> ({'A','B'}, {}); 'svc:Op' entries restrict that service only."""
    if not text:
        return None, {}
    plain, scoped = set(), collections.defaultdict(set)
    for item in text.split(","):
        item = item.strip()
        if ":" in item:
            service, op = item.split(":", 1)
            scoped[service].add(op)
        elif item:
            plain.add(item)
    return plain or None, dict(scoped)


def run_sweep(backend, args, only_services=None, only_ops=None, scoped_ops=None, quiet=False):
    """Sweep the given services/operations against one backend; returns the per-operation
    records (each tagged with the backend's name). Shared by every entry point."""
    data_path = os.path.abspath(args.data)
    os.environ["AWS_DATA_PATH"] = data_path

    import botocore.session

    session = botocore.session.get_session()
    extension = os.path.abspath(args.extension)
    httpfs = os.path.join(os.path.dirname(os.path.dirname(extension)), "httpfs", "httpfs.duckdb_extension")
    duck = DuckDBSession(args.duckdb, extension, httpfs, backend)
    duck.start()

    base_options = (f"region: {sql_quote(REGION)}, endpoint: {sql_quote(backend.endpoint)}, "
                    f"models_source: {sql_quote(data_path)}, retry: 0")
    single_options = "{" + base_options + ", paginate: false}"
    paged_options = "{" + base_options + "}"
    dry_options = "{" + base_options + ", dry_run: true}"

    details = []
    for service in backend.services(data_path):
        if only_services is not None and service not in only_services:
            continue
        service_dir = os.path.join(data_path, service)
        version = common.latest_api_version(service_dir)
        if not version:
            continue
        model_path = os.path.join(service_dir, version, "service-2.json")
        if not os.path.exists(model_path):
            continue
        model_raw = load_model(model_path)
        protocol = resolved_protocol(model_raw)
        paginators = load_paginators(data_path, service, version)
        canonicalizer = Canonicalizer(model_raw, token_member_names(paginators))

        client = None
        client_error = None
        try:
            client = make_client(session, service, backend)
        except Exception as ex:  # noqa: BLE001
            client_error = f"botocore client: {type(ex).__name__}: {ex}"
        if client is not None:
            backend.seed(session, service, model_raw)

        operations = sorted(model_raw.get("operations", {}))
        if only_ops:
            operations = [op for op in operations if op in only_ops]
        if scoped_ops and service in scoped_ops:
            operations = [op for op in operations if op in scoped_ops[service]]
        if args.max_ops:
            operations = operations[: args.max_ops]

        counts = collections.Counter()
        for op_name in operations:
            operation = model_raw["operations"][op_name]
            record = {"service": service, "protocol": protocol, "operation": op_name, "backend": backend.name,
                      "shape_classes": shape_classes(model_raw, operation, protocol)}
            reason = backend.pre_exclude(model_raw, service, op_name)
            if reason:
                record["reason"] = reason
                verdict = "EXCLUDED"
            else:
                verdict = run_operation(record, duck, client, client_error, canonicalizer, model_raw,
                                        paginators, service, op_name, operation, single_options,
                                        paged_options, dry_options, backend)
            record["verdict"] = verdict
            counts[verdict] += 1
            details.append(record)
        if not quiet and operations:
            print(f"[{backend.name}] {service} [{protocol}]: total {sum(counts.values())} pass {counts['PASS']} "
                  f"fail {counts['FAIL']} gated {counts['GATED']} excluded {counts['EXCLUDED']}", flush=True)

    duck.close()
    if duck.restarts:
        print(f"(CLI restarts: {duck.restarts})")
    return details


def write_outputs(args, details, title="aws_sdk_call moto response-conformance sweep", preamble=None):
    totals = collections.Counter(r["verdict"] for r in details)
    print("\n=== totals ===")
    print(dict(totals))
    if args.details:
        with open(args.details, "w") as f:
            json.dump(details, f, indent=1, default=str)
    if args.report:
        with open(args.report, "w") as f:
            f.write(render_report(details, title=title, preamble=preamble))


CI_SUBSET_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "moto_ci_subset.json")


def select_ci_subset(details):
    """One PASSing operation per (protocol, response shape class) - and per protocol one
    PASSing error response and one PASSing paginated listing - picked deterministically
    (fewest classes first, then name) from a full sweep's details."""
    picks = {}
    passing = sorted((r for r in details if r["verdict"] == "PASS"),
                     key=lambda r: (len(r.get("shape_classes", [])), r["service"], r["operation"]))
    for r in passing:
        protocol = r["protocol"]
        oracle = r.get("oracle") or {}
        keys = []
        if oracle.get("ok"):
            keys += [(protocol, c) for c in r.get("shape_classes", []) if c != "no-output"]
            if r.get("pages"):
                keys.append((protocol, "paginated"))
        elif oracle:
            keys.append((protocol, "error-response"))
        for key in keys:
            picks.setdefault(key, f"{r['service']}:{r['operation']}")
    subset = {f"{p}/{c}": op for (p, c), op in sorted(picks.items())}
    subset.update(REGRESSION_PICKS)
    return subset


# Operations that reproduced an interpreter bug this sweep found, kept in the CI subset
# whatever the class picks are (each is FAIL with the bug, PASS - or, for the code-less
# 404, EXCLUDED as a moto route gap, which is only reached once the status matches - without).
REGRESSION_PICKS = {
    "regression/code-less-error-404": "route53:ActivateKeySigningKey",
    # moto renders the generated autoScalingGroups ['x1'] back as [{}]; the two creates (they
    # sort first) set up the group the get reads.
    "regression/empty-structure-in-list": "codedeploy:GetDeploymentGroup",
    "regression/empty-structure-in-list.setup-1": "codedeploy:CreateApplication",
    "regression/empty-structure-in-list.setup-2": "codedeploy:CreateDeploymentGroup",
    "regression/s3-listing-url-encoding": "s3:ListObjectsV2",
}


def main():
    parser = argparse.ArgumentParser()
    add_common_arguments(parser)
    parser.add_argument("--endpoint", help="reuse a running moto server (default: start a fresh one)")
    parser.add_argument("--port", type=int, default=19210, help="port for the self-started moto server")
    parser.add_argument("--subset", nargs="?", const=CI_SUBSET_FILE,
                        help="run only the operations of a subset file (default: the checked-in CI subset)")
    parser.add_argument("--select-subset-from", metavar="DETAILS_JSON",
                        help="pick the CI subset from a full sweep's --details output and write it to "
                        "--subset's file (no sweep runs)")
    args = parser.parse_args()
    global INJECT_KNOWN_BAD
    INJECT_KNOWN_BAD = getattr(args, "inject_known_bad", False)

    if args.select_subset_from:
        with open(args.select_subset_from) as f:
            subset = select_ci_subset(json.load(f))
        target = args.subset or CI_SUBSET_FILE
        with open(target, "w") as f:
            json.dump(subset, f, indent=1, sort_keys=True)
            f.write("\n")
        print(f"wrote {len(subset)} (protocol, class) picks, {len(set(subset.values()))} operations, to {target}")
        return 0

    only_services = set(args.services.split(",")) if args.services else None
    only_ops, scoped_ops = parse_op_filter(args.ops)
    if args.subset:
        with open(args.subset) as f:
            subset_ops = sorted(set(json.load(f).values()))
        _, scoped_ops = parse_op_filter(",".join(subset_ops))
        only_services = set(scoped_ops) if only_services is None else only_services & set(scoped_ops)

    backend = MotoBackend(args.endpoint or start_moto(args.port))
    details = run_sweep(backend, args, only_services, only_ops, scoped_ops)
    write_outputs(args, details)
    # Fail-closed: green CI must mean zero FAILs, never a runner that always exits 0 -
    # and a sweep that discovered zero operations proves nothing, so it fails too.
    if not details:
        print("FAIL: zero operations discovered - check --services/--ops/--subset", file=sys.stderr)
        return 1
    return 1 if any(r["verdict"] == "FAIL" for r in details) else 0


def run_operation(record, duck, client, client_error, canonicalizer, model_raw, paginators,
                  service, op_name, operation, single_options, paged_options, dry_options, backend=None):
    output_shape_name = operation.get("output", {}).get("shape", "")

    if input_has_eventstream(model_raw, operation):
        record["reason"] = "request event stream (bidirectional)"
        return "EXCLUDED"
    if output_has_eventstream(model_raw, operation):
        # botocore hands back a lazy EventStream, the interpreter one VARIANT row per frame;
        # the frame decoder is covered by the stub suite and the crafted-frame pins.
        record["reason"] = "response event stream (not comparable here)"
        return "EXCLUDED"
    try:
        inputs = CURATED_INPUTS.get((service, op_name))
        if inputs is not None:
            record["curated_inputs"] = True
        else:
            inputs = generate_inputs(model_raw, operation, pad_min=True)
    except Unbuildable as ex:
        record["reason"] = f"input not constructible: {ex}"
        return "EXCLUDED"
    inputs_json = json.dumps(inputs) if operation.get("input") else None

    # 1. The trait gate first, via dry_run: nothing is sent, no state mutates for a
    #    refusal, and the oracle is never called for an operation the interpreter gates.
    probe = duck.query(call_sql(service, op_name, inputs_json, dry_options))
    if "error" in probe:
        if probe["kind"] in ("gated", "unsupported"):
            record["reason"] = probe["error"].splitlines()[0][:300]
            return "GATED"
        record["reason"] = f"interpreter refused the request: {probe['error'][:300]}"
        return "EXCLUDED"

    probe_url = ((probe.get("rows") or [{}])[0].get("call_request") or {}).get("url", "")
    if urllib.parse.urlsplit(probe_url).hostname not in (None, "127.0.0.1"):
        # The interpreter prepends the model's hostPrefix (as botocore does by default); on
        # an IP-literal endpoint that yields an unresolvable host such as data-127.0.0.1.
        record["reason"] = "hostPrefix on an IP-literal endpoint (unresolvable)"
        return "EXCLUDED"
    if client_error:
        record["reason"] = client_error
        return "EXCLUDED"

    # 2. The oracle's call.
    try:
        py_inputs = to_python_inputs(model_raw, operation, inputs)
    except Exception as ex:  # noqa: BLE001
        record["reason"] = f"input not convertible: {type(ex).__name__}: {ex}"
        return "EXCLUDED"
    try:
        oracle = oracle_call(client, model_raw, op_name, inputs, py_inputs, backend)
    except MotoUnusable as ex:
        record["reason"] = str(ex)
        return "EXCLUDED"
    except OracleUnusable as ex:
        record["reason"] = f"botocore could not call: {ex}"
        return "EXCLUDED"

    record["oracle"] = {"ok": oracle["ok"], "status": oracle["status"], "code": oracle.get("code", "")}

    # 3. The interpreter's calls: typed row, then variant tree (single page each).
    typed = duck.query(call_sql(service, op_name, inputs_json, single_options))
    variant = duck.query(call_sql(service, op_name, inputs_json, single_options, output_format="variant"))
    for leg, result in (("typed", typed), ("variant", variant)):
        if "error" in result:
            violation = moto_wire_violation(result["error"])
            if violation:
                record["reason"] = violation
                return "EXCLUDED"
            record["reason"] = f"{leg}: interpreter error: {result['error'][:500]}"
            record["diff"] = record["reason"]
            return "FAIL"

    # Request-side signal: the server refused the request the interpreter built. Recorded
    # whatever the verdict - "both refused" usually means the generated input breaks a
    # constraint the C2J model does not carry; "only ours refused" is a request bug.
    duck_status = status_of((typed.get("rows") or [{}])[0])
    duck_code = duck_status.get("code") or ""
    if not duck_status.get("ok") and duck_code in REQUEST_REJECTION_CODES:
        record["request_rejected"] = {
            "code": duck_code,
            "message": str(duck_status.get("message") or "")[:300],
            "oracle": "rejected too" if (not oracle["ok"] and oracle["code"] == duck_code) else
                      ("ok" if oracle["ok"] else f"error {oracle['code']}"),
        }

    if not oracle["ok"] and oracle["code"] == str(oracle["status"]) and oracle["status"] == 404 \
            and operation.get("http", {}).get("method") != "HEAD":
        # A code-less 404 on a non-HEAD operation is moto's router not knowing the path
        # (real services always name the error in the body). Compared anyway (the
        # status-only fallback must still match), but counted as a moto gap.
        route_gap = True
    else:
        route_gap = False

    canonicalizer.wire_violations = []
    diffs = []
    compare_typed(canonicalizer, oracle, typed["rows"], output_shape_name, diffs)
    variant_diffs = []
    compare_variant(canonicalizer, oracle, variant["rows"], output_shape_name, variant_diffs)
    diffs.extend(variant_diffs)

    if diffs:
        # 4. Steady-state check: both sides' calls mutate state, so re-ask the oracle.
        #    Matching the second answer means the difference was the operation's own
        #    side effect, not a parse difference.
        try:
            oracle2 = oracle_call(client, model_raw, op_name, inputs, py_inputs, backend)
        except (MotoUnusable, OracleUnusable) as ex:
            record["reason"] = f"unstable: oracle re-call failed: {ex}"
            return "EXCLUDED"
        rediffs = []
        compare_typed(canonicalizer, oracle2, typed["rows"], output_shape_name, rediffs)
        revariant = []
        compare_variant(canonicalizer, oracle2, variant["rows"], output_shape_name, revariant)
        rediffs.extend(revariant)
        if not rediffs:
            diffs = []
            record["note"] = "compared against the steady-state response"
        else:
            stability = []
            if oracle["ok"] and oracle2["ok"]:
                a = canonicalizer.from_boto(oracle["parsed"], output_shape_name) if output_shape_name else {}
                b = canonicalizer.from_boto(oracle2["parsed"], output_shape_name) if output_shape_name else {}
                diff_canon(a, b, "oracle", stability)
            elif (oracle["ok"], oracle.get("code"), oracle.get("status")) != \
                 (oracle2["ok"], oracle2.get("code"), oracle2.get("status")):
                stability.append("oracle verdict changed between calls")
            if stability:
                record["reason"] = f"response not stable across calls: {stability[0][:300]}"
                return "EXCLUDED"
            diffs = rediffs
    if diffs and canonicalizer.wire_violations:
        record["reason"] = ("moto fidelity: non-string value for a string member at "
                            + canonicalizer.wire_violations[0])
        record["diffs"] = diffs
        return "EXCLUDED"
    if diffs:
        record["diff"] = diffs[0]
        record["diffs"] = diffs
        return "FAIL"
    if route_gap:
        record["reason"] = "moto route gap (code-less 404 on a non-HEAD operation)"
        return "EXCLUDED"

    # 5. The paginated leg, when the interpreter follows this operation's paginator.
    #    The generated inputs filled the paginator's own input token ("start mid-stream at
    #    'x1'"); both sides start from page 1 instead, with the limit key kept at 1 so a
    #    listing with more than one item really paginates.
    paginator = duckdb_paginator(model_raw, paginators, op_name)
    if paginator and oracle["ok"]:
        token_names = {paginator["input_token"]}
        page_inputs = {k: v for k, v in inputs.items() if k not in token_names}
        page_inputs_json = json.dumps(page_inputs) if operation.get("input") else None
        page_py_inputs = {k: v for k, v in py_inputs.items() if k not in token_names}
        try:
            oracle_items, pages = oracle_paginate(client, op_name, page_py_inputs, [paginator["result_key"]])
        except Exception as ex:  # noqa: BLE001
            record["reason"] = f"oracle pagination failed: {type(ex).__name__}: {str(ex)[:200]}"
            return "EXCLUDED"
        paged = duck.query(call_sql(service, op_name, page_inputs_json, paged_options))
        if "error" in paged:
            record["diff"] = f"pagination: interpreter error: {paged['error'][:500]}"
            return "FAIL"
        page_diffs = []
        compare_paginated(canonicalizer, model_raw, oracle_items[paginator["result_key"]],
                          paged["rows"], paginator, operation["output"]["shape"], page_diffs)
        if page_diffs:
            record["diff"] = page_diffs[0]
            record["diffs"] = page_diffs
            record["oracle_pages"] = pages
            return "FAIL"
        record["pages"] = pages
    return "PASS"


def short_reason(reason):
    for needle, label in (
        ("moto route mismatch", "moto route mismatch (HTML 404)"),
        ("emulator-fidelity", "emulator-fidelity (the emulator's own score fails this operation)"),
        ("emulator does not serve", "emulator does not serve the service"),
        ("emulator refused", "emulator refused the call (UnknownService/UnknownOperation)"),
        ("non-AWS timestamp rendering", "server fidelity: non-AWS timestamp rendering"),
        ("non-string value for a string member", "server fidelity: non-string value in a string member"),
        ("moto does not implement", "moto NotImplemented"),
        ("moto response unparseable", "moto NotImplemented (unparseable 5xx)"),
        ("moto 5xx", "moto 5xx"),
        ("request event stream", "request event stream"),
        ("input not constructible", "input not constructible"),
        ("not stable across calls", "response unstable (non-idempotent)"),
        ("unstable: oracle re-call failed", "response unstable (non-idempotent)"),
        ("botocore could not call", "botocore could not call"),
        ("botocore client", "botocore client unavailable"),
        ("interpreter refused the request", "interpreter refused the generated request"),
        ("oracle pagination failed", "oracle pagination failed"),
        ("input not convertible", "input not convertible"),
    ):
        if needle in reason:
            return label
    return (reason or "(unspecified)")[:80]


def render_report(details, title="aws_sdk_call moto response-conformance sweep", preamble=None):
    per_protocol = collections.defaultdict(collections.Counter)
    per_service = collections.defaultdict(collections.Counter)
    per_backend = collections.defaultdict(collections.Counter)
    protocol_of = {}
    excluded = collections.defaultdict(collections.Counter)
    for record in details:
        verdict = record["verdict"]
        backend = record.get("backend", "moto")
        protocol_of[record["service"]] = record["protocol"]
        for counter in (per_protocol[record["protocol"]], per_service[record["service"]], per_backend[backend]):
            counter[verdict] += 1
            counter["TOTAL"] += 1
        if verdict == "EXCLUDED":
            excluded[backend][short_reason(record.get("reason", ""))] += 1

    def row(label, c):
        return f"| {label} | {c['TOTAL']} | {c['PASS']} | {c['FAIL']} | {c['GATED']} | {c['EXCLUDED']} |"

    lines = [f"# {title}", ""]
    if preamble:
        lines += [preamble, ""]
    header = ["| {} | total | pass | fail | gated | excluded |", "|---|---|---|---|---|---|"]
    if len(per_backend) > 1:
        lines += [header[0].format("backend"), header[1]]
        lines += [row(b, per_backend[b]) for b in sorted(per_backend)]
        lines.append("")
    lines += [header[0].format("protocol"), header[1]]
    lines += [row(p, per_protocol[p]) for p in sorted(per_protocol)]
    total = collections.Counter()
    for c in per_protocol.values():
        total.update(c)
    lines += [row("**total**", total), ""]
    lines += ["## services with failures", "",
              "| service | protocol | total | pass | fail | gated | excluded |", "|---|---|---|---|---|---|---|"]
    for service in sorted(per_service):
        c = per_service[service]
        if c["FAIL"]:
            lines.append(f"| {service} | {protocol_of[service]} | {c['TOTAL']} | {c['PASS']} | "
                         f"{c['FAIL']} | {c['GATED']} | {c['EXCLUDED']} |")
    lines.append("")
    for backend in sorted(excluded):
        lines += [f"## excluded by {backend}, by reason", "", "| reason | operations |", "|---|---|"]
        lines += [f"| {reason} | {count} |" for reason, count in excluded[backend].most_common()]
        lines.append("")
    fidelity = [r for r in details
                if (r.get("emulator_reason") or r.get("reason") or "").startswith("emulator-fidelity")]
    if fidelity:
        lines += ["## emulator-fidelity exclusions (the emulator's own published score fails them)", "",
                  f"{len(fidelity)} operations were kept off the emulator leg; where moto implements the "
                  "service they were re-run there, with these outcomes:", "",
                  "| service | excluded from the emulator | moto PASS | moto FAIL | moto GATED | still EXCLUDED |",
                  "|---|---|---|---|---|---|"]
        by_service = collections.defaultdict(collections.Counter)
        for r in fidelity:
            by_service[r["service"]]["n"] += 1
            by_service[r["service"]][r["verdict"] if r.get("backend") == "moto" else "EXCLUDED"] += 1
        for service in sorted(by_service):
            c = by_service[service]
            lines.append(f"| {service} | {c['n']} | {c['PASS']} | {c['FAIL']} | {c['GATED']} | {c['EXCLUDED']} |")
        lines.append("")
    rejected = [r for r in details if r.get("request_rejected")]
    if rejected:
        lines += ["## request-side signals (the server refused the request the interpreter built)", "",
                  "| service | operation | backend | code | botocore | message |", "|---|---|---|---|---|---|"]
        for r in rejected:
            rr = r["request_rejected"]
            message = rr["message"].replace("|", "\\|")[:160]
            lines.append(f"| {r['service']} | {r['operation']} | {r.get('backend', 'moto')} | {rr['code']} | "
                         f"{rr['oracle']} | {message} |")
        lines.append("")
    lines += ["## first failures per service (up to 3)", ""]
    by_service = collections.defaultdict(list)
    for record in details:
        if record["verdict"] == "FAIL":
            by_service[record["service"]].append(record)
    for service in sorted(by_service):
        for record in by_service[service][:3]:
            reason = record.get("diff") or record.get("reason", "")
            lines.append(f"- `{service} {record['operation']}` ({record.get('backend', 'moto')}): {reason[:500]}")
    lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    sys.exit(main())
