"""The DuckDB side of the conformance harness: run aws_sdk_call_variant with
dry_run:true for a batch of (service, operation, inputs) and return each signed request
(or the refusal/error text), one DuckDB process per batch.

The CLI is driven with a generated script: a marker line printed before every operation,
stderr merged into stdout line-buffered, so results and error messages stay in order.
"""

import json
import os
import re
import subprocess

from common import ACCESS_KEY, REGION, SECRET_KEY

MARKER = "###CONFORMANCE-OP### "

GATED_NEEDLE = "does not implement yet"
UNSUPPORTED_NEEDLES = ("does not support yet", "is not supported yet", "is not supported by aws_sdk_call")


def _sql_quote(text):
    return "'" + text.replace("'", "''") + "'"


ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*m")


def httpfs_path(extension_path):
    """The httpfs loadable built next to the aws one (build/release/extension/httpfs/)."""
    override = os.environ.get("AWS_SDK_CALL_HTTPFS_EXTENSION")
    if override:
        return override
    extension_dir = os.path.dirname(os.path.dirname(os.path.abspath(extension_path)))
    return os.path.join(extension_dir, "httpfs", "httpfs.duckdb_extension")


class SetupError(RuntimeError):
    """The CLI batch aborted before the first operation (secret/extension setup failed)."""


def run_batch(duckdb_cli, extension_path, models_path, calls, endpoint=None):
    """calls: list of (key, 'service kebab-op', inputs_json_text).
    models_path None means the baked-in models resolve the service (no models_path option).
    Returns {key: {'request': {...}} | {'error': text, 'kind': 'gated'|'unsupported'|'error'}}.
    """
    lines = [
        # Setup must fail closed: if the fake-credential secret cannot be created, every
        # call would fall back to the lazy default secret and sign with the host's REAL
        # credential chain (dry_run sends nothing, but real session tokens end up in the
        # signed headers - and in any FAIL record's text). .bail on aborts the batch.
        ".bail on",
        ".mode list",
        ".headers off",
        f"LOAD {_sql_quote(extension_path)};",
        # The 'aws' secret type lives in httpfs, which autoload would otherwise provide;
        # autoload stays off so an installed extension cannot shadow the build under test.
        f"LOAD {_sql_quote(httpfs_path(extension_path))};",
        "SET autoinstall_known_extensions=false; SET autoload_known_extensions=false;",
        "SET GLOBAL aws_default_credentials=false;",
        f"CREATE SECRET conformance (TYPE aws, KEY_ID {_sql_quote(ACCESS_KEY)}, SECRET {_sql_quote(SECRET_KEY)}, "
        f"REGION {_sql_quote(REGION)});",
        "SELECT CASE WHEN count(*) = 1 THEN 'ok' ELSE error('conformance secret missing') END "
        "FROM duckdb_secrets() WHERE name = 'conformance';",
        ".bail off",
    ]
    options = f"{{dry_run: true, region: {_sql_quote(REGION)}"
    if models_path is not None:
        options += f", models_path: {_sql_quote(models_path)}"
    if endpoint:
        options += f", endpoint: {_sql_quote(endpoint)}"
    options += "}"
    for key, op, inputs_json in calls:
        lines.append(f".print {MARKER}{key}")
        inputs_sql = _sql_quote(inputs_json) if inputs_json is not None else "NULL"
        lines.append(f"SELECT aws_sdk_call_variant({_sql_quote(op)}, {inputs_sql}, {options})::JSON::VARCHAR;")
    script = "\n".join(lines) + "\n"

    # stderr merged into stdout line-buffered keeps errors in statement order (verified:
    # the marker, then either the one-line JSON result or the multi-line error text).
    proc = subprocess.run(
        ["stdbuf", "-oL", "-eL", duckdb_cli, "-unsigned", "-no-agent", "-batch"],
        input=script,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=dict(os.environ),
        check=False,
    )

    if calls and MARKER not in proc.stdout:
        # .bail on stopped the batch during setup: never report it as per-op failures.
        raise SetupError("conformance batch setup failed:\n" + ANSI_ESCAPE.sub("", proc.stdout)[:2000])

    results = {}
    current_key = None
    buffer = []

    def flush():
        if current_key is None:
            return
        entry = None
        for line in buffer:
            line = ANSI_ESCAPE.sub("", line).strip()
            if line.startswith("{"):
                try:
                    parsed = json.loads(line)
                except ValueError:
                    continue
                if isinstance(parsed, dict) and "call_request" in parsed:
                    entry = {"request": parsed["call_request"], "status": parsed.get("call_status")}
                    break
        if entry is None:
            text = "\n".join(buffer).strip()
            kind = "error"
            if GATED_NEEDLE in text:
                kind = "gated"
            elif any(needle in text for needle in UNSUPPORTED_NEEDLES):
                kind = "unsupported"
            entry = {"error": text or "(no output)", "kind": kind}
        results[current_key] = entry

    for line in proc.stdout.splitlines():
        if line.startswith(MARKER):
            flush()
            current_key = line[len(MARKER):].strip()
            buffer = []
        else:
            buffer.append(line)
    flush()

    for key, _, _ in calls:
        results.setdefault(key, {"error": "(no output from the CLI)", "kind": "error"})
    return results
