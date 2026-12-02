"""The DuckDB side of the conformance harness: run aws_sdk_call_variant with
dry_run:true for a batch of (service, operation, inputs) and return each signed request
(or the refusal/error text), one DuckDB process per batch.

The CLI is driven with a generated script: a marker line printed before every operation,
stderr merged into stdout line-buffered, so results and error messages stay in order.
"""

import json
import os
import subprocess

from common import ACCESS_KEY, REGION, SECRET_KEY

MARKER = "###CONFORMANCE-OP### "

GATED_NEEDLE = "does not implement yet"
UNSUPPORTED_NEEDLES = ("does not support yet", "is not supported yet", "is not supported by aws_sdk_call")


def _sql_quote(text):
    return "'" + text.replace("'", "''") + "'"


def run_batch(duckdb_cli, extension_path, models_path, calls, endpoint=None):
    """calls: list of (key, 'service kebab-op', inputs_json_text).
    Returns {key: {'request': {...}} | {'error': text, 'kind': 'gated'|'unsupported'|'error'}}.
    """
    lines = [
        ".bail off",
        ".mode list",
        ".headers off",
        f"LOAD {_sql_quote(extension_path)};",
        "SET autoinstall_known_extensions=false; SET autoload_known_extensions=false;",
        f"CREATE SECRET conformance (TYPE aws, KEY_ID {_sql_quote(ACCESS_KEY)}, SECRET {_sql_quote(SECRET_KEY)});",
    ]
    options = f"{{dry_run: true, region: {_sql_quote(REGION)}, models_path: {_sql_quote(models_path)}"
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

    results = {}
    current_key = None
    buffer = []

    def flush():
        if current_key is None:
            return
        entry = None
        for line in buffer:
            line = line.strip()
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
