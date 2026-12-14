"""The DuckDB side of the conformance harness: run the scalar aws_sdk_call with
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

# The stable capability-reason contract: the trait gate appends "[gated: tok1 tok2 ...]"
# to its refusal, and every other capability refusal is a NotImplementedException, which
# the CLI prints with the "Not implemented Error" type prefix. Message prose is NOT part
# of the contract and may be reworded.
GATED_MARKER = "[gated:"
NOT_IMPLEMENTED_MARKER = "Not implemented Error"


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


#: Printed by the batch's LAST statement: separates "every case ran" from "the process
#: died mid-batch", which marker parsing alone cannot tell apart (a crash after the last
#: marker would read as that case's output).
BATCH_COMPLETE = "__BATCH_COMPLETE__"


def run_checked_cli(duckdb_cli, script_lines, marker, label):
    """Run one CLI batch with the completion sentinel appended and return its stdout.
    Raises when the process died on a signal or never reached the end of the batch -
    expected per-case SQL errors do not stop a .bail off batch, so a missing sentinel is
    a process-level failure, never a case result."""
    script = "\n".join(list(script_lines) + [f".print {marker}{BATCH_COMPLETE}"]) + "\n"
    proc = subprocess.run(
        ["stdbuf", "-oL", "-eL", duckdb_cli, "-unsigned", "-no-agent", "-batch"],
        input=script,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=dict(os.environ),
        check=False,
    )
    tail = ANSI_ESCAPE.sub("", proc.stdout)[-2000:]
    if proc.returncode < 0:
        raise RuntimeError(f"{label}: the duckdb CLI died with signal {-proc.returncode}; output tail:\n{tail}")
    if marker + BATCH_COMPLETE not in proc.stdout:
        raise RuntimeError(f"{label}: the duckdb CLI exited (code {proc.returncode}) before the end of the "
                           f"batch; output tail:\n{tail}")
    return proc.stdout


def run_batch(duckdb_cli, extension_path, models_source, calls, endpoint=None):
    """calls: list of (key, 'service kebab-op', inputs_json_text).
    models_source None means the baked-in models resolve the service (no models_source option).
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
    if models_source is not None:
        options += f", models_source: {_sql_quote(models_source)}"
    if endpoint:
        options += f", endpoint: {_sql_quote(endpoint)}"
    options += "}"
    for key, op, inputs_json in calls:
        lines.append(f".print {MARKER}{key}")
        inputs_sql = _sql_quote(inputs_json) if inputs_json is not None else "NULL"
        lines.append(f"SELECT aws_sdk_call({_sql_quote(op)}, inputs := {inputs_sql}, options := {options})::JSON::VARCHAR;")
    # stderr merged into stdout line-buffered keeps errors in statement order (verified:
    # the marker, then either the one-line JSON result or the multi-line error text).
    try:
        stdout = run_checked_cli(duckdb_cli, lines, MARKER, "conformance batch")
    except SetupError:
        raise
    except RuntimeError as error:
        # A setup abort (.bail on) and a mid-batch crash both miss the completion
        # sentinel: neither may be reported as per-op results.
        raise SetupError(str(error)) from error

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
            if GATED_MARKER in text:
                kind = "gated"
            elif NOT_IMPLEMENTED_MARKER in text:
                kind = "unsupported"
            entry = {"error": text or "(no output)", "kind": kind}
        results[current_key] = entry

    for line in stdout.splitlines():
        if line.startswith(MARKER):
            flush()
            current_key = line[len(MARKER):].strip()
            if current_key == BATCH_COMPLETE:
                current_key = None
            buffer = []
        else:
            buffer.append(line)
    flush()

    for key, _, _ in calls:
        results.setdefault(key, {"error": "(no output from the CLI)", "kind": "error"})
    return results
