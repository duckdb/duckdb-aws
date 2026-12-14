#!/usr/bin/env python3
"""Cross-entry-point consistency: the same operation, the same stub response, through
EVERY entry point - and the verdicts must agree.

Entry points:
  typed    FROM aws_sdk_call(op, ...)                      model-typed columns
  vtable   FROM aws_sdk_call(op, output_format:='variant') VARIANT rows
  scalar   SELECT aws_sdk_call(op, inputs := ...)            one VARIANT tree
  parse    SELECT aws_sdk_parse_response(op, status, headers, body)   decode only
  capi     FROM aws_sdk_call_api_probe(op, ...)            AwsSdkCall::Execute directly

Fixed stub responses (adversarial_server.py scenarios): success, service error, an event
stream carrying an exception frame, a later-page failure, an oversized body. For each, the
entry points must agree on ok/error, the error code, the attempt count and the row/item
count - the bug class where one surface reports success while another reports the same
wire bytes as a failure (the scalar returning ok:true for a stream whose last frame is an
exception was one).

Plus the NO-SECRETS AUTH MATRIX: an operation per auth mode (none / sigv4 / sigv4a-only /
unknown scheme), dry_run with zero secrets in the catalog. Credential resolution must
happen ONLY when the mode needs it: authtype none succeeds unsigned; sigv4 fails asking
for credentials; sigv4a-only and unknown schemes are refused for the SCHEME, never for
missing credentials (the refusal needs no secret to be decided).

Run after a build with the test functions enabled (the capi entry point is
aws_sdk_call_api_probe, which release builds do not register):
    make release EXT_FLAGS=-DAWS_SDK_CALL_TEST_FUNCTIONS=ON
    python3 scripts/aws_sdk_call_test/run_entrypoint_consistency.py
"""
import base64
import json
import sys
import uuid

from adv_lib import MODELS, Stub, Suite, default_paths, parse_rows, require_paths, run_duckdb_batch, sql_quote


def options_sql(scenario, base, extra=""):
    options = []
    if scenario is not None:
        options.append(f"endpoint: '{base}/{scenario}'")
    options.append(f"models_source: {sql_quote(MODELS)}")
    if extra:
        options.append(extra)
    return "{" + ", ".join(options) + "}"


def typed_sql(op, scenario, base, extra="", inputs=""):
    inputs_part = f", inputs := {inputs}" if inputs else ""
    return (f"SELECT to_json(t)::VARCHAR FROM (FROM aws_sdk_call('{op}'{inputs_part}, "
            f"options := {options_sql(scenario, base, extra)})) t")


def vtable_sql(op, scenario, base, extra="", inputs=""):
    inputs_part = f", inputs := {inputs}" if inputs else ""
    return (f"SELECT to_json(t)::VARCHAR FROM (FROM aws_sdk_call('{op}'{inputs_part}, "
            f"output_format := 'variant', options := {options_sql(scenario, base, extra)})) t")


def scalar_sql(op, scenario, base, extra="", inputs="NULL"):
    return (f"SELECT to_json(t)::VARCHAR FROM (SELECT aws_sdk_call('{op}', inputs := {inputs}, options := "
            f"{options_sql(scenario, base, extra)})::JSON AS v) t")


def capi_sql(op, scenario, base, extra="", inputs="", typed=True):
    inputs_part = f", inputs := {inputs}" if inputs else ""
    typed_part = "" if typed else ", typed := false"
    return (f"SELECT to_json(t)::VARCHAR FROM (FROM aws_sdk_call_api_probe('{op}'{inputs_part}{typed_part}, "
            f"options := {options_sql(scenario, base, extra)})) t")


def parse_sql(op, status, headers, body_bytes):
    headers_json = json.dumps(headers)
    body_b64 = base64.b64encode(body_bytes).decode()
    return (f"SELECT to_json(t)::VARCHAR FROM (SELECT aws_sdk_parse_response('{op}', {status}, "
            f"{sql_quote(headers_json)}, {sql_quote(body_b64)}, true, {sql_quote(MODELS)})::JSON AS p) t")


def status_of(row):
    return row.get("call_status") or {}


def main():
    duckdb_cli, extension, httpfs = default_paths()
    if not require_paths((duckdb_cli, extension, httpfs)):
        return 2

    stub = Stub()
    stub.wait_ready()
    suite = Suite()
    nonce = uuid.uuid4().hex[:8]

    def sid(name):
        return f"{name}.{nonce}"

    try:
        # The parse leg feeds the SAME fixture bytes the stub serves, fetched directly.
        ok_status, ok_headers, ok_body = stub.fetch(f"/{sid('ok') + 'f'}/things/x")
        err_status, err_headers, err_body = stub.fetch(f"/{sid('svcerr') + 'f'}/things/x")
        ev_status, ev_headers, ev_body = stub.fetch(f"/{sid('events') + 'f'}/stream-things")

        def plain_headers(headers):
            return {k: v for k, v in headers.items()
                    if k.lower() in ("content-type", "x-amzn-requestid", "x-amzn-errortype")}

        batch = [
            # success
            ("ok-typed", typed_sql("advsvc get-thing", sid("ok"), stub.base, "retry: 0", "{name: 'x'}")),
            ("ok-vtable", vtable_sql("advsvc get-thing", sid("ok"), stub.base, "retry: 0", "{name: 'x'}")),
            ("ok-scalar", scalar_sql("advsvc get-thing", sid("ok"), stub.base, "retry: 0", "{name: 'x'}")),
            ("ok-capi", capi_sql("advsvc get-thing", sid("ok"), stub.base, "retry: 0", "{name: 'x'}")),
            ("ok-parse", parse_sql("advsvc get-thing", ok_status, plain_headers(ok_headers), ok_body)),
            # service error
            ("err-typed", typed_sql("advsvc get-thing", sid("svcerr"), stub.base, "retry: 2", "{name: 'x'}")),
            ("err-vtable", vtable_sql("advsvc get-thing", sid("svcerr"), stub.base, "retry: 2", "{name: 'x'}")),
            ("err-scalar", scalar_sql("advsvc get-thing", sid("svcerr"), stub.base, "retry: 2", "{name: 'x'}")),
            ("err-capi", capi_sql("advsvc get-thing", sid("svcerr"), stub.base, "retry: 2", "{name: 'x'}")),
            ("err-parse", parse_sql("advsvc get-thing", err_status, plain_headers(err_headers), err_body)),
            # event stream with an exception frame
            ("ev-vtable", vtable_sql("advsvc stream-things", sid("events"), stub.base, "retry: 0")),
            ("ev-scalar", scalar_sql("advsvc stream-things", sid("events"), stub.base, "retry: 0")),
            ("ev-capi", capi_sql("advsvc stream-things", sid("events"), stub.base, "retry: 0",
                                 typed=False)),
            ("ev-parse", parse_sql("advsvc stream-things", ev_status, plain_headers(ev_headers), ev_body)),
            # later-page failure
            ("page-typed", typed_sql("advsvc list-things", sid("page2fails") + "t", stub.base, "retry: 0")),
            ("page-vtable", vtable_sql("advsvc list-things", sid("page2fails") + "v", stub.base, "retry: 0")),
            ("page-scalar", scalar_sql("advsvc list-things", sid("page2fails") + "s", stub.base, "retry: 0")),
            ("page-capi", capi_sql("advsvc list-things", sid("page2fails") + "c", stub.base, "retry: 0")),
            # oversized body
            ("big-typed", typed_sql("advsvc get-thing", sid("big200-2mb"), stub.base,
                                    "retry: 0, max_body_size: 1000", "{name: 'x'}")),
            ("big-vtable", vtable_sql("advsvc get-thing", sid("big200-2mb"), stub.base,
                                      "retry: 0, max_body_size: 1000", "{name: 'x'}")),
            ("big-scalar", scalar_sql("advsvc get-thing", sid("big200-2mb"), stub.base,
                                      "retry: 0, max_body_size: 1000", "{name: 'x'}")),
            ("big-capi", capi_sql("advsvc get-thing", sid("big200-2mb"), stub.base,
                                  "retry: 0, max_body_size: 1000", "{name: 'x'}")),
        ]
        outputs = run_duckdb_batch(duckdb_cli, extension, httpfs, batch)
        suite.check("batch-completed", "__end__" in outputs,
                    "the CLI batch died before the completion sentinel")

        def rows_of(key):
            return parse_rows(outputs.get(key, []))

        def text_of(key):
            return "\n".join(outputs.get(key, [])).strip()

        def one_verdict(key):
            """(ok, code, attempts) however the entry point reports it; None when absent."""
            rows = rows_of(key)
            if not rows:
                return None
            if key.endswith("-scalar"):
                tree = rows[0].get("v") or {}
                status = tree.get("call_status") or {}
                return status.get("ok"), status.get("code"), status.get("attempts")
            if key.endswith("-capi"):
                row = rows[0]
                return row.get("ok"), row.get("code"), row.get("attempts")
            status = status_of(rows[-1])
            return status.get("ok"), status.get("code"), status.get("attempts")

        # --- success: every surface says ok, carries the value, one attempt ------------
        for key in ("ok-typed", "ok-vtable", "ok-scalar", "ok-capi"):
            verdict = one_verdict(key)
            suite.check(f"{key}", verdict == (True, None, 1),
                        f"expected (ok, no code, 1 attempt), got {verdict}: {text_of(key)[:200]}")
        suite.check("ok-value-agreement",
                    all("target" in text_of(k) for k in ("ok-typed", "ok-vtable", "ok-scalar",
                                                         "ok-capi", "ok-parse")),
                    "the decoded value 'target' must be visible through every entry point")

        # --- service error: same verdict, same code, same attempts, same message -------
        verdicts = {k: one_verdict(k) for k in ("err-typed", "err-vtable", "err-scalar", "err-capi")}
        suite.check("err-verdict-agreement",
                    all(v == (False, "NotFoundException", 1) for v in verdicts.values()),
                    f"a 404 NotFoundException is permanent (1 attempt) and not ok on EVERY "
                    f"surface; got {verdicts}")
        parse_tree = (rows_of("err-parse") or [{}])[0].get("p") or {}
        suite.check("err-parse-agreement",
                    parse_tree.get("error_code") == "NotFoundException"
                    and parse_tree.get("error_message") == "no such thing",
                    f"aws_sdk_parse_response must extract the same code/message the execute "
                    f"path reports, got {json.dumps(parse_tree)[:200]}")
        err_messages = {k: text_of(k).count("no such thing") > 0
                        for k in ("err-typed", "err-vtable", "err-scalar", "err-capi")}
        suite.check("err-message-agreement", all(err_messages.values()),
                    f"the service's message must survive every surface: {err_messages}")

        # --- event stream with an exception frame: the failure is NEVER silent ---------
        ev_rows = rows_of("ev-vtable")
        exception_rows = [r for r in ev_rows
                          if "exception" in json.dumps(r.get("output") or {}).lower()
                          or (r.get("output") or {}).get("message_type") == "exception"]
        suite.check("ev-vtable-exception-visible",
                    len(ev_rows) >= 3 and len(exception_rows) == 1,
                    f"the variant table must emit one row per frame with the exception frame "
                    f"present, got {len(ev_rows)} rows: {text_of('ev-vtable')[:300]}")
        suite.check("ev-vtable-exception-not-ok",
                    exception_rows and not status_of(exception_rows[0]).get("ok"),
                    "an in-stream exception frame must not ride an ok=true call_status "
                    f"(D10): {text_of('ev-vtable')[:300]}")
        ev_scalar_rows = rows_of("ev-scalar")
        scalar_refused = not ev_scalar_rows and ("event stream" in text_of("ev-scalar").lower()
                                                 or "eventstream" in text_of("ev-scalar").lower())
        scalar_tree = (ev_scalar_rows or [{}])[0].get("v") or {}
        scalar_not_ok = isinstance(scalar_tree, dict) and scalar_tree.get("call_status", {}).get("ok") is False
        suite.check("ev-scalar-no-silent-ok", scalar_refused or scalar_not_ok,
                    "the scalar must refuse event-stream operations or mark the stream failed "
                    f"- never ok:true with frames dropped (D10); got {text_of('ev-scalar')[:300]}")
        capi_verdict = one_verdict("ev-capi")
        capi_text = text_of("ev-capi").lower()
        suite.check("ev-capi-not-ok",
                    (capi_verdict is not None and capi_verdict[0] is False)
                    or (capi_verdict is None and "event stream" in capi_text),
                    f"the C++ API must refuse an event-stream operation or report the "
                    f"exception frame as failed - never a silent ok; got {capi_verdict}: "
                    f"{text_of('ev-capi')[:200]}")
        parse_events = ((rows_of("ev-parse") or [{}])[0].get("p") or {}).get("events") or []
        suite.check("ev-parse-frames",
                    len(parse_events) == 3 and any("exception" in json.dumps(e).lower()
                                                   for e in parse_events),
                    f"parse_response must decode all 3 frames including the exception, got "
                    f"{json.dumps(parse_events)[:300]}")

        # --- later-page failure: partial results never masquerade as success. The pinned
        # TABLE contract (lazy pagination): page one's item rows stream out with their own ok
        # call_status, then ONE TRAILING ERROR ROW follows - never recalled, never reordered,
        # carrying the failed page's continuation token in call_status.continuation_token.
        # The C++ Execute keeps the eager discard-all contract; the SCALAR never
        # auto-paginates, so its page 1 must carry the continuation token visibly.
        page_typed_rows = rows_of("page-typed")
        typed_errors = [r for r in page_typed_rows if status_of(r).get("ok") is False]
        trailing = status_of(page_typed_rows[-1]) if page_typed_rows else {}
        suite.check("page-typed-trailing-error-row",
                    len(page_typed_rows) == 3 and len(typed_errors) == 1
                    and trailing.get("ok") is False
                    and trailing.get("code") == "InternalFailure"
                    and "failed fetching page 2" in (trailing.get("message") or "")
                    and trailing.get("continuation_token") == "p2"
                    and all(status_of(r).get("ok") is True for r in page_typed_rows[:-1]),
                    f"typed mode: page one's 2 item rows (ok) then ONE trailing error row "
                    f"naming the failed page with its continuation_token, got "
                    f"{len(page_typed_rows)} rows: {text_of('page-typed')[:400]}")
        page_verdicts = {k: one_verdict(k) for k in ("page-vtable", "page-capi")}
        suite.check("page-failure-never-silent",
                    all(v is not None and v[0] is False and v[1] == "InternalFailure"
                        for v in page_verdicts.values()),
                    f"the auto-paginating surfaces must end on the failure on a failing "
                    f"page: {page_verdicts}")
        scalar_tree = (rows_of("page-scalar") or [{}])[0].get("v") or {}
        suite.check("page-scalar-token-visible",
                    scalar_tree.get("call_status", {}).get("ok") is True
                    and scalar_tree.get("nextToken") == "p2",
                    "the scalar never auto-paginates: page 1 is ok ONLY with its "
                    f"continuation token visible to the caller, got {json.dumps(scalar_tree)[:200]}")
        capi_row = (rows_of("page-capi") or [{}])[0]
        suite.check("page-capi-partial-contract",
                    capi_row.get("page_count", 0) == 0 and capi_row.get("output_null") is True
                    and "paginate := false" in (capi_row.get("message") or ""),
                    f"the C++ API discards earlier pages on a later-page failure and points "
                    f"at paginate := false, got {json.dumps(capi_row)[:250]}")

        # --- oversized: the same code everywhere ----------------------------------------
        big_verdicts = {k: one_verdict(k) for k in ("big-typed", "big-vtable", "big-scalar", "big-capi")}
        suite.check("big-verdict-agreement",
                    all(v is not None and v[0] is False and v[1] == "ResponseTooLarge"
                        for v in big_verdicts.values()),
                    f"an over-cap body is ResponseTooLarge on every surface: {big_verdicts}")

        # --- the no-secrets auth matrix (own process: ZERO secrets) --------------------
        auth_batch = [
            ("auth-none", typed_sql("advsvc no-auth-thing", None, stub.base, "dry_run: true")),
            ("auth-none-scalar", scalar_sql("advsvc no-auth-thing", None, stub.base, "dry_run: true")),
            ("auth-none-capi", capi_sql("advsvc no-auth-thing", None, stub.base, "dry_run: true")),
            ("auth-sigv4", typed_sql("advsvc get-thing", None, stub.base, "dry_run: true", "{name: 'x'}")),
            ("auth-sigv4-scalar", scalar_sql("advsvc get-thing", None, stub.base, "dry_run: true", "{name: 'x'}")),
            ("auth-sigv4-capi", capi_sql("advsvc get-thing", None, stub.base, "dry_run: true", "{name: 'x'}")),
            ("auth-sigv4a", typed_sql("adv4a get-thing", None, stub.base, "dry_run: true", "{name: 'x'}")),
            ("auth-unknown", typed_sql("advauth get-thing", None, stub.base, "dry_run: true", "{name: 'x'}")),
        ]
        auth_out = run_duckdb_batch(duckdb_cli, extension, httpfs, auth_batch, create_secret=False)

        def auth_text(key):
            return "\n".join(auth_out.get(key, [])).strip()

        def auth_rows(key):
            return parse_rows(auth_out.get(key, []))

        for key in ("auth-none", "auth-none-scalar", "auth-none-capi"):
            rows = auth_rows(key)
            text = auth_text(key)
            signed = '"authorization"' in text.lower().replace("': ", '": ')
            suite.check(f"{key}:no-credentials-needed",
                        bool(rows) and "credentials" not in text.lower() and not signed,
                        "an authtype:none operation must dry_run with ZERO secrets and produce "
                        f"an UNSIGNED request; got {text[:250]}")
        for key in ("auth-sigv4", "auth-sigv4-scalar", "auth-sigv4-capi"):
            text = auth_text(key)
            suite.check(f"{key}:credentials-required",
                        not auth_rows(key) and "credentials" in text.lower(),
                        f"a sigv4 operation with zero secrets must ask for credentials, got {text[:250]}")
        sigv4a_text = auth_text("auth-sigv4a")
        suite.check("auth-sigv4a:scheme-refusal-not-credential-error",
                    not auth_rows("auth-sigv4a") and "sigv4a" in sigv4a_text.lower()
                    and "no aws credentials" not in sigv4a_text.lower(),
                    "a sigv4a-only endpoint is refused for the SCHEME - deciding that needs no "
                    f"secret, so the error must not be about credentials; got {sigv4a_text[:250]}",
                    known_finding="credential resolution runs before endpoint auth-scheme "
                    "resolution, so with zero secrets the credential error masks the refusal")
        unknown_text = auth_text("auth-unknown")
        suite.check("auth-unknown:scheme-refusal-not-credential-error",
                    not auth_rows("auth-unknown")
                    and ("scheme" in unknown_text.lower() or "auth" in unknown_text.lower())
                    and "no aws credentials" not in unknown_text.lower(),
                    "an unknown auth scheme is refused for the SCHEME, with no credential "
                    f"resolution first; got {unknown_text[:250]}",
                    known_finding="credential resolution runs before endpoint auth-scheme "
                    "resolution, so with zero secrets the credential error masks the refusal")
    finally:
        stub.stop()

    return suite.finish()


if __name__ == "__main__":
    sys.exit(main())
