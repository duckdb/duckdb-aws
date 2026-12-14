#!/usr/bin/env python3
"""The adversarial transport suite: aws_sdk_call against adversarial_server.py.

Each case points one call at one misbehaving scenario and asserts the interpreter's
OBSERVABLE contract, on both sides of the wire:
  - the SQL row:   ok / http_status / error code / attempts / message size
  - the stub log:  how many requests were really sent (no hidden retries, no hidden
                   redirect follows, no cross-host hops), whether they carried SigV4
                   authorization, and how many response bytes the client actually accepted
                   (a bounded client stops reading an oversized body)

Run after `make release`:
    python3 scripts/aws_sdk_call_test/run_adversarial.py
Exits nonzero on ANY failed assertion and prints one line per case. A completion sentinel
guards against the batch dying half way: every expected case must report a verdict.

What this suite would have caught: invisible Location
follows (B5), unbounded success/error bodies (B3/B4), permanent failures retried (C7),
CBOR decoder crashes (E14), credential resolution for no-auth operations (A1), unknown
endpoint authSchemes silently signed as SigV4 (A2), shared stub counters hiding retry
bugs (H28).
"""
import json
import sys
import time
import urllib.error
import urllib.request
import uuid

from adv_lib import (MB, MODELS, Stub, Suite, default_paths, parse_rows, require_paths,
                     run_duckdb_batch, sql_quote)


def call_sql(op, scenario_or_none, base, options_extra="", inputs=""):
    options = []
    if scenario_or_none is not None:
        options.append(f"endpoint: '{base}/{scenario_or_none}'")
    options.append(f"models_source: {sql_quote(MODELS)}")
    if options_extra:
        options.append(options_extra)
    inputs_part = f", inputs := {inputs}" if inputs else ""
    return (f"SELECT to_json(t)::VARCHAR FROM (FROM aws_sdk_call('{op}'{inputs_part}, "
            f"options := {{{', '.join(options)}}})) t")


def main():
    duckdb_cli, extension, httpfs = default_paths()
    if not require_paths((duckdb_cli, extension, httpfs)):
        return 2

    other = Stub()
    stub = Stub(other_base=other.base)
    stub.wait_ready()
    other.wait_ready()
    suite = Suite()
    nonce = uuid.uuid4().hex[:8]

    def sid(name):
        return f"{name}.{nonce}"

    try:
        batch = [
            ("redirect-same", call_sql("advsvc get-thing", sid("redirect-same"), stub.base,
                                       "retry: 0", "{name: 'x'}")),
            ("redirect-other", call_sql("advsvc get-thing", sid("redirect-other"), stub.base,
                                        "retry: 0", "{name: 'x'}")),
            ("redirect-loop", call_sql("advsvc get-thing", sid("redirect-loop"), stub.base,
                                       "retry: 0", "{name: 'x'}")),
            ("big200-2mb", call_sql("advsvc get-thing", sid("big200-2mb"), stub.base,
                                    "retry: 0, max_body_size: 1000", "{name: 'x'}")),
            ("big200-20mb", call_sql("advsvc get-thing", sid("big200-20mb"), stub.base,
                                     "retry: 0, max_body_size: 1000", "{name: 'x'}")),
            ("bigerr-2mb", call_sql("advsvc get-thing", sid("bigerr-2mb"), stub.base,
                                    "retry: 0, max_body_size: 1000", "{name: 'x'}")),
            ("bigerr-20mb", call_sql("advsvc get-thing", sid("bigerr-20mb"), stub.base,
                                     "retry: 0, max_body_size: 1000", "{name: 'x'}")),
            ("truncated", call_sql("advsvc get-thing", sid("truncated"), stub.base,
                                   "retry: 0", "{name: 'x'}")),
            ("wronglen", call_sql("advsvc get-thing", sid("wronglen"), stub.base,
                                  "retry: 0", "{name: 'x'}")),
            ("nonjson-error", call_sql("advsvc get-thing", sid("nonjson-error"), stub.base,
                                       "retry: 2", "{name: 'x'}")),
            ("badxml", call_sql("advxml get-xml-thing", sid("badxml"), stub.base, "retry: 0")),
            ("page2fails", call_sql("advsvc list-things", sid("page2fails"), stub.base, "retry: 1")),
            ("throttle", call_sql("advsvc get-thing", sid("throttle"), stub.base,
                                  "retry: 2", "{name: 'x'}")),
            ("needauth", call_sql("advsvc get-thing", sid("needauth"), stub.base,
                                  "retry: 0", "{name: 'x'}")),
            ("advauth-unknown-scheme", call_sql("advauth get-thing", None, stub.base,
                                                "dry_run: true", "{name: 'x'}")),
            ("adv4a-sigv4a-only", call_sql("adv4a get-thing", None, stub.base,
                                           "dry_run: true", "{name: 'x'}")),
        ]
        outputs = run_duckdb_batch(duckdb_cli, extension, httpfs, batch)

        suite.check("batch-completed", "__end__" in outputs,
                    "the CLI batch died before the completion sentinel (a crash?)")

        def rows_of(key):
            return parse_rows(outputs.get(key, []))

        def text_of(key):
            return "\n".join(outputs.get(key, []))

        def status_of(row):
            return row.get("call_status", {})

        # --- redirects: never followed, never cross-host, exactly one send -------------
        for case in ("redirect-same", "redirect-other", "redirect-loop"):
            rows = rows_of(case)
            log = stub.log(sid(case))
            expected_status = 302 if case == "redirect-loop" else 307
            suite.check(f"{case}:error-row",
                        len(rows) == 1 and not status_of(rows[0]).get("ok")
                        and status_of(rows[0]).get("http_status") == expected_status,
                        f"expected one not-ok row with http_status {expected_status}, got {text_of(case)[:400]}")
            suite.check(f"{case}:exactly-one-request", len(log) == 1,
                        f"the stub saw {len(log)} requests - a hidden redirect follow or retry: "
                        + json.dumps(log)[:400])
        other_log = other.log(sid("redirect-other"))
        suite.check("redirect-other:no-cross-host-send", len(other_log) == 0,
                    f"the OTHER host received {len(other_log)} request(s): the redirect was followed "
                    "across hosts invisibly")

        # --- oversized bodies: error category, capped message, bounded bytes -----------
        for case, cap_bytes in (("big200-2mb", 1 * MB), ("big200-20mb", 2 * MB)):
            rows = rows_of(case)
            log = stub.log(sid(case))
            sent = sum(r["bytes_sent"] for r in log)
            suite.check(f"{case}:response-too-large",
                        len(rows) == 1 and status_of(rows[0]).get("code") == "ResponseTooLarge",
                        f"expected a ResponseTooLarge error row, got {text_of(case)[:300]}")
            suite.check(f"{case}:bounded-receive", len(log) == 1 and sent <= cap_bytes,
                        f"stub wrote {sent} bytes over {len(log)} request(s); with max_body_size 1000 "
                        f"the client should stop accepting the body long before {cap_bytes}")
        for case, cap_bytes in (("bigerr-2mb", 1 * MB), ("bigerr-20mb", 2 * MB)):
            rows = rows_of(case)
            log = stub.log(sid(case))
            sent = sum(r["bytes_sent"] for r in log)
            status = status_of(rows[0]) if rows else {}
            message = status.get("message") or ""
            suite.check(f"{case}:error-row",
                        len(rows) == 1 and not status.get("ok")
                        and status.get("code") in ("OversizedErrorBody", "400", "500"),
                        f"expected a not-ok row coded from the error response, got {text_of(case)[:300]}")
            suite.check(f"{case}:capped-message", len(message) <= 256 * 1024,
                        f"call_status.message is {len(message)} chars: the error body escaped "
                        "the size cap (B4)")
            suite.check(f"{case}:bounded-receive", sent <= cap_bytes,
                        f"stub wrote {sent} bytes; error bodies must be bounded too",
                        known_finding="error-status bodies are received in full: the GET "
                        "content-callback bound fires only for success statuses")

        # --- transport misbehavior ------------------------------------------------------
        rows = rows_of("truncated")
        suite.check("truncated:error-row",
                    len(rows) == 1 and not status_of(rows[0]).get("ok"),
                    f"a body cut below Content-Length must be an error, got {text_of('truncated')[:300]}")
        rows = rows_of("wronglen")
        suite.check("wronglen:error-row",
                    len(rows) == 1 and not status_of(rows[0]).get("ok"),
                    "an under-declared Content-Length truncates the JSON body; accepting it as ok "
                    f"hides data loss: {text_of('wronglen')[:300]}")

        # --- decode misbehavior ---------------------------------------------------------
        rows = rows_of("nonjson-error")
        status = status_of(rows[0]) if rows else {}
        suite.check("nonjson-error:status-fallback",
                    len(rows) == 1 and not status.get("ok") and status.get("http_status") == 400
                    and status.get("attempts") == 1,
                    f"an HTML body under a JSON content type: expect a 400 error row after exactly "
                    f"one attempt (400 is permanent), got {text_of('nonjson-error')[:300]}")
        rows = rows_of("badxml")
        suite.check("badxml:serialization-error",
                    len(rows) == 1 and status_of(rows[0]).get("code") == "SerializationError",
                    f"malformed XML must be a SerializationError row, got {text_of('badxml')[:300]}")

        # Hostile CBOR runs in its OWN process: the crash class it guards (E14) would
        # otherwise take the whole shared batch's remaining cases with it.
        cbor_batch = [
            ("cbor-len", call_sql("advcbor get-cbor-thing", sid("cbor-len"), stub.base, "retry: 0")),
            ("cbor-deep", call_sql("advcbor get-cbor-thing", sid("cbor-deep"), stub.base, "retry: 0")),
            ("cbor-trail", call_sql("advcbor get-cbor-thing", sid("cbor-trail"), stub.base, "retry: 0")),
            ("alive-after-cbor", "SELECT to_json(t)::VARCHAR FROM (SELECT 1 AS alive) t"),
        ]
        cbor_out = run_duckdb_batch(duckdb_cli, extension, httpfs, cbor_batch)
        for case in ("cbor-len", "cbor-deep", "cbor-trail"):
            rows = parse_rows(cbor_out.get(case, []))
            suite.check(f"{case}:rejected-not-crashed",
                        len(rows) == 1 and not status_of(rows[0]).get("ok"),
                        f"hostile CBOR must produce an error row (and never kill the process), "
                        f"got {' '.join(cbor_out.get(case, []))[:300]}")
        suite.check("alive-after-cbor", parse_rows(cbor_out.get("alive-after-cbor", [])) == [{"alive": 1}],
                    "the process did not survive the CBOR cases (E14 crash class)")

        # --- invalid UTF-8 inside event-stream frames: degrade, never kill the query ----
        # A JSON payload whose bytes are not unicode becomes a BLOB row, a hostile header
        # value / :event-type is sanitized to base64 text, and the exception frame's code
        # still reaches call_status - the query must deliver all four frames as rows.
        badutf8_sql = ("SELECT to_json(t)::VARCHAR FROM (FROM aws_sdk_call('advsvc stream-things', "
                       "output_format := 'variant', options := {"
                       f"endpoint: '{stub.base}/{sid('events-badutf8')}', "
                       f"models_source: {sql_quote(MODELS)}, retry: 0}})) t")
        badutf8_batch = [
            ("events-badutf8", badutf8_sql),
            ("alive-after-badutf8", "SELECT to_json(t)::VARCHAR FROM (SELECT 1 AS alive) t"),
        ]
        badutf8_out = run_duckdb_batch(duckdb_cli, extension, httpfs, badutf8_batch)
        rows = parse_rows(badutf8_out.get("events-badutf8", []))
        suite.check("events-badutf8:all-frames-rowed",
                    len(rows) == 4,
                    f"invalid UTF-8 in a frame must degrade (BLOB payload / sanitized header "
                    f"text), not kill the query: got {' '.join(badutf8_out.get('events-badutf8', []))[:400]}")
        status = status_of(rows[-1]) if rows else {}
        suite.check("events-badutf8:exception-frame-coded",
                    bool(rows) and not status.get("ok") and status.get("code") == "BadFrame",
                    f"the exception frame's type must still reach call_status.code, got "
                    f"{json.dumps(status)[:200]}")
        suite.check("alive-after-badutf8",
                    parse_rows(badutf8_out.get("alive-after-badutf8", [])) == [{"alive": 1}],
                    "the process did not survive the invalid-UTF-8 frames")

        # --- pagination: a failing page two, retry accounting through the stub log ------
        rows = rows_of("page2fails")
        log = stub.log(sid("page2fails"))
        page2_requests = [r for r in log if "nextToken=p2" in r["path"]]
        error_rows = [r for r in rows if not status_of(r).get("ok")]
        suite.check("page2fails:error-surfaced",
                    len(error_rows) >= 1 and status_of(error_rows[-1]).get("code") == "InternalFailure",
                    f"the failing page must surface as an error, got {text_of('page2fails')[:400]}")
        suite.check("page2fails:attempt-accounting",
                    len(page2_requests) == 2 and len(log) == 3,
                    f"with retries:1 page two must be tried exactly twice (stub saw {len(log)} "
                    f"requests, {len(page2_requests)} for page two)")

        # --- throttle-then-success with per-scenario state ------------------------------
        rows = rows_of("throttle")
        log = stub.log(sid("throttle"))
        status = status_of(rows[0]) if rows else {}
        suite.check("throttle:second-attempt-wins",
                    len(rows) == 1 and status.get("ok") and status.get("attempts") == 2
                    and len(log) == 2,
                    f"expected ok on attempt 2 with exactly 2 requests, got {text_of('throttle')[:300]} "
                    f"/ {len(log)} requests")

        # --- authorization --------------------------------------------------------------
        rows = rows_of("needauth")
        log = stub.log(sid("needauth"))
        suite.check("needauth:signed-and-accepted",
                    len(rows) == 1 and status_of(rows[0]).get("ok")
                    and log and all(r["auth"] == "sigv4" for r in log),
                    f"every interpreter request must carry well-formed SigV4 authorization: "
                    f"{json.dumps(log)[:300]}")
        # The stub itself must refuse an unsigned request (the oracle the signature
        # assertions stand on).
        unsigned = urllib.request.Request(f"{stub.base}/{sid('needauth')}/things/x")
        try:
            with urllib.request.urlopen(unsigned, timeout=5) as reply:
                unsigned_status = reply.status
        except urllib.error.HTTPError as err:
            unsigned_status = err.code
        suite.check("needauth:stub-refuses-unsigned", unsigned_status == 403,
                    f"the stub accepted an unsigned request with {unsigned_status}")

        # --- auth-scheme resolution (dry_run, nothing sent) -----------------------------
        advauth_text = text_of("advauth-unknown-scheme")
        advauth_rows = rows_of("advauth-unknown-scheme")
        advauth_headers = dict(advauth_rows[0].get("call_request", {}).get("headers", {}) or {}) \
            if advauth_rows else {}
        signed_anyway = bool(advauth_headers.get("Authorization") or advauth_headers.get("authorization"))
        suite.check("advauth:unknown-scheme-refused",
                    not advauth_rows and ("auth" in advauth_text.lower() or "scheme" in advauth_text.lower()),
                    "an endpoint whose ruleset offers ONLY an unknown auth scheme must refuse "
                    f"loudly, not sign model SigV4; got: {advauth_text[:300] or 'a signed request'}"
                    + (" [request WAS signed]" if signed_anyway else ""))
        adv4a_text = text_of("adv4a-sigv4a-only")
        suite.check("adv4a:sigv4a-only-refused",
                    not rows_of("adv4a-sigv4a-only") and "sigv4a" in adv4a_text.lower(),
                    f"a sigv4a-only endpoint must refuse at signing, got: {adv4a_text[:300]}")

        # --- no-auth operation without any secrets (own process, A1) --------------------
        noauth_batch = [("noauth", call_sql("advsvc no-auth-thing", sid("noauth"), stub.base,
                                            "retry: 0"))]
        noauth_out = run_duckdb_batch(duckdb_cli, extension, httpfs, noauth_batch,
                                         create_secret=False)
        rows = parse_rows(noauth_out.get("noauth", []))
        log = stub.log(sid("noauth"))
        suite.check("noauth:no-credential-resolution",
                    len(rows) == 1 and status_of(rows[0]).get("ok")
                    and log and all(r["auth"] == "none" for r in log),
                    "an authtype:none operation must work with ZERO secrets and send NO "
                    f"Authorization header; got {' '.join(noauth_out.get('noauth', []))[:300]} / "
                    f"log {json.dumps(log)[:200]}")

        # --- slow drip: the call must TERMINATE, never hang (own process, timed) --------
        # NOTE the deliberate weakness of this pin: `timeout` is a per-socket-read timeout
        # (SDK semantics), so a server dripping faster than the timeout can hold the
        # connection for the whole body - the only bound on a slow-loris response today is
        # the drip's own length. The assertion here is "terminates within the drip's
        # duration plus margin, with a well-formed verdict"; a wall-clock receive budget
        # would be the stronger contract (reported as a finding, not asserted).
        drip_batch = [("slowdrip", call_sql("advsvc get-thing", sid("slowdrip"), stub.base,
                                            "retry: 0, timeout: 1", "{name: 'x'}"))]
        started = time.time()
        drip_out = run_duckdb_batch(duckdb_cli, extension, httpfs, drip_batch)
        elapsed = time.time() - started
        rows = parse_rows(drip_out.get("slowdrip", []))
        suite.check("slowdrip:terminates",
                    len(rows) == 1 and elapsed < 25 and isinstance(status_of(rows[0]).get("ok"), bool),
                    f"a dripped body must end in a verdict within the drip's duration; took "
                    f"{elapsed:.1f} s, got {' '.join(drip_out.get('slowdrip', []))[:300]}")

        # --- retry classification matrix (ported from botocore test_retryhandler) -------
        # which statuses/codes retry, with the attempt count verified through the stub log
        retry_matrix = [
            ("status-500", 3), ("status-502", 3), ("status-503", 3), ("status-504", 3),
            ("status-429", 3),
            ("status-400", 1), ("status-403", 1), ("status-404", 1), ("status-501", 1),
            ("code-Throttling", 3), ("code-ThrottlingException", 3), ("code-SlowDown", 3),
            ("code-RequestLimitExceeded", 3),
            ("code-ValidationException", 1), ("code-AccessDeniedException", 1),
        ]
        matrix_batch = [(case, call_sql("advsvc get-thing", sid(case), stub.base,
                                        "retry: 2", "{name: 'x'}"))
                        for case, _ in retry_matrix]
        matrix_out = run_duckdb_batch(duckdb_cli, extension, httpfs, matrix_batch)
        for case, want_attempts in retry_matrix:
            rows = parse_rows(matrix_out.get(case, []))
            log = stub.log(sid(case))
            status = status_of(rows[0]) if rows else {}
            suite.check(f"retry:{case}",
                        len(rows) == 1 and not status.get("ok")
                        and status.get("attempts") == want_attempts
                        and len(log) == want_attempts,
                        f"expected {want_attempts} attempt(s) (botocore's classification), "
                        f"got attempts={status.get('attempts')} log={len(log)} "
                        f"{' '.join(matrix_out.get(case, []))[:200]}")

        # --- request checksum values (ported from botocore test_httpchecksum) -----------
        import base64 as _b64
        import hashlib as _hashlib
        import zlib as _zlib
        body_bytes = b'{"name":"xyz"}'
        expected_sums = {
            "CRC32": _b64.b64encode(_zlib.crc32(body_bytes).to_bytes(4, "big")).decode(),
            "SHA1": _b64.b64encode(_hashlib.sha1(body_bytes).digest()).decode(),
            "SHA256": _b64.b64encode(_hashlib.sha256(body_bytes).digest()).decode(),
        }
        try:
            from botocore.httpchecksum import Crc32cChecksum
            crc32c = Crc32cChecksum()
            crc32c.update(body_bytes)
            expected_sums["CRC32C"] = crc32c.b64digest()
        except Exception:
            pass
        sum_batch = [("sum-default", call_sql("advsvc post-checksummed", None, stub.base,
                                              "dry_run: true", "{name: 'xyz'}"))]
        for algo in expected_sums:
            sum_batch.append((f"sum-{algo}", call_sql(
                "advsvc post-algo", None, stub.base, "dry_run: true",
                f"{{name: 'xyz', Algo: '{algo}'}}")))
        sum_out = run_duckdb_batch(duckdb_cli, extension, httpfs, sum_batch)

        def checksum_header(key, header):
            rows = parse_rows(sum_out.get(key, []))
            headers = ((rows[0].get("call_request") or {}).get("headers") or {}) if rows else {}
            return {k.lower(): v for k, v in headers.items()}.get(header)

        suite.check("checksum:default-crc32",
                    checksum_header("sum-default", "x-amz-checksum-crc32") == expected_sums["CRC32"],
                    f"requestChecksumRequired without an algorithm member defaults to CRC32 "
                    f"(botocore's rule); got {checksum_header('sum-default', 'x-amz-checksum-crc32')!r}, "
                    f"want {expected_sums['CRC32']!r}")
        for algo, want in expected_sums.items():
            got = checksum_header(f"sum-{algo}", f"x-amz-checksum-{algo.lower()}")
            suite.check(f"checksum:{algo}",
                        got == want,
                        f"x-amz-checksum-{algo.lower()} must be {want!r} for body "
                        f"{body_bytes!r}, got {got!r}: "
                        f"{' '.join(sum_out.get(f'sum-{algo}', []))[:200]}")

        # --- response checksum validation (ENABLED mode) ---------------------------------
        sumval_batch = [
            ("goodsum", call_sql("advsvc get-summed", sid("goodsum"), stub.base,
                                 "retry: 0", "{Mode: 'ENABLED'}")),
            ("badsum", call_sql("advsvc get-summed", sid("badsum"), stub.base,
                                "retry: 0", "{Mode: 'ENABLED'}")),
            ("badsum-mode-off", call_sql("advsvc get-summed", sid("badsum") + "o", stub.base,
                                         "retry: 0")),
        ]
        sumval_out = run_duckdb_batch(duckdb_cli, extension, httpfs, sumval_batch)
        rows = parse_rows(sumval_out.get("goodsum", []))
        suite.check("checksum:response-valid",
                    len(rows) == 1 and status_of(rows[0]).get("ok"),
                    f"a correct response checksum under ENABLED mode is ok, got "
                    f"{' '.join(sumval_out.get('goodsum', []))[:200]}")
        rows = parse_rows(sumval_out.get("badsum", []))
        suite.check("checksum:response-mismatch",
                    len(rows) == 1 and not status_of(rows[0]).get("ok")
                    and status_of(rows[0]).get("code") == "ResponseChecksumMismatch",
                    f"a wrong response checksum under ENABLED mode is an error row, got "
                    f"{' '.join(sumval_out.get('badsum', []))[:200]}")
        rows = parse_rows(sumval_out.get("badsum-mode-off", []))
        suite.check("checksum:response-mode-off",
                    len(rows) == 1 and status_of(rows[0]).get("ok"),
                    f"without ENABLED mode a wrong checksum header is ignored (botocore's "
                    f"rule), got {' '.join(sumval_out.get('badsum-mode-off', []))[:200]}")

    finally:
        stub.stop()
        other.stop()

    return suite.finish()


if __name__ == "__main__":
    sys.exit(main())
