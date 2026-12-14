#!/usr/bin/env python3
"""An adversarial HTTP stub for aws_sdk_call's transport and response hardening.

Unlike stub_server.py (a well-behaved AWS-shaped fixture), every route here MISBEHAVES in
one specific way: oversized bodies, redirects, slow drips, truncation, lying Content-Length,
wrong content types, malformed XML, hostile CBOR, failing later pages, throttling, and
authorization checks. The driver is scripts/aws_sdk_call_test/run_adversarial.py; the
synthetic service models live in scripts/aws_sdk_call_test/adversarial_models/.

Scenario routing: the FIRST path segment is the scenario id, `<name>` or `<name>.<nonce>`.
The interpreter's `endpoint` option appends its base path, so a test points one call at one
scenario with `endpoint: 'http://127.0.0.1:PORT/<scenario-id>'`. Behavior is selected by
`<name>`; ALL per-scenario state (the throttle counter) is keyed by the FULL id, so two
tests - or two runs - never share a counter: a fresh nonce is a fresh scenario.

Every request is logged (method, path, authorization kind, body size, bytes of response
actually written before the client hung up). Control surface, never signed:
    GET /__log/<scenario-id>   -> {"requests": [...]}  every request seen for the scenario
    GET /__ping                -> 200 "pong"

Two instances make hidden cross-host sends observable: start a second instance and pass
its base URL as --other-base; `redirect-other` answers a 307 whose Location points at the
OTHER instance, and the driver asserts the other instance's log stayed empty.
"""
import base64
import json
import re
import struct
import sys
import threading
import time
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

LOCK = threading.Lock()
REQUEST_LOG = {}  # scenario id -> [record, ...]
THROTTLE_COUNTS = {}  # scenario id -> calls seen (state keyed by FULL id, never shared)
PRIMED = {}  # scenario id -> {status, content_type, body}: test-primed responses

OTHER_BASE = None  # --other-base: the second instance redirect-other points at

SIGV4_AUTH_RE = re.compile(
    r"AWS4-HMAC-SHA256 Credential=[^/]+/\d{8}/[^/]+/[^/]+/aws4_request, "
    r"SignedHeaders=[^,]+, Signature=[0-9a-f]{64}$"
)

MB = 1024 * 1024


def classify_auth(value):
    if not value:
        return "none"
    if SIGV4_AUTH_RE.match(value):
        return "sigv4"
    return "malformed"


def build_event_stream():
    """initial-response + one event + one EXCEPTION frame, all CRC-valid."""

    def header(name, value):
        out = bytes([len(name)]) + name.encode()
        out += bytes([7]) + struct.pack(">H", len(value)) + value.encode()
        return out

    def frame(headers, payload):
        header_bytes = b"".join(header(n, v) for n, v in headers)
        total = 12 + len(header_bytes) + len(payload) + 4
        prelude = struct.pack(">II", total, len(header_bytes))
        prelude_crc = struct.pack(">I", zlib.crc32(prelude))
        message = prelude + prelude_crc + header_bytes + payload
        return message + struct.pack(">I", zlib.crc32(message))

    body = b""
    body += frame([(":message-type", "event"), (":event-type", "initial-response"),
                   (":content-type", "application/json")], b"{}")
    body += frame([(":message-type", "event"), (":event-type", "thing"),
                   (":content-type", "application/json")], json.dumps({"name": "thing-a"}).encode())
    body += frame([(":message-type", "exception"), (":exception-type", "ThingTrouble"),
                   (":content-type", "application/json")],
                  json.dumps({"message": "stream trouble"}).encode())
    return body


def build_bad_utf8_event_stream():
    """CRC-valid frames carrying INVALID UTF-8: inside a JSON payload (parses, but the
    bytes are not unicode), in a string header value, in :event-type, and in an exception
    frame's message. Hostile bytes must DEGRADE (BLOB payload, sanitized header text),
    never kill the query with an unlocatable 'Invalid unicode'."""

    def header(name, value):  # value: raw bytes, written as a type-7 (string) header
        out = bytes([len(name)]) + name.encode()
        out += bytes([7]) + struct.pack(">H", len(value)) + value
        return out

    def frame(headers, payload):
        header_bytes = b"".join(header(n, v) for n, v in headers)
        total = 12 + len(header_bytes) + len(payload) + 4
        prelude = struct.pack(">II", total, len(header_bytes))
        prelude_crc = struct.pack(">I", zlib.crc32(prelude))
        message = prelude + prelude_crc + header_bytes + payload
        return message + struct.pack(">I", zlib.crc32(message))

    body = b""
    # 1: a JSON content type whose payload parses but is not valid UTF-8
    body += frame([(":message-type", b"event"), (":event-type", b"thing"),
                   (":content-type", b"application/json")], b'{"name":"\xff\xfebad"}')
    # 2: a generic string header whose value is not valid UTF-8
    body += frame([(":message-type", b"event"), (":event-type", b"thing"),
                   ("x-note", b"n\xff"), (":content-type", b"text/plain")], b"fine")
    # 3: the :event-type itself is not valid UTF-8
    body += frame([(":message-type", b"event"), (":event-type", b"ev\xff"),
                   (":content-type", b"text/plain")], b"ok")
    # 4: an exception frame whose JSON message carries invalid bytes
    body += frame([(":message-type", b"exception"), (":exception-type", b"BadFrame"),
                   (":content-type", b"application/json")], b'{"message":"tr\xff"}')
    return body


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    # -- plumbing ---------------------------------------------------------

    def _read_request_body(self):
        length = int(self.headers.get("content-length", "0") or "0")
        body = self.rfile.read(length) if length else b""
        self._last_body = body
        return body

    def _log_request(self, scenario, body_len):
        record = {
            "method": self.command,
            "path": self.path,
            "auth": classify_auth(self.headers.get("authorization")),
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "body_len": body_len,
            "body_b64": (base64.b64encode(getattr(self, "_last_body", b"")).decode()
                         if body_len and body_len <= 64 * 1024 else ""),
            "bytes_sent": 0,
            "completed": False,
        }
        with LOCK:
            REQUEST_LOG.setdefault(scenario, []).append(record)
        return record

    def _write_counted(self, record, status, headers, body, chunk=64 * 1024,
                       drip_delay=0.0, truncate_at=None, declared_length=None):
        """Send a response writing the body in chunks, recording how many bytes actually
        left before the client hung up; optionally lie about Content-Length, cut the body
        short, or sleep between chunks."""
        try:
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("content-length",
                             str(declared_length if declared_length is not None else len(body)))
            self.end_headers()
            limit = truncate_at if truncate_at is not None else len(body)
            sent = 0
            while sent < limit:
                piece = body[sent:sent + chunk]
                if truncate_at is not None:
                    piece = piece[:limit - sent]
                self.wfile.write(piece)
                self.wfile.flush()
                sent += len(piece)
                with LOCK:
                    record["bytes_sent"] = sent
                if drip_delay and sent < limit:
                    time.sleep(drip_delay)
            with LOCK:
                record["completed"] = True
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass  # the client stopped reading: bytes_sent keeps what got through
        if truncate_at is not None or (declared_length is not None and declared_length != len(body)):
            # The framing lied, so the connection cannot be reused.
            self.close_connection = True

    def _send_json(self, record, status, obj, extra_headers=()):
        body = json.dumps(obj).encode()
        headers = [("content-type", "application/json"), ("x-amzn-requestid", "req-adv")]
        headers.extend(extra_headers)
        self._write_counted(record, status, headers, body)

    # -- scenario dispatch -------------------------------------------------

    def _dispatch(self):
        url = urlparse(self.path)
        segments = [s for s in url.path.split("/") if s]

        # Control surface.
        if segments and segments[0] == "__ping":
            record = self._log_request("__ping", 0)
            self._write_counted(record, 200, [("content-type", "text/plain")], b"pong")
            return
        if segments and segments[0] == "__prime":
            # PUT/POST /__prime/<scenario id>: store this body (plus x-prime-status and
            # x-prime-content-type) and serve it for every later request of that scenario.
            scenario = segments[1] if len(segments) > 1 else ""
            body = self._read_request_body()
            with LOCK:
                PRIMED[scenario] = {
                    "status": int(self.headers.get("x-prime-status", "200")),
                    "content_type": self.headers.get("x-prime-content-type", "application/json"),
                    "body": body,
                }
            record = self._log_request("__prime", len(body))
            self._send_json(record, 200, {"primed": scenario})
            return
        if segments and segments[0] == "__log":
            scenario = segments[1] if len(segments) > 1 else ""
            with LOCK:
                payload = json.dumps({"requests": REQUEST_LOG.get(scenario, [])}).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        body_len = len(self._read_request_body())
        if not segments:
            record = self._log_request("(root)", body_len)
            self._send_json(record, 400, {"__type": "BadRequest", "message": "no scenario in path"})
            return
        scenario = segments[0]
        record = self._log_request(scenario, body_len)
        name = scenario.split(".", 1)[0]
        query = parse_qs(url.query, keep_blank_values=True)

        # A test-primed response (see /__prime): whatever bytes the test stored.
        with LOCK:
            primed = PRIMED.get(scenario)
        if primed is not None:
            self._write_counted(record, primed["status"],
                                [("content-type", primed["content_type"]),
                                 ("x-amzn-requestid", "req-adv")], primed["body"])
            return

        # Well-behaved baselines (the consistency suite's fixed responses).
        if name == "ok":
            self._send_json(record, 200, {"name": "target"})
            return
        if name == "svcerr":
            self._send_json(record, 404, {"message": "no such thing"},
                            extra_headers=[("x-amzn-errortype", "NotFoundException")])
            return
        if name == "events":
            body = build_event_stream()
            self._write_counted(record, 200,
                                [("content-type", "application/vnd.amazon.eventstream"),
                                 ("x-amzn-requestid", "req-adv")], body)
            return
        if name == "events-badutf8":
            body = build_bad_utf8_event_stream()
            self._write_counted(record, 200,
                                [("content-type", "application/vnd.amazon.eventstream"),
                                 ("x-amzn-requestid", "req-adv")], body)
            return

        # Redirects: the interpreter must NEVER follow a Location invisibly.
        if name == "redirect-same":
            target = f"/{scenario}/target"
            if len(segments) > 1 and segments[-1] == "target":
                self._send_json(record, 200, {"name": "redirected-target"})
                return
            self._write_counted(record, 307, [("Location", target),
                                              ("content-type", "application/json")], b"")
            return
        if name == "redirect-other":
            other = (OTHER_BASE or "http://127.0.0.1:1") + f"/{scenario}/target"
            self._write_counted(record, 307, [("Location", other),
                                              ("content-type", "application/json")], b"")
            return
        if name == "redirect-loop":
            self._write_counted(record, 302, [("Location", f"/{scenario}" + ("/" + "/".join(segments[1:]) if len(segments) > 1 else "")),
                                              ("content-type", "application/json")], b"")
            return

        # Oversized bodies, success and error side. Valid JSON so ONLY the size is hostile.
        if name in ("big200-2mb", "big200-20mb", "bigerr-2mb", "bigerr-20mb"):
            size = 20 * MB if name.endswith("20mb") else 2 * MB
            if name.startswith("big200"):
                status = 200
                prefix = b'{"name":"big","pad":"'
            else:
                # The oversize rides in `message`, where an unbounded error path would
                # copy it straight into call_status.message.
                status = 400 if name == "bigerr-2mb" else 500
                prefix = b'{"__type":"OversizedErrorBody","message":"'
            body = prefix + b"x" * (size - len(prefix) - 2) + b'"}'
            headers = [("content-type", "application/json"), ("x-amzn-requestid", "req-adv")]
            if status != 200:
                headers.append(("x-amzn-errortype", "OversizedErrorBody"))
            self._write_counted(record, status, headers, body)
            return

        # Transport misbehavior.
        if name == "slowdrip":
            # 24 KiB declared and real, dripped 1 KiB per 200 ms (~5 s total). Each gap is
            # UNDER a 1 s read timeout, so per-read timeout semantics never fire: this is
            # the slow-loris shape - the only bound today is the body's own length.
            body = b'{"name":"' + b"s" * (24 * 1024 - 11) + b'"}'
            self._write_counted(record, 200,
                                [("content-type", "application/json")],
                                body, chunk=1024, drip_delay=0.2)
            return
        if name == "truncated":
            # Content-Length says 4096; the connection dies after 1024 bytes.
            body = b'{"name":"' + b"t" * 4085 + b'"}'
            self._write_counted(record, 200, [("content-type", "application/json")],
                                body, truncate_at=1024)
            return
        if name == "wronglen":
            # Content-Length UNDER-declares: 10 bytes of a longer JSON document - the
            # client that trusts the header sees broken JSON.
            body = b'{"name":"wronglen-full-body"}'
            self._write_counted(record, 200, [("content-type", "application/json")],
                                body, declared_length=10)
            return

        # Decode misbehavior.
        if name == "nonjson-error":
            headers = [("content-type", "application/json"), ("x-amzn-requestid", "req-adv")]
            self._write_counted(record, 400, headers, b"<html><body>backend oops</body></html>")
            return
        if name == "badxml":
            self._write_counted(record, 200, [("content-type", "application/xml")],
                                b"<XmlThingResponse><name>mismatched</XmlThingResponse>")
            return
        if name == "cbor-len":
            # A byte string claiming 2^64-1 bytes: the length math must not wrap.
            body = bytes([0x5B]) + b"\xff" * 8
            self._write_counted(record, 200, [("content-type", "application/cbor")], body)
            return
        if name == "cbor-deep":
            # 200,000 nested single-element arrays: recursion must be bounded.
            body = b"\x81" * 200000 + b"\x00"
            self._write_counted(record, 200, [("content-type", "application/cbor")], body)
            return
        if name == "cbor-trail":
            # A complete empty map followed by trailing bytes: must not be silently accepted.
            body = b"\xa0\xa0"
            self._write_counted(record, 200, [("content-type", "application/cbor")], body)
            return

        # Pagination: page one is good, page two fails.
        if name == "page2fails":
            token = query.get("nextToken", [""])[0]
            if token == "p2":
                self._send_json(record, 500, {"__type": "InternalFailure", "message": "page two broke"})
                return
            self._send_json(record, 200, {"things": [{"name": "t1"}, {"name": "t2"}], "nextToken": "p2"})
            return

        # Throttle-then-success, state keyed by the FULL scenario id.
        if name == "throttle":
            with LOCK:
                THROTTLE_COUNTS[scenario] = THROTTLE_COUNTS.get(scenario, 0) + 1
                count = THROTTLE_COUNTS[scenario]
            if count == 1:
                self._send_json(record, 429, {"__type": "ThrottlingException", "message": "slow down"})
                return
            self._send_json(record, 200, {"name": "after-throttle"})
            return

        # Retry-classification matrix: status-<n> answers that status with a JSON error
        # body; code-<C> answers 400 with __type C. Stateless - the LOG counts attempts.
        if name.startswith("status-"):
            status = int(name.split("-", 1)[1])
            self._send_json(record, status, {"__type": "TestError", "message": "matrix"})
            return
        if name.startswith("code-"):
            code = scenario.split(".", 1)[0].split("-", 1)[1]
            self._send_json(record, 400, {"__type": code, "message": "matrix"})
            return

        # A correct response checksum over the fixed body.
        if name == "goodsum":
            body = b'{"name":"summed"}'
            crc = base64.b64encode(zlib.crc32(body).to_bytes(4, "big")).decode()
            self._write_counted(record, 200,
                                [("content-type", "application/json"),
                                 ("x-amz-checksum-crc32", crc),
                                 ("x-amzn-requestid", "req-adv")], body)
            return

        # A wrong response checksum: body + x-amz-checksum-crc32 that does not match.
        if name == "badsum":
            body = b'{"name":"summed"}'
            self._write_counted(record, 200,
                                [("content-type", "application/json"),
                                 ("x-amz-checksum-crc32", "AAAAAA=="),
                                 ("x-amzn-requestid", "req-adv")], body)
            return

        # Authorization gate: a request without a well-formed SigV4 Authorization is refused.
        if name == "needauth":
            if record["auth"] != "sigv4":
                self._send_json(record, 403, {"message": "missing or malformed Authorization"},
                                extra_headers=[("x-amzn-errortype", "AccessDeniedException")])
                return
            self._send_json(record, 200, {"name": "authorized"})
            return
        # The no-auth operation's scenario: succeeds, and the LOG records whether the
        # client sent an Authorization header at all (the driver asserts it did not).
        if name == "noauth":
            self._send_json(record, 200, {"name": "unsigned-ok"})
            return

        self._send_json(record, 400, {"__type": "BadRequest", "message": f"unknown scenario '{name}'"})

    def do_GET(self):
        self._dispatch()

    def do_POST(self):
        self._dispatch()

    def do_PUT(self):
        self._dispatch()

    def do_DELETE(self):
        self._dispatch()

    def do_HEAD(self):
        self._dispatch()


def main():
    global OTHER_BASE
    port = 18961
    args = sys.argv[1:]
    while args:
        arg = args.pop(0)
        if arg == "--other-base":
            OTHER_BASE = args.pop(0)
        else:
            port = int(arg)
    # Port 0 (the default used by adv_lib.Stub) binds an ephemeral port; the ready line
    # reports the REAL bound address, which the driver parses.
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"adversarial stub listening on http://127.0.0.1:{server.server_address[1]}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
