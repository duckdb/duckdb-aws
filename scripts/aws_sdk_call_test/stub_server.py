#!/usr/bin/env python3
"""Minimal AWS-shaped stub for exercising aws_sdk_call's response and transport paths.

Covers every HTTP method the interpreter can issue:
  GET    /buckets                 s3tables ListTableBuckets, paginated (3 fixed buckets)
  GET    /buckets/<arn>           s3tables GetTableBucket -> modelled NotFoundException
  PUT    /buckets                 s3tables CreateTableBucket -> the new bucket's ARN
  DELETE /buckets/<arn>           s3tables DeleteTableBucket -> 204, empty body
  POST   /  (x-amz-target):
    RedshiftServerless.ListWorkgroups   the 'json' protocol path, paginated (2 workgroups)
    RedshiftServerless.GetCredentials   alternates 429 ThrottlingException / 200 per call,
                                        so a default-retry call always succeeds on attempt 2
                                        (regression: a retried success must not report the
                                        failed attempt's error fields or request id)
"""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

BUCKETS = [
    {"arn": f"arn:aws:s3tables:us-east-1:123456789012:bucket/b{i}", "name": f"b{i}",
     "ownerAccountId": "123456789012", "type": "customer", "createdAt": 1700000000.0 + i}
    for i in range(3)
]

WORKGROUPS = [
    {"workgroupName": f"wg{i}", "workgroupId": f"id-{i}", "status": "AVAILABLE"}
    for i in range(2)
]

# Call counters, keyed by a stable label. The GetCredentials throttle alternates per call
# (odd call -> 429, even call -> 200) so repeated test runs against one stub process stay
# deterministic as long as each run makes its retried pair of calls.
CALL_COUNTS = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body, headers=None, request_id="req-123"):
        data = b"" if body is None else json.dumps(body).encode()
        self.send_response(status)
        if body is not None:
            self.send_header("content-type", "application/json")
        self.send_header("x-amzn-requestid", request_id)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)

    def _read_body(self):
        length = int(self.headers.get("content-length", "0"))
        raw = self.rfile.read(length) if length else b""
        try:
            return json.loads(raw) if raw else {}
        except ValueError:
            return {}

    def do_GET(self):
        url = urlparse(self.path)
        q = parse_qs(url.query)
        if url.path == "/buckets":
            start = int(q.get("continuationToken", ["0"])[0])
            limit = int(q.get("maxBuckets", ["100"])[0])
            page = BUCKETS[start:start + limit]
            body = {"tableBuckets": page}
            if start + limit < len(BUCKETS):
                body["continuationToken"] = str(start + limit)
            self._send(200, body)
            return
        if url.path.startswith("/buckets/"):
            self._send(404, {"message": "The specified bucket does not exist."},
                       {"x-amzn-errortype": "NotFoundException"})
            return
        self._send(400, {"__type": "com.amazonaws.s3tables#BadRequestException", "message": "bad path"})

    def do_PUT(self):
        url = urlparse(self.path)
        if url.path == "/buckets":
            body = self._read_body()
            name = body.get("name", "unnamed")
            self._send(200, {"arn": f"arn:aws:s3tables:us-east-1:123456789012:bucket/{name}"})
            return
        self._send(400, {"__type": "com.amazonaws.s3tables#BadRequestException", "message": "bad path"})

    def do_DELETE(self):
        url = urlparse(self.path)
        if url.path.startswith("/buckets/"):
            # DeleteTableBucket answers 204 with no body: the empty-body success path.
            self._send(204, None)
            return
        self._send(400, {"__type": "com.amazonaws.s3tables#BadRequestException", "message": "bad path"})

    def do_POST(self):
        target = self.headers.get("x-amz-target", "")
        body = self._read_body()
        if target.endswith("ListWorkgroups"):
            start = int(body.get("nextToken", "0"))
            limit = int(body.get("maxResults", 100))
            page = WORKGROUPS[start:start + limit]
            response = {"workgroups": page}
            if start + limit < len(WORKGROUPS):
                response["nextToken"] = str(start + limit)
            self._send(200, response)
            return
        if target.endswith("GetCredentials"):
            key = "GetCredentials:" + body.get("workgroupName", "")
            CALL_COUNTS[key] = CALL_COUNTS.get(key, 0) + 1
            if CALL_COUNTS[key] % 2 == 1:
                self._send(429, {"__type": "ThrottlingException", "message": "slow down"},
                           request_id="req-throttled")
                return
            self._send(200, {"dbUser": "IAM:stub", "dbPassword": "secret",
                             "expiration": 1700000000.0, "nextRefreshTime": 1700000000.0},
                       request_id="req-ok")
            return
        self._send(400, {"__type": "UnknownOperationException", "message": "unknown target " + target})


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 18931), Handler).serve_forever()
