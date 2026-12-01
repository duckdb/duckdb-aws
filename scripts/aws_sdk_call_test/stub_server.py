#!/usr/bin/env python3
"""Minimal s3tables-shaped stub for exercising aws_sdk_call pagination/error paths."""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

BUCKETS = [
    {"arn": f"arn:aws:s3tables:us-east-1:123456789012:bucket/b{i}", "name": f"b{i}",
     "ownerAccountId": "123456789012", "type": "customer", "createdAt": 1700000000.0 + i}
    for i in range(3)
]

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body, headers=None):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("x-amzn-requestid", "req-123")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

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

if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 18931), Handler).serve_forever()
