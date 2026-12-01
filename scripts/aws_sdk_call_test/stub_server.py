#!/usr/bin/env python3
"""Minimal AWS-shaped stub for exercising aws_sdk_call's response and transport paths, and
for running the typed s3tables_* functions both ways (aws_use_model_interpreter on/off; the
SDK path reaches it through AWS_ENDPOINT_URL_S3TABLES, the interpreter honors the same env).

S3 Tables surface (rest-json), stateless and deterministic:
  GET    /buckets                      ListTableBuckets, paginated (3 fixed buckets)
  GET    /buckets/<arn>                GetTableBucket: 200 for the fixture bucket, else 404
  PUT    /buckets                      CreateTableBucket -> the new bucket's ARN
  DELETE /buckets/<arn>                DeleteTableBucket -> 204, empty body
  GET    /buckets/<arn>/policy         GetTableBucketPolicy -> 404 NotFound ("no policy")
  PUT    /buckets/<arn>/policy         PutTableBucketPolicy -> 200 {}
  DELETE /buckets/<arn>/policy         DeleteTableBucketPolicy -> 204
  GET    /namespaces/<arn>             ListNamespaces (2 fixed namespaces)
  DELETE /namespaces/<arn>/<ns>        DeleteNamespace -> 204
  GET    /tables/<arn>?namespace=<ns>  ListTables (ns1: t1 t2; ns2: t3)
  GET    /tables/<arn>/<ns>/<t>/metadata-location
  DELETE /tables/<arn>/<ns>/<t>        DeleteTable -> 204
  GET    /tag/<arn>                    ListTagsForResource

Redshift Serverless surface ('json' protocol POSTs, by x-amz-target):
  ListWorkgroups    paginated (2 workgroups)
  GetNamespace      one namespace, dbName dev
  ListNamespaces    the same namespace
  GetCredentials    alternates 429 ThrottlingException / 200 per call, so a default-retry
                    call always succeeds on attempt 2 (regression: a retried success must
                    not report the failed attempt's error fields or request id)
"""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs, unquote

FIXTURE_ARN = "arn:aws:s3tables:us-east-1:123456789012:bucket/b0"

BUCKETS = [
    {"arn": f"arn:aws:s3tables:us-east-1:123456789012:bucket/b{i}", "name": f"b{i}",
     "ownerAccountId": "123456789012", "type": "customer",
     "createdAt": f"2023-11-14T22:13:2{i}Z"}
    for i in range(3)
]

NAMESPACES = [
    {"namespace": ["ns1"], "namespaceId": "nid-1", "createdAt": "2023-11-14T22:13:20Z",
     "createdBy": "123456789012", "ownerAccountId": "123456789012"},
    {"namespace": ["ns2"], "namespaceId": "nid-2", "createdAt": "2023-11-14T22:13:21Z",
     "createdBy": "123456789012", "ownerAccountId": "123456789012"},
]

TABLES = {
    "ns1": [
        {"namespace": ["ns1"], "name": "t1", "type": "customer",
         "tableARN": FIXTURE_ARN + "/table/tid-1", "createdAt": "2023-11-14T22:13:22Z",
         "modifiedAt": "2023-11-14T22:13:23Z", "namespaceId": "nid-1"},
        {"namespace": ["ns1"], "name": "t2", "type": "aws",
         "tableARN": FIXTURE_ARN + "/table/tid-2", "createdAt": "2023-11-14T22:13:24Z",
         "modifiedAt": "2023-11-14T22:13:25Z", "namespaceId": "nid-1"},
    ],
    "ns2": [
        {"namespace": ["ns2"], "name": "t3", "type": "customer",
         "tableARN": FIXTURE_ARN + "/table/tid-3", "createdAt": "2023-11-14T22:13:26Z",
         "modifiedAt": "2023-11-14T22:13:27Z", "namespaceId": "nid-2"},
    ],
}

WORKGROUPS = [
    {"workgroupName": f"wg{i}", "workgroupId": f"id-{i}", "status": "AVAILABLE",
     "workgroupArn": f"arn:aws:redshift-serverless:us-east-1:123456789012:workgroup/id-{i}",
     "namespaceName": "rsns", "endpoint": {"address": f"wg{i}.stub.local", "port": 5439}}
    for i in range(2)
]

RS_NAMESPACE = {"namespaceName": "rsns", "namespaceId": "rs-nid",
                "namespaceArn": "arn:aws:redshift-serverless:us-east-1:123456789012:namespace/rs-nid",
                "dbName": "dev"}

# Call counters, keyed by a stable label. The GetCredentials throttle alternates per call
# (odd call -> 429, even call -> 200) so repeated test runs against one stub process stay
# deterministic as long as each run makes its retried pair of calls.
CALL_COUNTS = {}

NOT_FOUND = ({"message": "The specified resource does not exist."},
             {"x-amzn-errortype": "NotFoundException"})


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

    def _bad(self):
        self._send(400, {"__type": "com.amazonaws.s3tables#BadRequestException", "message": "bad path"})

    def _read_body(self):
        length = int(self.headers.get("content-length", "0"))
        raw = self.rfile.read(length) if length else b""
        try:
            return json.loads(raw) if raw else {}
        except ValueError:
            return {}

    def _segments(self):
        # The bucket ARN travels as ONE segment (its inner '/' percent-encoded), so splitting
        # the raw path and unquoting each piece recovers (resource, arn, rest...).
        return [unquote(part) for part in urlparse(self.path).path.split("/") if part]

    def do_GET(self):
        url = urlparse(self.path)
        q = parse_qs(url.query)
        seg = self._segments()
        if seg == ["buckets"]:
            start = int(q.get("continuationToken", ["0"])[0])
            limit = int(q.get("maxBuckets", ["100"])[0])
            page = BUCKETS[start:start + limit]
            body = {"tableBuckets": page}
            if start + limit < len(BUCKETS):
                body["continuationToken"] = str(start + limit)
            self._send(200, body)
            return
        if len(seg) == 3 and seg[0] == "buckets" and seg[2] == "policy":
            self._send(404, *NOT_FOUND)
            return
        if len(seg) == 2 and seg[0] == "buckets":
            if seg[1] == FIXTURE_ARN:
                bucket = dict(BUCKETS[0])
                bucket["tableBucketId"] = "tbid-0"
                self._send(200, bucket)
                return
            self._send(404, {"message": "The specified bucket does not exist."},
                       {"x-amzn-errortype": "NotFoundException"})
            return
        if len(seg) == 2 and seg[0] == "namespaces":
            self._send(200, {"namespaces": NAMESPACES})
            return
        if len(seg) == 2 and seg[0] == "tables":
            ns = q.get("namespace", [""])[0]
            self._send(200, {"tables": TABLES.get(ns, [])})
            return
        if len(seg) == 5 and seg[0] == "tables" and seg[4] == "metadata-location":
            self._send(200, {"metadataLocation": f"s3://warehouse/{seg[2]}/{seg[3]}/metadata.json",
                             "warehouseLocation": f"s3://warehouse/{seg[2]}/{seg[3]}",
                             "versionToken": "vt-1"})
            return
        if len(seg) == 2 and seg[0] == "tag":
            self._send(200, {"tags": {"created-by": "duckdb", "team": "data"}})
            return
        self._bad()

    def do_PUT(self):
        seg = self._segments()
        if seg == ["buckets"]:
            body = self._read_body()
            name = body.get("name", "unnamed")
            self._send(200, {"arn": f"arn:aws:s3tables:us-east-1:123456789012:bucket/{name}"})
            return
        if len(seg) == 3 and seg[0] == "buckets" and seg[2] == "policy":
            self._send(200, {})
            return
        self._bad()

    def do_DELETE(self):
        seg = self._segments()
        # DeleteTableBucket / DeleteTableBucketPolicy / DeleteNamespace / DeleteTable all
        # answer 204 with no body: the empty-body success path. Stateless: reads never change.
        if seg and seg[0] in ("buckets", "namespaces", "tables"):
            self._send(204, None)
            return
        self._bad()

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
        if target.endswith("GetNamespace"):
            self._send(200, {"namespace": RS_NAMESPACE})
            return
        if target.endswith("ListNamespaces"):
            self._send(200, {"namespaces": [RS_NAMESPACE]})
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
