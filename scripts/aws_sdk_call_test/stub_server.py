#!/usr/bin/env python3
"""Minimal AWS-shaped stub for exercising aws_sdk_call's response and transport paths, and
for running the typed s3tables_* functions both ways (aws_use_model_interpreter on/off; the
SDK path reaches it through AWS_ENDPOINT_URL_S3TABLES, the interpreter honors the same env).

Every s3tables-scoped request is SigV4-VERIFIED against the fixture credentials
(AKIDEXAMPLE); a signature over the wrong canonical path (the percent-encoded bucket-ARN
uri label class) answers 403 InvalidSignatureException exactly like AWS, so the s3tables
tests double as a signing regression guard.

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

Query-protocol surface (form-encoded POSTs, dispatched on the Action parameter):
  DescribeStacks               paginated (2 stacks over 2 pages); StackName "missing-stack"
                               answers the ValidationError shape callers match on
  ListStacks                   2 stack summaries
  DescribeDBInstances          one postgres instance
  DescribeClusters             one available cluster
  GetClusterCredentialsWithIAM temporary credentials with an Expiration timestamp

rest-xml (S3, path-style - the test pins the endpoint, so no virtual host):
  HEAD /<bucket>               200 with x-amz-bucket-region (404 for "no-such-bucket")
  GET  /<bucket>?tagging       a two-tag TagSet ("untagged-bucket": the NoSuchTagSet error)
  GET  /<bucket>?versions      flattened Version + DeleteMarker lists, two pages (dual marker)
  POST /<bucket>?delete        DeleteResult; key "locked.parquet" produces a per-key <Error>
  GET  /?...                   ListAllMyBucketsResult with 2 buckets, ContinuationToken paging
"""
import hashlib
import hmac
import json
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs, quote, unquote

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

# SigV4 verification for s3tables-scoped requests: the tests' fixture credentials (the
# AWS SigV4 test-vector pair). A request signed over the wrong canonical path - the bug
# class where a percent-encoded bucket ARN travels as a uri label - answers 403
# InvalidSignatureException here just like AWS, so the typed s3tables_* functions cannot
# regress silently while this stub's tests stay green.
SIGV4_CREDENTIALS = {"AKIDEXAMPLE": "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}

SIGV4_AUTH_RE = re.compile(
    r"AWS4-HMAC-SHA256 Credential=([^/]+)/(\d{8})/([^/]+)/([^/]+)/aws4_request, "
    r"SignedHeaders=([^,]+), Signature=([0-9a-f]{64})"
)


CFN_STACKS_XML = ["""
      <member>
        <StackName>stack-a</StackName>
        <StackId>arn:aws:cloudformation:us-east-1:123456789012:stack/stack-a/uuid-a</StackId>
        <StackStatus>CREATE_COMPLETE</StackStatus>
        <CreationTime>2023-11-14T22:13:20.000Z</CreationTime>
        <Description>first stub stack</Description>
        <Tags><member><Key>created-by</Key><Value>duckdb-aws</Value></member></Tags>
        <Outputs><member><OutputKey>DuckDBUri</OutputKey><OutputValue>ws://stack-a</OutputValue></member></Outputs>
      </member>""", """
      <member>
        <StackName>stack-b</StackName>
        <StackId>arn:aws:cloudformation:us-east-1:123456789012:stack/stack-b/uuid-b</StackId>
        <StackStatus>ROLLBACK_COMPLETE</StackStatus>
        <StackStatusReason>boom</StackStatusReason>
        <CreationTime>2023-11-14T22:13:21.000Z</CreationTime>
        <LastUpdatedTime>2023-11-15T00:00:00.000Z</LastUpdatedTime>
      </member>"""]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _raw_body(self):
        # The body is read once and cached: SigV4 verification needs it before the route
        # handler does.
        if not hasattr(self, "_cached_body"):
            length = int(self.headers.get("content-length", "0"))
            self._cached_body = self.rfile.read(length) if length else b""
        return self._cached_body

    def _verify_sigv4(self):
        """Recompute the SigV4 signature of an s3tables-scoped request against the fixture
        credentials and return an error string on mismatch (None = nothing to verify or OK).

        The canonical request is rebuilt the way a double-encoding service (plain SigV4,
        which is what s3tables is) canonicalizes what arrived on the wire: the canonical
        URI is ONE more strict RFC3986 encode of the raw request path ('%' -> '%25', so a
        percent-encoded ARN label stays one segment), the canonical query re-encodes each
        decoded pair strictly and sorts, and only the headers the client signed are used.
        """
        match = SIGV4_AUTH_RE.match(self.headers.get("authorization") or "")
        if not match:
            return None
        key_id, date, region, service, signed_headers, signature = match.groups()
        if service != "s3tables" or key_id not in SIGV4_CREDENTIALS:
            return None
        url = urlparse(self.path)
        canonical_uri = quote(url.path, safe="/") or "/"
        pairs = []
        if url.query:
            for kv in url.query.split("&"):
                key, _, value = kv.partition("=")
                pairs.append((quote(unquote(key), safe=""), quote(unquote(value), safe="")))
        canonical_query = "&".join(f"{key}={value}" for key, value in sorted(pairs))
        header_names = signed_headers.split(";")
        canonical_headers = "".join(
            f"{name}:{' '.join((self.headers.get(name) or '').split())}\n" for name in header_names)
        payload_hash = self.headers.get("x-amz-content-sha256") or hashlib.sha256(self._raw_body()).hexdigest()
        canonical = "\n".join([self.command, canonical_uri, canonical_query, canonical_headers,
                               signed_headers, payload_hash])
        scope = f"{date}/{region}/{service}/aws4_request"
        string_to_sign = "\n".join(["AWS4-HMAC-SHA256", self.headers.get("x-amz-date") or "", scope,
                                    hashlib.sha256(canonical.encode()).hexdigest()])
        key = ("AWS4" + SIGV4_CREDENTIALS[key_id]).encode()
        for part in (date, region, service, "aws4_request"):
            key = hmac.new(key, part.encode(), hashlib.sha256).digest()
        expected = hmac.new(key, string_to_sign.encode(), hashlib.sha256).hexdigest()
        if expected != signature:
            return "signature mismatch; expected canonical request:\n" + canonical
        return None

    def _reject_bad_signature(self):
        """403 like AWS when an s3tables request's signature does not verify."""
        error = self._verify_sigv4()
        if error is None:
            return False
        self._send(403, {"message": error}, {"x-amzn-errortype": "InvalidSignatureException"})
        return True

    def _send_xml(self, status, body, headers=None, request_id="req-xml"):
        data = body.encode() if body else b""
        self.send_response(status)
        if data:
            self.send_header("content-type", "application/xml")
        self.send_header("x-amzn-requestid", request_id)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)

    def _query_error(self, code, message):
        self._send_xml(400, f"""<ErrorResponse xmlns="http://cloudformation.amazonaws.com/doc/2010-05-15/">
  <Error><Type>Sender</Type><Code>{code}</Code><Message>{message}</Message></Error>
  <RequestId>req-query-err</RequestId>
</ErrorResponse>""")

    def _do_query_action(self, params):
        action = params.get("Action", [""])[0]
        if action == "DescribeStacks":
            if params.get("StackName", [""])[0] == "missing-stack":
                self._query_error("ValidationError", "Stack with id missing-stack does not exist")
                return
            page = 1 if params.get("NextToken", [""])[0] == "page2" else 0
            next_token = "<NextToken>page2</NextToken>" if page == 0 else ""
            self._send_xml(200, f"""<DescribeStacksResponse xmlns="http://cloudformation.amazonaws.com/doc/2010-05-15/">
  <DescribeStacksResult>
    <Stacks>{CFN_STACKS_XML[page]}</Stacks>{next_token}
  </DescribeStacksResult>
  <ResponseMetadata><RequestId>req-cfn</RequestId></ResponseMetadata>
</DescribeStacksResponse>""")
            return
        if action == "ListStacks":
            self._send_xml(200, """<ListStacksResponse xmlns="http://cloudformation.amazonaws.com/doc/2010-05-15/">
  <ListStacksResult>
    <StackSummaries>
      <member>
        <StackName>stack-a</StackName>
        <StackId>arn:aws:cloudformation:us-east-1:123456789012:stack/stack-a/uuid-a</StackId>
        <StackStatus>CREATE_COMPLETE</StackStatus>
        <CreationTime>2023-11-14T22:13:20.000Z</CreationTime>
        <TemplateDescription>first stub stack</TemplateDescription>
      </member>
      <member>
        <StackName>stack-b</StackName>
        <StackId>arn:aws:cloudformation:us-east-1:123456789012:stack/stack-b/uuid-b</StackId>
        <StackStatus>ROLLBACK_COMPLETE</StackStatus>
        <CreationTime>2023-11-14T22:13:21.000Z</CreationTime>
      </member>
    </StackSummaries>
  </ListStacksResult>
  <ResponseMetadata><RequestId>req-cfn</RequestId></ResponseMetadata>
</ListStacksResponse>""")
            return
        if action == "DescribeDBInstances":
            self._send_xml(200, """<DescribeDBInstancesResponse xmlns="http://rds.amazonaws.com/doc/2014-10-31/">
  <DescribeDBInstancesResult>
    <DBInstances>
      <DBInstance>
        <DBInstanceIdentifier>stub-db</DBInstanceIdentifier>
        <Engine>postgres</Engine>
        <EngineVersion>16.3</EngineVersion>
        <DBName>appdb</DBName>
        <MasterUsername>master</MasterUsername>
        <DBInstanceStatus>available</DBInstanceStatus>
        <IAMDatabaseAuthenticationEnabled>true</IAMDatabaseAuthenticationEnabled>
        <Endpoint><Address>stub-db.stub.local</Address><Port>5432</Port></Endpoint>
      </DBInstance>
    </DBInstances>
  </DescribeDBInstancesResult>
  <ResponseMetadata><RequestId>req-rds</RequestId></ResponseMetadata>
</DescribeDBInstancesResponse>""")
            return
        if action == "DescribeClusters":
            self._send_xml(200, """<DescribeClustersResponse xmlns="http://redshift.amazonaws.com/doc/2012-12-01/">
  <DescribeClustersResult>
    <Clusters>
      <Cluster>
        <ClusterIdentifier>stub-cluster</ClusterIdentifier>
        <ClusterStatus>available</ClusterStatus>
        <DBName>dev</DBName>
        <ClusterNamespaceArn>arn:aws:redshift:us-east-1:123456789012:namespace:ns-uuid</ClusterNamespaceArn>
        <Endpoint><Address>stub-cluster.stub.local</Address><Port>5439</Port></Endpoint>
      </Cluster>
    </Clusters>
  </DescribeClustersResult>
  <ResponseMetadata><RequestId>req-redshift</RequestId></ResponseMetadata>
</DescribeClustersResponse>""")
            return
        if action == "GetClusterCredentialsWithIAM":
            self._send_xml(200, """<GetClusterCredentialsWithIAMResponse xmlns="http://redshift.amazonaws.com/doc/2012-12-01/">
  <GetClusterCredentialsWithIAMResult>
    <DbUser>IAM:stub</DbUser>
    <DbPassword>secret</DbPassword>
    <Expiration>2023-11-15T00:15:00.000Z</Expiration>
  </GetClusterCredentialsWithIAMResult>
  <ResponseMetadata><RequestId>req-redshift</RequestId></ResponseMetadata>
</GetClusterCredentialsWithIAMResponse>""")
            return
        self._query_error("InvalidAction", "unknown action " + action)

    def _s3_error(self, status, code, message):
        self._send_xml(status, f"""<Error><Code>{code}</Code><Message>{message}</Message>
<RequestId>req-s3-err</RequestId></Error>""")

    def _do_s3(self, bucket, q):
        if bucket == "redirect-bucket":
            # In "another region": 301 + x-amz-bucket-region until the request is SIGNED
            # for eu-central-1, then served normally - pins the one-retry region redirect
            # re-signs for the right region (the 301 body is empty, like a HEAD's).
            match = SIGV4_AUTH_RE.match(self.headers.get("authorization") or "")
            if (match.group(3) if match else "") != "eu-central-1":
                self._send_xml(301, "", {"x-amz-bucket-region": "eu-central-1"})
                return
        if bucket == "relocated-opaque":
            # Always 301, whatever the signing region: the single retry must give up and
            # surface the region in the message instead of looping.
            self._send_xml(301, "", {"x-amz-bucket-region": "ap-south-1"})
            return
        if self.command == "HEAD":
            if bucket == "no-such-bucket":
                # HEAD errors travel body-less; only the status arrives.
                self._send_xml(404, "", {"x-amz-bucket-region": ""})
                return
            self._send_xml(200, "", {"x-amz-bucket-region": "eu-central-1"})
            return
        if "tagging" in q and self.command == "GET":
            if bucket == "untagged-bucket":
                self._s3_error(404, "NoSuchTagSet", "The TagSet does not exist")
                return
            self._send_xml(200, """<Tagging xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <TagSet>
    <Tag><Key>created-by</Key><Value>duckdb</Value></Tag>
    <Tag><Key>team</Key><Value>data</Value></Tag>
  </TagSet>
</Tagging>""")
            return
        if "versions" in q and self.command == "GET":
            if q.get("key-marker", [""])[0] == "k-page2":
                self._send_xml(200, """<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <IsTruncated>false</IsTruncated>
  <Version><Key>b.parquet</Key><VersionId>v3</VersionId><IsLatest>true</IsLatest><Size>22</Size></Version>
</ListVersionsResult>""")
                return
            self._send_xml(200, """<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <IsTruncated>true</IsTruncated>
  <NextKeyMarker>k-page2</NextKeyMarker>
  <NextVersionIdMarker>v-page2</NextVersionIdMarker>
  <Version><Key>a.parquet</Key><VersionId>v1</VersionId><IsLatest>true</IsLatest><Size>11</Size></Version>
  <DeleteMarker><Key>gone.parquet</Key><VersionId>v2</VersionId><IsLatest>true</IsLatest></DeleteMarker>
</ListVersionsResult>""")
            return
        if "delete" in q and self.command == "POST":
            raw = self._raw_body().decode()
            error = ""
            if "locked.parquet" in raw:
                error = ("<Error><Key>locked.parquet</Key><Code>AccessDenied</Code>"
                         "<Message>locked by retention</Message></Error>")
            self._send_xml(200, f"""<DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">{error}</DeleteResult>""")
            return
        self._s3_error(400, "InvalidRequest", "unsupported stub S3 call")

    def _do_s3_object(self, key):
        """GET /stub-bucket/<key>: the bounded-blob GetObject path. sum-ok/sum-bad/
        sum-multipart drive response checksum validation (correct, wrong, composite
        multipart value); a Range request answers 206 with the slice."""
        import base64 as _b64
        import zlib as _zlib

        data = b"object-body-0123"
        headers = {
            "content-type": "application/octet-stream",
            "ETag": '"obj-1"',
            "Last-Modified": "Thu, 02 Dec 2026 15:30:00 GMT",
            "x-amz-meta-team": "data",
            "x-amzn-requestid": "req-obj",
        }
        crc32 = _b64.b64encode(_zlib.crc32(data).to_bytes(4, "big")).decode()
        if key == "sum-ok.bin":
            headers["x-amz-checksum-crc32"] = crc32
        elif key == "sum-bad.bin":
            headers["x-amz-checksum-crc32"] = "AAAAAA=="
        elif key == "sum-multipart.bin":
            headers["x-amz-checksum-crc32"] = crc32 + "-5"
        status = 200
        range_header = self.headers.get("Range", "")
        if range_header.startswith("bytes="):
            start, _, end = range_header[len("bytes="):].partition("-")
            start, end = int(start), min(int(end), len(data) - 1)
            headers["Content-Range"] = f"bytes {start}-{end}/{len(data)}"
            data = data[start : end + 1]
            status = 206
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _do_list_buckets(self, q):
        if q.get("continuation-token", [""])[0] == "b-page2":
            self._send_xml(200, """<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Buckets>
    <Bucket><Name>stub-bucket-b</Name><BucketRegion>eu-central-1</BucketRegion>
      <CreationDate>2023-11-14T22:13:21.000Z</CreationDate></Bucket>
  </Buckets>
</ListAllMyBucketsResult>""")
            return
        self._send_xml(200, """<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Buckets>
    <Bucket><Name>stub-bucket-a</Name><BucketRegion>us-east-1</BucketRegion>
      <CreationDate>2023-11-14T22:13:20.000Z</CreationDate></Bucket>
  </Buckets>
  <ContinuationToken>b-page2</ContinuationToken>
</ListAllMyBucketsResult>""")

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

    def _send_event_stream(self):
        import struct
        import zlib as _zlib

        def header(name, value):
            out = bytes([len(name)]) + name.encode()
            out += bytes([7]) + struct.pack(">H", len(value)) + value.encode()
            return out

        def frame(headers, payload):
            header_bytes = b"".join(header(n, v) for n, v in headers)
            total = 12 + len(header_bytes) + len(payload) + 4
            prelude = struct.pack(">II", total, len(header_bytes))
            prelude_crc = struct.pack(">I", _zlib.crc32(prelude))
            message = prelude + prelude_crc + header_bytes + payload
            return message + struct.pack(">I", _zlib.crc32(message))

        body = b""
        body += frame([(":message-type", "event"), (":event-type", "initial-response"),
                       (":content-type", "application/json")], b"{}")
        for name in ("thing-a", "thing-b"):
            body += frame([(":message-type", "event"), (":event-type", "thing"),
                           (":content-type", "application/json")],
                          json.dumps({"name": name}).encode())
        body += frame([(":message-type", "exception"), (":exception-type", "ThingTrouble"),
                       (":content-type", "application/json")],
                      json.dumps({"message": "stream trouble"}).encode())
        self.send_response(200)
        self.send_header("content-type", "application/vnd.amazon.eventstream")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _bad(self):
        self._send(400, {"__type": "com.amazonaws.s3tables#BadRequestException", "message": "bad path"})

    def _read_body(self):
        raw = self._raw_body()
        try:
            return json.loads(raw) if raw else {}
        except ValueError:
            return {}

    def _segments(self):
        # The bucket ARN travels as ONE segment (its inner '/' percent-encoded), so splitting
        # the raw path and unquoting each piece recovers (resource, arn, rest...).
        return [unquote(part) for part in urlparse(self.path).path.split("/") if part]

    def do_HEAD(self):
        if self._reject_bad_signature():
            return
        seg = self._segments()
        if len(seg) == 1:
            self._do_s3(seg[0], {})
            return
        self._send_xml(400, "")

    def do_GET(self):
        if self._reject_bad_signature():
            return
        url = urlparse(self.path)
        q = parse_qs(url.query, keep_blank_values=True)
        seg = self._segments()
        # rest-xml S3 (path-style): subresource query keys on a bucket, or the account-level
        # listing on "/".
        if len(seg) == 1 and ("tagging" in q or "versions" in q):
            self._do_s3(seg[0], q)
            return
        if not seg and ("max-buckets" in q or "continuation-token" in q or "bucket-region" in q):
            self._do_list_buckets(q)
            return
        if seg == ["workgroups"]:
            # athena ListWorkGroups (rest-json GET): NO paginators-1 entry - pagination by
            # convention (NextToken in + out, MaxResults limit, single list WorkGroups).
            if q.get("NextToken", [""])[0] == "wg-page2":
                self._send(200, {"WorkGroups": [{"Name": "analytics", "State": "ENABLED"}]})
                return
            self._send(200, {"WorkGroups": [{"Name": "primary", "State": "ENABLED"}],
                             "NextToken": "wg-page2"})
            return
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
        if len(seg) >= 2 and seg[0] == "stub-bucket":
            self._do_s3_object("/".join(seg[1:]))
            return
        if len(seg) == 2 and seg[0] == "blob-things":
            # testsvc GetBlobThing (streaming blob payload, bounded-blob response path):
            # "big" exceeds any small max_body_size a test sets; everything else answers a
            # BINARY body (embedded NUL) plus the modeled header members.
            data = b"x" * 4096 if seg[1] == "big" else b"blob \x00\x01 bytes"
            self.send_response(200)
            self.send_header("content-type", "application/x-blob")
            self.send_header("ETag", '"bt-1"')
            self.send_header("x-test-meta-team", "data")
            self.send_header("x-amzn-requestid", "req-blob")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        self._bad()

    def do_PUT(self):
        if self._reject_bad_signature():
            return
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
        if self._reject_bad_signature():
            return
        seg = self._segments()
        # DeleteTableBucket / DeleteTableBucketPolicy / DeleteNamespace / DeleteTable all
        # answer 204 with no body: the empty-body success path. Stateless: reads never change.
        if seg and seg[0] in ("buckets", "namespaces", "tables"):
            self._send(204, None)
            return
        self._bad()

    def do_POST(self):
        if self._reject_bad_signature():
            return
        # rest-xml S3: POST /<bucket>?delete (DeleteObjects).
        url = urlparse(self.path)
        q = parse_qs(url.query, keep_blank_values=True)
        seg = self._segments()
        if len(seg) == 1 and "delete" in q:
            self._do_s3(seg[0], q)
            return
        if url.path == "/stream-things":
            # A vnd.amazon.eventstream response: initial-response, two events, one exception.
            self._send_event_stream()
            return
        # The query protocol: a form-encoded Action body.
        if "x-www-form-urlencoded" in self.headers.get("content-type", ""):
            raw = self._raw_body().decode()
            self._do_query_action(parse_qs(raw, keep_blank_values=True))
            return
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
        if target.endswith("ListMetrics"):
            # cloudwatch ('json' via protocols priority): a TWO-result-key paginator
            # (Metrics + OwningAccounts), two pages, no more_results - the token decides.
            if body.get("NextToken", "") == "m-page2":
                self._send(200, {"Metrics": [{"Namespace": "AWS/EC2", "MetricName": "NetworkOut"}],
                                 "OwningAccounts": ["222222222222"]})
                return
            self._send(200, {"Metrics": [{"Namespace": "AWS/EC2", "MetricName": "CPUUtilization"},
                                         {"Namespace": "AWS/EC2", "MetricName": "NetworkIn"}],
                             "OwningAccounts": ["111111111111"],
                             "NextToken": "m-page2"})
            return
        if target.endswith("ListStreams"):
            # kinesis ('json' 1.0): a multi-result-key paginator with more_results.
            # Page 2 carries a NextToken but HasMoreStreams=false - a paginator honoring
            # more_results must STOP there, never fetching /oops.
            if body.get("NextToken", "") == "k-page2":
                self._send(200, {"StreamNames": ["s2"],
                                 "StreamSummaries": [{"StreamName": "s2", "StreamARN":
                                                      "arn:aws:kinesis:us-east-1:123456789012:stream/s2",
                                                      "StreamStatus": "ACTIVE"}],
                                 "HasMoreStreams": False, "NextToken": "oops"})
                return
            if body.get("NextToken", "") == "oops":
                self._send(400, {"__type": "ValidationException",
                                 "message": "pagination continued past HasMoreStreams=false"})
                return
            self._send(200, {"StreamNames": ["s1"],
                             "StreamSummaries": [{"StreamName": "s1", "StreamARN":
                                                  "arn:aws:kinesis:us-east-1:123456789012:stream/s1",
                                                  "StreamStatus": "ACTIVE"}],
                             "HasMoreStreams": True, "NextToken": "k-page2"})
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
    import sys

    # Default 18931; an argv port lets several checkouts run their own instance.
    HTTPServer(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 18931), Handler).serve_forever()
