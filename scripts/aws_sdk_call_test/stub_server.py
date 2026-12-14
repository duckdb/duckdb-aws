#!/usr/bin/env python3
"""Minimal AWS-shaped stub for exercising aws_sdk_call's response and transport paths, and
for running the typed s3tables_* functions against a deterministic local server (they reach
it through AWS_ENDPOINT_URL_S3TABLES, which the interpreter honors like the CLI does).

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
import os
import re
import time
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

# Where the region-gated buckets (redirect-bucket, moving-bucket, redirect-pool) live right
# now; a bucket absent here is in its default region. /stub-set-bucket-region "moves" one -
# the bucket-region cache's invalidation tests flip moving-bucket with it - and /stub-reset
# puts everything back.
BUCKET_REGIONS = {}

# Table bucket policies, by bucket ARN: PUT installs, DELETE removes, GET answers 404
# without one, and DeleteTableBucket takes the policy with it (like the real service).
# This is what lets the teardown tests verify the seal lifecycle: the "undeletable"
# bucket refuses DeleteTableBucket (409), "sealfail" additionally refuses removing its
# policy (500), so a failed teardown's unseal behaviour is observable via GetTableBucketPolicy.
POLICIES = {}

NOT_FOUND = ({"message": "The specified resource does not exist."},
             {"x-amzn-errortype": "NotFoundException"})

# SigV4 verification for s3tables-scoped requests: the tests' fixture credentials (the
# AWS SigV4 test-vector pair). A request signed over the wrong canonical path - the bug
# class where a percent-encoded bucket ARN travels as a uri label - answers 403
# InvalidSignatureException here just like AWS, so the typed s3tables_* functions cannot
# regress silently while this stub's tests stay green.
# The SCOPEDB pair is a second, distinct identity: the two-scoped-identities tests bind it
# to its own secret SCOPE and assert (via the scoped-* signer-echo route) that two buckets
# in one chunk sign with different keys - each signature verified against its own secret.
SIGV4_CREDENTIALS = {
    "AKIDEXAMPLE": "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
    "AKIDSCOPEDB": "scopedBUtnFEMI/K7MDENG+bPxRfiCYSECONDKEY",
}

SIGV4_AUTH_RE = re.compile(
    r"AWS4-HMAC-SHA256 Credential=([^/]+)/(\d{8})/([^/]+)/([^/]+)/aws4_request, "
    r"SignedHeaders=([^,]+), Signature=([0-9a-f]{64})"
)

# Transport observability for the connection-reuse tests: how many TCP connections carried
# how many requests. Paths under /stub- (stats, reset) are excluded so reading the stats
# never perturbs them; a connection is counted when its first counted request arrives.
# STUB_CONNECTION_DELAY_MS sleeps once per NEW connection (in setup()), simulating the
# TCP+TLS handshake RTTs of a real endpoint so the reuse win is visible in wall time
# offline - requests on a kept-alive connection pay nothing.
TRANSPORT_COUNTS = {"connections": 0, "requests": 0}
# Monotonic arrival time of every counted request (reset with TRANSPORT_COUNTS): the
# backoff-schedule tests assert on the gaps. Bounded so a soak run cannot grow it unbounded.
REQUEST_TIMES = []
REQUEST_TIMES_LIMIT = 512
# What the last PutMetricData request carried (the request-compression test reads it back).
LAST_METRIC_DATA = {}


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


SIGNER_RE = re.compile(r"Credential=([^/,\s]+)/")


def signer_key_id(headers):
    """The access key id of the request's SigV4 Authorization header; 'anonymous' unsigned."""
    match = SIGNER_RE.search(headers.get("authorization") or "")
    return match.group(1) if match else "anonymous"


class Handler(BaseHTTPRequestHandler):
    # HTTP/1.1 so connections keep alive across requests (every send path sets
    # content-length): without this the stub closes after each response and a
    # connection-reuse test cannot distinguish a pooled client from a fresh one.
    protocol_version = "HTTP/1.1"
    # Headers and body go out as separate writes; with Nagle on, a kept-alive connection
    # stalls ~40 ms per response on the client's delayed ACK.
    disable_nagle_algorithm = True

    #: Whether this connection was already counted in TRANSPORT_COUNTS.
    _counted_connection = False

    def log_message(self, *a):
        pass

    def setup(self):
        BaseHTTPRequestHandler.setup(self)
        delay_ms = int(os.environ.get("STUB_CONNECTION_DELAY_MS", "0"))
        if delay_ms > 0:
            time.sleep(delay_ms / 1000.0)

    def parse_request(self):
        # One handler instance serves every request of a kept-alive connection: per-request
        # caches must not survive into the next request.
        if hasattr(self, "_cached_body"):
            del self._cached_body
        ok = BaseHTTPRequestHandler.parse_request(self)
        if ok:
            # Drain the body now, whether or not the route reads it: on a kept-alive
            # connection unread body bytes would be parsed as the next request line.
            self._raw_body()
        if ok and not urlparse(self.path).path.startswith("/stub-"):
            TRANSPORT_COUNTS["requests"] += 1
            if len(REQUEST_TIMES) < REQUEST_TIMES_LIMIT:
                REQUEST_TIMES.append(time.monotonic())
            if not self._counted_connection:
                self._counted_connection = True
                TRANSPORT_COUNTS["connections"] += 1
        return ok

    def _raw_body(self):
        # The body is read once and cached: SigV4 verification needs it before the route
        # handler does.
        if not hasattr(self, "_cached_body"):
            length = int(self.headers.get("content-length", "0"))
            self._cached_body = self.rfile.read(length) if length else b""
        return self._cached_body

    def _s3tables_route(self):
        """True for the s3tables control-plane surface, which REQUIRES a verified SigV4
        signature: on these routes a missing/malformed Authorization, a non-s3tables
        scope or an unknown key id is a FAILURE (403), never 'nothing to verify'."""
        seg = self._segments()
        return bool(seg) and seg[0] in ("buckets", "namespaces", "tables", "tag")

    def _scoped_echo_route(self):
        """True for the scoped-* signer-echo buckets (S3 GetBucketTagging), which also
        REQUIRE a verified signature - the echoed key id is only evidence of which secret
        signed when the signature verifies against that key's own secret. S3 single-encodes
        the canonical path, but these bucket names need no encoding at all, so the same
        canonicalization below holds."""
        seg = self._segments()
        return len(seg) == 1 and seg[0].startswith("scoped-") and "tagging" in parse_qs(
            urlparse(self.path).query, keep_blank_values=True)

    def _verify_sigv4(self):
        """Recompute the SigV4 signature of an s3tables-scoped (or scoped-* signer-echo)
        request against the fixture credentials and return an error string on any
        verification failure (None = OK, or a route with nothing to verify).

        The canonical request is rebuilt the way a double-encoding service (plain SigV4,
        which is what s3tables is) canonicalizes what arrived on the wire: the canonical
        URI is ONE more strict RFC3986 encode of the raw request path ('%' -> '%25', so a
        percent-encoded ARN label stays one segment), the canonical query re-encodes each
        decoded pair strictly and sorts, and only the headers the client signed are used.
        """
        expected_service = "s3" if self._scoped_echo_route() else "s3tables"
        required = self._s3tables_route() or expected_service == "s3"
        match = SIGV4_AUTH_RE.match(self.headers.get("authorization") or "")
        if not match:
            return "missing or malformed Authorization header" if required else None
        key_id, date, region, service, signed_headers, signature = match.groups()
        if service != expected_service:
            return f"request signed for service '{service}', not {expected_service}" if required else None
        if key_id not in SIGV4_CREDENTIALS:
            # A signature claiming the s3tables scope with a key the stub does not know can
            # never verify - that is a failure wherever it appears.
            return f"unknown access key id '{key_id}'"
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

    def _signing_region(self):
        match = SIGV4_AUTH_RE.match(self.headers.get("authorization") or "")
        return match.group(3) if match else ""

    def _redirect_unless_region(self, bucket, default_region):
        """In 'another region': 301 + x-amz-bucket-region until the request is SIGNED for
        the bucket's region (its default, unless /stub-set-bucket-region moved it). The
        301 body is empty, like a HEAD's. True = the redirect was sent."""
        required = BUCKET_REGIONS.get(bucket, default_region)
        if self._signing_region() != required:
            self._send_xml(301, "", {"x-amz-bucket-region": required})
            return True
        return False

    def _do_s3(self, bucket, q):
        if bucket in ("redirect-bucket", "moving-bucket", "redirect-pool"):
            # Pins the one-retry region redirect (re-sign for the hinted region) and the
            # bucket->region cache; moving-bucket additionally moves regions mid-test.
            if self._redirect_unless_region(bucket, "eu-central-1"):
                return
        if bucket == "relocated-opaque":
            # Always 301, whatever the signing region: the single retry must give up and
            # surface the region in the message instead of looping.
            self._send_xml(301, "", {"x-amz-bucket-region": "ap-south-1"})
            return
        if bucket == "redirect-away":
            # A plain Location redirect (no S3 region hint): the client must SURFACE the
            # 307, never follow it - the replayed request would carry the original
            # Authorization header to wherever Location points.
            host = self.headers.get("host") or "127.0.0.1:18931"
            self._send_xml(307, "", {"location": f"http://{host}/redirected-target?tagging="})
            return
        if bucket == "redirected-target":
            # Only reachable by following the redirect above; a sentinel tag proves it.
            self._send_xml(200, """<Tagging xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <TagSet><Tag><Key>followed</Key><Value>yes</Value></Tag></TagSet>
</Tagging>""")
            return
        if self.command == "HEAD":
            if bucket == "no-such-bucket":
                # HEAD errors travel body-less; only the status arrives.
                self._send_xml(404, "", {"x-amz-bucket-region": ""})
                return
            # HeadBucket names the bucket's real region, like S3 - the moved one when
            # /stub-set-bucket-region relocated it.
            self._send_xml(200, "", {"x-amz-bucket-region": BUCKET_REGIONS.get(bucket, "eu-central-1")})
            return
        if "tagging" in q and self.command == "GET":
            if bucket.startswith("scoped-"):
                # Signer echo for the two-scoped-identities tests: the bucket's tags name
                # the access key id that signed THIS request (verified above against that
                # key's own secret), so a test can pin which secret signed each bucket's
                # call when several identities resolve inside one chunk.
                match = SIGV4_AUTH_RE.match(self.headers.get("authorization") or "")
                signer = match.group(1) if match else ""
                self._send_xml(200, f"""<Tagging xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <TagSet><Tag><Key>signed-by</Key><Value>{signer}</Value></Tag></TagSet>
</Tagging>""")
                return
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
        if "list-type" in q and self.command == "GET":
            # ListObjectsV2. The client (botocore and this interpreter alike) asks for
            # EncodingType=url when the caller didn't; the response echoes it and carries
            # percent-encoded names. The client URL-decodes them ONLY when it set the
            # encoding itself - with unquote_plus semantics ('+' is a space: S3's url
            # encoding is the form encoding), exactly like botocore's unquote_str.
            if q.get("encoding-type", [""])[0] == "url":
                self._send_xml(200, """<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>encoded-bucket</Name>
  <EncodingType>url</EncodingType>
  <KeyCount>2</KeyCount>
  <Contents><Key>sp%20ace.parquet</Key><Size>1</Size></Contents>
  <Contents><Key>literal+plus.parquet</Key><Size>2</Size></Contents>
  <CommonPrefixes><Prefix>dir%20a/</Prefix></CommonPrefixes>
</ListBucketResult>""")
                return
            self._send_xml(200, """<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>encoded-bucket</Name>
  <KeyCount>1</KeyCount>
  <Contents><Key>plain key.parquet</Key><Size>1</Size></Contents>
</ListBucketResult>""")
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

    def _do_s3_object(self, key, head=False):
        """GET /stub-bucket/<key>: the bounded-blob GetObject path. sum-ok/sum-bad/
        sum-multipart drive response checksum validation (correct, wrong, composite
        multipart value); a Range request answers 206 with the slice. head=True sends
        the same status and headers without the body (HeadObject)."""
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
        if key == "reset-once.bin" and not head:
            # The first attempt promises the full body but the connection dies halfway
            # through it (a mid-body reset); the retry gets the whole object. Per-key
            # state consumed by the successful attempt, like the throttle scenarios.
            if CALL_COUNTS.pop("reset-once", None) is None:
                CALL_COUNTS["reset-once"] = "reset"
                self.send_response(200)
                self.send_header("content-type", "application/octet-stream")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data[: len(data) // 2])
                self.wfile.flush()
                self.close_connection = True
                return
        if key in ("gzip.bin", "gzip-reset-once.bin") and not head:
            # A Content-Encoding response through the streamed GET path. The transport does
            # not decode, so the full body arrives as the raw gzip bytes. The reset-once
            # variant promises the full compressed length but dies halfway: with a
            # Content-Encoding the truncation check must NOT fire (the header may mean a
            # transport decoded the body), whichever header source carried it - the short
            # raw body comes back as the response, in one attempt.
            import gzip as _gzip

            compressed = _gzip.compress(data, mtime=0)
            sent = compressed
            if key == "gzip-reset-once.bin":
                if CALL_COUNTS.pop("gzip-reset-once", None) is None:
                    CALL_COUNTS["gzip-reset-once"] = "reset"
                    sent = compressed[: len(compressed) // 2]
            self.send_response(200)
            self.send_header("content-type", "application/octet-stream")
            self.send_header("content-encoding", "gzip")
            self.send_header("content-length", str(len(compressed)))
            self.end_headers()
            self.wfile.write(sent)
            if sent != compressed:
                self.wfile.flush()
                self.close_connection = True
            return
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
        if not head:
            self.wfile.write(data)

    def _do_list_buckets(self, q):
        if q.get("prefix", [""])[0] == "signer":
            # The signer-echo listing: one bucket named after the access key id that signed
            # this request ('anonymous' when no Authorization header arrived) - the
            # options.unsigned tests assert on what reached the wire.
            self._send_xml(200, f"""<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Buckets>
    <Bucket><Name>signed-by-{signer_key_id(self.headers)}</Name><BucketRegion>us-east-1</BucketRegion>
      <CreationDate>2023-11-14T22:13:20.000Z</CreationDate></Bucket>
  </Buckets>
</ListAllMyBucketsResult>""")
            return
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

    def _send_event_stream(self, scenario="exception"):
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
        if scenario == "mixed-ok":
            # A successful stream whose payload kinds must stay distinguishable: one BINARY
            # frame (not valid UTF-8) and one TEXT frame whose text happens to be valid
            # base64 - a surface that base64'd binary payloads renders identically.
            body += frame([(":message-type", "event"), (":event-type", "thing"),
                           (":content-type", "application/octet-stream")],
                          b"\x00\x01\xfeBIN\xff")
            body += frame([(":message-type", "event"), (":event-type", "thing"),
                           (":content-type", "text/plain")],
                          b"aGVsbG8=")
        else:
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
        if len(seg) >= 2 and seg[0] == "redirect-pool" and self._redirect_unless_region("redirect-pool", "eu-central-1"):
            return
        if len(seg) >= 2 and seg[0].startswith("signer-"):
            # HeadObject of the signer-echo objects.
            self.send_response(200)
            self.send_header("content-type", "text/plain")
            self.send_header("ETag", '"signer"')
            self.send_header("Last-Modified", "Thu, 02 Dec 2026 15:30:00 GMT")
            self.send_header("content-length", str(len(signer_key_id(self.headers))))
            self.end_headers()
            return
        if len(seg) >= 2 and seg[0] in ("stub-bucket", "pool-bucket", "redirect-pool"):
            # HeadObject: an S3 file system opens files with it when a glob did not
            # already report size/mtime. Same headers as GetObject, no body.
            self._do_s3_object("/".join(seg[1:]), head=True)
            return
        self._send_xml(400, "")

    def do_GET(self):
        seg_peek = self._segments()
        if seg_peek[:1] == ["stub-transport-stats"]:
            # Unsigned, like stub-reset; /stub- paths are never counted, so reading the
            # stats does not disturb them.
            stats = dict(TRANSPORT_COUNTS)
            stats["request_times"] = list(REQUEST_TIMES)
            self._send(200, stats)
            return
        if seg_peek[:1] == ["stub-last-metric-data"]:
            self._send(200, dict(LAST_METRIC_DATA))
            return
        if seg_peek[:1] == ["stub-reset"]:
            # Unsigned, deliberately: a harness (curl) or a test (any GET operation with
            # endpoint <stub>/stub-reset) can reset every stateful scenario - policies,
            # retry pairs, transfer verdicts, moved buckets - without restarting the stub.
            # Answers an empty object, which aws_sdk_call reads as an ok, empty response.
            CALL_COUNTS.clear()
            POLICIES.clear()
            BUCKET_REGIONS.clear()
            TRANSPORT_COUNTS.update({"connections": 0, "requests": 0})
            del REQUEST_TIMES[:]
            self._send(200, {"reset": True} if seg_peek == ["stub-reset"] else {})
            return
        if seg_peek[:1] == ["stub-set-bucket-region"]:
            # Unsigned control, like stub-reset: "move" a region-gated bucket, so the
            # bucket->region cache's invalidation path is observable offline.
            q = parse_qs(urlparse(self.path).query, keep_blank_values=True)
            bucket = q.get("bucket", [""])[0]
            region = q.get("region", [""])[0]
            if not bucket or not region:
                self._send(400, {"error": "bucket and region query parameters are required"})
                return
            BUCKET_REGIONS[bucket] = region
            self._send(200, {"bucket": bucket, "region": region})
            return
        if self._reject_bad_signature():
            return
        url = urlparse(self.path)
        q = parse_qs(url.query, keep_blank_values=True)
        seg = self._segments()
        # rest-xml S3 (path-style): subresource query keys on a bucket, or the account-level
        # listing on "/".
        if len(seg) == 1 and ("tagging" in q or "versions" in q or "list-type" in q):
            self._do_s3(seg[0], q)
            return
        if not seg and ("max-buckets" in q or "continuation-token" in q or "bucket-region" in q or "prefix" in q):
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
            if seg[1] in POLICIES:
                self._send(200, {"resourcePolicy": POLICIES[seg[1]]})
                return
            self._send(404, *NOT_FOUND)
            return
        if len(seg) == 2 and seg[0] == "buckets":
            if seg[1] == FIXTURE_ARN:
                bucket = dict(BUCKETS[0])
                bucket["tableBucketId"] = "tbid-0"
                self._send(200, bucket)
                return
            if seg[1] == "big-error":
                # A 2 MB error body: the client must bound what it receives/parses and
                # keep call_status.message small instead of carrying the whole body.
                self._send(400, {"__type": "BadRequestException", "message": "x" * 2_000_000})
                return
            if seg[1] == "giant-error":
                # A 16 MB ERROR body, recording whether the client hung up mid-transfer:
                # DuckDB's HTTP layer buffers error bodies whole before the extension's
                # bounded receive can see them (only success-status GETs stream through
                # it), so today's expected verdict is "completed" - max_body_size bounds
                # what is ACCEPTED on this path, not what is received. A streaming hook
                # for error bodies flips the verdict to "aborted".
                body = json.dumps({"__type": "BadRequestException",
                                   "message": "x" * (16 * 1024 * 1024)}).encode()
                CALL_COUNTS["giant-error"] = "started"
                self.send_response(400)
                self.send_header("content-type", "application/x-amz-json-1.1")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                    CALL_COUNTS["giant-error"] = "completed"
                except (BrokenPipeError, ConnectionResetError, OSError):
                    CALL_COUNTS["giant-error"] = "aborted"
                return
            if seg[1] == "chatty-error":
                # Under the body cap, but with a message field larger than any sane
                # call_status.message: the parsed message gets truncated.
                self._send(400, {"__type": "BadRequestException", "message": "y" * 20_000})
                return
            if seg[1] == "chatty-error-utf8":
                # 18000 bytes of 3-byte € so the 16384-byte cap lands mid-sequence:
                # the cut must back up to a UTF-8 boundary, never split a character.
                self._send(400, {"__type": "BadRequestException", "message": "€" * 6_000})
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
        if len(seg) >= 2 and seg[0] == "redirect-pool" and self._redirect_unless_region("redirect-pool", "eu-central-1"):
            return
        if len(seg) >= 2 and seg[0].startswith("signer-"):
            # GetObject of the signer-echo objects: the body is the access key id that
            # signed this request ('anonymous' when no Authorization header arrived).
            data = signer_key_id(self.headers).encode()
            self.send_response(200)
            self.send_header("content-type", "text/plain")
            self.send_header("ETag", '"signer"')
            self.send_header("x-amzn-requestid", "req-signer")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if len(seg) >= 2 and seg[0] in ("stub-bucket", "pool-bucket", "redirect-pool"):
            # pool-bucket serves the same objects under a name that does NOT start with
            # "stub-": the transport stats exclude /stub- paths, so connection-count
            # tests must use this bucket (stub-bucket requests are never counted).
            # redirect-pool is the same object surface behind the region redirect, for the
            # bucket->region cache tests.
            self._do_s3_object("/".join(seg[1:]))
            return
        if len(seg) == 2 and seg[0] == "blob-things":
            # testsvc GetBlobThing (streaming blob payload, bounded-blob response path):
            # "big" exceeds any small max_body_size a test sets; everything else answers a
            # BINARY body (embedded NUL) plus the modeled header members.
            if seg[1] == "giant":
                # 16 MB, written while recording whether the client hung up early: a
                # bounded receive aborts the transfer (-> "aborted"), a client that
                # buffers everything completes it (-> "completed"). giant-state reads
                # the verdict back as a blob body.
                data = b"g" * (16 * 1024 * 1024)
                CALL_COUNTS["giant"] = "started"
                self.send_response(200)
                self.send_header("content-type", "application/x-blob")
                self.send_header("x-amzn-requestid", "req-giant")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                try:
                    self.wfile.write(data)
                    CALL_COUNTS["giant"] = "completed"
                except (BrokenPipeError, ConnectionResetError, OSError):
                    CALL_COUNTS["giant"] = "aborted"
                return
            if seg[1] == "giant-state":
                data = str(CALL_COUNTS.get("giant", "none")).encode()
            elif seg[1] == "giant-error-state":
                data = str(CALL_COUNTS.get("giant-error", "none")).encode()
            elif seg[1] == "big":
                data = b"x" * 4096
            else:
                data = b"blob \x00\x01 bytes"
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
            POLICIES[seg[1]] = self._read_body().get("resourcePolicy", "")
            self._send(200, {})
            return
        if len(seg) >= 2 and seg[0] == "pool-bucket" and not self.headers.get("x-amz-copy-source"):
            # PutObject. Key 'slowdown-once.bin' answers 503 SlowDown on the first call and
            # 200 on the retry (per-key state consumed by the success); the 200 echoes the
            # received length so a test can prove the retry re-sent the whole body.
            key = "/".join(seg[1:])
            size = len(self._raw_body())
            if key == "slowdown-once.bin" and CALL_COUNTS.pop("slowdown-once", None) is None:
                CALL_COUNTS["slowdown-once"] = "throttled"
                self._s3_error(503, "SlowDown", "Please reduce your request rate.")
                return
            self.send_response(200)
            self.send_header("ETag", f'"len-{size}"')
            self.send_header("x-amz-request-id", "req-put")
            self.send_header("content-length", "0")
            self.end_headers()
            return
        if len(seg) >= 2 and self.headers.get("x-amz-copy-source"):
            # S3 CopyObject can return 200 OK with an error document embedded in the body
            # (the error struck while S3 was already streaming the response). The client
            # must treat it exactly like a 500: error row + retries. Always answers the
            # embedded error, so the retries are observable and reruns stay deterministic.
            self._send_xml(200, """<Error><Code>InternalError</Code><Message>We encountered an internal error. Please try again.</Message><RequestId>req-copy-200</RequestId></Error>""")
            return
        self._bad()

    def do_DELETE(self):
        if self._reject_bad_signature():
            return
        seg = self._segments()
        # DeleteTableBucketPolicy: stateful (see POLICIES); the sealfail bucket refuses it.
        if len(seg) == 3 and seg[0] == "buckets" and seg[2] == "policy":
            if seg[1].endswith("/sealfail"):
                self._send(500, {"__type": "InternalFailure", "message": "policy delete is broken"})
                return
            POLICIES.pop(seg[1], None)
            self._send(204, None)
            return
        # DeleteTableBucket: the undeletable/sealfail buckets refuse (a non-retryable 409);
        # a successful delete takes the bucket's policy with it, like the real service.
        if len(seg) == 2 and seg[0] == "buckets":
            if seg[1].endswith("/undeletable") or seg[1].endswith("/sealfail"):
                self._send(409, {"__type": "ConflictException", "message": "bucket refuses to go"})
                return
            POLICIES.pop(seg[1], None)
            self._send(204, None)
            return
        # DeleteNamespace / DeleteTable answer 204 with no body: the empty-body success path.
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
        if url.path == "/stream-ok/stream-things":
            # The same operation under the /stream-ok base path: a SUCCESSFUL stream with a
            # binary frame and a text frame whose text is valid base64 (payload-kind pins).
            self._send_event_stream("mixed-ok")
            return
        if url.path == "/stream-listed-things":
            # StreamListedThings: an event-stream operation whose input/output ALSO matches
            # the convention paginator (NextToken+MaxResults in, NextToken + one list out).
            # Streams never paginate - this route regression-guards the paginator/stream mix.
            self._send_event_stream()
            return
        # The query protocol: a form-encoded Action body.
        if "x-www-form-urlencoded" in self.headers.get("content-type", ""):
            raw = self._raw_body().decode()
            self._do_query_action(parse_qs(raw, keep_blank_values=True))
            return
        target = self.headers.get("x-amz-target", "")
        body = self._read_body()
        # Scenario by endpoint base path (endpoint base paths append): under /wgfail2 the
        # workgroup listing's page two always fails, under /nsfail2 the namespace listing's
        # does - a finder whose match is on page one must still succeed there.
        scenario = seg[0] if seg else ""
        if target.endswith("ListWorkgroups"):
            if scenario == "wgfail2":
                if body.get("nextToken", "") == "fail":
                    self._send(400, {"__type": "ValidationException", "message": "page two is broken"})
                    return
                self._send(200, {"workgroups": [WORKGROUPS[0]], "nextToken": "fail"})
                return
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
            if scenario == "nsfail2":
                if body.get("nextToken", "") == "fail":
                    self._send(400, {"__type": "ValidationException", "message": "page two is broken"})
                    return
                self._send(200, {"namespaces": [RS_NAMESPACE], "nextToken": "fail"})
                return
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
        if target.endswith("PutMetricData"):
            # cloudwatch PutMetricData (requestcompression): gunzip when the client set
            # Content-Encoding: gzip, then record what arrived for the test to read back
            # through GET /stub-last-metric-data. A body that does not decode answers 400.
            import gzip as _gzip
            raw = self._raw_body()
            encoding = self.headers.get("Content-Encoding", "")
            try:
                decoded = _gzip.decompress(raw) if encoding == "gzip" else raw
                metrics = json.loads(decoded).get("MetricData", [])
            except (OSError, ValueError) as err:
                self._send(400, {"__type": "InvalidParameterValueException", "message": f"bad body: {err}"})
                return
            LAST_METRIC_DATA.clear()
            LAST_METRIC_DATA.update({"content_encoding": encoding, "wire_bytes": len(raw),
                                     "decoded_bytes": len(decoded), "metric_count": len(metrics)})
            self._send(200, {})
            return
        if target.endswith("GetCredentials"):
            # Per-scenario state: the workgroupName IS the scenario id (tests pick distinct
            # names), and the pending marker is consumed by the 200, so each retried
            # 429 -> 200 pair is self-contained - no process-wide counter whose parity
            # couples unrelated tests or reruns.
            key = "GetCredentials:" + body.get("workgroupName", "")
            workgroup = body.get("workgroupName", "")
            if workgroup.startswith("throttle-"):
                # 'throttle-<k>': the first k calls answer 429, then 200 - the
                # backoff-schedule tests pair this with the request_times the transport
                # stats expose. Per-key counter, consumed by the success like the pair
                # scenario below, so reruns against one stub stay self-contained.
                want = int(workgroup.rsplit("-", 1)[1])
                seen = CALL_COUNTS.get(key, 0)
                if isinstance(seen, int) and seen < want:
                    CALL_COUNTS[key] = seen + 1
                    self._send(429, {"__type": "ThrottlingException", "message": "slow down"},
                               request_id="req-throttled")
                    return
                CALL_COUNTS.pop(key, None)
                self._send(200, {"dbUser": "IAM:stub", "dbPassword": "secret",
                                 "expiration": 1700000000.0, "nextRefreshTime": 1700000000.0},
                           request_id="req-ok")
                return
            if CALL_COUNTS.pop(key, None) is None:
                CALL_COUNTS[key] = "throttled-once"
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

    # Default 18931; an argv port lets several checkouts run their own instance, and 0
    # binds an ephemeral port (preferred: no orphan can be holding it). The ready line
    # names the real address so a launcher can export AWS_SDK_CALL_STUB_ENDPOINT from it.
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18931
    try:
        server = HTTPServer(("127.0.0.1", port), Handler)
    except OSError as err:
        # Refuse a held port LOUDLY: an orphaned stub from an earlier run would otherwise
        # keep answering the tests with stale scenarios while this instance dies into a
        # background log nobody reads.
        print(f"stub_server: cannot bind 127.0.0.1:{port} ({err}); an orphaned stub may "
              "still hold the port - kill it, pick another port, or pass 0 for an "
              "ephemeral one", file=sys.stderr, flush=True)
        sys.exit(2)
    print(f"stub_server ready on http://127.0.0.1:{server.server_address[1]}", flush=True)
    server.serve_forever()
