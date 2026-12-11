"""SigV4 signature parity: the interpreter's signed request vs botocore's signer.

Every other layer strips signature-dependent material (the sweep compares requests with
the authorization headers removed; moto does not validate SigV4; the endpoint vectors
assert signing PROPERTIES, not signatures), so a canonical-path encoding bug is invisible
to all of them. This runner closes that hole: for a fixed set of operations whose request
paths carry percent-encoded labels (and a few bare-path controls), the DuckDB side signs
via dry_run, then botocore's own signer (SigV4Auth or S3SigV4Auth, matching the service's
canonical-path mode) re-signs the exact same wire request - same URL, same headers, same
body, same timestamp - and the Authorization headers must match byte-for-byte.

Nothing here is hand-typed hex: the expected signature is COMPUTED by botocore at run
time, so the oracle is botocore's auth.py, not a captured string. A mismatch means AWS
would answer InvalidSignatureException / SignatureDoesNotMatch for that request shape.

Cases cover both signer modes with label values that DISCRIMINATE between them (reserved
characters - ':', '/', ' ', '%' - encode differently under single and double encoding;
a plain label value signs identically in both modes and proves nothing):
  - double-encoding services (plain SigV4): non-greedy ARN labels (athena, s3tables,
    s3outposts) and greedy labels (securityhub {ActionTargetArn+}, mediastore-data
    {Path+}) - the greedy-label class
  - the S3 family (single encoding): s3 keys with spaces/colons/slashes (greedy),
    s3control non-greedy labels
  - bare-path controls: json (dynamodb), query (cloudformation, sts)

Usage:
    python3 run_sigv4_parity.py --duckdb build/release/duckdb \
        --extension build/release/extension/aws/aws.duckdb_extension
Models resolve from the baked-in set (the bits that ship). Requires `pip install
botocore` like the sweep; no network, no real credentials, deterministic.
"""

import argparse
import datetime
import json
import re
import sys
from urllib.parse import urlsplit

import botocore.auth
from botocore.auth import S3SigV4Auth, SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials

from common import ACCESS_KEY, REGION, SECRET_KEY
from duckdb_runner import run_batch

# (name, 'service kebab-op', inputs, signer mode, signing name).
# mode 'double' = plain SigV4Auth (the signer re-encodes the wire path);
# mode 'single' = S3SigV4Auth (the canonical path IS the wire path).
# The signing name is pinned per case so a signing-name regression cannot hide behind a
# scope parsed back out of the request under test.
CASES = [
    # --- double-encoding services, non-greedy labels -------------------------------
    ("athena ARN label (':' and '/')", "athena list-tags-for-resource",
     {"ResourceARN": "arn:aws:athena:us-east-1:123456789012:workgroup/primary"},
     "double", "athena"),
    ("athena ARN label with space and '%'", "athena list-tags-for-resource",
     {"ResourceARN": "arn:aws:athena:us-east-1:123456789012:workgroup/100% weird+name"},
     "double", "athena"),
    ("s3tables bucket ARN label", "s3tables get-namespace",
     {"tableBucketARN": "arn:aws:s3tables:eu-central-1:123456789012:bucket/parity-bucket",
      "namespace": "ns1"},
     "double", "s3tables"),
    # The two calls the aws_system_tables()/aws_system_table() listing path rides on: the
    # table-bucket ARN travels as a single percent-encoded uri label, so their canonical
    # path discriminates the signer modes - a regression here is InvalidSignatureException
    # on every system-tables listing.
    ("s3tables list-namespaces ARN label", "s3tables list-namespaces",
     {"tableBucketARN": "arn:aws:s3tables:eu-central-1:123456789012:bucket/aws-s3"},
     "double", "s3tables"),
    ("s3tables get-table-metadata-location ARN + name labels", "s3tables get-table-metadata-location",
     {"tableBucketARN": "arn:aws:s3tables:eu-central-1:123456789012:bucket/aws-s3",
      "namespace": "b_bucket", "name": "journal"},
     "double", "s3tables"),
    # s3outposts has no uri labels in this model revision (everything rides the query
    # string); it stays here because it signs as "s3-outposts" with plain SigV4 - the
    # family-name trap - and reserved characters in its
    # query parameters exercise the canonical query encoding on that path.
    ("s3outposts querystring with reserved characters", "s3outposts delete-endpoint",
     {"EndpointId": "ep/with:reserved chars", "OutpostId": "op-01ac5d28a6a232904"},
     "double", "s3-outposts"),
    # --- double-encoding services, greedy labels -------------------------------------
    ("securityhub greedy ARN label", "securityhub delete-action-target",
     {"ActionTargetArn": "arn:aws:securityhub:eu-central-1:123456789012:action/custom/parity"},
     "double", "securityhub"),
    ("mediastore-data greedy path with spaces", "mediastore-data describe-object",
     {"Path": "dir with space/été/file:colon.parquet"},
     "double", "mediastore"),
    # authtype v4-unsigned-body: the interpreter signs UNSIGNED-PAYLOAD (never the body
    # hash); botocore's signer reads the hash from the x-amz-content-sha256 header under
    # test, so a regression that signs the real body hash while sending UNSIGNED-PAYLOAD
    # (or vice versa) breaks the byte comparison here.
    ("mediastore-data unsigned-payload streaming put", "mediastore-data put-object",
     {"Path": "dir with space/file:colon.bin", "Body": "eDE="},
     "double", "mediastore"),
    # --- S3 family: the canonical path is the single (wire) encoding ---------------
    # get-object itself is gated (httpChecksum/streaming traits); get-object-tagging walks
    # the same /{Bucket}/{Key+} template and adds a bare subresource key to the signature.
    ("s3 key with spaces and colon", "s3 get-object-tagging",
     {"Bucket": "examplebucket", "Key": "dir with space/file:colon.parquet"},
     "single", "s3"),
    ("s3 key with encoded-looking data", "s3 delete-object",
     {"Bucket": "examplebucket", "Key": "a%2Fb/real slash/c"},
     "single", "s3"),
    # Repeated slashes: S3 keys keep the empty segment on the wire AND in the canonical
    # path (single encoding, unnormalized); a signer or wire path that collapses '//'
    # breaks the signature or addresses the wrong key.
    ("s3 key with repeated slashes", "s3 get-object-tagging",
     {"Bucket": "examplebucket", "Key": "a//b"},
     "single", "s3"),
    # The double-encoding regime normalizes the canonical path (dot segments, empty
    # segments) while the wire path keeps the slashes - both signers must agree here too.
    ("mediastore-data greedy path with repeated slashes", "mediastore-data describe-object",
     {"Path": "a//b"},
     "double", "mediastore"),
    ("s3 bare path + query", "s3 list-objects-v2",
     {"Bucket": "examplebucket", "Prefix": "dir with space/x=y/"},
     "single", "s3"),
    ("s3control non-greedy label", "s3control get-storage-lens-configuration",
     {"ConfigId": "lens-config.01", "AccountId": "123456789012"},
     "single", "s3"),
    # --- bare-path controls: nothing path-shaped may change here -------------------
    ("json bare path", "dynamodb list-tables", {}, "double", "dynamodb"),
    ("query form body", "cloudformation describe-stacks", {"StackName": "parity-stack"},
     "double", "cloudformation"),
    ("query bare body", "sts get-caller-identity", {}, "double", "sts"),
]

AUTH_RE = re.compile(
    r"^AWS4-HMAC-SHA256 Credential=([^/]+)/(\d{8})/([^/]+)/([^/]+)/aws4_request, "
    r"SignedHeaders=([^,]+), Signature=([0-9a-f]{64})$"
)


def botocore_sign(request, mode, signing_name, region):
    """Re-sign the interpreter's wire request with botocore's signer, frozen to the
    interpreter's own x-amz-date, and return the Authorization header botocore builds."""
    headers = {name: value for name, value in request["headers"].items() if name.lower() != "authorization"}
    body = request.get("body") or ""
    # A URL whose path is empty ("https://host?query") canonicalizes as "/" on the service
    # side; S3SigV4Auth signs the urlsplit path verbatim, so hand it the explicit "/" a
    # real botocore client would carry.
    url = request["url"]
    split = urlsplit(url)
    if not split.path:
        base, sep, query = url.partition("?")
        url = base + "/" + sep + query
    aws_request = AWSRequest(method=request["method"], url=url, headers=headers,
                             data=body.encode("utf-8"))
    signer_cls = S3SigV4Auth if mode == "single" else SigV4Auth
    signer = signer_cls(Credentials(ACCESS_KEY, SECRET_KEY), signing_name, region)

    amz_date = headers.get("x-amz-date") or headers.get("X-Amz-Date")
    if not amz_date:
        raise ValueError("signed request carries no x-amz-date header")
    frozen = datetime.datetime.strptime(amz_date, "%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.timezone.utc)
    saved = botocore.auth.get_current_datetime
    botocore.auth.get_current_datetime = lambda: frozen
    try:
        signer.add_auth(aws_request)
    finally:
        botocore.auth.get_current_datetime = saved
    return aws_request.headers["Authorization"]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--duckdb", required=True, help="duckdb CLI of the build under test")
    parser.add_argument("--extension", required=True, help="aws.duckdb_extension loadable")
    parser.add_argument("--inject-known-bad", action="store_true", help="META-TEST SUPPORT: corrupt the ORACLE side of the first compared case, so the comparator, the report and the nonzero exit can be verified end to end (scripts/aws_sdk_call_conformance/run_meta_tests.py)")
    args = parser.parse_args()
    injected = False

    calls = [(str(index), op, json.dumps(inputs)) for index, (_, op, inputs, _, _) in enumerate(CASES)]
    results = run_batch(args.duckdb, args.extension, None, calls)

    passed = 0
    failed = []
    for index, (name, op, _, mode, signing_name) in enumerate(CASES):
        result = results[str(index)]
        if "request" in result:
            request = result["request"]
            duckdb_auth = next((v for k, v in request["headers"].items() if k.lower() == "authorization"), None)
            problem = None
            if duckdb_auth is None:
                problem = "no authorization header in the signed request"
            else:
                match = AUTH_RE.match(duckdb_auth)
                if not match:
                    problem = f"unparseable authorization header: {duckdb_auth}"
                elif match.group(3) != REGION or match.group(4) != signing_name:
                    problem = (f"credential scope {match.group(3)}/{match.group(4)} "
                               f"(want {REGION}/{signing_name})")
                else:
                    expected = botocore_sign(request, mode, signing_name, REGION)
                    if args.inject_known_bad and not injected:
                        injected = True
                        expected = expected[:-4] + "0000"  # META-injected wrong signature
                    if duckdb_auth != expected:
                        problem = (f"authorization mismatch\n    wire url:  {request['url']}"
                                   f"\n    duckdb:    {duckdb_auth}\n    botocore:  {expected}")
            if problem is None:
                passed += 1
                print(f"PASS {name} [{op}]")
            else:
                failed.append(name)
                print(f"FAIL {name} [{op}]: {problem}")
        else:
            failed.append(name)
            print(f"FAIL {name} [{op}]: {result.get('error', '(no output)')[:500]}")

    print(f"\nsigv4 parity: {passed}/{len(CASES)} signatures match botocore")
    if failed:
        print("failed: " + ", ".join(failed))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
