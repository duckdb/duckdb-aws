"""rest-xml fixed-input parity against botocore: request BYTES and parsed responses.

The sweep byte-compares every operation once, but its generated inputs fill every member
with one canonical value - it can never exercise the three S3 Grantee kinds (xsi:type =
CanonicalUser | Group | AmazonCustomerByEmail pick DIFFERENT child members), the
header-only x-amz-grant-* form of PutBucketAcl, or response parsing (nothing is sent).
This runner closes those holes with fixed inputs: the DuckDB side serializes via dry_run
and the bodies must match botocore's serializer BYTE-FOR-BYTE (modulo botocore's leading
<?xml?> declaration, which AWS accepts both with and without); response fixtures run
through aws_sdk_parse_response and must parse to exactly what botocore's rest-xml parser
returns. Nothing is hand-typed: botocore computes every expectation at run time.

Usage:
    python3 run_restxml_oracle.py --duckdb build/release/duckdb \
        --extension build/release/extension/aws/aws.duckdb_extension
Models resolve from the baked-in set. Requires `pip install botocore`; offline,
deterministic.
"""

import argparse
import json
import sys

from botocore import loaders
from botocore.model import ServiceModel
from botocore.parsers import create_parser
from botocore.serialize import create_serializer

from duckdb_runner import run_batch

# (name, 'service kebab-op', model operation name, inputs). Params are given in model-file
# member order, which is the order both serializers emit child elements in.
REQUEST_CASES = [
    ("PutBucketAcl grantee CanonicalUser", "s3 put-bucket-acl", "PutBucketAcl",
     {"Bucket": "examplebucket",
      "AccessControlPolicy": {
          "Grants": [{"Grantee": {"DisplayName": "dn1", "ID": "id1", "Type": "CanonicalUser"},
                      "Permission": "READ"}],
          "Owner": {"DisplayName": "od", "ID": "owner1"}}}),
    ("PutBucketAcl grantee Group", "s3 put-bucket-acl", "PutBucketAcl",
     {"Bucket": "examplebucket",
      "AccessControlPolicy": {
          "Grants": [{"Grantee": {"Type": "Group",
                                  "URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
                      "Permission": "WRITE"}],
          "Owner": {"ID": "owner1"}}}),
    ("PutBucketAcl grantee AmazonCustomerByEmail", "s3 put-bucket-acl", "PutBucketAcl",
     {"Bucket": "examplebucket",
      "AccessControlPolicy": {
          "Grants": [{"Grantee": {"EmailAddress": "grantee@example.com",
                                  "Type": "AmazonCustomerByEmail"},
                      "Permission": "FULL_CONTROL"}],
          "Owner": {"ID": "owner1"}}}),
    ("PutBucketAcl mixed grantees", "s3 put-bucket-acl", "PutBucketAcl",
     {"Bucket": "examplebucket",
      "AccessControlPolicy": {
          "Grants": [{"Grantee": {"DisplayName": "dn1", "ID": "id1", "Type": "CanonicalUser"},
                      "Permission": "READ"},
                     {"Grantee": {"Type": "Group",
                                  "URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
                      "Permission": "WRITE"},
                     {"Grantee": {"EmailAddress": "grantee@example.com",
                                  "Type": "AmazonCustomerByEmail"},
                      "Permission": "FULL_CONTROL"}],
          "Owner": {"DisplayName": "od", "ID": "owner1"}}}),
    # The header form: grants ride x-amz-grant-* headers, no body at all.
    ("PutBucketAcl x-amz-grant headers", "s3 put-bucket-acl", "PutBucketAcl",
     {"Bucket": "examplebucket",
      "GrantFullControl": "id=id1",
      "GrantRead": "uri=http://acs.amazonaws.com/groups/global/AllUsers",
      "GrantWrite": "emailAddress=grantee@example.com"}),
    # Shape-level locationName renames: SSE-KMS / SSE-S3 (shape locationName on the
    # InventoryEncryption members' targets), SimplePrefix / PartitionedPrefix (an EMPTY
    # structure must render self-closing like ElementTree's), and the Grantee xsi:type
    # inside PutBucketLogging's TargetGrants.
    ("PutBucketInventoryConfiguration SSE renames", "s3 put-bucket-inventory-configuration",
     "PutBucketInventoryConfiguration",
     {"Bucket": "examplebucket", "Id": "inv1",
      "InventoryConfiguration": {
          "Destination": {"S3BucketDestination": {
              "AccountId": "123456789012", "Bucket": "arn:aws:s3:::inventory-dest",
              "Format": "CSV",
              "Encryption": {"SSES3": {}, "SSEKMS": {"KeyId": "arn:aws:kms:us-east-1:123456789012:key/k1"}}}},
          "IsEnabled": True,
          "Id": "inv1",
          "IncludedObjectVersions": "All",
          "Schedule": {"Frequency": "Daily"}}}),
    ("PutBucketDefaultStorageClass", "s3 put-bucket-default-storage-class",
     "PutBucketDefaultStorageClass",
     {"Bucket": "examplebucket",
      "DefaultStorageClassConfiguration": {"DefaultStorageClass": "INTELLIGENT_TIERING"}}),
    ("UpdateObjectEncryption SSE-KMS rename", "s3 update-object-encryption",
     "UpdateObjectEncryption",
     {"Bucket": "examplebucket", "Key": "dir/key1",
      "ObjectEncryption": {"SSEKMS": {"KMSKeyArn": "arn:aws:kms:us-east-1:123456789012:key/k1",
                                      "BucketKeyEnabled": True}}}),
    ("PutBucketLogging target grants + key format", "s3 put-bucket-logging", "PutBucketLogging",
     {"Bucket": "examplebucket",
      "BucketLoggingStatus": {
          "LoggingEnabled": {
              "TargetBucket": "log-bucket",
              "TargetGrants": [{"Grantee": {"Type": "Group",
                                            "URI": "http://acs.amazonaws.com/groups/s3/LogDelivery"},
                                "Permission": "WRITE"}],
              "TargetPrefix": "logs/",
              "TargetObjectKeyFormat": {"SimplePrefix": {}}}}}),
    ("PutBucketLogging partitioned prefix", "s3 put-bucket-logging", "PutBucketLogging",
     {"Bucket": "examplebucket",
      "BucketLoggingStatus": {
          "LoggingEnabled": {
              "TargetBucket": "log-bucket",
              "TargetPrefix": "logs/",
              "TargetObjectKeyFormat": {"PartitionedPrefix": {"PartitionDateSource": "EventTime"}}}}}),
    # S3 Access Grants (s3control): the bodies the aws.s3.access-grant* external resources
    # send, a root <OpNameRequest xmlns=...> document of non-payload body members, and the
    # GetDataAccess querystring the credential provider sends.
    ("CreateAccessGrant IAM grantee + sub-prefix", "s3control create-access-grant", "CreateAccessGrant",
     {"AccountId": "111122223333", "AccessGrantsLocationId": "loc-1",
      "AccessGrantsLocationConfiguration": {"S3SubPrefix": "q4/*"},
      "Grantee": {"GranteeType": "IAM", "GranteeIdentifier": "arn:aws:iam::111122223333:role/analyst"},
      "Permission": "READ"}),
    ("CreateAccessGrant ATTRIBUTE grantee, whole location", "s3control create-access-grant",
     "CreateAccessGrant",
     {"AccountId": "111122223333", "AccessGrantsLocationId": "default",
      "Grantee": {"GranteeType": "ATTRIBUTE",
                  "GranteeIdentifier": "aws:TransactionContext/IdentityProvider/department=Finance"},
      "Permission": "READWRITE"}),
    ("CreateAccessGrant DIRECTORY_USER + tags", "s3control create-access-grant", "CreateAccessGrant",
     {"AccountId": "111122223333", "AccessGrantsLocationId": "loc-1",
      "AccessGrantsLocationConfiguration": {"S3SubPrefix": "team/a&b/*"},
      "Grantee": {"GranteeType": "DIRECTORY_USER", "GranteeIdentifier": "alice@example.com"},
      "Permission": "WRITE",
      "Tags": [{"Key": "owner", "Value": "data <team>"}]}),
    ("CreateAccessGrantsLocation", "s3control create-access-grants-location", "CreateAccessGrantsLocation",
     {"AccountId": "111122223333", "LocationScope": "s3://bucket/prefix/",
      "IAMRoleArn": "arn:aws:iam::111122223333:role/ag-location"}),
    ("CreateAccessGrantsInstance (no body members)", "s3control create-access-grants-instance",
     "CreateAccessGrantsInstance", {"AccountId": "111122223333"}),
    ("GetDataAccess querystring", "s3control get-data-access", "GetDataAccess",
     {"AccountId": "111122223333", "Target": "s3://bucket/prefix/*", "Permission": "READWRITE",
      "DurationSeconds": 3600, "Privilege": "Default",
      "AuditContext": "duckdb/v2.0.1 secret:me", "InstanceScope": "ALL"}),
]

# (name, 'service kebab-op', model operation name, response body). The fixture carries all
# three grantee kinds so each xsi:type dispatch parses; expectations come from botocore's
# own rest-xml parser at run time.
RESPONSE_CASES = [
    ("GetBucketAcl mixed grantees", "s3 get-bucket-acl", "GetBucketAcl",
     '<?xml version="1.0" encoding="UTF-8"?>\n'
     '<AccessControlPolicy xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
     '<Owner><ID>owner1</ID><DisplayName>od</DisplayName></Owner>'
     '<AccessControlList>'
     '<Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="CanonicalUser">'
     '<ID>id1</ID><DisplayName>dn1</DisplayName></Grantee><Permission>READ</Permission></Grant>'
     '<Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group">'
     '<URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee><Permission>WRITE</Permission></Grant>'
     '<Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="AmazonCustomerByEmail">'
     '<EmailAddress>grantee@example.com</EmailAddress></Grantee><Permission>FULL_CONTROL</Permission></Grant>'
     '</AccessControlList></AccessControlPolicy>'),
    ("GetDataAccess result", "s3control get-data-access", "GetDataAccess",
     '<?xml version="1.0" encoding="UTF-8"?>\n'
     '<GetDataAccessResult><Credentials><AccessKeyId>ASIAEXAMPLE</AccessKeyId>'
     '<SecretAccessKey>sk</SecretAccessKey><SessionToken>tok</SessionToken>'
     '<Expiration>2026-12-03T13:00:00Z</Expiration></Credentials>'
     '<MatchedGrantTarget>s3://bucket/prefix/*</MatchedGrantTarget>'
     '<Grantee><GranteeType>IAM</GranteeType>'
     '<GranteeIdentifier>arn:aws:iam::111122223333:role/analyst</GranteeIdentifier></Grantee>'
     '<MatchedInstanceArn>arn:aws:s3:us-east-2:111122223333:access-grants/default</MatchedInstanceArn>'
     '</GetDataAccessResult>'),
    ("ListCallerAccessGrants page", "s3control list-caller-access-grants", "ListCallerAccessGrants",
     '<?xml version="1.0" encoding="UTF-8"?>\n'
     '<ListCallerAccessGrantsResult><NextToken>t2</NextToken><CallerAccessGrantsList>'
     '<AccessGrant><Permission>READ</Permission><GrantScope>s3://bucket/a/*</GrantScope>'
     '<AccessGrantsInstanceArn>arn:aws:s3:us-east-2:111122223333:access-grants/default</AccessGrantsInstanceArn>'
     '</AccessGrant>'
     '<AccessGrant><Permission>READWRITE</Permission><GrantScope>s3://bucket/b/*</GrantScope>'
     '<ApplicationArn>arn:aws:sso::111122223333:application/ssoins-1/apl-1</ApplicationArn>'
     '<AccessGrantsInstanceArn>arn:aws:s3:us-east-2:111122223333:access-grants/default</AccessGrantsInstanceArn>'
     '</AccessGrant></CallerAccessGrantsList></ListCallerAccessGrantsResult>'),
]

XML_DECLARATION = b"<?xml version='1.0' encoding='utf-8'?>\n"


_MODELS = {}


def botocore_service_model(service):
    if service not in _MODELS:
        loader = loaders.create_loader()
        _MODELS[service] = ServiceModel(loader.load_service_model(service, "service-2"), service)
    return _MODELS[service]


def service_of(op):
    return op.split(" ", 1)[0]


def botocore_request(service_model, operation_name, params):
    serializer = create_serializer(service_model.metadata["protocol"], include_validation=False)
    return serializer.serialize_to_request(params, service_model.operation_model(operation_name))


def _timestamps_to_text(value):
    """botocore parses timestamps to datetime; the interpreter's JSON carries the wire text.
    Both are compared as the instant in canonical UTC ISO-8601 (second precision), so a
    mismatch is still a different instant, never a formatting difference."""
    import datetime
    if isinstance(value, datetime.datetime):
        return value.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(value, dict):
        return {k: _timestamps_to_text(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_timestamps_to_text(v) for v in value]
    return value


def botocore_parse(service_model, operation_name, body):
    parser = create_parser(service_model.metadata["protocol"])
    operation = service_model.operation_model(operation_name)
    parsed = parser.parse({"status_code": 200, "headers": {}, "body": body.encode("utf-8")},
                          operation.output_shape)
    parsed.pop("ResponseMetadata", None)
    return _timestamps_to_text(parsed)


def run_request_cases(results, inject_known_bad=False):
    passed, failed = 0, []
    injected = False
    for index, (name, op, operation_name, params) in enumerate(REQUEST_CASES):
        result = results[f"req{index}"]
        problem = None
        if "request" not in result:
            problem = result.get("error", "(no output)")[:400]
        else:
            request = result["request"]
            expected = botocore_request(botocore_service_model(service_of(op)), operation_name, params)
            expected_body = expected["body"] or b""
            if isinstance(expected_body, str):
                expected_body = expected_body.encode("utf-8")
            if expected_body.startswith(XML_DECLARATION):
                expected_body = expected_body[len(XML_DECLARATION):]
            if inject_known_bad and not injected:
                injected = True
                expected_body += b"<MetaKnownBad/>"
            duckdb_body = (request.get("body") or "").encode("utf-8")
            if duckdb_body != expected_body:
                problem = f"body mismatch\n    duckdb:   {duckdb_body!r}\n    botocore: {expected_body!r}"
            else:
                # The header form: every header botocore sets must ride the DuckDB request
                # with the same value (DuckDB adds signing/transport headers on top).
                duckdb_headers = {k.lower(): v for k, v in request["headers"].items()}
                for header, value in expected["headers"].items():
                    if duckdb_headers.get(header.lower()) != value:
                        problem = (f"header {header} mismatch: "
                                   f"{duckdb_headers.get(header.lower())!r} != {value!r}")
                        break
                # The querystring members (GetDataAccess) and the request path. Not for s3:
                # virtual-host addressing hoists the bucket into the host and botocore keeps
                # bare subresources (?acl) in its pre-endpoint url_path, so neither compares
                # directly - the s3 cases above pin bodies and headers, as they always did.
                check_url = service_of(op) != "s3"
                if problem is None and check_url and expected.get("query_string"):
                    from urllib.parse import urlparse, parse_qs
                    got = {k: v[0] for k, v in parse_qs(urlparse(request["url"]).query,
                                                         keep_blank_values=True).items()}
                    want = {k: str(v).lower() if isinstance(v, bool) else str(v)
                            for k, v in expected["query_string"].items()}
                    if got != want:
                        problem = f"querystring mismatch\n    duckdb:   {got!r}\n    botocore: {want!r}"
                # The request path, minus any endpoint base path.
                if problem is None and check_url:
                    from urllib.parse import urlparse
                    if not urlparse(request["url"]).path.endswith(expected["url_path"]):
                        problem = (f"path mismatch: {urlparse(request['url']).path!r} vs "
                                   f"{expected['url_path']!r}")
        if problem is None:
            passed += 1
            print(f"PASS {name} [{op}]")
        else:
            failed.append(name)
            print(f"FAIL {name} [{op}]: {problem}")
    return passed, failed


def run_response_cases(duckdb_cli, extension):
    """aws_sdk_parse_response(op, 200, '{}', body, false) vs botocore's parser."""
    import subprocess
    passed, failed = 0, []
    for name, op, operation_name, body in RESPONSE_CASES:
        expected = botocore_parse(botocore_service_model(service_of(op)), operation_name, body)
        script = (
            f"LOAD '{extension}';\n"
            ".mode list\n.headers off\n"
            f"SELECT aws_sdk_parse_response('{op}', 200, '{{}}', "
            f"'{body.replace(chr(39), chr(39) * 2)}', false)::JSON::VARCHAR;\n"
        )
        proc = subprocess.run([duckdb_cli, "-unsigned", "-no-agent", "-batch"], input=script,
                              capture_output=True, text=True, check=False)
        problem = None
        line = next((l for l in proc.stdout.splitlines() if l.startswith("{")), None)
        if line is None:
            problem = (proc.stdout + proc.stderr)[:400]
        else:
            parsed = json.loads(line).get("output")
            if parsed != expected:
                problem = (f"parse mismatch\n    duckdb:   {json.dumps(parsed, sort_keys=True)}"
                           f"\n    botocore: {json.dumps(expected, sort_keys=True)}")
        if problem is None:
            passed += 1
            print(f"PASS {name} [{op}]")
        else:
            failed.append(name)
            print(f"FAIL {name} [{op}]: {problem}")
    return passed, failed


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--duckdb", required=True, help="duckdb CLI of the build under test")
    parser.add_argument("--extension", required=True, help="aws.duckdb_extension loadable")
    parser.add_argument("--inject-known-bad", action="store_true", help="META-TEST SUPPORT: corrupt the ORACLE side of the first compared case, so the comparator, the report and the nonzero exit can be verified end to end (scripts/aws_sdk_call_conformance/run_meta_tests.py)")
    args = parser.parse_args()

    calls = [(f"req{index}", op, json.dumps(params))
             for index, (_, op, _, params) in enumerate(REQUEST_CASES)]
    results = run_batch(args.duckdb, args.extension, None, calls)

    passed_req, failed_req = run_request_cases(results, args.inject_known_bad)
    passed_res, failed_res = run_response_cases(args.duckdb, args.extension)

    total = len(REQUEST_CASES) + len(RESPONSE_CASES)
    failed = failed_req + failed_res
    print(f"\nrest-xml oracle: {passed_req + passed_res}/{total} cases match botocore")
    if failed:
        print("failed: " + ", ".join(failed))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
