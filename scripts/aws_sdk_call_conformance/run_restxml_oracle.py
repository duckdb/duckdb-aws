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
]

XML_DECLARATION = b"<?xml version='1.0' encoding='utf-8'?>\n"


def botocore_service_model(service):
    loader = loaders.create_loader()
    return ServiceModel(loader.load_service_model(service, "service-2"), service)


def botocore_request(service_model, operation_name, params):
    serializer = create_serializer(service_model.metadata["protocol"], include_validation=False)
    return serializer.serialize_to_request(params, service_model.operation_model(operation_name))


def botocore_parse(service_model, operation_name, body):
    parser = create_parser(service_model.metadata["protocol"])
    operation = service_model.operation_model(operation_name)
    parsed = parser.parse({"status_code": 200, "headers": {}, "body": body.encode("utf-8")},
                          operation.output_shape)
    parsed.pop("ResponseMetadata", None)
    return parsed


def run_request_cases(results, s3_model):
    passed, failed = 0, []
    for index, (name, op, operation_name, params) in enumerate(REQUEST_CASES):
        result = results[f"req{index}"]
        problem = None
        if "request" not in result:
            problem = result.get("error", "(no output)")[:400]
        else:
            request = result["request"]
            expected = botocore_request(s3_model, operation_name, params)
            expected_body = expected["body"] or b""
            if isinstance(expected_body, str):
                expected_body = expected_body.encode("utf-8")
            if expected_body.startswith(XML_DECLARATION):
                expected_body = expected_body[len(XML_DECLARATION):]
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
        if problem is None:
            passed += 1
            print(f"PASS {name} [{op}]")
        else:
            failed.append(name)
            print(f"FAIL {name} [{op}]: {problem}")
    return passed, failed


def run_response_cases(duckdb_cli, extension, s3_model):
    """aws_sdk_parse_response(op, 200, '{}', body, false) vs botocore's parser."""
    import subprocess
    passed, failed = 0, []
    for name, op, operation_name, body in RESPONSE_CASES:
        expected = botocore_parse(s3_model, operation_name, body)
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
    args = parser.parse_args()

    s3_model = botocore_service_model("s3")
    calls = [(f"req{index}", op, json.dumps(params))
             for index, (_, op, _, params) in enumerate(REQUEST_CASES)]
    results = run_batch(args.duckdb, args.extension, None, calls)

    passed_req, failed_req = run_request_cases(results, s3_model)
    passed_res, failed_res = run_response_cases(args.duckdb, args.extension, s3_model)

    total = len(REQUEST_CASES) + len(RESPONSE_CASES)
    failed = failed_req + failed_res
    print(f"\nrest-xml oracle: {passed_req + passed_res}/{total} cases match botocore")
    if failed:
        print("failed: " + ", ".join(failed))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
