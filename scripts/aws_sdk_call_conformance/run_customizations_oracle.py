"""Fixed-input parity for the botocore-parity customizations (the overlay
scripts/aws_customizations.json; rule interpreters in src/aws_sdk_customizations.cpp).

botocore keeps client behavior OUTSIDE the service models (handlers.py BUILTIN_HANDLERS).
The all-services sweep drives a real botocore client, so those handlers DO fire there -
but only for generated inputs, which never trigger them: omission-triggered handlers see
every member filled, content-triggered handlers see only 'x1', the canonicalizers strip
or re-parse some effects away, and the sweep parses no responses at all
(docs/aws_sdk_call_customizations.md, "what the harness structurally cannot see").

This runner closes those holes with fixed inputs that make each live handler fire:

- REQUEST cases: an SSE-C key without its MD5, a CopySource with reserved characters and
  a ?versionId= suffix, a '/hostedzone/'-prefixed route53 id, glacier calls without
  accountId, an omitted idempotency token (uuid.uuid4 pinned on the oracle to dry_run's
  fixed token), DeleteObjects keys with raw CR/LF (RAW body bytes compared - the XML
  canonicalizer would hide the escaping), ListObjectsV2 without EncodingType, a
  DNS-compatible bucket on GetBucketLocation (path-style forced), a machinelearning
  Predict host switch, and the Lambda recursion-detection header (env set for both
  sides). Captured botocore requests, nothing sent, the sweep's canonical comparison.
- RESPONSE cases: fixture responses fed to a real botocore client (the before-send hook
  answers with the fixture, so after-call handlers run exactly as in production), then the
  handler-affected fields are compared against aws_sdk_parse_response: IAM policy
  documents (top-level and inside RoleDetailList), cloudformation TemplateBody (JSON and
  YAML), ec2 console output, S3 listing keys under EncodingType=url (botocore's
  unquote_plus: '%XX' decoded AND '+' is a space - S3's url encoding is the form
  encoding), GetBucketLocation, and sso-oidc's OAuth2 error mapping.

Usage:
    python3 run_customizations_oracle.py --duckdb build/release/duckdb \
        --extension build/release/extension/aws/aws.duckdb_extension
Models resolve from the baked-in set; the oracle reads the pip-installed botocore's
bundled data. Requires `pip install botocore`; offline, deterministic.
"""

import argparse
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from common import canonical_body, canonical_headers, canonical_url
from duckdb_runner import (ANSI_ESCAPE, BATCH_COMPLETE, MARKER, _sql_quote, httpfs_path,
                           run_batch, run_checked_cli)

FIXED_UUID = "00000000-0000-4000-8000-000000000000"  # dry_run's idempotency token

# (name, service, operation, inputs, raw_body). raw_body compares body BYTES instead of
# the canonical (parsed) form - needed where the customization's effect IS the bytes.
REQUEST_CASES = [
    ("s3 PutObject sse-c key without md5", "s3", "PutObject",
     {"Bucket": "custom-bucket", "Key": "k1", "SSECustomerAlgorithm": "AES256",
      "SSECustomerKey": "0123456789abcdef0123456789abcdef"}, False),
    ("s3 CopyObject copy-source quoting + copy-source sse-c", "s3", "CopyObject",
     {"Bucket": "custom-bucket", "Key": "dst k", "CopySource": "srcbucket/some key+here?versionId=abc.123",
      "CopySourceSSECustomerAlgorithm": "AES256",
      "CopySourceSSECustomerKey": "0123456789abcdef0123456789abcdef"}, False),
    ("route53 GetHostedZone prefixed id", "route53", "GetHostedZone",
     {"Id": "/hostedzone/Z0123456789ABC"}, False),
    ("route53 ListResourceRecordSets prefixed HostedZoneId", "route53", "ListResourceRecordSets",
     {"HostedZoneId": "/hostedzone/Z0123456789ABC"}, False),
    ("glacier ListVaults without accountId", "glacier", "ListVaults", {}, False),
    ("glacier UploadArchive without accountId (tree hash over the body)", "glacier", "UploadArchive",
     {"vaultName": "v1", "body": "YXJjaGl2ZS1ieXRlcw=="}, False),
    ("ec2 RunInstances omitted idempotency token", "ec2", "RunInstances",
     {"MaxCount": 1, "MinCount": 1}, False),
    ("s3 DeleteObjects keys with raw CR/LF (byte-compared body)", "s3", "DeleteObjects",
     {"Bucket": "custom-bucket",
      "Delete": {"Objects": [{"Key": "line1\nline2\rline3"}], "Quiet": True}}, True),
    ("s3 ListObjectsV2 without EncodingType", "s3", "ListObjectsV2",
     {"Bucket": "custom-bucket"}, False),
    ("s3 GetBucketLocation stays path-style", "s3", "GetBucketLocation",
     {"Bucket": "custom-bucket"}, False),
    ("machinelearning Predict host switch", "machinelearning", "Predict",
     {"MLModelId": "ml-1", "Record": {"f1": "1"},
      "PredictEndpoint": "https://realtime.machinelearning.us-east-1.amazonaws.com"}, False),
]

# One case runs in a Lambda-shaped environment on BOTH sides: the X-Amzn-Trace-Id header
# must appear, quoted the way botocore quotes it.
RECURSION_CASE = ("sts GetCallerIdentity inside Lambda", "sts", "GetCallerIdentity", {}, False)
RECURSION_ENV = {
    "AWS_LAMBDA_FUNCTION_NAME": "fn1",
    "_X_AMZN_TRACE_ID": "Root=1-5759e988-bd862e3fe1be46a9;Parent=53995c3f42cd8ad8;Sampled=1",
}

# (name, service, operation, inputs, fixture status/headers/body, [path to the
# handler-affected field], expected-equal | ('divergence', expected_duckdb_value)).
RESPONSE_CASES = [
    ("iam GetRole policy document decodes", "iam", "GetRole", {"RoleName": "r"},
     200, {}, """<GetRoleResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><GetRoleResult><Role>
<Path>/</Path><RoleName>r</RoleName><RoleId>ARO123</RoleId>
<Arn>arn:aws:iam::123456789012:role/r</Arn><CreateDate>2020-01-01T00:00:00Z</CreateDate>
<AssumeRolePolicyDocument>%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%7D%5D%7D</AssumeRolePolicyDocument>
</Role></GetRoleResult><ResponseMetadata><RequestId>x</RequestId></ResponseMetadata></GetRoleResponse>""",
     ["Role", "AssumeRolePolicyDocument"]),
    ("iam GetAccountAuthorizationDetails policies decode inside lists", "iam",
     "GetAccountAuthorizationDetails", {},
     200, {}, """<GetAccountAuthorizationDetailsResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
<GetAccountAuthorizationDetailsResult><RoleDetailList><member>
<RoleName>r</RoleName><RoleId>ARO1</RoleId><Arn>arn:aws:iam::123456789012:role/r</Arn><Path>/</Path>
<AssumeRolePolicyDocument>%7B%22Version%22%3A%222012-10-17%22%7D</AssumeRolePolicyDocument>
</member></RoleDetailList><IsTruncated>false</IsTruncated></GetAccountAuthorizationDetailsResult>
</GetAccountAuthorizationDetailsResponse>""",
     ["RoleDetailList", 0, "AssumeRolePolicyDocument"]),
    ("cloudformation GetTemplate JSON body parses", "cloudformation", "GetTemplate",
     {"StackName": "s"},
     200, {}, """<GetTemplateResponse><GetTemplateResult>
<TemplateBody>{"Resources": {"B": {"Type": "AWS::S3::Bucket"}}}</TemplateBody>
</GetTemplateResult></GetTemplateResponse>""",
     ["TemplateBody"]),
    ("cloudformation GetTemplate YAML body stays a string", "cloudformation", "GetTemplate",
     {"StackName": "s"},
     200, {}, """<GetTemplateResponse><GetTemplateResult>
<TemplateBody>Resources: {B: {Type: Yaml}}</TemplateBody>
</GetTemplateResult></GetTemplateResponse>""",
     ["TemplateBody"]),
    ("ec2 GetConsoleOutput base64 output decodes", "ec2", "GetConsoleOutput",
     {"InstanceId": "i-1"},
     200, {}, """<GetConsoleOutputResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">
<instanceId>i-1</instanceId><output>aGVsbG8gY29uc29sZQo=</output></GetConsoleOutputResponse>""",
     ["Output"]),
    ("s3 ListObjectsV2 auto-encoded keys decode (unquote_plus)", "s3", "ListObjectsV2",
     {"Bucket": "custom-bucket"},
     200, {}, """<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>custom-bucket</Name>
<EncodingType>url</EncodingType><KeyCount>2</KeyCount><Prefix>pre%20fix</Prefix>
<Contents><Key>sp%20ace%2Bplus.parquet</Key><Size>1</Size></Contents>
<Contents><Key>literal+plus.parquet</Key><Size>2</Size></Contents>
<CommonPrefixes><Prefix>dir%20a/</Prefix></CommonPrefixes></ListBucketResult>""",
     ["Contents", 0, "Key"]),
    ("s3 ListObjectsV2 '+' decodes to a space (form encoding)", "s3", "ListObjectsV2",
     {"Bucket": "custom-bucket"},
     200, {}, """<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>custom-bucket</Name>
<EncodingType>url</EncodingType><KeyCount>1</KeyCount>
<Contents><Key>literal+plus.parquet</Key><Size>2</Size></Contents></ListBucketResult>""",
     ["Contents", 0, "Key"]),
    ("s3 ListObjectVersions auto-encoded keys decode", "s3", "ListObjectVersions",
     {"Bucket": "custom-bucket"},
     200, {}, """<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>custom-bucket</Name>
<EncodingType>url</EncodingType>
<Version><Key>v%201</Key><VersionId>x</VersionId></Version></ListVersionsResult>""",
     ["Versions", 0, "Key"]),
    ("s3 GetBucketLocation payload root", "s3", "GetBucketLocation",
     {"Bucket": "custom-bucket"},
     200, {}, """<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">eu-west-1</LocationConstraint>""",
     ["LocationConstraint"]),
]


def dig(node, path):
    for part in path:
        if node is None:
            return None
        node = node[part] if isinstance(part, int) else node.get(part)
    return node


def oracle_parsed(client, operation_name, params, status, headers, body):
    """The parsed dict botocore hands its user for a fixture response: the before-send
    hook answers with the fixture, so before-parse and after-call handlers all run.
    AWSResponse wants the transport's raw stream (its .content joins raw.stream()), so the
    fixture body rides a non-preloaded urllib3 response like the real http session's."""
    import io

    import urllib3
    from botocore import xform_name
    from botocore.awsrequest import AWSResponse

    captured = {}

    def _answer(request, **kwargs):
        captured["request"] = request
        data = body.encode("utf-8")
        raw = urllib3.HTTPResponse(body=io.BytesIO(data), status=status, headers=dict(headers),
                                   preload_content=False)
        return AWSResponse(request.url, status, dict(headers), raw)

    handler_id = f"customizations-{operation_name}"
    client.meta.events.register("before-send.*", _answer, unique_id=handler_id)
    try:
        parsed = getattr(client, xform_name(operation_name))(**params)
    finally:
        client.meta.events.unregister("before-send.*", unique_id=handler_id)
    return parsed, captured.get("request")


def parse_batch(duckdb_cli, extension_path, calls):
    """calls: list of (key, 'service kebab-op', status, headers_json, body).
    Returns {key: parsed-JSON-or-{'error': text}} from aws_sdk_parse_response."""
    lines = [
        ".bail on",
        ".mode list",
        ".headers off",
        f"LOAD {_sql_quote(extension_path)};",
        f"LOAD {_sql_quote(httpfs_path(extension_path))};",
        "SET autoinstall_known_extensions=false; SET autoload_known_extensions=false;",
        ".bail off",
    ]
    for key, op, status, headers_json, body in calls:
        lines.append(f".print {MARKER}{key}")
        lines.append(
            f"SELECT aws_sdk_parse_response({_sql_quote(op)}, {status}, {_sql_quote(headers_json)}, "
            f"{_sql_quote(body)}, false);")
    stdout = run_checked_cli(duckdb_cli, lines, MARKER, "customizations batch")
    results, current_key, buffer = {}, None, []

    def flush():
        if current_key is None:
            return
        entry = None
        for line in buffer:
            line = ANSI_ESCAPE.sub("", line).strip()
            if line.startswith("{"):
                try:
                    entry = json.loads(line)
                    break
                except ValueError:
                    continue
        results[current_key] = entry if entry is not None else {"error": "\n".join(buffer).strip()}

    for line in stdout.splitlines():
        if line.startswith(MARKER):
            flush()
            current_key = line[len(MARKER):].strip()
            if current_key == BATCH_COMPLETE:
                current_key = None
            buffer = []
        else:
            buffer.append(line)
    flush()
    return results


INJECT_KNOWN_BAD = False
_META_INJECTED = [False]


def compare_request(expected, actual, raw_body):
    if INJECT_KNOWN_BAD and not _META_INJECTED[0]:
        _META_INJECTED[0] = True
        expected = dict(expected)
        expected["url"] = (expected.get("url") or "").rstrip("/") + "/meta-known-bad"
    diffs = []
    if expected["method"] != actual["method"]:
        diffs.append(f"method: botocore={expected['method']} duckdb={actual['method']}")
    url_e, url_a = canonical_url(expected["url"]), canonical_url(actual["url"])
    if url_e != url_a:
        diffs.append(f"url: botocore={url_e} duckdb={url_a}")
    headers_e, headers_a = canonical_headers(expected["headers"]), canonical_headers(actual["headers"])
    for name in sorted(set(headers_e) | set(headers_a)):
        if headers_e.get(name) != headers_a.get(name):
            diffs.append(f"header {name}: botocore={headers_e.get(name)!r} duckdb={headers_a.get(name)!r}")
    if raw_body:
        body_e = expected["body"] if isinstance(expected["body"], bytes) else (expected["body"] or "").encode()
        if body_e != actual["body"]:
            diffs.append(f"raw body: botocore={body_e[:300]!r} duckdb={actual['body'][:300]!r}")
    else:
        body_e = canonical_body(expected["body"], headers_e.get("content-type"))
        body_a = canonical_body(actual["body"], headers_a.get("content-type"))
        if body_e != body_a:
            diffs.append(f"body: botocore={body_e[:300]!r} duckdb={body_a[:300]!r}")
    return diffs


def run_request_cases(args, session, loader, cases, env_extra=None):
    import botocore_oracle
    from botocore import xform_name

    if env_extra:
        saved = {k: os.environ.get(k) for k in env_extra}
        os.environ.update(env_extra)
    try:
        calls = [(str(i), f"{service} {xform_name(op).replace('_', '-')}", json.dumps(params))
                 for i, (_, service, op, params, _) in enumerate(cases)]
        results = run_batch(args.duckdb, args.extension, None, calls)

        passed, failed = 0, []
        clients, models = {}, {}
        for i, (name, service, op, params, raw_body) in enumerate(cases):
            if service not in clients:
                clients[service] = botocore_oracle.make_client(session, service)
                models[service] = loader.load_service_model(service, "service-2")
            result = results[str(i)]
            problem = None
            if "request" not in result:
                problem = result.get("error", "(no output)")[:400]
            else:
                try:
                    expected = botocore_oracle.oracle_request(clients[service], models[service], op, params)
                except Exception as ex:  # noqa: BLE001
                    problem = f"botocore could not build the request: {ex}"
                else:
                    actual = {"method": result["request"]["method"], "url": result["request"]["url"],
                              "headers": result["request"]["headers"],
                              "body": (result["request"].get("body") or "").encode("utf-8")}
                    diffs = compare_request(expected, actual, raw_body)
                    if diffs:
                        problem = "; ".join(diffs)
            if problem is None:
                passed += 1
                print(f"PASS {name}")
            else:
                failed.append(name)
                print(f"FAIL {name}: {problem}")
        return passed, failed
    finally:
        if env_extra:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--duckdb", required=True, help="duckdb CLI of the build under test")
    parser.add_argument("--extension", required=True, help="aws.duckdb_extension loadable")
    parser.add_argument("--inject-known-bad", action="store_true", help="META-TEST SUPPORT: corrupt the ORACLE side of the first compared case, so the comparator, the report and the nonzero exit can be verified end to end (scripts/aws_sdk_call_conformance/run_meta_tests.py)")
    args = parser.parse_args()
    global INJECT_KNOWN_BAD
    INJECT_KNOWN_BAD = args.inject_known_bad

    import botocore.handlers
    import botocore_oracle
    from botocore import xform_name

    # The idempotency case omits its ClientToken on both sides: dry_run injects a fixed
    # token, so the oracle's uuid4 is pinned to the same value for byte parity.
    botocore.handlers.uuid.uuid4 = lambda: FIXED_UUID

    session = botocore_oracle.make_session()
    loader = session.get_component("data_loader")

    passed, failed = run_request_cases(args, session, loader, REQUEST_CASES)
    extra_passed, extra_failed = run_request_cases(args, session, loader, [RECURSION_CASE],
                                                   env_extra=RECURSION_ENV)
    passed += extra_passed
    failed += extra_failed

    # --- response cases ---
    calls = []
    for i, (name, service, op, params, status, headers, body, path) in enumerate(RESPONSE_CASES):
        calls.append((str(i), f"{service} {xform_name(op).replace('_', '-')}", status,
                      json.dumps(headers), body))
    parse_results = parse_batch(args.duckdb, args.extension, calls)

    clients = {}
    for i, (name, service, op, params, status, headers, body, path) in enumerate(RESPONSE_CASES):
        if service not in clients:
            clients[service] = botocore_oracle.make_client(session, service)
        problem = None
        try:
            parsed, _ = oracle_parsed(clients[service], op, params, status, headers, body)
        except Exception as ex:  # noqa: BLE001
            problem = f"botocore could not parse the fixture: {ex}"
            parsed = None
        ours = parse_results.get(str(i)) or {}
        if problem is None and "output" not in ours:
            problem = f"duckdb did not parse the fixture: {str(ours)[:300]}"
        if problem is None:
            expected_field = dig(parsed, path)
            actual_field = dig(ours["output"], path)
            if expected_field != actual_field:
                problem = f"{'.'.join(map(str, path))}: botocore={expected_field!r} duckdb={actual_field!r}"
        if problem is None:
            passed += 1
            print(f"PASS {name}")
        else:
            failed.append(name)
            print(f"FAIL {name}: {problem}")

    # sso-oidc OAuth2 errors: botocore surfaces error_description as the error Message.
    error_body = '{"error":"invalid_grant","error_description":"token expired"}'
    problem = None
    try:
        oracle_parsed(clients.setdefault("sso-oidc", botocore_oracle.make_client(session, "sso-oidc")),
                      "CreateToken", {"clientId": "c", "clientSecret": "s", "grantType": "g"},
                      400, {}, error_body)
        problem = "botocore unexpectedly succeeded on the 400 fixture"
    except Exception as ex:  # noqa: BLE001
        expected_message = getattr(ex, "response", {}).get("Error", {}).get("Message", "")
        ours = parse_batch(args.duckdb, args.extension,
                           [("e", "sso-oidc create-token", 400, "{}", error_body)])["e"]
        if ours.get("error_message") != expected_message:
            problem = f"error_message: botocore={expected_message!r} duckdb={ours.get('error_message')!r}"
    if problem is None:
        passed += 1
        print("PASS sso-oidc OAuth2 error_description becomes the message")
    else:
        failed.append("sso-oidc oauth2 errors")
        print(f"FAIL sso-oidc OAuth2 error mapping: {problem}")

    total = len(REQUEST_CASES) + 1 + len(RESPONSE_CASES) + 1
    print(f"\ncustomizations oracle: {passed}/{total} cases match botocore")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
