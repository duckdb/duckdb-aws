"""Fixed-input parity for the input-scoped trait gate: an absent member has no wire effect.

The trait gate's input half is scoped to the members a call actually passes, so an
operation whose only unimplemented traits sit on members the caller omits serializes
instead of being refused. That is sound only if omitting a member leaves NO trace on the
wire - the request built without it must be byte-identical to the one botocore builds
from the same inputs. The sweep cannot show this (its generator fills every member). This
runner checks that property on REAL models with fixed inputs that omit body, header and
nested list-element members (captured botocore requests, nothing sent, the sweep's own
canonical comparison). Which traits a given model carries changes as the implemented set
grows; the property checked here does not. The per-location gate behaviour itself (header,
querystring, body payload, list elements) is pinned on a synthetic model in
test/sql/aws_sdk_trait_gate.test.

Usage:
    python3 run_scoped_inputs_oracle.py --duckdb build/release/duckdb \
        --extension build/release/extension/aws/aws.duckdb_extension
Models resolve from the baked-in set; the oracle reads the pip-installed botocore's
bundled data (same revision as the baked models - aws_sdk_models_version() prints it).
Requires `pip install botocore`; offline, deterministic.
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from common import canonical_body, canonical_headers, canonical_url
from duckdb_runner import run_batch

# (name, service, model operation name, inputs). Every case omits optional members of a
# different location kind; the request must match botocore's byte-for-byte.
CASES = [
    # The payload member (Body) omitted: a bodyless PUT; header-located members ride along
    # (Tagging/ContentType) while every other header member is absent.
    ("s3 PutObject without Body", "s3", "PutObject",
     {"Bucket": "scoped-bucket", "Key": "dir/k1", "Tagging": "a=b", "ContentType": "text/plain"}),
    ("s3 PutObject bare", "s3", "PutObject",
     {"Bucket": "scoped-bucket", "Key": "k1"}),
    ("s3 UploadPart without Body", "s3", "UploadPart",
     {"Bucket": "scoped-bucket", "Key": "k1", "PartNumber": 2, "UploadId": "uid1"}),
    # Omission inside LIST elements: a lifecycle rule whose Filter.And carries Prefix but
    # no Tags - the (flattened) Tags member leaves no element behind. Params are written in model-file member order, which is the
    # order both serializers emit child elements in (same note as the rest-xml oracle).
    ("s3 PutBucketLifecycleConfiguration rule without tags", "s3", "PutBucketLifecycleConfiguration",
     {"Bucket": "scoped-bucket",
      "LifecycleConfiguration": {"Rules": [
          {"Expiration": {"Days": 30}, "ID": "r1",
           "Filter": {"And": {"Prefix": "logs/", "ObjectSizeGreaterThan": 128}},
           "Status": "Enabled"}]}}),
    # rest-json: an omitted blob body member (ZipFile) next to present ones.
    ("lambda UpdateFunctionCode without ZipFile", "lambda", "UpdateFunctionCode",
     {"FunctionName": "fn1", "S3Bucket": "code-bucket", "S3Key": "fn.zip"}),
]


def compare(expected, actual):
    diffs = []
    if expected["method"] != actual["method"]:
        diffs.append(f"method: botocore={expected['method']} duckdb={actual['method']}")
    url_e, url_a = canonical_url(expected["url"]), canonical_url(actual["url"])
    if url_e != url_a:
        diffs.append(f"url: botocore={url_e} duckdb={url_a}")
    headers_e = canonical_headers(expected["headers"])
    headers_a = canonical_headers(actual["headers"])
    for name in sorted(set(headers_e) | set(headers_a)):
        if headers_e.get(name) != headers_a.get(name):
            diffs.append(f"header {name}: botocore={headers_e.get(name)!r} duckdb={headers_a.get(name)!r}")
    body_e = canonical_body(expected["body"], headers_e.get("content-type"))
    body_a = canonical_body(actual["body"], headers_a.get("content-type"))
    if body_e != body_a:
        diffs.append(f"body: botocore={body_e[:400]!r} duckdb={body_a[:400]!r}")
    return diffs


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--duckdb", required=True, help="duckdb CLI of the build under test")
    parser.add_argument("--extension", required=True, help="aws.duckdb_extension loadable")
    parser.add_argument("--inject-known-bad", action="store_true", help="META-TEST SUPPORT: corrupt the ORACLE side of the first compared case, so the comparator, the report and the nonzero exit can be verified end to end (scripts/aws_sdk_call_conformance/run_meta_tests.py)")
    args = parser.parse_args()
    injected = False

    import botocore_oracle
    from botocore import xform_name

    session = botocore_oracle.make_session()
    loader = session.get_component("data_loader")

    calls = []
    for index, (_, service, operation_name, params) in enumerate(CASES):
        op = f"{service} {xform_name(operation_name).replace('_', '-')}"
        calls.append((str(index), op, json.dumps(params)))
    results = run_batch(args.duckdb, args.extension, None, calls)

    passed, failed = 0, []
    clients, models = {}, {}
    for index, (name, service, operation_name, params) in enumerate(CASES):
        if service not in clients:
            clients[service] = botocore_oracle.make_client(session, service)
            models[service] = loader.load_service_model(service, "service-2")
        result = results[str(index)]
        problem = None
        if "request" not in result:
            problem = result.get("error", "(no output)")[:400]
        else:
            try:
                expected = botocore_oracle.oracle_request(clients[service], models[service],
                                                          operation_name, params)
                if args.inject_known_bad and not injected:
                    injected = True
                    expected["url"] = expected["url"].rstrip("/") + "/meta-known-bad"
            except Exception as ex:  # noqa: BLE001
                problem = f"botocore could not build the request: {ex}"
            else:
                actual = {"method": result["request"]["method"], "url": result["request"]["url"],
                          "headers": result["request"]["headers"],
                          "body": (result["request"].get("body") or "").encode("utf-8")}
                diffs = compare(expected, actual)
                if diffs:
                    problem = "; ".join(diffs)
        if problem is None:
            passed += 1
            print(f"PASS {name}")
        else:
            failed.append(name)
            print(f"FAIL {name}: {problem}")

    print(f"\nscoped-inputs oracle: {passed}/{len(CASES)} requests match botocore")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
