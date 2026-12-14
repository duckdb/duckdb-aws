"""operationContextParams parity: the endpoint each call resolves vs botocore's.

operationContextParams bind endpoint-ruleset parameters through JMESPath expressions over
the API parameters (botocore: jmespath.search in regions.py). Only dynamodb models them
today (ResourceArn / ResourceArnList), and they matter when a table is named by ARN: the
ruleset then routes to the owning account's endpoint (<account>.ddb.<region>...). The
generated sweep inputs use plain table names, which resolve the regional endpoint either
way, so this runner feeds ARN-bearing inputs whose shapes DISCRIMINATE the JMESPath
semantics: keys() order, projections dropping nulls, multiselect + flatten, a missing
member, several ARNs where the first decides.

DuckDB resolves through aws_sdk_call dry_run; botocore through the client's own endpoint
resolution (_resolve_endpoint_ruleset, nothing sent). The URLs must be identical.

Usage:
    python3 run_operation_context_params_parity.py --duckdb build/release/duckdb \
        --extension build/release/extension/aws/aws.duckdb_extension
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile

for name in list(os.environ):
    if name.startswith("AWS_"):
        del os.environ[name]
os.environ["AWS_CONFIG_FILE"] = os.devnull
os.environ["AWS_SHARED_CREDENTIALS_FILE"] = os.devnull

import botocore.session  # noqa: E402

ARN_A = "arn:aws:dynamodb:us-east-1:111111111111:table/a"
ARN_B = "arn:aws:dynamodb:us-east-1:222222222222:table/b"
KEY = {"pk": {"S": "x"}}
ITEM = {"pk": {"S": "x"}}

# (label, botocore method, aws_sdk_call op, params - the same JSON both sides take)
CASES = [
    ("batch-get-item keys(): one ARN", "batch_get_item", "dynamodb batch-get-item",
     {"RequestItems": {ARN_A: {"Keys": [KEY]}}}),
    ("batch-get-item keys(): ARN after a plain name (order of keys)", "batch_get_item",
     "dynamodb batch-get-item",
     {"RequestItems": {"plain": {"Keys": [KEY]}, ARN_B: {"Keys": [KEY]}}}),
    ("batch-write-item keys(): two ARNs, first decides", "batch_write_item", "dynamodb batch-write-item",
     {"RequestItems": {ARN_B: [{"PutRequest": {"Item": ITEM}}], ARN_A: [{"PutRequest": {"Item": ITEM}}]}}),
    ("transact-get-items [*].Get.TableName", "transact_get_items", "dynamodb transact-get-items",
     {"TransactItems": [{"Get": {"TableName": ARN_A, "Key": KEY}}]}),
    ("transact-write-items multiselect + flatten, nulls dropped", "transact_write_items",
     "dynamodb transact-write-items",
     {"TransactItems": [{"Delete": {"TableName": ARN_B, "Key": KEY}},
                        {"Put": {"TableName": ARN_A, "Item": ITEM}}]}),
    ("transact-write-items: plain name first, ARN second", "transact_write_items",
     "dynamodb transact-write-items",
     {"TransactItems": [{"Put": {"TableName": "plain", "Item": ITEM}},
                        {"Update": {"TableName": ARN_B, "Key": KEY, "UpdateExpression": "SET v = :v",
                                    "ExpressionAttributeValues": {":v": {"S": "1"}}}}]}),
    ("import-table TableCreationParameters.TableName", "import_table", "dynamodb import-table",
     {"S3BucketSource": {"S3Bucket": "bucket"}, "InputFormat": "CSV",
      "TableCreationParameters": {"TableName": ARN_A,
                                  "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
                                  "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
                                  "BillingMode": "PAY_PER_REQUEST"}}),
    ("batch-get-item: plain names only (regional)", "batch_get_item", "dynamodb batch-get-item",
     {"RequestItems": {"t1": {"Keys": [KEY]}}}),
]


def sql_literal(value):
    return "'" + json.dumps(value).replace("'", "''") + "'"


def duckdb_urls(duckdb, extension):
    lines = [f"LOAD '{extension}';", "SET allow_persistent_secrets = false;",
             "CREATE SECRET s (TYPE aws, KEY_ID 'AKIDEXAMPLE', SECRET 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY');"]
    for _, _, op, params in CASES:
        # --cli-input-json form: the same JSON botocore takes, key order included.
        lines.append(f"SELECT call_request.url FROM aws_sdk_call('{op}', inputs := {sql_literal(params)}, "
                     "options := {dry_run: true, region: 'us-east-1'});")
    with tempfile.NamedTemporaryFile("w", suffix=".sql", delete=False) as handle:
        handle.write("\n".join(lines) + "\n")
        path = handle.name
    try:
        proc = subprocess.run([duckdb, "-unsigned", "-no-agent", "-noheader", "-list", "-no-stdin",
                               "-init", os.devnull, "-f", path], capture_output=True, text=True, timeout=120)
    finally:
        os.unlink(path)
    urls = [line for line in proc.stdout.splitlines() if line.startswith("http")]
    if proc.returncode != 0 or len(urls) != len(CASES):
        sys.exit(f"duckdb failed:\n{proc.stdout}\n{proc.stderr}")
    return urls


def botocore_url(client, method, params):
    operation_name = client._PY_TO_OP_NAME[method]
    operation_model = client.meta.service_model.operation_model(operation_name)
    endpoint_url, _, _ = client._resolve_endpoint_ruleset(operation_model, params, {})
    return endpoint_url


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--duckdb", default="build/release/duckdb")
    parser.add_argument("--extension", default="build/release/extension/aws/aws.duckdb_extension")
    args = parser.parse_args()
    client = botocore.session.get_session().create_client(
        "dynamodb", region_name="us-east-1", aws_access_key_id="AKIDEXAMPLE",
        aws_secret_access_key="wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY")
    failures = 0
    for (label, method, _, params), ours in zip(CASES, duckdb_urls(args.duckdb, args.extension)):
        theirs = botocore_url(client, method, params)
        if ours.rstrip("/") == theirs.rstrip("/"):
            print(f"ok   {label}: {ours}")
        else:
            print(f"FAIL {label}\n  duckdb:   {ours}\n  botocore: {theirs}")
            failures += 1
    if failures:
        sys.exit(f"operationContextParams parity: {failures} of {len(CASES)} differ")
    print(f"operationContextParams parity: {len(CASES)}/{len(CASES)} endpoints identical to botocore")


if __name__ == "__main__":
    main()
