#!/usr/bin/env python3
"""'baked' is a keyword of aws_sdk_models_source, never a folder name.

models_source := 'baked' must serve the BUILT-IN models even when the working directory
holds a folder literally named 'baked'; that folder is reachable as './baked', and is
then the ONLY model source for the call. This check builds a ./baked/sts model whose
operation set differs from the built-in one (GetCallerIdentity renamed to
GetCallerIdentityTwo), primes the cache with the built-in sts model, then asserts both
directions from a working directory holding that folder: the keyword resolves the
built-in operation (and not the folder's), './baked' resolves the folder's operation
(and not the built-in one).

Usage: python3 scripts/aws_sdk_call_test/baked_cache_key_test.py \
           [--duckdb build/release/duckdb] [--extension build/release/extension/aws/aws.duckdb_extension] \
           [--models <botocore data dir with sts/<ver>/service-2.json>]
Exits 0 on PASS, 1 on FAIL.
"""
import argparse
import json
import os
import pathlib
import subprocess
import sys
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument("--duckdb", default="build/release/duckdb")
parser.add_argument("--extension", default="build/release/extension/aws/aws.duckdb_extension")
parser.add_argument("--models", default=os.environ.get("AWS_SDK_CALL_MODELS_PATH", ""))
args = parser.parse_args()

duckdb = os.path.abspath(args.duckdb)
extension = os.path.abspath(args.extension)

# A source sts service-2.json: an explicit --models dir, else a minimal self-contained
# model (enough for Resolve + dry_run).
model = None
if args.models:
    source = pathlib.Path(args.models) / "sts"
    versions = sorted(p.name for p in source.iterdir()) if source.is_dir() else []
    if versions:
        model = json.loads((source / versions[-1] / "service-2.json").read_text())
if model is None:
    # A minimal self-contained 'query'-protocol sts model: enough for Resolve + dry_run.
    model = {
        "version": "2.0",
        "metadata": {
            "apiVersion": "2011-06-15",
            "endpointPrefix": "sts",
            "protocol": "query",
            "serviceId": "STS",
            "signatureVersion": "v4",
            "uid": "sts-2011-06-15",
            "xmlNamespace": "https://sts.amazonaws.com/doc/2011-06-15/",
        },
        "operations": {},
        "shapes": {},
    }

ops = model.get("operations", {})
if "GetCallerIdentity" in ops:
    renamed = ops.pop("GetCallerIdentity")
else:
    renamed = {"name": "GetCallerIdentityTwo", "http": {"method": "POST", "requestUri": "/"}}
renamed = dict(renamed)
renamed["name"] = "GetCallerIdentityTwo"
ops["GetCallerIdentityTwo"] = renamed
model["operations"] = ops


def run_sql(sql, workdir):
    run = subprocess.run([duckdb, "-unsigned", "-csv", "-c", sql], cwd=workdir,
                         capture_output=True, text=True)
    return run.returncode, run.stdout, run.stdout + run.stderr


failures = []
with tempfile.TemporaryDirectory() as workdir:
    model_dir = pathlib.Path(workdir) / "baked" / "sts" / "2011-06-15"
    model_dir.mkdir(parents=True)
    (model_dir / "service-2.json").write_text(json.dumps(model))

    prelude = f"""
LOAD '{extension}';
SET allow_persistent_secrets=false;
CREATE SECRET cache_key_secret (TYPE aws, KEY_ID 'AKIDEXAMPLE',
    SECRET 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY', REGION 'us-east-1');
-- Prime the cache with the BUILT-IN sts model.
SELECT call_status.ok FROM aws_sdk_call('sts get-caller-identity',
    options := {{dry_run: true, region: 'us-east-1'}});
"""

    # 1. The keyword serves the built-in model, folder './baked' notwithstanding.
    code, stdout, out = run_sql(prelude + """
SELECT call_status.ok FROM aws_sdk_call('sts get-caller-identity',
    options := {dry_run: true, region: 'us-east-1', models_source: 'baked'});
""", workdir)
    if code != 0 or "true" not in stdout:
        failures.append("models_source 'baked' did not resolve the built-in operation:\n" + out)

    # 2. ... and never the folder's operation.
    code, stdout, out = run_sql(prelude + """
SELECT call_status.ok FROM aws_sdk_call('sts get-caller-identity-two',
    options := {dry_run: true, region: 'us-east-1', models_source: 'baked'});
""", workdir)
    if code == 0 or "unknown operation" not in out:
        failures.append("models_source 'baked' leaked the './baked' folder's operation:\n" + out)

    # 3. './baked' loads the folder's model, built-in cache entry notwithstanding.
    code, stdout, out = run_sql(prelude + """
SELECT call_status.ok FROM aws_sdk_call('sts get-caller-identity-two',
    options := {dry_run: true, region: 'us-east-1', models_source: './baked'});
""", workdir)
    if code != 0 or "true" not in stdout:
        failures.append("models_source './baked' did not load the folder's model:\n" + out)

    # 4. ... and is that call's ONLY source: the built-in operation is gone there.
    code, stdout, out = run_sql(prelude + """
SELECT call_status.ok FROM aws_sdk_call('sts get-caller-identity',
    options := {dry_run: true, region: 'us-east-1', models_source: './baked'});
""", workdir)
    if code == 0 or "unknown operation" not in out:
        failures.append("models_source './baked' fell back to the built-in operation:\n" + out)

if failures:
    for failure in failures:
        print("FAIL:", failure)
    sys.exit(1)
print("PASS: 'baked' is a keyword, './baked' a folder, and each is its call's only source")
sys.exit(0)
