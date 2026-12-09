#!/usr/bin/env python3
"""The model-cache key must not conflate the built-in (baked) models with a directory
literally named 'baked'.

The cache used to key built-in models as 'baked:<service>' - the same key a
models_path of 'baked' produces - so once the built-in model of a service was cached,
`options.models_path := 'baked'` silently served the built-in model instead of the
directory's. This check builds a ./baked/sts model whose operation set differs from the
built-in one (GetCallerIdentity renamed to GetCallerIdentityTwo), primes the cache with
the built-in sts model, then resolves the renamed operation through models_path 'baked'
from a working directory holding that folder. On the collision, resolution fails with
"unknown operation"; fixed, the directory's model is loaded.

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

# A source sts service-2.json: an explicit --models dir, else extract it from the baked
# model via aws_sdk_reference? Simplest reliable source: the test fixture service under
# test/data is not sts, so require a botocore data dir when none is baked out. We build a
# minimal model instead when no source is given.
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

with tempfile.TemporaryDirectory() as workdir:
    model_dir = pathlib.Path(workdir) / "baked" / "sts" / "2011-06-15"
    model_dir.mkdir(parents=True)
    (model_dir / "service-2.json").write_text(json.dumps(model))

    sql = f"""
LOAD '{extension}';
SET allow_persistent_secrets=false;
CREATE SECRET cache_key_secret (TYPE aws, KEY_ID 'AKIDEXAMPLE',
    SECRET 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY', REGION 'us-east-1');
-- Prime the cache with the BUILT-IN sts model.
SELECT call_status.ok FROM aws_sdk_call('sts get-caller-identity',
    options := {{dry_run: true, region: 'us-east-1'}});
-- The directory literally named 'baked' must now be loaded, not the cached built-in.
SELECT call_status.ok FROM aws_sdk_call('sts get-caller-identity-two',
    options := {{dry_run: true, region: 'us-east-1', models_path: 'baked'}});
"""
    run = subprocess.run([duckdb, "-unsigned", "-csv", "-c", sql], cwd=workdir,
                         capture_output=True, text=True)
    out = run.stdout + run.stderr
    if run.returncode == 0 and "unknown operation" not in out and "true" in run.stdout:
        print("PASS: models_path 'baked' loaded the directory's model")
        sys.exit(0)
    print("FAIL: models_path 'baked' did not load the directory's model (cache key collision?)")
    print(out)
    sys.exit(1)
