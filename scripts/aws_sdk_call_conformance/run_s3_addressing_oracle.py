#!/usr/bin/env python3
"""S3 addressing parity against botocore: the matrix of bucket shapes x regions x
addressing options, URL-compared at runtime (ported from the addressing cases of
botocore's own S3 test suites: us-east-1, dots in bucket names, path vs virtual host,
accelerate, dualstack, keys with slashes/spaces/unicode).

botocore builds each request with fake credentials and a stubbed send (nothing leaves the
process); the interpreter builds the same request under dry_run. The full URL - scheme,
host, path, query - must match byte for byte.

One deliberate setting: botocore runs with s3.us_east_1_regional_endpoint = 'regional',
because the interpreter follows the aws-sdk-cpp client it replaced (regional default,
AWS_S3_US_EAST_1_REGIONAL_ENDPOINT honored), not botocore's legacy global default.

    python3 scripts/aws_sdk_call_conformance/run_s3_addressing_oracle.py
Exits nonzero on any URL mismatch.
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "aws_sdk_call_test"))

from adv_lib import ACCESS_KEY, SECRET_KEY, Suite, default_paths, parse_rows, require_paths, run_duckdb_batch, sql_quote  # noqa: E402

CASES = [
    # name, operation, inputs, region, options
    ("plain-get", "get-object", {"Bucket": "mybucket", "Key": "mykey"}, "eu-central-1", {}),
    ("us-east-1-get", "get-object", {"Bucket": "mybucket", "Key": "mykey"}, "us-east-1", {}),
    ("us-east-1-list-buckets", "list-buckets", {}, "us-east-1", {}),
    ("dots-bucket", "get-object", {"Bucket": "my.bucket.with.dots", "Key": "k"},
     "eu-central-1", {}),
    ("path-style", "get-object", {"Bucket": "mybucket", "Key": "mykey"}, "eu-central-1",
     {"force_path_style": True}),
    ("path-style-dots", "get-object", {"Bucket": "my.bucket.with.dots", "Key": "k"},
     "us-east-1", {"force_path_style": True}),
    ("accelerate", "get-object", {"Bucket": "mybucket", "Key": "k"}, "eu-central-1",
     {"accelerate": True}),
    ("dualstack", "get-object", {"Bucket": "mybucket", "Key": "k"}, "eu-central-1",
     {"dualstack": True}),
    ("fips", "get-object", {"Bucket": "mybucket", "Key": "k"}, "us-east-1", {"fips": True}),
    ("key-with-slashes", "get-object", {"Bucket": "mybucket", "Key": "a//b/c"},
     "eu-central-1", {}),
    ("key-with-space-plus", "get-object", {"Bucket": "mybucket", "Key": "sp ace+plus"},
     "eu-central-1", {}),
    ("key-unicode", "get-object", {"Bucket": "mybucket", "Key": "✓/é.txt"},
     "eu-central-1", {}),
    ("key-dot-segments", "get-object", {"Bucket": "mybucket", "Key": "a/../b/./c"},
     "eu-central-1", {}),
    ("list-prefix-delimiter", "list-objects-v2",
     {"Bucket": "mybucket", "Prefix": "pre fix/", "Delimiter": "/"}, "eu-central-1", {}),
]


def botocore_url(operation, inputs, region, options):
    import botocore.session
    from botocore.config import Config
    from botocore.awsrequest import AWSResponse

    s3_config = {"us_east_1_regional_endpoint": "regional"}
    if options.get("force_path_style"):
        s3_config["addressing_style"] = "path"
    if options.get("accelerate"):
        s3_config["use_accelerate_endpoint"] = True
    config = Config(
        s3=s3_config,
        use_dualstack_endpoint=options.get("dualstack", False),
        use_fips_endpoint=options.get("fips", False),
        retries={"max_attempts": 1},
    )
    session = botocore.session.get_session()
    client = session.create_client(
        "s3", region_name=region, aws_access_key_id=ACCESS_KEY,
        aws_secret_access_key=SECRET_KEY, config=config)
    captured = {}

    def grab(request, **kwargs):
        captured["url"] = request.url
        return AWSResponse(request.url, 501, {}, b"")

    client.meta.events.register("before-send.s3.*", grab)
    method = getattr(client, operation.replace("-", "_"))
    try:
        method(**inputs)
    except Exception:
        pass  # the stubbed 501 raises after send; the URL is already captured
    return captured.get("url")


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--inject-known-bad", action="store_true",
                        help="META-TEST SUPPORT: corrupt the ORACLE side of the first "
                             "compared case, so the comparator and the nonzero exit can be "
                             "verified end to end (run_meta_tests.py)")
    args = parser.parse_args()
    duckdb_cli, extension, httpfs = default_paths()
    if not require_paths((duckdb_cli, extension, httpfs)):
        return 2
    suite = Suite()

    batch = []
    for name, operation, inputs, region, options in CASES:
        option_parts = [f"region: {sql_quote(region)}", "dry_run: true"]
        for key, value in options.items():
            option_parts.append(f"{key}: {'true' if value else 'false'}")
        sql = (f"SELECT to_json(t)::VARCHAR FROM (SELECT aws_sdk_call('s3 {operation}', inputs := "
               f"{sql_quote(json.dumps(inputs))}, options := {{{', '.join(option_parts)}}})::JSON AS v) t")
        batch.append((name, sql))
    outputs = run_duckdb_batch(duckdb_cli, extension, httpfs, batch)

    def canonical_url(url):
        """scheme://host/path?sorted-query: parameter order and a bare authority's
        missing '/' are representation (common.py's rule), everything else is the wire."""
        import urllib.parse
        if not url:
            return url
        parts = urllib.parse.urlsplit(url)
        query = "&".join(sorted(parts.query.split("&"))) if parts.query else ""
        return f"{parts.scheme}://{parts.netloc}{parts.path or '/'}" + (f"?{query}" if query else "")

    injected = False
    for name, operation, inputs, region, options in CASES:
        expected = canonical_url(botocore_url(operation, inputs, region, options))
        if args.inject_known_bad and not injected and expected:
            injected = True
            expected += "?meta-known-bad"  # META-injected wrong oracle URL
        rows = parse_rows(outputs.get(name, []))
        request = ((rows[0].get("v") or {}).get("call_request") or {}) if rows else {}
        got = canonical_url(request.get("url"))
        if not expected:
            # The oracle must PRODUCE before it can compare: if botocore's before-send
            # capture never fired (event-name drift in a future botocore bump, a client
            # raising before send), None == None would otherwise pass every case.
            suite.check(name, False, "oracle broken: botocore's before-send capture produced no URL")
            continue
        suite.check(name, got == expected,
                    f"botocore={expected} duckdb={got or '; '.join(outputs.get(name, []))[:200]}")
    return suite.finish()


if __name__ == "__main__":
    sys.exit(main())
