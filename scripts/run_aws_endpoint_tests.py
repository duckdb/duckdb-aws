#!/usr/bin/env python3
"""Test configured endpoint precedence with temporary AWS files and dummy credentials."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ENDPOINT = "https://default.example.com/"
SERVICE_ENDPOINT = "https://service.example.com:9443/gateway/"
GLOBAL_ENDPOINT = "http://global.example.com:9000/"
LOCAL_ENDPOINT = "http://localhost:9000/gateway/"
FALLBACK_ENDPOINT = "s3.amazonaws.com"


def run_test(unittest, test, env, directory):
    # A missing extension or require-env can otherwise be reported as success.
    # Ask the runner to fail on skipped tests and check that exactly one test ran and passed.
    try:
        result = subprocess.run(
            [str(unittest), test, "--fail-require-skip"],
            cwd=ROOT,
            env=env,
            timeout=60,
            capture_output=True,
            text=True,
        )
    except subprocess.TimeoutExpired:
        print(f"Timed out: {test}")
        return False
    output = result.stdout + result.stderr
    summary = re.search(r"ran tests: (\d+) passed(?:, (\d+) failed)?, (\d+) skipped", output)
    passed = (
        result.returncode == 0
        and summary is not None
        and summary.group(1) == "1"
        and (summary.group(2) or "0") == "0"
        and summary.group(3) == "0"
    )
    if not passed:
        print(output)
    return passed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--unittest", type=Path, default=ROOT / "build/release/test/unittest")
    args = parser.parse_args()
    unittest = args.unittest.resolve()
    if not unittest.is_file():
        parser.error(f"test binary not found: {unittest}")

    # Remove all inherited AWS settings, including credential process/container/STS
    # configuration. These tests inspect secrets without making S3 requests.
    env = {key: value for key, value in os.environ.items() if not key.startswith("AWS_")}
    failures = []
    with tempfile.TemporaryDirectory(prefix="duckdb-aws-endpoints-") as directory:
        directory = Path(directory)
        config = directory / "config"
        credentials = directory / "credentials"
        profiles = ["default", "service", "global", "empty", "ignored", "missing-services", "local"]
        credentials.write_text(
            "\n".join(
                f"[{profile}]\naws_access_key_id=endpoint-test-id\naws_secret_access_key=endpoint-test-key\n"
                for profile in profiles
            )
        )
        config.write_text(
            f"""[default]
region = us-east-1
services = default-services

[profile service]
region = us-east-1
services = service-endpoints
endpoint_url = {GLOBAL_ENDPOINT}

[profile global]
region = us-east-1
endpoint_url = {GLOBAL_ENDPOINT}

[profile empty]
region = us-east-1

[profile ignored]
region = us-east-1
services = service-endpoints
ignore_configured_endpoint_urls = true

[profile missing-services]
region = us-east-1
services = nonexistent
endpoint_url = {GLOBAL_ENDPOINT}

[profile local]
region = us-east-1
services = local-endpoints

[services default-services]
s3 =
  endpoint_url = {DEFAULT_ENDPOINT}

[services service-endpoints]
s3 =
  endpoint_url = {SERVICE_ENDPOINT}
sts =
  endpoint_url = https://sts.example.com/

[services local-endpoints]
s3 =
  endpoint_url = {LOCAL_ENDPOINT}
"""
        )
        env.update(
            HOME=str(directory),
            AWS_CONFIG_FILE=str(config),
            AWS_SHARED_CREDENTIALS_FILE=str(credentials),
            AWS_EC2_METADATA_DISABLED="true",
            AWS_ACCESS_KEY_ID="endpoint-test-id",
            AWS_SECRET_ACCESS_KEY="endpoint-test-key",
            DUCKDB_AWS_ENDPOINT_TESTS_AVAILABLE="1",
        )
        cases = [
            ("default profile", {}, DEFAULT_ENDPOINT, SERVICE_ENDPOINT),
            ("AWS_PROFILE", {"AWS_PROFILE": "global"}, GLOBAL_ENDPOINT, SERVICE_ENDPOINT),
            ("service overrides profile endpoint", {"AWS_PROFILE": "service"}, SERVICE_ENDPOINT, SERVICE_ENDPOINT),
            ("AWS_DEFAULT_PROFILE", {"AWS_DEFAULT_PROFILE": "global"}, GLOBAL_ENDPOINT, SERVICE_ENDPOINT),
            (
                "SDK profile precedence when both environment variables are set",
                {"AWS_PROFILE": "global", "AWS_DEFAULT_PROFILE": "service"},
                SERVICE_ENDPOINT,
                SERVICE_ENDPOINT,
            ),
            (
                "global environment overrides profile",
                {"AWS_ENDPOINT_URL": "http://env.example.com:8000/"},
                "http://env.example.com:8000/",
                "http://env.example.com:8000/",
            ),
            (
                "service environment overrides global environment",
                {
                    "AWS_ENDPOINT_URL": "http://env.example.com/",
                    "AWS_ENDPOINT_URL_S3": "https://s3-env.example.com/",
                },
                "https://s3-env.example.com/",
                "https://s3-env.example.com/",
            ),
            (
                "blank service environment falls through",
                {"AWS_ENDPOINT_URL_S3": "", "AWS_ENDPOINT_URL": "http://env.example.com/"},
                "http://env.example.com/",
                "http://env.example.com/",
            ),
            ("no configured endpoint", {"AWS_PROFILE": "empty"}, FALLBACK_ENDPOINT, SERVICE_ENDPOINT),
            (
                "missing services falls through",
                {"AWS_PROFILE": "missing-services"},
                GLOBAL_ENDPOINT,
                SERVICE_ENDPOINT,
            ),
            ("profile ignore flag", {"AWS_PROFILE": "ignored"}, FALLBACK_ENDPOINT, SERVICE_ENDPOINT),
            (
                "profile ignore flag suppresses environment endpoints",
                {"AWS_PROFILE": "ignored", "AWS_ENDPOINT_URL_S3": "https://s3-env.example.com/"},
                FALLBACK_ENDPOINT,
                "https://s3-env.example.com/",
            ),
            (
                "false environment ignore flag",
                {"AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "false"},
                DEFAULT_ENDPOINT,
                SERVICE_ENDPOINT,
            ),
            (
                "environment ignore flag",
                {
                    "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true",
                    "AWS_ENDPOINT_URL_S3": "https://ignored.example.com/",
                },
                FALLBACK_ENDPOINT,
                FALLBACK_ENDPOINT,
            ),
            ("local HTTP endpoint with port and base path", {"AWS_PROFILE": "local"}, LOCAL_ENDPOINT, SERVICE_ENDPOINT),
        ]
        for name, settings, expected, profile_expected in cases:
            print(f"\n=== {name} ===", flush=True)
            case_env = dict(env, **settings)
            case_env.update(
                AWS_TEST_ENDPOINT_EXPECTED=expected,
                AWS_TEST_ENDPOINT_PROFILE_EXPECTED=profile_expected,
            )
            if not run_test(unittest, "test/sql/env/aws_secret_endpoints_env.test", case_env, directory):
                failures.append(name)

    if failures:
        print(f"\nFailed endpoint cases: {', '.join(failures)}")
        return 1
    print(f"\nAll {len(cases)} endpoint precedence cases passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
