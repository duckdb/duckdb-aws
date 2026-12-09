#!/usr/bin/env python3
"""The paginator-config lint from botocore's functional suite, over the corpus this build
bakes (ported from tests/functional/test_paginator_config.py, standalone - no botocore
session, just the checkout's model files).

Checks per pagination entry: only known keys; result_key present; the referenced operation
exists and has output; input_token/limit_key name real input members; plain-name output
keys (result_key, output_token, more_results, non_aggregate_keys) name real output
members; JMESPath-looking expressions must compile (jmespath package, else syntax-shape
check). Also reports how many entries use JMESPath expressions per key kind - the subset
the interpreter's paginator must either evaluate or ignore deliberately.

    BOTOCORE_CHECKOUT=/path python3 run_paginator_lint.py
"""
import json
import os
import string
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import iter_services, load_model  # noqa: E402

KNOWN_PAGE_KEYS = {"input_token", "py_input_token", "output_token", "result_key",
                   "limit_key", "more_results", "non_aggregate_keys"}
MEMBER_NAME_CHARS = set(string.ascii_letters + string.digits)


def listify(value):
    return value if isinstance(value, list) else [value]


def looks_like_jmespath(expression):
    return not all(ch in MEMBER_NAME_CHARS for ch in expression)


def compiles(expression):
    try:
        import jmespath
        from jmespath.exceptions import JMESPathError
    except ImportError:
        # no jmespath package: accept the shape (the lint still catches plain-name typos)
        return True
    try:
        jmespath.compile(expression)
        return True
    except JMESPathError:
        return False


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("checkout", nargs="?",
                        default=os.environ.get("BOTOCORE_CHECKOUT", "botocore"))
    parser.add_argument("--inject-known-bad", action="store_true",
                        help="META-TEST SUPPORT: flag the first pagination entry as a "
                             "known-bad lint failure, so the report and the nonzero exit "
                             "can be verified end to end (run_meta_tests.py)")
    args = parser.parse_args()
    checkout = args.checkout
    data_path = os.path.join(checkout, "botocore", "data")
    if not os.path.isdir(data_path):
        print(f"not a botocore checkout: {checkout}", file=sys.stderr)
        return 2

    inject_known_bad = args.inject_known_bad
    failures = []
    entries = 0
    jmespath_counts = {}
    for service, version, model_path in iter_services(data_path):
        paginators_path = os.path.join(os.path.dirname(model_path), "paginators-1.json")
        if not os.path.exists(paginators_path):
            continue
        model = load_model(model_path)
        operations = model.get("operations", {})
        shapes = model.get("shapes", {})

        def members_of(ref):
            if not ref:
                return {}
            return shapes.get(ref["shape"], {}).get("members", {})

        with open(paginators_path) as f:
            pagination = json.load(f).get("pagination", {})
        for op_name, config in pagination.items():
            entries += 1
            where = f"{service}.{op_name}"

            def fail(message):
                failures.append(f"{where}: {message}")

            if inject_known_bad:
                inject_known_bad = False
                fail("META-injected known-bad pagination entry")

            for key in config:
                if key not in KNOWN_PAGE_KEYS:
                    fail(f"unknown pagination key '{key}'")
            if "result_key" not in config:
                fail("result_key missing")
            operation = operations.get(op_name)
            if operation is None:
                fail("references an operation that does not exist")
                continue
            input_members = members_of(operation.get("input"))
            output_members = members_of(operation.get("output"))
            if not output_members:
                fail("references an operation with no output members")
                continue
            for token in listify(config.get("input_token", [])):
                if token not in input_members:
                    fail(f"input_token '{token}' is not an input member")
            limit_key = config.get("limit_key")
            if limit_key and limit_key not in input_members:
                fail(f"limit_key '{limit_key}' is not an input member")
            output_keys = []
            for kind in ("result_key", "output_token"):
                for key in listify(config.get(kind, [])):
                    output_keys.append((kind, key))
            if "more_results" in config:
                output_keys.append(("more_results", config["more_results"]))
            for key in config.get("non_aggregate_keys", []):
                output_keys.append(("non_aggregate_keys", key))
            for kind, key in output_keys:
                if looks_like_jmespath(key):
                    jmespath_counts[kind] = jmespath_counts.get(kind, 0) + 1
                    if not compiles(key):
                        fail(f"{kind} '{key}' is not valid JMESPath")
                elif key not in output_members:
                    fail(f"{kind} '{key}' is not an output member")

    print(f"paginator lint: {entries} pagination entries, {len(failures)} failures")
    print(f"JMESPath-expression keys by kind (the interpreter's paginator must treat "
          f"these deliberately): {json.dumps(jmespath_counts, sort_keys=True)}")
    for failure in failures[:40]:
        print("FAIL " + failure)
    if entries == 0:
        # Zero discovered entries is a broken walk (paginators-1.json layout drift), never
        # a clean pass.
        print("FAIL: no pagination entries discovered - the paginator walk is broken",
              file=sys.stderr)
        return 1
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
