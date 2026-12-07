#!/usr/bin/env python3
"""Meta-tests on the evidence: the conformance harness itself is under test.

Green CI is only as good as the runners behind it, so each proof here attacks the
PROVER:

  1. Every conformance runner gets ONE known-bad case injected (the protocol-vectors
     runner black-box via a crafted vector file; the others via their --inject-known-bad
     flag, which corrupts the ORACLE side of the first compared case) and must exit
     NONZERO and name the failure - while the same invocation without the injection
     exits 0. A runner that cannot fail is not evidence.
  2. The stub server's SigV4 verification fails closed (missing/malformed Authorization,
     wrong scope, unknown key id are 403s): stub_verification_test.py.
  3. The comparators do not normalize away meaning: opaque bytes stay bytes even when
     they parse as JSON, XML text whitespace is compared exactly, only literal <entry>
     runs sort, CBOR byte strings never equal text strings spelling their base64.

Run after `make release` (needs pip botocore; the moto leg needs `pip install
'moto[server]'` and is skipped without it):
    BOTOCORE_CHECKOUT=/path python3 scripts/aws_sdk_call_conformance/run_meta_tests.py
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts", "aws_sdk_call_test"))

from adv_lib import Suite, default_paths, require_paths  # noqa: E402

CHECKOUT = os.environ.get("BOTOCORE_CHECKOUT", os.path.join(ROOT, "botocore"))


def run(args, timeout=1200, cwd=None):
    proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout, cwd=cwd,
                          check=False)
    return proc.returncode, proc.stdout + proc.stderr


def main():
    duckdb_cli, extension, httpfs = default_paths()
    if not require_paths((duckdb_cli, extension, httpfs)):
        return 2
    suite = Suite()
    build_args = ["--duckdb", duckdb_cli, "--extension", extension]

    # --- 1a. protocol vectors: black-box, a crafted vector dir --------------------------
    vectors_dir = tempfile.mkdtemp(prefix="meta_vectors_")
    os.makedirs(os.path.join(vectors_dir, "input"))
    os.makedirs(os.path.join(vectors_dir, "output"))
    with open(os.path.join(vectors_dir, "protocol-tests-ignore-list.json"), "w") as f:
        json.dump({}, f)

    def vector_suite(uri):
        return [{
            "description": "meta canary",
            "metadata": {"protocol": "rest-json", "protocols": ["rest-json"],
                         "apiVersion": "2024-01-01"},
            "shapes": {"MetaRequest": {"type": "structure",
                                       "members": {"v": {"shape": "String"}}},
                       "String": {"type": "string"}},
            "cases": [{
                "id": "MetaKnownBadCase",
                "given": {"name": "MetaOp",
                          "http": {"method": "POST", "requestUri": "/meta"},
                          "input": {"shape": "MetaRequest"}},
                "params": {"v": "x"},
                "serialized": {"method": "POST", "uri": uri, "body": "{\"v\": \"x\"}",
                               "headers": {}},
            }],
        }]

    with open(os.path.join(vectors_dir, "input", "meta.json"), "w") as f:
        json.dump(vector_suite("/meta"), f)
    code, out = run([sys.executable, os.path.join(HERE, "run_protocol_vectors.py"),
                     "--vectors", vectors_dir] + build_args)
    suite.check("vectors:control-green", code == 0,
                f"the control vector must pass (exit {code}): {out[-400:]}")
    with open(os.path.join(vectors_dir, "input", "meta.json"), "w") as f:
        json.dump(vector_suite("/meta-known-bad"), f)
    details_path = os.path.join(vectors_dir, "details.json")
    code, out = run([sys.executable, os.path.join(HERE, "run_protocol_vectors.py"),
                     "--vectors", vectors_dir, "--details", details_path] + build_args)
    details = json.load(open(details_path)) if os.path.exists(details_path) else []
    named = any(record.get("id") == "MetaKnownBadCase" and record.get("verdict") == "FAIL"
                for record in (details if isinstance(details, list) else details.get("records", [])))
    suite.check("vectors:fails-closed", code != 0 and named,
                f"a wrong expected request must exit nonzero AND name the case in the "
                f"details (exit {code}): {out[-300:]} details={str(details)[:200]}")

    # --- 1b. the oracle runners, via --inject-known-bad ---------------------------------
    data = os.path.join(CHECKOUT, "botocore", "data")
    injectable = [
        ("sweep", [sys.executable, os.path.join(HERE, "run_conformance.py"),
                   "--data", data, "--services", "sts"] + build_args, None),
        ("restxml", [sys.executable, "run_restxml_oracle.py"] + build_args, HERE),
        ("sigv4", [sys.executable, os.path.join(HERE, "run_sigv4_parity.py")] + build_args, None),
        ("scoped", [sys.executable, "run_scoped_inputs_oracle.py"] + build_args, HERE),
        ("customizations", [sys.executable, "run_customizations_oracle.py"] + build_args, HERE),
    ]
    sts_models = tempfile.mkdtemp(prefix="meta_endpoint_models_")
    with open(os.path.join(sts_models, "sts.json"), "w") as f:
        json.dump({"shapes": {"meta#Sts": {
            "type": "service",
            "traits": {"smithy.rules#endpointTests": {"testCases": [{
                "documentation": "meta control",
                "params": {"Region": "us-east-1", "UseFIPS": False, "UseDualStack": False,
                           "UseGlobalEndpoint": False},
                "expect": {"endpoint": {"url": "https://sts.us-east-1.amazonaws.com"}},
            }]}}}}}, f)
    injectable.append(
        ("endpoints", [sys.executable, os.path.join(HERE, "run_endpoint_tests.py"),
                       "--models", sts_models, "--data", data] + build_args, None))
    try:
        import moto  # noqa: F401
        have_moto = True
        injectable.append(
            ("moto-subset", [sys.executable, "run_moto_sweep.py", "--data", data,
                             "--subset"] + build_args, HERE))
    except ImportError:
        have_moto = False
        print("SKIP meta:moto-subset (moto not installed)")
    # The comparator-style runners that take no --duckdb/--extension (they resolve the
    # build via adv_lib.default_paths); their exit plumbing is proven here like the rest.
    injectable += [
        ("botocore-fixtures", [sys.executable,
                               os.path.join(HERE, "run_botocore_response_fixtures.py"),
                               "--checkout", CHECKOUT], None),
        ("s3-addressing", [sys.executable,
                           os.path.join(HERE, "run_s3_addressing_oracle.py")], None),
        ("paginator-lint", [sys.executable,
                            os.path.join(HERE, "run_paginator_lint.py"), CHECKOUT], None),
    ]

    for name, args, cwd in injectable:
        code, out = run(args, cwd=cwd)
        suite.check(f"{name}:control-green", code == 0,
                    f"the un-injected run must exit 0 (exit {code}): {out[-500:]}")
        code, out = run(args + ["--inject-known-bad"], cwd=cwd)
        suite.check(f"{name}:fails-closed",
                    code != 0 and ("meta" in out.lower() or "FAIL" in out),
                    f"with the oracle corrupted the runner must exit nonzero and report the "
                    f"case (exit {code}): {out[-500:]}")

    # --- 1c. a sweep that discovers ZERO operations proves nothing and must fail ----------
    # (run_conformance.py and run_endpoint_tests.py carry the same guard; the moto leg is
    # the one that needs a server, so it is proven here behind the same moto gate.)
    if have_moto:
        code, out = run([sys.executable, "run_moto_sweep.py", "--data", data,
                         "--services", "no-such-service"] + build_args, cwd=HERE)
        suite.check("moto-zero-ops:fails-closed", code != 0 and "zero operations" in out,
                    f"a sweep that discovered zero operations must exit nonzero and say so "
                    f"(exit {code}): {out[-300:]}")
    else:
        print("SKIP meta:moto-zero-ops (moto not installed)")

    # --- 2. the stub's signature verification fails closed ------------------------------
    verifier = os.path.join(ROOT, "scripts", "aws_sdk_call_test", "stub_verification_test.py")
    if os.path.exists(verifier):
        code, out = run([sys.executable, verifier, "18968"], cwd=ROOT)
        suite.check("stub-verifier:fails-closed", code == 0,
                    f"missing/malformed Authorization, wrong scope and unknown key ids must "
                    f"all be 403s (exit {code}): {out[-400:]}")
    else:
        suite.check("stub-verifier:present", False, "stub_verification_test.py is missing")

    # --- 3. comparator properties --------------------------------------------------------
    import common

    opaque_a = b'{"a": 1,  "b": 2}'
    opaque_b = b'{"b": 2, "a": 1}'
    suite.check("comparator:opaque-bytes-stay-bytes",
                common.canonical_body(opaque_a, "application/octet-stream")
                != common.canonical_body(opaque_b, "application/octet-stream"),
                "two byte-different opaque bodies compared equal: JSON normalization hides "
                "byte differences in payloads the service treats as bytes")
    suite.check("comparator:structured-still-normalizes",
                common.canonical_body(opaque_a, "application/json")
                == common.canonical_body(opaque_b, "application/json"),
                "a MODELED JSON body still compares structurally (key order is representation)")
    suite.check("comparator:xml-whitespace-exact",
                common.canonical_xml(b"<a><v> x </v></a>") != common.canonical_xml(b"<a><v>x</v></a>"),
                "leading/trailing whitespace in XML text is data and must compare exactly")
    suite.check("comparator:xml-only-literal-entry-sorts",
                common.canonical_xml(b"<m><entry><k>b</k></entry><entry><k>a</k></entry></m>")
                == common.canonical_xml(b"<m><entry><k>a</k></entry><entry><k>b</k></entry></m>"),
                "runs of literal <entry> siblings are C2J maps and sort")
    suite.check("comparator:xml-entry-suffix-stays-ordered",
                common.canonical_xml(b"<l><LogEntry>b</LogEntry><LogEntry>a</LogEntry></l>")
                != common.canonical_xml(b"<l><LogEntry>a</LogEntry><LogEntry>b</LogEntry></l>"),
                "a list whose element name merely ENDS in 'entry' is a sequence and must "
                "stay order-compared")
    form_ct = "application/x-www-form-urlencoded; charset=utf-8"
    suite.check("comparator:form-body-order-is-wire",
                common.canonical_body(b"Action=X&Version=1&B=2&A=1", form_ct)
                != common.canonical_body(b"Action=X&Version=1&A=1&B=2", form_ct),
                "query-protocol form bodies compare as raw bytes: parameter order (Action, "
                "Version, then the caller's member order) is part of the wire contract")
    suite.check("comparator:form-body-encoding-is-wire",
                common.canonical_body(b"Action=X&V=a+b", form_ct)
                != common.canonical_body(b"Action=X&V=a%20b", form_ct),
                "'+' vs %20 for a space in a form body is a byte difference the comparison "
                "must see (botocore sends '+')")
    suite.check("comparator:form-body-sigv2-params-stripped",
                common.canonical_body(b"Action=X&Signature=abc&AWSAccessKeyId=k", form_ct)
                == common.canonical_body(b"Action=X&Signature=zzz&AWSAccessKeyId=q", form_ct),
                "SigV2 signature parameters are the form-body equivalent of the stripped "
                "Authorization header and must not fail the comparison")
    # CBOR: bytes "hi" (0x42 6869) vs the text string "aGk=" spelling its base64
    cbor_bytes = bytes([0x42]) + b"hi"
    cbor_text = bytes([0x64]) + b"aGk="
    suite.check("comparator:cbor-bytes-vs-text",
                common.decode_cbor(cbor_bytes) != common.decode_cbor(cbor_text),
                "a CBOR byte string must never compare equal to a text string spelling "
                "its base64")

    return suite.finish()


if __name__ == "__main__":
    sys.exit(main())
