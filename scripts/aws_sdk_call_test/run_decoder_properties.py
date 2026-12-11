#!/usr/bin/env python3
"""Decoder property tests: synthetic shapes through aws_sdk_parse_response, offline.

The three response decoders (JSON, XML, CBOR) run against documents built to confuse them:
renamed-member collisions (a wire field spelled like a MEMBER name must not overwrite the
modeled member - typed output carrying a value the service never put in that field was a
real bug), empty containers, null vs absent, unknown keys, duplicate keys, deep nesting
(an error, never a crash), CBOR length overflows / non-text keys / trailing bytes, XML
character references and text whitespace. The models live in
adversarial_models/{advdec,advdecx,advdeccb}; no server is needed.

The memory-safety side of the same class is asan_decoders/run.sh (crafted + seeded-fuzz
documents through the raw decoders under AddressSanitizer).

Run after `make release`:
    python3 scripts/aws_sdk_call_test/run_decoder_properties.py
"""
import base64
import json
import struct
import sys

from adv_lib import MODELS, Suite, default_paths, parse_rows, require_paths, run_duckdb_batch, sql_quote

JSON_CT = {"content-type": "application/json"}
XML_CT = {"content-type": "application/xml"}
CBOR_CT = {"content-type": "application/cbor"}


def parse_sql(op, body_bytes, headers, status=200):
    headers_json = json.dumps(headers)
    body_b64 = base64.b64encode(body_bytes).decode()
    return (f"SELECT to_json(t)::VARCHAR FROM (SELECT aws_sdk_parse_response('{op}', {status}, "
            f"{sql_quote(headers_json)}, {sql_quote(body_b64)}, true, {sql_quote(MODELS)})::JSON AS p) t")


# --- CBOR builders (just enough of RFC 8949) ---------------------------------------------


def cbor_text(value):
    data = value.encode()
    return cbor_head(3, len(data)) + data


def cbor_head(major, arg):
    if arg < 24:
        return bytes([(major << 5) | arg])
    if arg < 256:
        return bytes([(major << 5) | 24, arg])
    if arg < 65536:
        return bytes([(major << 5) | 25]) + struct.pack(">H", arg)
    if arg < 2**32:
        return bytes([(major << 5) | 26]) + struct.pack(">I", arg)
    return bytes([(major << 5) | 27]) + struct.pack(">Q", arg)


def cbor_map(pairs):
    out = cbor_head(5, len(pairs))
    for key, value in pairs:
        out += key + value
    return out


def main():
    duckdb_cli, extension, httpfs = default_paths()
    if not require_paths((duckdb_cli, extension, httpfs)):
        return 2
    suite = Suite()

    deep_json = b'{"doc": ' + b'{"k": ' * 60000 + b"1" + b"}" * 60000 + b"}"
    deep_xml = (b"<DecodeThingResponse><name>" + b"<x>" * 5000 + b"deep" + b"</x>" * 5000
                + b"</name></DecodeThingResponse>")

    cbor_unknown = cbor_map([(cbor_text("name"), cbor_text("n")),
                             (cbor_text("unknownExtra"), cbor_text("x"))])
    cbor_nontext_key = cbor_map([(cbor_head(0, 1), cbor_text("v"))])
    cbor_trailing = cbor_map([]) + cbor_map([])
    cbor_deep = b"\x81" * 200000 + b"\x00"
    cbor_len_overflow = bytes([0x5B]) + b"\xff" * 8

    batch = [
        # --- JSON ---------------------------------------------------------------------
        ("json-collision", parse_sql("advdec get-decode-thing",
                                     b'{"id":"modeled","Id":"wire-unknown"}', JSON_CT)),
        ("json-collision-reversed", parse_sql("advdec get-decode-thing",
                                              b'{"Id":"wire-unknown","id":"modeled"}', JSON_CT)),
        ("json-empty-containers", parse_sql("advdec get-decode-thing",
                                            b'{"items":[{}],"labels":{}}', JSON_CT)),
        ("json-null-vs-absent", parse_sql("advdec get-decode-thing", b'{"name":null}', JSON_CT)),
        ("json-sparse-nulls", parse_sql("advdec get-decode-thing",
                                        b'{"sparseItems":["a",null,"b"]}', JSON_CT)),
        ("json-unknown-keys", parse_sql("advdec get-decode-thing",
                                        b'{"name":"n","unknownExtra":{"k":1}}', JSON_CT)),
        ("json-duplicate-keys", parse_sql("advdec get-decode-thing",
                                          b'{"name":"first","name":"second"}', JSON_CT)),
        ("json-deep-nesting", parse_sql("advdec get-decode-thing", deep_json, JSON_CT)),
        ("json-alive", "SELECT to_json(t)::VARCHAR FROM (SELECT 1 AS alive) t"),
        # --- XML ----------------------------------------------------------------------
        ("xml-collision", parse_sql("advdecx get-decode-thing",
                                    b"<DecodeThingResponse><id>modeled</id><Id>wire-unknown</Id>"
                                    b"</DecodeThingResponse>", XML_CT)),
        ("xml-whitespace", parse_sql("advdecx get-decode-thing",
                                     b"<DecodeThingResponse><name> a  b </name></DecodeThingResponse>",
                                     XML_CT)),
        ("xml-empty-containers", parse_sql("advdecx get-decode-thing",
                                           b"<DecodeThingResponse><items><member></member></items>"
                                           b"</DecodeThingResponse>", XML_CT)),
        ("xml-unknown-elements", parse_sql("advdecx get-decode-thing",
                                           b"<DecodeThingResponse><name>n</name><Unknown><x>1</x></Unknown>"
                                           b"</DecodeThingResponse>", XML_CT)),
        ("xml-charref-ok", parse_sql("advdecx get-decode-thing",
                                     b"<DecodeThingResponse><name>&#x41;&amp;</name></DecodeThingResponse>",
                                     XML_CT)),
        ("xml-charref-nul", parse_sql("advdecx get-decode-thing",
                                      b"<DecodeThingResponse><name>&#0;</name></DecodeThingResponse>",
                                      XML_CT)),
        ("xml-charref-surrogate", parse_sql("advdecx get-decode-thing",
                                            b"<DecodeThingResponse><name>&#xD800;</name></DecodeThingResponse>",
                                            XML_CT)),
        ("xml-doctype", parse_sql("advdecx get-decode-thing",
                                  b"<!DOCTYPE x [<!ENTITY e 'v'>]>"
                                  b"<DecodeThingResponse><name>&e;</name></DecodeThingResponse>", XML_CT)),
        ("xml-deep-nesting", parse_sql("advdecx get-decode-thing", deep_xml, XML_CT)),
        ("xml-prefixed-element", parse_sql("advdecx get-decode-thing",
                                           b'<DecodeThingResponse xmlns:a="urn:x">'
                                           b"<a:name>prefixed</a:name></DecodeThingResponse>", XML_CT)),
        ("xml-alive", "SELECT to_json(t)::VARCHAR FROM (SELECT 1 AS alive) t"),
        # --- error taxonomy, ported from botocore tests/unit/test_parsers.py -----------
        ("err-restjson-code-with-uri", parse_sql(
            "advdec get-decode-thing",
            b'{"code": "ValidationException: http://internal.example/coral/Exception/"}',
            JSON_CT, status=400)),
        ("err-errortype-header-with-uri", parse_sql(
            "advdec get-decode-thing", b"{}",
            {"content-type": "application/json",
             "x-amzn-errortype": "ResourceNotFoundException:http://internal.example/"},
            status=400)),
        ("err-query-compatible-header", parse_sql(
            "advdec get-decode-thing", b'{"__type": "ShouldLose"}',
            {"content-type": "application/json",
             "x-amzn-query-error": "AWS.SimpleQueueService.NonExistentQueue;Sender"},
            status=400)),
        ("err-no-body", parse_sql("advdec get-decode-thing", b"", JSON_CT, status=400)),
        ("err-string-body", parse_sql("advdec get-decode-thing", b"broken not json", JSON_CT,
                                      status=400)),
        ("err-xml-body-under-restjson", parse_sql(
            "advdec get-decode-thing",
            b"<ErrorResponse><Error><Code>AccessDenied</Code>"
            b"<Message>Access Denied</Message></Error></ErrorResponse>",
            JSON_CT, status=403)),
        ("err-s3-shape", parse_sql(
            "advdecx get-decode-thing",
            b"<Error><Code>NoSuchKey</Code><Message>The resource you requested does not "
            b"exist</Message><RequestId>asdf</RequestId></Error>", XML_CT, status=404)),
        ("err-s3-no-body", parse_sql("advdecx get-decode-thing", b"", {}, status=404)),
        ("err-case-insensitive-keys", parse_sql(
            "advdec get-decode-thing",
            b'{"Code": "InternalServerError", "Message": "case-insensitive"}',
            JSON_CT, status=500)),
        ("err-route53-missing-message", parse_sql(
            "advdecx get-decode-thing",
            b'<ErrorResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">'
            b"<Error><Type>Sender</Type><Code>InvalidInput</Code></Error>"
            b"<RequestId>id</RequestId></ErrorResponse>", XML_CT, status=400)),
        # --- CBOR ---------------------------------------------------------------------
        # NO rename-collision case for CBOR: smithy-rpc-v2 uses member names on the wire
        # (locationName does not apply), so there is no rename to collide with.
        ("cbor-unknown-keys", parse_sql("advdeccb get-decode-thing", cbor_unknown, CBOR_CT)),
        ("cbor-nontext-key", parse_sql("advdeccb get-decode-thing", cbor_nontext_key, CBOR_CT)),
        ("cbor-trailing", parse_sql("advdeccb get-decode-thing", cbor_trailing, CBOR_CT)),
        ("cbor-deep", parse_sql("advdeccb get-decode-thing", cbor_deep, CBOR_CT)),
        ("cbor-len-overflow", parse_sql("advdeccb get-decode-thing", cbor_len_overflow, CBOR_CT)),
        ("cbor-alive", "SELECT to_json(t)::VARCHAR FROM (SELECT 1 AS alive) t"),
    ]
    outputs = run_duckdb_batch(duckdb_cli, extension, httpfs, batch, create_secret=False)
    suite.check("batch-completed", "__end__" in outputs,
                "the CLI batch died before the completion sentinel (a decoder crash)")

    def tree_of(key):
        rows = parse_rows(outputs.get(key, []))
        tree = (rows[0].get("p") if rows else None) or None
        if isinstance(tree, dict) and set(tree) == {"output"}:
            # a 200 parse nests the decoded tree under "output"
            return tree["output"]
        return tree

    def text_of(key):
        return "\n".join(outputs.get(key, [])).strip()

    def is_error(key):
        return tree_of(key) is None and text_of(key) != ""

    # --- JSON -------------------------------------------------------------------------
    for key in ("json-collision", "json-collision-reversed"):
        tree = tree_of(key) or {}
        suite.check(key, tree.get("Id") == "modeled",
                    f"the modeled member (wire name 'id') must win over the unknown wire key "
                    f"'Id' in either order (E13), got {json.dumps(tree)[:200]}")
    tree = tree_of("json-empty-containers") or {}
    suite.check("json-empty-containers",
                tree.get("items") == [{}] and tree.get("labels") == {},
                f"[{{}}] and {{}} must survive decoding, got {json.dumps(tree)[:200]}")
    tree = tree_of("json-null-vs-absent") or {}
    suite.check("json-null-vs-absent", "name" not in tree,
                f"a null member is absent in the canonical tree (the documented rule), got "
                f"{json.dumps(tree)[:200]}")
    tree = tree_of("json-sparse-nulls") or {}
    suite.check("json-sparse-nulls", tree.get("sparseItems") == ["a", None, "b"],
                f"a sparse list keeps its nulls on a JSON wire, got {json.dumps(tree)[:200]}")
    tree = tree_of("json-unknown-keys") or {}
    suite.check("json-unknown-keys", tree.get("name") == "n",
                f"unknown keys must never damage modeled members, got {json.dumps(tree)[:200]}")
    tree = tree_of("json-duplicate-keys") or {}
    suite.check("json-duplicate-keys", tree.get("name") in ("first", "second"),
                f"duplicate wire keys must decode deterministically, got {json.dumps(tree)[:200]}")
    suite.check("json-deep-nesting",
                is_error("json-deep-nesting") or tree_of("json-deep-nesting") is not None,
                "deep nesting must end in a decode (or an error), never a crash")
    suite.check("json-alive", (tree_of("json-alive") or {}) == {"alive": 1} or
                parse_rows(outputs.get("json-alive", [])) == [{"alive": 1}],
                "the process must survive the JSON cases")

    # --- XML --------------------------------------------------------------------------
    tree = tree_of("xml-collision") or {}
    suite.check("xml-collision", tree.get("Id") == "modeled",
                f"the modeled member (wire name 'id') must win over the unknown element 'Id' "
                f"(E13's XML face), got {json.dumps(tree)[:200]}")
    tree = tree_of("xml-whitespace") or {}
    suite.check("xml-whitespace", tree.get("name") == " a  b ",
                f"XML text is returned exactly - leading/inner/trailing whitespace is data "
                f"(botocore keeps it), got {json.dumps(tree)[:200]}")
    tree = tree_of("xml-empty-containers") or {}
    suite.check("xml-empty-containers", tree.get("items") == [{}],
                f"an empty <member/> is an empty structure in its list, got {json.dumps(tree)[:200]}")
    tree = tree_of("xml-unknown-elements") or {}
    suite.check("xml-unknown-elements", tree.get("name") == "n",
                f"unknown elements must never damage modeled members, got {json.dumps(tree)[:200]}")
    tree = tree_of("xml-charref-ok") or {}
    suite.check("xml-charref-ok", tree.get("name") == "A&",
                f"valid character/entity references decode, got {json.dumps(tree)[:200]}")
    suite.check("xml-charref-nul", is_error("xml-charref-nul"),
                f"&#0; is not an XML 1.0 Char and must be rejected (E16), got "
                f"{text_of('xml-charref-nul')[:200]}",
                known_finding="character references are not validated against the XML 1.0 "
                "Char production (&#0; decodes to a NUL in string values)")
    suite.check("xml-charref-surrogate", is_error("xml-charref-surrogate"),
                f"a surrogate code point is not an XML Char and must be rejected (E16), got "
                f"{text_of('xml-charref-surrogate')[:200]}")
    suite.check("xml-doctype", is_error("xml-doctype"),
                f"DOCTYPE (entity expansion) stays refused, got {text_of('xml-doctype')[:200]}")
    suite.check("xml-deep-nesting", is_error("xml-deep-nesting"),
                f"5000 levels exceed the depth cap: an error, never a crash, got "
                f"{text_of('xml-deep-nesting')[:200]}")
    tree = tree_of("xml-prefixed-element") or {}
    suite.check("xml-prefixed-element", tree.get("name") == "prefixed",
                f"a prefixed element matches by local name (botocore semantics, pinned until "
                f"namespace-aware matching lands), got {json.dumps(tree)[:200]}")
    suite.check("xml-alive", parse_rows(outputs.get("xml-alive", [])) == [{"alive": 1}],
                "the process must survive the XML cases")

    # --- CBOR -------------------------------------------------------------------------
    tree = tree_of("cbor-unknown-keys") or {}
    suite.check("cbor-unknown-keys", tree.get("name") == "n",
                f"unknown CBOR keys must never damage modeled members, got {json.dumps(tree)[:200]}")
    suite.check("cbor-nontext-key", is_error("cbor-nontext-key"),
                f"a non-text CBOR map key is malformed for an AWS protocol and must be "
                f"rejected (E14), got {text_of('cbor-nontext-key')[:200]}")
    suite.check("cbor-trailing", is_error("cbor-trailing"),
                f"bytes after the top-level CBOR item must be rejected (E14), got "
                f"{text_of('cbor-trailing')[:200]}")
    suite.check("cbor-deep", is_error("cbor-deep"),
                f"200k nested arrays must be an error, never a crash (E14), got "
                f"{text_of('cbor-deep')[:200]}")
    suite.check("cbor-len-overflow", is_error("cbor-len-overflow"),
                f"a 2^64-1 length must fail the bounds check without wrapping (E14), got "
                f"{text_of('cbor-len-overflow')[:200]}")
    suite.check("cbor-alive", parse_rows(outputs.get("cbor-alive", [])) == [{"alive": 1}],
                "the process must survive the CBOR cases")

    # --- error taxonomy (expected values = botocore's own test_parsers expectations) ----
    def error_of(key):
        tree = tree_of(key) or {}
        return tree.get("error_code"), tree.get("error_message")

    expectations = {
        # a code field carrying a ':'-separated URI suffix is trimmed to the code
        "err-restjson-code-with-uri": ("ValidationException", None),
        # same rule for the x-amzn-errortype header
        "err-errortype-header-with-uri": ("ResourceNotFoundException", None),
        # awsQueryCompatible: the header's legacy code (before ';Sender') beats __type
        "err-query-compatible-header": ("AWS.SimpleQueueService.NonExistentQueue", None),
        # a body-less error reports the status as the code, like botocore
        "err-no-body": ("400", None),
        # a non-JSON text body: the status is the code, nothing invented as a message
        "err-string-body": ("400", None),
        # an XML error document under a JSON protocol: botocore's rest-json parser never
        # reads an XML body - it reports the status as the code (botocore 1.44.17
        # create_parser('rest-json')._do_error_parse -> Code '403'; its Message is the raw
        # body text, which we do not mirror yet - the message is deliberately unchecked)
        "err-xml-body-under-restjson": ("403", None),
        # the S3 error shape (no ErrorResponse wrapper)
        "err-s3-shape": ("NoSuchKey", "The resource you requested does not exist"),
        # S3's body-less HEAD error: status code + reason phrase (botocore: 404/Not Found)
        "err-s3-no-body": ("404", "Not Found"),
        # error keys are matched case-insensitively
        "err-case-insensitive-keys": ("InternalServerError", "case-insensitive"),
        # a wrapped XML error without a Message still yields its code
        "err-route53-missing-message": ("InvalidInput", None),
    }
    for key, (want_code, want_message) in expectations.items():
        got_code, got_message = error_of(key)
        code_ok = got_code == want_code
        message_ok = want_message is None or got_message == want_message
        suite.check(key, code_ok and message_ok,
                    f"expected code={want_code!r} message~{want_message!r}, got "
                    f"code={got_code!r} message={got_message!r} ({text_of(key)[:150]})")

    return suite.finish()


if __name__ == "__main__":
    sys.exit(main())
