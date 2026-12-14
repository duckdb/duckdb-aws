#!/usr/bin/env python3
"""Effect test per gate token: every entry of the trait-gate's IMPLEMENTED table must be
EXPLICITLY classified here, and the classification is EXECUTED:

  EFFECT      a fixture pair (trait present vs removed, or value varied) whose observable -
              the dry_run request, the parsed response, or an execute verdict - MUST differ.
              A token whose fixture shows no difference is an inert allowlist entry: the
              exact bug class where `operationContextParams` was accepted by the gate but
              bound nothing, silently resolving the wrong endpoint.
  EQUIVALENT  accepted because the interpreter's unconditional behavior already satisfies
              the trait; the fixture pair MUST NOT differ (the equivalence claim is pinned).
  INERT       pure metadata (deprecation notes, validation hints); not probed.

The live table comes from aws_sdk_implemented_traits(), so a NEW token added to the gate
fails this suite until it is classified - with evidence - one way or another.

Fixture models are generated into a temp models_source per run (service names eff0..effN);
request-side probes run dry_run (nothing sent), response-side probes run
aws_sdk_parse_response, and the one execute-side probe (response checksum validation) runs
against the adversarial stub. Run after `make release`:
    python3 scripts/aws_sdk_call_test/run_trait_effects.py
"""
import base64
import copy
import json
import os
import struct
import sys
import tempfile
import uuid
import zlib

from adv_lib import Stub, Suite, default_paths, parse_rows, require_paths, run_duckdb_batch, sql_quote

# ---------------------------------------------------------------------------------------
# Model building blocks
# ---------------------------------------------------------------------------------------

BASE_SHAPES = {
    "String": {"type": "string"},
    "Integer": {"type": "integer"},
    "Blob": {"type": "blob"},
    "Timestamp": {"type": "timestamp"},
}


def make_model(protocol, operation, shapes, service_id="Eff", metadata_extra=None):
    metadata = {
        "apiVersion": "2024-01-01",
        "endpointPrefix": "eff",
        "protocol": protocol,
        "protocols": [protocol],
        "serviceFullName": "Trait-effect fixture",
        "serviceId": service_id,
        "signatureVersion": "v4",
        "uid": "eff-2024-01-01",
    }
    if protocol in ("json", "query", "ec2"):
        metadata.setdefault("targetPrefix", "Eff")
        if protocol == "json":
            metadata["jsonVersion"] = "1.1"
        else:
            metadata["apiVersion"] = "2024-01-01"
            metadata["xmlNamespace"] = "https://eff.example/doc/"
    if protocol == "smithy-rpc-v2-cbor":
        metadata.setdefault("targetPrefix", "Eff")
    if metadata_extra:
        metadata.update(metadata_extra)
    all_shapes = dict(BASE_SHAPES)
    all_shapes.update(shapes)
    return {
        "version": "2.0",
        "metadata": metadata,
        "operations": {"Probe": operation},
        "shapes": all_shapes,
    }


def op(method="POST", uri="/probe", input_shape=None, output_shape=None, **extra):
    operation = {"name": "Probe", "http": {"method": method, "requestUri": uri}}
    if input_shape:
        operation["input"] = {"shape": input_shape}
    if output_shape:
        operation["output"] = {"shape": output_shape}
    operation.update(extra)
    return operation


def struct_shape(members, **extra):
    shape = {"type": "structure", "members": members}
    shape.update(extra)
    return shape


def delete_path(model, path):
    """Remove the key at path (list of keys/indices) from a deep-copied model."""
    clone = copy.deepcopy(model)
    node = clone
    for key in path[:-1]:
        node = node[key]
    del node[path[-1]]
    return clone


ISO_TS = "2026-01-02T03:04:05Z"

RULESET_PARAM = {
    "version": "1.0",
    "parameters": {
        "BucketName": {"required": False, "type": "String"},
        "Flagged": {"required": False, "type": "Boolean"},
    },
    "rules": [
        {"conditions": [{"fn": "isSet", "argv": [{"ref": "BucketName"}]}],
         "endpoint": {"url": "https://bound-param.example.invalid", "properties": {}, "headers": {}},
         "type": "endpoint"},
        {"conditions": [{"fn": "isSet", "argv": [{"ref": "Flagged"}]}],
         "endpoint": {"url": "https://bound-flag.example.invalid", "properties": {}, "headers": {}},
         "type": "endpoint"},
        {"conditions": [],
         "endpoint": {"url": "https://unbound.example.invalid", "properties": {}, "headers": {}},
         "type": "endpoint"},
    ],
}

# ---------------------------------------------------------------------------------------
# The classification. Every IMPLEMENTED_TRAITS token appears in exactly one bucket.
# ---------------------------------------------------------------------------------------

INERT = {
    # deprecation/documentation metadata, every level
    "op:deprecated", "op:deprecatedMessage", "op:deprecatedSince",
    "shape:deprecated", "shape:deprecatedMessage", "shape:deprecatedSince",
    "member:deprecated", "member:deprecatedMessage", "member:deprecatedSince",
    # retry-safety / access metadata, no wire effect by definition
    "op:idempotent", "op:readonly",
    # which checksums a response MAY carry - consumed only through requestValidationModeMember
    "op:httpChecksum.responseAlgorithms",
    # OPTIONAL endpoint discovery is a no-op by design (botocore's default)
    "op:endpointdiscovery",
    # SQL values are nullable regardless
    "shape:box", "member:box",
    # validation hints the interpreter deliberately does not enforce
    "shape:max", "shape:min", "shape:pattern",
    # error-shape markers: the wire error path reads the RESPONSE, not the model
    "shape:error", "shape:exception", "shape:fault", "shape:retryable",
    # logging/codegen metadata
    "shape:sensitive", "shape:synthetic",
}


def fx(token, probe, with_model, without_model, inputs=None, response=None, note="",
       optional=False):
    """optional: the fixture is DORMANT while its token is out of the gate table (a gated
    trait awaiting implementation) and activates the moment the token returns."""
    return {"token": token, "probe": probe, "with": with_model, "without": without_model,
            "inputs": inputs, "response": response, "note": note, "optional": optional}


def build_fixtures():
    fixtures = []

    def add(token, probe, with_model, without_model, **kw):
        fixtures.append(fx(token, probe, with_model, without_model, **kw))

    # ---- locations (request side, rest-json) ------------------------------------------
    for location, token in (("header", "member:location:header"),
                            ("querystring", "member:location:querystring")):
        model = make_model("rest-json", op("POST", "/probe", "In"), {
            "In": struct_shape({"v": {"shape": "String", "location": location, "locationName": "v"}})})
        add(token, "REQ", model, delete_path(model, ["shapes", "In", "members", "v", "location"]),
            inputs={"v": "val-1"})
    # uri labels: the counterfactual drops the LABEL from requestUri too - a label with no
    # matching member is a malformed model (covered by the malformed-model sanity cases)
    uri_with = make_model("rest-json", op("POST", "/probe/{v}", "In"), {
        "In": struct_shape({"v": {"shape": "String", "location": "uri", "locationName": "v"}},
                           required=["v"])})
    uri_without = make_model("rest-json", op("POST", "/probe", "In"), {
        "In": struct_shape({"v": {"shape": "String"}}, required=["v"])})
    add("member:location:uri", "REQ", uri_with, uri_without, inputs={"v": "val-1"})
    model = make_model("rest-json", op("POST", "/probe", "In"), {
        "In": struct_shape({"meta": {"shape": "MetaMap", "location": "headers", "locationName": "x-eff-"}}),
        "MetaMap": {"type": "map", "key": {"shape": "String"}, "value": {"shape": "String"}}})
    add("member:location:headers", "REQ", model,
        delete_path(model, ["shapes", "In", "members", "meta", "location"]),
        inputs={"meta": {"k": "v"}})

    # ---- names ------------------------------------------------------------------------
    model = make_model("rest-json", op("POST", "/probe", "In"), {
        "In": struct_shape({"v": {"shape": "String", "locationName": "renamed_v"}})})
    add("member:locationName", "REQ", model,
        delete_path(model, ["shapes", "In", "members", "v", "locationName"]), inputs={"v": "x"})

    model = make_model("ec2", op("POST", "/", "In"), {
        "In": struct_shape({"v": {"shape": "String", "queryName": "QueryV"}})})
    add("member:queryName", "REQ", model,
        delete_path(model, ["shapes", "In", "members", "v", "queryName"]), inputs={"v": "x"})

    model = make_model("rest-xml", op("POST", "/probe", "In"), {
        "In": struct_shape({"payload": {"shape": "Payload"}}, payload="payload"),
        "Payload": struct_shape({"items": {"shape": "L"}}),
        "L": {"type": "list", "member": {"shape": "String", "locationName": "Renamed"}}})
    add("shape:locationName", "REQ", model,
        delete_path(model, ["shapes", "L", "member", "locationName"]),
        inputs={"payload": {"items": ["a", "b"]}})

    # ---- XML structure ----------------------------------------------------------------
    model = make_model("rest-xml", op("POST", "/probe", "In"), {
        "In": struct_shape({"payload": {"shape": "Payload"}}, payload="payload"),
        "Payload": struct_shape({"items": {"shape": "FlatL"}}),
        "FlatL": {"type": "list", "member": {"shape": "String"}, "flattened": True}})
    add("shape:flattened", "REQ", model, delete_path(model, ["shapes", "FlatL", "flattened"]),
        inputs={"payload": {"items": ["a", "b"]}})

    model = make_model("rest-xml", op("POST", "/probe", "In"), {
        "In": struct_shape({"payload": {"shape": "Payload"}}, payload="payload"),
        "Payload": struct_shape({"items": {"shape": "PlainL", "flattened": True}}),
        "PlainL": {"type": "list", "member": {"shape": "String"}}})
    add("in:member:flattened", "REQ", model,
        delete_path(model, ["shapes", "Payload", "members", "items", "flattened"]),
        inputs={"payload": {"items": ["a", "b"]}})

    model = make_model("rest-xml", op("POST", "/probe", "In"), {
        "In": struct_shape({"payload": {"shape": "Payload"}}, payload="payload"),
        "Payload": struct_shape({"attr": {"shape": "String", "xmlAttribute": True,
                                          "locationName": "attr"},
                                 "body": {"shape": "String"}})})
    add("member:xmlAttribute", "REQ", model,
        delete_path(model, ["shapes", "Payload", "members", "attr", "xmlAttribute"]),
        inputs={"payload": {"attr": "a", "body": "b"}})

    model = make_model("rest-xml", op("POST", "/probe", "In"), {
        "In": struct_shape({"payload": {"shape": "Payload"}}, payload="payload"),
        "Payload": struct_shape({"v": {"shape": "String",
                                       "xmlNamespace": {"prefix": "ns1", "uri": "urn:eff"}}})})
    add("member:xmlNamespace", "REQ", model,
        delete_path(model, ["shapes", "Payload", "members", "v", "xmlNamespace"]),
        inputs={"payload": {"v": "x"}})

    model = make_model("rest-xml", op("POST", "/probe", "In"), {
        "In": struct_shape({"payload": {"shape": "Payload"}}, payload="payload"),
        "Payload": struct_shape({"v": {"shape": "String"}},
                                xmlNamespace={"uri": "urn:eff-shape"})})
    add("shape:xmlNamespace", "REQ", model, delete_path(model, ["shapes", "Payload", "xmlNamespace"]),
        inputs={"payload": {"v": "x"}})

    model = make_model("rest-xml", op("POST", "/probe", "In"), {
        "In": struct_shape({"payload": {"shape": "Payload"}}, payload="payload"),
        "Payload": struct_shape({"a": {"shape": "String"}, "b": {"shape": "String"}},
                                xmlOrder=["b", "a"])})
    add("shape:xmlOrder", "REQ", model, delete_path(model, ["shapes", "Payload", "xmlOrder"]),
        inputs={"payload": {"a": "1", "b": "2"}})

    # ---- auth / payload hashing -------------------------------------------------------
    for token, key, value in (("op:authtype:none", "authtype", "none"),
                              ("op:auth:smithy.api#noAuth", "auth", ["smithy.api#noAuth"]),
                              ("op:authtype:v4-unsigned-body", "authtype", "v4-unsigned-body"),
                              ("op:unsignedPayload", "unsignedPayload", True)):
        operation = op("POST", "/probe", "In")
        operation[key] = value
        model = make_model("rest-json", operation, {"In": struct_shape({"v": {"shape": "String"}})})
        add(token, "REQ", model, delete_path(model, ["operations", "Probe", key]), inputs={"v": "x"})

    # ---- host prefix ------------------------------------------------------------------
    operation = op("POST", "/probe", "In", endpoint={"hostPrefix": "static."})
    model = make_model("rest-json", operation, {"In": struct_shape({"v": {"shape": "String"}})})
    add("op:endpoint.hostPrefix", "REQ", model,
        delete_path(model, ["operations", "Probe", "endpoint"]), inputs={"v": "x"})

    label_with = make_model("rest-json", op("POST", "/probe", "In", endpoint={"hostPrefix": "{label}."}), {
        "In": struct_shape({"label": {"shape": "String", "hostLabel": True}}, required=["label"])})
    # the counterfactual drops the templated prefix too: a template whose label has no
    # hostLabel member is a malformed model (malformed-model sanity cases below)
    label_without = make_model("rest-json", op("POST", "/probe", "In"), {
        "In": struct_shape({"label": {"shape": "String"}}, required=["label"])})
    add("in:member:hostLabel", "REQ", label_with, label_without, inputs={"label": "tenant1"})

    # ---- idempotency token ------------------------------------------------------------
    model = make_model("rest-json", op("POST", "/probe", "In"), {
        "In": struct_shape({"token": {"shape": "String", "idempotencyToken": True}})})
    add("in:member:idempotencyToken", "REQ", model,
        delete_path(model, ["shapes", "In", "members", "token", "idempotencyToken"]), inputs={})

    # ---- checksums --------------------------------------------------------------------
    for token, key in (("op:httpChecksum.requestChecksumRequired",
                        ("httpChecksum", {"requestChecksumRequired": True})),
                       ("op:httpChecksumRequired", ("httpChecksumRequired", True))):
        operation = op("POST", "/probe", "In")
        operation[key[0]] = key[1]
        model = make_model("rest-json", operation, {"In": struct_shape({"v": {"shape": "String"}})})
        add(token, "REQ", model, delete_path(model, ["operations", "Probe", key[0]]), inputs={"v": "x"})

    operation = op("POST", "/probe", "In",
                   httpChecksum={"requestAlgorithmMember": "Algo"})
    model = make_model("rest-json", operation, {
        "In": struct_shape({"v": {"shape": "String"},
                            "Algo": {"shape": "AlgoEnum", "location": "header",
                                     "locationName": "x-amz-sdk-checksum-algorithm"}}),
        "AlgoEnum": {"type": "string", "enum": ["CRC32", "SHA256"]}})
    add("op:httpChecksum.requestAlgorithmMember", "REQ", model,
        delete_path(model, ["operations", "Probe", "httpChecksum"]),
        inputs={"v": "x", "Algo": "CRC32"})

    operation = op("GET", "/probe", "In", "Out",
                   httpChecksum={"requestValidationModeMember": "Mode",
                                 "responseAlgorithms": ["CRC32"]})
    model = make_model("rest-json", operation, {
        "In": struct_shape({"Mode": {"shape": "ModeEnum", "location": "header",
                                     "locationName": "x-amz-checksum-mode"}}),
        "ModeEnum": {"type": "string", "enum": ["ENABLED"]},
        "Out": struct_shape({"name": {"shape": "String"}})})
    add("op:httpChecksum.requestValidationModeMember", "EXEC", model,
        delete_path(model, ["operations", "Probe", "httpChecksum"]),
        inputs={"Mode": "ENABLED"},
        note="against the stub's badsum scenario: validation ENABLED must fail the call")

    # ---- endpoint-rules parameter binding ----------------------------------------------
    model = make_model("rest-json", op("POST", "/probe", "In"), {
        "In": struct_shape({"bucket": {"shape": "String", "contextParam": {"name": "BucketName"}}})})
    model["__ruleset__"] = RULESET_PARAM
    add("member:contextParam", "REQ", model,
        delete_path(model, ["shapes", "In", "members", "bucket", "contextParam"]),
        inputs={"bucket": "b1"})

    operation = op("POST", "/probe", "In",
                   staticContextParams={"Flagged": {"value": True}})
    model = make_model("rest-json", operation, {"In": struct_shape({"v": {"shape": "String"}})})
    model["__ruleset__"] = RULESET_PARAM
    add("op:staticContextParams", "REQ", model,
        delete_path(model, ["operations", "Probe", "staticContextParams"]), inputs={"v": "x"})

    operation = op("POST", "/probe", "In",
                   operationContextParams={"BucketName": {"path": "nested.bucket"}})
    model = make_model("rest-json", operation, {
        "In": struct_shape({"nested": {"shape": "Nested"}}),
        "Nested": struct_shape({"bucket": {"shape": "String"}})})
    model["__ruleset__"] = RULESET_PARAM
    add("op:operationContextParams", "REQ", model,
        delete_path(model, ["operations", "Probe", "operationContextParams"]),
        inputs={"nested": {"bucket": "b1"}},
        note="the historical inert allowlist entry (accepted, bound nothing), regated, and now "
             "implemented: the JMESPath binding must change the resolved endpoint")

    # ---- request compression -----------------------------------------------------------
    # A body over the 10240-byte default threshold: with the trait it goes out gzipped
    # (Content-Encoding + different body bytes), without it as is.
    operation = op("POST", "/probe", "In", requestcompression={"encodings": ["gzip"]})
    model = make_model("rest-json", operation, {"In": struct_shape({"v": {"shape": "String"}})})
    add("op:requestcompression", "REQ", model,
        delete_path(model, ["operations", "Probe", "requestcompression"]), inputs={"v": "x" * 12000})

    # ---- endpoint operation ------------------------------------------------------------
    operation = op("POST", "/probe", "In", endpointoperation=True)
    model = make_model("rest-json", operation, {"In": struct_shape({"v": {"shape": "String"}})})
    add("op:endpointoperation", "REQ", model,
        delete_path(model, ["operations", "Probe", "endpointoperation"]), inputs={"v": "x"})

    # ---- HTTP methods: value tokens - the counterfactual varies the VALUE --------------
    for method in ("GET", "POST", "PUT", "DELETE", "HEAD"):
        counter = "POST" if method != "POST" else "GET"
        with_model = make_model("rest-json", op(method, "/probe", "In"),
                                {"In": struct_shape({"v": {"shape": "String",
                                                           "location": "querystring",
                                                           "locationName": "v"}})})
        without_model = make_model("rest-json", op(counter, "/probe", "In"),
                                   {"In": struct_shape({"v": {"shape": "String",
                                                              "location": "querystring",
                                                              "locationName": "v"}})})
        add(f"op:http.method:{method}", "REQ", with_model, without_model, inputs={"v": "x"},
            note="value token: the fixture varies the method itself")

    # ---- request timestamps -------------------------------------------------------------
    # explicit format vs the location default (json body default: unixTimestamp;
    # header default: rfc822) - picked so the pair always differs
    def ts_member_model(fmt, location=None):
        member = {"shape": "Timestamp"}
        if fmt:
            member["timestampFormat"] = fmt
        if location:
            member["location"] = location
            member["locationName"] = "x-eff-when"
        return make_model("rest-json", op("POST", "/probe", "In"),
                          {"In": struct_shape({"when": member})})

    def ts_shape_model(fmt, location=None):
        shape = {"type": "timestamp"}
        if fmt:
            shape["timestampFormat"] = fmt
        member = {"shape": "FmtTs"}
        if location:
            member["location"] = location
            member["locationName"] = "x-eff-when"
        return make_model("rest-json", op("POST", "/probe", "In"),
                          {"In": struct_shape({"when": member}), "FmtTs": shape})

    for level, builder in (("member", ts_member_model), ("shape", ts_shape_model)):
        add(f"in:{level}:timestampFormat:iso8601", "REQ", builder("iso8601"), builder(None),
            inputs={"when": ISO_TS})
        add(f"in:{level}:timestampFormat:rfc822", "REQ", builder("rfc822"), builder(None),
            inputs={"when": ISO_TS})
        add(f"in:{level}:timestampFormat:unixTimestamp", "REQ",
            builder("unixTimestamp", "header"), builder(None, "header"), inputs={"when": ISO_TS})

    # ---- streaming blobs / requiresLength: EQUIVALENT by implementation ----------------
    def blob_model(traits):
        blob = {"type": "blob"}
        blob.update(traits)
        return make_model("rest-json", op("POST", "/probe", "In"), {
            "In": struct_shape({"data": {"shape": "EffBlob"}}, payload="data"),
            "EffBlob": blob})

    add("in:shape:streaming", "EQUIV", blob_model({"streaming": True}), blob_model({}),
        inputs={"data": base64.b64encode(b"payload-bytes").decode()},
        note="streaming inputs are BOUNDED blobs: the body is sent whole either way")
    add("in:shape:requiresLength", "EQUIV",
        blob_model({"streaming": True, "requiresLength": True}), blob_model({"streaming": True}),
        inputs={"data": base64.b64encode(b"payload-bytes").decode()},
        note="Content-Length is always sent: bodies are buffered whole")
    model = make_model("rest-json", op("POST", "/probe", "In"), {
        "In": struct_shape({"data": {"shape": "Blob", "streaming": True}}, payload="data")})
    add("in:member:streaming", "EQUIV", model,
        delete_path(model, ["shapes", "In", "members", "data", "streaming"]),
        inputs={"data": base64.b64encode(b"payload-bytes").decode()},
        note="same as in:shape:streaming via a member reference")

    # ---- validation-bearing traits (ERR probes: one side must refuse) -------------------
    model = make_model("rest-json", op("POST", "/probe", "In"), {
        "In": struct_shape({"v": {"shape": "Enum"}}),
        "Enum": {"type": "string", "enum": ["A", "B"]}})
    add("shape:enum", "ERR", model, delete_path(model, ["shapes", "Enum", "enum"]),
        inputs={"v": "NOT_IN_ENUM"})

    model = make_model("rest-json", op("POST", "/probe", "In"), {
        "In": struct_shape({"u": {"shape": "U"}}),
        "U": struct_shape({"a": {"shape": "String"}, "b": {"shape": "String"}}, union=True)})
    add("shape:union", "ERR", model, delete_path(model, ["shapes", "U", "union"]),
        inputs={"u": {"a": "1", "b": "2"}})

    # ---- document shapes ----------------------------------------------------------------
    model = make_model("rest-json", op("POST", "/probe", "In", "DocOut"), {
        "In": struct_shape({"v": {"shape": "String"}}),
        "DocOut": struct_shape({"doc": {"shape": "Doc"}}),
        "Doc": {"type": "structure", "members": {}, "document": True}})
    add("shape:document", "TYPED", model, delete_path(model, ["shapes", "Doc", "document"]),
        response=(200, {"content-type": "application/json"},
                  b'{"doc": {"free": ["form", 1]}}'),
        note="a document keeps the tree plain; a memberless structure nests unknown wire "
             "keys under $unmodeled")

    # ---- response side ------------------------------------------------------------------
    model = make_model("rest-json", op("GET", "/probe", None, "Out"), {
        "Out": struct_shape({"code": {"shape": "Integer", "location": "statusCode"}})})
    add("out:member:location:statusCode", "PARSE", model,
        delete_path(model, ["shapes", "Out", "members", "code", "location"]),
        response=(206, {"content-type": "application/json"}, b"{}"))

    model = make_model("query", op("POST", "/", None, "WOut"), {
        "WOut": struct_shape({"v": {"shape": "String"}}, wrapper=True)})
    add("shape:wrapper", "EQUIV", model, delete_path(model, ["shapes", "WOut", "wrapper"]),
        response=(200, {"content-type": "text/xml"},
                  b'<ProbeResponse xmlns="https://eff.example/doc/">'
                  b"<ProbeResult><v>x</v></ProbeResult>"
                  b"<ResponseMetadata><RequestId>r</RequestId></ResponseMetadata>"
                  b"</ProbeResponse>"),
        note="operation.resultWrapper drives unwrapping; the shape marker itself adds nothing")

    xml_flat_response = (200, {"content-type": "application/xml"},
                         b"<ProbeResponse><items>a</items><items>b</items></ProbeResponse>")
    model = make_model("rest-xml", op("GET", "/probe", None, "XOut"), {
        "XOut": struct_shape({"items": {"shape": "FlatL"}}),
        "FlatL": {"type": "list", "member": {"shape": "String"}, "flattened": True}})
    add("out:member:flattened", "PARSE",
        # member-level flattened on the reference
        make_model("rest-xml", op("GET", "/probe", None, "XOut"), {
            "XOut": struct_shape({"items": {"shape": "PlainL", "flattened": True}}),
            "PlainL": {"type": "list", "member": {"shape": "String"}}}),
        make_model("rest-xml", op("GET", "/probe", None, "XOut"), {
            "XOut": struct_shape({"items": {"shape": "PlainL"}}),
            "PlainL": {"type": "list", "member": {"shape": "String"}}}),
        response=xml_flat_response)

    # response timestamps: explicit format vs default (json body: unixTimestamp)
    def out_ts_member_model(fmt):
        member = {"shape": "Timestamp"}
        if fmt:
            member["timestampFormat"] = fmt
        return make_model("rest-json", op("GET", "/probe", None, "TOut"),
                          {"TOut": struct_shape({"when": member})})

    def out_ts_shape_model(fmt):
        shape = {"type": "timestamp"}
        if fmt:
            shape["timestampFormat"] = fmt
        return make_model("rest-json", op("GET", "/probe", None, "TOut"),
                          {"TOut": struct_shape({"when": {"shape": "FmtTs"}}), "FmtTs": shape})

    iso_response = (200, {"content-type": "application/json"},
                    json.dumps({"when": ISO_TS}).encode())
    rfc_response = (200, {"content-type": "application/json"},
                    json.dumps({"when": "Fri, 02 Jan 2026 03:04:05 GMT"}).encode())
    # the canonical JSON tree keeps the wire string either way (parse_response shows no
    # difference); the trait's effect is in the TYPED decode, so these probe typed rows
    # against a primed stub response
    for level, builder in (("member", out_ts_member_model), ("shape", out_ts_shape_model)):
        # the response timestamp parser accepts EVERY rendering, so the explicit out-
        # direction format adds no decode behavior on JSON wires (the gate still refuses
        # the XML unixTimestamp case) - pinned as equivalences
        add(f"out:{level}:timestampFormat:iso8601", "TYPED_EQUIV", builder("iso8601"),
            builder(None), response=iso_response,
            note="lenient response timestamp parsing covers iso8601 without the trait")
        add(f"out:{level}:timestampFormat:rfc822", "TYPED_EQUIV", builder("rfc822"),
            builder(None), response=rfc_response,
            note="lenient response timestamp parsing covers rfc822 without the trait")

    # out streaming blobs: EQUIVALENT (a payload blob is the raw body either way)
    def out_blob_model(traits, member_trait=False):
        blob = {"type": "blob"}
        members = {"data": {"shape": "EffBlob"}}
        if member_trait:
            members["data"]["streaming"] = True
        else:
            blob.update(traits)
        return make_model("rest-json", op("GET", "/probe", None, "BOut"), {
            "BOut": struct_shape(members, payload="data"),
            "EffBlob": blob})

    blob_response = (200, {"content-type": "application/octet-stream"}, b"raw \x00 body")
    add("out:shape:streaming", "EQUIV", out_blob_model({"streaming": True}), out_blob_model({}),
        response=blob_response,
        note="a payload blob is the raw body, streaming trait or not (BOUNDED blob design)")
    add("out:member:streaming", "EQUIV", out_blob_model({}, member_trait=True), out_blob_model({}),
        response=blob_response, note="same via the member reference")

    # ---- event streams ------------------------------------------------------------------
    def frame(headers, payload):
        def one_header(name, value):
            out = bytes([len(name)]) + name.encode()
            out += bytes([7]) + struct.pack(">H", len(value)) + value.encode()
            return out
        header_bytes = b"".join(one_header(n, v) for n, v in headers)
        total = 12 + len(header_bytes) + len(payload) + 4
        prelude = struct.pack(">II", total, len(header_bytes))
        prelude_crc = struct.pack(">I", zlib.crc32(prelude))
        message = prelude + prelude_crc + header_bytes + payload
        return message + struct.pack(">I", zlib.crc32(message))

    event_body = frame([(":message-type", "event"), (":event-type", "thing"),
                        (":content-type", "application/json")], b'{"name":"a"}')
    event_response = (200, {"content-type": "application/vnd.amazon.eventstream"}, event_body)

    def stream_model(event_extra=None, member_extra=None, stream_trait=True):
        event_members = {"name": {"shape": "String"}}
        if member_extra:
            event_members.update(member_extra)
        event_shape = struct_shape(event_members, event=True)
        if event_extra:
            event_shape.update(event_extra)
        stream = struct_shape({"thing": {"shape": "Ev"}})
        if stream_trait:
            stream["eventstream"] = True
        return make_model("rest-json", op("POST", "/probe", None, "SOut"), {
            "SOut": struct_shape({"events": {"shape": "EvStream"}}),
            "EvStream": stream,
            "Ev": event_shape})

    add("out:shape:eventstream", "PARSE", stream_model(stream_trait=True),
        stream_model(stream_trait=False), response=event_response,
        note="without the trait the body is not an event stream and parses differently")
    # Event FRAMES self-describe on the wire (:event-type, :content-type, headers), so the
    # frame-to-row decode is model-independent by design: the event member traits are
    # EQUIVALENT pins, not effects.
    with_event = stream_model()
    without_event = copy.deepcopy(with_event)
    del without_event["shapes"]["EvStream"]["members"]["thing"]
    add("out:shape:event", "EQUIV", with_event, without_event, response=event_response,
        note="frames self-describe; decoding does not consult the event shape")

    payload_body = frame([(":message-type", "event"), (":event-type", "thing"),
                          (":content-type", "application/json")], b'{"inner":"deep"}')
    payload_response = (200, {"content-type": "application/vnd.amazon.eventstream"}, payload_body)
    with_payload = stream_model(member_extra={"data": {"shape": "PayloadStruct", "eventpayload": True}})
    with_payload["shapes"]["PayloadStruct"] = struct_shape({"inner": {"shape": "String"}})
    without_payload = delete_path(with_payload,
                                  ["shapes", "Ev", "members", "data", "eventpayload"])
    add("out:member:eventpayload", "EQUIV", with_payload, without_payload,
        response=payload_response,
        note="the frame's own :content-type drives the payload merge, not the member trait")

    header_body = frame([(":message-type", "event"), (":event-type", "thing"),
                         (":content-type", "application/json"), ("x-eff-h", "header-value")],
                        b'{"name":"a"}')
    header_response = (200, {"content-type": "application/vnd.amazon.eventstream"}, header_body)
    with_header = stream_model(member_extra={"h": {"shape": "String", "eventheader": True,
                                                   "locationName": "x-eff-h"}})
    without_header = delete_path(with_header, ["shapes", "Ev", "members", "h", "eventheader"])
    add("out:member:eventheader", "EQUIV", with_header, without_header, response=header_response,
        note="frame headers land in the row regardless; the trait adds no decode behavior")

    return fixtures


# ---------------------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------------------

VOLATILE_HEADER_PARTS = ("authorization", "x-amz-date", "amz-sdk", "user-agent", "x-amz-security-token")


def canonical_request(tree):
    request = (tree or {}).get("call_request") or {}
    headers = {k.lower(): v for k, v in (request.get("headers") or {}).items()
               if not any(part in k.lower() for part in VOLATILE_HEADER_PARTS)}
    return json.dumps({"method": request.get("method"), "url": request.get("url"),
                       "headers": headers, "body": request.get("body")}, sort_keys=True)


def main():
    duckdb_cli, extension, httpfs = default_paths()
    if not require_paths((duckdb_cli, extension, httpfs)):
        return 2
    suite = Suite()

    # the live table
    table_sql = ("SELECT to_json(t)::VARCHAR FROM (SELECT trait FROM aws_sdk_implemented_traits() "
                 "ORDER BY trait) t")
    table_out = run_duckdb_batch(duckdb_cli, extension, httpfs, [("table", table_sql)],
                                 create_secret=False)
    live_tokens = {row["trait"] for row in parse_rows(table_out.get("table", []))}
    suite.check("trait-table-read", len(live_tokens) > 50,
                f"could not read aws_sdk_implemented_traits(): {table_out.get('table')}")

    fixtures = build_fixtures()
    fixture_tokens = {f["token"] for f in fixtures}
    unclassified = live_tokens - INERT - fixture_tokens
    suite.check("every-token-classified", not unclassified,
                f"tokens in IMPLEMENTED_TRAITS with NO classification here - add an EFFECT "
                f"fixture, an EQUIV pin or an INERT justification: {sorted(unclassified)}")
    optional_tokens = {f["token"] for f in fixtures if f.get("optional")}
    stale = (INERT | fixture_tokens) - live_tokens - optional_tokens
    suite.check("no-stale-classifications", not stale,
                f"classified tokens no longer in the gate table (remove them): {sorted(stale)}")

    # materialize fixture models
    tmp = tempfile.mkdtemp(prefix="trait_effects_")
    cases = []
    exec_fixtures = []
    for index, fixture in enumerate(fixtures):
        if fixture["token"] not in live_tokens:
            continue
        for variant, model in (("w", fixture["with"]), ("o", fixture["without"])):
            service = f"eff{index}{variant}"
            model = copy.deepcopy(model)
            ruleset = model.pop("__ruleset__", None)
            model["metadata"]["endpointPrefix"] = service
            model["metadata"]["serviceId"] = service
            model["metadata"]["uid"] = f"{service}-2024-01-01"
            path = os.path.join(tmp, service, "2024-01-01")
            os.makedirs(path)
            with open(os.path.join(path, "service-2.json"), "w") as f:
                json.dump(model, f)
            if ruleset:
                with open(os.path.join(path, "endpoint-rule-set-1.json"), "w") as f:
                    json.dump(ruleset, f)
            key = f"{index}-{variant}"
            probe = fixture["probe"]
            if probe == "EQUIV":
                # an EQUIV pin probes like REQ (dry_run) or PARSE depending on its fixture
                probe = "PARSE" if fixture["response"] else "REQ"
            if probe in ("REQ", "ERR"):
                inputs_sql = sql_quote(json.dumps(fixture["inputs"] or {}))
                cases.append((key, f"SELECT to_json(t)::VARCHAR FROM (SELECT aws_sdk_call("
                                   f"'{service} probe', inputs := {inputs_sql}, options := {{dry_run: true, "
                                   f"models_source: {sql_quote(tmp)}}})::JSON AS v) t"))
            elif probe == "PARSE":
                status, headers, body = fixture["response"]
                cases.append((key, f"SELECT to_json(t)::VARCHAR FROM (SELECT aws_sdk_parse_response("
                                   f"'{service} probe', {status}, {sql_quote(json.dumps(headers))}, "
                                   f"{sql_quote(base64.b64encode(body).decode())}, true, "
                                   f"{sql_quote(tmp)})::JSON AS v) t"))
            elif probe in ("EXEC", "TYPED", "TYPED_EQUIV"):
                exec_fixtures.append((key, service, fixture, probe))

    outputs = run_duckdb_batch(duckdb_cli, extension, httpfs, cases)
    suite.check("batch-completed", "__end__" in outputs, "the probe batch died")

    # EXEC/TYPED fixtures run against the stub: checksum validation and typed response
    # decoding need a real response on the wire
    if exec_fixtures:
        stub = Stub()
        stub.wait_ready()
        try:
            nonce = uuid.uuid4().hex[:8]
            exec_cases = []
            for key, service, fixture, probe in exec_fixtures:
                inputs_sql = sql_quote(json.dumps(fixture["inputs"] or {}))
                if probe == "EXEC":
                    endpoint = f"{stub.base}/badsum.{nonce}{key.replace('-', '')}"
                    exec_cases.append((key, f"SELECT to_json(t)::VARCHAR FROM (SELECT aws_sdk_call("
                                            f"'{service} probe', inputs := {inputs_sql}, options := "
                                            f"{{endpoint: '{endpoint}', retry: 0, "
                                            f"models_source: {sql_quote(tmp)}}})::JSON AS v) t"))
                else:  # TYPED/TYPED_EQUIV: prime the stub with the fixture's response, decode typed rows
                    status, headers, body = fixture["response"]
                    scenario = f"primed.{nonce}{key.replace('-', '')}"
                    stub.prime(scenario, body, status=status,
                               content_type=headers.get("content-type", "application/json"))
                    exec_cases.append((key, f"SELECT to_json(t)::VARCHAR FROM (FROM aws_sdk_call("
                                            f"'{service} probe', options := {{endpoint: "
                                            f"'{stub.base}/{scenario}', retry: 0, "
                                            f"models_source: {sql_quote(tmp)}}})) t"))
            exec_outputs = run_duckdb_batch(duckdb_cli, extension, httpfs, exec_cases)
            # Every sub-batch proves its own completion: outputs.update() would otherwise
            # keep the FIRST batch's __end__ sentinel even when this one died, and the
            # equivalence pins below would compare two absent outputs.
            suite.check("exec-batch-completed", "__end__" in exec_outputs,
                        "the exec/typed probe sub-batch died")
            outputs.update(exec_outputs)
        finally:
            stub.stop()

    def observable(fixture, key, service):
        lines = outputs.get(key, [])
        rows = parse_rows(lines)
        text = "\n".join(lines).strip()
        probe = fixture["probe"]
        if probe == "EQUIV":
            probe = "PARSE" if fixture["response"] else "REQ"
        if probe == "ERR":
            return "error" if not rows else "accepted"
        if probe == "EXEC":
            if not rows:
                return "error:" + text[:120]
            status = (rows[0].get("v") or {}).get("call_status") or {}
            return json.dumps({"ok": status.get("ok"), "code": status.get("code")})
        if probe in ("TYPED", "TYPED_EQUIV"):
            if not rows:
                return "error:" + text[:120]
            normalized = []
            for row in rows:
                row = dict(row)
                status = dict(row.get("call_status") or {})
                row["call_status"] = {"ok": status.get("ok"), "code": status.get("code")}
                normalized.append(row)
            return json.dumps(normalized, sort_keys=True)
        if not rows:
            return "error:" + text[:120]
        tree = rows[0].get("v")
        if probe == "REQ":
            # the per-variant service name leaks into the URL/host: neutralize it so a
            # host difference alone never counts as an effect
            return canonical_request(tree).replace(service, "SVC")
        return json.dumps(tree, sort_keys=True)

    for index, fixture in enumerate(fixtures):
        token = fixture["token"]
        if token not in live_tokens:
            continue
        with_obs = observable(fixture, f"{index}-w", f"eff{index}w")
        without_obs = observable(fixture, f"{index}-o", f"eff{index}o")
        note = f" ({fixture['note']})" if fixture["note"] else ""
        if fixture["probe"] in ("EQUIV", "TYPED_EQUIV"):
            # Two identical ERRORS (or two absent outputs) satisfy string equality while
            # probing nothing: an equivalence pin only holds when BOTH sides produced a
            # real observable.
            both_produced = not with_obs.startswith("error:") and not without_obs.startswith("error:")
            if both_produced:
                detail = (f"the EQUIVALENT claim broke{note}: with={with_obs[:200]} "
                          f"without={without_obs[:200]}")
            else:
                detail = (f"vacuous equivalence{note}: an output is missing or errored - "
                          f"with={with_obs[:200]} without={without_obs[:200]}")
            suite.check(f"equivalent:{token}", both_produced and with_obs == without_obs, detail)
        else:
            suite.check(f"effect:{token}", with_obs != without_obs,
                        f"NO OBSERVABLE EFFECT{note}: the gate admits this token but removing "
                        f"it changes nothing - an inert allowlist entry. "
                        f"observable={with_obs[:200]}")

    # ---- malformed-model sanity: models_source is user input, so a malformed model must be
    # a catchable error, never an internal error that invalidates the whole database -------
    malformed = {
        "uri-label-unbound": make_model("rest-json", op("POST", "/probe/{v}", "In"), {
            "In": struct_shape({"other": {"shape": "String"}})}),
        "hostprefix-label-unbound": make_model(
            "rest-json", op("POST", "/probe", "In", endpoint={"hostPrefix": "{nope}."}),
            {"In": struct_shape({"v": {"shape": "String"}})}),
        "dangling-shape-ref": make_model("rest-json", op("POST", "/probe", "In"), {
            "In": struct_shape({"v": {"shape": "NoSuchShape"}})}),
    }
    sanity_cases = []
    for name, model in malformed.items():
        service = "bad" + name.replace("-", "")[:12]
        path = os.path.join(tmp, service, "2024-01-01")
        os.makedirs(path)
        with open(os.path.join(path, "service-2.json"), "w") as f:
            model = copy.deepcopy(model)
            model["metadata"]["endpointPrefix"] = service
            model["metadata"]["serviceId"] = service
            json.dump(model, f)
        sanity_cases.append((name, f"SELECT aws_sdk_call('{service} probe', inputs := "
                                   f"{sql_quote(json.dumps({'v': 'x', 'other': 'x'}))}, options := "
                                   f"{{dry_run: true, models_source: {sql_quote(tmp)}}})::JSON::VARCHAR"))
        sanity_cases.append((name + ":alive", "SELECT to_json(t)::VARCHAR FROM (SELECT 1 AS alive) t"))
    sanity_out = run_duckdb_batch(duckdb_cli, extension, httpfs, sanity_cases, create_secret=False)
    for name in malformed:
        text = "\n".join(sanity_out.get(name, []))
        alive = parse_rows(sanity_out.get(name + ":alive", [])) == [{"alive": 1}]
        suite.check(f"malformed-model:{name}",
                    alive and "INTERNAL" not in text and "FATAL" not in text,
                    "a malformed model (models_source is user input) must raise a catchable "
                    f"error and leave the database usable; got {text[:200]}")
    return suite.finish()


if __name__ == "__main__":
    sys.exit(main())
