"""Shared pieces of the aws_sdk_call conformance harness.

- loading C2J service models from a botocore data directory
- the deterministic input generator (one canonical value per type)
- request canonicalization (method/url/headers/body) for the comparer

The harness measures the aws_sdk_call interpreter against botocore as the oracle: for the
same (service, operation, generated inputs, region, fake static credentials) both sides
produce the HTTP request they would send; signature-dependent material is stripped and the
rest must match. See README.md.
"""

import base64
import json
import os
import urllib.parse
from xml.etree import ElementTree

REGION = "eu-central-1"
ACCESS_KEY = "AKIDEXAMPLE"
SECRET_KEY = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
FIXED_TIMESTAMP = "2026-01-02T03:04:05Z"
FIXED_TOKEN = "00000000-0000-4000-8000-000000000000"
RECURSION_CAP = 3

# botocore's protocol resolution order (botocore.PRIORITY_ORDERED_SUPPORTED_PROTOCOLS):
# when metadata carries a "protocols" list, the first supported one wins.
PROTOCOL_PRIORITY = ["json", "rest-json", "rest-xml", "smithy-rpc-v2-cbor", "query", "ec2"]

# Headers that depend on signing, the transport, or the SDK build - not on the model.
VOLATILE_HEADERS = {
    "authorization",
    "x-amz-date",
    "x-amz-content-sha256",
    "x-amz-security-token",
    "user-agent",
    "content-length",
    "amz-sdk-invocation-id",
    "amz-sdk-request",
    "expect",
    "accept-encoding",
    "transfer-encoding",
    "host",  # implied by the URL, which is compared on its own
}


def latest_api_version(service_dir):
    versions = sorted(d for d in os.listdir(service_dir) if os.path.isdir(os.path.join(service_dir, d)))
    return versions[-1] if versions else None


def iter_services(data_path, only=None):
    for service in sorted(os.listdir(data_path)):
        service_dir = os.path.join(data_path, service)
        if not os.path.isdir(service_dir):
            continue
        if only and service not in only:
            continue
        version = latest_api_version(service_dir)
        if not version:
            continue
        model_path = os.path.join(service_dir, version, "service-2.json")
        if os.path.exists(model_path):
            yield service, version, model_path


def load_model(model_path):
    with open(model_path) as f:
        return json.load(f)


def resolved_protocol(model):
    md = model.get("metadata", {})
    protocols = md.get("protocols")
    if protocols:
        for candidate in PROTOCOL_PRIORITY:
            if candidate in protocols:
                return candidate
    return md.get("protocol", "")


# ---------------------------------------------------------------------------
# Input generation
# ---------------------------------------------------------------------------


class Unbuildable(Exception):
    """The generator cannot produce a valid input for this operation (and why)."""


def _shape(model, name):
    try:
        return model["shapes"][name]
    except KeyError:
        raise Unbuildable(f"dangling shape reference '{name}'")


def generate_shape(model, shape_name, path, required=True, pad_min=False):
    """The canonical JSON value for a shape; None when an optional member is dropped
    (recursion cap). Raises Unbuildable when a required member cannot be produced.
    pad_min pads generated strings to the shape's `min` length (an endpoint that
    actually parses inputs - moto - rejects 'x1' where the model demands more, e.g.
    S3's 3-character bucket minimum); the default keeps the request sweep's exact
    historical inputs."""
    shape = _shape(model, shape_name)
    stype = shape.get("type")
    if path.count(shape_name) >= RECURSION_CAP:
        if required:
            raise Unbuildable(f"required recursion beyond cap at '{shape_name}'")
        return None
    path = path + [shape_name]

    if shape.get("document"):
        return {"k": 1}
    if stype == "structure":
        if shape.get("eventstream"):
            raise Unbuildable("input event stream (bidirectional)")
        members = shape.get("members", {})
        result = {}
        if shape.get("union"):
            # Exactly one member: the first in model-file order that can be produced.
            for mname, member in members.items():
                try:
                    value = generate_shape(model, member["shape"], path, required=True, pad_min=pad_min)
                except Unbuildable:
                    continue
                result[mname] = value
                return result
            raise Unbuildable(f"no producible member for union '{shape_name}'")
        required_names = set(shape.get("required", []))
        for mname, member in members.items():
            if member.get("idempotencyToken"):
                result[mname] = FIXED_TOKEN
                continue
            value = generate_shape(model, member["shape"], path, required=mname in required_names, pad_min=pad_min)
            if value is not None:
                result[mname] = value
        return result
    if stype == "list":
        element = generate_shape(model, shape["member"]["shape"], path, required=required, pad_min=pad_min)
        return [] if element is None else [element]
    if stype == "map":
        value = generate_shape(model, shape["value"]["shape"], path, required=required, pad_min=pad_min)
        return {} if value is None else {"k1": value}
    if stype in ("string", "character"):
        enum = shape.get("enum")
        if enum:
            return enum[0]
        value = "x1"
        if pad_min and isinstance(shape.get("min"), int) and shape["min"] > len(value):
            value = value + "x" * (shape["min"] - len(value))
        return value
    if stype in ("integer", "long", "short", "byte"):
        return 1
    if stype in ("float", "double", "bigdecimal"):
        return 1.0
    if stype == "boolean":
        return True
    if stype == "blob":
        return base64.b64encode(b"x1").decode()  # JSON form; sides convert as needed
    if stype == "timestamp":
        return FIXED_TIMESTAMP
    raise Unbuildable(f"shape type '{stype}' of '{shape_name}'")


def generate_inputs(model, operation, pad_min=False):
    """The canonical JSON input tree for an operation ({} for no input)."""
    input_ref = operation.get("input")
    if not input_ref:
        return {}
    return generate_shape(model, input_ref["shape"], [], pad_min=pad_min)


def input_has_eventstream(model, operation):
    input_ref = operation.get("input")
    if not input_ref:
        return False
    seen = set()

    def walk(name):
        if name in seen or name not in model["shapes"]:
            return False
        seen.add(name)
        shape = model["shapes"][name]
        if shape.get("eventstream"):
            return True
        for member in shape.get("members", {}).values():
            if walk(member["shape"]):
                return True
        for key in ("member", "key", "value"):
            if key in shape and walk(shape[key]["shape"]):
                return True
        return False

    return walk(input_ref["shape"])


# ---------------------------------------------------------------------------
# Canonicalization
# ---------------------------------------------------------------------------


def unwrap_aws_chunked(request):
    """Undo botocore's aws-chunked framing in place, so streaming uploads compare.

    For a checksummed STREAMING upload over https botocore frames the body as aws-chunked
    with the checksum in a trailer (Content-Encoding: aws-chunked, X-Amz-Trailer,
    X-Amz-Decoded-Content-Length, x-amz-content-sha256: STREAMING-UNSIGNED-PAYLOAD-TRAILER).
    aws_sdk_call DELIBERATELY sends the same payload whole - a normal SigV4 payload hash and
    the checksum as an up-front header - because S3 and every other service accept a plain
    signed PUT; the framing is an SDK transport choice, not a wire requirement. To compare
    the two, the oracle's framing is unwrapped: chunks are joined back into the raw payload,
    each trailer checksum becomes a plain header, and the framing-only headers are dropped.
    The checksum VALUE therefore still must match byte-for-byte, trailer or header.
    """
    headers = request["headers"]
    encoding_name = next((name for name in headers if name.lower() == "content-encoding"), None)
    if encoding_name is None or "aws-chunked" not in headers[encoding_name]:
        return
    body = request["body"]
    if isinstance(body, str):
        body = body.encode()
    payload = b""
    offset = 0
    while True:
        line_end = body.index(b"\r\n", offset)
        size = int(body[offset:line_end], 16)
        offset = line_end + 2
        if size == 0:
            break
        payload += body[offset : offset + size]
        offset = offset + size + 2  # the chunk's own trailing CRLF
    for line in body[offset:].split(b"\r\n"):
        if b":" in line:
            name, _, value = line.partition(b":")
            headers[name.decode()] = value.decode()
    request["body"] = payload

    tokens = [t.strip() for t in headers[encoding_name].split(",") if t.strip() != "aws-chunked"]
    if tokens:
        headers[encoding_name] = ",".join(tokens)
    else:
        del headers[encoding_name]
    for name in list(headers):
        if name.lower() in ("x-amz-trailer", "x-amz-decoded-content-length"):
            del headers[name]


def canonical_url(url):
    """scheme://host + path (raw) + sorted raw query parameters."""
    parts = urllib.parse.urlsplit(url)
    query = "&".join(sorted(parts.query.split("&"))) if parts.query else ""
    netloc = parts.netloc
    # Default ports are not semantic.
    for scheme, port in (("https", ":443"), ("http", ":80")):
        if parts.scheme == scheme and netloc.endswith(port):
            netloc = netloc[: -len(port)]
    path = parts.path or "/"
    return f"{parts.scheme}://{netloc}{path}" + (f"?{query}" if query else "")


def canonical_headers(headers):
    """{lowercase-name: value} minus the signature/transport-dependent ones."""
    result = {}
    for name, value in headers.items():
        lname = name.lower()
        if lname in VOLATILE_HEADERS:
            continue
        if isinstance(value, bytes):
            value = value.decode("utf-8", "replace")
        result[lname] = value.strip()
    return result


def _normalize_numbers(node):
    """JSON numbers compare by value: encoders differ on '1' vs '1.0' for integral floats."""
    if isinstance(node, bool):
        return node
    import math
    if isinstance(node, float) and math.isfinite(node) and node == int(node) and abs(node) < 2**53:
        return int(node)
    if isinstance(node, dict):
        return {k: _normalize_numbers(v) for k, v in node.items()}
    if isinstance(node, list):
        return [_normalize_numbers(v) for v in node]
    return node


def canonical_xml(data):
    try:
        element = ElementTree.fromstring(data)
    except ElementTree.ParseError:
        return None

    def render(node):
        attrs = "".join(f" {k}={v!r}" for k, v in sorted(node.attrib.items()))
        rendered_children = [render(child) for child in node]
        sorted_note = ""
        if len(rendered_children) > 1 and all(child.tag == "entry" for child in node):
            # A run of literally-named <entry> siblings is a C2J MAP, the one genuinely
            # unordered XML collection here: the DuckDB side's canonical tree iterates map
            # keys alphabetically while botocore keeps the caller's dict order, so entry
            # order is representation, not wire meaning. The annotation says the sort
            # happened (and over what), so a printed diff shows it. Everything else -
            # including lists whose element name merely ENDS in "entry" - is an
            # xs:sequence and stays order-compared, and text (whitespace included)
            # compares exactly.
            rendered_children = sorted(rendered_children)
            sorted_note = f"<!--sorted {len(rendered_children)} entry siblings-->"
        # Leaf text compares EXACTLY (whitespace in a value is the value - stripping it
        # used to hide real differences). Whitespace-only text around child elements is
        # pretty-printing, not content, and is dropped; non-whitespace mixed content stays.
        def content(textval, has_children):
            if textval is None:
                return ""
            if has_children and textval.strip() == "":
                return ""
            return textval
        pieces = [content(node.text, len(node) > 0)]
        pieces.extend(rendered_children)
        for child in node:
            pieces.append(content(child.tail, True))
        return f"<{node.tag}{attrs}>{sorted_note}{''.join(pieces)}</{node.tag}>"

    return render(element)


def canonical_body(body, content_type, structured=False):
    """A comparable rendering of a request body, by content type. `structured` says the
    body is a MODELED document the service parses (a structure payload / the serialized
    input shape), where encoder whitespace and key order are representation - without it,
    a body behind a non-JSON content type is opaque bytes even when it parses as JSON."""
    if body is None:
        body = b""
    if isinstance(body, str):
        body = body.encode()
    if not body:
        return ""
    ct = (content_type or "").lower()
    if structured and "json" not in ct and "xml" not in ct and "cbor" not in ct and "form" not in ct:
        # A structured payload under a caller-set content type: normalize by what it IS.
        try:
            parsed = _normalize_numbers(json.loads(body))
            return "json:" + json.dumps(parsed, sort_keys=True, separators=(",", ":"))
        except (ValueError, UnicodeDecodeError):
            pass
        rendered = canonical_xml(body)
        if rendered is not None:
            return "xml:" + rendered
    if "json" in ct:
        try:
            parsed = _normalize_numbers(json.loads(body))
            return "json:" + json.dumps(parsed, sort_keys=True, separators=(",", ":"))
        except (ValueError, UnicodeDecodeError):
            pass
    if "x-www-form-urlencoded" in ct:
        # SigV2 services (sdb) carry their signature as form parameters; those are the
        # form-body equivalent of the stripped Authorization/X-Amz-Date headers. Everything
        # else compares as the RAW BYTES: parameter order (Action, Version, then the
        # caller's member order) and encoding ('+' for a space) are part of the wire
        # contract the interpreter mirrors byte-for-byte, so no re-sort/re-encode may
        # soften the comparison.
        sigv2 = {"AWSAccessKeyId", "Signature", "SignatureMethod", "SignatureVersion", "Timestamp", "SecurityToken"}
        pairs = [kv for kv in body.decode().split("&") if kv.split("=", 1)[0] not in sigv2]
        return "form:" + "&".join(pairs)
    if "xml" in ct or body[:1] == b"<":
        rendered = canonical_xml(body)
        if rendered is not None:
            return "xml:" + rendered
    if "cbor" in ct:
        decoded = decode_cbor(body)
        return "cbor:" + json.dumps(decoded, sort_keys=True, separators=(",", ":"), default=str)
    # A body behind a non-JSON content type is OPAQUE, even when it happens to parse as
    # JSON: normalizing it (sorted keys, numeric folding) would hide byte differences in
    # payloads the service treats as bytes.
    try:
        return "raw:" + body.decode()
    except UnicodeDecodeError:
        return "rawb64:" + base64.b64encode(body).decode()


# ---------------------------------------------------------------------------
# A small CBOR decoder (RFC 8949 subset the AWS protocols use), for the comparer
# ---------------------------------------------------------------------------


def decode_cbor(data):
    value, offset = _cbor_item(data, 0)
    if offset != len(data):
        # Trailing bytes would mean a framing bug; surface it in the comparison.
        return [value, f"<trailing {len(data) - offset} bytes>"]
    return value


def _cbor_head(data, offset):
    initial = data[offset]
    major, info = initial >> 5, initial & 0x1F
    offset += 1
    if info < 24:
        return major, info, offset
    if info == 24:
        return major, data[offset], offset + 1
    if info == 25:
        return major, int.from_bytes(data[offset : offset + 2], "big"), offset + 2
    if info == 26:
        return major, int.from_bytes(data[offset : offset + 4], "big"), offset + 4
    if info == 27:
        return major, int.from_bytes(data[offset : offset + 8], "big"), offset + 8
    if info == 31:
        return major, None, offset  # indefinite length
    raise ValueError(f"bad CBOR additional info {info}")


def _cbor_item(data, offset):
    import math
    import struct

    initial = data[offset]
    major = initial >> 5
    info = initial & 0x1F
    if major == 7:
        offset += 1
        if info == 20:
            return False, offset
        if info == 21:
            return True, offset
        if info == 22:
            return None, offset
        if info == 23:
            return "<undefined>", offset
        if info == 25:
            (half,) = struct.unpack(">e", data[offset : offset + 2])
            return half, offset + 2
        if info == 26:
            (single,) = struct.unpack(">f", data[offset : offset + 4])
            return single, offset + 4
        if info == 27:
            (double,) = struct.unpack(">d", data[offset : offset + 8])
            return double, offset + 8
        if info == 31:
            raise ValueError("unexpected CBOR break")
        return f"<simple {info}>", offset + 1 if info == 24 else offset
    major, length, offset = _cbor_head(data, offset)
    if major == 0:
        return length, offset
    if major == 1:
        return -1 - length, offset
    if major == 2 or major == 3:
        if length is None:  # indefinite: concatenate the raw chunks until break
            joined = b""
            while data[offset] != 0xFF:
                _, chunk_length, offset = _cbor_head(data, offset)
                joined += data[offset : offset + chunk_length]
                offset += chunk_length
            offset += 1
            if major == 3:
                return joined.decode(), offset
            # Tag the kind: a byte string must never compare equal to a text string that
            # happens to spell its base64 form.
            return {"$bytes": base64.b64encode(joined).decode()}, offset
        raw = data[offset : offset + length]
        offset += length
        if major == 3:
            return raw.decode(), offset
        return {"$bytes": base64.b64encode(raw).decode()}, offset
    if major == 4:
        items = []
        if length is None:
            while data[offset] != 0xFF:
                item, offset = _cbor_item(data, offset)
                items.append(item)
            offset += 1
        else:
            for _ in range(length):
                item, offset = _cbor_item(data, offset)
                items.append(item)
        return items, offset
    if major == 5:
        result = {}
        if length is None:
            while data[offset] != 0xFF:
                key, offset = _cbor_item(data, offset)
                value, offset = _cbor_item(data, offset)
                result[str(key)] = value
            offset += 1
        else:
            for _ in range(length):
                key, offset = _cbor_item(data, offset)
                value, offset = _cbor_item(data, offset)
                result[str(key)] = value
        return result, offset
    if major == 6:  # tag: render tag 1 (epoch time) transparently, keep others visible
        value, offset = _cbor_item(data, offset)
        if length == 1:
            return {"<epoch>": value}, offset
        return {f"<tag {length}>": value}, offset
    raise ValueError(f"bad CBOR major type {major}")
