"""The botocore side of the conformance harness: for (service, operation, generated
inputs) produce the request botocore would send - method, endpoint-resolved URL, headers,
body - without anything leaving the machine (the before-send hook short-circuits the
transport).

Run the harness with AWS_DATA_PATH pointing at the same botocore/data checkout the DuckDB
side reads through aws_sdk_models_source, so both sides interpret the same model revision.
"""

import base64
import datetime

import botocore.session
from botocore import xform_name
from botocore.awsrequest import AWSResponse
from botocore.config import Config

from common import ACCESS_KEY, REGION, SECRET_KEY, Unbuildable


class OracleError(Exception):
    """botocore could not build the request from the generated input."""


def make_session():
    return botocore.session.get_session()


def make_client(session, service):
    config = Config(
        parameter_validation=False,
        retries={"max_attempts": 1},
        # The interpreter's semantic: checksums go on the wire when the operation requires
        # them. botocore's default ('when_supported') would add one to every capable op.
        request_checksum_calculation="when_required",
        response_checksum_validation="when_required",
    )
    client = session.create_client(
        service,
        region_name=REGION,
        aws_access_key_id=ACCESS_KEY,
        aws_secret_access_key=SECRET_KEY,
        config=config,
    )
    # When AWS_DATA_PATH points at a model checkout, botocore treats endpoints.json as
    # "customized" and injects the LEGACY endpoints.json resolution as the SDK::Endpoint
    # builtin, overriding the endpoint ruleset. The harness wants default behavior (the
    # ruleset decides), so drop that builtin unless the caller really set an endpoint.
    resolver = getattr(client, "_ruleset_resolver", None)
    if resolver is not None and getattr(resolver, "_builtins", None):
        resolver._builtins["SDK::Endpoint"] = None
    return client


def _to_python(model, shape_name, node, path):
    """JSON canonical tree -> the python values botocore's serializer expects."""
    shape = model["shapes"][shape_name]
    stype = shape.get("type")
    if shape.get("document"):
        return node
    if stype == "structure":
        members = shape.get("members", {})
        return {
            name: _to_python(model, members[name]["shape"], value, path)
            for name, value in node.items()
            if name in members
        }
    if stype == "list":
        return [_to_python(model, shape["member"]["shape"], item, path) for item in node]
    if stype == "map":
        value_shape = shape["value"]["shape"]
        return {key: _to_python(model, value_shape, value, path) for key, value in node.items()}
    if stype == "blob":
        return base64.b64decode(node)
    if stype == "timestamp":
        return datetime.datetime.strptime(node, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    return node


def oracle_request(client, model, operation_name, inputs_json):
    """The AWSPreparedRequest botocore would send, captured at before-send."""
    operation = model["operations"][operation_name]
    params = {}
    if operation.get("input"):
        params = _to_python(model, operation["input"]["shape"], inputs_json, [])

    captured = {}

    def _capture(request, **kwargs):
        captured["request"] = request
        return AWSResponse(request.url, 200, {}, b"")

    handler_id = f"conformance-{operation_name}"
    client.meta.events.register("before-send.*", _capture, unique_id=handler_id)
    try:
        getattr(client, xform_name(operation_name))(**params)
    except Exception as ex:  # noqa: BLE001 - response parsing of the fake 200 may fail
        if "request" not in captured:
            raise OracleError(f"{type(ex).__name__}: {ex}") from ex
    finally:
        client.meta.events.unregister("before-send.*", unique_id=handler_id)
    if "request" not in captured:
        raise OracleError("request was never sent (no before-send)")
    request = captured["request"]
    body = request.body
    if hasattr(body, "read"):
        body = body.read()
    return {
        "method": request.method,
        "url": request.url,
        "headers": dict(request.headers.items()),
        "body": body if body is not None else b"",
    }
