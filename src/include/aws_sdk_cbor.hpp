#pragma once

//===--------------------------------------------------------------------===//
// A small CBOR (RFC 8949) encoder/decoder for the smithy-rpc-v2-cbor protocol.
// Internal to the aws_sdk_call interpreter: the encoder walks the canonical
// JSON tree alongside the C2J shapes; the decoder produces the canonical JSON
// tree back (blobs as base64 strings, tag-1 timestamps as epoch-second numbers).
//===--------------------------------------------------------------------===//

#include "aws_sdk_models.hpp"

#include <aws/core/utils/json/JsonSerializer.h>

namespace duckdb {

//! Canonical JSON tree -> CBOR request body bytes for the operation's input shape.
string AwsCborFromCanonical(const AwsServiceModel &model, const string &shape_name, Aws::Utils::Json::JsonView node);

//! CBOR response body -> the canonical JSON tree (shape-free: maps keep their wire keys,
//! which rpc-v2-cbor defines as the member names; byte strings become base64 strings,
//! tag-1 timestamps become epoch-second numbers). Throws InvalidInputException on
//! malformed CBOR.
Aws::Utils::Json::JsonValue AwsCborToJson(const string &body);

} // namespace duckdb
