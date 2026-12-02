#pragma once

//===--------------------------------------------------------------------===//
// Internal to the aws_sdk_call interpreter: the unsigned-request representation
// and helpers shared by the protocol serializers. 'json' and 'rest-json' live in
// aws_sdk_interpreter.cpp; 'query' and 'rest-xml' in aws_sdk_xml_protocols.cpp.
// Nothing here is for consumers - include aws_sdk_call.hpp instead.
//===--------------------------------------------------------------------===//

#include "aws_sdk_models.hpp"

#include <aws/core/utils/json/JsonSerializer.h>

namespace duckdb {

//! How a path part is added to the URI, mirroring what the SDK's generated clients do: literal
//! template text via AddPathSegments, a {label} value via AddPathSegment (one segment, inner '/'
//! percent-encoded), a greedy {label+} value via AddPathSegments ('/' kept as separators).
enum class PathPartKind : uint8_t { LITERAL, SEGMENT, GREEDY };

struct UnsignedRequest {
	string method;
	vector<pair<PathPartKind, string>> path_parts;
	vector<pair<string, string>> query;
	//! Value-less query keys from the requestUri template ("/{Bucket}?tagging"): S3 sends the
	//! bare key, no '=' - matching the SDK byte-for-byte keeps signatures comparable.
	vector<string> bare_query_keys;
	vector<pair<string, string>> headers;
	string body;
	bool has_body = false;
	//! S3 virtual-host addressing: when set, this bucket becomes the leftmost host label
	//! (bucket.s3.region...) instead of the first path segment.
	string host_prefix;
};

//! Serialize one canonical-JSON scalar for a uri/querystring/header slot or a form value.
//! Timestamps follow `format_override` (the member's timestampFormat), else the shape's
//! timestampFormat, else the location default `where` implies (RFC822 in headers, ISO8601
//! elsewhere).
string AwsJsonScalarToText(Aws::Utils::Json::JsonView node, const AwsShape &shape, const char *where,
                           const string &format_override = string());

//! json/rest-json bodies carry timestamps as epoch-second numbers unless an explicit
//! timestampFormat demands a string rendering; this walks the canonical tree alongside the
//! shape and rewrites every such timestamp.
Aws::Utils::Json::JsonValue AwsTransformJsonBodyTimestamps(const AwsServiceModel &model, const string &shape_name,
                                                           Aws::Utils::Json::JsonView node,
                                                           const string &member_format = string());

//! Split a requestUri template into literal parts and {label} / {label+} placeholder values.
void AwsExpandRequestUri(const string &uri_template, const AwsShape &input_shape, Aws::Utils::Json::JsonView inputs,
                         const AwsServiceModel &model, vector<pair<PathPartKind, string>> &parts);

//! The model's default endpoint for a region (no env/options override applied):
//! https://<endpointPrefix>.<region>.<partition dnsSuffix>
string AwsDefaultEndpoint(const AwsServiceModel &model, const string &region);

//! 'query' protocol: POST /, Action/Version plus the C2J-flattened input as a form-encoded body.
UnsignedRequest BuildAwsQueryRequest(const AwsServiceModel &model, const AwsOperation &operation,
                                     Aws::Utils::Json::JsonView inputs);

//! 'rest-xml' protocol: uri/querystring/header members like rest-json, XML payload body,
//! request checksum where the operation demands one, S3 virtual-host addressing when
//! `endpoint_url` is the model's default endpoint.
UnsignedRequest BuildAwsRestXmlRequest(const AwsServiceModel &model, const AwsOperation &operation,
                                       Aws::Utils::Json::JsonView inputs, const string &endpoint_url,
                                       const string &region);

//! Parse an XML response body into the canonical JSON tree of the operation's output shape
//! (query: unwraps <OpResponse>/<resultWrapper>; rest-xml: the root element is the output
//! structure, or its payload member when the output declares one). Throws InvalidInputException
//! on malformed XML.
Aws::Utils::Json::JsonValue AwsXmlResponseToJson(const AwsServiceModel &model, const AwsOperation &operation,
                                                 const string &body);

//! Parse an XML error body - <ErrorResponse><Error><Code>/<Message> (query) or S3's bare
//! <Error><Code>/<Message> - into its parts. False when the body is not one of those shapes.
bool ParseAwsXmlErrorBody(const string &body, string &code, string &message, string &request_id);

//! Base64 of the big-endian CRC-64/NVMe of `data` - the x-amz-checksum-crc64nvme value the
//! AWS SDK (1.11.820) computes for checksum-required operations.
string AwsCrc64NvmeBase64(const string &data);

} // namespace duckdb
