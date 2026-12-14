#pragma once

//===--------------------------------------------------------------------===//
// Internal to the aws_sdk_call interpreter: the unsigned-request representation
// and helpers shared by the protocol serializers. 'json' and 'rest-json' live in
// aws_sdk_interpreter.cpp; 'query' and 'rest-xml' in aws_sdk_xml_protocols.cpp.
// Nothing here is for consumers - include aws_sdk_call.hpp instead.
//===--------------------------------------------------------------------===//

#include "aws_sdk_call.hpp"
#include "aws_sdk_models.hpp"

#include "aws_json.hpp"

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
	//! Serializer output, or the input's blob payload by reference (never copied).
	AwsRequestBody body;
	bool has_body = false;
	//! S3 virtual-host addressing: when set, this bucket becomes the leftmost host label
	//! (bucket.s3.region...) instead of the first path segment.
	string host_prefix;
	//! Filled by BuildAwsSdkRequest: the botocore-encoded path as it goes on the wire.
	string wire_path;
};

//! A real, empty JSON object. `JsonValue v; v.AsObject(JsonValue())` is NOT one: it carries no
//! payload until a first key is added, and the cJSON wrapper drops payload-less elements from
//! arrays - so an all-members-absent structure (`[{}]`, an empty `<Contents/>`) silently
//! vanished from its list. Start every object that may stay empty from this.
inline aws_json::JsonValue AwsJsonEmptyObject() {
	return aws_json::JsonValue(std::string("{}"));
}

//! Serialize one canonical-JSON scalar for a uri/querystring/header slot or a form value.
//! Timestamps follow `format_override` (the member's timestampFormat), else the shape's
//! timestampFormat, else the location default `where` implies (RFC822 in headers, ISO8601
//! elsewhere).
string AwsJsonScalarToText(aws_json::JsonView node, const AwsShape &shape, const char *where,
                           const string &format_override = string());

//! Canonical tree (member-name keys, epoch-number timestamps) -> the JSON wire body:
//! keys renamed to their locationName (botocore's JSON serializer semantics for 'json'
//! and 'rest-json' alike), explicit-format timestamps rendered as strings, sparse
//! list/map nulls preserved.
aws_json::JsonValue AwsJsonBodyFromCanonical(const AwsServiceModel &model, const string &shape_name,
                                             aws_json::JsonView node, const string &member_format = string());

//! The reverse: a JSON wire response body -> the canonical tree keyed by member names.
//! Wire keys no member maps to are kept verbatim (VARIANT mode preserves them). Null
//! members of structures and null entries of dense maps are dropped (clients skip wire
//! nulls there); sparse maps keep theirs. `keys_are_member_names` is the rpc-v2-cbor
//! decode, whose wire keys are the member names themselves (locationName has no meaning).
aws_json::JsonValue AwsJsonBodyToCanonical(const AwsServiceModel &model, const string &shape_name,
                                           aws_json::JsonView node, bool keys_are_member_names = false);

//! True when `value` is integral and inside int64's range, i.e. static_cast<int64_t> is
//! defined and exact. Casting an out-of-range double (|v| >= 2^63, NaN, inf) is UB, so
//! every "is this float integral" test must go through this.
inline bool AwsDoubleIsExactInt64(double value) {
	// 2^63 is exactly representable; the range is [-2^63, 2^63).
	return value >= -9223372036854775808.0 && value < 9223372036854775808.0 &&
	       value == static_cast<double>(static_cast<int64_t>(value));
}

//! Epoch seconds -> TIMESTAMPTZ, range-checked (a hostile or corrupt response can carry
//! any number; the microsecond conversion must not overflow int64). Throws
//! InvalidInputException naming `what`.
Value AwsEpochSecondsToTimestampValue(double epoch_seconds, const string &what);

//! Parse a response wire timestamp into epoch seconds. The three renderings are disjoint,
//! so every one is tried: epoch seconds (unixTimestamp), ISO 8601 (via the SQL cast, which
//! covers offsets and fractional seconds), then RFC822/IMF-fixdate - the DEFAULT rendering
//! of response header timestamps, which the SQL cast cannot parse. Throws
//! InvalidInputException naming `what` when nothing parses.
double AwsParseResponseTimestamp(const string &text, const string &what);

//! One header-located member's wire value: jsonvalue members as base64 of the JSON text,
//! lists comma-joined (string elements quoted when they carry ',' or '"'), scalars via
//! AwsJsonScalarToText with the member's timestampFormat.
string AwsHeaderValue(const AwsServiceModel &model, const AwsMember &member, const AwsShape &member_shape,
                      aws_json::JsonView node);

//! Split a comma-joined header list value into its elements (double quotes with backslash
//! escapes protect embedded commas - the inverse of AwsHeaderValue's joining).
vector<string> AwsSplitHeaderList(const string &text);

//! A JSON-wire response body -> the canonical output tree, honoring the output shape's
//! payload member (blob payloads become base64, string payloads raw text, structure and
//! document payloads parse under the member's name). Throws InvalidInputException when a
//! JSON body does not parse.
aws_json::JsonValue AwsJsonResponseBodyToCanonical(const AwsServiceModel &model, const AwsOperation &operation,
                                                   const string &body);

//! Append one querystring-located member to `query`: a scalar as one parameter, a list as
//! one parameter per element, a map as one parameter per entry (per element for list
//! values), matching botocore's rest serializers.
void AwsAppendQueryMember(const AwsServiceModel &model, const AwsMember &member, const AwsShape &member_shape,
                          aws_json::JsonView node, vector<pair<string, string>> &query);

//! Split a requestUri template into literal parts and {label} / {label+} placeholder values.
void AwsExpandRequestUri(const string &uri_template, const AwsShape &input_shape, aws_json::JsonView inputs,
                         const AwsServiceModel &model, vector<pair<PathPartKind, string>> &parts);

//! The model's default endpoint for a region (no env/options override applied):
//! https://<endpointPrefix>.<region>.<partition dnsSuffix>
string AwsDefaultEndpoint(const AwsServiceModel &model, const string &region);

//! 'query' protocol: POST /, Action/Version plus the C2J-flattened input as a form-encoded
//! body. ec2_variant switches to the ec2 naming rules: form keys prefer queryName, then the
//! locationName with its first letter upper-cased, then the member name; lists always
//! serialize as Key.N with no 'member' infix.
UnsignedRequest BuildAwsQueryRequest(const AwsServiceModel &model, const AwsOperation &operation,
                                     aws_json::JsonView inputs, bool ec2_variant = false);

//! 'rest-xml' protocol: uri/querystring/header members like rest-json, XML payload body,
//! request checksum where the operation demands one, S3 virtual-host addressing when
//! `endpoint_url` is the model's default endpoint.
UnsignedRequest BuildAwsRestXmlRequest(const AwsServiceModel &model, const AwsOperation &operation,
                                       aws_json::JsonView inputs, const string &endpoint_url, const string &region,
                                       const AwsPayload *payload = nullptr);

//! The input member the whole request body is bound to when it is a blob (a payload-trait
//! member of blob type, streaming or not), else "". Its bytes travel outside the canonical tree
//! (NormalizeAwsSdkInputs' payload_out); the tree keeps "" in its place.
string AwsInputBlobPayloadMember(const AwsServiceModel &model, const AwsOperation &operation);

//! The output counterpart: the blob member the whole response body is bound to, else "".
string AwsOutputBlobPayloadMember(const AwsServiceModel &model, const AwsOperation &operation);

//! The serialized body of a blob payload member: the supplied payload when set, else the
//! member's base64 text decoded (callers that built the tree themselves).
AwsRequestBody AwsBlobPayloadBody(aws_json::JsonView node, const AwsPayload *payload);

//! Parse an XML response body into the canonical JSON tree of the operation's output shape
//! (query: unwraps <OpResponse>/<resultWrapper>; rest-xml: the root element is the output
//! structure, or its payload member when the output declares one). Throws InvalidInputException
//! on malformed XML.
aws_json::JsonValue AwsXmlResponseToJson(const AwsServiceModel &model, const AwsOperation &operation,
                                         const string &body);

//! Parse an XML error body - <ErrorResponse><Error><Code>/<Message> (query) or S3's bare
//! <Error><Code>/<Message> - into its parts. False when the body is not one of those shapes.
bool ParseAwsXmlErrorBody(const string &body, string &code, string &message, string &request_id);

//! Base64 of the big-endian CRC-64/NVMe of `data` - the x-amz-checksum-crc64nvme value.
string AwsCrc64NvmeBase64(const string &data);

//! Glacier's x-amz-sha256-tree-hash, hex-encoded (botocore's calculate_tree_hash).
string AwsGlacierTreeHashHex(const string &body);

//! Base64 of the named request checksum of `data`: CRC32, CRC32C, SHA1, SHA256 or
//! CRC64NVME (the x-amz-checksum-<algorithm> header value). Throws on unknown algorithms.
string AwsChecksumBase64(const string &algorithm, const string &data);

} // namespace duckdb
