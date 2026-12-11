#pragma once

//===--------------------------------------------------------------------===//
// The application/vnd.amazon.eventstream frame decoder (RESPONSE streams only;
// request streams - bidirectional operations - are refused by the trait gate).
// Internal to the aws_sdk_call interpreter.
//===--------------------------------------------------------------------===//

#include "aws_sdk_models.hpp"

#include "aws_json.hpp"
#include "duckdb/common/types/value.hpp"

namespace duckdb {

struct AwsEventFrame {
	//! The ":message-type" header: "event", "exception" or "error".
	string message_type;
	//! ":event-type" (events) or ":exception-type" (exceptions).
	string event_type;
	//! ":content-type" of the payload ("" when none).
	string content_type;
	//! Every other header, as text.
	vector<pair<string, string>> headers;
	string payload;
};

//! Decode a buffered event-stream response body into its frames, validating the prelude
//! and message CRCs. Throws InvalidInputException on framing or CRC errors.
vector<AwsEventFrame> DecodeAwsEventStream(const string &body);

//! The eventstream-typed member of the operation's output shape ("" when the operation has
//! no response event stream).
string AwsEventStreamOutputMember(const AwsServiceModel &model, const AwsOperation &operation);

//! One frame as the VARIANT-mode row, built directly as a Value so the payload keeps its
//! KIND: a fixed shape {event_type, message_type, headers: {<non-system headers>},
//! payload} where the payload is the decoded structure when the frame's content type is
//! JSON, raw text (VARCHAR) when valid UTF-8, a BLOB otherwise; absent for a payload-less
//! frame. The returned Value is VARIANT-typed, ready for the table surface.
Value AwsEventFrameToValue(const AwsEventFrame &frame);

//! The same row for the JSON-text surface (aws_sdk_parse_response), where a BLOB cannot
//! ride: a binary payload is base64 text there, documented and accepted for that
//! debugging/vector surface only - the product rows come from AwsEventFrameToValue.
aws_json::JsonValue AwsEventFrameToJson(const AwsEventFrame &frame);

} // namespace duckdb
