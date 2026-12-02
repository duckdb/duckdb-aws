#pragma once

//===--------------------------------------------------------------------===//
// The application/vnd.amazon.eventstream frame decoder (RESPONSE streams only;
// request streams - bidirectional operations - are refused by the trait gate).
// Internal to the aws_sdk_call interpreter.
//===--------------------------------------------------------------------===//

#include "aws_sdk_models.hpp"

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

} // namespace duckdb
