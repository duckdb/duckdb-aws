//! The application/vnd.amazon.eventstream frame decoder (aws_sdk_eventstream.hpp).
//!
//! Frame layout: a 12-byte prelude (total length, headers length, CRC32 of the first 8
//! bytes - all big-endian), the headers (1-byte name length, name, 1-byte value type,
//! value), the payload, and a trailing CRC32 of everything before it. Header value types:
//! 0/1 bool true/false, 2 byte, 3 short, 4 int, 5 long, 6 byte array, 7 string (2-byte
//! length each), 8 timestamp (epoch millis), 9 uuid (16 bytes).

#include "aws_sdk_eventstream.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/blob.hpp"
#include "duckdb/common/types/string_type.hpp"
#include "utf8proc_wrapper.hpp"

#include <zlib.h>

namespace duckdb {

namespace {

uint32_t ReadU32(const unsigned char *data) {
	return (uint32_t(data[0]) << 24) | (uint32_t(data[1]) << 16) | (uint32_t(data[2]) << 8) | uint32_t(data[3]);
}

uint64_t ReadU64(const unsigned char *data) {
	return (uint64_t(ReadU32(data)) << 32) | ReadU32(data + 4);
}

string HexByte(unsigned char b) {
	static const char *hex = "0123456789abcdef";
	return string(1, hex[b >> 4]) + string(1, hex[b & 0xF]);
}

} // namespace

string AwsEventStreamOutputMember(const AwsServiceModel &model, const AwsOperation &operation) {
	if (operation.output_shape.empty()) {
		return string();
	}
	// Memoized on the model: several call sites ask per call, and the answer walks the
	// output members with a map lookup each.
	{
		lock_guard<mutex> guard(model.bind_cache_lock);
		auto entry = model.event_stream_member.find(operation.name);
		if (entry != model.event_stream_member.end()) {
			return entry->second;
		}
	}
	string result;
	auto &output_shape = model.RequireShape(operation.output_shape);
	for (auto &member : output_shape.members) {
		auto it = model.shapes.find(member.shape);
		if (it != model.shapes.end()) {
			for (auto &token : it->second.gate_tokens) {
				if (token == "shape:eventstream") {
					result = member.name;
					break;
				}
			}
		}
		if (!result.empty()) {
			break;
		}
	}
	lock_guard<mutex> guard(model.bind_cache_lock);
	model.event_stream_member.emplace(operation.name, result);
	return result;
}

vector<AwsEventFrame> DecodeAwsEventStream(const string &body) {
	vector<AwsEventFrame> frames;
	auto data = reinterpret_cast<const unsigned char *>(body.data());
	idx_t size = body.size();
	idx_t pos = 0;

	while (pos < size) {
		if (pos + 16 > size) {
			throw InvalidInputException("event stream: truncated prelude at offset %llu", pos);
		}
		auto total_length = ReadU32(data + pos);
		auto headers_length = ReadU32(data + pos + 4);
		auto prelude_crc = ReadU32(data + pos + 8);
		auto computed_prelude = NumericCast<uint32_t>(crc32(0L, data + pos, 8));
		if (computed_prelude != prelude_crc) {
			throw InvalidInputException("event stream: prelude CRC mismatch at offset %llu", pos);
		}
		// 64-bit arithmetic: a headers_length near 2^32 would wrap the 32-bit sum and
		// pass the check with a headers block far larger than the frame.
		if (total_length < 16 || pos + total_length > size || idx_t(12) + headers_length + 4 > total_length) {
			throw InvalidInputException("event stream: bad frame lengths at offset %llu", pos);
		}
		auto message_crc = ReadU32(data + pos + total_length - 4);
		auto computed_message = NumericCast<uint32_t>(crc32(0L, data + pos, total_length - 4));
		if (computed_message != message_crc) {
			throw InvalidInputException("event stream: message CRC mismatch at offset %llu", pos);
		}

		AwsEventFrame frame;
		idx_t header_pos = pos + 12;
		idx_t headers_end = header_pos + headers_length;
		// Every length below comes from the frame itself, and the CRCs do not protect
		// against lying lengths (an attacker computes valid CRCs over them) - each read
		// must be bounded by the declared headers block or the frame is malformed.
		auto require = [&](idx_t bytes) {
			if (bytes > headers_end - header_pos) {
				throw InvalidInputException("event stream: truncated header at offset %llu", header_pos);
			}
		};
		while (header_pos < headers_end) {
			require(1);
			auto name_length = data[header_pos++];
			if (name_length == 0) {
				throw InvalidInputException("event stream: zero-length header name at offset %llu", header_pos - 1);
			}
			require(name_length);
			string name(reinterpret_cast<const char *>(data + header_pos), name_length);
			if (!Utf8Proc::IsValid(name.data(), name.size())) {
				// Same rule as string values below: a non-unicode name cannot be one of
				// the system headers, and it must not reach a VARCHAR surface raw.
				name = Blob::ToBase64(string_t(name));
			}
			header_pos += name_length;
			require(1);
			auto value_type = data[header_pos++];
			string value;
			switch (value_type) {
			case 0:
				value = "true";
				break;
			case 1:
				value = "false";
				break;
			case 2:
				require(1);
				value = std::to_string(static_cast<int8_t>(data[header_pos]));
				header_pos += 1;
				break;
			case 3:
				require(2);
				value = std::to_string(static_cast<int16_t>((data[header_pos] << 8) | data[header_pos + 1]));
				header_pos += 2;
				break;
			case 4:
				require(4);
				value = std::to_string(static_cast<int32_t>(ReadU32(data + header_pos)));
				header_pos += 4;
				break;
			case 5:
				require(8);
				value = std::to_string(static_cast<int64_t>(ReadU64(data + header_pos)));
				header_pos += 8;
				break;
			case 6: {
				require(2);
				idx_t length = (data[header_pos] << 8) | data[header_pos + 1];
				header_pos += 2;
				require(length);
				value = Blob::ToBase64(string_t(reinterpret_cast<const char *>(data + header_pos), length));
				header_pos += length;
				break;
			}
			case 7: {
				require(2);
				idx_t length = (data[header_pos] << 8) | data[header_pos + 1];
				header_pos += 2;
				require(length);
				value = string(reinterpret_cast<const char *>(data + header_pos), length);
				if (!Utf8Proc::IsValid(value.data(), value.size())) {
					// A "string" header whose bytes are not unicode is binary in disguise:
					// render it like a type-6 (bytes) header so it can never reach a
					// VARCHAR surface and kill the query.
					value = Blob::ToBase64(string_t(value));
				}
				header_pos += length;
				break;
			}
			case 8: // timestamp: epoch millis
				require(8);
				value = std::to_string(static_cast<int64_t>(ReadU64(data + header_pos)));
				header_pos += 8;
				break;
			case 9: { // uuid
				require(16);
				for (idx_t i = 0; i < 16; i++) {
					if (i == 4 || i == 6 || i == 8 || i == 10) {
						value += '-';
					}
					value += HexByte(data[header_pos + i]);
				}
				header_pos += 16;
				break;
			}
			default:
				throw InvalidInputException("event stream: unknown header value type %d", value_type);
			}
			if (name == ":message-type") {
				frame.message_type = value;
			} else if (name == ":event-type") {
				frame.event_type = value;
			} else if (name == ":exception-type") {
				frame.event_type = value;
			} else if (name == ":content-type") {
				frame.content_type = value;
			} else {
				frame.headers.emplace_back(name, value);
			}
		}
		if (header_pos != headers_end) {
			// A lying length walked past the declared headers block.
			throw InvalidInputException("event stream: malformed headers block at offset %llu", pos);
		}
		frame.payload = string(reinterpret_cast<const char *>(data + pos + 12 + headers_length),
		                       total_length - 12 - headers_length - 4);
		frames.push_back(std::move(frame));
		pos += total_length;
	}
	return frames;
}

namespace {

//! The event row's payload as a Value - the ONE place that decides how a frame payload
//! materializes on the product surface (MAINTAINER DECISION, provisional): the payload is
//! a real VARIANT member built directly as a Value, so a binary frame carries a BLOB and
//! a text/JSON frame carries the decoded structure - no base64 strings and no "$bytes"
//! tags reach the rows. The considered alternative (option 1), should this be revisited:
//! keep the rows riding JSON text and tag binary payloads as {"$bytes": <base64>},
//! mirroring the conformance comparator's normalization - cheaper, but it puts a wire
//! convention in the product surface. Callers only reach here for a non-empty payload.
Value AwsEventFramePayloadValue(const AwsEventFrame &frame) {
	D_ASSERT(!frame.payload.empty());
	if (!Utf8Proc::IsValid(frame.payload.data(), frame.payload.size())) {
		// Invalid UTF-8 is binary, whatever the content-type header claims: the aws_json
		// parser copies raw string bytes verbatim, so a "JSON" payload can parse and still
		// not be representable as a VARCHAR/JSON Value.
		return Value::BLOB(const_data_ptr_cast(frame.payload.data()), frame.payload.size());
	}
	if (StringUtil::Contains(frame.content_type, "json")) {
		aws_json::JsonValue parsed {std::string(frame.payload.data(), frame.payload.size())};
		if (parsed.WasParseSuccessful()) {
			// The JSON cast validates; VARIANT decodes it into the structure.
			return Value(frame.payload).DefaultCastAs(LogicalType::JSON());
		}
	}
	return Value(frame.payload);
}

} // namespace

Value AwsEventFrameToValue(const AwsEventFrame &frame) {
	// The same fixed row shape as AwsEventFrameToJson below, built as a Value so the
	// payload member can be a BLOB (JSON text cannot carry raw bytes).
	child_list_t<Value> row;
	row.emplace_back("event_type", Value(frame.event_type));
	row.emplace_back("message_type", Value(frame.message_type.empty() ? string("event") : frame.message_type));
	aws_json::JsonValue headers;
	headers.AsObject(aws_json::JsonValue());
	for (auto &header : frame.headers) {
		headers.WithString(std::string(header.first.data(), header.first.size()),
		                   std::string(header.second.data(), header.second.size()));
	}
	auto headers_text = headers.View().WriteCompact();
	row.emplace_back("headers",
	                 Value(string(headers_text.data(), headers_text.size())).DefaultCastAs(LogicalType::JSON()));
	if (!frame.payload.empty()) {
		row.emplace_back("payload", AwsEventFramePayloadValue(frame));
	}
	return Value::STRUCT(std::move(row)).DefaultCastAs(LogicalType::VARIANT());
}

aws_json::JsonValue AwsEventFrameToJson(const AwsEventFrame &frame) {
	// A fixed row shape: {event_type, message_type, headers, payload}. The payload lives
	// under its own key and the frame headers under theirs, so a payload member named
	// event_type (or a header named like a payload field) can never overwrite metadata.
	aws_json::JsonValue row;
	row.WithString("event_type", std::string(frame.event_type.data(), frame.event_type.size()));
	row.WithString("message_type", frame.message_type.empty()
	                                   ? std::string("event")
	                                   : std::string(frame.message_type.data(), frame.message_type.size()));
	aws_json::JsonValue headers;
	headers.AsObject(aws_json::JsonValue());
	for (auto &header : frame.headers) {
		headers.WithString(std::string(header.first.data(), header.first.size()),
		                   std::string(header.second.data(), header.second.size()));
	}
	row.WithObject("headers", headers);
	if (frame.payload.empty()) {
		return row;
	}
	// Invalid UTF-8 is binary whatever the content type claims (the aws_json parser copies
	// raw bytes verbatim, so a "JSON" payload can parse and still not be unicode); it rides
	// as base64 here because this is the JSON-TEXT surface (aws_sdk_parse_response), which
	// cannot carry raw bytes. The product rows keep the payload kind via
	// AwsEventFrameToValue above.
	if (!Utf8Proc::IsValid(frame.payload.data(), frame.payload.size())) {
		auto base64 = Blob::ToBase64(string_t(frame.payload));
		row.WithString("payload", std::string(base64.data(), base64.size()));
		return row;
	}
	if (StringUtil::Contains(frame.content_type, "json")) {
		aws_json::JsonValue parsed {std::string(frame.payload.data(), frame.payload.size())};
		if (parsed.WasParseSuccessful()) {
			row.WithObject("payload", parsed);
			return row;
		}
	}
	row.WithString("payload", std::string(frame.payload.data(), frame.payload.size()));
	return row;
}

} // namespace duckdb
