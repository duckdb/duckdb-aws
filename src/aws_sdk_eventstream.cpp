//! The application/vnd.amazon.eventstream frame decoder (aws_sdk_eventstream.hpp).
//!
//! Frame layout: a 12-byte prelude (total length, headers length, CRC32 of the first 8
//! bytes - all big-endian), the headers (1-byte name length, name, 1-byte value type,
//! value), the payload, and a trailing CRC32 of everything before it. Header value types:
//! 0/1 bool true/false, 2 byte, 3 short, 4 int, 5 long, 6 byte array, 7 string (2-byte
//! length each), 8 timestamp (epoch millis), 9 uuid (16 bytes).

#include "aws_sdk_eventstream.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/types/blob.hpp"
#include "duckdb/common/types/string_type.hpp"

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
	auto &output_shape = model.RequireShape(operation.output_shape);
	for (auto &member : output_shape.members) {
		auto it = model.shapes.find(member.shape);
		if (it != model.shapes.end()) {
			for (auto &token : it->second.gate_tokens) {
				if (token == "shape:eventstream") {
					return member.name;
				}
			}
		}
	}
	return string();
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
		if (total_length < 16 || pos + total_length > size || 12 + headers_length + 4 > total_length) {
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
		while (header_pos < headers_end) {
			auto name_length = data[header_pos++];
			string name(reinterpret_cast<const char *>(data + header_pos), name_length);
			header_pos += name_length;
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
				value = std::to_string(static_cast<int8_t>(data[header_pos]));
				header_pos += 1;
				break;
			case 3:
				value = std::to_string(static_cast<int16_t>((data[header_pos] << 8) | data[header_pos + 1]));
				header_pos += 2;
				break;
			case 4:
				value = std::to_string(static_cast<int32_t>(ReadU32(data + header_pos)));
				header_pos += 4;
				break;
			case 5:
				value = std::to_string(static_cast<int64_t>(ReadU64(data + header_pos)));
				header_pos += 8;
				break;
			case 6: {
				auto length = (data[header_pos] << 8) | data[header_pos + 1];
				header_pos += 2;
				value = Blob::ToBase64(string_t(reinterpret_cast<const char *>(data + header_pos), length));
				header_pos += length;
				break;
			}
			case 7: {
				auto length = (data[header_pos] << 8) | data[header_pos + 1];
				header_pos += 2;
				value = string(reinterpret_cast<const char *>(data + header_pos), length);
				header_pos += length;
				break;
			}
			case 8: // timestamp: epoch millis
				value = std::to_string(static_cast<int64_t>(ReadU64(data + header_pos)));
				header_pos += 8;
				break;
			case 9: { // uuid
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
		frame.payload = string(reinterpret_cast<const char *>(data + pos + 12 + headers_length),
		                       total_length - 12 - headers_length - 4);
		frames.push_back(std::move(frame));
		pos += total_length;
	}
	return frames;
}

} // namespace duckdb
