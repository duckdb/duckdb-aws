//! CBOR (RFC 8949) for the smithy-rpc-v2-cbor protocol (aws_sdk_cbor.hpp).
//!
//! The encoder is shape-guided: it walks the canonical JSON tree alongside the C2J shapes
//! so blobs (base64 strings in the canonical tree) become byte strings, timestamps
//! (epoch-second numbers) become tag 1 doubles, and numeric types keep their width.
//! The decoder is shape-free: it produces the canonical JSON tree rpc-v2-cbor implies
//! (map keys are member names), with byte strings rendered as base64 and tag-1 values as
//! epoch-second numbers - the same forms the JSON protocols use, so everything downstream
//! (typed pages, VARIANT, pagination) is shared.

#include "aws_sdk_cbor.hpp"
#include "aws_sdk_wire.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/types/blob.hpp"
#include "duckdb/common/types/string_type.hpp"

#include <cmath>
#include <cstring>

namespace duckdb {

namespace {

using Aws::Utils::Json::JsonValue;
using Aws::Utils::Json::JsonView;

string FromAws(const Aws::String &s) {
	return {s.data(), s.size()};
}

Aws::String ToAws(const string &s) {
	return {s.data(), s.size()};
}

//===--------------------------------------------------------------------===//
// Encoder
//===--------------------------------------------------------------------===//

void EmitHead(string &out, uint8_t major, uint64_t value) {
	major = static_cast<uint8_t>(major << 5);
	if (value < 24) {
		out += static_cast<char>(major | value);
	} else if (value <= 0xFF) {
		out += static_cast<char>(major | 24);
		out += static_cast<char>(value);
	} else if (value <= 0xFFFF) {
		out += static_cast<char>(major | 25);
		out += static_cast<char>(value >> 8);
		out += static_cast<char>(value & 0xFF);
	} else if (value <= 0xFFFFFFFFULL) {
		out += static_cast<char>(major | 26);
		for (int shift = 24; shift >= 0; shift -= 8) {
			out += static_cast<char>((value >> shift) & 0xFF);
		}
	} else {
		out += static_cast<char>(major | 27);
		for (int shift = 56; shift >= 0; shift -= 8) {
			out += static_cast<char>((value >> shift) & 0xFF);
		}
	}
}

void EmitInt(string &out, int64_t value) {
	if (value >= 0) {
		EmitHead(out, 0, NumericCast<uint64_t>(value));
	} else {
		EmitHead(out, 1, NumericCast<uint64_t>(-1 - value));
	}
}

void EmitText(string &out, const string &text) {
	EmitHead(out, 3, text.size());
	out += text;
}

void EmitBytes(string &out, const string &bytes) {
	EmitHead(out, 2, bytes.size());
	out += bytes;
}

void EmitDouble(string &out, double value) {
	uint64_t bits;
	std::memcpy(&bits, &value, sizeof(bits));
	out += static_cast<char>(0xFB);
	for (int shift = 56; shift >= 0; shift -= 8) {
		out += static_cast<char>((bits >> shift) & 0xFF);
	}
}

void EmitBool(string &out, bool value) {
	out += static_cast<char>(value ? 0xF5 : 0xF4);
}

void EmitNull(string &out) {
	out += static_cast<char>(0xF6);
}

void EncodeShape(string &out, const AwsServiceModel &model, const string &shape_name, JsonView node);

//! A document value (no shape): encoded by its JSON type.
void EncodeGeneric(string &out, JsonView node) {
	if (node.IsNull()) {
		EmitNull(out);
		return;
	}
	if (node.IsBool()) {
		EmitBool(out, node.AsBool());
		return;
	}
	if (node.IsString()) {
		EmitText(out, FromAws(node.AsString()));
		return;
	}
	if (node.IsIntegerType()) {
		EmitInt(out, node.AsInt64());
		return;
	}
	if (node.IsFloatingPointType()) {
		EmitDouble(out, node.AsDouble());
		return;
	}
	if (node.IsListType()) {
		auto array = node.AsArray();
		EmitHead(out, 4, array.GetLength());
		for (size_t i = 0; i < array.GetLength(); i++) {
			EncodeGeneric(out, array[i]);
		}
		return;
	}
	// Object.
	auto members = node.GetAllObjects();
	EmitHead(out, 5, members.size());
	for (const auto &entry : members) {
		EmitText(out, FromAws(entry.first));
		EncodeGeneric(out, entry.second);
	}
}

void EncodeShape(string &out, const AwsServiceModel &model, const string &shape_name, JsonView node) {
	auto &shape = model.RequireShape(shape_name);
	if (node.IsNull()) {
		EmitNull(out);
		return;
	}
	switch (shape.type) {
	case AwsShapeType::STRUCTURE: {
		idx_t present = 0;
		for (auto &member : shape.members) {
			if (node.KeyExists(ToAws(member.name))) {
				present++;
			}
		}
		EmitHead(out, 5, present);
		for (auto &member : shape.members) {
			auto key = ToAws(member.name);
			if (!node.KeyExists(key)) {
				continue;
			}
			// rpc-v2-cbor map keys are the member names (locationName has no meaning here).
			EmitText(out, member.name);
			EncodeShape(out, model, member.shape, node.GetObject(key));
		}
		return;
	}
	case AwsShapeType::LIST: {
		auto array = node.AsArray();
		EmitHead(out, 4, array.GetLength());
		for (size_t i = 0; i < array.GetLength(); i++) {
			EncodeShape(out, model, shape.list_member_shape, array[i]);
		}
		return;
	}
	case AwsShapeType::MAP: {
		auto members = node.GetAllObjects();
		EmitHead(out, 5, members.size());
		for (const auto &entry : members) {
			EmitText(out, FromAws(entry.first));
			EncodeShape(out, model, shape.map_value_shape, entry.second);
		}
		return;
	}
	case AwsShapeType::STRING:
	case AwsShapeType::CHARACTER:
		EmitText(out, FromAws(node.AsString()));
		return;
	case AwsShapeType::INTEGER:
	case AwsShapeType::LONG:
	case AwsShapeType::SHORT:
	case AwsShapeType::BYTE:
		EmitInt(out, node.AsInt64());
		return;
	case AwsShapeType::FLOAT:
	case AwsShapeType::DOUBLE:
	case AwsShapeType::BIG_DECIMAL: {
		if (node.IsString()) {
			// The canonical forms for non-finite floats.
			auto text = FromAws(node.AsString());
			if (text == "NaN") {
				EmitDouble(out, std::nan(""));
			} else if (text == "Infinity") {
				EmitDouble(out, std::numeric_limits<double>::infinity());
			} else {
				EmitDouble(out, -std::numeric_limits<double>::infinity());
			}
			return;
		}
		EmitDouble(out, node.AsDouble());
		return;
	}
	case AwsShapeType::BOOLEAN:
		EmitBool(out, node.AsBool());
		return;
	case AwsShapeType::BLOB:
		EmitBytes(out, Blob::FromBase64(string_t(FromAws(node.AsString()))));
		return;
	case AwsShapeType::TIMESTAMP: {
		// Tag 1: epoch seconds - an integer when whole (what botocore emits), else a double.
		out += static_cast<char>(0xC1);
		auto epoch_seconds = node.AsDouble();
		if (AwsDoubleIsExactInt64(epoch_seconds)) { // range-checked: the cast is UB past 2^63
			EmitInt(out, static_cast<int64_t>(epoch_seconds));
		} else {
			EmitDouble(out, epoch_seconds);
		}
		return;
	}
	case AwsShapeType::DOCUMENT:
		EncodeGeneric(out, node);
		return;
	default:
		throw NotImplementedException("CBOR encoding of shape '%s' is not supported", shape.name);
	}
}

//===--------------------------------------------------------------------===//
// Decoder
//===--------------------------------------------------------------------===//

struct CborReader {
	const unsigned char *data;
	idx_t size;
	idx_t pos = 0;

	uint8_t Byte() {
		if (pos >= size) {
			throw InvalidInputException("malformed CBOR: truncated");
		}
		return data[pos++];
	}
	uint64_t Unsigned(uint8_t info) {
		if (info < 24) {
			return info;
		}
		idx_t width = info == 24 ? 1 : info == 25 ? 2 : info == 26 ? 4 : info == 27 ? 8 : 0;
		if (width == 0) {
			throw InvalidInputException("malformed CBOR: bad additional info %d", info);
		}
		uint64_t value = 0;
		for (idx_t i = 0; i < width; i++) {
			value = (value << 8) | Byte();
		}
		return value;
	}
	string Raw(uint64_t length) {
		if (pos + length > size) {
			throw InvalidInputException("malformed CBOR: truncated string");
		}
		string result(reinterpret_cast<const char *>(data + pos), length);
		pos += length;
		return result;
	}
	bool AtBreak() {
		if (pos < size && data[pos] == 0xFF) {
			pos++;
			return true;
		}
		return false;
	}
};

JsonValue DecodeItem(CborReader &reader);

JsonValue DecodeTimestampTag(CborReader &reader) {
	auto value = DecodeItem(reader);
	// Epoch seconds (integer or float) -> the canonical epoch-second number.
	return value;
}

JsonValue DecodeItem(CborReader &reader) {
	auto initial = reader.Byte();
	uint8_t major = initial >> 5;
	uint8_t info = initial & 0x1F;
	JsonValue result;
	switch (major) {
	case 0:
		return result.AsInt64(NumericCast<int64_t>(reader.Unsigned(info)));
	case 1:
		return result.AsInt64(-1 - NumericCast<int64_t>(reader.Unsigned(info)));
	case 2: { // byte string -> base64 (the canonical blob form)
		string bytes;
		if (info == 31) {
			while (!reader.AtBreak()) {
				auto chunk_initial = reader.Byte();
				if ((chunk_initial >> 5) != 2) {
					throw InvalidInputException("malformed CBOR: non-bytes chunk in indefinite byte string");
				}
				bytes += reader.Raw(reader.Unsigned(chunk_initial & 0x1F));
			}
		} else {
			bytes = reader.Raw(reader.Unsigned(info));
		}
		return result.AsString(ToAws(Blob::ToBase64(string_t(bytes))));
	}
	case 3: { // text
		string text;
		if (info == 31) {
			while (!reader.AtBreak()) {
				auto chunk_initial = reader.Byte();
				if ((chunk_initial >> 5) != 3) {
					throw InvalidInputException("malformed CBOR: non-text chunk in indefinite text string");
				}
				text += reader.Raw(reader.Unsigned(chunk_initial & 0x1F));
			}
		} else {
			text = reader.Raw(reader.Unsigned(info));
		}
		return result.AsString(ToAws(text));
	}
	case 4: { // array
		vector<JsonValue> items;
		if (info == 31) {
			while (!reader.AtBreak()) {
				items.push_back(DecodeItem(reader));
			}
		} else {
			auto length = reader.Unsigned(info);
			for (uint64_t i = 0; i < length; i++) {
				items.push_back(DecodeItem(reader));
			}
		}
		Aws::Utils::Array<JsonValue> array(items.size());
		for (idx_t i = 0; i < items.size(); i++) {
			array[i] = std::move(items[i]);
		}
		return result.AsArray(array);
	}
	case 5: { // map
		result.AsObject(JsonValue());
		auto read_entry = [&]() {
			auto key = DecodeItem(reader);
			auto value = DecodeItem(reader);
			auto key_view = key.View();
			auto key_text = key_view.IsString() ? FromAws(key_view.AsString()) : FromAws(key_view.WriteCompact());
			// Nulls stay in the decoded tree: a sparse map's nulls are part of the payload.
			// The shape-aware canonicalization pass drops them for dense containers.
			result.WithObject(ToAws(key_text), value);
		};
		if (info == 31) {
			while (!reader.AtBreak()) {
				read_entry();
			}
		} else {
			auto length = reader.Unsigned(info);
			for (uint64_t i = 0; i < length; i++) {
				read_entry();
			}
		}
		return result;
	}
	case 6: { // tag
		auto tag = reader.Unsigned(info);
		if (tag == 1) {
			return DecodeTimestampTag(reader);
		}
		// Other tags: decode the content transparently.
		return DecodeItem(reader);
	}
	case 7:
		switch (info) {
		case 20:
			return result.AsBool(false);
		case 21:
			return result.AsBool(true);
		case 22:
		case 23:
			// A REAL JSON null (a default-constructed JsonValue is an empty object to the
			// wrapper, which would turn null members into {}).
			return JsonValue(Aws::String("null"));
		case 25: { // half float
			auto bits = NumericCast<uint16_t>(reader.Unsigned(25));
			// Expand IEEE 754 half to double.
			int sign = (bits >> 15) & 1;
			int exponent = (bits >> 10) & 0x1F;
			int mantissa = bits & 0x3FF;
			double value;
			if (exponent == 0) {
				value = std::ldexp(mantissa, -24);
			} else if (exponent == 31) {
				value = mantissa ? std::nan("") : std::numeric_limits<double>::infinity();
			} else {
				value = std::ldexp(mantissa + 1024, exponent - 25);
			}
			value = sign ? -value : value;
			if (std::isnan(value)) {
				return result.AsString("NaN");
			}
			if (std::isinf(value)) {
				return result.AsString(value > 0 ? "Infinity" : "-Infinity");
			}
			return result.AsDouble(value);
		}
		case 26: {
			auto bits = NumericCast<uint32_t>(reader.Unsigned(26));
			float value;
			std::memcpy(&value, &bits, sizeof(value));
			if (std::isnan(value)) {
				return result.AsString("NaN");
			}
			if (std::isinf(value)) {
				return result.AsString(value > 0 ? "Infinity" : "-Infinity");
			}
			return result.AsDouble(value);
		}
		case 27: {
			auto bits = reader.Unsigned(27);
			double value;
			std::memcpy(&value, &bits, sizeof(value));
			if (std::isnan(value)) {
				return result.AsString("NaN");
			}
			if (std::isinf(value)) {
				return result.AsString(value > 0 ? "Infinity" : "-Infinity");
			}
			return result.AsDouble(value);
		}
		default:
			throw InvalidInputException("malformed CBOR: unsupported simple value %d", info);
		}
	default:
		throw InvalidInputException("malformed CBOR: bad major type");
	}
}

} // namespace

string AwsCborFromCanonical(const AwsServiceModel &model, const string &shape_name, JsonView node) {
	string out;
	EncodeShape(out, model, shape_name, node);
	return out;
}

JsonValue AwsCborToJson(const string &body) {
	CborReader reader;
	reader.data = reinterpret_cast<const unsigned char *>(body.data());
	reader.size = body.size();
	auto result = DecodeItem(reader);
	return result;
}

} // namespace duckdb
