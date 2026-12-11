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
#include "utf8proc_wrapper.hpp"

#include <cmath>
#include <cstring>

namespace duckdb {

namespace {

using aws_json::JsonValue;
using aws_json::JsonView;

string FromAws(const std::string &s) {
	return {s.data(), s.size()};
}

std::string ToAws(const string &s) {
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

//! Nesting depth cap, same rationale as MAX_XML_DEPTH: AWS responses nest a handful of
//! levels; a bomb nests thousands and overflows the native stack through DecodeItem's
//! recursion.
constexpr idx_t MAX_CBOR_DEPTH = 128;

struct CborReader {
	const unsigned char *data;
	idx_t size;
	idx_t pos = 0;
	idx_t depth = 0;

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
		// pos <= size always holds, so size - pos cannot underflow; the naive
		// `pos + length > size` form wraps for lengths near 2^64 and lets a crafted
		// length through to the string constructor.
		if (length > size - pos) {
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
	//! The next item's major type, without consuming it.
	uint8_t PeekMajor() {
		if (pos >= size) {
			throw InvalidInputException("malformed CBOR: truncated");
		}
		return static_cast<uint8_t>(data[pos] >> 5);
	}
};

JsonValue DecodeItem(CborReader &reader);

JsonValue DecodeTimestampTag(CborReader &reader) {
	auto value = DecodeItem(reader);
	// Epoch seconds (integer or float) -> the canonical epoch-second number.
	auto view = value.View();
	if (!view.IsIntegerType() && !view.IsFloatingPointType()) {
		throw InvalidInputException("malformed CBOR: tag 1 (epoch timestamp) content is not a number");
	}
	return value;
}

//! The canonical tree carries int64: a value past the int64 range is syntactically valid
//! CBOR that no AWS shape produces - refuse it rather than wrap.
void CheckInt64Range(uint64_t magnitude) {
	if (magnitude > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
		throw InvalidInputException("malformed CBOR: integer out of int64 range");
	}
}

string ValidText(string text) {
	if (!Utf8Proc::IsValid(text.data(), text.size())) {
		throw InvalidInputException("malformed CBOR: text string is not valid UTF-8");
	}
	return text;
}

//! Bounds DecodeItem's recursion (arrays, maps and tags recurse per level).
struct CborDepthGuard {
	explicit CborDepthGuard(CborReader &reader) : reader(reader) {
		if (++reader.depth > MAX_CBOR_DEPTH) {
			throw InvalidInputException("malformed CBOR: nesting deeper than %llu levels",
			                            static_cast<uint64_t>(MAX_CBOR_DEPTH));
		}
	}
	~CborDepthGuard() {
		--reader.depth;
	}
	CborReader &reader;
};

JsonValue DecodeItem(CborReader &reader) {
	CborDepthGuard depth_guard(reader);
	auto initial = reader.Byte();
	uint8_t major = initial >> 5;
	uint8_t info = initial & 0x1F;
	JsonValue result;
	switch (major) {
	case 0: {
		auto value = reader.Unsigned(info);
		CheckInt64Range(value);
		return result.AsInt64(static_cast<int64_t>(value));
	}
	case 1: {
		auto magnitude = reader.Unsigned(info);
		// -1 - magnitude: the most negative representable value is -1 - INT64_MAX = INT64_MIN.
		CheckInt64Range(magnitude);
		return result.AsInt64(-1 - static_cast<int64_t>(magnitude));
	}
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
		return result.AsString(ToAws(ValidText(std::move(text))));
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
		aws_json::Array<JsonValue> array(items.size());
		for (idx_t i = 0; i < items.size(); i++) {
			array[i] = std::move(items[i]);
		}
		return result.AsArray(array);
	}
	case 5: { // map
		result = AwsJsonEmptyObject();
		auto read_entry = [&]() {
			// rpc-v2-cbor map keys are member names: always text strings on the WIRE.
			// Check the original wire type before decoding - a byte string would otherwise
			// decode to base64 TEXT and slip through a decoded-tree check.
			if (reader.PeekMajor() != 3) {
				throw InvalidInputException("malformed CBOR: map key is not a text string");
			}
			auto key = DecodeItem(reader);
			auto key_view = key.View();
			auto value = DecodeItem(reader);
			// Nulls stay in the decoded tree: a sparse map's nulls are part of the payload.
			// The shape-aware canonicalization pass drops them for dense containers.
			result.WithObject(key_view.AsString(), value);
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
		// Tag 1 (epoch timestamp) is the only tag the rpc-v2-cbor protocol uses; decoding
		// an unknown tag's content transparently would silently change its meaning.
		throw InvalidInputException("malformed CBOR: unsupported tag %llu", tag);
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
			return JsonValue(std::string("null"));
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
	if (reader.pos != reader.size) {
		// A response is exactly one top-level item; trailing bytes mean a framing bug or
		// smuggled content, not a decodable body.
		throw InvalidInputException("malformed CBOR: %llu trailing byte(s) after the top-level item",
		                            static_cast<uint64_t>(reader.size - reader.pos));
	}
	return result;
}

} // namespace duckdb
