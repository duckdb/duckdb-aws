#include "aws_sdk_interpreter.hpp"

#include "aws_http_client.hpp"
#include "aws_sdk_cbor.hpp"
#include "aws_sdk_endpoint_rules.hpp"
#include "aws_sdk_eventstream.hpp"
#include "aws_sdk_wire.hpp"
#include "utils/utils.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/limits.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/blob.hpp"
#include "duckdb/common/types/timestamp.hpp"
#include "utf8proc_wrapper.hpp"
#include "duckdb/common/operator/cast_operators.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/database.hpp"

#include <aws/core/auth/AWSAuthSigner.h>
#include <aws/core/auth/signer/AWSAuthSignerHelper.h>
#include <aws/core/http/URI.h>
#include <aws/core/http/standard/StandardHttpRequest.h>
#include <aws/core/utils/DateTime.h>
#include <aws/core/utils/HashingUtils.h>
#include <aws/core/utils/StringUtils.h>
#include <aws/core/utils/memory/stl/AWSStringStream.h>

#include <chrono>
#include <cmath>
#include <thread>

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

//! A real JSON null node. A default-constructed JsonValue carries no payload: the cJSON
//! wrapper drops it from arrays and renders it as an empty object in maps, which silently
//! loses the nulls of sparse lists/maps (they are part of the payload).
JsonValue AwsJsonNullNode() {
	return JsonValue(Aws::String("null"));
}

//! Member-name matching is forgiving about case and separators: the model's own casing,
//! snake_case and kebab-case all address the same member.
string NormalizeMemberKey(const string &name) {
	string result;
	for (auto c : name) {
		if (c == '_' || c == '-') {
			continue;
		}
		result += StringUtil::CharacterToLower(c);
	}
	return result;
}

[[noreturn]] void ThrowUnknownMember(const AwsShape &shape, const string &key) {
	vector<string> candidates;
	for (auto &member : shape.members) {
		candidates.push_back(member.name);
	}
	throw InvalidInputException("unknown input member '%s' for '%s'%s", key, shape.name,
	                            StringUtil::CandidatesErrorMessage(candidates, key, "Did you mean"));
}

const AwsMember &FindMember(const AwsShape &shape, const string &key) {
	auto normalized = NormalizeMemberKey(key);
	for (auto &member : shape.members) {
		if (NormalizeMemberKey(member.name) == normalized) {
			return member;
		}
	}
	ThrowUnknownMember(shape, key);
}

void ValidateEnum(const AwsShape &shape, const string &value) {
	if (shape.enum_values.empty()) {
		return;
	}
	for (auto &candidate : shape.enum_values) {
		if (candidate == value) {
			return;
		}
	}
	throw InvalidInputException("'%s' is not a valid value for %s; expected one of: %s", value, shape.name,
	                            StringUtil::Join(shape.enum_values, ", "));
}

//===--------------------------------------------------------------------===//
// Input normalization: SQL Value / JSON text -> canonical JSON tree
//===--------------------------------------------------------------------===//

double TimestampValueToEpochSeconds(const Value &value) {
	auto ts = value.DefaultCastAs(LogicalType::TIMESTAMP_TZ);
	auto micros = ts.GetValue<timestamp_tz_t>().value;
	return static_cast<double>(micros) / Interval::MICROS_PER_SEC;
}

JsonValue ValueToJson(const AwsServiceModel &model, const string &shape_name, const Value &value,
                      bool member_streaming = false);

//! A Value with no shape to guide it (document members): mapped by its SQL type.
JsonValue GenericValueToJson(const Value &value) {
	JsonValue result;
	if (value.IsNull()) {
		// cJSON null: a default-constructed JsonValue serializes as null once used as a value.
		return result;
	}
	switch (value.type().id()) {
	case LogicalTypeId::BOOLEAN:
		return result.AsBool(BooleanValue::Get(value));
	case LogicalTypeId::TINYINT:
	case LogicalTypeId::SMALLINT:
	case LogicalTypeId::INTEGER:
	case LogicalTypeId::BIGINT:
	case LogicalTypeId::UTINYINT:
	case LogicalTypeId::USMALLINT:
	case LogicalTypeId::UINTEGER:
		return result.AsInt64(value.GetValue<int64_t>());
	case LogicalTypeId::FLOAT:
	case LogicalTypeId::DOUBLE:
	case LogicalTypeId::DECIMAL:
		return result.AsDouble(value.GetValue<double>());
	case LogicalTypeId::VARCHAR: {
		if (value.type().IsJSONType()) {
			JsonValue parsed(ToAws(StringValue::Get(value)));
			if (!parsed.WasParseSuccessful()) {
				throw InvalidInputException("invalid JSON in input: %s", StringValue::Get(value));
			}
			return parsed;
		}
		return result.AsString(ToAws(StringValue::Get(value)));
	}
	case LogicalTypeId::LIST: {
		auto &children = ListValue::GetChildren(value);
		Aws::Utils::Array<JsonValue> array(children.size());
		for (idx_t i = 0; i < children.size(); i++) {
			array[i] = GenericValueToJson(children[i]);
		}
		return result.AsArray(array);
	}
	case LogicalTypeId::STRUCT: {
		auto &children = StructValue::GetChildren(value);
		for (idx_t i = 0; i < children.size(); i++) {
			result.WithObject(ToAws(StructType::GetChildName(value.type(), i).GetIdentifierName()),
			                  GenericValueToJson(children[i]));
		}
		return result;
	}
	case LogicalTypeId::MAP: {
		for (auto &entry : MapValue::GetChildren(value)) {
			auto &kv = StructValue::GetChildren(entry);
			result.WithObject(ToAws(kv[0].ToString()), GenericValueToJson(kv[1]));
		}
		return result;
	}
	default:
		return result.AsString(ToAws(value.ToString()));
	}
}

JsonValue JsonToCanonicalJson(const AwsServiceModel &model, const string &shape_name, JsonView json);

JsonValue StructValueToJson(const AwsServiceModel &model, const AwsShape &shape, const Value &value) {
	JsonValue result;
	// An empty object must serialize as {}, not null.
	result.AsObject(JsonValue());
	vector<std::pair<string, Value>> entries;
	if (value.type().id() == LogicalTypeId::STRUCT) {
		auto &children = StructValue::GetChildren(value);
		for (idx_t i = 0; i < children.size(); i++) {
			entries.emplace_back(StructType::GetChildName(value.type(), i).GetIdentifierName(), children[i]);
		}
	} else if (value.type().id() == LogicalTypeId::MAP) {
		for (auto &entry : MapValue::GetChildren(value)) {
			auto &kv = StructValue::GetChildren(entry);
			if (kv[0].IsNull()) {
				continue;
			}
			entries.emplace_back(kv[0].ToString(), kv[1]);
		}
	} else if (value.type().id() == LogicalTypeId::VARCHAR) {
		JsonValue parsed(ToAws(StringValue::Get(value)));
		if (!parsed.WasParseSuccessful()) {
			throw InvalidInputException("inputs for '%s' must be a STRUCT or a JSON object; failed to parse JSON: %s",
			                            shape.name, FromAws(parsed.GetErrorMessage()));
		}
		return JsonToCanonicalJson(model, shape.name, parsed.View());
	} else {
		throw InvalidInputException("expected a STRUCT, MAP or JSON object for '%s', got %s", shape.name,
		                            value.type().ToString());
	}

	set<string> provided;
	idx_t set_members = 0;
	for (auto &entry : entries) {
		if (entry.second.IsNull()) {
			continue;
		}
		auto &member = FindMember(shape, entry.first);
		result.WithObject(ToAws(member.name), ValueToJson(model, member.shape, entry.second, member.streaming));
		provided.insert(member.name);
		set_members++;
	}
	for (auto &member : shape.members) {
		if (member.required && !provided.count(member.name)) {
			throw InvalidInputException("required input member '%s' of '%s' is missing", member.name, shape.name);
		}
	}
	if (shape.is_union && set_members != 1) {
		throw InvalidInputException("'%s' is a union: exactly one of its members must be set, got %llu", shape.name,
		                            set_members);
	}
	return result;
}

JsonValue ValueToJson(const AwsServiceModel &model, const string &shape_name, const Value &value,
                      bool member_streaming) {
	auto &shape = model.RequireShape(shape_name);
	JsonValue result;
	switch (shape.type) {
	case AwsShapeType::STRUCTURE:
		return StructValueToJson(model, shape, value);
	case AwsShapeType::LIST: {
		if (value.type().id() != LogicalTypeId::LIST) {
			throw InvalidInputException("expected a LIST for '%s', got %s", shape.name, value.type().ToString());
		}
		auto &children = ListValue::GetChildren(value);
		Aws::Utils::Array<JsonValue> array(children.size());
		for (idx_t i = 0; i < children.size(); i++) {
			if (children[i].IsNull()) {
				if (!shape.sparse) {
					throw InvalidInputException("list '%s' does not allow NULL elements", shape.name);
				}
				array[i] = AwsJsonNullNode(); // sparse: the null is part of the payload
				continue;
			}
			array[i] = ValueToJson(model, shape.list_member_shape, children[i]);
		}
		return result.AsArray(array);
	}
	case AwsShapeType::MAP: {
		result.AsObject(JsonValue());
		if (value.type().id() == LogicalTypeId::MAP) {
			for (auto &entry : MapValue::GetChildren(value)) {
				auto &kv = StructValue::GetChildren(entry);
				if (kv[0].IsNull()) {
					continue;
				}
				if (kv[1].IsNull()) {
					if (shape.sparse) {
						result.WithObject(ToAws(kv[0].ToString()), AwsJsonNullNode());
					}
					continue;
				}
				result.WithObject(ToAws(kv[0].ToString()), ValueToJson(model, shape.map_value_shape, kv[1]));
			}
		} else if (value.type().id() == LogicalTypeId::STRUCT) {
			auto &children = StructValue::GetChildren(value);
			for (idx_t i = 0; i < children.size(); i++) {
				if (children[i].IsNull()) {
					if (shape.sparse) {
						result.WithObject(ToAws(StructType::GetChildName(value.type(), i).GetIdentifierName()),
						                  AwsJsonNullNode());
					}
					continue;
				}
				result.WithObject(ToAws(StructType::GetChildName(value.type(), i).GetIdentifierName()),
				                  ValueToJson(model, shape.map_value_shape, children[i]));
			}
		} else {
			throw InvalidInputException("expected a MAP for '%s', got %s", shape.name, value.type().ToString());
		}
		return result;
	}
	case AwsShapeType::STRING:
	case AwsShapeType::CHARACTER: {
		auto text = value.type().id() == LogicalTypeId::VARCHAR ? StringValue::Get(value) : value.ToString();
		ValidateEnum(shape, text);
		return result.AsString(ToAws(text));
	}
	case AwsShapeType::INTEGER:
	case AwsShapeType::SHORT:
	case AwsShapeType::BYTE:
		return result.AsInteger(value.DefaultCastAs(LogicalType::INTEGER).GetValue<int32_t>());
	case AwsShapeType::LONG:
		return result.AsInt64(value.DefaultCastAs(LogicalType::BIGINT).GetValue<int64_t>());
	case AwsShapeType::FLOAT:
	case AwsShapeType::DOUBLE:
	case AwsShapeType::BIG_DECIMAL: {
		auto number = value.DefaultCastAs(LogicalType::DOUBLE).GetValue<double>();
		if (std::isnan(number)) {
			return result.AsString("NaN");
		}
		if (std::isinf(number)) {
			return result.AsString(number > 0 ? "Infinity" : "-Infinity");
		}
		return result.AsDouble(number);
	}
	case AwsShapeType::BOOLEAN:
		return result.AsBool(value.DefaultCastAs(LogicalType::BOOLEAN).GetValue<bool>());
	case AwsShapeType::BLOB: {
		if (value.type().id() == LogicalTypeId::BLOB) {
			auto &bytes = StringValue::Get(value);
			return result.AsString(ToAws(Blob::ToBase64(string_t(bytes))));
		}
		if (shape.streaming || member_streaming) {
			// A STREAMING blob takes a VARCHAR as the raw bytes (like the CLI's --body file,
			// which is never base64); the canonical tree still carries base64.
			auto text = StringValue::Get(value.DefaultCastAs(LogicalType::VARCHAR));
			return result.AsString(ToAws(Blob::ToBase64(string_t(text))));
		}
		// A VARCHAR is taken as already base64-encoded, matching --cli-input-json.
		return result.AsString(ToAws(StringValue::Get(value.DefaultCastAs(LogicalType::VARCHAR))));
	}
	case AwsShapeType::TIMESTAMP:
		return result.AsDouble(TimestampValueToEpochSeconds(value));
	case AwsShapeType::DOCUMENT:
		return GenericValueToJson(value);
	default:
		throw NotImplementedException("input shape type of '%s' is not supported yet", shape.name);
	}
}

//! The --cli-input-json path: same validation, with JSON nodes as the source.
JsonValue JsonToCanonicalJson(const AwsServiceModel &model, const string &shape_name, JsonView json) {
	auto &shape = model.RequireShape(shape_name);
	JsonValue result;
	switch (shape.type) {
	case AwsShapeType::STRUCTURE: {
		if (!json.IsObject()) {
			throw InvalidInputException("expected a JSON object for '%s'", shape.name);
		}
		result.AsObject(JsonValue());
		set<string> provided;
		idx_t set_members = 0;
		for (const auto &entry : json.GetAllObjects()) {
			if (entry.second.IsNull()) {
				continue;
			}
			auto &member = FindMember(shape, FromAws(entry.first));
			result.WithObject(ToAws(member.name), JsonToCanonicalJson(model, member.shape, entry.second));
			provided.insert(member.name);
			set_members++;
		}
		for (auto &member : shape.members) {
			if (member.required && !provided.count(member.name)) {
				throw InvalidInputException("required input member '%s' of '%s' is missing", member.name, shape.name);
			}
		}
		if (shape.is_union && set_members != 1) {
			throw InvalidInputException("'%s' is a union: exactly one of its members must be set, got %llu", shape.name,
			                            set_members);
		}
		return result;
	}
	case AwsShapeType::LIST: {
		if (!json.IsListType()) {
			throw InvalidInputException("expected a JSON array for '%s'", shape.name);
		}
		auto source = json.AsArray();
		Aws::Utils::Array<JsonValue> array(source.GetLength());
		for (size_t i = 0; i < source.GetLength(); i++) {
			if (source[i].IsNull() && shape.sparse) {
				array[i] = AwsJsonNullNode();
				continue;
			}
			array[i] = JsonToCanonicalJson(model, shape.list_member_shape, source[i]);
		}
		return result.AsArray(array);
	}
	case AwsShapeType::MAP: {
		if (!json.IsObject()) {
			throw InvalidInputException("expected a JSON object for '%s'", shape.name);
		}
		result.AsObject(JsonValue());
		for (const auto &entry : json.GetAllObjects()) {
			if (entry.second.IsNull()) {
				if (shape.sparse) {
					result.WithObject(entry.first, AwsJsonNullNode());
				}
				continue;
			}
			result.WithObject(entry.first, JsonToCanonicalJson(model, shape.map_value_shape, entry.second));
		}
		return result;
	}
	case AwsShapeType::STRING:
	case AwsShapeType::CHARACTER: {
		if (!json.IsString()) {
			throw InvalidInputException("expected a JSON string for '%s'", shape.name);
		}
		auto text = FromAws(json.AsString());
		ValidateEnum(shape, text);
		return result.AsString(ToAws(text));
	}
	case AwsShapeType::INTEGER:
	case AwsShapeType::SHORT:
	case AwsShapeType::BYTE:
		if (!json.IsIntegerType()) {
			throw InvalidInputException("expected a JSON integer for '%s'", shape.name);
		}
		return result.AsInteger(json.AsInteger());
	case AwsShapeType::LONG:
		if (!json.IsIntegerType()) {
			throw InvalidInputException("expected a JSON integer for '%s'", shape.name);
		}
		return result.AsInt64(json.AsInt64());
	case AwsShapeType::FLOAT:
	case AwsShapeType::DOUBLE:
	case AwsShapeType::BIG_DECIMAL: {
		if (json.IsString()) {
			// The smithy convention for non-finite floats: the strings NaN / Infinity /
			// -Infinity (JSON numbers cannot carry them). Kept as strings in the canonical
			// tree; every serializer and the Value conversion know the forms.
			auto text = FromAws(json.AsString());
			if (text == "NaN" || text == "Infinity" || text == "-Infinity") {
				return result.AsString(ToAws(text));
			}
			throw InvalidInputException("expected a JSON number for '%s'", shape.name);
		}
		if (!json.IsIntegerType() && !json.IsFloatingPointType()) {
			throw InvalidInputException("expected a JSON number for '%s'", shape.name);
		}
		return result.AsDouble(json.AsDouble());
	}
	case AwsShapeType::BOOLEAN:
		if (!json.IsBool()) {
			throw InvalidInputException("expected a JSON boolean for '%s'", shape.name);
		}
		return result.AsBool(json.AsBool());
	case AwsShapeType::BLOB:
		if (!json.IsString()) {
			throw InvalidInputException("expected a base64 JSON string for '%s'", shape.name);
		}
		return result.AsString(json.AsString());
	case AwsShapeType::TIMESTAMP: {
		if (json.IsIntegerType() || json.IsFloatingPointType()) {
			return result.AsDouble(json.AsDouble());
		}
		if (json.IsString()) {
			return result.AsDouble(TimestampValueToEpochSeconds(Value(FromAws(json.AsString()))));
		}
		throw InvalidInputException("expected a timestamp (number or string) for '%s'", shape.name);
	}
	case AwsShapeType::DOCUMENT:
		return json.Materialize();
	default:
		throw NotImplementedException("input shape type of '%s' is not supported yet", shape.name);
	}
}

} // namespace

//===--------------------------------------------------------------------===//
// Request serialization (shared helpers + the json / rest-json protocols; the
// query / rest-xml protocols live in aws_sdk_xml_protocols.cpp)
//===--------------------------------------------------------------------===//

Value AwsEpochSecondsToTimestampValue(double epoch_seconds, const string &what) {
	auto micros = epoch_seconds * Interval::MICROS_PER_SEC;
	if (!(micros >= -9223372036854775808.0 && micros < 9223372036854775808.0)) {
		throw InvalidInputException("timestamp %s of '%s' is out of range", Value::DOUBLE(epoch_seconds).ToString(),
		                            what);
	}
	return Value::TIMESTAMPTZ(timestamp_tz_t(static_cast<int64_t>(micros)));
}

double AwsParseResponseTimestamp(const string &text, const string &what) {
	// Epoch seconds (explicit unixTimestamp renderings arrive as bare numbers).
	char *end = nullptr;
	auto numeric = std::strtod(text.c_str(), &end);
	if (end != text.c_str() && end && *end == '\0') {
		return numeric;
	}
	// ISO 8601: the SQL cast covers offsets and fractional seconds.
	auto cast = Value(text).DefaultTryCastAs(LogicalType::TIMESTAMP_TZ);
	if (cast && !cast->IsNull()) {
		return static_cast<double>(cast->GetValue<timestamp_tz_t>().value) / Interval::MICROS_PER_SEC;
	}
	// RFC822/IMF-fixdate: the DEFAULT header rendering ("Thu, 02 Dec 2026 15:30:00 GMT"),
	// which the SQL cast cannot parse.
	Aws::Utils::DateTime rfc822(ToAws(text), Aws::Utils::DateFormat::RFC822);
	if (rfc822.WasParseSuccessful()) {
		return rfc822.SecondsWithMSPrecision();
	}
	throw InvalidInputException(
	    "cannot parse response timestamp '%s' (%s): expected ISO 8601, RFC822/IMF-fixdate or epoch seconds", text,
	    what);
}

string AwsJsonScalarToText(JsonView node, const AwsShape &shape, const char *where, const string &format_override) {
	if (node.IsString()) {
		return FromAws(node.AsString());
	}
	if (node.IsBool()) {
		return node.AsBool() ? "true" : "false";
	}
	if (shape.type == AwsShapeType::TIMESTAMP) {
		// Effective format: the member's timestampFormat, the shape's, then the location default.
		auto format = format_override.empty() ? shape.timestamp_format : format_override;
		if (format.empty()) {
			format = StringUtil::CIEquals(where, "header") ? "rfc822" : "iso8601";
		}
		auto epoch_seconds = node.AsDouble();
		if (format == "unixTimestamp") {
			// botocore truncates to whole seconds (int(calendar.timegm(...))).
			auto whole_seconds = std::trunc(epoch_seconds);
			if (!AwsDoubleIsExactInt64(whole_seconds)) {
				throw InvalidInputException("timestamp %s of '%s' is out of range",
				                            Value::DOUBLE(epoch_seconds).ToString(), shape.name);
			}
			return std::to_string(static_cast<int64_t>(whole_seconds));
		}
		Aws::Utils::DateTime dt(epoch_seconds);
		if (format == "rfc822") {
			return FromAws(dt.ToGmtString(Aws::Utils::DateFormat::RFC822));
		}
		if (format == "iso8601") {
			return FromAws(dt.ToGmtString(Aws::Utils::DateFormat::ISO_8601));
		}
		// The trait gate refuses unknown timestampFormat values before serialization.
		throw NotImplementedException("timestampFormat '%s' of '%s' is not supported", format, shape.name);
	}
	if (shape.type == AwsShapeType::FLOAT || shape.type == AwsShapeType::DOUBLE ||
	    shape.type == AwsShapeType::BIG_DECIMAL) {
		// Rendered the way botocore's serializers do (python str()): an integral float keeps
		// its ".0", specials spell out.
		auto value = node.AsDouble();
		if (std::isnan(value)) {
			return "NaN";
		}
		if (std::isinf(value)) {
			return value > 0 ? "Infinity" : "-Infinity";
		}
		if (AwsDoubleIsExactInt64(value)) {
			return std::to_string(static_cast<int64_t>(value)) + ".0";
		}
		return FromAws(JsonValue().AsDouble(value).View().WriteCompact());
	}
	if (node.IsIntegerType()) {
		return std::to_string(node.AsInt64());
	}
	if (node.IsFloatingPointType()) {
		return FromAws(JsonValue().AsDouble(node.AsDouble()).View().WriteCompact());
	}
	throw InvalidInputException("cannot serialize member '%s' into the request %s", shape.name, where);
}

string AwsHeaderValue(const AwsServiceModel &model, const AwsMember &member, const AwsShape &member_shape,
                      JsonView node) {
	if (member.json_value) {
		// jsonvalue headers carry a JSON document: base64 of its compact text.
		return Blob::ToBase64(string_t(FromAws(node.Materialize().View().WriteCompact())));
	}
	if (node.IsListType() && member_shape.type == AwsShapeType::LIST) {
		// Header lists are comma-joined; string elements are quoted when they carry a comma
		// or a quote (botocore's _escape_header_list_string).
		auto &element_shape = model.RequireShape(member_shape.list_member_shape);
		auto array = node.AsArray();
		string result;
		for (size_t i = 0; i < array.GetLength(); i++) {
			if (array[i].IsNull()) {
				continue;
			}
			auto text = AwsJsonScalarToText(array[i], element_shape, "header");
			if ((element_shape.type == AwsShapeType::STRING || element_shape.type == AwsShapeType::CHARACTER) &&
			    (text.find(',') != string::npos || text.find('"') != string::npos)) {
				text = "\"" + StringUtil::Replace(text, "\"", "\\\"") + "\"";
			}
			if (!result.empty()) {
				result += ",";
			}
			result += text;
		}
		return result;
	}
	return AwsJsonScalarToText(node, member_shape, "header", member.timestamp_format);
}

JsonValue AwsJsonBodyFromCanonical(const AwsServiceModel &model, const string &shape_name, JsonView node,
                                   const string &member_format) {
	auto &shape = model.RequireShape(shape_name);
	if (node.IsNull()) {
		// A sparse list/map null in the canonical tree goes on the wire as a JSON null.
		return AwsJsonNullNode();
	}
	switch (shape.type) {
	case AwsShapeType::TIMESTAMP: {
		auto format = member_format.empty() ? shape.timestamp_format : member_format;
		if (format.empty() || format == "unixTimestamp") {
			// The protocol default for JSON bodies: epoch-second numbers stay numbers.
			return node.Materialize();
		}
		return JsonValue().AsString(ToAws(AwsJsonScalarToText(node, shape, "body", format)));
	}
	case AwsShapeType::STRUCTURE: {
		if (!node.IsObject()) {
			return node.Materialize();
		}
		JsonValue result;
		result.AsObject(JsonValue());
		for (auto &member : shape.members) {
			auto key = ToAws(member.name);
			if (!node.KeyExists(key)) {
				continue;
			}
			// botocore's JSON serializer (shared by 'json' and 'rest-json') writes body keys
			// by their locationName when the member has one.
			result.WithObject(
			    ToAws(member.location_name),
			    AwsJsonBodyFromCanonical(model, member.shape, node.GetObject(key), member.timestamp_format));
		}
		return result;
	}
	case AwsShapeType::LIST: {
		if (!node.IsListType()) {
			return node.Materialize();
		}
		auto source = node.AsArray();
		Aws::Utils::Array<JsonValue> array(source.GetLength());
		for (size_t i = 0; i < source.GetLength(); i++) {
			array[i] = AwsJsonBodyFromCanonical(model, shape.list_member_shape, source[i]);
		}
		return JsonValue().AsArray(array);
	}
	case AwsShapeType::MAP: {
		if (!node.IsObject()) {
			return node.Materialize();
		}
		JsonValue result;
		result.AsObject(JsonValue());
		for (const auto &entry : node.GetAllObjects()) {
			result.WithObject(entry.first, AwsJsonBodyFromCanonical(model, shape.map_value_shape, entry.second));
		}
		return result;
	}
	default:
		return node.Materialize();
	}
}

vector<string> AwsSplitHeaderList(const string &text) {
	vector<string> result;
	string current;
	bool in_quotes = false;
	for (idx_t i = 0; i < text.size(); i++) {
		char c = text[i];
		if (in_quotes) {
			if (c == '\\' && i + 1 < text.size()) {
				current += text[++i];
			} else if (c == '"') {
				in_quotes = false;
			} else {
				current += c;
			}
			continue;
		}
		if (c == '"') {
			in_quotes = true;
		} else if (c == ',') {
			StringUtil::Trim(current);
			result.push_back(current);
			current.clear();
		} else {
			current += c;
		}
	}
	StringUtil::Trim(current);
	if (!current.empty() || !result.empty()) {
		result.push_back(current);
	}
	return result;
}

JsonValue AwsJsonResponseBodyToCanonical(const AwsServiceModel &model, const AwsOperation &operation,
                                         const string &body) {
	JsonValue tree;
	if (operation.output_shape.empty()) {
		return JsonValue(Aws::String(body.empty() ? "{}" : body));
	}
	auto &output_shape = model.RequireShape(operation.output_shape);
	if (!output_shape.payload.empty()) {
		// The payload member IS the body: raw text for blob/string, parsed JSON otherwise.
		for (auto &member : output_shape.members) {
			if (member.name != output_shape.payload) {
				continue;
			}
			auto &payload_shape = model.RequireShape(member.shape);
			JsonValue result;
			result.AsObject(JsonValue());
			if (payload_shape.type == AwsShapeType::BLOB) {
				result.WithString(ToAws(member.name), ToAws(Blob::ToBase64(string_t(body))));
			} else if (payload_shape.type == AwsShapeType::STRING || payload_shape.type == AwsShapeType::CHARACTER) {
				result.WithString(ToAws(member.name), ToAws(body));
			} else if (body.empty()) {
				return result;
			} else {
				JsonValue parsed {ToAws(body)};
				if (!parsed.WasParseSuccessful()) {
					throw InvalidInputException("could not parse the response body as JSON");
				}
				if (payload_shape.type == AwsShapeType::DOCUMENT) {
					result.WithObject(ToAws(member.name), parsed.View().Materialize());
				} else {
					result.WithObject(ToAws(member.name), AwsJsonBodyToCanonical(model, member.shape, parsed.View()));
				}
			}
			return result;
		}
		throw InternalException("output shape '%s' names payload member '%s' that does not exist", output_shape.name,
		                        output_shape.payload);
	}
	JsonValue parsed {ToAws(body.empty() ? string("{}") : body)};
	if (!parsed.WasParseSuccessful()) {
		throw InvalidInputException("could not parse the response body as JSON");
	}
	return AwsJsonBodyToCanonical(model, operation.output_shape, parsed.View());
}

JsonValue AwsJsonBodyToCanonical(const AwsServiceModel &model, const string &shape_name, JsonView node,
                                 bool keys_are_member_names) {
	auto &shape = model.RequireShape(shape_name);
	switch (shape.type) {
	case AwsShapeType::STRUCTURE: {
		if (!node.IsObject() || node.IsListType()) {
			return node.Materialize();
		}
		JsonValue result;
		result.AsObject(JsonValue());
		set<string> consumed;
		for (auto &member : shape.members) {
			if (!member.location.empty()) {
				continue; // header/statusCode members never appear in the body
			}
			auto member_wire_name = keys_are_member_names ? member.name : member.location_name;
			auto wire_key = ToAws(member_wire_name);
			if (!node.KeyExists(wire_key)) {
				continue;
			}
			// A null member is absent in the canonical tree, but it IS consumed - it must not
			// leak through the unknown-key passthrough below.
			consumed.insert(member_wire_name);
			if (node.GetObject(wire_key).IsNull()) {
				continue;
			}
			result.WithObject(ToAws(member.name), AwsJsonBodyToCanonical(model, member.shape, node.GetObject(wire_key),
			                                                             keys_are_member_names));
		}
		// Keys the model does not know pass through untouched, for VARIANT mode.
		for (const auto &entry : node.GetAllObjects()) {
			if (!consumed.count(FromAws(entry.first))) {
				result.WithObject(entry.first, entry.second.Materialize());
			}
		}
		return result;
	}
	case AwsShapeType::LIST: {
		if (!node.IsListType()) {
			return node.Materialize();
		}
		auto source = node.AsArray();
		Aws::Utils::Array<JsonValue> array(source.GetLength());
		for (size_t i = 0; i < source.GetLength(); i++) {
			if (source[i].IsNull()) {
				// Sparse lists carry their nulls into the canonical tree as real nulls.
				array[i] = AwsJsonNullNode();
				continue;
			}
			array[i] = AwsJsonBodyToCanonical(model, shape.list_member_shape, source[i], keys_are_member_names);
		}
		return JsonValue().AsArray(array);
	}
	case AwsShapeType::MAP: {
		if (!node.IsObject() || node.IsListType()) {
			return node.Materialize();
		}
		JsonValue result;
		result.AsObject(JsonValue());
		for (const auto &entry : node.GetAllObjects()) {
			if (entry.second.IsNull()) {
				// Sparse maps keep their nulls; dense maps drop them (clients SHOULD skip a
				// null value in a dense map - smithy's DeserializesDenseSetMapAndSkipsNull).
				if (shape.sparse) {
					result.WithObject(entry.first, AwsJsonNullNode());
				}
				continue;
			}
			result.WithObject(
			    entry.first, AwsJsonBodyToCanonical(model, shape.map_value_shape, entry.second, keys_are_member_names));
		}
		return result;
	}
	default:
		return node.Materialize();
	}
}

void AwsAppendQueryMember(const AwsServiceModel &model, const AwsMember &member, const AwsShape &member_shape,
                          JsonView node, vector<pair<string, string>> &query) {
	if (node.IsListType()) {
		auto array = node.AsArray();
		for (size_t i = 0; i < array.GetLength(); i++) {
			query.emplace_back(
			    member.location_name,
			    AwsJsonScalarToText(array[i], model.RequireShape(member_shape.list_member_shape), "querystring"));
		}
		return;
	}
	if (node.IsObject() && member_shape.type == AwsShapeType::MAP) {
		// A querystring map must never override a key a modeled member already set; the
		// builders serialize maps after every other member, and existing keys win here.
		auto has_key = [&](const string &key) {
			for (auto &param : query) {
				if (param.first == key) {
					return true;
				}
			}
			return false;
		};
		auto &value_shape = model.RequireShape(member_shape.map_value_shape);
		for (const auto &entry : node.GetAllObjects()) {
			auto key = FromAws(entry.first);
			if (has_key(key)) {
				continue;
			}
			if (entry.second.IsListType() && value_shape.type == AwsShapeType::LIST) {
				// A map of lists fans out to one parameter per element under the entry's key.
				auto &element_shape = model.RequireShape(value_shape.list_member_shape);
				auto array = entry.second.AsArray();
				for (size_t i = 0; i < array.GetLength(); i++) {
					query.emplace_back(key, AwsJsonScalarToText(array[i], element_shape, "querystring"));
				}
				continue;
			}
			query.emplace_back(key, AwsJsonScalarToText(entry.second, value_shape, "querystring"));
		}
		return;
	}
	query.emplace_back(member.location_name,
	                   AwsJsonScalarToText(node, member_shape, "querystring", member.timestamp_format));
}

void AwsExpandRequestUri(const string &uri_template, const AwsShape &input_shape, JsonView inputs,
                         const AwsServiceModel &model, vector<pair<PathPartKind, string>> &parts) {
	string literal;
	idx_t i = 0;
	while (i < uri_template.size()) {
		char c = uri_template[i];
		if (c != '{') {
			literal += c;
			i++;
			continue;
		}
		if (!literal.empty()) {
			parts.emplace_back(PathPartKind::LITERAL, literal);
			literal.clear();
		}
		auto end = uri_template.find('}', i);
		if (end == string::npos) {
			throw InternalException("malformed requestUri template '%s'", uri_template);
		}
		auto label = uri_template.substr(i + 1, end - i - 1);
		bool greedy = !label.empty() && label.back() == '+';
		if (greedy) {
			label.pop_back();
		}
		// The label refers to a member by its locationName.
		const AwsMember *member = nullptr;
		for (auto &candidate : input_shape.members) {
			if (candidate.location == "uri" && candidate.location_name == label) {
				member = &candidate;
				break;
			}
		}
		if (!member) {
			throw InternalException("requestUri label '%s' has no matching uri member", label);
		}
		if (!inputs.KeyExists(ToAws(member->name)) || inputs.GetObject(ToAws(member->name)).IsNull()) {
			throw InvalidInputException("input member '%s' is required: it fills the '{%s}' part of the request path",
			                            member->name, label);
		}
		auto text = AwsJsonScalarToText(inputs.GetObject(ToAws(member->name)), model.RequireShape(member->shape), "uri",
		                                member->timestamp_format);
		if (text.empty()) {
			throw InvalidInputException("input member '%s' must not be empty: it fills the '{%s}' part of the "
			                            "request path",
			                            member->name, label);
		}
		// botocore percent-encodes every reserved character in a label (quote with safe='';
		// a greedy {label+} keeps its '/' separators). Pre-encoded text goes through
		// AddPathSegments, which leaves it alone.
		string encoded;
		for (unsigned char c : text) {
			bool unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
			                  c == '_' || c == '.' || c == '~' || (greedy && c == '/');
			if (unreserved) {
				encoded += static_cast<char>(c);
			} else {
				static const char *hex = "0123456789ABCDEF";
				encoded += '%';
				encoded += hex[c >> 4];
				encoded += hex[c & 0xF];
			}
		}
		parts.emplace_back(greedy ? PathPartKind::GREEDY : PathPartKind::SEGMENT, encoded);
		i = end + 1;
	}
	if (!literal.empty()) {
		parts.emplace_back(PathPartKind::LITERAL, literal);
	}
}

namespace {

bool HasHeader(const UnsignedRequest &request, const char *name) {
	for (auto &header : request.headers) {
		if (StringUtil::CIEquals(header.first, name)) {
			return true;
		}
	}
	return false;
}

UnsignedRequest BuildRestJsonRequest(const AwsServiceModel &model, const AwsOperation &operation, JsonView inputs) {
	UnsignedRequest request;
	request.method = operation.http_method;
	if (request.method == "PATCH") {
		// DuckDB's HTTP transport has no PATCH verb; refuse loudly here rather than signing a
		// request the transport later rejects (which would look like a retryable network failure).
		throw NotImplementedException("operation %s uses HTTP PATCH, which aws_sdk_call does not support yet",
		                              operation.name);
	}

	// The template's static part may carry literal query parameters ("/path?list-type=2").
	auto uri_template = operation.request_uri;
	string static_query;
	auto question = uri_template.find('?');
	if (question != string::npos) {
		static_query = uri_template.substr(question + 1);
		uri_template = uri_template.substr(0, question);
	}

	const AwsShape *input_shape = nullptr;
	if (!operation.input_shape.empty()) {
		input_shape = &model.RequireShape(operation.input_shape);
	}

	if (input_shape) {
		AwsExpandRequestUri(uri_template, *input_shape, inputs, model, request.path_parts);
	} else {
		request.path_parts.emplace_back(PathPartKind::LITERAL, uri_template);
	}
	if (!static_query.empty()) {
		for (auto &kv : StringUtil::Split(static_query, '&')) {
			auto eq = kv.find('=');
			if (eq == string::npos) {
				// "?delete"-style subresource keys are sent (and signed) bare, no '='.
				request.bare_query_keys.push_back(kv);
			} else {
				request.query.emplace_back(kv.substr(0, eq), kv.substr(eq + 1));
			}
		}
	}

	JsonValue body;
	bool body_has_members = false;
	bool shape_has_body_members = false;
	bool raw_payload_body = false;
	vector<pair<const AwsMember *, const AwsShape *>> deferred_query_maps;

	if (input_shape) {
		for (auto &member : input_shape->members) {
			auto key = ToAws(member.name);
			bool present = inputs.KeyExists(key) && !inputs.GetObject(key).IsNull();
			auto &member_shape = model.RequireShape(member.shape);
			if (member.location == "uri") {
				continue; // consumed by the template
			}
			if (member.location == "querystring") {
				if (present) {
					if (member_shape.type == AwsShapeType::MAP) {
						// Maps go last: their entries must not override modeled members' keys.
						deferred_query_maps.emplace_back(&member, &member_shape);
					} else {
						AwsAppendQueryMember(model, member, member_shape, inputs.GetObject(key), request.query);
					}
				}
				continue;
			}
			if (member.location == "header") {
				if (present) {
					request.headers.emplace_back(member.location_name,
					                             AwsHeaderValue(model, member, member_shape, inputs.GetObject(key)));
				}
				continue;
			}
			if (member.location == "headers") {
				if (present && inputs.GetObject(key).IsObject()) {
					for (const auto &entry : inputs.GetObject(key).GetAllObjects()) {
						request.headers.emplace_back(member.location_name + FromAws(entry.first),
						                             FromAws(entry.second.AsString()));
					}
				}
				continue;
			}
			if (member.location == "statusCode") {
				continue;
			}
			// A body member.
			if (!input_shape->payload.empty() && member.name != input_shape->payload) {
				// With an explicit payload member, other location-less members do not exist on the
				// wire; the C2J models do not produce this combination.
				continue;
			}
			shape_has_body_members = true;
			if (!present) {
				if (!input_shape->payload.empty() && member.name == input_shape->payload &&
				    (member_shape.type == AwsShapeType::STRUCTURE && !member_shape.is_union)) {
					// An absent STRUCTURE payload still serializes as an empty JSON document
					// (botocore sends {} with Content-Type), unlike absent blob/string payloads.
					request.body = "{}";
					request.has_body = true;
				}
				continue;
			}
			if (!input_shape->payload.empty()) {
				// The payload member is the whole body.
				auto node = inputs.GetObject(key);
				if (member_shape.type == AwsShapeType::BLOB || member_shape.type == AwsShapeType::STRING) {
					request.body = FromAws(node.AsString());
					if (member_shape.type == AwsShapeType::BLOB) {
						request.body = Blob::FromBase64(string_t(request.body));
					}
					// A raw blob/string payload carries no default Content-Type (botocore adds
					// none); a modelled ContentType header member provides one when set.
					raw_payload_body = true;
				} else {
					auto transformed = AwsJsonBodyFromCanonical(model, member.shape, node, member.timestamp_format);
					request.body = FromAws(transformed.View().WriteCompact());
				}
				request.has_body = true;
			} else {
				body.WithObject(
				    ToAws(member.location_name),
				    AwsJsonBodyFromCanonical(model, member.shape, inputs.GetObject(key), member.timestamp_format));
				body_has_members = true;
			}
		}
	}

	for (auto &deferred : deferred_query_maps) {
		AwsAppendQueryMember(model, *deferred.first, *deferred.second, inputs.GetObject(ToAws(deferred.first->name)),
		                     request.query);
	}

	if (body_has_members) {
		request.body = FromAws(body.View().WriteCompact());
		request.has_body = true;
	} else if (!request.has_body && shape_has_body_members && input_shape->payload.empty() &&
	           (request.method == "POST" || request.method == "PUT")) {
		// The operation models a JSON body; an empty one is sent as {}, as the SDK does.
		request.body = "{}";
		request.has_body = true;
	}
	if (request.has_body && request.method != "POST" && request.method != "PUT") {
		// The transport cannot send a body on GET/DELETE/HEAD, and SigV4 covers the payload hash:
		// signing a body that never goes on the wire is a guaranteed SignatureDoesNotMatch. Refuse
		// loudly instead. (botocore does send such bodies, so this is a transport limitation.)
		throw NotImplementedException(
		    "operation %s sends a request body on HTTP %s, which aws_sdk_call does not support yet", operation.name,
		    request.method);
	}
	// Content-Type goes with a body; a body-less rest-json request carries none (botocore
	// semantics - the aws-sdk-cpp clients sent it unconditionally, which AWS tolerates, but
	// the conformance oracle is botocore). A header member that set one explicitly wins.
	if (request.has_body && !raw_payload_body && !HasHeader(request, "content-type")) {
		request.headers.emplace_back("content-type", "application/json");
	}
	return request;
}

UnsignedRequest BuildJsonRpcRequest(const AwsServiceModel &model, const AwsOperation &operation, JsonView inputs) {
	UnsignedRequest request;
	request.method = operation.http_method.empty() ? "POST" : operation.http_method;
	request.path_parts.emplace_back(PathPartKind::LITERAL, operation.request_uri.empty() ? "/" : operation.request_uri);
	auto json_version = model.json_version.empty() ? "1.1" : model.json_version;
	request.headers.emplace_back("content-type", "application/x-amz-json-" + json_version);
	request.headers.emplace_back("x-amz-target", model.target_prefix + "." + operation.name);
	if (operation.input_shape.empty()) {
		request.body = "{}";
	} else {
		auto transformed = AwsJsonBodyFromCanonical(model, operation.input_shape, inputs);
		request.body = FromAws(transformed.View().WriteCompact());
	}
	request.has_body = true;
	return request;
}

//! smithy-rpc-v2-cbor: POST /service/<targetPrefix>/operation/<Name>, CBOR body.
UnsignedRequest BuildCborRequest(const AwsServiceModel &model, const AwsOperation &operation, JsonView inputs) {
	UnsignedRequest request;
	request.method = "POST";
	request.path_parts.emplace_back(PathPartKind::LITERAL,
	                                "/service/" + model.target_prefix + "/operation/" + operation.name);
	request.headers.emplace_back("smithy-protocol", "rpc-v2-cbor");
	// An event-stream response is accepted as such; everything else as CBOR.
	request.headers.emplace_back("accept", AwsEventStreamOutputMember(model, operation).empty()
	                                           ? "application/cbor"
	                                           : "application/vnd.amazon.eventstream");
	// X-Amz-Target is forbidden on this protocol; an operation WITHOUT an input shape sends
	// no body and no Content-Type, one WITH an input shape always sends a CBOR body (an
	// empty structure encodes as an empty map).
	if (!operation.input_shape.empty()) {
		request.body = AwsCborFromCanonical(model, operation.input_shape, inputs);
		request.has_body = true;
		request.headers.emplace_back("content-type", "application/cbor");
	}
	return request;
}

UnsignedRequest BuildProtocolRequest(const AwsServiceModel &model, const AwsOperation &operation, JsonView inputs,
                                     const string &endpoint_url, const string &region) {
	if (model.protocol == "json") {
		return BuildJsonRpcRequest(model, operation, inputs);
	}
	if (model.protocol == "rest-json") {
		return BuildRestJsonRequest(model, operation, inputs);
	}
	if (model.protocol == "query") {
		return BuildAwsQueryRequest(model, operation, inputs);
	}
	if (model.protocol == "ec2") {
		return BuildAwsQueryRequest(model, operation, inputs, /*ec2_variant=*/true);
	}
	if (model.protocol == "rest-xml") {
		return BuildAwsRestXmlRequest(model, operation, inputs, endpoint_url, region);
	}
	if (model.protocol == "smithy-rpc-v2-cbor") {
		return BuildCborRequest(model, operation, inputs);
	}
	throw NotImplementedException("protocol '%s' (service '%s') is not supported yet: aws_sdk_call interprets "
	                              "'json', 'rest-json', 'query', 'ec2', 'rest-xml' and 'smithy-rpc-v2-cbor'",
	                              model.protocol, model.service_name);
}

} // namespace

string AwsChecksumBase64(const string &algorithm, const string &data) {
	auto upper = StringUtil::Upper(algorithm);
	Aws::String payload(data.data(), data.size());
	if (upper == "CRC32") {
		auto buffer = Aws::Utils::HashingUtils::CalculateCRC32(payload);
		return FromAws(Aws::Utils::HashingUtils::Base64Encode(buffer));
	}
	if (upper == "CRC32C") {
		auto buffer = Aws::Utils::HashingUtils::CalculateCRC32C(payload);
		return FromAws(Aws::Utils::HashingUtils::Base64Encode(buffer));
	}
	if (upper == "SHA1") {
		auto buffer = Aws::Utils::HashingUtils::CalculateSHA1(payload);
		return FromAws(Aws::Utils::HashingUtils::Base64Encode(buffer));
	}
	if (upper == "SHA256") {
		auto buffer = Aws::Utils::HashingUtils::CalculateSHA256(payload);
		return FromAws(Aws::Utils::HashingUtils::Base64Encode(buffer));
	}
	if (upper == "CRC64NVME") {
		return AwsCrc64NvmeBase64(data);
	}
	throw NotImplementedException("request checksum algorithm '%s' is not supported by aws_sdk_call", algorithm);
}

namespace {

//! Glacier's x-amz-sha256-tree-hash: SHA256 over 1 MiB chunks, digests combined pairwise
//! until one remains, hex-encoded - botocore's add_glacier_checksums (calculate_tree_hash).
//! The SDK ships the identical algorithm.
string AwsGlacierTreeHashHex(const string &body) {
	using Aws::Utils::HashingUtils;
	return FromAws(HashingUtils::HexEncode(HashingUtils::CalculateSHA256TreeHash(ToAws(body))));
}

//! The operation's endpoint.hostPrefix with its {label}s filled from hostLabel input
//! members (by member name, the smithy rule). Values must be valid host labels.
string ExpandHostPrefix(const AwsServiceModel &model, const AwsOperation &operation, JsonView inputs) {
	optional_ptr<const AwsShape> shape;
	if (!operation.input_shape.empty()) {
		shape = &model.RequireShape(operation.input_shape);
	}
	string result;
	const auto &prefix = operation.host_prefix;
	for (idx_t i = 0; i < prefix.size();) {
		if (prefix[i] != '{') {
			result += prefix[i++];
			continue;
		}
		auto end = prefix.find('}', i);
		if (end == string::npos) {
			throw InvalidInputException("malformed endpoint.hostPrefix '%s'", prefix);
		}
		auto label = prefix.substr(i + 1, end - i - 1);
		const AwsMember *member = nullptr;
		if (shape) {
			for (auto &candidate : shape->members) {
				if (candidate.name == label) {
					member = &candidate;
					break;
				}
			}
		}
		if (!member) {
			throw InvalidInputException("endpoint.hostPrefix label '{%s}' has no matching input member", label);
		}
		auto key = ToAws(member->name);
		if (!inputs.KeyExists(key) || inputs.GetObject(key).IsNull()) {
			throw InvalidInputException("input member '%s' is required: it fills the '{%s}' part of the endpoint host",
			                            member->name, label);
		}
		auto text = AwsJsonScalarToText(inputs.GetObject(key), model.RequireShape(member->shape), "host");
		for (auto c : text) {
			if (!StringUtil::CharacterIsAlphaNumeric(c) && c != '-') {
				throw InvalidInputException("input member '%s' must be a valid host label to fill '{%s}', got '%s'",
				                            member->name, label, text);
			}
		}
		if (text.empty()) {
			throw InvalidInputException("input member '%s' must not be empty: it fills the '{%s}' part of the "
			                            "endpoint host",
			                            member->name, label);
		}
		result += text;
		i = end + 1;
	}
	return result;
}

UnsignedRequest BuildUnsignedRequest(const AwsServiceModel &model, const AwsOperation &operation, JsonView inputs,
                                     const string &endpoint_url, const string &region) {
	auto request = BuildProtocolRequest(model, operation, inputs, endpoint_url, region);
	// endpoint.hostPrefix: the expanded prefix text goes in front of the endpoint host
	// (botocore applies it on custom endpoints too). S3 virtual-host addressing set
	// host_prefix to "<bucket>" + "."; an operation never carries both.
	if (!operation.host_prefix.empty()) {
		D_ASSERT(request.host_prefix.empty());
		request.host_prefix = ExpandHostPrefix(model, operation, inputs);
	}

	// Request checksums (httpChecksum / httpChecksumRequired), protocol-independent: the
	// caller-chosen algorithm member decides; absent, the default is CRC32 - botocore's
	// 'when_required' behavior, which also fills the algorithm member's header.
	if (operation.checksum_required || !operation.checksum_algorithm_member.empty()) {
		string algorithm;
		const AwsMember *algorithm_member = nullptr;
		if (!operation.checksum_algorithm_member.empty() && !operation.input_shape.empty()) {
			for (auto &member : model.RequireShape(operation.input_shape).members) {
				if (member.name == operation.checksum_algorithm_member) {
					algorithm_member = &member;
					break;
				}
			}
		}
		if (algorithm_member) {
			auto key = ToAws(algorithm_member->name);
			if (inputs.KeyExists(key) && inputs.GetObject(key).IsString()) {
				algorithm = FromAws(inputs.GetObject(key).AsString());
			}
		}
		if (algorithm.empty() && operation.checksum_required) {
			algorithm = "CRC32";
			// botocore also announces the defaulted algorithm through the member's header.
			if (algorithm_member && algorithm_member->location == "header" &&
			    !HasHeader(request, algorithm_member->location_name.c_str())) {
				request.headers.emplace_back(algorithm_member->location_name, algorithm);
			}
		}
		if (!algorithm.empty()) {
			auto header_name = "x-amz-checksum-" + StringUtil::Lower(algorithm);
			if (!HasHeader(request, header_name.c_str())) {
				request.headers.emplace_back(header_name, AwsChecksumBase64(algorithm, request.body));
			}
		}
	}

	// awsQueryCompatible services (a query service moved to json/cbor): the header asks the
	// service for the legacy query error codes, as botocore sends on every request.
	if (model.query_compatible) {
		request.headers.emplace_back("x-amzn-query-mode", "true");
	}

	// botocore-parity service customizations (botocore handlers.py): without these the
	// request is refused by the service even though the model alone does not demand them.
	if (model.endpoint_prefix == "glacier" && !HasHeader(request, "x-amz-glacier-version")) {
		request.headers.emplace_back("x-amz-glacier-version", model.api_version);
	}
	if (model.endpoint_prefix == "glacier" &&
	    (operation.name == "UploadArchive" || operation.name == "UploadMultipartPart") &&
	    !HasHeader(request, "x-amz-sha256-tree-hash")) {
		// botocore's add_glacier_checksums; its companion x-amz-content-sha256 (the linear
		// hash) is what the signer computes as the payload hash anyway.
		request.headers.emplace_back("x-amz-sha256-tree-hash", AwsGlacierTreeHashHex(request.body));
	}
	if (operation.endpoint_operation && !HasHeader(request, "x-amz-api-version")) {
		// The DescribeEndpoints operation of an endpoint-discovery service.
		request.headers.emplace_back("x-amz-api-version", model.api_version);
	}
	// apigateway only - apigatewayv2 shares the endpoint prefix but botocore registers the
	// Accept customization for the original service alone.
	if (model.service_name == "apigateway" && !HasHeader(request, "accept")) {
		request.headers.emplace_back("accept", "application/json");
	}
	if (model.endpoint_prefix == "cloudsearchdomain" && operation.name == "Search" && request.method == "GET" &&
	    !request.query.empty()) {
		// botocore's change_get_to_post: the search query moves into a form-encoded POST body
		// (search strings can exceed URL length limits).
		string body;
		for (auto &param : request.query) {
			if (!body.empty()) {
				body += "&";
			}
			body += param.first + "=" + FromAws(Aws::Utils::StringUtils::URLEncode(param.second.c_str()));
		}
		request.query.clear();
		request.method = "POST";
		request.body = std::move(body);
		request.has_body = true;
		request.headers.emplace_back("content-type", "application/x-www-form-urlencoded");
	}
	return request;
}

//! SigV4 with the payload hash pinned to UNSIGNED-PAYLOAD, for authtype v4-unsigned-body /
//! unsignedPayload operations - what botocore sends for them on every scheme. The SDK's
//! AWSAuthV4Signer cannot produce this on the header-signing path (its signBody flag is
//! ignored there and ComputePayloadHash is not virtual), so the canonical request is built
//! here with the SDK's own public helpers: same canonicalization
//! (CanonicalizeRequestSigningString with urlEscapePath=false - the storage carries the
//! encoding mode, see BuildAwsSdkRequest), same unsigned-header set, same HMAC chain.
bool SignAwsRequestV4UnsignedPayload(Aws::Http::HttpRequest &request,
                                     const std::shared_ptr<Aws::Auth::AWSCredentialsProvider> &provider,
                                     const string &service, const string &region) {
	using Aws::Utils::ByteBuffer;
	using Aws::Utils::HashingUtils;
	static const char *UNSIGNED_PAYLOAD = "UNSIGNED-PAYLOAD";

	auto credentials = provider->GetAWSCredentials();
	if (credentials.GetAWSAccessKeyId().empty() || credentials.GetAWSSecretKey().empty()) {
		return true; // anonymous requests go out unsigned, like the SDK signer
	}
	if (!credentials.GetSessionToken().empty()) {
		request.SetAwsSessionToken(credentials.GetSessionToken());
	}
	request.SetHeaderValue("x-amz-content-sha256", UNSIGNED_PAYLOAD);
	auto now = Aws::Utils::DateTime::Now();
	auto date_value = now.ToGmtString(Aws::Utils::DateFormat::ISO_8601_BASIC);
	request.SetHeaderValue("x-amz-date", date_value);

	Aws::StringStream headers_stream, signed_stream;
	for (const auto &header : Aws::Auth::AWSAuthHelper::CanonicalizeHeaders(request.GetHeaders())) {
		auto name = FromAws(header.first);
		// The SDK signer's unsigned set (its m_unsignedHeaders).
		if (name == "user-agent" || name == "x-amzn-trace-id" || name == "transfer-encoding") {
			continue;
		}
		headers_stream << header.first << ":" << header.second << "\n";
		signed_stream << header.first << ";";
	}
	auto signed_headers = signed_stream.str();
	if (!signed_headers.empty()) {
		signed_headers.pop_back();
	}

	auto canonical = Aws::Auth::AWSAuthHelper::CanonicalizeRequestSigningString(request, /*urlEscapePath=*/false);
	canonical += headers_stream.str();
	canonical += "\n";
	canonical += signed_headers;
	canonical += "\n";
	canonical += UNSIGNED_PAYLOAD;

	auto canonical_hash = HashingUtils::HexEncode(HashingUtils::CalculateSHA256(canonical));
	auto simple_date = now.ToGmtString(Aws::Auth::AWSAuthHelper::SIMPLE_DATE_FORMAT_STR);
	auto scope = simple_date + "/" + ToAws(region) + "/" + ToAws(service) + "/aws4_request";
	auto string_to_sign = Aws::String("AWS4-HMAC-SHA256\n") + date_value + "\n" + scope + "\n" + canonical_hash;

	auto hmac = [](const Aws::String &data, const ByteBuffer &key) {
		return HashingUtils::CalculateSHA256HMAC(
		    ByteBuffer(reinterpret_cast<const unsigned char *>(data.data()), data.size()), key);
	};
	auto secret = "AWS4" + credentials.GetAWSSecretKey();
	auto key = ByteBuffer(reinterpret_cast<const unsigned char *>(secret.data()), secret.size());
	key = hmac(simple_date, key);
	key = hmac(ToAws(region), key);
	key = hmac(ToAws(service), key);
	key = hmac("aws4_request", key);
	auto signature = HashingUtils::HexEncode(hmac(string_to_sign, key));

	auto authorization = Aws::String("AWS4-HMAC-SHA256 Credential=") + credentials.GetAWSAccessKeyId() + "/" + scope +
	                     ", SignedHeaders=" + signed_headers + ", Signature=" + signature;
	request.SetAwsAuthorization(authorization);
	return true;
}

Aws::Http::HttpMethod ParseHttpMethod(const string &method) {
	if (method == "GET") {
		return Aws::Http::HttpMethod::HTTP_GET;
	}
	if (method == "POST") {
		return Aws::Http::HttpMethod::HTTP_POST;
	}
	if (method == "PUT") {
		return Aws::Http::HttpMethod::HTTP_PUT;
	}
	if (method == "DELETE") {
		return Aws::Http::HttpMethod::HTTP_DELETE;
	}
	if (method == "HEAD") {
		return Aws::Http::HttpMethod::HTTP_HEAD;
	}
	// No PATCH: DuckDB's HTTP transport has no PATCH verb, and BuildRestJsonRequest already
	// refused it with the operation's name.
	throw NotImplementedException("HTTP method '%s' is not supported by aws_sdk_call", method);
}

} // namespace

//===--------------------------------------------------------------------===//
// Public: option parsing
//===--------------------------------------------------------------------===//

static int64_t ParseDurationMs(const string &text, const char *what) {
	idx_t pos = 0;
	while (pos < text.size() && (StringUtil::CharacterIsDigit(text[pos]) || text[pos] == '.')) {
		pos++;
	}
	if (pos == 0) {
		throw InvalidInputException("invalid %s '%s': expected a number with an optional ms/s/m suffix", what, text);
	}
	double number;
	size_t consumed = 0;
	try {
		// The digit/dot scan admits strings stod rejects ('.') or overflows on; both must
		// surface as the same clean input error, not a raw std exception out of bind.
		number = std::stod(text.substr(0, pos), &consumed);
	} catch (std::exception &) {
		throw InvalidInputException("invalid %s '%s': expected a number with an optional ms/s/m suffix", what, text);
	}
	if (consumed != pos) {
		// stod parses the longest valid prefix; '1.2.3' must not pass as 1.2.
		throw InvalidInputException("invalid %s '%s': expected a number with an optional ms/s/m suffix", what, text);
	}
	auto to_ms = [&](double factor) {
		auto ms = number * factor;
		if (!(ms >= 0) || ms >= static_cast<double>(NumericLimits<int64_t>::Maximum())) {
			throw InvalidInputException("invalid %s '%s': duration out of range", what, text);
		}
		return static_cast<int64_t>(ms);
	};
	auto unit = StringUtil::Lower(StringUtil::Replace(text.substr(pos), " ", ""));
	if (unit == "ms") {
		return to_ms(1);
	}
	if (unit.empty() || unit == "s") {
		return to_ms(1000);
	}
	if (unit == "m" || unit == "min") {
		return to_ms(60 * 1000);
	}
	throw InvalidInputException("invalid %s '%s': unknown unit '%s'", what, text, unit);
}

//! "67108864", "64MiB", "64mb", "256 KiB", "1gib" - binary units, bytes without a suffix.
static idx_t ParseSizeBytes(const string &text, const char *what) {
	idx_t pos = 0;
	while (pos < text.size() && (StringUtil::CharacterIsDigit(text[pos]) || text[pos] == '.')) {
		pos++;
	}
	double number;
	size_t consumed = 0;
	try {
		if (pos == 0) {
			throw std::invalid_argument(text);
		}
		number = std::stod(text.substr(0, pos), &consumed);
	} catch (std::exception &) {
		throw InvalidInputException("invalid %s '%s': expected a byte count with an optional KiB/MiB/GiB suffix", what,
		                            text);
	}
	if (consumed != pos) {
		// stod parses the longest valid prefix; '1.2.3MiB' must not pass as 1.2 MiB.
		throw InvalidInputException("invalid %s '%s': expected a byte count with an optional KiB/MiB/GiB suffix", what,
		                            text);
	}
	auto unit = StringUtil::Lower(StringUtil::Replace(text.substr(pos), " ", ""));
	double factor;
	if (unit.empty() || unit == "b") {
		factor = 1;
	} else if (unit == "kb" || unit == "kib" || unit == "k") {
		factor = 1024.0;
	} else if (unit == "mb" || unit == "mib" || unit == "m") {
		factor = 1024.0 * 1024;
	} else if (unit == "gb" || unit == "gib" || unit == "g") {
		factor = 1024.0 * 1024 * 1024;
	} else {
		throw InvalidInputException("invalid %s '%s': unknown unit '%s'", what, text, unit);
	}
	auto bytes = number * factor;
	if (!(bytes >= 0) || bytes >= static_cast<double>(NumericLimits<int64_t>::Maximum())) {
		throw InvalidInputException("invalid %s '%s': size out of range", what, text);
	}
	return static_cast<idx_t>(bytes);
}

AwsCallOptions ParseAwsSdkCallOptions(const Value &options) {
	AwsCallOptions result;
	if (options.IsNull()) {
		return result;
	}
	vector<std::pair<string, Value>> entries;
	if (options.type().id() == LogicalTypeId::STRUCT) {
		auto &children = StructValue::GetChildren(options);
		for (idx_t i = 0; i < children.size(); i++) {
			entries.emplace_back(StructType::GetChildName(options.type(), i).GetIdentifierName(), children[i]);
		}
	} else if (options.type().id() == LogicalTypeId::MAP) {
		for (auto &entry : MapValue::GetChildren(options)) {
			auto &kv = StructValue::GetChildren(entry);
			if (!kv[0].IsNull()) {
				entries.emplace_back(kv[0].ToString(), kv[1]);
			}
		}
	} else {
		throw InvalidInputException("aws_sdk_call: options must be a STRUCT, e.g. options := {region: 'us-east-1'}");
	}

	for (auto &entry : entries) {
		auto key = StringUtil::Lower(entry.first);
		auto &value = entry.second;
		if (value.IsNull()) {
			continue;
		}
		if (key == "region") {
			result.region = StringValue::Get(value.DefaultCastAs(LogicalType::VARCHAR));
		} else if (key == "endpoint") {
			result.endpoint = StringValue::Get(value.DefaultCastAs(LogicalType::VARCHAR));
		} else if (key == "secret") {
			result.secret = StringValue::Get(value.DefaultCastAs(LogicalType::VARCHAR));
		} else if (key == "models_path") {
			result.models_path = StringValue::Get(value.DefaultCastAs(LogicalType::VARCHAR));
		} else if (key == "retry") {
			if (value.type().IsNumeric()) {
				result.retries = value.DefaultCastAs(LogicalType::BIGINT).GetValue<int64_t>();
				if (result.retries < 0) {
					throw InvalidInputException("aws_sdk_call: options.retry must not be negative");
				}
			} else {
				result.retry_budget_ms = ParseDurationMs(StringValue::Get(value), "options.retry");
			}
		} else if (key == "timeout") {
			if (value.type().IsNumeric()) {
				result.timeout_seconds =
				    NumericCast<idx_t>(value.DefaultCastAs(LogicalType::BIGINT).GetValue<int64_t>());
			} else {
				auto ms = ParseDurationMs(StringValue::Get(value), "options.timeout");
				result.timeout_seconds = NumericCast<idx_t>((ms + 999) / 1000);
			}
		} else if (key == "max_body_size") {
			if (value.type().IsNumeric()) {
				auto bytes = value.DefaultCastAs(LogicalType::BIGINT).GetValue<int64_t>();
				if (bytes < 0) {
					throw InvalidInputException("aws_sdk_call: options.max_body_size must not be negative");
				}
				result.max_body_size = NumericCast<idx_t>(bytes);
			} else {
				result.max_body_size = ParseSizeBytes(StringValue::Get(value), "options.max_body_size");
			}
		} else if (key == "paginate") {
			result.paginate = BooleanValue::Get(value.DefaultCastAs(LogicalType::BOOLEAN));
		} else if (key == "fips") {
			result.use_fips = BooleanValue::Get(value.DefaultCastAs(LogicalType::BOOLEAN));
		} else if (key == "dualstack") {
			result.use_dualstack = BooleanValue::Get(value.DefaultCastAs(LogicalType::BOOLEAN));
		} else if (key == "force_path_style") {
			result.s3_force_path_style = BooleanValue::Get(value.DefaultCastAs(LogicalType::BOOLEAN));
		} else if (key == "accelerate") {
			result.s3_accelerate = BooleanValue::Get(value.DefaultCastAs(LogicalType::BOOLEAN));
		} else if (key == "dry_run") {
			result.dry_run = BooleanValue::Get(value.DefaultCastAs(LogicalType::BOOLEAN));
		} else if (key == "empty_status") {
			result.empty_status = BooleanValue::Get(value.DefaultCastAs(LogicalType::BOOLEAN));
		} else if (key == "on_error") {
			auto mode = StringUtil::Lower(StringValue::Get(value.DefaultCastAs(LogicalType::VARCHAR)));
			if (mode == "raise") {
				result.raise_on_error = true;
			} else if (mode == "status") {
				result.raise_on_error = false;
			} else {
				throw InvalidInputException("aws_sdk_call: options.on_error must be 'status' or 'raise', got '%s'",
				                            mode);
			}
		} else {
			throw InvalidInputException("aws_sdk_call: unknown option '%s'. Known options: region, endpoint, secret, "
			                            "retry, timeout, paginate, empty_status, on_error, dry_run, models_path, "
			                            "max_body_size, "
			                            "fips, dualstack, force_path_style, accelerate",
			                            entry.first);
		}
	}
	return result;
}

//===--------------------------------------------------------------------===//
// Public: op resolution, input normalization
//===--------------------------------------------------------------------===//

AwsSdkOp ResolveAwsSdkOp(ClientContext &context, const string &op, const string &models_path_option) {
	auto trimmed = StringUtil::Replace(op, "\t", " ");
	StringUtil::Trim(trimmed);
	auto space = trimmed.find(' ');
	if (space == string::npos) {
		throw InvalidInputException("aws_sdk_call: op must be '<service> <operation>' in CLI vocabulary, e.g. "
		                            "'s3tables list-table-buckets', got '%s'",
		                            op);
	}
	auto service = trimmed.substr(0, space);
	auto op_name = trimmed.substr(space + 1);
	StringUtil::Trim(op_name);

	auto models_path = models_path_option;
	if (models_path.empty()) {
		Value setting;
		if (context.TryGetCurrentSetting("aws_sdk_models_path", setting) && !setting.IsNull()) {
			models_path = StringValue::Get(setting);
		}
	}

	AwsSdkOp result;
	result.model = LoadAwsServiceModel(context, service, models_path);
	result.operation = &result.model->RequireOperation(op_name);
	// The trait gate's unconditional part: refuse an operation whose op-level or OUTPUT
	// traits the interpreter does not implement - at resolve time, before anything could
	// go on the wire (dry_run included). Input-side traits are gated against the members
	// the call actually passes, once the inputs are normalized (CheckAwsSdkTraitGateForInputs
	// in Execute and in aws_sdk_call's bind) - an absent member has no wire effect.
	CheckAwsSdkTraitGateUnconditional(*result.model, *result.operation);
	return result;
}

Aws::Utils::Json::JsonValue NormalizeAwsSdkInputs(const AwsServiceModel &model, const AwsOperation &operation,
                                                  const Value &inputs) {
	if (operation.input_shape.empty()) {
		if (!inputs.IsNull()) {
			throw InvalidInputException("operation %s takes no input", operation.name);
		}
		JsonValue empty;
		empty.AsObject(JsonValue());
		return empty;
	}
	auto &shape = model.RequireShape(operation.input_shape);
	if (inputs.IsNull()) {
		// Check required members even when inputs were omitted entirely.
		for (auto &member : shape.members) {
			if (member.required) {
				throw InvalidInputException("required input member '%s' of '%s' is missing", member.name, shape.name);
			}
		}
		JsonValue empty;
		empty.AsObject(JsonValue());
		return empty;
	}
	return StructValueToJson(model, shape, inputs);
}

//===--------------------------------------------------------------------===//
// Public: types
//===--------------------------------------------------------------------===//

static LogicalType ShapeToTypeInternal(const AwsServiceModel &model, const string &shape_name, set<string> &path) {
	auto &shape = model.RequireShape(shape_name);
	switch (shape.type) {
	case AwsShapeType::STRUCTURE: {
		if (path.count(shape_name)) {
			// A recursive shape cannot become a finite STRUCT type; degrade to JSON there.
			return LogicalType::JSON();
		}
		if (shape.members.empty()) {
			return LogicalType::JSON();
		}
		path.insert(shape_name);
		child_list_t<LogicalType> children;
		for (auto &member : shape.members) {
			children.emplace_back(member.name, ShapeToTypeInternal(model, member.shape, path));
		}
		path.erase(shape_name);
		if (shape.is_union) {
			return LogicalType::UNION(std::move(children));
		}
		return LogicalType::STRUCT(std::move(children));
	}
	case AwsShapeType::LIST:
		if (path.count(shape_name)) {
			return LogicalType::JSON();
		}
		path.insert(shape_name);
		{
			auto child = ShapeToTypeInternal(model, shape.list_member_shape, path);
			path.erase(shape_name);
			return LogicalType::LIST(std::move(child));
		}
	case AwsShapeType::MAP:
		if (path.count(shape_name)) {
			return LogicalType::JSON();
		}
		path.insert(shape_name);
		{
			auto child = ShapeToTypeInternal(model, shape.map_value_shape, path);
			path.erase(shape_name);
			return LogicalType::MAP(LogicalType::VARCHAR, std::move(child));
		}
	case AwsShapeType::STRING:
	case AwsShapeType::CHARACTER:
		return LogicalType::VARCHAR;
	case AwsShapeType::INTEGER:
	case AwsShapeType::SHORT:
	case AwsShapeType::BYTE:
		return LogicalType::INTEGER;
	case AwsShapeType::LONG:
		return LogicalType::BIGINT;
	case AwsShapeType::FLOAT:
		return LogicalType::FLOAT;
	case AwsShapeType::DOUBLE:
	case AwsShapeType::BIG_DECIMAL:
		return LogicalType::DOUBLE;
	case AwsShapeType::BOOLEAN:
		return LogicalType::BOOLEAN;
	case AwsShapeType::BLOB:
		return LogicalType::BLOB;
	case AwsShapeType::TIMESTAMP:
		return LogicalType::TIMESTAMP_TZ;
	case AwsShapeType::DOCUMENT:
	default:
		return LogicalType::JSON();
	}
}

LogicalType AwsShapeToLogicalType(const AwsServiceModel &model, const string &shape_name) {
	set<string> path;
	return ShapeToTypeInternal(model, shape_name, path);
}

LogicalType AwsCallStatusType() {
	return LogicalType::STRUCT({{"ok", LogicalType::BOOLEAN},
	                            {"http_status", LogicalType::INTEGER},
	                            {"code", LogicalType::VARCHAR},
	                            {"message", LogicalType::VARCHAR},
	                            {"request_id", LogicalType::VARCHAR},
	                            {"attempts", LogicalType::INTEGER},
	                            {"elapsed", LogicalType::INTERVAL}});
}

LogicalType AwsCallRequestType() {
	return LogicalType::STRUCT({{"method", LogicalType::VARCHAR},
	                            {"url", LogicalType::VARCHAR},
	                            {"headers", LogicalType::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR)},
	                            {"body", LogicalType::VARCHAR}});
}

//===--------------------------------------------------------------------===//
// Public: signing and execution
//===--------------------------------------------------------------------===//

bool AwsSigningDoubleEncodesPath(const AwsServiceModel &model, const AwsResolvedEndpoint *resolved) {
	if (resolved && resolved->has_disable_double_encoding) {
		return !resolved->disable_double_encoding;
	}
	// botocore selects S3SigV4Auth (canonical path = the single encoding, no re-encode) for
	// metadata signatureVersion "s3" (s3) and "s3v4" (s3control) only; everything else -
	// including s3tables and s3outposts, which are plain "v4" - re-encodes per SigV4.
	return model.signature_version != "s3" && model.signature_version != "s3v4";
}

AwsSdkSignedRequest BuildAwsSdkRequest(const AwsServiceModel &model, const AwsOperation &operation, JsonView inputs,
                                       const string &region, const string &endpoint_url,
                                       const std::shared_ptr<Aws::Auth::AWSCredentialsProvider> &credentials,
                                       const AwsResolvedEndpoint *resolved) {
	if (resolved && resolved->sigv4a_only) {
		// S3 multi-region access points and friends resolve to SigV4A-only endpoints; the
		// aws-sdk-cpp core signer has no SigV4A implementation (it needs the CRT), so refuse
		// before anything could go out mis-signed. See docs/aws_sdk_call_coverage.md.
		throw NotImplementedException(
		    "operation %s resolves to an endpoint requiring SigV4A, which aws_sdk_call cannot sign yet",
		    operation.name);
	}
	auto unsigned_request = BuildUnsignedRequest(model, operation, inputs, endpoint_url, region);
	if (resolved) {
		for (auto &header : resolved->headers) {
			unsigned_request.headers.push_back(header);
		}
	}

	// S3 virtual-host addressing: the serializer hands back the bucket to hoist into the host
	// (only when the endpoint is the model's default - an override stays path-style).
	auto effective_endpoint = endpoint_url;
	if (!unsigned_request.host_prefix.empty()) {
		auto scheme_end = effective_endpoint.find("://");
		D_ASSERT(scheme_end != string::npos);
		effective_endpoint.insert(scheme_end + 3, unsigned_request.host_prefix);
	}

	// An endpoint override may carry a base path (http://localhost:9000/base); the operation
	// path appends after it. Label values arrive percent-encoded exactly the way botocore
	// writes them on the wire (quote with safe=''), so TWO paths are kept: the wire path uses
	// the parts verbatim, while the URI object holds what the signer canonicalizes. The
	// signer runs with urlEscapePath=false, whose canonical path is ONE strict RFC3986
	// encode of the stored segments (URI::GetURLEncodedPath; the urlEscapePath=true branch
	// is useless here: it encodes the stored path TWICE, with a first pass that leaves the
	// SDK's legacy characters '$&,:=@' bare - against botocore's wire bytes that signs
	// triple-encoded, see docs/aws_sdk_call_testing.md). The one encode means the stored
	// path must be whatever the service's canonical path is MINUS one encoding layer:
	// double-encoding services (plain SigV4) canonicalize the received path re-encoded, so
	// label parts keep the wire encoding and the signer's pass turns '%2F' into '%252F'
	// (never into a path separator); the S3 family (s3/s3control) signs the single (wire)
	// encoding, so label parts are stored DECODED and the signer's pass reproduces the wire
	// bytes. Template literals carry no percent-encoding and are stored verbatim in both
	// modes.
	const bool double_encode_path = AwsSigningDoubleEncodesPath(model, resolved);
	Aws::Http::URI uri(ToAws(effective_endpoint));
	{
		auto percent_decode = [](const string &text) {
			string decoded;
			for (idx_t i = 0; i < text.size(); i++) {
				if (text[i] == '%' && i + 2 < text.size()) {
					decoded += static_cast<char>(std::stoi(text.substr(i + 1, 2), nullptr, 16));
					i += 2;
				} else {
					decoded += text[i];
				}
			}
			return decoded;
		};
		auto base_path = FromAws(uri.GetPath());
		if (base_path == "/") {
			// The URI object reports "/" for a path-less endpoint; operation paths carry
			// their own leading slash.
			base_path.clear();
		}
		auto stored_path = base_path;
		auto wire_path = base_path;
		// A single bare "/" operation path adds nothing: the resolved endpoint's base path
		// stands (botocore's merge - "/bucket" + "/" stays "/bucket", not "/bucket/").
		bool whole_path_is_bare_slash = unsigned_request.path_parts.size() == 1 &&
		                                unsigned_request.path_parts[0].first == PathPartKind::LITERAL &&
		                                unsigned_request.path_parts[0].second == "/";
		if (!whole_path_is_bare_slash) {
			for (auto &part : unsigned_request.path_parts) {
				wire_path += part.second;
				if (part.first == PathPartKind::LITERAL || double_encode_path) {
					stored_path += part.second;
				} else {
					stored_path += percent_decode(part.second);
				}
			}
		}
		uri.SetPath(ToAws(stored_path));
		unsigned_request.wire_path = std::move(wire_path);
	}
	for (auto &param : unsigned_request.query) {
		uri.AddQueryStringParameter(param.first.c_str(), param.second.c_str());
	}
	if (!unsigned_request.bare_query_keys.empty()) {
		// S3's "?tagging"-style subresource keys carry no '='; the SDK sends and signs them
		// bare, so they are spliced in front of the parsed parameters as raw query text.
		auto existing = FromAws(uri.GetQueryString()); // "?a=b" or ""
		auto combined = "?" + StringUtil::Join(unsigned_request.bare_query_keys, "&");
		if (existing.size() > 1) {
			combined += "&" + existing.substr(1);
		}
		uri.SetQueryString(ToAws(combined));
	}

	auto request = Aws::MakeShared<Aws::Http::Standard::StandardHttpRequest>("aws_sdk_call", uri,
	                                                                         ParseHttpMethod(unsigned_request.method));
	auto host = FromAws(uri.GetAuthority());
	if (uri.GetPort() != 80 && uri.GetPort() != 443) {
		host += ":" + std::to_string(uri.GetPort());
	}

	// The wire URL, captured before signing: the signer's canonicalization may rewrite the
	// URI object (a bare subresource key like '?List' becomes 'List=List'), and the wire path
	// keeps botocore's encoding rather than the URI object's.
	auto scheme_split = effective_endpoint.find("://");
	auto wire_url = effective_endpoint.substr(0, scheme_split + 3) + host + unsigned_request.wire_path +
	                FromAws(uri.GetQueryString());
	request->SetHeaderValue(Aws::Http::HOST_HEADER, ToAws(host));
	for (auto &header : unsigned_request.headers) {
		request->SetHeaderValue(ToAws(header.first), ToAws(header.second));
	}
	if (unsigned_request.has_body) {
		auto stream = Aws::MakeShared<Aws::StringStream>("aws_sdk_call");
		*stream << unsigned_request.body;
		request->AddContentBody(stream);
		request->SetContentLength(Aws::Utils::StringUtils::to_string(unsigned_request.body.size()));
	}

	if (operation.auth_none) {
		// authtype none / smithy.api#noAuth (e.g. sts AssumeRoleWithWebIdentity): the request
		// must go out unsigned - credentials may not even exist for these calls.
	} else if (operation.unsigned_payload) {
		// authtype v4-unsigned-body / unsignedPayload: SigV4 over UNSIGNED-PAYLOAD, like
		// botocore - the streaming services behind these operations do not read a payload
		// hash. The endpoint rules' signing overrides apply here too.
		auto signing_name =
		    (resolved && !resolved->signing_name.empty()) ? resolved->signing_name : model.SigningName();
		auto signing_region = (resolved && !resolved->signing_region.empty()) ? resolved->signing_region : region;
		if (!SignAwsRequestV4UnsignedPayload(*request, credentials, signing_name, signing_region)) {
			throw IOException("aws_sdk_call: failed to sign the %s request (are the credentials resolvable?)",
			                  operation.name);
		}
	} else {
		// The endpoint rules may override the signing name/region (S3 access points sign for
		// the access point's region, for example).
		auto signing_name =
		    (resolved && !resolved->signing_name.empty()) ? resolved->signing_name : model.SigningName();
		auto signing_region = (resolved && !resolved->signing_region.empty()) ? resolved->signing_region : region;
		// Canonical-path encoding: most services re-encode the already-encoded wire path
		// ("double encoding", plain SigV4); only s3 and s3control sign the single encoding.
		// The discriminator is NOT the signing name - s3tables and s3outposts sign as
		// "s3tables"/"s3-outposts" with signatureVersion v4 and double-encode like everyone
		// else. The resolved endpoint's authSchemes carry disableDoubleEncoding explicitly
		// (the S3-family rulesets); without it, metadata signatureVersion "s3"/"s3v4" marks
		// botocore's S3SigV4Auth (no re-encode). AwsSigningDoubleEncodesPath() selected what
		// the URI object STORES for label parts above; the signer itself always runs with
		// urlEscapePath=false, i.e. canonical path = one encode of the stored path (the
		// comment above the URI construction explains why the true branch cannot work).
		Aws::Client::AWSAuthV4Signer signer(credentials, ToAws(signing_name).c_str(), ToAws(signing_region),
		                                    Aws::Client::AWSAuthV4Signer::PayloadSigningPolicy::RequestDependent,
		                                    /*urlEscapePath=*/false);
		if (!signer.SignRequest(*request)) {
			throw IOException("aws_sdk_call: failed to sign the %s request (are the credentials resolvable?)",
			                  operation.name);
		}
	}

	AwsSdkSignedRequest result;
	result.method = unsigned_request.method;
	result.url = wire_url;
	for (const auto &header : request->GetHeaders()) {
		result.headers.emplace_back(FromAws(header.first), FromAws(header.second));
	}
	result.body = unsigned_request.body;
	return result;
}

//! True when the operation's output declares a blob/string payload member - the raw body
//! IS that member, so even an EMPTY body materializes it (an empty object is still an
//! object; botocore hands back an empty stream, never an absent one).
static bool AwsOutputHasRawPayload(const AwsServiceModel &model, const AwsOperation &operation) {
	if (operation.output_shape.empty()) {
		return false;
	}
	auto &output_shape = model.RequireShape(operation.output_shape);
	if (output_shape.payload.empty()) {
		return false;
	}
	for (auto &member : output_shape.members) {
		if (member.name == output_shape.payload) {
			auto type = model.RequireShape(member.shape).type;
			return type == AwsShapeType::BLOB || type == AwsShapeType::STRING || type == AwsShapeType::CHARACTER;
		}
	}
	return false;
}

static string HeaderOrEmpty(const case_insensitive_map_t<string> &headers, const string &name) {
	auto it = headers.find(name);
	return it == headers.end() ? string() : it->second;
}

//! The request id, from the header names AWS services use for it.
static string RequestIdFromHeaders(const case_insensitive_map_t<string> &headers) {
	for (auto name : {"x-amzn-requestid", "x-amz-request-id", "x-amzn-request-id"}) {
		auto value = HeaderOrEmpty(headers, name);
		if (!value.empty()) {
			return value;
		}
	}
	return string();
}

//! The error code, from the places the json/rest-json protocols put it - or, for the XML
//! protocols, from <ErrorResponse><Error><Code> (query) / <Error><Code> (S3 rest-xml).
static void ParseErrorInfo(const AwsRawHttpResponse &response, AwsCallStatus &status) {
	auto first_char = response.body.find_first_not_of(" \t\r\n");
	if (first_char != string::npos && response.body[first_char] == '<') {
		string code, message, request_id;
		if (ParseAwsXmlErrorBody(response.body, code, message, request_id)) {
			status.error_code = code;
			status.error_message = message;
			status.request_id = RequestIdFromHeaders(response.headers);
			if (status.request_id.empty()) {
				status.request_id = request_id;
			}
			return;
		}
	}
	auto code = HeaderOrEmpty(response.headers, "x-amzn-query-error");
	if (!code.empty()) {
		// awsQueryCompatible services: "CustomCode;Sender" - the legacy query error code.
		auto semi = code.find(';');
		if (semi != string::npos) {
			code = code.substr(0, semi);
		}
	}
	if (code.empty()) {
		code = HeaderOrEmpty(response.headers, "x-amzn-errortype");
	}
	JsonValue body(ToAws(response.body));
	JsonView view;
	bool has_body = !response.body.empty() && body.WasParseSuccessful();
	if (has_body) {
		view = body.View();
	}
	if (code.empty() && has_body) {
		if (view.ValueExists("__type")) {
			code = FromAws(view.GetString("__type"));
		} else if (view.ValueExists("code")) {
			code = FromAws(view.GetString("code"));
		} else if (view.ValueExists("Code")) {
			code = FromAws(view.GetString("Code"));
		}
	}
	// "namespace#ErrorCode:extra" -> "ErrorCode"
	auto hash = code.find('#');
	if (hash != string::npos) {
		code = code.substr(hash + 1);
	}
	auto colon = code.find(':');
	if (colon != string::npos) {
		code = code.substr(0, colon);
	}
	status.error_code = code;
	if (has_body) {
		if (view.ValueExists("message")) {
			status.error_message = FromAws(view.GetString("message"));
		} else if (view.ValueExists("Message")) {
			status.error_message = FromAws(view.GetString("Message"));
		} else if (view.ValueExists("errorMessage")) {
			status.error_message = FromAws(view.GetString("errorMessage"));
		}
	}
	status.request_id = RequestIdFromHeaders(response.headers);
}

static bool IsRetryable(const AwsRawHttpResponse &response, const string &error_code) {
	if (!response.request_made) {
		return true;
	}
	switch (response.status) {
	case 429:
	case 500:
	case 502:
	case 503:
	case 504:
		return true;
	default:
		break;
	}
	static const char *retryable_codes[] = {
	    "Throttling",           "ThrottlingException",       "TooManyRequestsException",
	    "RequestThrottled",     "RequestThrottledException", "SlowDown",
	    "RequestLimitExceeded", "PriorRequestNotComplete"};
	for (auto code : retryable_codes) {
		if (error_code == code) {
			return true;
		}
	}
	return false;
}

AwsSdkCallResult ExecuteAwsSdkCall(DatabaseInstance &db, const AwsServiceModel &model, const AwsOperation &operation,
                                   JsonView inputs, const AwsCallOptions &options, const string &region,
                                   const string &endpoint_url,
                                   const std::shared_ptr<Aws::Auth::AWSCredentialsProvider> &credentials,
                                   const AwsResolvedEndpoint *resolved) {
	AwsSdkCallResult result;
	auto &status = result.status;
	auto start = std::chrono::steady_clock::now();
	auto elapsed_ms = [&]() {
		return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();
	};

	AwsRawHttpResponse response;
	// Error bodies arrive in the protocol's own encoding; CBOR ones are decoded to JSON text
	// first so the shared error-field extraction (__type / message) applies.
	auto parse_error_info = [&](const AwsRawHttpResponse &raw, AwsCallStatus &into) {
		if (model.protocol == "smithy-rpc-v2-cbor" && !raw.body.empty()) {
			try {
				auto decoded = AwsCborToJson(raw.body);
				AwsRawHttpResponse translated = raw;
				translated.body = FromAws(decoded.View().WriteCompact());
				ParseErrorInfo(translated, into);
				return;
			} catch (std::exception &) { // fall through to the raw body
			}
		}
		ParseErrorInfo(raw, into);
	};
	idx_t attempt = 0;
	while (true) {
		attempt++;
		// Re-sign every attempt: X-Amz-Date must be fresh if retries back off for a while.
		auto signed_request = BuildAwsSdkRequest(model, operation, inputs, region, endpoint_url, credentials, resolved);
		response = PerformAwsHttpRequest(db, signed_request.method, signed_request.url, signed_request.headers,
		                                 signed_request.body, options.timeout_seconds);
		if (response.request_made && response.status < 300) {
			// A success after failed attempts must not keep reporting the failed attempt: the row
			// is this response's story, so the error fields reset and request_id is the winner's.
			status.error_code.clear();
			status.error_message.clear();
			status.request_id = RequestIdFromHeaders(response.headers);
			break;
		}
		status.error_code.clear();
		status.error_message.clear();
		parse_error_info(response, status);
		if (!IsRetryable(response, status.error_code)) {
			break;
		}
		bool budget_based = options.retry_budget_ms > 0;
		auto backoff_ms = MinValue<int64_t>(100 * (int64_t(1) << MinValue<idx_t>(attempt - 1, 4)), 1600);
		if (budget_based) {
			if (elapsed_ms() + backoff_ms >= options.retry_budget_ms) {
				break;
			}
		} else if (attempt >= options.MaxAttempts()) {
			break;
		}
		std::this_thread::sleep_for(std::chrono::milliseconds(backoff_ms));
	}

	status.attempts = NumericCast<int32_t>(attempt);
	status.elapsed_micros =
	    std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - start).count();
	result.response_headers = response.headers;

	if (!response.request_made) {
		status.ok = false;
		status.http_status = -1;
		status.error_code = "TransportError";
		status.error_message = response.error;
		return result;
	}
	status.http_status = response.status;
	if (response.status >= 300) {
		status.ok = false;
		parse_error_info(response, status);
		if (status.error_code.empty()) {
			status.error_code = "HTTP" + std::to_string(response.status);
		}
		return result;
	}

	if (response.body.size() > options.max_body_size) {
		// Response bodies are buffered whole (streaming blob outputs are BOUNDED blobs here);
		// a body over the cap is an error row, not an unbounded allocation handed to a column.
		status.ok = false;
		status.error_code = "ResponseTooLarge";
		auto base = StringUtil::Format("the %s %s response body is %llu bytes, over options.max_body_size (%llu)",
		                               model.service_name, AwsOperationToKebab(operation.name), response.body.size(),
		                               options.max_body_size);
		if (model.service_name == "s3") {
			status.error_message =
			    base + "; read large objects through httpfs instead, e.g. FROM read_blob('s3://<bucket>/<key>')";
		} else {
			status.error_message = base + "; raise options.max_body_size to buffer a larger response";
		}
		return result;
	}

	// Response checksum validation (httpChecksum.requestValidationModeMember): when the
	// caller set the mode member to ENABLED, the first supported checksum header the
	// response carries is validated against the buffered body, botocore-style - its
	// priority order minus the CRT-only xxhash family and minus sha512 (aws-sdk-cpp's
	// HashingUtils has no SHA512; S3, the only service modelling the trait, cannot store
	// sha512 object checksums), skipping S3's composite multipart values (a '-' suffix is
	// not base64 of a whole-body digest).
	if (!operation.checksum_validation_member.empty()) {
		auto mode_key = ToAws(operation.checksum_validation_member);
		bool enabled = inputs.KeyExists(mode_key) && inputs.GetObject(mode_key).IsString() &&
		               StringUtil::CIEquals(FromAws(inputs.GetObject(mode_key).AsString()), "ENABLED");
		if (enabled) {
			for (auto algorithm : {"crc64nvme", "crc32c", "crc32", "sha1", "sha256"}) {
				bool modeled = false;
				for (auto &candidate : operation.response_algorithms) {
					modeled = modeled || StringUtil::CIEquals(candidate, algorithm);
				}
				auto header = response.headers.find("x-amz-checksum-" + string(algorithm));
				if (!modeled || header == response.headers.end() || header->second.find('-') != string::npos) {
					continue;
				}
				auto computed = AwsChecksumBase64(algorithm, response.body);
				if (computed != header->second) {
					status.ok = false;
					status.error_code = "ResponseChecksumMismatch";
					status.error_message =
					    StringUtil::Format("the response checksum header x-amz-checksum-%s (%s) does not match the "
					                       "checksum of the received body (%s)",
					                       algorithm, header->second, computed);
					return result;
				}
				break; // the first checksum the response carries decides, like botocore
			}
		}
	}

	status.ok = true;
	if (!AwsEventStreamOutputMember(model, operation).empty()) {
		// A response event stream: the raw frames go to the decoder; there is no JSON body.
		result.raw_body = response.body;
		result.body = JsonValue(Aws::String("{}"));
	} else if (response.body.empty() && !AwsOutputHasRawPayload(model, operation)) {
		result.body = JsonValue(Aws::String("{}"));
	} else if (model.protocol == "smithy-rpc-v2-cbor") {
		// CBOR decodes shape-free (map keys are member names, kept verbatim); the
		// canonicalization pass keeps sparse-container nulls and drops dense-map ones.
		try {
			auto decoded = AwsCborToJson(response.body);
			result.body = operation.output_shape.empty()
			                  ? std::move(decoded)
			                  : AwsJsonBodyToCanonical(model, operation.output_shape, decoded.View(), true);
		} catch (std::exception &ex) {
			status.ok = false;
			status.error_code = "SerializationError";
			status.error_message = string("could not parse the response body as CBOR: ") + ex.what();
		}
	} else if (model.protocol == "query" || model.protocol == "rest-xml" || model.protocol == "ec2") {
		// The XML protocols: the canonical JSON tree comes from the model-driven conversion.
		// It also feeds VARIANT mode - XML has no faithful model-free JSON rendering (a
		// single-element list is indistinguishable from a nested object), so unlike the JSON
		// protocols, fields the model does not know are not preserved there.
		try {
			result.body = AwsXmlResponseToJson(model, operation, response.body);
		} catch (std::exception &ex) {
			status.ok = false;
			status.error_code = "SerializationError";
			status.error_message = string("could not parse the response body as XML: ") + ex.what();
		}
	} else {
		// Wire keys use locationName (botocore's JSON protocols both directions); the
		// canonical tree is keyed by member names, payload members absorb raw bodies, and
		// unknown keys pass through for VARIANT.
		try {
			result.body = AwsJsonResponseBodyToCanonical(model, operation, response.body);
		} catch (std::exception &ex) {
			status.ok = false;
			status.error_code = "SerializationError";
			status.error_message = ex.what();
		}
	}
	return result;
}

JsonValue AwsSdkParseResponse(ClientContext &context, const string &op, int32_t status,
                              const case_insensitive_map_t<string> &headers, const string &body,
                              const string &models_path) {
	auto resolved_op = ResolveAwsSdkOp(context, op, models_path); // the trait gate applies here too
	auto &model = *resolved_op.model;
	auto &operation = *resolved_op.operation;
	JsonValue reply;

	if (status >= 300) {
		AwsRawHttpResponse response;
		response.request_made = true;
		response.status = status;
		response.headers = headers;
		response.body = body;
		if (model.protocol == "smithy-rpc-v2-cbor" && !body.empty()) {
			try {
				response.body = FromAws(AwsCborToJson(body).View().WriteCompact());
			} catch (std::exception &) { // keep the raw body
			}
		}
		AwsCallStatus call_status;
		ParseErrorInfo(response, call_status);
		reply.WithString("error_code", ToAws(call_status.error_code.empty() ? "HTTP" + std::to_string(status)
		                                                                    : call_status.error_code));
		reply.WithString("error_message", ToAws(call_status.error_message));
		return reply;
	}

	if (!AwsEventStreamOutputMember(model, operation).empty()) {
		// A response event stream: one row object per decoded frame, like Execute's
		// variant mode. Malformed frames throw - this is also the offline entry the
		// crafted-frame decoder tests drive.
		auto frames = DecodeAwsEventStream(body);
		Aws::Utils::Array<JsonValue> rows(frames.size());
		for (idx_t i = 0; i < frames.size(); i++) {
			rows[i] = AwsEventFrameToJson(frames[i]);
		}
		reply.WithArray("events", rows);
		return reply;
	}

	JsonValue tree;
	bool empty_without_payload = body.empty() && !AwsOutputHasRawPayload(model, operation);
	if (operation.output_shape.empty()) {
		// No modelled output: there is nothing to parse into (VARIANT mode is where raw
		// bodies survive).
		tree = JsonValue(Aws::String("{}"));
	} else if (model.protocol == "smithy-rpc-v2-cbor") {
		tree = body.empty() ? JsonValue(Aws::String("{}"))
		                    : AwsJsonBodyToCanonical(model, operation.output_shape, AwsCborToJson(body).View(), true);
	} else if (model.protocol == "query" || model.protocol == "rest-xml" || model.protocol == "ec2") {
		tree = empty_without_payload ? JsonValue(Aws::String("{}")) : AwsXmlResponseToJson(model, operation, body);
	} else {
		tree = AwsJsonResponseBodyToCanonical(model, operation, body);
	}

	// Non-body output members, like PageToValue fills them for Execute.
	if (!operation.output_shape.empty()) {
		auto &output_shape = model.RequireShape(operation.output_shape);
		for (auto &member : output_shape.members) {
			if (member.location == "header") {
				auto it = headers.find(member.location_name);
				if (it != headers.end()) {
					auto &member_shape = model.RequireShape(member.shape);
					if (member.json_value) {
						tree.WithObject(ToAws(member.name),
						                JsonValue().AsString(ToAws(Blob::FromBase64(string_t(it->second)))));
					} else if (member_shape.type == AwsShapeType::LIST) {
						auto parts = AwsSplitHeaderList(it->second);
						Aws::Utils::Array<JsonValue> array(parts.size());
						for (idx_t part_idx = 0; part_idx < parts.size(); part_idx++) {
							array[part_idx] = JsonValue().AsString(ToAws(parts[part_idx]));
						}
						tree.WithArray(ToAws(member.name), array);
					} else if (member_shape.type == AwsShapeType::TIMESTAMP) {
						// Header timestamps default to RFC822; the canonical tree carries
						// epoch-second numbers like every other timestamp.
						auto epoch_seconds = AwsParseResponseTimestamp(it->second, member.name);
						if (AwsDoubleIsExactInt64(epoch_seconds)) {
							tree.WithInt64(ToAws(member.name), static_cast<int64_t>(epoch_seconds));
						} else {
							tree.WithDouble(ToAws(member.name), epoch_seconds);
						}
					} else {
						tree.WithString(ToAws(member.name), ToAws(it->second));
					}
				}
			} else if (member.location == "headers") {
				// A prefix map is always present in the parsed output, empty included.
				JsonValue map;
				map.AsObject(JsonValue());
				for (auto &header : headers) {
					if (StringUtil::CIEquals(header.first.substr(0, member.location_name.size()),
					                         member.location_name)) {
						map.WithString(ToAws(header.first.substr(member.location_name.size())), ToAws(header.second));
					}
				}
				tree.WithObject(ToAws(member.name), map);
			} else if (member.location == "statusCode") {
				tree.WithInteger(ToAws(member.name), status);
			}
		}
	}
	reply.WithObject("output", tree);
	return reply;
}

//===--------------------------------------------------------------------===//
// Public: result values
//===--------------------------------------------------------------------===//

Value AwsCallStatus::ToValue() const {
	child_list_t<Value> children;
	children.emplace_back("ok", Value::BOOLEAN(ok));
	children.emplace_back("http_status", http_status < 0 ? Value(LogicalType::INTEGER) : Value::INTEGER(http_status));
	children.emplace_back("code", error_code.empty() ? Value(LogicalType::VARCHAR) : Value(error_code));
	children.emplace_back("message", error_message.empty() ? Value(LogicalType::VARCHAR) : Value(error_message));
	children.emplace_back("request_id", request_id.empty() ? Value(LogicalType::VARCHAR) : Value(request_id));
	children.emplace_back("attempts", Value::INTEGER(attempts));
	children.emplace_back("elapsed", Value::INTERVAL(0, 0, elapsed_micros));
	return Value::STRUCT(std::move(children));
}

Value AwsCallRequestValue(const AwsSdkSignedRequest &request) {
	vector<Value> keys;
	vector<Value> values;
	for (auto &header : request.headers) {
		keys.emplace_back(header.first);
		values.emplace_back(header.second);
	}
	child_list_t<Value> children;
	children.emplace_back("method", Value(request.method));
	children.emplace_back("url", Value(request.url));
	children.emplace_back("headers",
	                      Value::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR, std::move(keys), std::move(values)));
	// A binary body (CBOR) cannot live in a VARCHAR; expose it as base64 (the Content-Type
	// header tells readers which bodies are encoded this way).
	if (Utf8Proc::IsValid(request.body.data(), request.body.size())) {
		children.emplace_back("body", Value(request.body));
	} else {
		children.emplace_back("body", Value(Blob::ToBase64(string_t(request.body))));
	}
	return Value::STRUCT(std::move(children));
}

string AwsJsonToString(JsonView json) {
	return FromAws(json.WriteCompact());
}

Value AwsJsonToValue(const AwsServiceModel &model, const string &shape_name, const LogicalType &type, JsonView json,
                     bool present) {
	if (!present || json.IsNull()) {
		return Value(type);
	}
	auto &shape = model.RequireShape(shape_name);
	if (type.IsJSONType()) {
		return Value(AwsJsonToString(json)).DefaultCastAs(type);
	}
	switch (shape.type) {
	case AwsShapeType::STRUCTURE: {
		if (!json.IsObject()) {
			return Value(type);
		}
		if (shape.is_union) {
			D_ASSERT(type.id() == LogicalTypeId::UNION);
			child_list_t<LogicalType> members;
			for (idx_t i = 0; i < UnionType::GetMemberCount(type); i++) {
				members.emplace_back(UnionType::GetMemberName(type, i), UnionType::GetMemberType(type, i));
			}
			for (idx_t i = 0; i < shape.members.size(); i++) {
				auto key = ToAws(shape.members[i].name);
				if (json.KeyExists(key) && !json.GetObject(key).IsNull()) {
					auto member_value =
					    AwsJsonToValue(model, shape.members[i].shape, members[i].second, json.GetObject(key), true);
					return Value::UNION(std::move(members), NumericCast<uint8_t>(i), std::move(member_value));
				}
			}
			return Value(type);
		}
		D_ASSERT(type.id() == LogicalTypeId::STRUCT);
		vector<Value> children;
		for (idx_t i = 0; i < shape.members.size(); i++) {
			auto key = ToAws(shape.members[i].name);
			bool member_present = json.KeyExists(key);
			children.push_back(AwsJsonToValue(model, shape.members[i].shape, StructType::GetChildType(type, i),
			                                  member_present ? json.GetObject(key) : JsonView(), member_present));
		}
		return Value::STRUCT(type, std::move(children));
	}
	case AwsShapeType::LIST: {
		if (!json.IsListType()) {
			return Value(type);
		}
		auto child_type = ListType::GetChildType(type);
		auto array = json.AsArray();
		vector<Value> children;
		for (size_t i = 0; i < array.GetLength(); i++) {
			children.push_back(AwsJsonToValue(model, shape.list_member_shape, child_type, array[i], true));
		}
		return Value::LIST(child_type, std::move(children));
	}
	case AwsShapeType::MAP: {
		if (!json.IsObject()) {
			return Value(type);
		}
		auto value_type = MapType::ValueType(type);
		vector<Value> keys;
		vector<Value> values;
		for (const auto &entry : json.GetAllObjects()) {
			keys.emplace_back(FromAws(entry.first));
			values.push_back(AwsJsonToValue(model, shape.map_value_shape, value_type, entry.second, true));
		}
		return Value::MAP(LogicalType::VARCHAR, value_type, std::move(keys), std::move(values));
	}
	case AwsShapeType::STRING:
	case AwsShapeType::CHARACTER:
		return Value(json.IsString() ? FromAws(json.AsString()) : AwsJsonToString(json));
	case AwsShapeType::INTEGER:
	case AwsShapeType::SHORT:
	case AwsShapeType::BYTE:
		return Value::INTEGER(json.AsInteger());
	case AwsShapeType::LONG:
		return Value::BIGINT(json.AsInt64());
	case AwsShapeType::FLOAT:
	case AwsShapeType::DOUBLE:
	case AwsShapeType::BIG_DECIMAL: {
		double number;
		if (json.IsString()) {
			auto text = FromAws(json.AsString());
			if (text == "NaN") {
				number = std::nan("");
			} else if (text == "Infinity") {
				number = std::numeric_limits<double>::infinity();
			} else if (text == "-Infinity") {
				number = -std::numeric_limits<double>::infinity();
			} else {
				number = std::stod(text);
			}
		} else {
			number = json.AsDouble();
		}
		if (shape.type == AwsShapeType::FLOAT) {
			return Value::FLOAT(static_cast<float>(number));
		}
		return Value::DOUBLE(number);
	}
	case AwsShapeType::BOOLEAN:
		return Value::BOOLEAN(json.AsBool());
	case AwsShapeType::BLOB: {
		if (!json.IsString()) {
			return Value(type);
		}
		auto bytes = Blob::FromBase64(string_t(FromAws(json.AsString())));
		return Value::BLOB_RAW(bytes);
	}
	case AwsShapeType::TIMESTAMP: {
		if (json.IsString()) {
			auto text = FromAws(json.AsString());
			// The SQL cast first (exact micros for ISO 8601); response headers default to
			// RFC822/IMF-fixdate, which only the fallback parses.
			auto cast = Value(text).DefaultTryCastAs(LogicalType::TIMESTAMP_TZ);
			if (cast && !cast->IsNull()) {
				return *cast;
			}
			return AwsEpochSecondsToTimestampValue(AwsParseResponseTimestamp(text, shape.name), shape.name);
		}
		return AwsEpochSecondsToTimestampValue(json.AsDouble(), shape.name);
	}
	default:
		return Value(type);
	}
}

void ThrowAwsSdkCallError(const string &op_label, const AwsCallStatus &status) {
	// Raised because on_error := 'raise'; the message says so, because the OTHER error
	// channel - the default - reports service errors as call_status rows, and readers of
	// this exception often want that instead.
	auto message = StringUtil::Format("aws_sdk_call '%s' failed: %s - %s (HTTP %d%s; raised because on_error is "
	                                  "'raise' - the default on_error 'status' reports service errors as "
	                                  "call_status rows instead)",
	                                  op_label, status.error_code, status.error_message, status.http_status,
	                                  status.request_id.empty() ? "" : ", request id " + status.request_id);
	if (StringUtil::Contains(status.error_code, "Throttl") || status.http_status == 429) {
		throw IOException("%s after %d attempts", message, status.attempts);
	}
	if (StringUtil::Contains(status.error_code, "AccessDenied") ||
	    StringUtil::Contains(status.error_code, "Forbidden") || status.http_status == 403) {
		throw PermissionException(message);
	}
	if (StringUtil::Contains(status.error_code, "NotFound") || status.http_status == 404) {
		throw InvalidInputException(message);
	}
	throw IOException(message);
}

//===--------------------------------------------------------------------===//
// Public: helpers
//===--------------------------------------------------------------------===//

static void WriteCanonical(JsonView node, string &out) {
	if (node.IsObject() && !node.IsListType()) {
		out += '{';
		bool first = true;
		for (const auto &entry : node.GetAllObjects()) { // Aws::Map iterates sorted
			if (!first) {
				out += ',';
			}
			first = false;
			out += FromAws(JsonValue().AsString(entry.first).View().WriteCompact());
			out += ':';
			WriteCanonical(entry.second, out);
		}
		out += '}';
		return;
	}
	if (node.IsListType()) {
		out += '[';
		auto array = node.AsArray();
		for (size_t i = 0; i < array.GetLength(); i++) {
			if (i > 0) {
				out += ',';
			}
			WriteCanonical(array[i], out);
		}
		out += ']';
		return;
	}
	out += FromAws(node.Materialize().View().WriteCompact());
}

string AwsCanonicalJson(const string &json_text) {
	if (json_text.empty()) {
		return json_text;
	}
	JsonValue parsed((Aws::String(json_text.data(), json_text.size())));
	if (!parsed.WasParseSuccessful()) {
		return json_text;
	}
	string result;
	WriteCanonical(parsed.View(), result);
	return result;
}

string ResolveAwsSdkRegion(ClientContext &context, const AwsCallOptions &options, const string &secret_region) {
	if (!options.region.empty()) {
		return options.region;
	}
	if (!secret_region.empty()) {
		return secret_region;
	}
	auto resolved = ResolveAwsRegion(context, "", "");
	if (resolved.empty()) {
		throw InvalidInputException(
		    "aws_sdk_call: no region - pass options := {region: '...'} or set s3_region / AWS_REGION");
	}
	return resolved;
}

//! Precedence: options.endpoint > AWS_ENDPOINT_URL_<SERVICE-ID> > AWS_ENDPOINT_URL > the model's
//! default endpoint for the region. Tests that assert a full URL must pin options.endpoint, or
//! the ambient environment (e.g. the stub harness env scripts/aws_sdk_call_test/README.md
//! documents) changes what they assert.
string ResolveAwsSdkEndpointOverride(const AwsServiceModel &model, const AwsCallOptions &options) {
	if (!options.endpoint.empty()) {
		return options.endpoint;
	}
	// The AWS-standard endpoint override env vars, which the SDK's clients honor too - kept so a
	// call routed through the interpreter reaches the same endpoint the SDK path would. The
	// service-specific name comes from the model's serviceId, uppercased, non-alphanumerics to
	// '_' ("Redshift Serverless" -> AWS_ENDPOINT_URL_REDSHIFT_SERVERLESS).
	string service_env = "AWS_ENDPOINT_URL_";
	for (auto c : model.service_id.empty() ? model.service_name : model.service_id) {
		service_env += StringUtil::CharacterIsAlphaNumeric(c) ? StringUtil::CharacterToUpper(c) : '_';
	}
	for (auto env_name : {service_env.c_str(), "AWS_ENDPOINT_URL"}) {
		auto env = getenv(env_name); // NOLINT(concurrency-mt-unsafe)
		if (env && *env) {
			return string(env);
		}
	}
	return string();
}

string ResolveAwsSdkEndpoint(const AwsServiceModel &model, const AwsCallOptions &options, const string &region) {
	auto override_url = ResolveAwsSdkEndpointOverride(model, options);
	if (!override_url.empty()) {
		return override_url;
	}
	// Without an endpoint ruleset (the rules engine handles models that ship one), the
	// standard rules reduce to this template.
	return AwsDefaultEndpoint(model, region);
}

void ApplyAwsInputCustomizations(const AwsServiceModel &model, const AwsOperation &operation, JsonValue &inputs) {
	// botocore-parity input rewrites (botocore handlers.py): UserData params are
	// base64-encoded on the way in for these operations.
	static const std::pair<const char *, const char *> user_data_ops[] = {
	    {"autoscaling", "CreateLaunchConfiguration"},
	    {"ec2", "RunInstances"},
	};
	for (auto &entry : user_data_ops) {
		if (model.service_name == entry.first && operation.name == entry.second) {
			auto view = inputs.View();
			if (view.KeyExists("UserData") && view.GetObject("UserData").IsString()) {
				auto text = FromAws(view.GetObject("UserData").AsString());
				inputs.WithString("UserData", ToAws(Blob::ToBase64(string_t(text))));
			}
		}
	}
}

string AwsDefaultEndpoint(const AwsServiceModel &model, const string &region) {
	return "https://" + model.endpoint_prefix + "." + region + "." + AwsDnsSuffixForRegion(region);
}

} // namespace duckdb
