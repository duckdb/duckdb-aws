#include "aws_sdk_interpreter.hpp"

#include "aws_http_client.hpp"
#include "aws_body_stats.hpp"
#include "aws_sdk_cbor.hpp"
#include "aws_sdk_customizations.hpp"
#include "aws_sdk_endpoint_rules.hpp"
#include "aws_sdk_eventstream.hpp"
#include "aws_sdk_wire.hpp"
#include "aws_checksums.hpp"
#include "aws_sigv4.hpp"
#include "aws_uri.hpp"
#include "aws_time_util.hpp"
#include "aws_sdk_models_seams.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/limits.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/blob.hpp"
#include "duckdb/common/types/timestamp.hpp"
#include "utf8proc_wrapper.hpp"
#include "duckdb/common/operator/cast_operators.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/http/http_util.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <random>
#include <thread>
#include <zlib.h>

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

//! A real JSON null node. A default-constructed JsonValue carries no payload: the cJSON
//! wrapper drops it from arrays and renders it as an empty object in maps, which silently
//! loses the nulls of sparse lists/maps (they are part of the payload).
JsonValue AwsJsonNullNode() {
	return JsonValue(std::string("null"));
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

//! What the canonical tree holds in place of a blob payload taken out of it. Deliberately not
//! base64: a path that dropped the payload fails on decode instead of sending an empty body.
const char *const BLOB_PAYLOAD_PLACEHOLDER = "*aws_sdk_call:payload*";

//! Where normalization puts the input's blob payload member: its name, and the slot.
struct BlobPayloadSink {
	string member;
	AwsPayload *payload = nullptr;

	bool Takes(const AwsMember &candidate) const {
		return payload && candidate.name == member;
	}
};

//! A base64 text decoded once, straight into the payload buffer.
AwsPayload DecodeBase64Payload(const string &text) {
	auto bytes = Blob::FromBase64(string_t(text));
	AwsBodyStats::Copy("request.base64_decode", bytes.size());
	return AwsPayload::FromString(std::move(bytes));
}

//! A blob payload member's SQL input as raw bytes, under the same rules the tree used: a BLOB
//! is the bytes, a VARCHAR is the raw bytes for a streaming member (the CLI's --body) and
//! base64 otherwise (--cli-input-json); a BLOB or VARCHAR is referenced, never copied.
AwsPayload BlobPayloadFromValue(const AwsShape &member_shape, const AwsMember &member, const Value &value) {
	if (value.type().id() == LogicalTypeId::BLOB) {
		return AwsPayload::FromValue(value);
	}
	bool raw_text = member_shape.streaming || member.streaming;
	if (value.type().id() == LogicalTypeId::VARCHAR) {
		return raw_text ? AwsPayload::FromValue(value) : DecodeBase64Payload(StringValue::Get(value));
	}
	auto text = StringValue::Get(value.DefaultCastAs(LogicalType::VARCHAR));
	return raw_text ? AwsPayload::FromString(std::move(text)) : DecodeBase64Payload(text);
}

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
		aws_json::Array<JsonValue> array(children.size());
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

JsonValue JsonToCanonicalJson(const AwsServiceModel &model, const string &shape_name, JsonView json,
                              const BlobPayloadSink &sink = BlobPayloadSink());

JsonValue StructValueToJson(const AwsServiceModel &model, const AwsShape &shape, const Value &value,
                            const BlobPayloadSink &sink = BlobPayloadSink()) {
	JsonValue result;
	// An empty object must serialize as {}, not null.
	result = AwsJsonEmptyObject();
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
		JsonValue parsed(StringValue::Get(value));
		if (!parsed.WasParseSuccessful()) {
			throw InvalidInputException("inputs for '%s' must be a STRUCT or a JSON object; failed to parse JSON: %s",
			                            shape.name, FromAws(parsed.GetErrorMessage()));
		}
		return JsonToCanonicalJson(model, shape.name, parsed.View(), sink);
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
		if (sink.Takes(member)) {
			*sink.payload = BlobPayloadFromValue(model.RequireShape(member.shape), member, entry.second);
			result.WithString(ToAws(member.name), BLOB_PAYLOAD_PLACEHOLDER);
		} else {
			result.WithObject(ToAws(member.name), ValueToJson(model, member.shape, entry.second, member.streaming));
		}
		provided.insert(member.name);
		set_members++;
	}
	for (auto &member : shape.members) {
		if (member.required && !provided.count(member.name) && !AwsRequiredInputMemberAutoFilled(model, member)) {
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
		aws_json::Array<JsonValue> array(children.size());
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
		result = AwsJsonEmptyObject();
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
			auto encoded = Blob::ToBase64(string_t(bytes));
			AwsBodyStats::Copy("request.base64_encode", encoded.size());
			AwsBodyStats::Copy("request.to_aws", encoded.size());
			return result.AsString(ToAws(encoded));
		}
		if (shape.streaming || member_streaming) {
			// A STREAMING blob takes a VARCHAR as the raw bytes (like the CLI's --body file,
			// which is never base64); the canonical tree still carries base64.
			auto text = StringValue::Get(value.DefaultCastAs(LogicalType::VARCHAR));
			auto encoded = Blob::ToBase64(string_t(text));
			AwsBodyStats::Copy("request.base64_encode", encoded.size());
			AwsBodyStats::Copy("request.to_aws", encoded.size());
			return result.AsString(ToAws(encoded));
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
JsonValue JsonToCanonicalJson(const AwsServiceModel &model, const string &shape_name, JsonView json,
                              const BlobPayloadSink &sink) {
	auto &shape = model.RequireShape(shape_name);
	JsonValue result;
	switch (shape.type) {
	case AwsShapeType::STRUCTURE: {
		if (!json.IsObject()) {
			throw InvalidInputException("expected a JSON object for '%s'", shape.name);
		}
		result = AwsJsonEmptyObject();
		set<string> provided;
		idx_t set_members = 0;
		// Document order, not sorted: botocore serializes the caller's dict in its own
		// order, and the wire body mirrors the canonical tree's order, so a sorted walk
		// here would reorder the request against botocore's.
		for (const auto &entry : json.GetAllObjectsOrdered()) {
			if (entry.second.IsNull()) {
				continue;
			}
			auto &member = FindMember(shape, FromAws(entry.first));
			if (provided.count(member.name)) {
				// A duplicate key: the first occurrence wins, as it always has.
				continue;
			}
			if (sink.Takes(member)) {
				// --cli-input-json carries blobs as base64: decoded once into the payload. The
				// placeholder itself (a tree replayed from an earlier normalization whose payload
				// travels separately) is kept as is.
				if (!entry.second.IsString()) {
					throw InvalidInputException("expected a base64 JSON string for '%s'", member.shape);
				}
				auto &text = entry.second.StringRef();
				if (text != BLOB_PAYLOAD_PLACEHOLDER) {
					*sink.payload = DecodeBase64Payload(text);
				}
				result.WithString(ToAws(member.name), BLOB_PAYLOAD_PLACEHOLDER);
			} else {
				result.WithObject(ToAws(member.name), JsonToCanonicalJson(model, member.shape, entry.second));
			}
			provided.insert(member.name);
			set_members++;
		}
		for (auto &member : shape.members) {
			if (member.required && !provided.count(member.name) && !AwsRequiredInputMemberAutoFilled(model, member)) {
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
		aws_json::Array<JsonValue> array(source.GetLength());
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
		result = AwsJsonEmptyObject();
		for (const auto &entry : json.GetAllObjectsOrdered()) {
			if (result.View().KeyExists(entry.first)) {
				continue; // a duplicate key: the first occurrence wins, as it always has
			}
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

string AwsSdkCallTargetPath(const AwsSdkOp &op, const Value &inputs) {
	if (!op.model || !op.operation || op.model->service_name != "s3") {
		// Scoped secrets cover s3:// paths; other services' calls have no narrower target
		// than the type's root path, which an empty result stands for.
		return string();
	}
	if (inputs.IsNull() || op.operation->input_shape.empty()) {
		return string();
	}
	auto &shape = op.model->RequireShape(op.operation->input_shape);
	bool has_bucket_member = false;
	bool has_key_member = false;
	for (auto &member : shape.members) {
		if (member.name == "Bucket") {
			has_bucket_member = true;
		} else if (member.name == "Key") {
			has_key_member = true;
		}
	}
	if (!has_bucket_member) {
		return string();
	}
	string bucket;
	string key;
	auto read_member = [&](const string &name, const string &value) {
		auto normalized = NormalizeMemberKey(name);
		if (normalized == "bucket") {
			bucket = value;
		} else if (has_key_member && normalized == "key") {
			key = value;
		}
	};
	if (inputs.type().id() == LogicalTypeId::STRUCT) {
		auto &children = StructValue::GetChildren(inputs);
		for (idx_t i = 0; i < children.size(); i++) {
			auto &child = children[i];
			if (!child.IsNull() && child.type().id() == LogicalTypeId::VARCHAR) {
				read_member(StructType::GetChildName(inputs.type(), i).GetIdentifierName(), StringValue::Get(child));
			}
		}
	} else if (inputs.type().id() == LogicalTypeId::VARCHAR) {
		JsonValue parsed((ToAws(StringValue::Get(inputs))));
		auto view = parsed.View();
		if (parsed.WasParseSuccessful() && view.IsObject()) {
			for (const auto &entry : view.GetAllObjects()) {
				if (entry.second.IsString()) {
					read_member(FromAws(entry.first), FromAws(entry.second.AsString()));
				}
			}
		}
	}
	// An ARN bucket (access point, outposts) is not an s3:// path; scope scoring has
	// nothing to match it against, so those calls keep the root-path lookup.
	if (bucket.empty() || StringUtil::StartsWith(bucket, "arn:")) {
		return string();
	}
	if (key.empty()) {
		return "s3://" + bucket;
	}
	return "s3://" + bucket + "/" + key;
}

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
	size_t numeric_consumed = 0;
	auto numeric = aws_json::LocaleIndependentStrtod(text, numeric_consumed);
	if (numeric_consumed > 0 && numeric_consumed == text.size()) {
		return numeric;
	}
	// ISO 8601: the SQL cast covers offsets and fractional seconds.
	auto cast = Value(text).DefaultTryCastAs(LogicalType::TIMESTAMP_TZ);
	if (cast && !cast->IsNull()) {
		return static_cast<double>(cast->GetValue<timestamp_tz_t>().value) / Interval::MICROS_PER_SEC;
	}
	// RFC822/IMF-fixdate: the DEFAULT header rendering ("Thu, 02 Dec 2026 15:30:00 GMT"),
	// which the SQL cast cannot parse.
	int64_t rfc822_ms;
	if (aws_time::ParseRfc822(text, rfc822_ms)) {
		return static_cast<double>(rfc822_ms) / 1000.0;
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
		// Whole milliseconds; the renderings print whole seconds, like the SDK's DateTime.
		auto epoch_ms = static_cast<int64_t>(epoch_seconds * 1000.0);
		if (format == "rfc822") {
			return aws_time::FormatRfc822(epoch_ms);
		}
		if (format == "iso8601") {
			return aws_time::FormatIso8601(epoch_ms);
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
		result = AwsJsonEmptyObject();
		// The canonical tree's own key order, not model member order: botocore writes body
		// keys in the caller's dict order, and the canonical tree preserves the inputs'.
		for (const auto &entry : node.GetAllObjectsOrdered()) {
			const AwsMember *found = nullptr;
			for (auto &member : shape.members) {
				if (ToAws(member.name) == entry.first) {
					found = &member;
					break;
				}
			}
			if (!found) {
				continue; // $unmodeled and the like never go back on the wire
			}
			// botocore's JSON serializer (shared by 'json' and 'rest-json') writes body keys
			// by their locationName when the member has one.
			result.WithObject(ToAws(found->location_name),
			                  AwsJsonBodyFromCanonical(model, found->shape, entry.second, found->timestamp_format));
		}
		return result;
	}
	case AwsShapeType::LIST: {
		if (!node.IsListType()) {
			return node.Materialize();
		}
		auto source = node.AsArray();
		aws_json::Array<JsonValue> array(source.GetLength());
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
		result = AwsJsonEmptyObject();
		// Document order, like botocore writing the caller's dict.
		for (const auto &entry : node.GetAllObjectsOrdered()) {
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
		return JsonValue(std::string(body.empty() ? "{}" : body));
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
			result = AwsJsonEmptyObject();
			if (payload_shape.type == AwsShapeType::BLOB) {
				auto encoded = Blob::ToBase64(string_t(body));
				AwsBodyStats::Copy("response.base64_encode", encoded.size());
				AwsBodyStats::Copy("response.to_aws", encoded.size());
				result.WithString(ToAws(member.name), ToAws(encoded));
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
		// Model defect, and models are user input (models_source): an input error, never INTERNAL.
		throw InvalidInputException("output shape '%s' names payload member '%s' that does not exist",
		                            output_shape.name, output_shape.payload);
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
		result = AwsJsonEmptyObject();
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
		// Keys the model does not know survive for VARIANT mode, under their own key: the
		// canonical object is keyed by MEMBER names, so a flat passthrough would let a wire
		// key that happens to spell a member name (e.g. 'Id' next to a modeled 'id' renamed
		// to 'Id') overwrite a modeled value. '$' cannot start a C2J member name, so
		// '$unmodeled' can never collide.
		JsonValue unmodeled;
		bool has_unmodeled = false;
		for (const auto &entry : node.GetAllObjects()) {
			if (!consumed.count(FromAws(entry.first))) {
				if (!has_unmodeled) {
					unmodeled = AwsJsonEmptyObject();
					has_unmodeled = true;
				}
				unmodeled.WithObject(entry.first, entry.second.Materialize());
			}
		}
		if (has_unmodeled) {
			result.WithObject("$unmodeled", unmodeled);
		}
		return result;
	}
	case AwsShapeType::LIST: {
		if (!node.IsListType()) {
			return node.Materialize();
		}
		auto source = node.AsArray();
		aws_json::Array<JsonValue> array(source.GetLength());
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
		result = AwsJsonEmptyObject();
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
			// Model defect, and models are user input (models_source): an input error.
			throw InvalidInputException("malformed requestUri template '%s' (unclosed '{')", uri_template);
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
			// Model defect, and models are user input (models_source): an input error.
			throw InvalidInputException("requestUri label '%s' has no matching uri member", label);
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

UnsignedRequest BuildRestJsonRequest(const AwsServiceModel &model, const AwsOperation &operation, JsonView inputs,
                                     const AwsPayload *payload) {
	UnsignedRequest request;
	request.method = operation.http_method;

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
		// The caller's member order, not model order: botocore's rest serializer partitions
		// the params dict as given, so body keys (and query members) land in that order, and
		// modern C2J files list members alphabetically - walking them would alphabetize the
		// body. Absent members are handled in a model-order pass afterwards.
		for (const auto &input_entry : inputs.GetAllObjectsOrdered()) {
			auto &member = FindMember(*input_shape, FromAws(input_entry.first));
			auto key = ToAws(member.name);
			bool present = !input_entry.second.IsNull();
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
				continue; // absent members are covered by the model-order pass below
			}
			if (!input_shape->payload.empty()) {
				// The payload member is the whole body.
				auto node = inputs.GetObject(key);
				if (member_shape.type == AwsShapeType::BLOB || member_shape.type == AwsShapeType::STRING) {
					if (member_shape.type == AwsShapeType::BLOB) {
						request.body = AwsBlobPayloadBody(node, payload);
					} else {
						request.body = FromAws(node.AsString());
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
		// The model-order pass for what the inputs loop cannot see: a shape that models
		// body members none of which were given still sends {} (POST/PUT below), and an
		// absent STRUCTURE payload still serializes as an empty JSON document (botocore
		// sends {} with Content-Type), unlike absent blob/string payloads.
		for (auto &member : input_shape->members) {
			if (!member.location.empty()) {
				continue;
			}
			if (!input_shape->payload.empty()) {
				if (member.name != input_shape->payload) {
					continue;
				}
				auto &member_shape = model.RequireShape(member.shape);
				auto key = ToAws(member.name);
				bool present = inputs.KeyExists(key) && !inputs.GetObject(key).IsNull();
				if (!present && !request.has_body && member_shape.type == AwsShapeType::STRUCTURE &&
				    !member_shape.is_union) {
					request.body = "{}";
					request.has_body = true;
				}
			}
			shape_has_body_members = true;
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
	           (request.method == "POST" || request.method == "PUT" || request.method == "PATCH")) {
		// The operation models a JSON body; an empty one is sent as {}, as the SDK does.
		request.body = "{}";
		request.has_body = true;
	}
	if (request.has_body && request.method != "POST" && request.method != "PUT" && request.method != "PATCH") {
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
                                     const string &endpoint_url, const string &region, const AwsPayload *payload) {
	if (model.protocol == "json") {
		return BuildJsonRpcRequest(model, operation, inputs);
	}
	if (model.protocol == "rest-json") {
		return BuildRestJsonRequest(model, operation, inputs, payload);
	}
	if (model.protocol == "query") {
		return BuildAwsQueryRequest(model, operation, inputs);
	}
	if (model.protocol == "ec2") {
		return BuildAwsQueryRequest(model, operation, inputs, /*ec2_variant=*/true);
	}
	if (model.protocol == "rest-xml") {
		return BuildAwsRestXmlRequest(model, operation, inputs, endpoint_url, region, payload);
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
	auto base64 = [](const string &digest) {
		return Blob::ToBase64(string_t(digest.data(), NumericCast<uint32_t>(digest.size())));
	};
	if (upper == "CRC32") {
		return base64(aws_checksums::Crc32(data));
	}
	if (upper == "CRC32C") {
		return base64(aws_checksums::Crc32c(data));
	}
	if (upper == "SHA1") {
		return base64(aws_checksums::Sha1(data));
	}
	if (upper == "SHA256") {
		return base64(aws_checksums::Sha256(data));
	}
	if (upper == "CRC64NVME") {
		return AwsCrc64NvmeBase64(data);
	}
	throw NotImplementedException("request checksum algorithm '%s' is not supported by aws_sdk_call", algorithm);
}

//! Glacier's x-amz-sha256-tree-hash: SHA256 over 1 MiB chunks, digests combined pairwise
//! until one remains, hex-encoded - botocore's add_glacier_checksums (calculate_tree_hash).
//! The SDK ships the identical algorithm.
string AwsGlacierTreeHashHex(const string &body) {
	auto digest = aws_checksums::Sha256TreeHash(body);
	string hex;
	for (auto byte : digest) {
		static const char *DIGITS = "0123456789abcdef";
		hex += DIGITS[(static_cast<unsigned char>(byte) >> 4) & 0xf];
		hex += DIGITS[static_cast<unsigned char>(byte) & 0xf];
	}
	return hex;
}

namespace {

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

//! botocore's compression config: the call's option, else the AWS_DISABLE_REQUEST_COMPRESSION /
//! AWS_REQUEST_MIN_COMPRESSION_SIZE_BYTES environment variables, else enabled at 10240 bytes.
//! (botocore also reads the two keys from the shared config file; this path does not.)
void ResolveRequestCompression(const AwsCallOptions *options, bool &disabled, idx_t &min_size) {
	disabled = false;
	min_size = 10240;
	if (auto env = std::getenv("AWS_DISABLE_REQUEST_COMPRESSION")) { // NOLINT(concurrency-mt-unsafe)
		disabled = StringUtil::CIEquals(env, "true");
	}
	if (auto env = std::getenv("AWS_REQUEST_MIN_COMPRESSION_SIZE_BYTES")) { // NOLINT(concurrency-mt-unsafe)
		// botocore validates this wherever it comes from (Config._validate_min_compression_size,
		// raising InvalidConfigError): a typo'd threshold must not silently keep the default.
		string text(env);
		StringUtil::Trim(text);
		idx_t digits_from = (!text.empty() && (text[0] == '+' || text[0] == '-')) ? 1 : 0;
		bool is_integer = text.size() > digits_from;
		for (idx_t i = digits_from; i < text.size(); i++) {
			is_integer = is_integer && StringUtil::CharacterIsDigit(text[i]);
		}
		if (!is_integer) {
			throw InvalidInputException("aws_sdk_call: invalid value provided to AWS_REQUEST_MIN_COMPRESSION_SIZE_"
			                            "BYTES: %s must be an integer.",
			                            env);
		}
		// Overflow saturates at LLONG_MAX/LLONG_MIN, both outside the range below.
		int64_t parsed = std::strtoll(text.c_str(), nullptr, 10);
		if (parsed < 0 || parsed > 1048576) {
			throw InvalidInputException("aws_sdk_call: invalid value provided to AWS_REQUEST_MIN_COMPRESSION_SIZE_"
			                            "BYTES: %s must be between 0 and 1048576.",
			                            env);
		}
		min_size = NumericCast<idx_t>(parsed);
	}
	if (options && options->disable_request_compression >= 0) {
		disabled = options->disable_request_compression == 1;
	}
	if (options && options->request_min_compression_size_bytes >= 0) {
		min_size = NumericCast<idx_t>(options->request_min_compression_size_bytes);
	}
}

void ApplyAwsRequestCompression(const AwsServiceModel &model, const AwsOperation &operation,
                                const AwsCallOptions *options, UnsignedRequest &request) {
	bool disabled;
	idx_t min_size;
	ResolveRequestCompression(options, disabled, min_size);
	if (disabled) {
		return;
	}
	// A streaming input without requiresLength compresses regardless of size (botocore
	// _should_compress_request); otherwise the size threshold decides.
	bool streaming_unsized = false;
	if (!operation.input_shape.empty()) {
		auto &input_shape = model.RequireShape(operation.input_shape);
		for (auto &member : input_shape.members) {
			if (member.name == input_shape.payload) {
				auto &payload_shape = model.RequireShape(member.shape);
				streaming_unsized = (member.streaming || payload_shape.streaming) && !payload_shape.requires_length;
			}
		}
	}
	auto &body = request.body.Get();
	if (!streaming_unsized && body.size() < min_size) {
		return;
	}
	// The first encoding this build implements, in model order (botocore: COMPRESSION_MAPPING
	// has gzip only; an unknown encoding is skipped).
	bool gzip = false;
	for (auto &encoding : operation.request_compression_encodings) {
		if (encoding == "gzip") {
			gzip = true;
			break;
		}
	}
	if (!gzip) {
		return;
	}
	if (body.size() > NumericLimits<uint32_t>::Maximum() / 2) {
		throw InvalidInputException("operation %s: the %llu-byte request body is too large to gzip", operation.name,
		                            body.size());
	}
	AwsBodyPhase compress_phase("request.compress");
	z_stream zs;
	memset(&zs, 0, sizeof(zs));
	// windowBits 15+16 selects the gzip wrapper (header, deflate body, CRC footer).
	if (deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
		throw InternalException("operation %s: failed to initialize gzip compression", operation.name);
	}
	// deflateBound must run after deflateInit2 so the bound includes the gzip wrapper.
	string compressed(deflateBound(&zs, static_cast<uLong>(body.size())), '\0');
	// zlib's next_in is non-const unless ZLIB_CONST is defined; deflate never writes it.
	zs.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(body.data()));
	zs.avail_in = static_cast<uInt>(body.size());
	zs.next_out = reinterpret_cast<Bytef *>(&compressed[0]);
	zs.avail_out = static_cast<uInt>(compressed.size());
	auto z_ret = deflate(&zs, Z_FINISH);
	if (z_ret != Z_STREAM_END) {
		deflateEnd(&zs);
		throw InternalException("operation %s: failed to gzip the request body (zlib error %d)", operation.name, z_ret);
	}
	compressed.resize(zs.total_out);
	deflateEnd(&zs);
	request.body = std::move(compressed);
	// botocore _set_compression_header: append to an existing Content-Encoding.
	for (auto &header : request.headers) {
		if (StringUtil::CIEquals(header.first, "content-encoding")) {
			header.second += ",gzip";
			return;
		}
	}
	request.headers.emplace_back("Content-Encoding", "gzip");
}

UnsignedRequest BuildUnsignedRequest(const AwsServiceModel &model, const AwsOperation &operation, JsonView inputs,
                                     const string &endpoint_url, const string &region, const AwsPayload *payload,
                                     const AwsCallOptions *options, bool compress) {
	auto request = BuildProtocolRequest(model, operation, inputs, endpoint_url, region, payload);
	// endpoint.hostPrefix: the expanded prefix text goes in front of the endpoint host
	// (botocore applies it on custom endpoints too). S3 virtual-host addressing set
	// host_prefix to "<bucket>" + "."; an operation never carries both.
	if (!operation.host_prefix.empty()) {
		D_ASSERT(request.host_prefix.empty());
		request.host_prefix = ExpandHostPrefix(model, operation, inputs);
	}

	// botocore-parity service customizations (handlers.py; the single table in
	// src/aws_sdk_customizations.cpp): without these the request is refused by the service
	// even though the model alone does not demand them. BEFORE the checksum block: body
	// rewrites (escape_xml_payload) must be hashed in their final form, like botocore.
	ApplyAwsRequestCustomizations(model, operation, request);

	// requestcompression (botocore compress.py maybe_compress_request): BEFORE checksums and
	// signing, which cover the compressed bytes - botocore's order.
	if (compress && !operation.request_compression_encodings.empty() && request.has_body) {
		ApplyAwsRequestCompression(model, operation, options, request);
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
				AwsBodyPhase checksum_phase("request.checksum");
				request.headers.emplace_back(header_name, AwsChecksumBase64(algorithm, request.body));
			}
		}
	}

	// awsQueryCompatible services (a query service moved to json/cbor): the header asks the
	// service for the legacy query error codes, as botocore sends on every request.
	if (model.query_compatible) {
		request.headers.emplace_back("x-amzn-query-mode", "true");
	}

	if (operation.endpoint_operation && !HasHeader(request, "x-amz-api-version")) {
		// The DescribeEndpoints operation of an endpoint-discovery service (trait-driven;
		// botocore's inject_api_version_header_if_needed).
		request.headers.emplace_back("x-amz-api-version", model.api_version);
	}
	return request;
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
	// The digit/dot scan admits strings the parse rejects ('.') or that overflow to inf;
	// both must surface as the same clean input error. Longest-valid-prefix semantics:
	// '1.2.3' must not pass as 1.2.
	size_t consumed = 0;
	double number = aws_json::LocaleIndependentStrtod(text.substr(0, pos), consumed);
	if (consumed != pos || consumed == 0 || std::isinf(number)) {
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
	// Longest-valid-prefix semantics: '1.2.3MiB' must not pass as 1.2 MiB; a bare '.' or an
	// overflow-to-inf is the same clean input error.
	size_t consumed = 0;
	double number = pos == 0 ? 0 : aws_json::LocaleIndependentStrtod(text.substr(0, pos), consumed);
	if (pos == 0 || consumed != pos || consumed == 0 || std::isinf(number)) {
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

//! options.retry as a STRUCT/MAP: botocore's retry-config vocabulary. `mode` picks the
//! schedule (standard is the default and botocore's standard mode; legacy is the fixed
//! 100 ms * 2^n schedule earlier releases used; adaptive is refused by name - its
//! client-side rate limiter is not implemented). `max_attempts` counts like botocore's
//! (the first attempt included), `base`/`cap` reshape the backoff curve (durations).
static void ParseRetryStruct(const Value &retry, AwsCallOptions &result) {
	vector<std::pair<string, Value>> entries;
	if (retry.type().id() == LogicalTypeId::STRUCT) {
		auto &children = StructValue::GetChildren(retry);
		for (idx_t i = 0; i < children.size(); i++) {
			entries.emplace_back(StructType::GetChildName(retry.type(), i).GetIdentifierName(), children[i]);
		}
	} else {
		for (auto &entry : MapValue::GetChildren(retry)) {
			auto &kv = StructValue::GetChildren(entry);
			if (!kv[0].IsNull()) {
				entries.emplace_back(kv[0].ToString(), kv[1]);
			}
		}
	}
	auto duration_ms = [](const Value &value, const char *what) {
		// A bare number is seconds, like botocore's base/cap; strings take ms/s/m suffixes.
		return ParseDurationMs(value.DefaultCastAs(LogicalType::VARCHAR).ToString(), what);
	};
	for (auto &entry : entries) {
		auto key = StringUtil::Lower(entry.first);
		auto &value = entry.second;
		if (value.IsNull()) {
			continue;
		}
		if (key == "mode") {
			auto mode = StringUtil::Lower(StringValue::Get(value.DefaultCastAs(LogicalType::VARCHAR)));
			if (mode == "standard") {
				result.retry_mode = AwsRetryMode::STANDARD;
			} else if (mode == "legacy") {
				result.retry_mode = AwsRetryMode::LEGACY;
			} else if (mode == "adaptive") {
				throw NotImplementedException(
				    "aws_sdk_call: options.retry.mode 'adaptive' is not implemented yet (its client-side rate "
				    "limiter is not); 'standard' (the default) matches botocore's standard mode");
			} else {
				throw InvalidInputException("aws_sdk_call: options.retry.mode must be 'standard' or 'legacy', got '%s'",
				                            mode);
			}
		} else if (key == "max_attempts") {
			auto attempts = value.DefaultCastAs(LogicalType::BIGINT).GetValue<int64_t>();
			if (attempts < 1) {
				throw InvalidInputException("aws_sdk_call: options.retry.max_attempts must be at least 1 (it counts "
				                            "the first attempt, like botocore)");
			}
			result.retries = attempts - 1;
		} else if (key == "base") {
			result.retry_base_ms = duration_ms(value, "options.retry.base");
		} else if (key == "cap") {
			result.retry_cap_ms = duration_ms(value, "options.retry.cap");
		} else {
			throw InvalidInputException("aws_sdk_call: unknown options.retry key '%s'. Known keys: mode, "
			                            "max_attempts, base, cap",
			                            entry.first);
		}
	}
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
		} else if (key == "unsigned") {
			result.unsigned_request = BooleanValue::Get(value.DefaultCastAs(LogicalType::BOOLEAN));
		} else if (key == "models_source") {
			result.models_source = StringValue::Get(value.DefaultCastAs(LogicalType::VARCHAR));
			// Spelling only (the empty string is refused here); a folder value is resolved
			// and required to exist at op resolution, where a FileSystem is at hand.
			CheckAwsModelsSourceSpelling(result.models_source, "options.models_source");
		} else if (key == "retry") {
			if (value.type().IsNumeric()) {
				result.retries = value.DefaultCastAs(LogicalType::BIGINT).GetValue<int64_t>();
				if (result.retries < 0) {
					throw InvalidInputException("aws_sdk_call: options.retry must not be negative");
				}
			} else if (value.type().id() == LogicalTypeId::STRUCT || value.type().id() == LogicalTypeId::MAP) {
				ParseRetryStruct(value, result);
			} else if (value.type().id() == LogicalTypeId::VARCHAR) {
				result.retry_budget_ms = ParseDurationMs(StringValue::Get(value), "options.retry");
			} else {
				throw InvalidInputException("aws_sdk_call: options.retry must be a retry count, a wall-clock budget "
				                            "duration, or a STRUCT like {mode: 'standard', max_attempts: 3, "
				                            "base: '1s', cap: '20s'}");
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
			if (result.max_body_size == 0) {
				// The transport reads 0 as "unbounded receive" - the exact opposite of what
				// the strictest cap setting should mean - so 0 is refused here.
				throw InvalidInputException("aws_sdk_call: options.max_body_size must be positive");
			}
		} else if (key == "disable_request_compression") {
			result.disable_request_compression = BooleanValue::Get(value.DefaultCastAs(LogicalType::BOOLEAN)) ? 1 : 0;
		} else if (key == "request_min_compression_size_bytes") {
			// botocore's validation: an integer in [0, 1048576].
			auto bytes = value.DefaultCastAs(LogicalType::BIGINT).GetValue<int64_t>();
			if (bytes < 0 || bytes > 1048576) {
				throw InvalidInputException(
				    "aws_sdk_call: options.request_min_compression_size_bytes must be between 0 "
				    "and 1048576, got %lld",
				    bytes);
			}
			result.request_min_compression_size_bytes = bytes;
		} else if (key == "paginate") {
			result.paginate = BooleanValue::Get(value.DefaultCastAs(LogicalType::BOOLEAN));
		} else if (key == "max_items") {
			// CLI parity --max-items: bound the emitted items of the primary result key,
			// truncating mid-page; the trailing status row carries continuation_token and
			// page_offset. Interpreted by the aws_sdk_call table function's row stream.
			result.max_items = value.DefaultCastAs(LogicalType::BIGINT).GetValue<int64_t>();
			if (result.max_items <= 0) {
				throw InvalidInputException("aws_sdk_call: options.max_items must be positive");
			}
		} else if (key == "page_size") {
			// CLI parity --page-size: the paginator's limit key, set on every page request.
			result.page_size = value.DefaultCastAs(LogicalType::BIGINT).GetValue<int64_t>();
			if (result.page_size <= 0) {
				throw InvalidInputException("aws_sdk_call: options.page_size must be positive");
			}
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
			throw InvalidInputException(
			    "aws_sdk_call: unknown option '%s'. Known options: region, endpoint, secret, "
			    "unsigned, retry, timeout, paginate, max_items, page_size, empty_status, on_error, "
			    "dry_run, models_source, max_body_size, "
			    "fips, dualstack, force_path_style, accelerate, disable_request_compression, "
			    "request_min_compression_size_bytes",
			    entry.first);
		}
	}
	return result;
}

//===--------------------------------------------------------------------===//
// Public: op resolution, input normalization
//===--------------------------------------------------------------------===//

AwsSdkOp ResolveAwsSdkOp(ClientContext &context, const string &op, const string &models_source_option) {
	auto trimmed = StringUtil::Replace(op, "\t", " ");
	StringUtil::Trim(trimmed);
	auto space = trimmed.find(' ');
	if (space == string::npos) {
		throw InvalidInputException("aws_sdk_call: op must be '<service> <operation>' in CLI vocabulary, e.g. "
		                            "'s3tables list-table-buckets', got '%s'",
		                            op);
	}
	// botocore's choose-service-name aliases (runtime.sagemaker -> sagemaker-runtime).
	auto service = AwsServiceNameAlias(trimmed.substr(0, space));
	auto op_name = trimmed.substr(space + 1);
	StringUtil::Trim(op_name);

	// The per-call option wins outright; absent, the aws_sdk_models_source setting decides
	// (default 'baked'). Whatever is configured is the ONLY model source.
	AwsSdkOp result;
	result.model = LoadAwsServiceModel(context, service, ResolveAwsModelsSource(context, models_source_option));
	result.operation = &result.model->RequireOperation(op_name);
	// The trait gate's unconditional part: refuse an operation whose op-level or OUTPUT
	// traits the interpreter does not implement - at resolve time, before anything could
	// go on the wire (dry_run included). Input-side traits are gated against the members
	// the call actually passes, once the inputs are normalized (CheckAwsSdkTraitGateForInputs
	// in Execute and in aws_sdk_call's bind) - an absent member has no wire effect.
	CheckAwsSdkTraitGateUnconditional(*result.model, *result.operation);
	return result;
}

aws_json::JsonValue NormalizeAwsSdkInputs(const AwsServiceModel &model, const AwsOperation &operation,
                                          const Value &inputs, AwsPayload *payload_out) {
	if (operation.input_shape.empty()) {
		if (!inputs.IsNull()) {
			throw InvalidInputException("operation %s takes no input", operation.name);
		}
		JsonValue empty;
		empty = AwsJsonEmptyObject();
		return empty;
	}
	auto &shape = model.RequireShape(operation.input_shape);
	if (inputs.IsNull()) {
		// Check required members even when inputs were omitted entirely.
		for (auto &member : shape.members) {
			if (member.required && !AwsRequiredInputMemberAutoFilled(model, member)) {
				throw InvalidInputException("required input member '%s' of '%s' is missing", member.name, shape.name);
			}
		}
		JsonValue empty;
		empty = AwsJsonEmptyObject();
		return empty;
	}
	BlobPayloadSink sink;
	if (payload_out) {
		sink.member = AwsInputBlobPayloadMember(model, operation);
		sink.payload = sink.member.empty() ? nullptr : payload_out;
	}
	return StructValueToJson(model, shape, inputs, sink);
}

//! The blob payload member of `shape_name` (its payload trait names a blob member), else "".
static string BlobPayloadMemberOf(const AwsServiceModel &model, const string &shape_name) {
	if (shape_name.empty()) {
		return string();
	}
	auto &shape = model.RequireShape(shape_name);
	if (shape.payload.empty()) {
		return string();
	}
	for (auto &member : shape.members) {
		if (member.name == shape.payload) {
			return model.RequireShape(member.shape).type == AwsShapeType::BLOB ? member.name : string();
		}
	}
	return string();
}

string AwsInputBlobPayloadMember(const AwsServiceModel &model, const AwsOperation &operation) {
	// Only the REST serializers bind a payload member to the body; json/query/cbor serialize
	// the whole input structure.
	if (model.protocol != "rest-json" && model.protocol != "rest-xml") {
		return string();
	}
	return BlobPayloadMemberOf(model, operation.input_shape);
}

string AwsOutputBlobPayloadMember(const AwsServiceModel &model, const AwsOperation &operation) {
	// The decoders that honour an output payload: rest-xml, and the JSON-wire ones. Event
	// streams have their own path (the frame decoder reads the raw body).
	if (model.protocol != "rest-json" && model.protocol != "rest-xml" && model.protocol != "json") {
		return string();
	}
	if (!AwsEventStreamOutputMember(model, operation).empty()) {
		return string();
	}
	return BlobPayloadMemberOf(model, operation.output_shape);
}

const char *AwsBlobPayloadPlaceholder() {
	return BLOB_PAYLOAD_PLACEHOLDER;
}

AwsRequestBody AwsBlobPayloadBody(JsonView node, const AwsPayload *payload) {
	if (payload && payload->IsSet()) {
		return AwsRequestBody(*payload);
	}
	auto bytes = Blob::FromBase64(string_t(node.StringRef()));
	AwsBodyStats::Copy("request.base64_decode", bytes.size());
	return AwsRequestBody(std::move(bytes));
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
	{
		lock_guard<mutex> guard(model.bind_cache_lock);
		auto entry = model.shape_type_cache.find(shape_name);
		if (entry != model.shape_type_cache.end()) {
			return entry->second;
		}
	}
	set<string> path;
	auto type = ShapeToTypeInternal(model, shape_name, path);
	lock_guard<mutex> guard(model.bind_cache_lock);
	model.shape_type_cache.emplace(shape_name, type);
	return type;
}

LogicalType AwsCallStatusType() {
	return LogicalType::STRUCT({{"ok", LogicalType::BOOLEAN},
	                            {"http_status", LogicalType::INTEGER},
	                            {"code", LogicalType::VARCHAR},
	                            {"message", LogicalType::VARCHAR},
	                            {"request_id", LogicalType::VARCHAR},
	                            {"attempts", LogicalType::INTEGER},
	                            {"elapsed", LogicalType::INTERVAL},
	                            {"continuation_token", LogicalType::VARCHAR},
	                            {"page_offset", LogicalType::BIGINT}});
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
	// including s3tables and s3outposts, which are plain "v4" - re-encodes per SigV4. The
	// two-value set is overlay data (signing.single_encode_signature_versions); do NOT
	// re-derive it from the signing name - s3tables/s3outposts are plain v4.
	return AwsCustomizations().single_encode_signature_versions.count(model.signature_version) == 0;
}

AwsSdkSignedRequest BuildAwsSdkRequest(const AwsServiceModel &model, const AwsOperation &operation, JsonView inputs,
                                       const string &region, const string &endpoint_url,
                                       const AwsCredentialsSource &credentials, const AwsResolvedEndpoint *resolved,
                                       const AwsPayload *payload, const AwsCallOptions *options) {
	if (resolved && resolved->sigv4a_only) {
		// S3 multi-region access points and friends resolve to SigV4A-only endpoints; the
		// native signer has no SigV4A implementation, so refuse before anything could go out
		// mis-signed.
		throw NotImplementedException(
		    "operation %s resolves to an endpoint requiring SigV4A, which aws_sdk_call cannot sign yet",
		    operation.name);
	}
	if (resolved && !resolved->unsupported_auth_scheme.empty() && !operation.auth_none) {
		// Same refusal for any other scheme (sigv4-s3express, future ones): falling back to
		// model SigV4 would sign for an endpoint that asked for a different scheme.
		throw NotImplementedException(
		    "operation %s resolves to an endpoint whose authSchemes name only '%s', which aws_sdk_call cannot sign",
		    operation.name, resolved->unsupported_auth_scheme);
	}
	auto unsigned_request = [&]() {
		AwsBodyPhase build_phase("request.build");
		return BuildUnsignedRequest(model, operation, inputs, endpoint_url, region, payload, options, true);
	}();
	if (resolved) {
		for (auto &header : resolved->headers) {
			unsigned_request.headers.push_back(header);
		}
	}

	// S3 virtual-host addressing: the serializer hands back the bucket to hoist into the host
	// (only when the endpoint is the model's default - an override stays path-style).
	auto effective_endpoint = endpoint_url;
	// botocore's switch_host_machinelearning: the Predict host comes from the caller's
	// PredictEndpoint input; the operation path stays.
	auto host_override = AwsHostSwitchOverride(model, operation, inputs);
	if (!host_override.empty()) {
		effective_endpoint = host_override;
	}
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
	// triple-encoded). The one encode means the stored
	// path must be whatever the service's canonical path is MINUS one encoding layer:
	// double-encoding services (plain SigV4) canonicalize the received path re-encoded, so
	// label parts keep the wire encoding and the signer's pass turns '%2F' into '%252F'
	// (never into a path separator); the S3 family (s3/s3control) signs the single (wire)
	// encoding, so label parts are stored DECODED and the signer's pass reproduces the wire
	// bytes. Template literals carry no percent-encoding and are stored verbatim in both
	// modes.
	const bool double_encode_path = AwsSigningDoubleEncodesPath(model, resolved);
	AwsUri uri(effective_endpoint);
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
		auto base_path = uri.GetPath();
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
		uri.SetPath(stored_path);
		unsigned_request.wire_path = std::move(wire_path);
	}
	for (auto &param : unsigned_request.query) {
		uri.AddQueryStringParameter(param.first, param.second);
	}
	if (!unsigned_request.bare_query_keys.empty()) {
		// S3's "?tagging"-style subresource keys carry no '='; the SDK sends and signs them
		// bare, so they are spliced in front of the parsed parameters as raw query text.
		auto existing = uri.GetQueryString(); // "?a=b" or ""
		auto combined = "?" + StringUtil::Join(unsigned_request.bare_query_keys, "&");
		if (existing.size() > 1) {
			combined += "&" + existing.substr(1);
		}
		uri.SetQueryString(combined);
	}

	// The Host (and wire authority) keeps an explicit port unless it is the SCHEME'S default:
	// http://host:443 stays host:443 - dropping it would silently send to port 80 and sign
	// for the wrong authority.
	auto host = uri.GetAuthority();
	if (!uri.IsDefaultPort()) {
		host += ":" + std::to_string(uri.GetPort());
	}

	// The wire URL: the wire path keeps botocore's encoding rather than the URI object's,
	// and signing never rewrites it (the native signer canonicalizes on a copy).
	auto scheme_split = effective_endpoint.find("://");
	auto wire_url =
	    effective_endpoint.substr(0, scheme_split + 3) + host + unsigned_request.wire_path + uri.GetQueryString();

	// Header names lower-cased - the form aws-sdk-cpp's request map kept (and signed) them in.
	vector<pair<string, string>> wire_headers;
	wire_headers.emplace_back("host", host);
	for (auto &header : unsigned_request.headers) {
		wire_headers.emplace_back(StringUtil::Lower(header.first), header.second);
	}
	if (unsigned_request.has_body) {
		wire_headers.emplace_back("content-length", std::to_string(unsigned_request.body.size()));
	}

	// The body moves into the result, never copied (a shared input payload stays shared); the
	// signer below reads it there by reference.
	AwsSdkSignedRequest result;
	result.method = unsigned_request.method;
	result.url = wire_url;
	result.body = std::move(unsigned_request.body);

	if (operation.auth_none || (options && options->unsigned_request)) {
		// authtype none / smithy.api#noAuth (e.g. sts AssumeRoleWithWebIdentity): the request
		// must go out unsigned - credentials may not even exist for these calls. Same under
		// options.unsigned (awscli --no-sign-request): credentials were never resolved and
		// the request goes out anonymous by request.
		result.headers = std::move(wire_headers);
		return result;
	}

	// Signed by the native SigV4 signer (the library signs its own requests; proven against
	// botocore's aws4_testsuite and the parity harness). The endpoint rules may override the
	// signing name/region (S3 access points sign for the access point's region, for example).
	auto signing_name = (resolved && !resolved->signing_name.empty()) ? resolved->signing_name : model.SigningName();
	auto signing_region = (resolved && !resolved->signing_region.empty()) ? resolved->signing_region : region;

	aws_sigv4::SigV4Request native_request;
	native_request.method = unsigned_request.method;
	native_request.path = unsigned_request.wire_path.empty() ? "/" : unsigned_request.wire_path;
	for (auto &param : unsigned_request.query) {
		native_request.query.emplace_back(param.first, param.second);
	}
	for (auto &bare : unsigned_request.bare_query_keys) {
		native_request.query.emplace_back(bare, string(), /*bare=*/true);
	}
	native_request.headers = std::move(wire_headers);
	native_request.body_ref = &result.body.Get();

	aws_sigv4::SigV4Config config;
	config.service = signing_name;
	config.region = signing_region;
	config.amz_date = aws_sigv4::AmzDate(Timestamp::GetEpochSeconds(Timestamp::GetCurrentTimestamp()));
	// Canonical-path encoding: most services re-encode the already-encoded wire path after
	// dot-segment normalization ("double encoding", plain SigV4 - botocore's SigV4Auth);
	// only the S3 family signs the single (wire) encoding of the unnormalized path
	// (botocore's S3SigV4Auth). The discriminator is NOT the signing name - s3tables and
	// s3outposts sign as "s3tables"/"s3-outposts" and double-encode like everyone else;
	// the resolved endpoint's authSchemes carry disableDoubleEncoding explicitly, and
	// without rules the metadata signatureVersion "s3"/"s3v4" marks the S3 behaviour
	// (AwsSigningDoubleEncodesPath).
	config.path_encoding = double_encode_path ? aws_sigv4::PathEncoding::DOUBLE : aws_sigv4::PathEncoding::SINGLE;
	if (operation.unsigned_payload) {
		// authtype v4-unsigned-body / unsignedPayload: SigV4 over UNSIGNED-PAYLOAD, like
		// botocore - the streaming services behind these operations do not read a payload hash.
		config.payload = aws_sigv4::PayloadMode::UNSIGNED;
	}

	auto native_credentials = credentials ? credentials() : aws_sigv4::Credentials();
	if (native_credentials.access_key_id.empty() || native_credentials.secret_access_key.empty()) {
		// The operation needs a signature and the provider came back empty (an exhausted
		// credential chain, an expired process credential): sending the request unsigned
		// would only trade this clear failure for the service's AccessDenied.
		throw InvalidConfigurationException(
		    "aws_sdk_call: %s %s must be signed, but the resolved credentials are empty - the secret's "
		    "credential chain found no credentials",
		    model.service_name, AwsXformName(operation.name));
	}

	AwsBodyPhase sign_phase("request.sign");
	auto signed_request = aws_sigv4::SignRequest(native_request, native_credentials, config);
	result.headers = std::move(signed_request.headers);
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

//! botocore's error-code sanitization: code.split(':', 1)[0].rsplit('#', 1)[-1] -
//! "ns#ErrorCode:extra" -> "ns#ErrorCode" -> "ErrorCode". The order matters: ':' first.
static string SanitizeBotocoreErrorCode(string code) {
	auto colon = code.find(':');
	if (colon != string::npos) {
		code = code.substr(0, colon);
	}
	auto hash = code.rfind('#');
	if (hash != string::npos) {
		code = code.substr(hash + 1);
	}
	return code;
}

//! The error code and message, derived the way botocore's per-protocol parsers derive them
//! (parsers.py; every rule below reproduces that file):
//!   xml wires  (rest-xml/query/ec2) read the XML body ONLY - <ErrorResponse><Error><Code>
//!              or S3's <Error> root; a non-XML body falls to the status-only fallback
//!              (botocore rest-xml _parse_error_from_http_status; query/ec2 raise there -
//!              our clean degrade, documented on ApplyStatusOnlyErrorFallback). JSON
//!              bodies and error headers are never mined on these wires.
//!   json wires (json, rpcv2-cbor pre-decoded to JSON text) read body __type (else the
//!              raw status, filled by ApplyStatusOnlyErrorFallback); an x-amzn-query-error
//!              header of exactly "Code;Type" with a non-empty code replaces it.
//!   rest-json  additionally lets the x-amzn-errortype header - or, without one, a body
//!              code/Code - override the base code (RestJSONParser._inject_error_code).
//! `oauth2_errors` adds botocore's _map_oauth2_errors: sso-oidc follows the OAuth2
//! standard, whose bodies say error_description where AWS protocols say Message.
static void ParseErrorInfo(const AwsServiceModel &model, const AwsRawHttpResponse &response, AwsCallStatus &status,
                           bool oauth2_errors = false) {
	status.request_id = RequestIdFromHeaders(response.headers);
	auto &protocol = model.protocol;
	if (protocol == "rest-xml" || protocol == "query" || protocol == "ec2") {
		string code, message, request_id;
		if (!response.body.empty() && ParseAwsXmlErrorBody(response.body, code, message, request_id)) {
			status.error_code = code;
			status.error_message = message;
			if (status.request_id.empty()) {
				status.request_id = request_id;
			}
		}
		return;
	}
	JsonValue body(ToAws(response.body));
	JsonView view;
	bool has_body = !response.body.empty() && body.WasParseSuccessful();
	if (has_body) {
		view = body.View();
	}
	string code;
	if (has_body && view.ValueExists("__type")) {
		code = SanitizeBotocoreErrorCode(FromAws(view.GetString("__type")));
	}
	auto query_error = HeaderOrEmpty(response.headers, "x-amzn-query-error");
	if (!query_error.empty()) {
		// awsQueryCompatible services: "CustomCode;Sender". botocore uses it only when the
		// split yields exactly two parts and the code part is non-empty.
		auto semi = query_error.find(';');
		if (semi != string::npos && semi > 0 && query_error.find(';', semi + 1) == string::npos) {
			code = query_error.substr(0, semi);
		}
	}
	if (protocol == "rest-json") {
		auto header_code = HeaderOrEmpty(response.headers, "x-amzn-errortype");
		if (!header_code.empty()) {
			code = SanitizeBotocoreErrorCode(header_code);
		} else if (has_body && view.ValueExists("code")) {
			code = SanitizeBotocoreErrorCode(FromAws(view.GetString("code")));
		} else if (has_body && view.ValueExists("Code")) {
			code = SanitizeBotocoreErrorCode(FromAws(view.GetString("Code")));
		}
	}
	status.error_code = code;
	if (has_body) {
		if (view.ValueExists("message")) {
			status.error_message = FromAws(view.GetString("message"));
		} else if (view.ValueExists("Message")) {
			status.error_message = FromAws(view.GetString("Message"));
		}
		if (oauth2_errors && status.error_message.empty() && view.ValueExists("error_description")) {
			status.error_message = FromAws(view.GetString("error_description"));
		}
	}
}

//! An error response that named no code (a bodyless 4xx such as S3's HeadObject 404, an HTML
//! proxy page) reports what botocore reports: the status as the code ('404', the value boto3
//! callers compare against), and the status's reason phrase as the message for any 5xx (its
//! generic-error path) and for rest-xml (_parse_error_from_http_status). botocore's query/ec2
//! parsers have no such fallback - they RAISE ResponseParserError on a non-XML error body -
//! and the clean status-only row here is a deliberate extension of the fallback to them, not
//! a parity claim. The reason phrase itself follows botocore's http.client.responses.get(
//! status, ''): an unmapped status gets the empty string, not duckdb's 'Unknown'.
static void ApplyStatusOnlyErrorFallback(const AwsServiceModel &model, int32_t http_status, AwsCallStatus &status) {
	if (!status.error_code.empty()) {
		return;
	}
	status.error_code = std::to_string(http_status);
	if (!status.error_message.empty()) {
		return;
	}
	auto &protocol = model.protocol;
	bool xml_wire = protocol == "rest-xml" || protocol == "query" || protocol == "ec2";
	if (xml_wire || http_status >= 500) {
		auto message = HTTPUtil::GetStatusMessage(HTTPUtil::ToStatusCode(http_status));
		status.error_message = message == "Unknown" ? "" : message;
	}
}

static double AwsRetryJitter(const AwsCallOptions &options) {
	if (options.retry_random) {
		return options.retry_random();
	}
	// Test seam, read once per process: a fixed jitter factor in
	// [0, 1] makes the standard-mode schedule deterministic for the offline timing tests.
	static const double env_jitter = [] {
		auto value = std::getenv("DUCKDB_AWS_SDK_RETRY_JITTER"); // NOLINT(concurrency-mt-unsafe)
		if (!value) {
			return -1.0;
		}
		size_t consumed = 0;
		double parsed = aws_json::LocaleIndependentStrtod(value, consumed);
		return (consumed == string(value).size() && parsed >= 0.0 && parsed <= 1.0) ? parsed : -1.0;
	}();
	if (env_jitter >= 0.0) {
		return env_jitter;
	}
	thread_local std::mt19937_64 rng {std::random_device {}()};
	return std::uniform_real_distribution<double>(0.0, 1.0)(rng);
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

int64_t AwsRetryBackoffMs(const AwsCallOptions &options, idx_t attempt) {
	bool legacy = options.retry_mode == AwsRetryMode::LEGACY;
	auto base = options.retry_base_ms >= 0 ? options.retry_base_ms : (legacy ? 100 : 1000);
	auto cap = options.retry_cap_ms >= 0 ? options.retry_cap_ms : (legacy ? 1600 : 20000);
	// The exponent clamp keeps the shift in range; the cap bounds the result either way.
	auto grown = static_cast<double>(base) * static_cast<double>(int64_t(1) << MinValue<idx_t>(attempt - 1, 40));
	if (!legacy) {
		// botocore standard mode (retries/standard.py ExponentialBackoff): FULL jitter -
		// the random factor scales the grown delay, the cap applies after.
		grown *= AwsRetryJitter(options);
	}
	return static_cast<int64_t>(MinValue<double>(grown, static_cast<double>(cap)));
}

//! The page-budget construction: core's HTTPRetryBudget reads its schedule from HTTPParams.
//! Retry ADMISSION follows options (count or time budget); the waits between retries stay
//! zero here because the interpreter runs them itself, in slices, so a cancelled query can
//! stop mid-backoff (options.interrupt_check throws).
static HTTPParams AwsBudgetParams(DatabaseInstance &db, const AwsCallOptions &options) {
	HTTPParams params(HTTPUtil::Get(db));
	params.retries = options.retry_budget_ms > 0 ? NumericLimits<uint32_t>::Maximum()
	                                             : NumericCast<uint64_t>(options.MaxAttempts() - 1);
	params.retry_wait_ms = 0;
	params.retry_quota_throttled = false;
	params.retry_throttled_wait_ms = 0;
	return params;
}

AwsCallAttemptBudget::AwsCallAttemptBudget(DatabaseInstance &db, const AwsCallOptions &options)
    : params(AwsBudgetParams(db, options)), budget(params, HTTPRetryOutcomeOwner::COORDINATOR),
      start(std::chrono::steady_clock::now()) {
}

int64_t AwsCallAttemptBudget::ElapsedMs() const {
	return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();
}

int64_t AwsCallAttemptBudget::ElapsedMicros() const {
	return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - start).count();
}

//! The interpreter's own (interruptible) backoff wait: sliced, with options.interrupt_check
//! run between slices so a cancelled query stops backing off at once.
static void AwsInterruptibleBackoff(int64_t total_ms, const std::function<void()> &interrupt_check) {
	static constexpr int64_t SLICE_MS = 100;
	auto remaining = total_ms;
	while (remaining > 0) {
		if (interrupt_check) {
			interrupt_check();
		}
		auto slice = MinValue<int64_t>(SLICE_MS, remaining);
		std::this_thread::sleep_for(std::chrono::milliseconds(slice));
		remaining -= slice;
	}
}

//! Whether a retryable response is a THROTTLE for the budget's bookkeeping (and for the
//! Retry-After floor): HTTP 429/503, or one of the throttling error codes IsRetryable
//! already admits.
static bool AwsResponseIsThrottle(const AwsRawHttpResponse &response, const string &error_code) {
	if (response.request_made && (response.status == 429 || response.status == 503)) {
		return true;
	}
	return StringUtil::Contains(error_code, "Throttl") || error_code == "SlowDown" ||
	       error_code == "TooManyRequestsException" || error_code == "RequestLimitExceeded";
}

AwsSdkCallResult ExecuteAwsSdkCall(DatabaseInstance &db, const AwsServiceModel &model, const AwsOperation &operation,
                                   JsonView inputs, const AwsCallOptions &options, const string &region,
                                   const string &endpoint_url, const AwsCredentialsSource &credentials,
                                   AwsCallAttemptBudget &attempt_budget, const AwsResolvedEndpoint *resolved,
                                   bool s3_listing_encoding_auto, const AwsPayload *payload, bool raw_payload_out) {
	AwsSdkCallResult result;
	auto &status = result.status;
	auto elapsed_ms = [&]() {
		return attempt_budget.ElapsedMs();
	};

	AwsRawHttpResponse response;
	// Error bodies arrive in the protocol's own encoding; CBOR ones are decoded to JSON text
	// first so the shared error-field extraction (__type / message) applies. The same
	// max_body_size bound that success bodies get applies here: an oversized error body is
	// reported by size, never parsed or copied into the error fields, and a parsed message
	// is capped so call_status.message cannot carry megabytes.
	auto parse_error_info = [&](const AwsRawHttpResponse &raw, AwsCallStatus &into) {
		if (raw.body_overflow || raw.body.size() > options.max_body_size) {
			into.error_message =
			    raw.body_overflow
			        ? StringUtil::Format(
			              "the error body is over options.max_body_size (%llu) and receiving was stopped early",
			              options.max_body_size)
			        : StringUtil::Format(
			              "the %llu-byte error body is over options.max_body_size (%llu) and was not parsed",
			              raw.body.size(), options.max_body_size);
			into.request_id = RequestIdFromHeaders(raw.headers);
			return;
		}
		if (model.protocol == "smithy-rpc-v2-cbor" && !raw.body.empty()) {
			try {
				auto decoded = AwsCborToJson(raw.body);
				AwsRawHttpResponse translated = raw;
				translated.body = FromAws(decoded.View().WriteCompact());
				ParseErrorInfo(model, translated, into, AwsOAuth2ErrorService(model));
			} catch (std::exception &) { // fall through to the raw body
				ParseErrorInfo(model, raw, into, AwsOAuth2ErrorService(model));
			}
		} else {
			ParseErrorInfo(model, raw, into, AwsOAuth2ErrorService(model));
		}
		static constexpr idx_t MAX_ERROR_MESSAGE_BYTES = 16384;
		if (into.error_message.size() > MAX_ERROR_MESSAGE_BYTES) {
			auto total = into.error_message.size();
			idx_t cut = MAX_ERROR_MESSAGE_BYTES;
			// Never split a UTF-8 sequence: back up over continuation bytes.
			while (cut > 0 && (static_cast<unsigned char>(into.error_message[cut]) & 0xC0) == 0x80) {
				cut--;
			}
			into.error_message.resize(cut);
			into.error_message += StringUtil::Format(" ... (message truncated, %llu bytes total)", total);
		}
	};
	// The retry loop runs under the PAGE's budget: a nested Run whose decisions consume the
	// shared allowance, so a corrected re-send (the pager's region redirect) never restarts
	// it, attempts keep numbering across the correction, and the budget keeps the correction
	// and host-quota books. The loop returns Finish() when the page's outcome is known - the
	// pager (the coordinator) judges the response and settles the budget.
	auto &budget = attempt_budget.budget;
	uint64_t last_attempt = 0;
	budget.Run([&]() -> HTTPRetryDecision {
		if (options.interrupt_check) {
			// A cancelled query must not start another send.
			options.interrupt_check();
		}
		last_attempt = budget.BeginAttempt();
		// Re-sign every attempt: X-Amz-Date must be fresh if retries back off for a while.
		auto signed_request = BuildAwsSdkRequest(model, operation, inputs, region, endpoint_url, credentials, resolved,
		                                         payload, &options);
		response = PerformAwsHttpRequest(db, signed_request.method, signed_request.url, signed_request.headers,
		                                 signed_request.body, options.timeout_seconds, options.max_body_size);
		if (response.request_made && response.status == 200 && AwsS3Special200Error(model, operation, response.body)) {
			// botocore's _handle_200_error + _update_status_code: S3 can embed an error
			// document in a 200 body; treat it as a retryable 500.
			response.status = 500;
		}
		if (response.request_made && response.status < 300) {
			// A success after failed attempts must not keep reporting the failed attempt: the row
			// is this response's story, so the error fields reset and request_id is the winner's.
			status.error_code.clear();
			status.error_message.clear();
			status.request_id = RequestIdFromHeaders(response.headers);
			return HTTPRetryDecision::Finish();
		}
		status.error_code.clear();
		status.error_message.clear();
		parse_error_info(response, status);
		if (!IsRetryable(response, status.error_code)) {
			return HTTPRetryDecision::Finish();
		}
		auto backoff_ms = AwsRetryBackoffMs(options, NumericCast<idx_t>(last_attempt));
		bool throttled = AwsResponseIsThrottle(response, status.error_code);
		if (options.retry_budget_ms > 0) {
			// Time-budget mode: stop once the next wait would overrun the budget.
			if (elapsed_ms() + backoff_ms >= options.retry_budget_ms) {
				return HTTPRetryDecision::Finish();
			}
		} else if (last_attempt >= options.MaxAttempts() + budget.Corrections()) {
			// Count mode keeps botocore's strict max_attempts contract per corrected leg:
			// a correction is a new send of the operation, never a consumed retry.
			return HTTPRetryDecision::Finish();
		}
		// A throttle's Retry-After is the FLOOR of the wait, like the SDKs treat it.
		if (throttled) {
			auto it = response.headers.find("retry-after");
			uint64_t floor_ms = 0;
			if (it != response.headers.end() && HTTPRetryBudget::TryParseRetryAfterMs(it->second, floor_ms)) {
				backoff_ms = MaxValue<int64_t>(backoff_ms, NumericCast<int64_t>(floor_ms));
			}
		}
		// The budget's own wait is zero (AwsBudgetParams); this sliced wait honors
		// cancellation mid-backoff.
		AwsInterruptibleBackoff(backoff_ms, options.interrupt_check);
		if (!response.request_made) {
			return HTTPRetryDecision::Transient();
		}
		return throttled ? HTTPRetryDecision::Throttled() : HTTPRetryDecision::Retry();
	});

	status.attempts = NumericCast<int32_t>(last_attempt);
	status.elapsed_micros = attempt_budget.ElapsedMicros();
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
		ApplyStatusOnlyErrorFallback(model, response.status, status);
		return result;
	}

	if (response.body_overflow || response.body.size() > options.max_body_size) {
		// GET receives stop early at the bound (body_overflow); the bodies the transport
		// buffers whole (POST and the other methods have no streaming hook) are checked
		// after the fact. Either way the row is an error, never an unbounded column value.
		status.ok = false;
		status.error_code = "ResponseTooLarge";
		auto base =
		    response.body_overflow
		        ? StringUtil::Format(
		              "the %s %s response body is over options.max_body_size (%llu); receiving was stopped early",
		              model.service_name, AwsXformName(operation.name), options.max_body_size)
		        : StringUtil::Format("the %s %s response body is %llu bytes, over options.max_body_size (%llu)",
		                             model.service_name, AwsXformName(operation.name), response.body.size(),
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
				AwsBodyPhase checksum_phase("response.checksum");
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
	AwsBodyPhase decode_phase("response.decode");
	if (raw_payload_out && !AwsOutputBlobPayloadMember(model, operation).empty()) {
		// The whole body is the output's blob member: it is handed over as received (moved,
		// no base64, no copy) and the tree stays without it - every other output member of a
		// payload-bound shape is header- or status-located.
		result.raw_payload = AwsPayload::FromString(std::move(response.body));
		result.body = JsonValue(std::string("{}"));
	} else if (!AwsEventStreamOutputMember(model, operation).empty()) {
		// A response event stream: the raw frames go to the decoder; there is no JSON body.
		result.raw_body = std::move(response.body);
		result.body = JsonValue(std::string("{}"));
	} else if (response.body.empty() && !AwsOutputHasRawPayload(model, operation)) {
		result.body = JsonValue(std::string("{}"));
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
	if (status.ok) {
		// botocore's after-call handlers (the single table in src/aws_sdk_customizations.cpp):
		// URL-encoded IAM policies, base64 console output, URL-encoded S3 listing keys, ...
		AwsBodyPhase customizations_phase("response.customizations");
		ApplyAwsResponseCustomizations(model, operation, result.body, s3_listing_encoding_auto);
	}
	return result;
}

JsonValue AwsSdkParseResponse(ClientContext &context, const string &op, int32_t status,
                              const case_insensitive_map_t<string> &headers, const string &body,
                              const string &models_source) {
	auto resolved_op = ResolveAwsSdkOp(context, op, models_source); // the trait gate applies here too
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
		ParseErrorInfo(model, response, call_status, AwsOAuth2ErrorService(model));
		ApplyStatusOnlyErrorFallback(model, status, call_status);
		reply.WithString("error_code", ToAws(call_status.error_code));
		reply.WithString("error_message", ToAws(call_status.error_message));
		return reply;
	}

	if (!AwsEventStreamOutputMember(model, operation).empty()) {
		// A response event stream: one row object per decoded frame, like Execute's
		// variant mode. Malformed frames throw - this is also the offline entry the
		// crafted-frame decoder tests drive.
		auto frames = DecodeAwsEventStream(body);
		aws_json::Array<JsonValue> rows(frames.size());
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
		tree = JsonValue(std::string("{}"));
	} else if (model.protocol == "smithy-rpc-v2-cbor") {
		tree = body.empty() ? JsonValue(std::string("{}"))
		                    : AwsJsonBodyToCanonical(model, operation.output_shape, AwsCborToJson(body).View(), true);
	} else if (model.protocol == "query" || model.protocol == "rest-xml" || model.protocol == "ec2") {
		tree = empty_without_payload ? JsonValue(std::string("{}")) : AwsXmlResponseToJson(model, operation, body);
	} else {
		tree = AwsJsonResponseBodyToCanonical(model, operation, body);
	}
	// botocore's after-call handlers. This entry has no request context, so the S3 listing
	// decode keys off the response alone (it echoes EncodingType=url back) - a fixture
	// captured from a real botocore client compares equal either way.
	ApplyAwsResponseCustomizations(model, operation, tree, true);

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
						aws_json::Array<JsonValue> array(parts.size());
						for (idx_t part_idx = 0; part_idx < parts.size(); part_idx++) {
							array[part_idx] = JsonValue().AsString(ToAws(parts[part_idx]));
						}
						tree.WithArray(ToAws(member.name), array);
					} else if (member_shape.type == AwsShapeType::TIMESTAMP) {
						// Header timestamps default to RFC822; the canonical tree carries
						// epoch-second numbers like every other timestamp.
						double epoch_seconds;
						try {
							epoch_seconds = AwsParseResponseTimestamp(it->second, member.name);
						} catch (std::exception &) {
							// botocore's handle_expires_header: S3's Expires carries
							// unvalidated user data; an unparseable value is dropped.
							if (AwsLenientTimestampHeader(model, member)) {
								continue;
							}
							throw;
						}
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
				map = AwsJsonEmptyObject();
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
	// Trailing rows of the table function's stream only (a later-page failure, a max_items
	// truncation): where to resume. "" means "set, from the first page" only when page_offset
	// is set too; plain statuses leave both NULL.
	bool resume_set = page_offset >= 0;
	children.emplace_back("continuation_token", !resume_set && continuation_token.empty() ? Value(LogicalType::VARCHAR)
	                                                                                      : Value(continuation_token));
	children.emplace_back("page_offset", resume_set ? Value::BIGINT(page_offset) : Value(LogicalType::BIGINT));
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
		AwsBodyStats::Copy("request.dry_run_value", request.body.size());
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
				// Locale-independent like every other wire parser (the wire always writes
				// '.'; a bare stod under a comma-decimal locale reads "1.5" as 1 silently).
				// The whole text must parse; overflow-to-inf stays an input error too.
				size_t consumed = 0;
				number = aws_json::LocaleIndependentStrtod(text, consumed);
				if (consumed == 0 || consumed != text.size() || std::isinf(number)) {
					throw InvalidInputException("expected a number for member of shape '%s', got '%s'", shape.name,
					                            text);
				}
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
		auto text = FromAws(json.AsString());
		AwsBodyStats::Copy("response.from_aws", text.size());
		auto bytes = Blob::FromBase64(string_t(text));
		AwsBodyStats::Copy("response.base64_decode", bytes.size());
		AwsBodyStats::Copy("response.value_blob", bytes.size());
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
	JsonValue parsed((std::string(json_text.data(), json_text.size())));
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

string AwsDefaultEndpoint(const AwsServiceModel &model, const string &region) {
	return "https://" + model.endpoint_prefix + "." + region + "." + AwsDnsSuffixForRegion(region);
}

} // namespace duckdb
