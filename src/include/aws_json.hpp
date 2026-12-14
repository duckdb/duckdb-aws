#pragma once

//===--------------------------------------------------------------------===//
// The JSON document model of the interpreter.
//
// A replacement for aws-sdk-cpp's Aws::Utils::Json (a wrapper over its cJSON fork) with the
// same API subset and the same observable semantics, because request bodies the interpreter
// builds with it are pinned byte-for-byte by the dry_run suite:
//   - objects keep insertion order; setting an existing key replaces it in place;
//   - GetAllObjects() is ordered by key (the SDK returned a std::map), the first of duplicate
//     keys winning;
//   - numbers print as cJSON does: "%1.15g", or "%1.17g" when 15 digits do not round-trip;
//     integers outside the int range parse to (and print from) their literal text;
//   - parsing is strict: the whole input must be one value.
// No I/O, no aws-sdk-cpp.
//===--------------------------------------------------------------------===//

#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace duckdb {
namespace aws_json {

struct JsonNode;
class JsonView;

//! A fixed-size array, the shape the SDK's Aws::Utils::Array had.
template <class T>
class Array {
public:
	Array() = default;
	explicit Array(size_t size) : items(size) {
	}
	size_t GetLength() const {
		return items.size();
	}
	T &operator[](size_t i) {
		return items[i];
	}
	const T &operator[](size_t i) const {
		return items[i];
	}

private:
	std::vector<T> items;
};

//! An owned JSON value (or no value at all).
class JsonValue {
public:
	JsonValue();
	//! Parses `text`; WasParseSuccessful() / GetErrorMessage() tell how it went.
	explicit JsonValue(const std::string &text);
	JsonValue(const JsonValue &other);
	JsonValue(JsonValue &&other) noexcept;
	JsonValue &operator=(const JsonValue &other);
	JsonValue &operator=(JsonValue &&other) noexcept;
	~JsonValue();

	bool WasParseSuccessful() const {
		return parse_ok;
	}
	const std::string &GetErrorMessage() const {
		return error_message;
	}

	JsonValue &WithString(const std::string &key, const std::string &value);
	JsonValue &WithBool(const std::string &key, bool value);
	JsonValue &WithInteger(const std::string &key, int value);
	JsonValue &WithInt64(const std::string &key, int64_t value);
	JsonValue &WithDouble(const std::string &key, double value);
	JsonValue &WithArray(const std::string &key, const Array<JsonValue> &array);
	//! An empty JsonValue is inserted as {} (the SDK's behaviour).
	JsonValue &WithObject(const std::string &key, const JsonValue &value);
	JsonValue &WithNull(const std::string &key);

	//! botocore's deep_merge (utils.py): a key that is an object on both sides merges
	//! recursively, every other key takes `extra`'s value; existing keys keep their
	//! position, new keys append. A non-object `extra` (or an empty one) is a no-op.
	void DeepMerge(const JsonView &extra);

	JsonValue &AsString(const std::string &value);
	JsonValue &AsBool(bool value);
	JsonValue &AsInteger(int value);
	JsonValue &AsInt64(int64_t value);
	JsonValue &AsDouble(double value);
	JsonValue &AsArray(const Array<JsonValue> &array);
	JsonValue &AsObject(const JsonValue &value);
	JsonValue &AsNull();

	JsonView View() const;

private:
	friend class JsonView;
	explicit JsonValue(std::unique_ptr<JsonNode> node);
	JsonNode &EnsureObject();
	void Set(const std::string &key, std::unique_ptr<JsonNode> value);
	std::unique_ptr<JsonNode> node;
	bool parse_ok = true;
	std::string error_message;
};

//! A non-owning view into a JsonValue (or a part of one). A view of nothing answers false to
//! every Is*() and returns empty / zero values.
class JsonView {
public:
	JsonView() = default;
	JsonView(const JsonValue &value); // NOLINT: implicit, as the SDK's

	std::string GetString(const std::string &key) const;
	bool GetBool(const std::string &key) const;
	int GetInteger(const std::string &key) const;
	int64_t GetInt64(const std::string &key) const;
	double GetDouble(const std::string &key) const;
	JsonView GetObject(const std::string &key) const;
	Array<JsonView> GetArray(const std::string &key) const;
	std::map<std::string, JsonView> GetAllObjects() const;
	//! Like GetAllObjects, but in the document's own key order (botocore iterates the
	//! caller's dict, so wire bodies that must match it key-for-key use this one).
	std::vector<std::pair<std::string, JsonView>> GetAllObjectsOrdered() const;
	bool ValueExists(const std::string &key) const;
	bool KeyExists(const std::string &key) const;

	std::string AsString() const;
	//! The string value by reference (no copy); the empty string for a non-string. Valid while
	//! the viewed JsonValue lives and is not modified.
	const std::string &StringRef() const;
	bool AsBool() const;
	int AsInteger() const;
	int64_t AsInt64() const;
	double AsDouble() const;
	JsonView AsObject() const;
	Array<JsonView> AsArray() const;

	bool IsObject() const;
	bool IsBool() const;
	bool IsString() const;
	bool IsIntegerType() const;
	bool IsFloatingPointType() const;
	bool IsListType() const;
	bool IsNull() const;

	//! Compact serialization; a view of nothing prints "{}" unless !treat_as_object.
	std::string WriteCompact(bool treat_as_object = true) const;
	//! An owned copy.
	JsonValue Materialize() const;

private:
	friend class JsonValue;
	explicit JsonView(const JsonNode *node_p) : node(node_p) {
	}
	const JsonNode *Child(const std::string &key) const;
	const JsonNode *node = nullptr;
};

//! strtod honouring '.' as the decimal point regardless of the process locale (an embedding
//! host may setlocale(); wire formats always write '.'). Parses the longest valid prefix,
//! like strtod; `consumed` is 0 when no number was found.
double LocaleIndependentStrtod(const std::string &text, size_t &consumed);

} // namespace aws_json
} // namespace duckdb
