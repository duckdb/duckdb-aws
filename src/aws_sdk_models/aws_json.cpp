#include "aws_json.hpp"

#include "aws_body_stats.hpp"

#include <cfloat>
#include <climits>
#include <clocale>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <locale>
#include <sstream>

namespace duckdb {
namespace aws_json {

//! Payload-sized strings moving through the tree are body copies (AwsBodyStats ignores the
//! ordinary-sized ones).
static inline void CountBodySizedString(const char *site, size_t bytes) {
	if (bytes >= AwsBodyStats::BODY_SIZED_BYTES) {
		AwsBodyStats::Copy(site, bytes);
	}
}

struct JsonNode {
	enum class Type { NUL, FALSE_VALUE, TRUE_VALUE, NUMBER, STRING, ARRAY, OBJECT } type = Type::NUL;
	double number = 0;
	//! Strings; for numbers, the literal of an integer outside the int range (or set by Int64).
	std::string text;
	bool has_text = false;
	//! Arrays (keys empty) and objects, in order.
	std::vector<std::pair<std::string, std::unique_ptr<JsonNode>>> children;

	std::unique_ptr<JsonNode> Clone() const {
		auto copy = std::unique_ptr<JsonNode>(new JsonNode());
		copy->type = type;
		copy->number = number;
		copy->text = text;
		CountBodySizedString("json.clone", text.size());
		copy->has_text = has_text;
		for (auto &c : children) {
			copy->children.emplace_back(c.first, c.second->Clone());
		}
		return copy;
	}
	int IntValue() const {
		// cJSON's valueint: saturating
		if (number >= INT_MAX) {
			return INT_MAX;
		}
		if (number <= static_cast<double>(INT_MIN)) {
			return INT_MIN;
		}
		return static_cast<int>(number);
	}
};

//! strtod honours LC_NUMERIC's decimal point, which an embedding host may have changed
//! (R and most GUI toolkits setlocale() at startup; DuckDB itself never does). JSON's
//! decimal point is always '.'; cJSON_AS4CPP substitutes the active locale's point into
//! the buffer before strtod, and this does the same. The swap is one char for one char,
//! so consumed-prefix offsets map 1:1 back onto the original text.
double LocaleIndependentStrtod(const std::string &literal, size_t &consumed) {
	auto lc = std::localeconv();
	char point = (lc && lc->decimal_point && lc->decimal_point[0]) ? lc->decimal_point[0] : '.';
	const std::string *parse_from = &literal;
	std::string adjusted;
	if (point != '.') {
		adjusted = literal;
		for (auto &c : adjusted) {
			if (c == '.') {
				c = point;
			}
		}
		parse_from = &adjusted;
	}
	char *end = nullptr;
	double value = std::strtod(parse_from->c_str(), &end);
	consumed = static_cast<size_t>(end - parse_from->c_str());
	return value;
}

namespace {

std::unique_ptr<JsonNode> MakeNode(JsonNode::Type type) {
	auto node = std::unique_ptr<JsonNode>(new JsonNode());
	node->type = type;
	return node;
}

std::unique_ptr<JsonNode> NumberNode(double value) {
	auto node = MakeNode(JsonNode::Type::NUMBER);
	node->number = value;
	return node;
}

std::unique_ptr<JsonNode> StringNode(const std::string &value) {
	auto node = MakeNode(JsonNode::Type::STRING);
	CountBodySizedString("json.string_node", value.size());
	node->text = value;
	node->has_text = true;
	return node;
}

//! The parser's own buffer, moved in (no copy).
std::unique_ptr<JsonNode> StringNode(std::string &&value) {
	auto node = MakeNode(JsonNode::Type::STRING);
	node->text = std::move(value);
	node->has_text = true;
	return node;
}

//===--------------------------------------------------------------------===//
// Parsing (cJSON_ParseWithOpts, require_null_terminated)
//===--------------------------------------------------------------------===//

class Parser {
public:
	explicit Parser(const std::string &text_p) : text(text_p) {
	}
	std::unique_ptr<JsonNode> ParseDocument(size_t &error_pos) {
		if (text.compare(0, 3, "\xEF\xBB\xBF") == 0) {
			pos = 3;
		}
		SkipSpace();
		auto value = ParseValue(0);
		if (value) {
			SkipSpace();
			if (pos != text.size()) {
				value.reset();
			}
		}
		error_pos = pos;
		return value;
	}

private:
	const std::string &text;
	size_t pos = 0;

	void SkipSpace() {
		while (pos < text.size() && static_cast<unsigned char>(text[pos]) <= 32) {
			pos++;
		}
	}
	bool Literal(const char *word) {
		size_t len = std::char_traits<char>::length(word);
		if (text.compare(pos, len, word) == 0) {
			pos += len;
			return true;
		}
		return false;
	}
	static int Hex(char c) {
		if (c >= '0' && c <= '9') {
			return c - '0';
		}
		if (c >= 'a' && c <= 'f') {
			return c - 'a' + 10;
		}
		if (c >= 'A' && c <= 'F') {
			return c - 'A' + 10;
		}
		return -1;
	}
	bool Hex4(uint32_t &out) {
		if (pos + 4 > text.size()) {
			return false;
		}
		out = 0;
		for (int i = 0; i < 4; i++) {
			int h = Hex(text[pos + i]);
			if (h < 0) {
				return false;
			}
			out = (out << 4) | uint32_t(h);
		}
		pos += 4;
		return true;
	}
	static void Utf8(std::string &out, uint32_t cp) {
		if (cp < 0x80) {
			out.push_back(char(cp));
		} else if (cp < 0x800) {
			out.push_back(char(0xC0 | (cp >> 6)));
			out.push_back(char(0x80 | (cp & 0x3F)));
		} else if (cp < 0x10000) {
			out.push_back(char(0xE0 | (cp >> 12)));
			out.push_back(char(0x80 | ((cp >> 6) & 0x3F)));
			out.push_back(char(0x80 | (cp & 0x3F)));
		} else {
			out.push_back(char(0xF0 | (cp >> 18)));
			out.push_back(char(0x80 | ((cp >> 12) & 0x3F)));
			out.push_back(char(0x80 | ((cp >> 6) & 0x3F)));
			out.push_back(char(0x80 | (cp & 0x3F)));
		}
	}
	bool ParseString(std::string &out) {
		if (pos >= text.size() || text[pos] != '"') {
			return false;
		}
		pos++;
		out.clear();
		// Runs without escapes are appended whole (memchr, not a loop per byte): a large base64
		// payload is one scan and one append. The next quote is found once and reused until
		// the parse passes it, so many escapes before it stay linear.
		const char *base = text.data();
		size_t next_quote = std::string::npos;
		while (pos < text.size()) {
			if (next_quote == std::string::npos || next_quote < pos) {
				auto found = static_cast<const char *>(std::memchr(base + pos, '"', text.size() - pos));
				if (!found) {
					return false;
				}
				next_quote = static_cast<size_t>(found - base);
			}
			auto backslash = static_cast<const char *>(std::memchr(base + pos, '\\', next_quote - pos));
			auto run_end = backslash ? static_cast<size_t>(backslash - base) : next_quote;
			out.append(base + pos, run_end - pos);
			pos = run_end;
			char c = text[pos++];
			if (c == '"') {
				CountBodySizedString("json.parse_string", out.size());
				return true;
			}
			if (pos >= text.size()) {
				return false;
			}
			char e = text[pos++];
			switch (e) {
			case 'b':
				out.push_back('\b');
				break;
			case 'f':
				out.push_back('\f');
				break;
			case 'n':
				out.push_back('\n');
				break;
			case 'r':
				out.push_back('\r');
				break;
			case 't':
				out.push_back('\t');
				break;
			case '"':
			case '\\':
			case '/':
				out.push_back(e);
				break;
			case 'u': {
				uint32_t cp;
				if (!Hex4(cp)) {
					return false;
				}
				if (cp >= 0xDC00 && cp <= 0xDFFF) {
					return false;
				}
				if (cp >= 0xD800 && cp <= 0xDBFF) {
					uint32_t low;
					if (pos + 2 > text.size() || text[pos] != '\\' || text[pos + 1] != 'u') {
						return false;
					}
					pos += 2;
					if (!Hex4(low) || low < 0xDC00 || low > 0xDFFF) {
						return false;
					}
					cp = 0x10000 + (((cp & 0x3FF) << 10) | (low & 0x3FF));
				}
				Utf8(out, cp);
				break;
			}
			default:
				return false;
			}
		}
		return false;
	}
	std::unique_ptr<JsonNode> ParseNumber() {
		size_t start = pos;
		bool has_decimal_point = false;
		while (pos < text.size()) {
			char c = text[pos];
			if ((c >= '0' && c <= '9') || c == '+' || c == '-' || c == 'e' || c == 'E') {
				pos++;
			} else if (c == '.') {
				has_decimal_point = true;
				pos++;
			} else {
				break;
			}
		}
		auto literal = text.substr(start, pos - start);
		size_t consumed = 0;
		double value = LocaleIndependentStrtod(literal, consumed);
		if (consumed == 0) {
			pos = start;
			return nullptr;
		}
		// Only the prefix strtod consumed is part of the number (as in cJSON).
		pos = start + consumed;
		auto node = NumberNode(value);
		if (!has_decimal_point && (value > INT_MAX || value < INT_MIN)) {
			node->text = text.substr(start, pos - start);
			node->has_text = true;
		}
		return node;
	}
	std::unique_ptr<JsonNode> ParseValue(int depth) {
		if (depth > 1000 || pos >= text.size()) {
			return nullptr;
		}
		if (Literal("null")) {
			return MakeNode(JsonNode::Type::NUL);
		}
		if (Literal("false")) {
			return MakeNode(JsonNode::Type::FALSE_VALUE);
		}
		if (Literal("true")) {
			return MakeNode(JsonNode::Type::TRUE_VALUE);
		}
		char c = text[pos];
		if (c == '"') {
			std::string s;
			if (!ParseString(s)) {
				return nullptr;
			}
			return StringNode(std::move(s));
		}
		if (c == '-' || (c >= '0' && c <= '9')) {
			return ParseNumber();
		}
		if (c == '[') {
			pos++;
			auto node = MakeNode(JsonNode::Type::ARRAY);
			SkipSpace();
			if (pos < text.size() && text[pos] == ']') {
				pos++;
				return node;
			}
			while (true) {
				SkipSpace();
				auto item = ParseValue(depth + 1);
				if (!item) {
					return nullptr;
				}
				node->children.emplace_back(std::string(), std::move(item));
				SkipSpace();
				if (pos < text.size() && text[pos] == ',') {
					pos++;
					continue;
				}
				if (pos < text.size() && text[pos] == ']') {
					pos++;
					return node;
				}
				return nullptr;
			}
		}
		if (c == '{') {
			pos++;
			auto node = MakeNode(JsonNode::Type::OBJECT);
			SkipSpace();
			if (pos < text.size() && text[pos] == '}') {
				pos++;
				return node;
			}
			while (true) {
				SkipSpace();
				std::string key;
				if (!ParseString(key)) {
					return nullptr;
				}
				SkipSpace();
				if (pos >= text.size() || text[pos] != ':') {
					return nullptr;
				}
				pos++;
				SkipSpace();
				auto item = ParseValue(depth + 1);
				if (!item) {
					return nullptr;
				}
				node->children.emplace_back(std::move(key), std::move(item));
				SkipSpace();
				if (pos < text.size() && text[pos] == ',') {
					pos++;
					continue;
				}
				if (pos < text.size() && text[pos] == '}') {
					pos++;
					return node;
				}
				return nullptr;
			}
		}
		return nullptr;
	}
};

//===--------------------------------------------------------------------===//
// Printing (cJSON_PrintUnformatted)
//===--------------------------------------------------------------------===//

bool CompareDouble(double a, double b) {
	double max_val = std::fabs(a) > std::fabs(b) ? std::fabs(a) : std::fabs(b);
	return std::fabs(a - b) <= max_val * DBL_EPSILON;
}

std::string FormatG(double value, int precision) {
	std::ostringstream os;
	os.imbue(std::locale::classic());
	os << std::setprecision(precision) << value;
	return os.str();
}

void PrintNumber(const JsonNode &node, std::string &out) {
	if (node.has_text) {
		out += node.text;
		return;
	}
	double d = node.number;
	if (std::isnan(d) || std::isinf(d)) {
		out += "null";
		return;
	}
	auto printed = FormatG(d, 15);
	size_t consumed = 0;
	if (!CompareDouble(LocaleIndependentStrtod(printed, consumed), d)) {
		printed = FormatG(d, 17);
	}
	out += printed;
}

void PrintString(const std::string &s, std::string &out) {
	static const char *hex = "0123456789abcdef";
	out.push_back('"');
	for (unsigned char c : s) {
		switch (c) {
		case '"':
			out += "\\\"";
			break;
		case '\\':
			out += "\\\\";
			break;
		case '\b':
			out += "\\b";
			break;
		case '\f':
			out += "\\f";
			break;
		case '\n':
			out += "\\n";
			break;
		case '\r':
			out += "\\r";
			break;
		case '\t':
			out += "\\t";
			break;
		default:
			if (c < 32) {
				out += "\\u00";
				out.push_back(hex[c >> 4]);
				out.push_back(hex[c & 0xf]);
			} else {
				out.push_back(char(c));
			}
		}
	}
	out.push_back('"');
}

void Print(const JsonNode &node, std::string &out) {
	switch (node.type) {
	case JsonNode::Type::NUL:
		out += "null";
		break;
	case JsonNode::Type::FALSE_VALUE:
		out += "false";
		break;
	case JsonNode::Type::TRUE_VALUE:
		out += "true";
		break;
	case JsonNode::Type::NUMBER:
		PrintNumber(node, out);
		break;
	case JsonNode::Type::STRING:
		PrintString(node.text, out);
		break;
	case JsonNode::Type::ARRAY:
		out.push_back('[');
		for (size_t i = 0; i < node.children.size(); i++) {
			if (i) {
				out.push_back(',');
			}
			Print(*node.children[i].second, out);
		}
		out.push_back(']');
		break;
	case JsonNode::Type::OBJECT:
		out.push_back('{');
		for (size_t i = 0; i < node.children.size(); i++) {
			if (i) {
				out.push_back(',');
			}
			PrintString(node.children[i].first, out);
			out.push_back(':');
			Print(*node.children[i].second, out);
		}
		out.push_back('}');
		break;
	}
}

} // namespace

//===--------------------------------------------------------------------===//
// JsonValue
//===--------------------------------------------------------------------===//

JsonValue::JsonValue() = default;

JsonValue::JsonValue(const std::string &text) {
	Parser parser(text);
	size_t error_pos = 0;
	node = parser.ParseDocument(error_pos);
	if (!node) {
		parse_ok = false;
		error_message = "Failed to parse JSON at: " + text.substr(error_pos < text.size() ? error_pos : text.size());
	}
}

JsonValue::JsonValue(std::unique_ptr<JsonNode> node_p) : node(std::move(node_p)) {
}

JsonValue::JsonValue(const JsonValue &other)
    : node(other.node ? other.node->Clone() : nullptr), parse_ok(other.parse_ok), error_message(other.error_message) {
}

JsonValue::JsonValue(JsonValue &&other) noexcept
    : node(std::move(other.node)), parse_ok(other.parse_ok), error_message(std::move(other.error_message)) {
}

JsonValue &JsonValue::operator=(const JsonValue &other) {
	if (this != &other) {
		node = other.node ? other.node->Clone() : nullptr;
		parse_ok = other.parse_ok;
		error_message = other.error_message;
	}
	return *this;
}

JsonValue &JsonValue::operator=(JsonValue &&other) noexcept {
	if (this != &other) {
		node = std::move(other.node);
		parse_ok = other.parse_ok;
		error_message = std::move(other.error_message);
	}
	return *this;
}

JsonValue::~JsonValue() = default;

JsonNode &JsonValue::EnsureObject() {
	if (!node) {
		node = MakeNode(JsonNode::Type::OBJECT);
	}
	return *node;
}

void JsonValue::Set(const std::string &key, std::unique_ptr<JsonNode> value) {
	auto &object = EnsureObject();
	for (auto &child : object.children) {
		if (child.first == key) {
			child.second = std::move(value);
			return;
		}
	}
	object.children.emplace_back(key, std::move(value));
}

//! botocore's deep_merge (utils.py), node for node: a key that is an object on BOTH sides
//! recurses; every other key takes the extra's value - replaced in place when it exists
//! (keeping the base's key order), appended when it does not (keeping the extra's).
static void DeepMergeNodes(JsonNode &base, const JsonNode &extra) {
	for (const auto &entry : extra.children) {
		bool found = false;
		for (auto &child : base.children) {
			if (child.first != entry.first) {
				continue;
			}
			found = true;
			if (child.second->type == JsonNode::Type::OBJECT && entry.second->type == JsonNode::Type::OBJECT) {
				DeepMergeNodes(*child.second, *entry.second);
			} else {
				child.second = entry.second->Clone();
			}
			break;
		}
		if (!found) {
			base.children.emplace_back(entry.first, entry.second->Clone());
		}
	}
}

void JsonValue::DeepMerge(const JsonView &extra) {
	if (!extra.node || extra.node->type != JsonNode::Type::OBJECT) {
		return;
	}
	DeepMergeNodes(EnsureObject(), *extra.node);
}

JsonValue &JsonValue::WithString(const std::string &key, const std::string &value) {
	Set(key, StringNode(value));
	return *this;
}

JsonValue &JsonValue::WithBool(const std::string &key, bool value) {
	Set(key, MakeNode(value ? JsonNode::Type::TRUE_VALUE : JsonNode::Type::FALSE_VALUE));
	return *this;
}

JsonValue &JsonValue::WithInteger(const std::string &key, int value) {
	return WithDouble(key, static_cast<double>(value));
}

JsonValue &JsonValue::WithInt64(const std::string &key, int64_t value) {
	auto number = NumberNode(static_cast<double>(value));
	number->text = std::to_string(value);
	number->has_text = true;
	Set(key, std::move(number));
	return *this;
}

JsonValue &JsonValue::WithDouble(const std::string &key, double value) {
	Set(key, NumberNode(value));
	return *this;
}

JsonValue &JsonValue::WithArray(const std::string &key, const Array<JsonValue> &array) {
	auto list = MakeNode(JsonNode::Type::ARRAY);
	for (size_t i = 0; i < array.GetLength(); i++) {
		// cJSON_Duplicate(NULL) is NULL and adding NULL is a no-op: empty elements are skipped.
		if (array[i].node) {
			list->children.emplace_back(std::string(), array[i].node->Clone());
		}
	}
	Set(key, std::move(list));
	return *this;
}

JsonValue &JsonValue::WithObject(const std::string &key, const JsonValue &value) {
	Set(key, value.node ? value.node->Clone() : MakeNode(JsonNode::Type::OBJECT));
	return *this;
}

JsonValue &JsonValue::WithNull(const std::string &key) {
	Set(key, MakeNode(JsonNode::Type::NUL));
	return *this;
}

JsonValue &JsonValue::AsString(const std::string &value) {
	node = StringNode(value);
	return *this;
}

JsonValue &JsonValue::AsBool(bool value) {
	node = MakeNode(value ? JsonNode::Type::TRUE_VALUE : JsonNode::Type::FALSE_VALUE);
	return *this;
}

JsonValue &JsonValue::AsInteger(int value) {
	node = NumberNode(static_cast<double>(value));
	return *this;
}

JsonValue &JsonValue::AsInt64(int64_t value) {
	node = NumberNode(static_cast<double>(value));
	node->text = std::to_string(value);
	node->has_text = true;
	return *this;
}

JsonValue &JsonValue::AsDouble(double value) {
	node = NumberNode(value);
	return *this;
}

JsonValue &JsonValue::AsArray(const Array<JsonValue> &array) {
	auto list = MakeNode(JsonNode::Type::ARRAY);
	for (size_t i = 0; i < array.GetLength(); i++) {
		if (array[i].node) {
			list->children.emplace_back(std::string(), array[i].node->Clone());
		}
	}
	node = std::move(list);
	return *this;
}

JsonValue &JsonValue::AsObject(const JsonValue &value) {
	*this = value;
	return *this;
}

JsonValue &JsonValue::AsNull() {
	node = MakeNode(JsonNode::Type::NUL);
	return *this;
}

JsonView JsonValue::View() const {
	return JsonView(*this);
}

//===--------------------------------------------------------------------===//
// JsonView
//===--------------------------------------------------------------------===//

JsonView::JsonView(const JsonValue &value) : node(value.node.get()) {
}

const JsonNode *JsonView::Child(const std::string &key) const {
	if (!node || node->type != JsonNode::Type::OBJECT) {
		return nullptr;
	}
	for (auto &child : node->children) {
		if (child.first == key) {
			return child.second.get();
		}
	}
	return nullptr;
}

std::string JsonView::GetString(const std::string &key) const {
	auto child = Child(key);
	if (!child || child->type != JsonNode::Type::STRING) {
		return std::string();
	}
	CountBodySizedString("json.get_string", child->text.size());
	return child->text;
}

bool JsonView::GetBool(const std::string &key) const {
	auto child = Child(key);
	return child && child->type == JsonNode::Type::TRUE_VALUE;
}

int JsonView::GetInteger(const std::string &key) const {
	auto child = Child(key);
	return child ? child->IntValue() : 0;
}

int64_t JsonView::GetInt64(const std::string &key) const {
	return JsonView(Child(key)).AsInt64();
}

double JsonView::GetDouble(const std::string &key) const {
	auto child = Child(key);
	return child ? child->number : 0;
}

JsonView JsonView::GetObject(const std::string &key) const {
	return JsonView(Child(key));
}

Array<JsonView> JsonView::GetArray(const std::string &key) const {
	return JsonView(Child(key)).AsArray();
}

std::map<std::string, JsonView> JsonView::GetAllObjects() const {
	std::map<std::string, JsonView> result;
	if (!node) {
		return result;
	}
	for (auto &child : node->children) {
		result.emplace(child.first, JsonView(child.second.get()));
	}
	return result;
}

std::vector<std::pair<std::string, JsonView>> JsonView::GetAllObjectsOrdered() const {
	std::vector<std::pair<std::string, JsonView>> result;
	if (!node) {
		return result;
	}
	for (auto &child : node->children) {
		result.emplace_back(child.first, JsonView(child.second.get()));
	}
	return result;
}

bool JsonView::ValueExists(const std::string &key) const {
	auto child = Child(key);
	return child && child->type != JsonNode::Type::NUL;
}

bool JsonView::KeyExists(const std::string &key) const {
	return Child(key) != nullptr;
}

const std::string &JsonView::StringRef() const {
	static const std::string empty;
	return node && node->type == JsonNode::Type::STRING ? node->text : empty;
}

std::string JsonView::AsString() const {
	if (!node || node->type != JsonNode::Type::STRING) {
		return std::string();
	}
	CountBodySizedString("json.get_string", node->text.size());
	return node->text;
}

bool JsonView::AsBool() const {
	return node && node->type == JsonNode::Type::TRUE_VALUE;
}

int JsonView::AsInteger() const {
	return node ? node->IntValue() : 0;
}

int64_t JsonView::AsInt64() const {
	if (!node) {
		return 0;
	}
	if (node->type == JsonNode::Type::NUMBER && node->has_text) {
		return std::strtoll(node->text.c_str(), nullptr, 10);
	}
	return static_cast<int64_t>(node->number);
}

double JsonView::AsDouble() const {
	return node ? node->number : 0;
}

JsonView JsonView::AsObject() const {
	return *this;
}

Array<JsonView> JsonView::AsArray() const {
	if (!node || node->type != JsonNode::Type::ARRAY) {
		return Array<JsonView>();
	}
	Array<JsonView> result(node->children.size());
	for (size_t i = 0; i < node->children.size(); i++) {
		result[i] = JsonView(node->children[i].second.get());
	}
	return result;
}

bool JsonView::IsObject() const {
	return node && node->type == JsonNode::Type::OBJECT;
}

bool JsonView::IsBool() const {
	return node && (node->type == JsonNode::Type::TRUE_VALUE || node->type == JsonNode::Type::FALSE_VALUE);
}

bool JsonView::IsString() const {
	return node && node->type == JsonNode::Type::STRING;
}

bool JsonView::IsIntegerType() const {
	if (!node || node->type != JsonNode::Type::NUMBER) {
		return false;
	}
	if (node->has_text) {
		for (unsigned char c : node->text) {
			if (!((c >= '0' && c <= '9') || c == '+' || c == '-')) {
				return false;
			}
		}
		return true;
	}
	return node->number == static_cast<double>(static_cast<long long>(node->number));
}

bool JsonView::IsFloatingPointType() const {
	if (!node || node->type != JsonNode::Type::NUMBER) {
		return false;
	}
	if (node->has_text) {
		for (unsigned char c : node->text) {
			if (!((c >= '0' && c <= '9') || c == '+' || c == '-')) {
				return true;
			}
		}
		return false;
	}
	return node->number != static_cast<double>(static_cast<long long>(node->number));
}

bool JsonView::IsListType() const {
	return node && node->type == JsonNode::Type::ARRAY;
}

bool JsonView::IsNull() const {
	return node && node->type == JsonNode::Type::NUL;
}

std::string JsonView::WriteCompact(bool treat_as_object) const {
	if (!node) {
		return treat_as_object ? "{}" : std::string();
	}
	std::string out;
	Print(*node, out);
	CountBodySizedString("json.serialize", out.size());
	return out;
}

JsonValue JsonView::Materialize() const {
	return node ? JsonValue(node->Clone()) : JsonValue();
}

} // namespace aws_json
} // namespace duckdb
