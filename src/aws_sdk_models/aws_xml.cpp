#include "aws_xml.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"

namespace duckdb {

namespace {

//! Nesting depth cap: AWS responses nest a handful of levels; a bomb nests thousands.
constexpr idx_t MAX_XML_DEPTH = 128;

struct XmlParser {
	const string &input;
	idx_t pos = 0;

	explicit XmlParser(const string &input_p) : input(input_p) {
	}

	[[noreturn]] void Fail(const string &message) const {
		throw InvalidInputException("malformed XML at byte %llu: %s", pos, message);
	}

	bool AtEnd() const {
		return pos >= input.size();
	}

	char Peek() const {
		return pos < input.size() ? input[pos] : '\0';
	}

	bool LookingAt(const char *token) const {
		return input.compare(pos, strlen(token), token) == 0;
	}

	void SkipWhitespace() {
		while (!AtEnd() && StringUtil::CharacterIsSpace(input[pos])) {
			pos++;
		}
	}

	//! True when `c` can appear in a name. Permissive on purpose: exact XML name
	//! classes do not matter for machine-generated element names.
	static bool IsNameChar(char c) {
		return StringUtil::CharacterIsAlphaNumeric(c) || c == '_' || c == '-' || c == '.' || c == ':';
	}

	string ReadName() {
		idx_t start = pos;
		while (!AtEnd() && IsNameChar(input[pos])) {
			pos++;
		}
		if (pos == start) {
			Fail("expected a name");
		}
		return input.substr(start, pos - start);
	}

	static string StripPrefix(const string &name) {
		auto colon = name.find(':');
		return colon == string::npos ? name : name.substr(colon + 1);
	}

	void DecodeEntity(string &out) {
		// pos is on '&'
		auto end = input.find(';', pos);
		if (end == string::npos || end - pos > 12) {
			Fail("unterminated entity reference");
		}
		auto entity = input.substr(pos + 1, end - pos - 1);
		if (entity == "lt") {
			out += '<';
		} else if (entity == "gt") {
			out += '>';
		} else if (entity == "amp") {
			out += '&';
		} else if (entity == "quot") {
			out += '"';
		} else if (entity == "apos") {
			out += '\'';
		} else if (!entity.empty() && entity[0] == '#') {
			bool hex = entity.size() > 1 && (entity[1] == 'x' || entity[1] == 'X');
			uint32_t code = 0;
			idx_t i = hex ? 2 : 1;
			if (i >= entity.size()) {
				Fail("empty character reference");
			}
			for (; i < entity.size(); i++) {
				char c = entity[i];
				uint32_t digit;
				if (c >= '0' && c <= '9') {
					digit = static_cast<uint32_t>(c - '0');
				} else if (hex && c >= 'a' && c <= 'f') {
					digit = static_cast<uint32_t>(c - 'a' + 10);
				} else if (hex && c >= 'A' && c <= 'F') {
					digit = static_cast<uint32_t>(c - 'A' + 10);
				} else {
					Fail("invalid character reference");
				}
				code = code * (hex ? 16 : 10) + digit;
				if (code > 0x10FFFF) {
					Fail("character reference out of range");
				}
			}
			AppendUtf8(code, out);
		} else {
			Fail("unknown entity '&" + entity + ";' (no DTD support)");
		}
		pos = end + 1;
	}

	static void AppendUtf8(uint32_t code, string &out) {
		if (code < 0x80) {
			out += static_cast<char>(code);
		} else if (code < 0x800) {
			out += static_cast<char>(0xC0 | (code >> 6));
			out += static_cast<char>(0x80 | (code & 0x3F));
		} else if (code < 0x10000) {
			out += static_cast<char>(0xE0 | (code >> 12));
			out += static_cast<char>(0x80 | ((code >> 6) & 0x3F));
			out += static_cast<char>(0x80 | (code & 0x3F));
		} else {
			out += static_cast<char>(0xF0 | (code >> 18));
			out += static_cast<char>(0x80 | ((code >> 12) & 0x3F));
			out += static_cast<char>(0x80 | ((code >> 6) & 0x3F));
			out += static_cast<char>(0x80 | (code & 0x3F));
		}
	}

	//! Skip <?...?>, <!--...-->; reject <!DOCTYPE. Returns false when `pos` is not on one.
	bool SkipMisc() {
		if (LookingAt("<?")) {
			auto end = input.find("?>", pos);
			if (end == string::npos) {
				Fail("unterminated processing instruction");
			}
			pos = end + 2;
			return true;
		}
		if (LookingAt("<!--")) {
			auto end = input.find("-->", pos);
			if (end == string::npos) {
				Fail("unterminated comment");
			}
			pos = end + 3;
			return true;
		}
		if (LookingAt("<!DOCTYPE") || LookingAt("<!doctype")) {
			Fail("DOCTYPE declarations are not supported");
		}
		return false;
	}

	string ReadAttributeValue() {
		char quote = Peek();
		if (quote != '"' && quote != '\'') {
			Fail("expected a quoted attribute value");
		}
		pos++;
		string value;
		while (!AtEnd() && input[pos] != quote) {
			if (input[pos] == '&') {
				DecodeEntity(value);
			} else {
				value += input[pos++];
			}
		}
		if (AtEnd()) {
			Fail("unterminated attribute value");
		}
		pos++; // closing quote
		return value;
	}

	unique_ptr<AwsXmlNode> ParseElement(idx_t depth) {
		if (depth > MAX_XML_DEPTH) {
			Fail("document nests deeper than the supported limit");
		}
		// pos is on '<'
		pos++;
		auto node = make_uniq<AwsXmlNode>();
		// The QUALIFIED name is what the closing tag must repeat (XML well-formedness is
		// prefix-sensitive: <a:x></b:x> is malformed even when both prefixes bind the same
		// namespace); the node keeps the local name, like botocore's parser matches on.
		auto qualified_name = ReadName();
		node->name = StripPrefix(qualified_name);

		// Attributes
		while (true) {
			SkipWhitespace();
			if (AtEnd()) {
				Fail("unterminated start tag");
			}
			if (Peek() == '>' || LookingAt("/>")) {
				break;
			}
			auto attr_name = ReadName();
			SkipWhitespace();
			if (Peek() != '=') {
				Fail("expected '=' after attribute name");
			}
			pos++;
			SkipWhitespace();
			node->attributes.emplace_back(std::move(attr_name), ReadAttributeValue());
		}
		if (LookingAt("/>")) {
			pos += 2;
			return node;
		}
		pos++; // '>'

		// Content
		while (true) {
			if (AtEnd()) {
				Fail("unterminated element <" + node->name + ">");
			}
			if (LookingAt("</")) {
				pos += 2;
				auto closing = ReadName();
				if (closing != qualified_name) {
					Fail("mismatched closing tag </" + closing + "> for <" + qualified_name + ">");
				}
				SkipWhitespace();
				if (Peek() != '>') {
					Fail("malformed closing tag");
				}
				pos++;
				return node;
			}
			if (LookingAt("<![CDATA[")) {
				auto end = input.find("]]>", pos);
				if (end == string::npos) {
					Fail("unterminated CDATA section");
				}
				node->text += input.substr(pos + 9, end - pos - 9);
				pos = end + 3;
				continue;
			}
			if (SkipMisc()) {
				continue;
			}
			if (Peek() == '<') {
				node->children.push_back(ParseElement(depth + 1));
				continue;
			}
			if (Peek() == '&') {
				DecodeEntity(node->text);
				continue;
			}
			node->text += input[pos++];
		}
	}

	unique_ptr<AwsXmlNode> ParseDocument() {
		SkipWhitespace();
		while (!AtEnd() && SkipMisc()) {
			SkipWhitespace();
		}
		if (AtEnd() || Peek() != '<') {
			Fail("expected a root element");
		}
		auto root = ParseElement(0);
		SkipWhitespace();
		while (!AtEnd() && SkipMisc()) {
			SkipWhitespace();
		}
		if (!AtEnd()) {
			Fail("content after the root element");
		}
		return root;
	}
};

} // namespace

const AwsXmlNode *AwsXmlNode::Child(const string &child_name) const {
	for (auto &child : children) {
		if (child->name == child_name) {
			return child.get();
		}
	}
	return nullptr;
}

vector<const AwsXmlNode *> AwsXmlNode::Children(const string &child_name) const {
	vector<const AwsXmlNode *> result;
	for (auto &child : children) {
		if (child->name == child_name) {
			result.push_back(child.get());
		}
	}
	return result;
}

string AwsXmlNode::ChildText(const string &child_name) const {
	auto child = Child(child_name);
	return child ? child->text : string();
}

unique_ptr<AwsXmlNode> ParseAwsXml(const string &input) {
	XmlParser parser(input);
	return parser.ParseDocument();
}

string AwsXmlEscape(const string &text) {
	string result;
	result.reserve(text.size());
	for (char c : text) {
		switch (c) {
		case '<':
			result += "&lt;";
			break;
		case '>':
			result += "&gt;";
			break;
		case '&':
			result += "&amp;";
			break;
		case '"':
			result += "&quot;";
			break;
		case '\'':
			result += "&apos;";
			break;
		default:
			result += c;
		}
	}
	return result;
}

void AwsXmlWriter::CloseStartTag() {
	if (start_tag_open) {
		buffer += '>';
		start_tag_open = false;
	}
}

void AwsXmlWriter::Open(const string &name, const vector<pair<string, string>> &attrs) {
	CloseStartTag();
	buffer += '<';
	buffer += name;
	for (auto &attr : attrs) {
		buffer += ' ';
		buffer += attr.first;
		buffer += "=\"";
		buffer += AwsXmlEscape(attr.second);
		buffer += '"';
	}
	start_tag_open = true;
	open_elements.push_back(name);
}

void AwsXmlWriter::Text(const string &text) {
	if (text.empty()) {
		// An empty element stays self-closing, matching ElementTree (and so botocore)
		// byte-for-byte: <X />, not <X></X>.
		return;
	}
	CloseStartTag();
	buffer += AwsXmlEscape(text);
}

void AwsXmlWriter::Close() {
	if (open_elements.empty()) {
		throw InternalException("AwsXmlWriter::Close without a matching Open");
	}
	if (start_tag_open) {
		// No content was written: the SubElement-style self-closing form, space included.
		buffer += " />";
		start_tag_open = false;
	} else {
		buffer += "</";
		buffer += open_elements.back();
		buffer += '>';
	}
	open_elements.pop_back();
}

const string &AwsXmlWriter::Finish() {
	if (!open_elements.empty()) {
		throw InternalException("AwsXmlWriter::Finish with <%s> still open", open_elements.back());
	}
	return buffer;
}

} // namespace duckdb
