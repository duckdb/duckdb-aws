#pragma once

//===--------------------------------------------------------------------===//
// A minimal, dependency-free XML reader/writer for the aws_sdk_call interpreter's
// 'query' and 'rest-xml' protocols.
//
// Why hand-written rather than a vendored library: the only XML this has to read
// is what AWS services emit - machine-generated, UTF-8, no DTDs, no processing
// beyond elements/attributes/text - and the only XML it has to write is request
// bodies built from C2J models. aws-sdk-core's Aws::Utils::Xml (tinyxml2) would
// also do, but the point of the interpreter is to shrink the SDK surface the
// extension depends on, so the wire protocols deliberately avoid growing new
// dependencies on SDK utility classes. ~300 lines buys full independence.
//
// Reader scope (documented limits, all checked):
//  - elements, attributes, character data, CDATA sections, comments, the XML
//    declaration and processing instructions (skipped)
//  - entity references: the five predefined ones and numeric (&#n; / &#xn;)
//  - namespace prefixes are STRIPPED from element names ("ns:Tag" -> "Tag"),
//    matching how the C2J models name response elements; attributes keep their
//    raw names (so xmlns declarations remain visible)
//  - a DOCTYPE declaration is rejected (no DTD/entity expansion - that is an
//    attack surface, and AWS never sends one)
//  - mismatched/unclosed tags and trailing garbage are errors
//===--------------------------------------------------------------------===//

#include "duckdb/common/string.hpp"
#include "duckdb/common/unique_ptr.hpp"
#include "duckdb/common/vector.hpp"
#include "duckdb/common/pair.hpp"

namespace duckdb {

struct AwsXmlNode {
	//! Element name, namespace prefix stripped
	string name;
	//! Concatenated character data directly under this element (entities decoded, CDATA included)
	string text;
	//! Attributes in document order, names as written (prefixes kept)
	vector<pair<string, string>> attributes;
	//! Child elements in document order
	vector<unique_ptr<AwsXmlNode>> children;

	//! First child element with this name, nullptr when absent
	const AwsXmlNode *Child(const string &child_name) const;
	//! Every child element with this name, in document order
	vector<const AwsXmlNode *> Children(const string &child_name) const;
	//! Text of the first child with this name, "" when absent
	string ChildText(const string &child_name) const;
};

//! Parse a well-formed XML document and return its root element.
//! Throws InvalidInputException naming the byte offset on malformed input.
unique_ptr<AwsXmlNode> ParseAwsXml(const string &input);

//! Escape text for use as XML character data or an attribute value.
string AwsXmlEscape(const string &text);

//! A forward-only XML writer for request bodies: elements, attributes, text. An element
//! closed without content renders self-closing (<X />), byte-matching ElementTree's
//! serialization - which is what botocore's rest-xml bodies are made of.
class AwsXmlWriter {
public:
	//! Open <name>, optionally with attributes (values escaped here)
	void Open(const string &name, const vector<pair<string, string>> &attrs = {});
	//! Character data inside the current element (escaped here; "" writes nothing)
	void Text(const string &text);
	//! Close the most recently opened element
	void Close();
	//! The document so far; every Open must have been Closed
	const string &Finish();

private:
	void CloseStartTag();

	string buffer;
	vector<string> open_elements;
	//! The most recent Open's start tag has not been terminated with '>' yet
	bool start_tag_open = false;
};

} // namespace duckdb
