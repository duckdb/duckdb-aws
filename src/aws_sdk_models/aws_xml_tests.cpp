//! aws_xml_tests(): unit tests for the minimal XML reader/writer (aws_xml.hpp) behind the
//! interpreter's 'query' and 'rest-xml' protocols. Pure and offline - no model, no network.

#include "aws_sdk_call_functions.hpp"
#include "aws_sdk_wire.hpp"
#include "aws_xml.hpp"

#include "duckdb.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/function/table_function_input.hpp"
#include "utils/utils.hpp"

#include <functional>

namespace duckdb {

namespace {

struct XmlTestRow {
	string test;
	bool pass;
	string detail;
};

struct XmlTestsState : public GlobalTableFunctionState {
	vector<XmlTestRow> rows;
	idx_t cursor = 0;
	bool ran = false;
};

unique_ptr<FunctionData> XmlTestsBind(ClientContext &, TableFunctionBindInput &, vector<LogicalType> &return_types,
                                      vector<Identifier> &names) {
	names.emplace_back("test");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("pass");
	return_types.emplace_back(LogicalType::BOOLEAN);
	names.emplace_back("detail");
	return_types.emplace_back(LogicalType::VARCHAR);
	return nullptr;
}

unique_ptr<GlobalTableFunctionState> XmlTestsInit(ClientContext &, TableFunctionInitInput &) {
	return make_uniq<XmlTestsState>();
}

void RunCase(XmlTestsState &state, const string &name, const std::function<string()> &body) {
	XmlTestRow row;
	row.test = name;
	try {
		row.detail = body();
		row.pass = row.detail.empty();
	} catch (std::exception &ex) {
		row.pass = false;
		row.detail = string("exception: ") + ex.what();
	}
	state.rows.push_back(std::move(row));
}

string ExpectParseError(const string &input, const string &must_contain) {
	try {
		ParseAwsXml(input);
	} catch (std::exception &ex) {
		if (StringUtil::Contains(ex.what(), must_contain)) {
			return string();
		}
		return StringUtil::Format("error does not mention '%s': %s", must_contain, ex.what());
	}
	return StringUtil::Format("expected an error mentioning '%s', got none", must_contain);
}

string Expect(bool condition, const string &what) {
	return condition ? string() : what;
}

void RunXmlTests(XmlTestsState &state) {
	RunCase(state, "elements, text and document order", [] {
		auto root = ParseAwsXml("<Tagging><TagSet><Tag><Key>a</Key><Value>1</Value></Tag>"
		                        "<Tag><Key>b</Key><Value>2</Value></Tag></TagSet></Tagging>");
		if (root->name != "Tagging") {
			return "root " + root->name;
		}
		auto tags = root->Child("TagSet")->Children("Tag");
		if (tags.size() != 2) {
			return StringUtil::Format("%llu tags", tags.size());
		}
		return Expect(tags[0]->ChildText("Key") == "a" && tags[1]->ChildText("Value") == "2", "tag contents off");
	});
	RunCase(state, "declaration, comments and whitespace are skipped", [] {
		auto root = ParseAwsXml("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
		                        "<!-- a comment --> <Error>\n  <Code>NoSuchBucket</Code>\n"
		                        "<!-- inner --></Error>\n<!-- trailing -->");
		return Expect(root->ChildText("Code") == "NoSuchBucket", "got '" + root->ChildText("Code") + "'");
	});
	RunCase(state, "self-closing elements and attributes", [] {
		auto root = ParseAwsXml("<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
		                        "<IsTruncated>false</IsTruncated><Marker/></ListBucketResult>");
		if (root->attributes.size() != 1 || root->attributes[0].first != "xmlns" ||
		    root->attributes[0].second != "http://s3.amazonaws.com/doc/2006-03-01/") {
			return string("attributes off");
		}
		auto marker = root->Child("Marker");
		return Expect(marker && marker->text.empty() && marker->children.empty(), "Marker should be empty");
	});
	RunCase(state, "namespace prefixes are stripped from element names", [] {
		auto root = ParseAwsXml("<ns:ErrorResponse xmlns:ns=\"urn:x\"><ns:Error><ns:Code>Boom</ns:Code>"
		                        "</ns:Error></ns:ErrorResponse>");
		if (root->name != "ErrorResponse") {
			return "root " + root->name;
		}
		return Expect(root->Child("Error") && root->Child("Error")->ChildText("Code") == "Boom", "lookup failed");
	});
	RunCase(state, "entities and numeric character references decode", [] {
		auto root = ParseAwsXml("<V a=\"x&quot;y\">&lt;&amp;&gt;&apos;&#65;&#x42;</V>");
		if (root->attributes[0].second != "x\"y") {
			return "attribute '" + root->attributes[0].second + "'";
		}
		return Expect(root->text == "<&>'AB", "text '" + root->text + "'");
	});
	RunCase(state, "CDATA is literal text", [] {
		auto root = ParseAwsXml("<Message><![CDATA[a <b> & c]]> tail</Message>");
		return Expect(root->text == "a <b> & c tail", "text '" + root->text + "'");
	});
	RunCase(state, "multi-byte character references produce UTF-8", [] {
		auto root = ParseAwsXml("<V>&#233;&#x20AC;</V>");
		return Expect(root->text == "\xC3\xA9\xE2\x82\xAC", "text bytes off");
	});
	RunCase(state, "a DOCTYPE is rejected",
	        [] { return ExpectParseError("<!DOCTYPE foo [<!ENTITY x \"y\">]><r>&x;</r>", "DOCTYPE"); });
	RunCase(state, "mismatched closing tag is an error",
	        [] { return ExpectParseError("<a><b></a></b>", "mismatched closing tag"); });
	RunCase(state, "unterminated element is an error", [] { return ExpectParseError("<a><b></b>", "unterminated"); });
	RunCase(state, "content after the root element is an error",
	        [] { return ExpectParseError("<a/><b/>", "after the root"); });
	RunCase(state, "unknown entity is an error (no DTD expansion)",
	        [] { return ExpectParseError("<a>&bogus;</a>", "unknown entity"); });
	RunCase(state, "a nesting bomb hits the depth cap", [] {
		string bomb;
		for (int i = 0; i < 200; i++) {
			bomb += "<a>";
		}
		for (int i = 0; i < 200; i++) {
			bomb += "</a>";
		}
		return ExpectParseError(bomb, "nests deeper");
	});
	RunCase(state, "writer escapes text and attributes and balances tags", [] {
		AwsXmlWriter writer;
		writer.Open("Tagging", {{"xmlns", "http://s3.amazonaws.com/doc/2006-03-01/"}});
		writer.Open("TagSet");
		writer.Open("Tag");
		writer.Open("Key");
		writer.Text("a<b>&\"c'");
		writer.Close();
		writer.Close();
		writer.Close();
		writer.Close();
		auto expected = "<Tagging xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><TagSet><Tag>"
		                "<Key>a&lt;b&gt;&amp;&quot;c&apos;</Key></Tag></TagSet></Tagging>";
		return Expect(writer.Finish() == expected, "got " + writer.Finish());
	});
	RunCase(state, "writer renders empty elements self-closing, like ElementTree", [] {
		AwsXmlWriter writer;
		writer.Open("TargetObjectKeyFormat");
		writer.Open("SimplePrefix");
		writer.Close();
		writer.Open("Empty");
		writer.Text("");
		writer.Close();
		writer.Close();
		auto expected = "<TargetObjectKeyFormat><SimplePrefix /><Empty /></TargetObjectKeyFormat>";
		return Expect(writer.Finish() == expected, "got " + writer.Finish());
	});
	RunCase(state, "CRC-64/NVMe matches the published check value", [] {
		// The CRC catalogue's check input; the SDK sends base64(big-endian crc) in
		// x-amz-checksum-crc64nvme, so the test pins that exact encoding.
		auto b64 = AwsCrc64NvmeBase64("123456789");
		return Expect(b64 == "rosUhgp5mIg=", "got " + b64);
	});
	RunCase(state, "writer output round-trips through the reader", [] {
		AwsXmlWriter writer;
		writer.Open("Delete");
		writer.Open("Object");
		writer.Open("Key");
		writer.Text("päth/to/<obj>&stuff");
		writer.Close();
		writer.Close();
		writer.Open("Quiet");
		writer.Text("true");
		writer.Close();
		writer.Close();
		auto root = ParseAwsXml(writer.Finish());
		return Expect(root->Child("Object")->ChildText("Key") == "päth/to/<obj>&stuff" &&
		                  root->ChildText("Quiet") == "true",
		              "round-trip mismatch");
	});
}

void XmlTestsExec(ClientContext &, TableFunctionInput &data_p, DataChunk &output) {
	auto &state = data_p.global_state->Cast<XmlTestsState>();
	if (!state.ran) {
		RunXmlTests(state);
		state.ran = true;
	}
	idx_t remaining = state.rows.size() - state.cursor;
	idx_t to_emit = MinValue<idx_t>(remaining, STANDARD_VECTOR_SIZE);
	for (idx_t i = 0; i < to_emit; i++) {
		auto &row = state.rows[state.cursor + i];
		output.data[0].Append(Value(row.test));
		output.data[1].Append(Value::BOOLEAN(row.pass));
		output.data[2].Append(row.detail.empty() ? Value(LogicalType::VARCHAR) : Value(row.detail));
	}
	output.CheckCardinality(to_emit);
	state.cursor += to_emit;
}

} // namespace

void RegisterAwsXmlTests(ExtensionLoader &loader) {
	TableFunction fn("aws_xml_tests", {}, XmlTestsExec, XmlTestsBind, XmlTestsInit);
	loader.RegisterFunction(
	    Documented(std::move(fn),
	               "Test support for aws_sdk_call's XML protocols: runs the unit tests of the built-in minimal "
	               "XML reader/writer (src/aws_xml.cpp) and reports one row per case.",
	               "FROM aws_xml_tests()", "aws_sdk-test"));
}

} // namespace duckdb
