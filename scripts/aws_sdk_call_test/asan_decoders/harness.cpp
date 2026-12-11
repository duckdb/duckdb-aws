// ASAN harness for the three response decoders (JSON, XML, CBOR), the sibling of
// asan_eventstream/harness.cpp. stdin: "decoder<TAB>name<TAB>base64" per line; each input
// is copied into an exactly-sized heap buffer so any read past it hits a redzone. A decoder
// may ACCEPT or REJECT (throw) - both are fine; what ASAN hunts is the third outcome.
#include "aws_json.hpp"
#include "aws_sdk_cbor.hpp"
#include "aws_xml.hpp"

#include "duckdb/common/types/blob.hpp"

#include <iostream>
#include <string>

using namespace duckdb;

int main() {
	std::string line;
	long ok = 0, rejected = 0;
	while (std::getline(std::cin, line)) {
		auto tab1 = line.find('\t');
		auto tab2 = line.find('\t', tab1 + 1);
		auto decoder = line.substr(0, tab1);
		auto bytes = Blob::FromBase64(string_t(line.substr(tab2 + 1)));
		auto *exact = new std::string(bytes.data(), bytes.size());
		exact->shrink_to_fit();
		try {
			if (decoder == "cbor") {
				auto value = AwsCborToJson(*exact);
				(void)value;
			} else if (decoder == "xml") {
				auto root = ParseAwsXml(*exact);
				(void)root;
			} else if (decoder == "json") {
				aws_json::JsonValue value(*exact);
				if (!value.WasParseSuccessful()) {
					throw std::runtime_error("json parse failed");
				}
			} else {
				std::cerr << "unknown decoder '" << decoder << "'" << std::endl;
				return 2;
			}
			ok++;
		} catch (std::exception &) {
			rejected++;
		}
		delete exact;
	}
	std::cout << "decoded " << ok << ", rejected " << rejected << std::endl;
	return 0;
}

// Pulled in by aws_sdk_cbor.cpp's ENCODE half (same TU), never called by this harness.
#include "aws_sdk_models.hpp"
const duckdb::AwsShape &duckdb::AwsServiceModel::RequireShape(const std::string &) const {
	std::abort();
}
