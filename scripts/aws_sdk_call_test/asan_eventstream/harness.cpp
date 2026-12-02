// ASAN harness: every crafted frame (base64 per line on stdin, "name<TAB>b64") is copied
// into an exactly-sized heap buffer, so any read past it hits ASAN's redzone.
#include "aws_sdk_eventstream.hpp"
#include "duckdb/common/types/blob.hpp"
#include <iostream>
#include <string>
using namespace duckdb;
int main() {
	std::string line;
	int ok = 0, rejected = 0;
	while (std::getline(std::cin, line)) {
		auto tab = line.find('\t');
		auto name = line.substr(0, tab);
		auto bytes = Blob::FromBase64(string_t(line.substr(tab + 1)));
		auto *exact = new std::string(bytes.data(), bytes.size());
		exact->shrink_to_fit();
		try {
			auto frames = DecodeAwsEventStream(*exact);
			ok++;
		} catch (std::exception &ex) {
			rejected++;
		}
		delete exact;
	}
	std::cout << "decoded " << ok << ", rejected " << rejected << std::endl;
}
// Pulled in by AwsEventStreamOutputMember (same TU), never called by this harness.
const duckdb::AwsShape &duckdb::AwsServiceModel::RequireShape(const std::string &) const {
	std::abort();
}
