#pragma once

namespace duckdb {
class ExtensionLoader;

//! aws_sdk_call(op, inputs :=, output_format :=, options :=): a model-driven interpreter for AWS
//! 'json' and 'rest-json' protocol calls, plus the aws_sdk_call_variant scalar form and the
//! aws_sdk_serialization_fixtures test support function.
class AwsSdkCallFunctions {
public:
	static void Register(ExtensionLoader &loader);
};

//! Registers aws_sdk_call_api_tests(), the unit tests of the AwsSdkCall C++ API (defined in
//! aws_sdk_reference.cpp; the serializer-parity fixtures that file held until round 4 went
//! with the SDK service clients they compared against).
void RegisterAwsSdkCallApiTests(ExtensionLoader &loader);

//! Registers aws_xml_tests(), the unit tests of the minimal XML reader/writer behind the
//! interpreter's 'query' and 'rest-xml' protocols (defined in aws_xml_tests.cpp).
void RegisterAwsXmlTests(ExtensionLoader &loader);

} // namespace duckdb
