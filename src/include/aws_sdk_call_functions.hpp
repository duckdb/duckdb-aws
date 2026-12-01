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

//! Registers aws_sdk_serialization_fixtures(), the offline serializer-parity test support
//! function (defined in aws_sdk_reference.cpp).
void RegisterAwsSdkSerializationFixtures(ExtensionLoader &loader);

} // namespace duckdb
