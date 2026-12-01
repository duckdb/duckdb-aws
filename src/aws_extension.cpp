#include "arn_storage.hpp"
#include "aws_default_secret_storage.hpp"
#include "aws_secret.hpp"
#include "aws_extension.hpp"
#include "aws_http_client.hpp"
#include "cloudformation_functions.hpp"
#include "s3_functions.hpp"
#include "s3_resource.hpp"
#include "rds/rds_utils.hpp"
#include "cloudformation_stack_resource.hpp"
#include "redshift/redshift_utils.hpp"
#include "aws_sdk_call_functions.hpp"
#include "s3_metadata_functions.hpp"
#include "s3tables_functions.hpp"
#include "s3tables_resource.hpp"
#include "system_tables_functions.hpp"
#include "system_tables_resource.hpp"
#include "create_aws_legacy_function_stubs.hpp"

#include "duckdb/main/extension/extension_loader.hpp"
#include <duckdb/parser/parsed_data/create_scalar_function_info.hpp>
#include <aws/core/Aws.h>
#include <mutex>
#include <aws/core/auth/AWSCredentialsProviderChain.h>
#include <aws/core/client/ClientConfiguration.h>

namespace duckdb {

//! LOAD can run for several databases of one process at the same time (duckdb/duckdb#28518). The SDK's initialization
//! is process state and is not thread safe, so it happens exactly once per process; the extension never shuts it down.
static void InitAwsSdkOnce() {
	static std::once_flag initialized;
	std::call_once(initialized, [] {
		Aws::SDKOptions options;
		Aws::InitAPI(options);
	});
}

static void LoadInternal(ExtensionLoader &loader) {
	InitAwsSdkOnce();

	// Opt-in on native, where the default keeps the AWS SDK's own HTTP client; defaults to true
	// under wasm, where the bridge is the only path and the setting is otherwise ignored.
	// Registered as GLOBAL: the client factory reads this off the DatabaseInstance, which never
	// sees a session-scoped value, so the default SESSION scope would make a plain SET silently
	// do nothing.
	DBConfig::GetConfig(loader.GetDatabaseInstance())
	    .AddExtensionOption("aws_network_calls_via_duckdb",
	                        "Route all AWS SDK network calls through DuckDB's HTTP layer (httpfs transport) "
	                        "instead of the AWS SDK's own HTTP client. On native it avoids statically linking "
	                        "libcurl and patching its CA-certificate path; defaults to false. Always on under "
	                        "WebAssembly, where it defaults to true.",
	                        LogicalType::BOOLEAN, Value::BOOLEAN(AWS_NETWORK_VIA_DUCKDB_DEFAULT), nullptr,
	                        SetScope::GLOBAL);

	// Must run before any AWS client is constructed. The factory reads the setting per
	// client, so the toggle stays live.
	RegisterDuckDBAwsHttpClientFactory(loader.GetDatabaseInstance());

	CreateAwsSecretFunctions::InitializeCurlCertificates(loader.GetDatabaseInstance());
	CreateAwsLegacyFunctionStubs::Register(loader);
	CreateAwsSecretFunctions::Register(loader);
	AwsDefaultSecretStorage::Register(loader);

	// `TYPE redshift_postgres`: this extension's Redshift-over-Postgres attach, by cluster id or ARN.
	Redshift::RegisterStorageExtension(loader);

	// `TYPE rds`: by instance id or ARN; also where RDS ARNs are dispatched to.
	Rds::RegisterStorageExtension(loader);

	// `ATTACH 'arn:aws:...'` dispatches to the type serving the ARN's service; `TYPE redshift` is the redshift
	// extension from aws.amazon.com, loaded on first use.
	ArnStorage::RegisterStorageExtension(loader);

	CloudFormationFunctions::Register(loader);
	S3Functions::Register(loader);
	// The aws.s3.bucket external-resource type, built on those functions.
	S3Resource::Register(loader);
	CloudFormationStackResource::Register(loader);

	// Listing + lifecycle over the S3 Tables control plane.
	S3TablesFunctions::Register(loader);
	// The aws.s3tables.bucket external-resource type, built on those functions.
	S3TablesResource::Register(loader);

	// The AWS system tables: Iceberg tables AWS services write into the account's aws-* table buckets,
	// and the S3 Metadata configuration that produces the aws-s3 ones.
	S3MetadataFunctions::Register(loader);
	SystemTablesFunctions::Register(loader);
	SystemTablesResource::Register(loader);

	// aws_sdk_call: the model-driven interpreter for json/rest-json AWS calls.
	// GLOBAL scope for the same reason as aws_network_calls_via_duckdb: table functions resolve
	// settings through contexts the recipe framework may not share a session with.
	DBConfig::GetConfig(loader.GetDatabaseInstance())
	    .AddExtensionOption("aws_sdk_models_path",
	                        "Path to a botocore-style 'data' directory with AWS service models "
	                        "(<service>/<api-version>/service-2.json). Services found there become callable "
	                        "through aws_sdk_call in addition to the built-in ones; a directory that contains "
	                        "a built-in service overrides its baked model - including for the typed functions "
	                        "when aws_use_model_interpreter is on, which logs a warning.",
	                        LogicalType::VARCHAR, Value(), nullptr, SetScope::GLOBAL);
	// Routes the typed s3tables_* functions and the Redshift Serverless lookups through the
	// model-driven interpreter (AwsSdkCall) instead of the aws-sdk-cpp clients. Default off:
	// the SDK path stays the default until the interpreter has carried these calls for a
	// while; docs/aws_sdk_call_replacements.md maps every SDK call to its replacement.
	DBConfig::GetConfig(loader.GetDatabaseInstance())
	    .AddExtensionOption("aws_use_model_interpreter",
	                        "Make the typed AWS functions (s3tables_*, the Redshift Serverless lookups) perform "
	                        "their service calls through the model-driven interpreter behind aws_sdk_call "
	                        "instead of the AWS SDK's generated clients. The requests are identical "
	                        "(aws_sdk_serialization_fixtures proves it); default false while the SDK remains "
	                        "the primary path. The typed functions then resolve their service model like "
	                        "aws_sdk_call: an aws_sdk_models_path containing the service overrides the baked "
	                        "model, with a logged warning.",
	                        LogicalType::BOOLEAN, Value::BOOLEAN(false), nullptr, SetScope::GLOBAL);
	AwsSdkCallFunctions::Register(loader);
	RegisterAwsSdkSerializationFixtures(loader);
	RegisterAwsXmlTests(loader);
}

void AwsExtension::Load(ExtensionLoader &loader) {
	LoadInternal(loader);
}
std::string AwsExtension::Name() {
	return "aws";
}

} // namespace duckdb

extern "C" {

DUCKDB_CPP_EXTENSION_ENTRY(aws, loader) {
	duckdb::LoadInternal(loader);
}
}
