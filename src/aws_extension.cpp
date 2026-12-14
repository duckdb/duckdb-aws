#include "arn_storage.hpp"
#include "aws_default_secret_storage.hpp"
#include "aws_secret.hpp"
#include "aws_extension.hpp"
#include "aws_http_client.hpp"
#include "aws_sdk_call_functions.hpp"
#include "cloudformation_functions.hpp"
#include "s3_functions.hpp"
#include "s3_resource.hpp"
#include "rds/rds_utils.hpp"
#include "cloudformation_stack_resource.hpp"
#include "redshift/redshift_utils.hpp"
#include "s3_metadata_functions.hpp"
#include "s3tables_functions.hpp"
#include "s3tables_resource.hpp"
#include "system_tables_functions.hpp"
#include "system_tables_resource.hpp"
#include "create_aws_legacy_function_stubs.hpp"
#include "aws_sdk_models.hpp"

#include "duckdb/common/file_system.hpp"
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

//! SET-time validation of aws_sdk_models_source: the three accepted forms are 'baked',
//! 'cli' (the AWS CLI / botocore model search path) and an existing botocore-layout folder.
//! A relative folder is resolved to an absolute path here, so the value - which is also the
//! model cache key - does not depend on the working directory at lookup time; 'cli' resolves
//! its whole search path here for the same reason (relative AWS_DATA_PATH entries bind to
//! the cwd at SET), and a missing CLI fails the SET, not the first call.
static void SetAwsSdkModelsSource(ClientContext &context, SetScope, Value &parameter) {
	if (parameter.IsNull()) {
		CheckAwsModelsSourceSpelling(string(), "aws_sdk_models_source");
	}
	auto value = StringValue::Get(parameter.DefaultCastAs(LogicalType::VARCHAR));
	auto &fs = FileSystem::GetFileSystem(context);
	auto normalized = NormalizeAwsModelsSource(fs, value, "aws_sdk_models_source");
	if (normalized == "cli") {
		StoreAwsCliModelsSearchPath(context, ResolveAwsCliModelsSearchPath(fs, "aws_sdk_models_source"));
	}
	parameter = Value(std::move(normalized));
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

	// aws_sdk_call: the model-driven interpreter for AWS API calls, and its companions.
	// GLOBAL scope for the same reason as aws_network_calls_via_duckdb: table functions resolve
	// settings through contexts the recipe framework may not share a session with.
	DBConfig::GetConfig(loader.GetDatabaseInstance())
	    .AddExtensionOption("aws_sdk_models_source",
	                        "Where aws_sdk_call reads AWS service models from: 'baked' (the default, the models "
	                        "compiled into the extension), a botocore-layout folder "
	                        "(<folder>/<service>/<api-version>/service-2.json), or 'cli' (the AWS CLI / botocore "
	                        "search path: ~/.aws/models, the AWS_DATA_PATH folders, then the installed CLI's own "
	                        "data directory, first folder carrying a service wins; refused at SET when no "
	                        "installed CLI is found). Whatever is configured is the ONLY model source - a service "
	                        "absent from it is unknown even when a baked model exists.",
	                        LogicalType::VARCHAR, Value("baked"), SetAwsSdkModelsSource, SetScope::GLOBAL);
	AwsSdkCallFunctions::Register(loader);
#ifdef DUCKDB_AWS_SDK_CALL_TEST_FUNCTIONS
	// The fixed test suites, compiled in only when the AWS_SDK_CALL_TEST_FUNCTIONS build
	// option is ON (test builds); release builds do not carry them.
	RegisterAwsSdkCallApiTests(loader);
	RegisterAwsXmlTests(loader);
	RegisterAwsSdkCustomizationTests(loader);
#endif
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
