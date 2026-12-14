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
#include "aws_sdk_models_seams.hpp"

#include "duckdb/common/file_system.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include <duckdb/parser/parsed_data/create_scalar_function_info.hpp>
#include <chrono>
#include <cstdio>
#include <cstdlib>

namespace duckdb {

namespace {

//! DUCKDB_AWS_INIT_PROFILE=1 prints one "aws-init-profile: <stage> <ms>" line per LoadInternal
//! stage to stderr (scripts/init_profile/README.md). A plain stderr print, not the logger: the
//! profile must work in any host (CLI, unittest, a bare dlopen harness) before logging is set up.
struct InitProfiler {
	explicit InitProfiler(const char *total_label)
	    : enabled(std::getenv("DUCKDB_AWS_INIT_PROFILE") != nullptr), label(total_label),
	      start(std::chrono::steady_clock::now()), last(start) {
	}
	void Stage(const char *name) {
		if (!enabled) {
			return;
		}
		auto now = std::chrono::steady_clock::now();
		std::fprintf(stderr, "aws-init-profile: %-32s %8.3f ms\n", name,
		             std::chrono::duration<double, std::milli>(now - last).count());
		last = now;
	}
	~InitProfiler() {
		if (!enabled) {
			return;
		}
		auto now = std::chrono::steady_clock::now();
		std::fprintf(stderr, "aws-init-profile: %-32s %8.3f ms\n", label,
		             std::chrono::duration<double, std::milli>(now - start).count());
	}
	bool enabled;
	const char *label;
	std::chrono::steady_clock::time_point start;
	std::chrono::steady_clock::time_point last;
};

} // namespace

//! SET-time validation of aws_sdk_models_source: the three accepted forms are 'baked', the
//! reserved 'cli' (refused as not implemented) and an existing botocore-layout folder. A
//! relative folder is resolved to an absolute path here, so the value - which is also the
//! model cache key - does not depend on the working directory at lookup time.
static void SetAwsSdkModelsSource(ClientContext &context, SetScope, Value &parameter) {
	if (parameter.IsNull()) {
		CheckAwsModelsSourceSpelling(string(), "aws_sdk_models_source");
	}
	auto value = StringValue::Get(parameter.DefaultCastAs(LogicalType::VARCHAR));
	auto &fs = FileSystem::GetFileSystem(context);
	parameter = Value(NormalizeAwsModelsSource(fs, value, "aws_sdk_models_source"));
}

//! aws_sdk_initialized(): test support for the lazy SDK init (docs/init_cost.md).
static void AwsSdkInitializedFunction(DataChunk &, ExpressionState &, Vector &result) {
	result.SetVectorType(VectorType::CONSTANT_VECTOR);
	ConstantVector::GetData<bool>(result)[0] = IsAwsSdkInitialized();
}

static void LoadInternal(ExtensionLoader &loader) {
	InitProfiler profile("TOTAL LoadInternal");
	// Aws::InitAPI is NOT called here: it is deferred to the first code path that needs the
	// SDK (EnsureAwsSdkInitialized in aws_client.hpp), which keeps LOAD at a few ms. Nothing
	// below may construct SDK clients, providers or configurations.
	profile.Stage("sdk init (deferred, no-op)");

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
	profile.Stage("http factory + network fns");
	CreateAwsLegacyFunctionStubs::Register(loader);
	CreateAwsSecretFunctions::Register(loader);
	AwsDefaultSecretStorage::Register(loader);
	profile.Stage("secret functions + storage");

	// `TYPE redshift_postgres`: this extension's Redshift-over-Postgres attach, by cluster id or ARN.
	Redshift::RegisterStorageExtension(loader);

	// `TYPE rds`: by instance id or ARN; also where RDS ARNs are dispatched to.
	Rds::RegisterStorageExtension(loader);

	// `ATTACH 'arn:aws:...'` dispatches to the type serving the ARN's service; `TYPE redshift` is the redshift
	// extension from aws.amazon.com, loaded on first use.
	ArnStorage::RegisterStorageExtension(loader);
	profile.Stage("storage extensions");

	CloudFormationFunctions::Register(loader);
	S3Functions::Register(loader);
	// The aws.s3.bucket external-resource type, built on those functions.
	S3Resource::Register(loader);
	CloudFormationStackResource::Register(loader);
	profile.Stage("cf + s3 functions/resources");

	// Listing + lifecycle over the S3 Tables control plane.
	S3TablesFunctions::Register(loader);
	// The aws.s3tables.bucket external-resource type, built on those functions.
	S3TablesResource::Register(loader);

	// The AWS system tables: Iceberg tables AWS services write into the account's aws-* table buckets,
	// and the S3 Metadata configuration that produces the aws-s3 ones.
	S3MetadataFunctions::Register(loader);
	SystemTablesFunctions::Register(loader);
	SystemTablesResource::Register(loader);
	profile.Stage("s3tables + system tables");

	// aws_sdk_call: the model-driven interpreter for AWS API calls, and its companions.
	// GLOBAL scope for the same reason as aws_network_calls_via_duckdb: table functions resolve
	// settings through contexts the recipe framework may not share a session with.
	DBConfig::GetConfig(loader.GetDatabaseInstance())
	    .AddExtensionOption("aws_sdk_models_source",
	                        "Where aws_sdk_call reads AWS service models from: 'baked' (the default, the models "
	                        "compiled into the extension), a botocore-layout folder "
	                        "(<folder>/<service>/<api-version>/service-2.json) that then is the ONLY model "
	                        "source - a service absent from it is unknown even when a baked model exists - or "
	                        "'cli' (reserved, not implemented yet).",
	                        LogicalType::VARCHAR, Value("baked"), SetAwsSdkModelsSource, SetScope::GLOBAL);
	AwsSdkCallFunctions::Register(loader);
	ScalarFunction initialized_fn("aws_sdk_initialized", {}, LogicalType::BOOLEAN, AwsSdkInitializedFunction);
	initialized_fn.SetVolatile();
	loader.RegisterFunction(
	    Documented(std::move(initialized_fn),
	               "Test support: whether aws-sdk-cpp has been initialized in this process. LOAD defers "
	               "Aws::InitAPI to the first code path that needs the SDK (docs/init_cost.md); the "
	               "model-driven interpreter path must never trip it. Not part of the stable surface.",
	               "SELECT aws_sdk_initialized()", "aws_sdk-test"));
	profile.Stage("aws_sdk_call functions");
#ifdef DUCKDB_AWS_SDK_CALL_TEST_FUNCTIONS
	// The fixed test suites, compiled in only when the AWS_SDK_CALL_TEST_FUNCTIONS build
	// option is ON (test builds); release builds do not carry them.
	RegisterAwsSdkCallApiTests(loader);
	RegisterAwsXmlTests(loader);
	RegisterAwsSdkCustomizationTests(loader);
#endif
	profile.Stage("test functions");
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
