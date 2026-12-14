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
#include "duckdb/logging/logger.hpp"
#include "duckdb/logging/log_manager.hpp"
#include "duckdb/logging/log_type.hpp"
#include "duckdb/common/string_util.hpp"
#include <duckdb/parser/parsed_data/create_scalar_function_info.hpp>
#include <chrono>

namespace duckdb {

namespace {

//! Stage timer for LoadInternal, reporting through DuckDB's logger as log type "aws" at INFO
//! level: `CALL enable_logging(level = 'info')` before `LOAD aws` and the per-stage times land in
//! duckdb_logs as type "aws" (scripts/init_profile/measure_load.sh; the LOAD registers the type,
//! so it cannot be named in enable_logging before it). When logging is off - the default - the
//! only cost is the ShouldLog check in the constructor.
struct InitProfiler {
	static constexpr const char *LOG_TYPE = "aws";
	InitProfiler(DatabaseInstance &db, const char *total_label)
	    : logger(Logger::Get(db)), enabled(logger.ShouldLog(LOG_TYPE, LogLevel::LOG_INFO)), label(total_label),
	      start(std::chrono::steady_clock::now()), last(start) {
	}
	void Stage(const char *name) {
		if (!enabled) {
			return;
		}
		auto now = std::chrono::steady_clock::now();
		Write(name, now - last);
		last = now;
	}
	~InitProfiler() {
		if (!enabled) {
			return;
		}
		Write(label, std::chrono::steady_clock::now() - start);
	}
	void Write(const char *name, std::chrono::steady_clock::duration elapsed) {
		logger.WriteLog(LOG_TYPE, LogLevel::LOG_INFO,
		                StringUtil::Format("LoadInternal stage %s: %.3f ms", name,
		                                   std::chrono::duration<double, std::milli>(elapsed).count()));
	}
	Logger &logger;
	bool enabled;
	const char *label;
	std::chrono::steady_clock::time_point start;
	std::chrono::steady_clock::time_point last;
};

} // namespace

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

//! aws_sdk_initialized(): test support for the lazy SDK init (docs/init_cost.md).
static void AwsSdkInitializedFunction(DataChunk &, ExpressionState &, Vector &result) {
	result.SetVectorType(VectorType::CONSTANT_VECTOR);
	ConstantVector::GetData<bool>(result)[0] = IsAwsSdkInitialized();
}

static void LoadInternal(ExtensionLoader &loader) {
	// The "aws" log type: `CALL enable_logging('aws')` must know it before anything logs under it.
	loader.GetDatabaseInstance().GetLogManager().RegisterLogType(
	    make_uniq<LogType>(InitProfiler::LOG_TYPE, LogLevel::LOG_INFO));
	InitProfiler profile(loader.GetDatabaseInstance(), "TOTAL");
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
	                        "(<folder>/<service>/<api-version>/service-2.json), or 'cli' (the AWS CLI / botocore "
	                        "search path: ~/.aws/models, the AWS_DATA_PATH folders, then the installed CLI's own "
	                        "data directory, first folder carrying a service wins; refused at SET when no "
	                        "installed CLI is found). Whatever is configured is the ONLY model source - a service "
	                        "absent from it is unknown even when a baked model exists.",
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
