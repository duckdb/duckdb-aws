#include "rds/rds_utils.hpp"

#include "aws_sdk_call.hpp"
#include "utils/utils.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

#include <aws/core/auth/AWSAuthSigner.h>
#include <aws/core/http/URI.h>
#include <aws/core/http/standard/StandardHttpRequest.h>

namespace duckdb {

bool RdsEngineIsPostgres(const string &engine) {
	auto lower = StringUtil::Lower(engine);
	return lower == "postgres" || lower == "aurora-postgresql";
}

RdsInstanceInfo Rds::DescribeDBInstance(ClientContext &context,
                                        const std::shared_ptr<Aws::Auth::AWSCredentialsProvider> &provider,
                                        const string &instance_id, const string &region) {
	// DescribeDBInstances through the model-driven interpreter (docs/aws_sdk_call_replacements.md).
	auto op = AwsSdkCall::Resolve(context, "rds describe-db-instances");
	WarnOnUserModelOverride(context, *op.model);
	AwsCallOptions options;
	auto inputs = Value::STRUCT({{"DBInstanceIdentifier", Value(instance_id)}});
	auto call = AwsSdkCall::Execute(DatabaseInstance::GetDatabase(context), op, inputs, options, provider, region);
	if (!call.status.ok) {
		throw InvalidConfigurationException("DescribeDBInstances failed for RDS instance '%s' in region '%s': %s",
		                                    instance_id, region, call.status.error_message);
	}

	// The identifier is unique within an account+region, so a successful lookup by identifier
	// returns exactly one instance.
	auto instances = StructFieldByName(call.output, "DBInstances");
	if (instances.IsNull() || ListValue::GetChildren(instances).empty()) {
		throw InvalidConfigurationException("No RDS instance named '%s' found in region '%s'", instance_id, region);
	}
	auto &instance = ListValue::GetChildren(instances).front();

	RdsInstanceInfo info;
	auto endpoint = StructFieldByName(instance, "Endpoint");
	info.endpoint_address = StructFieldString(endpoint, "Address");
	auto port = StructFieldByName(endpoint, "Port");
	info.endpoint_port = port.IsNull() ? 0 : port.DefaultCastAs(LogicalType::INTEGER).GetValue<int32_t>();
	info.engine = StructFieldString(instance, "Engine");
	info.engine_version = StructFieldString(instance, "EngineVersion");
	info.db_name = StructFieldString(instance, "DBName");
	info.master_username = StructFieldString(instance, "MasterUsername");
	info.status = StructFieldString(instance, "DBInstanceStatus");
	auto iam_auth = StructFieldByName(instance, "IAMDatabaseAuthenticationEnabled");
	info.iam_auth_enabled = !iam_auth.IsNull() && BooleanValue::Get(iam_auth.DefaultCastAs(LogicalType::BOOLEAN));

	// An instance only has an endpoint once it is available; a stopped/creating instance describes
	// fine but cannot be connected to. Report the status rather than letting the connect fail
	// against an empty host.
	if (info.endpoint_address.empty()) {
		throw InvalidConfigurationException("RDS instance '%s' has no endpoint to connect to (instance status: '%s')",
		                                    instance_id, info.status);
	}
	return info;
}

string Rds::GenerateAuthToken(const std::shared_ptr<Aws::Auth::AWSCredentialsProvider> &provider, const string &host,
                              int32_t port, const string &region, const string &db_user) {
	// Not an API call: a SigV4 presigned URL over the 'rds-db' signing name, exactly what the
	// SDK's RDSClient::GeneratePresignedUrl produced (a signer presign over a hand-built
	// GET /?Action=connect&DBUser=...), so no RDS service client is needed.
	uint64_t expiration_seconds = 900; // 15 min, this value is fixed, also used on consumer side
	string host_and_port = host + ":" + std::to_string(port);
	string host_and_port_with_prefix = "http://" + host_and_port;
	string host_and_port_with_suffix = host_and_port + "/";
	Aws::Http::URI uri(host_and_port_with_prefix.c_str());
	uri.AddQueryStringParameter("Action", "connect");
	uri.AddQueryStringParameter("DBUser", db_user.c_str());

	Aws::Http::Standard::StandardHttpRequest request(uri, Aws::Http::HttpMethod::HTTP_GET);
	Aws::Client::AWSAuthV4Signer signer(provider, "rds-db", region.c_str());
	if (!signer.PresignRequest(request, region.c_str(), "rds-db", static_cast<long long>(expiration_seconds))) {
		throw InvalidConfigurationException("Failed to presign the RDS connect token for '%s' (are the credentials "
		                                    "resolvable?)",
		                                    host_and_port);
	}

	auto token = request.GetUri().GetURIString(true);
	Aws::Utils::StringUtils::Replace(token, host_and_port_with_prefix.c_str(), host_and_port_with_suffix.c_str());
	return string(token.c_str());
}

int32_t Rds::ParsePort(const std::string &port_str) {
	try {
		return std::stoi(port_str);
	} catch (const std::exception &) {
		throw InvalidInputException("'PORT' must be an integer, got '%s'", port_str);
	}
}

} // namespace duckdb
