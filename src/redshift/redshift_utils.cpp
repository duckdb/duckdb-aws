#include "redshift/redshift_utils.hpp"

#include "aws_sdk_call.hpp"
#include "utils/utils.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

namespace duckdb {

namespace {

//! All provisioned-Redshift lookups go through the model-driven interpreter
//! (docs/aws_sdk_call_replacements.md); the context anchors model resolution, the AWS identity
//! stays the caller-resolved provider.
AwsCallResult RedshiftCall(ClientContext &context, const std::shared_ptr<Aws::Auth::AWSCredentialsProvider> &provider,
                           const string &region, const char *operation, const Value &inputs, bool paginate = true) {
	auto op = AwsSdkCall::Resolve(context, string("redshift ") + operation);
	WarnOnUserModelOverride(context, *op.model);
	AwsCallOptions options;
	options.paginate = paginate;
	return AwsSdkCall::Execute(DatabaseInstance::GetDatabase(context), op, inputs, options, provider, region);
}

RedshiftTargetInfo TargetFromCluster(const Value &cluster, const string &cluster_id, const string &region) {
	RedshiftTargetInfo info;
	info.credential_target = cluster_id;
	auto endpoint = StructFieldByName(cluster, "Endpoint");
	info.endpoint_address = StructFieldString(endpoint, "Address");
	auto port = StructFieldByName(endpoint, "Port");
	info.endpoint_port = port.IsNull() ? 0 : port.DefaultCastAs(LogicalType::INTEGER).GetValue<int32_t>();
	info.db_name = StructFieldString(cluster, "DBName");

	// A cluster only has an endpoint once it is available; a paused/resuming/creating cluster
	// describes fine but cannot be connected to. Report the status rather than letting the
	// Postgres connect fail against an empty host.
	if (info.endpoint_address.empty()) {
		auto cluster_status = StructFieldString(cluster, "ClusterStatus");
		throw InvalidConfigurationException(
		    "Redshift cluster '%s' has no endpoint to connect to (cluster status: '%s')", cluster_id, cluster_status);
	}
	return info;
}

} // namespace

RedshiftTargetInfo Redshift::DescribeCluster(ClientContext &context,
                                             const std::shared_ptr<Aws::Auth::AWSCredentialsProvider> &provider,
                                             const string &cluster_id, const string &region) {
	auto call = RedshiftCall(context, provider, region, "describe-clusters",
	                         Value::STRUCT({{"ClusterIdentifier", Value(cluster_id)}}));
	if (!call.status.ok) {
		throw InvalidConfigurationException("DescribeClusters failed for Redshift cluster '%s' in region '%s': %s",
		                                    cluster_id, region, call.status.error_message);
	}

	// The identifier is unique within an account+region, so a successful lookup by identifier
	// returns exactly one cluster.
	auto clusters = StructFieldByName(call.output, "Clusters");
	if (clusters.IsNull() || ListValue::GetChildren(clusters).empty()) {
		throw InvalidConfigurationException("No Redshift cluster named '%s' found in region '%s'", cluster_id, region);
	}
	return TargetFromCluster(ListValue::GetChildren(clusters).front(), cluster_id, region);
}

string Redshift::ClusterIdentifierFromNamespace(ClientContext &context,
                                                const std::shared_ptr<Aws::Auth::AWSCredentialsProvider> &provider,
                                                const string &account_id, const string &resource,
                                                const string &region) {
	// Unfiltered DescribeClusters, one page per call (manual Marker loop like S3BucketsFun):
	// return as soon as a page contains the namespace instead of materializing every page first.
	auto expected_suffix = ":" + account_id + ":" + resource;
	string marker;
	while (true) {
		child_list_t<Value> inputs;
		if (!marker.empty()) {
			inputs.emplace_back("Marker", Value(marker));
		}
		auto call = RedshiftCall(context, provider, region, "describe-clusters",
		                         inputs.empty() ? Value() : Value::STRUCT(std::move(inputs)), false);
		if (!call.status.ok) {
			throw InvalidConfigurationException(
			    "DescribeClusters failed while resolving Redshift namespace '%s' in account '%s' and region '%s': %s",
			    resource, account_id, region, call.status.error_message);
		}
		auto clusters = StructFieldByName(call.output, "Clusters");
		if (!clusters.IsNull()) {
			for (auto &cluster : ListValue::GetChildren(clusters)) {
				auto namespace_arn = StructFieldString(cluster, "ClusterNamespaceArn");
				if (StringUtil::EndsWith(namespace_arn, expected_suffix)) {
					return StructFieldString(cluster, "ClusterIdentifier");
				}
			}
		}
		auto next_marker = StructFieldString(call.output, "Marker");
		if (next_marker.empty()) {
			break;
		}
		if (next_marker == marker) {
			throw IOException("Redshift DescribeClusters returned a repeated pagination marker");
		}
		marker = next_marker;
	}
	throw InvalidConfigurationException("No Redshift cluster found for namespace '%s' in account '%s' and region '%s'",
	                                    resource, account_id, region);
}

RedshiftIamCredentials Redshift::GetClusterCredentials(
    ClientContext &context, const std::shared_ptr<Aws::Auth::AWSCredentialsProvider> &provider,
    const string &cluster_id, const string &db_name, const string &region, int duration_seconds) {
	child_list_t<Value> inputs;
	inputs.emplace_back("ClusterIdentifier", Value(cluster_id));
	if (!db_name.empty()) {
		inputs.emplace_back("DbName", Value(db_name));
	}
	if (duration_seconds > 0) {
		inputs.emplace_back("DurationSeconds", Value::INTEGER(duration_seconds));
	}
	auto call =
	    RedshiftCall(context, provider, region, "get-cluster-credentials-with-iam", Value::STRUCT(std::move(inputs)));
	if (!call.status.ok) {
		throw InvalidConfigurationException("GetClusterCredentialsWithIAM failed for Redshift cluster '%s': %s",
		                                    cluster_id, call.status.error_message);
	}

	RedshiftIamCredentials creds;
	creds.db_user = StructFieldString(call.output, "DbUser");
	creds.db_password = StructFieldString(call.output, "DbPassword");
	creds.expiration = StructFieldIsoTime(call.output, "Expiration");
	return creds;
}

} // namespace duckdb
