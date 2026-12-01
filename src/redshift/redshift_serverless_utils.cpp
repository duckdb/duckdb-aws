#include "redshift/redshift_utils.hpp"

#include "arn.hpp"
#include "aws_client.hpp"
#include "aws_sdk_call.hpp"
#include "utils/utils.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/main/database.hpp"

namespace duckdb {

namespace {

//===--------------------------------------------------------------------===//
// The call path: the model-driven interpreter (AwsSdkCall)
//
// Every lookup here goes through the interpreter (same signed requests as the
// aws-sdk-cpp client used to send - proven by the round-4 serialization fixtures);
// docs/aws_sdk_call_replacements.md maps each call site.
//===--------------------------------------------------------------------===//

//! The fields the resolution below reads off a namespace / workgroup, path-independent.
struct NamespaceInfo {
	string name;
	string arn;
	string id;
	string db_name;
};

struct WorkgroupInfo {
	string name;
	string arn;
	string id;
	string namespace_name;
	string endpoint_address;
	int32_t endpoint_port = 0;
};

struct ServerlessCaller {
	DatabaseInstance &db;
	std::shared_ptr<Aws::Auth::AWSCredentialsProvider> provider;
	string region;
	shared_ptr<const AwsServiceModel> model;

	//! One interpreter call, pagination followed; each site composes its own error from the status.
	AwsCallResult TryCall(const char *operation, const Value &inputs) const {
		AwsSdkOp op;
		op.model = model;
		op.operation = &model->RequireOperation(operation);
		AwsCallOptions options;
		return AwsSdkCall::Execute(db, op, inputs, options, provider, region);
	}
};

ServerlessCaller MakeCaller(ClientContext &context, const std::shared_ptr<Aws::Auth::AWSCredentialsProvider> &provider,
                            const string &region) {
	ServerlessCaller caller {DatabaseInstance::GetDatabase(context), provider, region, nullptr};
	caller.model = AwsSdkCall::Resolve(context, "redshift-serverless list-workgroups").model;
	WarnOnUserModelOverride(context, *caller.model);
	return caller;
}

NamespaceInfo NamespaceFromValue(const Value &ns) {
	NamespaceInfo info;
	info.name = StructFieldString(ns, "namespaceName");
	info.arn = StructFieldString(ns, "namespaceArn");
	info.id = StructFieldString(ns, "namespaceId");
	info.db_name = StructFieldString(ns, "dbName");
	return info;
}

WorkgroupInfo WorkgroupFromValue(const Value &wg) {
	WorkgroupInfo info;
	info.name = StructFieldString(wg, "workgroupName");
	info.arn = StructFieldString(wg, "workgroupArn");
	info.id = StructFieldString(wg, "workgroupId");
	info.namespace_name = StructFieldString(wg, "namespaceName");
	auto endpoint = StructFieldByName(wg, "endpoint");
	info.endpoint_address = StructFieldString(endpoint, "address");
	auto port = StructFieldByName(endpoint, "port");
	info.endpoint_port = port.IsNull() ? 0 : port.DefaultCastAs(LogicalType::INTEGER).GetValue<int32_t>();
	return info;
}

//! The account that owns a workgroup or namespace, read off the ARN the service reports for it
string AccountOf(const string &resource_arn) {
	return ParsedArn::IsArn(resource_arn) ? ParsedArn::Parse(resource_arn).account_id : string();
}

//! ListNamespaces and ListWorkgroups list the caller's own resources, so matching by ID alone would attach the
//! caller's resource with that ID even when the ARN names another account. The ARN's account has to match too.
void RequireOwnedBy(const string &account_id, const string &resource_arn, const char *kind, const string &resource_id,
                    const string &region) {
	auto owner = AccountOf(resource_arn);
	if (owner != account_id) {
		throw InvalidConfigurationException(
		    "Redshift Serverless %s '%s' in region '%s' belongs to account '%s', not to "
		    "account '%s' that the ARN names",
		    kind, resource_id, region, owner, account_id);
	}
}

//! Every namespace the account has in the region, on either path.
vector<NamespaceInfo> ListAllNamespaces(const ServerlessCaller &caller, const char *error_context) {
	vector<NamespaceInfo> result;
	auto call = caller.TryCall("ListNamespaces", Value());
	if (!call.status.ok) {
		throw InvalidConfigurationException("ListNamespaces failed while resolving %s: %s", error_context,
		                                    call.status.error_message);
	}
	for (auto &page : call.pages) {
		auto namespaces = StructFieldByName(page, "namespaces");
		if (namespaces.IsNull()) {
			continue;
		}
		for (auto &ns : ListValue::GetChildren(namespaces)) {
			result.push_back(NamespaceFromValue(ns));
		}
	}
	return result;
}

//! Every workgroup the account has in the region, on either path.
vector<WorkgroupInfo> ListAllWorkgroups(const ServerlessCaller &caller, const char *error_context) {
	vector<WorkgroupInfo> result;
	auto call = caller.TryCall("ListWorkgroups", Value());
	if (!call.status.ok) {
		throw InvalidConfigurationException("ListWorkgroups failed while resolving %s: %s", error_context,
		                                    call.status.error_message);
	}
	for (auto &page : call.pages) {
		auto workgroups = StructFieldByName(page, "workgroups");
		if (workgroups.IsNull()) {
			continue;
		}
		for (auto &wg : ListValue::GetChildren(workgroups)) {
			result.push_back(WorkgroupFromValue(wg));
		}
	}
	return result;
}

NamespaceInfo FindNamespaceById(const ServerlessCaller &caller, const string &account_id, const string &resource_id) {
	auto error_context = StringUtil::Format("Redshift Serverless namespace '%s' in account '%s' and region '%s'",
	                                        resource_id, account_id, caller.region);
	for (auto &ns : ListAllNamespaces(caller, error_context.c_str())) {
		if (ns.id == resource_id) {
			RequireOwnedBy(account_id, ns.arn, "namespace", resource_id, caller.region);
			return ns;
		}
	}
	throw InvalidConfigurationException(
	    "No Redshift Serverless namespace found for resource '%s' in account '%s' and region '%s'", resource_id,
	    account_id, caller.region);
}

NamespaceInfo GetNamespaceByName(const ServerlessCaller &caller, const string &namespace_name) {
	auto call = caller.TryCall("GetNamespace", Value::STRUCT({{"namespaceName", Value(namespace_name)}}));
	if (!call.status.ok) {
		throw InvalidConfigurationException(
		    "GetNamespace failed for Redshift Serverless namespace '%s' in region '%s': %s", namespace_name,
		    caller.region, call.status.error_message);
	}
	return NamespaceFromValue(StructFieldByName(call.output, "namespace"));
}

WorkgroupInfo FindWorkgroupById(const ServerlessCaller &caller, const string &account_id, const string &resource_id) {
	auto error_context =
	    StringUtil::Format("Redshift Serverless target in account '%s' and region '%s'", account_id, caller.region);
	for (auto &workgroup : ListAllWorkgroups(caller, error_context.c_str())) {
		if (workgroup.id == resource_id) {
			RequireOwnedBy(account_id, workgroup.arn, "workgroup", resource_id, caller.region);
			return workgroup;
		}
	}
	throw InvalidConfigurationException(
	    "No Redshift Serverless workgroup found for resource '%s' in account '%s' and region '%s'", resource_id,
	    account_id, caller.region);
}

WorkgroupInfo FindWorkgroupByNamespace(const ServerlessCaller &caller, const string &namespace_name) {
	auto error_context =
	    StringUtil::Format("Redshift Serverless namespace '%s' in region '%s'", namespace_name, caller.region);
	for (auto &workgroup : ListAllWorkgroups(caller, error_context.c_str())) {
		if (workgroup.namespace_name == namespace_name) {
			return workgroup;
		}
	}
	throw InvalidConfigurationException("Redshift Serverless namespace '%s' has no associated workgroup in region '%s'",
	                                    namespace_name, caller.region);
}

} // namespace

RedshiftTargetInfo RedshiftServerless::ResolveTarget(ClientContext &context,
                                                     const std::shared_ptr<Aws::Auth::AWSCredentialsProvider> &provider,
                                                     const string &account_id, RedshiftTargetType target_type,
                                                     const string &resource_id, const string &region) {
	auto caller = MakeCaller(context, provider, region);
	NamespaceInfo namespace_info;
	WorkgroupInfo workgroup;
	if (target_type == RedshiftTargetType::SERVERLESS_NAMESPACE) {
		namespace_info = FindNamespaceById(caller, account_id, resource_id);
		workgroup = FindWorkgroupByNamespace(caller, namespace_info.name);
	} else if (target_type == RedshiftTargetType::SERVERLESS_WORKGROUP) {
		workgroup = FindWorkgroupById(caller, account_id, resource_id);
		namespace_info = GetNamespaceByName(caller, workgroup.namespace_name);
	} else {
		throw InternalException("Invalid target type passed to Redshift Serverless resolution");
	}

	RedshiftTargetInfo info;
	info.credential_target = workgroup.name;
	info.endpoint_address = workgroup.endpoint_address;
	info.endpoint_port = workgroup.endpoint_port;
	info.db_name = namespace_info.db_name;
	if (info.endpoint_address.empty() || info.endpoint_port == 0) {
		throw InvalidConfigurationException("Redshift Serverless workgroup '%s' has no endpoint to connect to",
		                                    info.credential_target);
	}
	return info;
}

RedshiftIamCredentials RedshiftServerless::GetCredentials(
    ClientContext &context, const std::shared_ptr<Aws::Auth::AWSCredentialsProvider> &provider,
    const string &workgroup_name, const string &db_name, const string &region, int duration_seconds) {
	auto caller = MakeCaller(context, provider, region);
	child_list_t<Value> inputs;
	inputs.emplace_back("workgroupName", Value(workgroup_name));
	if (!db_name.empty()) {
		inputs.emplace_back("dbName", Value(db_name));
	}
	if (duration_seconds > 0) {
		inputs.emplace_back("durationSeconds", Value::INTEGER(duration_seconds));
	}
	auto call = caller.TryCall("GetCredentials", Value::STRUCT(std::move(inputs)));
	if (!call.status.ok) {
		throw InvalidConfigurationException("GetCredentials failed for Redshift Serverless workgroup '%s': %s",
		                                    workgroup_name, call.status.error_message);
	}
	RedshiftIamCredentials credentials;
	credentials.db_user = StructFieldString(call.output, "dbUser");
	credentials.db_password = StructFieldString(call.output, "dbPassword");
	credentials.expiration = StructFieldIsoTime(call.output, "expiration");
	return credentials;
}

} // namespace duckdb
