#include "s3tables_functions.hpp"
#include "aws_client.hpp"
#include "aws_http_client.hpp"
#include "aws_sdk_call.hpp"
#include "utils/utils.hpp"

#include "duckdb.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/function/function.hpp"
#include "duckdb/function/function_set.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/parallel/task_executor.hpp"

#include <aws/core/utils/DateTime.h>
#include <aws/s3tables/S3TablesClient.h>
#include <aws/s3tables/model/CreateTableBucketRequest.h>
#include <aws/s3tables/model/DeleteNamespaceRequest.h>
#include <aws/s3tables/model/DeleteTableBucketPolicyRequest.h>
#include <aws/s3tables/model/DeleteTableBucketRequest.h>
#include <aws/s3tables/model/DeleteTableRequest.h>
#include <aws/s3tables/model/GetTableBucketPolicyRequest.h>
#include <aws/s3tables/model/GetTableBucketRequest.h>
#include <aws/s3tables/model/GetTableMetadataLocationRequest.h>
#include <aws/s3tables/model/ListNamespacesRequest.h>
#include <aws/s3tables/model/ListTableBucketsRequest.h>
#include <aws/s3tables/model/ListTablesRequest.h>
#include <aws/s3tables/model/ListTagsForResourceRequest.h>
#include <aws/s3tables/model/PutTableBucketPolicyRequest.h>
#include <aws/s3tables/model/TableBucketType.h>
#include <aws/s3tables/model/TagResourceRequest.h>
#include <aws/s3tables/model/TableType.h>

namespace duckdb {

namespace {

//! See the identically-named helper in cloudformation_functions.cpp: copying by range is exact
//! whether or not the SDK was built with USE_AWS_MEMORY_MANAGEMENT.
string FromAws(const Aws::String &s) {
	return {s.data(), s.size()};
}

string IsoTime(const Aws::Utils::DateTime &dt) {
	return FromAws(dt.ToGmtString(Aws::Utils::DateFormat::ISO_8601));
}

//===--------------------------------------------------------------------===//
// Shared plumbing
//===--------------------------------------------------------------------===//

//! A table bucket ARN, split into the parts the API and the client config need:
//! arn:<partition>:s3tables:<region>:<account>:bucket/<name>
struct TableBucketArn {
	string raw;
	string region;
	string account_id;
	string name;
};

//! Parse and validate a table bucket ARN. Deliberately stricter than arn_storage.cpp's generic
//! ParseArn: every one of these functions needs the region (to build the client) and can only act
//! on a *bucket* resource, so a table ARN or a foreign service is rejected up front with a message
//! naming the function, rather than surfacing later as an opaque AWS error.
TableBucketArn ParseTableBucketArn(const string &arn, const string &fn_name) {
	auto parts = StringUtil::Split(arn, ':');
	// arn : partition : service : region : account : resource — the resource may itself contain ':'
	if (parts.size() < 6 || parts[0] != "arn") {
		throw InvalidInputException("%s: expected a table bucket ARN of the form "
		                            "'arn:<partition>:s3tables:<region>:<account>:bucket/<name>', got '%s'",
		                            fn_name, arn);
	}
	if (StringUtil::Lower(parts[2]) != "s3tables") {
		throw InvalidInputException("%s: '%s' is an ARN for service '%s', not 's3tables'", fn_name, arn, parts[2]);
	}
	TableBucketArn result;
	result.raw = arn;
	result.region = parts[3];
	result.account_id = parts[4];
	if (result.region.empty()) {
		throw InvalidInputException("%s: table bucket ARN '%s' does not specify a region", fn_name, arn);
	}

	static const string prefix = "bucket/";
	auto resource = parts[5];
	if (!StringUtil::StartsWith(resource, prefix) || resource.size() == prefix.size()) {
		throw InvalidInputException("%s: expected a table *bucket* ARN (resource 'bucket/<name>'), got '%s'", fn_name,
		                            arn);
	}
	result.name = resource.substr(prefix.size());
	// A table ARN is '<bucket-arn>/table/<id>' — same resource prefix, so catch it here rather than
	// silently treating the whole tail as a bucket name.
	if (result.name.find('/') != string::npos) {
		throw InvalidInputException("%s: '%s' names an object inside a table bucket, not the bucket itself", fn_name,
		                            arn);
	}
	return result;
}

//! Credentials for an S3 Tables call, resolved exactly as the cloudformation_* functions and ATTACH
//! of an s3tables ARN do, so browsing and attaching never disagree: a named `secret` must resolve;
//! unnamed, the single explicit AWS secret, else the default credential-chain secret. FindAwsSecret
//! throws when that is ambiguous or finds nothing.
std::shared_ptr<Aws::Auth::AWSCredentialsProvider> ResolveProvider(ClientContext &context, const string &secret_name) {
	auto entry = FindAwsSecret(context, secret_name);
	return CredentialsProviderFromSecret(entry->secret->Cast<KeyValueSecret>(), "S3Tables");
}

Aws::S3Tables::S3TablesClient MakeClient(const std::shared_ptr<Aws::Auth::AWSCredentialsProvider> &provider,
                                         const string &region) {
	auto cfg = BuildClientConfigWithCa();
	cfg.region = region.c_str();
	return Aws::S3Tables::S3TablesClient(provider, cfg);
}

//===--------------------------------------------------------------------===//
// The two call paths (aws_use_model_interpreter)
//
// Every function here performs its service calls through an S3TablesCaller: with the
// aws_use_model_interpreter setting on it carries the call through the model-driven
// interpreter (AwsSdkCall, same signed requests - proven by aws_sdk_serialization_fixtures),
// otherwise through the aws-sdk-cpp client, built lazily. docs/aws_sdk_call_replacements.md
// maps every SDK call site to its interpreter form.
//===--------------------------------------------------------------------===//

struct S3TablesCaller {
	DatabaseInstance &db;
	std::shared_ptr<Aws::Auth::AWSCredentialsProvider> provider;
	string region;
	//! Set = the interpreter path; the ops come from this model.
	shared_ptr<const AwsServiceModel> model;
	//! SDK path only, built on first use.
	unique_ptr<Aws::S3Tables::S3TablesClient> sdk_client;

	bool Interpreted() const {
		return model != nullptr;
	}

	Aws::S3Tables::S3TablesClient &Client() {
		if (!sdk_client) {
			sdk_client = make_uniq<Aws::S3Tables::S3TablesClient>(MakeClient(provider, region));
		}
		return *sdk_client;
	}

	//! One interpreter call, pagination followed; the status is the caller's to judge.
	AwsCallResult TryCall(const char *operation, const Value &inputs) {
		AwsSdkOp op;
		op.model = model;
		op.operation = &model->RequireOperation(operation);
		AwsCallOptions options;
		return AwsSdkCall::Execute(db, op, inputs, options, provider, region);
	}

	//! Same, failing with the typed functions' uniform error (the ThrowAwsError shape).
	AwsCallResult Call(const char *operation, const Value &inputs) {
		auto result = TryCall(operation, inputs);
		if (!result.status.ok) {
			throw IOException("S3 Tables %s failed: %s - %s", operation, result.status.error_code,
			                  result.status.error_message);
		}
		return result;
	}
};

//! The interpreter-path twin of JoinNamespace: a LIST(VARCHAR) Value joined with '.'.
string JoinNamespaceValue(const Value &list) {
	if (list.IsNull()) {
		return string();
	}
	vector<string> parts;
	for (auto &part : ListValue::GetChildren(list)) {
		parts.push_back(StringValue::Get(part));
	}
	return StringUtil::Join(parts, ".");
}

Value ArnInput(const string &bucket_arn) {
	return Value::STRUCT({{"tableBucketARN", Value(bucket_arn)}});
}

S3TablesCaller MakeCaller(ClientContext &context, const string &secret_name, const string &region) {
	S3TablesCaller caller {DatabaseInstance::GetDatabase(context), ResolveProvider(context, secret_name), region,
	                       nullptr, nullptr};
	if (UseModelInterpreter(caller.db)) {
		// Any op resolves the whole service model; individual ops come off it per call. The
		// resolution honors aws_sdk_models_path like aws_sdk_call does - loudly, not silently.
		caller.model = AwsSdkCall::Resolve(context, "s3tables list-table-buckets").model;
		WarnOnUserModelOverride(context, *caller.model);
	}
	return caller;
}

//! Uniform "the AWS call failed" error. The exception name is kept because it is what distinguishes
//! the cases callers act on (NotFoundException vs AccessDeniedException vs ConflictException).
template <class OUTCOME>
[[noreturn]] void ThrowAwsError(const char *call, const OUTCOME &outcome) {
	const auto &err = outcome.GetError();
	throw IOException("S3 Tables %s failed: %s - %s", call, FromAws(err.GetExceptionName()), FromAws(err.GetMessage()));
}

//! Read the optional `secret` named parameter shared by every function here.
string SecretParam(TableFunctionBindInput &input) {
	for (auto &np : input.named_parameters) {
		if (StringUtil::Lower(np.first.GetIdentifierName()) == "secret" && !np.second.IsNull()) {
			return StringValue::Get(np.second);
		}
	}
	return string();
}

bool BoolParam(TableFunctionBindInput &input, const char *key, bool default_value) {
	for (auto &np : input.named_parameters) {
		if (StringUtil::Lower(np.first.GetIdentifierName()) == key && !np.second.IsNull()) {
			return BooleanValue::Get(np.second);
		}
	}
	return default_value;
}

//! S3 Tables namespaces are a list in the API but single-level in the service today. Joining with
//! '.' keeps one VARCHAR column that reads like the schema name it becomes once attached, and is
//! what every other API here wants back as the `namespace` argument.
string JoinNamespace(const Aws::Vector<Aws::String> &parts) {
	vector<string> converted;
	for (auto &p : parts) {
		converted.push_back(FromAws(p));
	}
	return StringUtil::Join(converted, ".");
}

//===--------------------------------------------------------------------===//
// s3tables_table_buckets([region | region_list])
//
// ListTableBuckets, paginated. Three overloads mirroring cloudformation_describe_stacks: no
// argument sweeps the default regions in parallel, a single VARCHAR is one region (its error is
// thrown), a LIST(VARCHAR) is those regions in parallel. S3 Tables is not offered in every region,
// so a sweep *will* hit regions that answer with an error - those become one sentinel row each
// (region + error set, everything else NULL) instead of failing the whole listing.
//===--------------------------------------------------------------------===//

struct TableBucketRow {
	string region;
	string arn;
	string name;
	string owner_account_id;
	string table_bucket_id;
	string type;
	string created_at;
	string error;
};

void ListRegionTableBuckets(DatabaseInstance &db, const std::shared_ptr<Aws::Auth::AWSCredentialsProvider> &provider,
                            shared_ptr<const AwsServiceModel> model, const string &region,
                            vector<TableBucketRow> &out) {
	// Scheduler threads do not inherit the caller's AwsInstanceBinding, so bind here; see the same in
	// DescribeRegionStacks.
	AwsInstanceBinding aws_binding(db);
	S3TablesCaller caller {db, provider, region, std::move(model), nullptr};
	if (caller.Interpreted()) {
		auto result = caller.Call("ListTableBuckets", Value());
		for (auto &page : result.pages) {
			auto buckets = StructFieldByName(page, "tableBuckets");
			if (buckets.IsNull()) {
				continue;
			}
			for (auto &bucket : ListValue::GetChildren(buckets)) {
				TableBucketRow row;
				row.region = region;
				row.arn = StructFieldString(bucket, "arn");
				row.name = StructFieldString(bucket, "name");
				row.owner_account_id = StructFieldString(bucket, "ownerAccountId");
				row.table_bucket_id = StructFieldString(bucket, "tableBucketId");
				row.type = StructFieldString(bucket, "type");
				row.created_at = StructFieldIsoTime(bucket, "createdAt");
				out.push_back(std::move(row));
			}
		}
		return;
	}
	auto client = caller.Client();

	Aws::String token;
	do {
		Aws::S3Tables::Model::ListTableBucketsRequest req;
		if (!token.empty()) {
			req.SetContinuationToken(token);
		}
		auto outcome = client.ListTableBuckets(req);
		if (!outcome.IsSuccess()) {
			ThrowAwsError("ListTableBuckets", outcome);
		}
		const auto &res = outcome.GetResult();
		for (const auto &bucket : res.GetTableBuckets()) {
			TableBucketRow row;
			row.region = region;
			row.arn = FromAws(bucket.GetArn());
			row.name = FromAws(bucket.GetName());
			row.owner_account_id = FromAws(bucket.GetOwnerAccountId());
			row.table_bucket_id = FromAws(bucket.GetTableBucketId());
			row.type =
			    FromAws(Aws::S3Tables::Model::TableBucketTypeMapper::GetNameForTableBucketType(bucket.GetType()));
			row.created_at = IsoTime(bucket.GetCreatedAt());
			out.push_back(std::move(row));
		}
		token = res.GetContinuationToken();
	} while (!token.empty());
}

//! One region's listing as a scheduler task. It catches its own error instead of calling PushError,
//! which would abort the whole sweep — see the same pattern in cloudformation_functions.cpp.
struct ListRegionTask : public BaseExecutorTask {
	ListRegionTask(TaskExecutor &executor, DatabaseInstance &db_p,
	               std::shared_ptr<Aws::Auth::AWSCredentialsProvider> provider_p,
	               shared_ptr<const AwsServiceModel> model_p, string region_p, vector<TableBucketRow> &slot_p)
	    : BaseExecutorTask(executor), db(db_p), provider(std::move(provider_p)), model(std::move(model_p)),
	      region(std::move(region_p)), slot(slot_p) {
	}
	void ExecuteTask() override {
		try {
			ListRegionTableBuckets(db, provider, model, region, slot);
		} catch (const std::exception &e) {
			EmitError(e.what());
		} catch (...) {
			EmitError("unknown error");
		}
	}
	void EmitError(const string &message) {
		slot.clear();
		TableBucketRow err;
		err.region = region;
		err.error = message;
		slot.push_back(std::move(err));
	}
	DatabaseInstance &db;
	std::shared_ptr<Aws::Auth::AWSCredentialsProvider> provider;
	shared_ptr<const AwsServiceModel> model;
	string region;
	vector<TableBucketRow> &slot;
};

struct TableBucketsBindData : public TableFunctionData {
	vector<string> regions;
	bool throw_on_region_error = false; // true only for the single-VARCHAR overload
	string secret_name;
};

struct TableBucketsState : public GlobalTableFunctionState {
	vector<TableBucketRow> rows;
	idx_t cursor = 0;
	bool ran = false;
};

unique_ptr<GlobalTableFunctionState> TableBucketsInit(ClientContext &, TableFunctionInitInput &) {
	return make_uniq<TableBucketsState>();
}

unique_ptr<FunctionData> TableBucketsBind(ClientContext &, TableFunctionBindInput &input,
                                          vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto result = make_uniq<TableBucketsBindData>();
	result->secret_name = SecretParam(input);

	if (input.inputs.empty()) {
		result->regions = GetDefaultAwsRegions();
	} else if (input.inputs[0].type().id() == LogicalTypeId::LIST) {
		if (input.inputs[0].IsNull()) {
			throw InvalidInputException("s3tables_table_buckets: region list must not be NULL");
		}
		for (auto &child : ListValue::GetChildren(input.inputs[0])) {
			if (child.IsNull()) {
				continue;
			}
			auto r = StringValue::Get(child);
			if (!r.empty()) {
				result->regions.push_back(r);
			}
		}
		if (result->regions.empty()) {
			throw InvalidInputException("s3tables_table_buckets: region list must not be empty");
		}
	} else {
		if (input.inputs[0].IsNull()) {
			throw InvalidInputException("s3tables_table_buckets: region must not be NULL");
		}
		auto r = StringValue::Get(input.inputs[0]);
		if (r.empty()) {
			throw InvalidInputException("s3tables_table_buckets: region must not be empty");
		}
		result->regions.push_back(r);
		result->throw_on_region_error = true;
	}

	names.emplace_back("region");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("arn");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("name");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("owner_account_id");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("table_bucket_id");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("type");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("created_at");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("error");
	return_types.emplace_back(LogicalType::VARCHAR);
	return std::move(result);
}

void TableBucketsFun(ClientContext &context, TableFunctionInput &data_p, DataChunk &output) {
	AwsInstanceBinding aws_binding(DatabaseInstance::GetDatabase(context));
	auto &data = data_p.bind_data->Cast<TableBucketsBindData>();
	auto &state = data_p.global_state->Cast<TableBucketsState>();

	if (!state.ran) {
		auto &db = DatabaseInstance::GetDatabase(context);
		auto provider = ResolveProvider(context, data.secret_name);
		// Resolved once (region-independent); passed into the per-region tasks, which have no
		// ClientContext of their own to resolve through.
		shared_ptr<const AwsServiceModel> model;
		if (UseModelInterpreter(db)) {
			model = AwsSdkCall::Resolve(context, "s3tables list-table-buckets").model;
			WarnOnUserModelOverride(context, *model);
		}
		if (data.throw_on_region_error) {
			ListRegionTableBuckets(db, provider, model, data.regions[0], state.rows);
		} else {
			// Fixed-size `slots` so the vector never reallocates while tasks hold references into it.
			vector<vector<TableBucketRow>> slots(data.regions.size());
			TaskExecutor executor(context);
			for (idx_t i = 0; i < data.regions.size(); i++) {
				executor.ScheduleTask(
				    make_uniq<ListRegionTask>(executor, db, provider, model, data.regions[i], slots[i]));
			}
			executor.WorkOnTasks();
			for (auto &slot : slots) {
				for (auto &row : slot) {
					state.rows.push_back(std::move(row));
				}
			}
		}
		state.ran = true;
	}

	idx_t remaining = state.rows.size() - state.cursor;
	idx_t to_emit = MinValue<idx_t>(remaining, STANDARD_VECTOR_SIZE);
	for (idx_t i = 0; i < to_emit; i++) {
		auto &r = state.rows[state.cursor + i];
		// arn is always set for a real bucket and empty on an error sentinel, so empty -> NULL
		// distinguishes the two row kinds without a separate flag column.
		output.data[0].Append(Value(r.region));
		output.data[1].Append(r.arn.empty() ? Value() : Value(r.arn));
		output.data[2].Append(r.name.empty() ? Value() : Value(r.name));
		output.data[3].Append(r.owner_account_id.empty() ? Value() : Value(r.owner_account_id));
		output.data[4].Append(r.table_bucket_id.empty() ? Value() : Value(r.table_bucket_id));
		output.data[5].Append(r.type.empty() ? Value() : Value(r.type));
		output.data[6].Append(r.created_at.empty() ? Value() : Value(r.created_at));
		output.data[7].Append(r.error.empty() ? Value() : Value(r.error));
	}
	output.CheckCardinality(to_emit);
	state.cursor += to_emit;
}

//===--------------------------------------------------------------------===//
// s3tables_namespaces(table_bucket_arn)
//
// ListNamespaces, paginated. A namespace is what a schema of the attached catalog maps to.
//===--------------------------------------------------------------------===//

struct NamespaceRow {
	string namespace_name;
	string namespace_id;
	string created_at;
	string created_by;
	string owner_account_id;
};

void ListAllNamespaces(S3TablesCaller &caller, const string &bucket_arn, vector<NamespaceRow> &out) {
	if (caller.Interpreted()) {
		auto result = caller.Call("ListNamespaces", ArnInput(bucket_arn));
		for (auto &page : result.pages) {
			auto namespaces = StructFieldByName(page, "namespaces");
			if (namespaces.IsNull()) {
				continue;
			}
			for (auto &ns : ListValue::GetChildren(namespaces)) {
				NamespaceRow row;
				row.namespace_name = JoinNamespaceValue(StructFieldByName(ns, "namespace"));
				row.namespace_id = StructFieldString(ns, "namespaceId");
				row.created_at = StructFieldIsoTime(ns, "createdAt");
				row.created_by = StructFieldString(ns, "createdBy");
				row.owner_account_id = StructFieldString(ns, "ownerAccountId");
				out.push_back(std::move(row));
			}
		}
		return;
	}
	auto &client = caller.Client();
	Aws::String token;
	do {
		Aws::S3Tables::Model::ListNamespacesRequest req;
		req.SetTableBucketARN(bucket_arn.c_str());
		if (!token.empty()) {
			req.SetContinuationToken(token);
		}
		auto outcome = client.ListNamespaces(req);
		if (!outcome.IsSuccess()) {
			ThrowAwsError("ListNamespaces", outcome);
		}
		const auto &res = outcome.GetResult();
		for (const auto &ns : res.GetNamespaces()) {
			NamespaceRow row;
			row.namespace_name = JoinNamespace(ns.GetNamespace());
			row.namespace_id = FromAws(ns.GetNamespaceId());
			row.created_at = IsoTime(ns.GetCreatedAt());
			row.created_by = FromAws(ns.GetCreatedBy());
			row.owner_account_id = FromAws(ns.GetOwnerAccountId());
			out.push_back(std::move(row));
		}
		token = res.GetContinuationToken();
	} while (!token.empty());
}

struct ArnBindData : public TableFunctionData {
	TableBucketArn arn;
	string namespace_filter;
	string secret_name;
};

struct NamespacesState : public GlobalTableFunctionState {
	vector<NamespaceRow> rows;
	idx_t cursor = 0;
	bool ran = false;
};

unique_ptr<GlobalTableFunctionState> NamespacesInit(ClientContext &, TableFunctionInitInput &) {
	return make_uniq<NamespacesState>();
}

unique_ptr<FunctionData> NamespacesBind(ClientContext &, TableFunctionBindInput &input,
                                        vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto result = make_uniq<ArnBindData>();
	if (input.inputs[0].IsNull()) {
		throw InvalidInputException("s3tables_namespaces: the table bucket ARN must not be NULL");
	}
	result->arn = ParseTableBucketArn(StringValue::Get(input.inputs[0]), "s3tables_namespaces");
	result->secret_name = SecretParam(input);

	names.emplace_back("namespace");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("namespace_id");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("created_at");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("created_by");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("owner_account_id");
	return_types.emplace_back(LogicalType::VARCHAR);
	return std::move(result);
}

void NamespacesFun(ClientContext &context, TableFunctionInput &data_p, DataChunk &output) {
	AwsInstanceBinding aws_binding(DatabaseInstance::GetDatabase(context));
	auto &data = data_p.bind_data->Cast<ArnBindData>();
	auto &state = data_p.global_state->Cast<NamespacesState>();

	if (!state.ran) {
		auto caller = MakeCaller(context, data.secret_name, data.arn.region);
		ListAllNamespaces(caller, data.arn.raw, state.rows);
		state.ran = true;
	}

	idx_t remaining = state.rows.size() - state.cursor;
	idx_t to_emit = MinValue<idx_t>(remaining, STANDARD_VECTOR_SIZE);
	for (idx_t i = 0; i < to_emit; i++) {
		auto &r = state.rows[state.cursor + i];
		output.data[0].Append(Value(r.namespace_name));
		output.data[1].Append(r.namespace_id.empty() ? Value() : Value(r.namespace_id));
		output.data[2].Append(r.created_at.empty() ? Value() : Value(r.created_at));
		output.data[3].Append(r.created_by.empty() ? Value() : Value(r.created_by));
		output.data[4].Append(r.owner_account_id.empty() ? Value() : Value(r.owner_account_id));
	}
	output.CheckCardinality(to_emit);
	state.cursor += to_emit;
}

//===--------------------------------------------------------------------===//
// s3tables_tables(table_bucket_arn [, namespace])
//
// ListTables. With a namespace it is one paginated call; without, every namespace is enumerated
// first and then listed in turn (the API has no all-namespaces form).
//===--------------------------------------------------------------------===//

struct TableRow {
	string namespace_name;
	string name;
	string type;
	string table_arn;
	string created_at;
	string modified_at;
	string managed_by_service;
	string namespace_id;
};

void ListNamespaceTables(S3TablesCaller &caller, const string &bucket_arn, const string &ns, vector<TableRow> &out) {
	if (caller.Interpreted()) {
		auto result =
		    caller.Call("ListTables", Value::STRUCT({{"tableBucketARN", Value(bucket_arn)}, {"namespace", Value(ns)}}));
		for (auto &page : result.pages) {
			auto tables = StructFieldByName(page, "tables");
			if (tables.IsNull()) {
				continue;
			}
			for (auto &table : ListValue::GetChildren(tables)) {
				TableRow row;
				row.namespace_name = JoinNamespaceValue(StructFieldByName(table, "namespace"));
				row.name = StructFieldString(table, "name");
				row.type = StructFieldString(table, "type");
				row.table_arn = StructFieldString(table, "tableARN");
				row.created_at = StructFieldIsoTime(table, "createdAt");
				row.modified_at = StructFieldIsoTime(table, "modifiedAt");
				row.managed_by_service = StructFieldString(table, "managedByService");
				row.namespace_id = StructFieldString(table, "namespaceId");
				out.push_back(std::move(row));
			}
		}
		return;
	}
	auto &client = caller.Client();
	Aws::String token;
	do {
		Aws::S3Tables::Model::ListTablesRequest req;
		req.SetTableBucketARN(bucket_arn.c_str());
		req.SetNamespace(ns.c_str());
		if (!token.empty()) {
			req.SetContinuationToken(token);
		}
		auto outcome = client.ListTables(req);
		if (!outcome.IsSuccess()) {
			ThrowAwsError("ListTables", outcome);
		}
		const auto &res = outcome.GetResult();
		for (const auto &table : res.GetTables()) {
			TableRow row;
			row.namespace_name = JoinNamespace(table.GetNamespace());
			row.name = FromAws(table.GetName());
			row.type = FromAws(Aws::S3Tables::Model::TableTypeMapper::GetNameForTableType(table.GetType()));
			row.table_arn = FromAws(table.GetTableARN());
			row.created_at = IsoTime(table.GetCreatedAt());
			row.modified_at = IsoTime(table.GetModifiedAt());
			row.managed_by_service = FromAws(table.GetManagedByService());
			row.namespace_id = FromAws(table.GetNamespaceId());
			out.push_back(std::move(row));
		}
		token = res.GetContinuationToken();
	} while (!token.empty());
}

//! Every table in the bucket, or just one namespace's when `ns_filter` is set.
void ListBucketTables(S3TablesCaller &caller, const string &bucket_arn, const string &ns_filter,
                      vector<TableRow> &out) {
	if (!ns_filter.empty()) {
		ListNamespaceTables(caller, bucket_arn, ns_filter, out);
		return;
	}
	vector<NamespaceRow> namespaces;
	ListAllNamespaces(caller, bucket_arn, namespaces);
	for (auto &ns : namespaces) {
		ListNamespaceTables(caller, bucket_arn, ns.namespace_name, out);
	}
}

struct TablesState : public GlobalTableFunctionState {
	vector<TableRow> rows;
	idx_t cursor = 0;
	bool ran = false;
};

unique_ptr<GlobalTableFunctionState> TablesInit(ClientContext &, TableFunctionInitInput &) {
	return make_uniq<TablesState>();
}

unique_ptr<FunctionData> TablesBind(ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &return_types,
                                    vector<Identifier> &names) {
	auto result = make_uniq<ArnBindData>();
	if (input.inputs[0].IsNull()) {
		throw InvalidInputException("s3tables_tables: the table bucket ARN must not be NULL");
	}
	result->arn = ParseTableBucketArn(StringValue::Get(input.inputs[0]), "s3tables_tables");
	if (input.inputs.size() > 1) {
		if (input.inputs[1].IsNull()) {
			throw InvalidInputException("s3tables_tables: the namespace must not be NULL");
		}
		result->namespace_filter = StringValue::Get(input.inputs[1]);
		if (result->namespace_filter.empty()) {
			throw InvalidInputException("s3tables_tables: the namespace must not be empty");
		}
	}
	result->secret_name = SecretParam(input);

	names.emplace_back("namespace");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("name");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("type");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("table_arn");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("created_at");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("modified_at");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("managed_by_service");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("namespace_id");
	return_types.emplace_back(LogicalType::VARCHAR);
	return std::move(result);
}

void TablesFun(ClientContext &context, TableFunctionInput &data_p, DataChunk &output) {
	AwsInstanceBinding aws_binding(DatabaseInstance::GetDatabase(context));
	auto &data = data_p.bind_data->Cast<ArnBindData>();
	auto &state = data_p.global_state->Cast<TablesState>();

	if (!state.ran) {
		auto caller = MakeCaller(context, data.secret_name, data.arn.region);
		ListBucketTables(caller, data.arn.raw, data.namespace_filter, state.rows);
		state.ran = true;
	}

	idx_t remaining = state.rows.size() - state.cursor;
	idx_t to_emit = MinValue<idx_t>(remaining, STANDARD_VECTOR_SIZE);
	for (idx_t i = 0; i < to_emit; i++) {
		auto &r = state.rows[state.cursor + i];
		output.data[0].Append(Value(r.namespace_name));
		output.data[1].Append(Value(r.name));
		output.data[2].Append(r.type.empty() ? Value() : Value(r.type));
		output.data[3].Append(r.table_arn.empty() ? Value() : Value(r.table_arn));
		output.data[4].Append(r.created_at.empty() ? Value() : Value(r.created_at));
		output.data[5].Append(r.modified_at.empty() ? Value() : Value(r.modified_at));
		output.data[6].Append(r.managed_by_service.empty() ? Value() : Value(r.managed_by_service));
		output.data[7].Append(r.namespace_id.empty() ? Value() : Value(r.namespace_id));
	}
	output.CheckCardinality(to_emit);
	state.cursor += to_emit;
}

//===--------------------------------------------------------------------===//
// s3tables_create_table_bucket(name [, region := , dry_run := ])
//
// CreateTableBucket is synchronous: it returns the ARN of a bucket that exists. The `handle` column
// is the MAP the external-resource framework would carry — a single 'arn' key, because the ARN
// already encodes partition, region, account and name, and a handle with redundant fields cannot
// drift out of sync with what a listing returns.
//===--------------------------------------------------------------------===//

struct CreateBucketBindData : public TableFunctionData {
	string name;
	string region;
	string secret_name;
	vector<std::pair<string, string>> tags;
	bool dry_run = false;
};

struct OnceState : public GlobalTableFunctionState {
	bool done = false;
};

unique_ptr<GlobalTableFunctionState> OnceInit(ClientContext &, TableFunctionInitInput &) {
	return make_uniq<OnceState>();
}

unique_ptr<FunctionData> CreateBucketBind(ClientContext &context, TableFunctionBindInput &input,
                                          vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto result = make_uniq<CreateBucketBindData>();
	if (input.inputs[0].IsNull()) {
		throw InvalidInputException("s3tables_create_table_bucket: the bucket name must not be NULL");
	}
	result->name = StringValue::Get(input.inputs[0]);
	if (result->name.empty()) {
		throw InvalidInputException("s3tables_create_table_bucket: the bucket name must not be empty");
	}
	result->secret_name = SecretParam(input);
	result->dry_run = BoolParam(input, "dry_run", false);
	for (auto &np : input.named_parameters) {
		auto key = StringUtil::Lower(np.first.GetIdentifierName());
		if (key == "region" && !np.second.IsNull()) {
			result->region = StringValue::Get(np.second);
		} else if (key == "tags" && !np.second.IsNull()) {
			for (auto &entry : MapValue::GetChildren(np.second)) {
				auto &kv = StructValue::GetChildren(entry);
				if (kv[0].IsNull()) {
					continue;
				}
				result->tags.emplace_back(StringValue::Get(kv[0]), kv[1].IsNull() ? string() : StringValue::Get(kv[1]));
			}
		}
	}
	// Unlike cloudformation_create_stack (where region is mandatory), fall back to the usual
	// resolution order — an s3tables user has normally already set a region for the S3 secret.
	if (result->region.empty()) {
		result->region = ResolveAwsRegion(context, "", "");
	}
	if (result->region.empty()) {
		throw InvalidInputException(
		    "s3tables_create_table_bucket: no region — pass region := or set s3_region / AWS_REGION");
	}

	names.emplace_back("handle");
	return_types.emplace_back(LogicalType::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR));
	names.emplace_back("arn");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("name");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("region");
	return_types.emplace_back(LogicalType::VARCHAR);
	return std::move(result);
}

Value HandleForArn(const string &arn) {
	vector<Value> keys {Value("arn")};
	vector<Value> values {Value(arn)};
	return Value::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR, std::move(keys), std::move(values));
}

void CreateBucketFun(ClientContext &context, TableFunctionInput &data_p, DataChunk &output) {
	AwsInstanceBinding aws_binding(DatabaseInstance::GetDatabase(context));
	auto &data = data_p.bind_data->Cast<CreateBucketBindData>();
	auto &state = data_p.global_state->Cast<OnceState>();
	if (state.done) {
		return;
	}

	string arn;
	if (data.dry_run) {
		// Nothing above this point mutates; stop here and leave the ARN NULL, since no bucket exists
		// to name (the same contract cloudformation_create_stack's dry_run has).
		state.done = true;
		output.data[0].Append(Value(LogicalType::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR)));
		output.data[1].Append(Value());
		output.data[2].Append(Value(data.name));
		output.data[3].Append(Value(data.region));
		output.CheckCardinality(1);
		return;
	}

	auto caller = MakeCaller(context, data.secret_name, data.region);
	// Provenance, so a bucket can say what made it long after this instance is gone — the
	// external-resource manager's own view of "managed" is in-memory and dies with the process.
	// Caller-supplied tags win, so a recipe can stamp its own resource-type tag. (std::map on
	// both paths: the SDK request holds an Aws::Map with the same override rule.)
	std::map<string, string> tags;
	tags["created-by"] = "duckdb";
	tags["duckdb-version"] = DuckDB::LibraryVersion();
	for (auto &tag : data.tags) {
		tags[tag.first] = tag.second;
	}
	if (caller.Interpreted()) {
		vector<Value> keys;
		vector<Value> values;
		for (auto &tag : tags) {
			keys.emplace_back(tag.first);
			values.emplace_back(tag.second);
		}
		child_list_t<Value> inputs;
		inputs.emplace_back("name", Value(data.name));
		inputs.emplace_back("tags",
		                    Value::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR, std::move(keys), std::move(values)));
		auto result = caller.Call("CreateTableBucket", Value::STRUCT(std::move(inputs)));
		arn = StructFieldString(result.output, "arn");
	} else {
		auto &client = caller.Client();
		Aws::S3Tables::Model::CreateTableBucketRequest req;
		req.SetName(data.name.c_str());
		Aws::Map<Aws::String, Aws::String> sdk_tags;
		for (auto &tag : tags) {
			sdk_tags[tag.first.c_str()] = tag.second.c_str();
		}
		req.SetTags(sdk_tags);
		auto outcome = client.CreateTableBucket(req);
		if (!outcome.IsSuccess()) {
			ThrowAwsError("CreateTableBucket", outcome);
		}
		arn = FromAws(outcome.GetResult().GetArn());
	}

	output.data[0].Append(HandleForArn(arn));
	output.data[1].Append(Value(arn));
	output.data[2].Append(Value(data.name));
	output.data[3].Append(Value(data.region));
	output.CheckCardinality(1);
	state.done = true;
}

//===--------------------------------------------------------------------===//
// s3tables_get_table_bucket(table_bucket_arn)
//
// GetTableBucket: the singular of s3tables_table_buckets, and the cheapest "does this exist and
// can I reach it" probe there is — which is what the resource recipe's status callback needs.
//===--------------------------------------------------------------------===//

struct GetBucketState : public GlobalTableFunctionState {
	bool done = false;
};

unique_ptr<GlobalTableFunctionState> GetBucketInit(ClientContext &, TableFunctionInitInput &) {
	return make_uniq<GetBucketState>();
}

unique_ptr<FunctionData> GetBucketBind(ClientContext &, TableFunctionBindInput &input,
                                       vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto result = make_uniq<ArnBindData>();
	if (input.inputs[0].IsNull()) {
		throw InvalidInputException("s3tables_get_table_bucket: the table bucket ARN must not be NULL");
	}
	result->arn = ParseTableBucketArn(StringValue::Get(input.inputs[0]), "s3tables_get_table_bucket");
	result->secret_name = SecretParam(input);

	names.emplace_back("arn");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("name");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("region");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("owner_account_id");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("table_bucket_id");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("type");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("created_at");
	return_types.emplace_back(LogicalType::VARCHAR);
	return std::move(result);
}

void GetBucketFun(ClientContext &context, TableFunctionInput &data_p, DataChunk &output) {
	AwsInstanceBinding aws_binding(DatabaseInstance::GetDatabase(context));
	auto &data = data_p.bind_data->Cast<ArnBindData>();
	auto &state = data_p.global_state->Cast<GetBucketState>();
	if (state.done) {
		return;
	}
	auto caller = MakeCaller(context, data.secret_name, data.arn.region);
	if (caller.Interpreted()) {
		auto result = caller.Call("GetTableBucket", ArnInput(data.arn.raw));
		output.data[0].Append(Value(StructFieldString(result.output, "arn")));
		output.data[1].Append(Value(StructFieldString(result.output, "name")));
		output.data[2].Append(Value(data.arn.region));
		output.data[3].Append(Value(StructFieldString(result.output, "ownerAccountId")));
		output.data[4].Append(Value(StructFieldString(result.output, "tableBucketId")));
		output.data[5].Append(Value(StructFieldString(result.output, "type")));
		output.data[6].Append(Value(StructFieldIsoTime(result.output, "createdAt")));
		output.CheckCardinality(1);
		state.done = true;
		return;
	}
	auto &client = caller.Client();
	Aws::S3Tables::Model::GetTableBucketRequest req;
	req.SetTableBucketARN(data.arn.raw.c_str());
	auto outcome = client.GetTableBucket(req);
	if (!outcome.IsSuccess()) {
		ThrowAwsError("GetTableBucket", outcome);
	}
	const auto &res = outcome.GetResult();
	output.data[0].Append(Value(FromAws(res.GetArn())));
	output.data[1].Append(Value(FromAws(res.GetName())));
	output.data[2].Append(Value(data.arn.region));
	output.data[3].Append(Value(FromAws(res.GetOwnerAccountId())));
	output.data[4].Append(Value(FromAws(res.GetTableBucketId())));
	output.data[5].Append(
	    Value(FromAws(Aws::S3Tables::Model::TableBucketTypeMapper::GetNameForTableBucketType(res.GetType()))));
	output.data[6].Append(Value(IsoTime(res.GetCreatedAt())));
	output.CheckCardinality(1);
	state.done = true;
}

//===--------------------------------------------------------------------===//
// s3tables_table_metadata_location(table_bucket_arn, namespace, name)
//
// GetTableMetadataLocation: where the table's current Iceberg metadata file is, which is all an
// Iceberg reader needs to scan it without going through a catalog. The system tables of the aws-*
// buckets are read this way (see aws_system_table).
//===--------------------------------------------------------------------===//

struct MetadataLocationBindData : public TableFunctionData {
	TableBucketArn arn;
	string namespace_name;
	string name;
	string secret_name;
};

unique_ptr<FunctionData> MetadataLocationBind(ClientContext &, TableFunctionBindInput &input,
                                              vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto result = make_uniq<MetadataLocationBindData>();
	for (idx_t i = 0; i < 3; i++) {
		if (input.inputs[i].IsNull()) {
			throw InvalidInputException("s3tables_table_metadata_location: arguments must not be NULL");
		}
	}
	result->arn = ParseTableBucketArn(StringValue::Get(input.inputs[0]), "s3tables_table_metadata_location");
	result->namespace_name = StringValue::Get(input.inputs[1]);
	result->name = StringValue::Get(input.inputs[2]);
	if (result->namespace_name.empty() || result->name.empty()) {
		throw InvalidInputException("s3tables_table_metadata_location: the namespace and name must not be empty");
	}
	result->secret_name = SecretParam(input);

	names.emplace_back("metadata_location");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("warehouse_location");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("version_token");
	return_types.emplace_back(LogicalType::VARCHAR);
	return std::move(result);
}

void MetadataLocationFun(ClientContext &context, TableFunctionInput &data_p, DataChunk &output) {
	AwsInstanceBinding aws_binding(DatabaseInstance::GetDatabase(context));
	auto &data = data_p.bind_data->Cast<MetadataLocationBindData>();
	auto &state = data_p.global_state->Cast<GetBucketState>();
	if (state.done) {
		return;
	}
	auto caller = MakeCaller(context, data.secret_name, data.arn.region);
	string metadata_location;
	string warehouse_location;
	string version_token;
	if (caller.Interpreted()) {
		auto result = caller.Call("GetTableMetadataLocation", Value::STRUCT({{"tableBucketARN", Value(data.arn.raw)},
		                                                                     {"namespace", Value(data.namespace_name)},
		                                                                     {"name", Value(data.name)}}));
		metadata_location = StructFieldString(result.output, "metadataLocation");
		warehouse_location = StructFieldString(result.output, "warehouseLocation");
		version_token = StructFieldString(result.output, "versionToken");
	} else {
		auto &client = caller.Client();
		Aws::S3Tables::Model::GetTableMetadataLocationRequest req;
		req.SetTableBucketARN(data.arn.raw.c_str());
		req.SetNamespace(data.namespace_name.c_str());
		req.SetName(data.name.c_str());
		auto outcome = client.GetTableMetadataLocation(req);
		if (!outcome.IsSuccess()) {
			ThrowAwsError("GetTableMetadataLocation", outcome);
		}
		const auto &res = outcome.GetResult();
		metadata_location = FromAws(res.GetMetadataLocation());
		warehouse_location = FromAws(res.GetWarehouseLocation());
		version_token = FromAws(res.GetVersionToken());
	}
	output.data[0].Append(metadata_location.empty() ? Value() : Value(metadata_location));
	output.data[1].Append(Value(warehouse_location));
	output.data[2].Append(Value(version_token));
	output.CheckCardinality(1);
	state.done = true;
}

//===--------------------------------------------------------------------===//
// s3tables_table_bucket_tags(table_bucket_arn)
//
// ListTagsForResource as (key, value) rows. Tags are how a table bucket carries provenance that
// outlives the process — see the resource-type tag the s3tables recipe stamps at create.
//===--------------------------------------------------------------------===//

struct TagsState : public GlobalTableFunctionState {
	vector<std::pair<string, string>> rows;
	idx_t cursor = 0;
	bool ran = false;
};

unique_ptr<GlobalTableFunctionState> TagsInit(ClientContext &, TableFunctionInitInput &) {
	return make_uniq<TagsState>();
}

unique_ptr<FunctionData> TagsBind(ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &return_types,
                                  vector<Identifier> &names) {
	auto result = make_uniq<ArnBindData>();
	if (input.inputs[0].IsNull()) {
		throw InvalidInputException("s3tables_table_bucket_tags: the table bucket ARN must not be NULL");
	}
	result->arn = ParseTableBucketArn(StringValue::Get(input.inputs[0]), "s3tables_table_bucket_tags");
	result->secret_name = SecretParam(input);

	names.emplace_back("key");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("value");
	return_types.emplace_back(LogicalType::VARCHAR);
	return std::move(result);
}

void TagsFun(ClientContext &context, TableFunctionInput &data_p, DataChunk &output) {
	AwsInstanceBinding aws_binding(DatabaseInstance::GetDatabase(context));
	auto &data = data_p.bind_data->Cast<ArnBindData>();
	auto &state = data_p.global_state->Cast<TagsState>();

	if (!state.ran) {
		auto caller = MakeCaller(context, data.secret_name, data.arn.region);
		if (caller.Interpreted()) {
			auto result = caller.Call("ListTagsForResource", Value::STRUCT({{"resourceArn", Value(data.arn.raw)}}));
			auto tags = StructFieldByName(result.output, "tags");
			if (!tags.IsNull()) {
				for (auto &entry : MapValue::GetChildren(tags)) {
					auto &kv = StructValue::GetChildren(entry);
					state.rows.emplace_back(StringValue::Get(kv[0]),
					                        kv[1].IsNull() ? string() : StringValue::Get(kv[1]));
				}
			}
		} else {
			auto &client = caller.Client();
			Aws::S3Tables::Model::ListTagsForResourceRequest req;
			req.SetResourceArn(data.arn.raw.c_str());
			auto outcome = client.ListTagsForResource(req);
			if (!outcome.IsSuccess()) {
				ThrowAwsError("ListTagsForResource", outcome);
			}
			for (const auto &tag : outcome.GetResult().GetTags()) {
				state.rows.emplace_back(FromAws(tag.first), FromAws(tag.second));
			}
		}
		state.ran = true;
	}

	idx_t remaining = state.rows.size() - state.cursor;
	idx_t to_emit = MinValue<idx_t>(remaining, STANDARD_VECTOR_SIZE);
	for (idx_t i = 0; i < to_emit; i++) {
		auto &r = state.rows[state.cursor + i];
		output.data[0].Append(Value(r.first));
		output.data[1].Append(Value(r.second));
	}
	output.CheckCardinality(to_emit);
	state.cursor += to_emit;
}

//===--------------------------------------------------------------------===//
// s3tables_delete_table_bucket(arn | handle [, cascade := , seal := , dry_run := ])
//
// DeleteTableBucket only succeeds on an empty bucket — AWS offers no force flag — so emptying it
// is necessarily a client-side cascade, in three steps:
//
//   1. SEAL: put a resource policy that Denies the data-mutating actions, so no concurrent writer
//      can add a table between the enumeration and the final delete (the race that otherwise makes
//      step 3 fail intermittently).
//   2. EMPTY: delete every table, then every namespace.
//   3. DELETE: DeleteTableBucket, which also takes the seal policy with it.
//
// Two deliberate choices in the seal:
//   - It denies *writes* only, never Delete*/List*/Get*/…Policy actions. A seal that denied
//     everything would be atomic, but a crash between steps 1 and 3 would leave a bucket nobody —
//     including its owner — can empty or unlock. Failing open on an unknown write action is much
//     cheaper than bricking the resource.
//   - If the bucket already carries a resource policy, it is NOT sealed: overwriting a policy
//      someone else wrote is not ours to do. The delete proceeds unsealed and says so.
// On any failure after we installed the seal, it is removed again, so a bucket that survives a
// failed teardown is left exactly as it was found.
//===--------------------------------------------------------------------===//

//! The data-mutating action set. Kept as data (not a wildcard) precisely so a future action we do
//! not know about fails open — see the header comment.
const char *const SEAL_DENIED_ACTIONS[] = {"s3tables:CreateNamespace",
                                           "s3tables:CreateTable",
                                           "s3tables:PutTableData",
                                           "s3tables:UpdateTableMetadataLocation",
                                           "s3tables:RenameTable",
                                           "s3tables:PutTableBucketReplication",
                                           "s3tables:PutTableReplication",
                                           "s3tables:PutTablePolicy",
                                           "s3tables:PutTableBucketMaintenanceConfiguration",
                                           "s3tables:PutTableMaintenanceConfiguration"};

string SealPolicy(const TableBucketArn &arn) {
	string actions;
	for (auto &action : SEAL_DENIED_ACTIONS) {
		if (!actions.empty()) {
			actions += ", ";
		}
		actions += "\"" + string(action) + "\"";
	}
	// The bucket itself and everything under it: a table's ARN is '<bucket-arn>/table/<id>'.
	return "{\"Version\":\"2012-10-17\",\"Statement\":[{"
	       "\"Sid\":\"DuckDBTeardownSeal\","
	       "\"Effect\":\"Deny\","
	       "\"Principal\":\"*\","
	       "\"Action\":[" +
	       actions +
	       "],"
	       "\"Resource\":[\"" +
	       arn.raw + "\",\"" + arn.raw + "/table/*\"]}]}";
}

//! True when the bucket has no resource policy (so ours can be installed without clobbering one).
//! A NotFoundException is the "no policy" answer, not an error.
bool HasBucketPolicy(S3TablesCaller &caller, const string &bucket_arn) {
	if (caller.Interpreted()) {
		auto result = caller.TryCall("GetTableBucketPolicy", ArnInput(bucket_arn));
		if (result.status.ok) {
			return true;
		}
		if (StringUtil::Contains(result.status.error_code, "NotFound")) {
			return false;
		}
		throw IOException("S3 Tables GetTableBucketPolicy failed: %s - %s", result.status.error_code,
		                  result.status.error_message);
	}
	auto &client = caller.Client();
	Aws::S3Tables::Model::GetTableBucketPolicyRequest req;
	req.SetTableBucketARN(bucket_arn.c_str());
	auto outcome = client.GetTableBucketPolicy(req);
	if (outcome.IsSuccess()) {
		return true;
	}
	auto name = FromAws(outcome.GetError().GetExceptionName());
	if (StringUtil::Contains(name, "NotFound")) {
		return false;
	}
	ThrowAwsError("GetTableBucketPolicy", outcome);
}

//! Best-effort removal of our own teardown seal, so a surviving bucket is left as found.
void UnsealBucket(S3TablesCaller &caller, const string &bucket_arn) {
	if (caller.Interpreted()) {
		caller.TryCall("DeleteTableBucketPolicy", ArnInput(bucket_arn));
		return;
	}
	Aws::S3Tables::Model::DeleteTableBucketPolicyRequest unseal;
	unseal.SetTableBucketARN(bucket_arn.c_str());
	caller.Client().DeleteTableBucketPolicy(unseal);
}

struct DeleteBucketBindData : public TableFunctionData {
	TableBucketArn arn;
	string secret_name;
	bool cascade = false;
	bool seal = true;
	bool dry_run = false;
};

//! Read the ARN out of either a plain VARCHAR or the resource framework's handle MAP.
string ArnFromInput(const Value &input, const string &fn_name) {
	if (input.IsNull()) {
		throw InvalidInputException("%s: the table bucket ARN must not be NULL", fn_name);
	}
	if (input.type().id() != LogicalTypeId::MAP) {
		return StringValue::Get(input);
	}
	for (auto &entry : MapValue::GetChildren(input)) {
		auto &kv = StructValue::GetChildren(entry);
		if (!kv[0].IsNull() && StringValue::Get(kv[0]) == "arn" && !kv[1].IsNull()) {
			return StringValue::Get(kv[1]);
		}
	}
	throw InvalidInputException("%s: handle is missing 'arn'", fn_name);
}

unique_ptr<FunctionData> DeleteBucketBind(ClientContext &, TableFunctionBindInput &input,
                                          vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto result = make_uniq<DeleteBucketBindData>();
	result->arn = ParseTableBucketArn(ArnFromInput(input.inputs[0], "s3tables_delete_table_bucket"),
	                                  "s3tables_delete_table_bucket");
	result->secret_name = SecretParam(input);
	result->cascade = BoolParam(input, "cascade", false);
	result->seal = BoolParam(input, "seal", true);
	result->dry_run = BoolParam(input, "dry_run", false);

	names.emplace_back("status");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("sealed");
	return_types.emplace_back(LogicalType::BOOLEAN);
	names.emplace_back("deleted_tables");
	return_types.emplace_back(LogicalType::BIGINT);
	names.emplace_back("deleted_namespaces");
	return_types.emplace_back(LogicalType::BIGINT);
	names.emplace_back("warning");
	return_types.emplace_back(LogicalType::VARCHAR);
	return std::move(result);
}

//! Steps 1-2: seal, then delete every table and namespace. Returns via the out-params so the caller
//! can report partial progress on the error path.
void EmptyTableBucket(S3TablesCaller &caller, const TableBucketArn &arn, idx_t &deleted_tables,
                      idx_t &deleted_namespaces) {
	vector<NamespaceRow> namespaces;
	ListAllNamespaces(caller, arn.raw, namespaces);
	for (auto &ns : namespaces) {
		vector<TableRow> tables;
		ListNamespaceTables(caller, arn.raw, ns.namespace_name, tables);
		for (auto &table : tables) {
			if (caller.Interpreted()) {
				caller.Call("DeleteTable", Value::STRUCT({{"tableBucketARN", Value(arn.raw)},
				                                          {"namespace", Value(ns.namespace_name)},
				                                          {"name", Value(table.name)}}));
			} else {
				Aws::S3Tables::Model::DeleteTableRequest req;
				req.SetTableBucketARN(arn.raw.c_str());
				req.SetNamespace(ns.namespace_name.c_str());
				req.SetName(table.name.c_str());
				auto outcome = caller.Client().DeleteTable(req);
				if (!outcome.IsSuccess()) {
					ThrowAwsError("DeleteTable", outcome);
				}
			}
			deleted_tables++;
		}
		if (caller.Interpreted()) {
			caller.Call("DeleteNamespace",
			            Value::STRUCT({{"tableBucketARN", Value(arn.raw)}, {"namespace", Value(ns.namespace_name)}}));
		} else {
			Aws::S3Tables::Model::DeleteNamespaceRequest req;
			req.SetTableBucketARN(arn.raw.c_str());
			req.SetNamespace(ns.namespace_name.c_str());
			auto outcome = caller.Client().DeleteNamespace(req);
			if (!outcome.IsSuccess()) {
				ThrowAwsError("DeleteNamespace", outcome);
			}
		}
		deleted_namespaces++;
	}
}

void DeleteBucketFun(ClientContext &context, TableFunctionInput &data_p, DataChunk &output) {
	AwsInstanceBinding aws_binding(DatabaseInstance::GetDatabase(context));
	auto &data = data_p.bind_data->Cast<DeleteBucketBindData>();
	auto &state = data_p.global_state->Cast<OnceState>();
	if (state.done) {
		return;
	}

	auto caller = MakeCaller(context, data.secret_name, data.arn.region);

	idx_t deleted_tables = 0;
	idx_t deleted_namespaces = 0;
	bool sealed = false;
	string warning;

	if (data.dry_run) {
		// Count what a cascade would remove, touching nothing.
		vector<NamespaceRow> namespaces;
		ListAllNamespaces(caller, data.arn.raw, namespaces);
		deleted_namespaces = namespaces.size();
		for (auto &ns : namespaces) {
			vector<TableRow> tables;
			ListNamespaceTables(caller, data.arn.raw, ns.namespace_name, tables);
			deleted_tables += tables.size();
		}
		if (!data.cascade && (deleted_tables > 0 || deleted_namespaces > 0)) {
			warning = "bucket is not empty and cascade := false, so the delete would fail";
		}
		output.data[0].Append(Value("dry_run"));
		output.data[1].Append(Value::BOOLEAN(false));
		output.data[2].Append(Value::BIGINT(NumericCast<int64_t>(deleted_tables)));
		output.data[3].Append(Value::BIGINT(NumericCast<int64_t>(deleted_namespaces)));
		output.data[4].Append(warning.empty() ? Value() : Value(warning));
		output.CheckCardinality(1);
		state.done = true;
		return;
	}

	if (data.cascade) {
		if (data.seal) {
			if (HasBucketPolicy(caller, data.arn.raw)) {
				warning = "table bucket already has a resource policy, so it was not sealed: a concurrent writer "
				          "could add a table while it is being emptied";
			} else if (caller.Interpreted()) {
				auto result = caller.TryCall("PutTableBucketPolicy",
				                             Value::STRUCT({{"tableBucketARN", Value(data.arn.raw)},
				                                            {"resourcePolicy", Value(SealPolicy(data.arn))}}));
				if (result.status.ok) {
					sealed = true;
				} else {
					warning =
					    "could not seal the table bucket (" + result.status.error_code + "): emptying it unsealed";
				}
			} else {
				Aws::S3Tables::Model::PutTableBucketPolicyRequest req;
				req.SetTableBucketARN(data.arn.raw.c_str());
				req.SetResourcePolicy(SealPolicy(data.arn).c_str());
				auto outcome = caller.Client().PutTableBucketPolicy(req);
				if (outcome.IsSuccess()) {
					sealed = true;
				} else {
					// The seal is an optimisation, not a correctness requirement: without it the
					// cascade still empties the bucket, it just races a concurrent writer.
					warning = "could not seal the table bucket (" + FromAws(outcome.GetError().GetExceptionName()) +
					          "): emptying it unsealed";
				}
			}
		}
		try {
			EmptyTableBucket(caller, data.arn, deleted_tables, deleted_namespaces);
		} catch (...) {
			// Leave a surviving bucket exactly as it was found.
			if (sealed) {
				UnsealBucket(caller, data.arn.raw);
			}
			throw;
		}
	}

	if (caller.Interpreted()) {
		auto result = caller.TryCall("DeleteTableBucket", ArnInput(data.arn.raw));
		if (!result.status.ok) {
			if (sealed) {
				UnsealBucket(caller, data.arn.raw);
			}
			throw IOException("S3 Tables DeleteTableBucket failed: %s - %s", result.status.error_code,
			                  result.status.error_message);
		}
	} else {
		Aws::S3Tables::Model::DeleteTableBucketRequest req;
		req.SetTableBucketARN(data.arn.raw.c_str());
		auto outcome = caller.Client().DeleteTableBucket(req);
		if (!outcome.IsSuccess()) {
			if (sealed) {
				UnsealBucket(caller, data.arn.raw);
			}
			ThrowAwsError("DeleteTableBucket", outcome);
		}
	}

	output.data[0].Append(Value("deleted"));
	output.data[1].Append(Value::BOOLEAN(sealed));
	output.data[2].Append(Value::BIGINT(NumericCast<int64_t>(deleted_tables)));
	output.data[3].Append(Value::BIGINT(NumericCast<int64_t>(deleted_namespaces)));
	output.data[4].Append(warning.empty() ? Value() : Value(warning));
	output.CheckCardinality(1);
	state.done = true;
}

} // namespace

//===--------------------------------------------------------------------===//
// Registration
//===--------------------------------------------------------------------===//

void S3TablesFunctions::Register(ExtensionLoader &loader) {
	auto map_vv = LogicalType::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR);
	// Every function takes the optional `secret` kwarg; see ResolveProvider.
	auto with_secret = [](TypedKwargs &options) {
		options.Add("secret", LogicalType::VARCHAR);
	};
	const string category = "s3tables";

	// s3tables_table_buckets() | (region) | (region_list) — bind dispatches on the argument shape.
	TableFunctionSet buckets_set("s3tables_table_buckets");
	buckets_set.AddFunction(TableFunction(FunctionSignature().WithTypedKwargs("options", with_secret), TableBucketsFun,
	                                      TableBucketsBind, TableBucketsInit));
	buckets_set.AddFunction(TableFunction(
	    FunctionSignature().AddPositionalOnly("region", LogicalType::VARCHAR).WithTypedKwargs("options", with_secret),
	    TableBucketsFun, TableBucketsBind, TableBucketsInit));
	buckets_set.AddFunction(TableFunction(FunctionSignature()
	                                          .AddPositionalOnly("regions", LogicalType::LIST(LogicalType::VARCHAR))
	                                          .WithTypedKwargs("options", with_secret),
	                                      TableBucketsFun, TableBucketsBind, TableBucketsInit));
	loader.RegisterFunction(Documented(
	    std::move(buckets_set),
	    "Lists S3 Tables table buckets: in one region, in a list of regions, or without an argument in every "
	    "default region in parallel. A region that answers with an error becomes one row with `error` set.",
	    "FROM s3tables_table_buckets('eu-central-1')", category));

	FunctionSignature namespaces_signature;
	namespaces_signature.AddParameter("table_bucket_arn", LogicalType::VARCHAR).WithTypedKwargs("options", with_secret);
	loader.RegisterFunction(Documented(
	    TableFunction("s3tables_namespaces", std::move(namespaces_signature), NamespacesFun, NamespacesBind,
	                  NamespacesInit),
	    "Lists the namespaces of a table bucket; a namespace is what a schema of the attached catalog maps "
	    "to.",
	    "FROM s3tables_namespaces('arn:aws:s3tables:eu-central-1:123456789012:bucket/my-table-bucket')", category));

	// s3tables_tables(table_bucket_arn) | (table_bucket_arn, namespace)
	TableFunctionSet tables_set("s3tables_tables");
	tables_set.AddFunction(TableFunction(FunctionSignature()
	                                         .AddPositionalOnly("table_bucket_arn", LogicalType::VARCHAR)
	                                         .WithTypedKwargs("options", with_secret),
	                                     TablesFun, TablesBind, TablesInit));
	tables_set.AddFunction(TableFunction(FunctionSignature()
	                                         .AddPositionalOnly("table_bucket_arn", LogicalType::VARCHAR)
	                                         .AddPositionalOnly("namespace", LogicalType::VARCHAR)
	                                         .WithTypedKwargs("options", with_secret),
	                                     TablesFun, TablesBind, TablesInit));
	loader.RegisterFunction(Documented(
	    std::move(tables_set),
	    "Lists the tables of a table bucket, in one namespace or across all of them, with each table's type, ARN "
	    "and timestamps.",
	    "FROM s3tables_tables('arn:aws:s3tables:eu-central-1:123456789012:bucket/my-table-bucket', 'sales')",
	    category));

	FunctionSignature create_signature;
	create_signature.AddParameter("name", LogicalType::VARCHAR).WithTypedKwargs("options", [&](TypedKwargs &options) {
		options.Add("region", LogicalType::VARCHAR)
		    .Add("tags", map_vv)
		    .Add("secret", LogicalType::VARCHAR)
		    // Typed BOOLEAN rather than a string: a value that failed to parse would fall through to
		    // false and create a real bucket.
		    .Add("dry_run", LogicalType::BOOLEAN);
	});
	loader.RegisterFunction(Documented(
	    TableFunction("s3tables_create_table_bucket", std::move(create_signature), CreateBucketFun, CreateBucketBind,
	                  OnceInit),
	    "Creates an S3 Tables table bucket in `region`, tagged with `created-by = duckdb` plus `tags`, and returns "
	    "its ARN and a handle MAP. `dry_run` resolves region and credentials and makes no AWS call.",
	    "FROM s3tables_create_table_bucket('my-table-bucket', region := 'eu-central-1')", category));

	FunctionSignature get_signature;
	get_signature.AddParameter("table_bucket_arn", LogicalType::VARCHAR).WithTypedKwargs("options", with_secret);
	loader.RegisterFunction(Documented(
	    TableFunction("s3tables_get_table_bucket", std::move(get_signature), GetBucketFun, GetBucketBind,
	                  GetBucketInit),
	    "Returns one row for a table bucket given by ARN: name, region, owner account, bucket id, type and creation "
	    "time. Fails with NotFoundException when it does not exist.",
	    "FROM s3tables_get_table_bucket('arn:aws:s3tables:eu-central-1:123456789012:bucket/my-table-bucket')",
	    category));

	FunctionSignature metadata_location_signature;
	metadata_location_signature.AddParameter("table_bucket_arn", LogicalType::VARCHAR)
	    .AddParameter("namespace", LogicalType::VARCHAR)
	    .AddParameter("name", LogicalType::VARCHAR)
	    .WithTypedKwargs("options", with_secret);
	TableFunction metadata_location_fn("s3tables_table_metadata_location", std::move(metadata_location_signature),
	                                   MetadataLocationFun, MetadataLocationBind, GetBucketInit);
	loader.RegisterFunction(Documented(
	    std::move(metadata_location_fn),
	    "Returns where a table's current Iceberg metadata file is, with the warehouse location and version token: "
	    "all an Iceberg reader needs to scan the table without a catalog. `metadata_location` is NULL while the "
	    "table is still being created.",
	    "FROM s3tables_table_metadata_location('arn:aws:s3tables:us-east-1:123456789012:bucket/aws-catalog', 'glue', "
	    "'tables')",
	    category));

	FunctionSignature tags_signature;
	tags_signature.AddParameter("table_bucket_arn", LogicalType::VARCHAR).WithTypedKwargs("options", with_secret);
	loader.RegisterFunction(Documented(
	    TableFunction("s3tables_table_bucket_tags", std::move(tags_signature), TagsFun, TagsBind, TagsInit),
	    "Returns a table bucket's tags as (key, value) rows.",
	    "FROM s3tables_table_bucket_tags('arn:aws:s3tables:eu-central-1:123456789012:bucket/my-table-bucket')",
	    category));

	// Takes the ARN directly, or the handle MAP the external-resource framework passes around.
	auto delete_options = [](TypedKwargs &options) {
		options.Add("cascade", LogicalType::BOOLEAN)
		    .Add("seal", LogicalType::BOOLEAN)
		    .Add("secret", LogicalType::VARCHAR)
		    .Add("dry_run", LogicalType::BOOLEAN);
	};
	TableFunctionSet delete_set("s3tables_delete_table_bucket");
	delete_set.AddFunction(TableFunction(FunctionSignature()
	                                         .AddPositionalOnly("table_bucket_arn", LogicalType::VARCHAR)
	                                         .WithTypedKwargs("options", delete_options),
	                                     DeleteBucketFun, DeleteBucketBind, OnceInit));
	delete_set.AddFunction(TableFunction(
	    FunctionSignature().AddPositionalOnly("handle", map_vv).WithTypedKwargs("options", delete_options),
	    DeleteBucketFun, DeleteBucketBind, OnceInit));
	loader.RegisterFunction(Documented(
	    std::move(delete_set),
	    "Deletes a table bucket given by ARN or handle. AWS only deletes an empty bucket; `cascade := true` first "
	    "deletes every table and namespace. It first tries to seal the bucket against new writes unless "
	    "`seal := false` or a resource policy already exists; sealing failures are reported as warnings. "
	    "`dry_run` counts what a cascade would remove.",
	    "FROM s3tables_delete_table_bucket('arn:aws:s3tables:eu-central-1:123456789012:bucket/my-table-bucket', "
	    "cascade := true)",
	    category));
}

} // namespace duckdb
