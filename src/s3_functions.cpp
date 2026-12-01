#include "s3_functions.hpp"
#include "aws_client.hpp"
#include "aws_http_client.hpp"
#include "aws_sdk_call.hpp"
#include "utils/utils.hpp"

#include "duckdb.hpp"
#include "duckdb/common/error_data.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/optional.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/timestamp.hpp"
#include "duckdb/function/function_set.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/main/settings.hpp"

#include <functional>
#include <map>

namespace duckdb {

namespace {

//! See the identically-named helper in cloudformation_functions.cpp: copying by range is exact
//! whether or not the SDK was built with USE_AWS_MEMORY_MANAGEMENT.
string FromAws(const Aws::String &value) {
	return {value.data(), value.size()};
}

//===--------------------------------------------------------------------===//
// Shared plumbing
//===--------------------------------------------------------------------===//

struct S3BindData : public TableFunctionData {
	S3BindData(const char *fn_name_p, const char *action_p) : fn_name(fn_name_p), action(action_p) {
	}
	const char *fn_name;
	const char *action;
	string secret_name;
};

//! Called from init rather than bind so it also stops statements prepared before
//! enable_external_access was switched off.
void CheckExternalAccess(ClientContext &context, const S3BindData &data) {
	if (!Settings::Get<EnableExternalAccessSetting>(context)) {
		throw PermissionException("%s: %s is disabled through configuration", data.fn_name, data.action);
	}
}

struct OnceState : public GlobalTableFunctionState {
	bool done = false;
};

unique_ptr<GlobalTableFunctionState> OnceInit(ClientContext &context, TableFunctionInitInput &input) {
	CheckExternalAccess(context, input.bind_data->Cast<S3BindData>());
	return make_uniq<OnceState>();
}

void AddColumn(vector<LogicalType> &types, vector<Identifier> &names, const char *name, LogicalType type) {
	names.emplace_back(name);
	types.push_back(std::move(type));
}

//! An optional VARCHAR option: absent is "", but an explicit NULL or '' is a mistake worth naming.
string StringOption(TableFunctionBindInput &input, const char *key, const char *fn_name) {
	auto entry = input.named_parameters.find(key);
	if (entry == input.named_parameters.end()) {
		return string();
	}
	if (entry->second.IsNull()) {
		throw InvalidInputException("%s: %s must not be NULL", fn_name, key);
	}
	auto value = StringValue::Get(entry->second);
	if (value.empty()) {
		throw InvalidInputException("%s: %s must not be empty", fn_name, key);
	}
	return value;
}

optional<bool> BoolOption(TableFunctionBindInput &input, const char *key, const char *fn_name) {
	auto entry = input.named_parameters.find(key);
	if (entry == input.named_parameters.end()) {
		return {};
	}
	if (entry->second.IsNull()) {
		throw InvalidInputException("%s: %s must not be NULL", fn_name, key);
	}
	return BooleanValue::Get(entry->second);
}

//! The settings s3_create_bucket and s3_update_bucket share; an absent one is left as it is.
struct BucketSettings {
	optional<bool> versioning;
	optional<bool> block_public_access;
};

BucketSettings SettingsOption(TableFunctionBindInput &input, const char *fn_name) {
	return {BoolOption(input, "versioning", fn_name), BoolOption(input, "block_public_access", fn_name)};
}

//! The `tags` MAP option. A NULL value means "remove this key", which only s3_update_bucket can
//! honour; `allow_unset` is false where there is nothing to remove from.
struct TagOption {
	std::map<string, string> set;
	vector<string> unset;

	bool empty() const {
		return set.empty() && unset.empty();
	}
};

TagOption TagsOption(TableFunctionBindInput &input, const char *fn_name, bool allow_unset) {
	TagOption result;
	auto entry = input.named_parameters.find("tags");
	if (entry == input.named_parameters.end()) {
		return result;
	}
	if (entry->second.IsNull()) {
		throw InvalidInputException("%s: tags must not be NULL", fn_name);
	}
	for (auto &pair : MapValue::GetChildren(entry->second)) {
		auto &kv = StructValue::GetChildren(pair);
		if (kv[0].IsNull()) {
			throw InvalidInputException("%s: tag keys must not be NULL", fn_name);
		}
		auto key = StringValue::Get(kv[0]);
		if (kv[1].IsNull()) {
			if (!allow_unset) {
				throw InvalidInputException("%s: tag '%s' has a NULL value; use '' for an empty value", fn_name, key);
			}
			result.unset.push_back(key);
		} else {
			result.set[key] = StringValue::Get(kv[1]);
		}
	}
	return result;
}

//! A bucket as named by the caller: a bare name, or the handle MAP s3_create_bucket returned. The
//! region is only where the first request goes; see LocateBucket.
struct BucketRef {
	string name;
	string region;
};

BucketRef BucketFromInput(TableFunctionBindInput &input, const char *fn_name) {
	auto &value = input.inputs[0];
	if (value.IsNull()) {
		throw InvalidInputException("%s: the bucket name must not be NULL", fn_name);
	}
	BucketRef result;
	if (value.type().id() == LogicalTypeId::MAP) {
		for (auto &entry : MapValue::GetChildren(value)) {
			auto &kv = StructValue::GetChildren(entry);
			if (kv[0].IsNull() || kv[1].IsNull()) {
				continue;
			}
			auto key = StringValue::Get(kv[0]);
			if (key == "name") {
				result.name = StringValue::Get(kv[1]);
			} else if (key == "region") {
				result.region = StringValue::Get(kv[1]);
			}
		}
		if (result.name.empty()) {
			throw InvalidInputException("%s: handle is missing 'name'", fn_name);
		}
	} else {
		result.name = StringValue::Get(value);
		if (result.name.empty()) {
			throw InvalidInputException("%s: the bucket name must not be empty", fn_name);
		}
	}
	auto region = StringOption(input, "region", fn_name);
	if (!region.empty()) {
		result.region = region;
	}
	return result;
}

Value HandleFor(const string &name, const string &region) {
	vector<Value> keys {Value("name"), Value("region")};
	vector<Value> values {Value(name), Value(region)};
	return Value::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR, std::move(keys), std::move(values));
}

//! Bucket ARNs carry no region, only the partition, which the region prefix determines. Only the
//! public partitions are mapped; the isolated ones are not reachable from here anyway.
string BucketArn(const string &name, const string &region) {
	string partition = "aws";
	if (StringUtil::StartsWith(region, "cn-")) {
		partition = "aws-cn";
	} else if (StringUtil::StartsWith(region, "us-gov-")) {
		partition = "aws-us-gov";
	}
	return "arn:" + partition + ":s3:::" + name;
}

//===--------------------------------------------------------------------===//
// The call path: the model-driven interpreter (AwsSdkCall)
//
// Every S3 control-plane call here goes through the interpreter's 'rest-xml'
// protocol (same signed requests as the SDK's generated client - proven by
// aws_sdk_serialization_fixtures); docs/aws_sdk_call_replacements.md maps each
// site. Object I/O stays in httpfs - only bucket-level calls live here.
//===--------------------------------------------------------------------===//

//! `region` is the caller's choice after the usual resolution order (argument, secret, s3_region,
//! environment, profile); when nothing configured one, the SDK ClientConfiguration's own default
//! (`sdk_default_region`) stands in, as it did on the SDK client path.
struct S3Access {
	std::shared_ptr<Aws::Auth::AWSCredentialsProvider> provider;
	shared_ptr<const AwsServiceModel> model;
	string region;
	string sdk_default_region;

	//! The region the first request of a lookup goes to.
	string StartRegion() const {
		return region.empty() ? sdk_default_region : region;
	}
};

//! Credentials resolve exactly as for the other control-plane functions, so listing, creating and
//! deleting never disagree about who is acting; see FindAwsSecret for the ambiguity rules.
S3Access ResolveAccess(ClientContext &context, const string &secret_name, const string &explicit_region) {
	auto entry = FindAwsSecret(context, secret_name);
	auto &secret = entry->secret->Cast<KeyValueSecret>();
	S3Access access;
	access.provider = CredentialsProviderFromSecret(secret, "S3");
	access.model = AwsSdkCall::Resolve(context, "s3 list-buckets").model;
	WarnOnUserModelOverride(context, *access.model);
	// The ClientConfiguration carries the SDK's own region/profile discovery (env, profile,
	// instance metadata), which remains the last fallback exactly as on the SDK client path.
	auto config = BuildClientConfigWithCa();
	auto requested = explicit_region.empty() ? GetSecretString(secret, "region") : explicit_region;
	access.region = ResolveAwsRegion(context, requested, FromAws(config.profileName));
	access.sdk_default_region = FromAws(config.region);
	return access;
}

struct S3Caller {
	DatabaseInstance &db;
	const S3Access &access;
	string region;

	//! One interpreter call; S3's dual-token paginator is not modelled, so pagination is
	//! always the caller's loop.
	AwsCallResult TryCall(const char *operation, const Value &inputs) const {
		AwsSdkOp op;
		op.model = access.model;
		op.operation = &access.model->RequireOperation(operation);
		AwsCallOptions options;
		return AwsSdkCall::Execute(db, op, inputs, options, access.provider, region);
	}

	//! Same, failing with the uniform "S3 <Op> failed" error.
	AwsCallResult Call(const char *operation, const Value &inputs) const {
		auto result = TryCall(operation, inputs);
		if (!result.status.ok) {
			ThrowS3Error(operation, result.status);
		}
		return result;
	}

	//! Uniform "the AWS call failed" error. HEAD responses carry no body, so no error name
	//! arrives for those; the status code is all there is to report.
	[[noreturn]] static void ThrowS3Error(const char *call, const AwsCallStatus &status) {
		auto name = status.error_code;
		if (name.empty() || name == "HTTP" + std::to_string(status.http_status)) {
			name = "HTTP " + std::to_string(status.http_status);
		}
		throw IOException("S3 %s failed: %s - %s", call, name, status.error_message);
	}
};

S3Caller MakeCaller(ClientContext &context, const S3Access &access, const string &region) {
	return S3Caller {DatabaseInstance::GetDatabase(context), access, region};
}

Value BucketInput(const string &name) {
	return Value::STRUCT({{"Bucket", Value(name)}});
}

//! Bucket names are global, but every call must go to the bucket's own region. HeadBucket from
//! the configured region answers with the real one: in the result when the request was routed
//! right, otherwise in the x-amz-bucket-region header of the refusal.
string LocateBucket(ClientContext &context, const S3Access &access, const string &name) {
	auto caller = MakeCaller(context, access, access.StartRegion());
	auto call = caller.TryCall("HeadBucket", BucketInput(name));
	if (call.status.ok) {
		auto region = StructFieldString(call.output, "BucketRegion");
		return region.empty() ? caller.region : region;
	}
	auto hint = call.response_headers.find("x-amz-bucket-region");
	if (hint != call.response_headers.end() && !hint->second.empty()) {
		return hint->second;
	}
	if (call.status.http_status == 404) {
		throw IOException("S3 HeadBucket failed: NoSuchBucket - bucket '%s' does not exist", name);
	}
	S3Caller::ThrowS3Error("HeadBucket", call.status);
}

//! The bucket's tag set; a bucket without one answers NoSuchTagSet, which is an empty set here.
std::map<string, string> GetTags(const S3Caller &caller, const string &name) {
	auto call = caller.TryCall("GetBucketTagging", BucketInput(name));
	std::map<string, string> result;
	if (!call.status.ok) {
		if (call.status.error_code == "NoSuchTagSet") {
			return result;
		}
		S3Caller::ThrowS3Error("GetBucketTagging", call.status);
	}
	auto tag_set = StructFieldByName(call.output, "TagSet");
	if (!tag_set.IsNull()) {
		for (auto &tag : ListValue::GetChildren(tag_set)) {
			result[StructFieldString(tag, "Key")] = StructFieldString(tag, "Value");
		}
	}
	return result;
}

//! PutBucketTagging replaces the whole set, and an empty set is only expressible as a delete.
void PutTags(const S3Caller &caller, const string &name, const std::map<string, string> &tags) {
	if (tags.empty()) {
		caller.Call("DeleteBucketTagging", BucketInput(name));
		return;
	}
	vector<Value> tag_set;
	for (auto &tag : tags) {
		tag_set.push_back(Value::STRUCT({{"Key", Value(tag.first)}, {"Value", Value(tag.second)}}));
	}
	auto tagging = Value::STRUCT({{"TagSet", Value::LIST(tag_set[0].type(), std::move(tag_set))}});
	caller.Call("PutBucketTagging", Value::STRUCT({{"Bucket", Value(name)}, {"Tagging", std::move(tagging)}}));
}

Value TagsValue(const std::map<string, string> &tags) {
	vector<Value> keys;
	vector<Value> values;
	for (auto &tag : tags) {
		keys.emplace_back(tag.first);
		values.emplace_back(tag.second);
	}
	return Value::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR, std::move(keys), std::move(values));
}

//! S3 versioning cannot be turned off once enabled, only suspended, so false means Suspended.
void PutVersioning(const S3Caller &caller, const string &name, bool enabled) {
	auto configuration = Value::STRUCT({{"Status", Value(enabled ? "Enabled" : "Suspended")}});
	caller.Call("PutBucketVersioning",
	            Value::STRUCT({{"Bucket", Value(name)}, {"VersioningConfiguration", std::move(configuration)}}));
}

//! The versioning status as S3 names it, NULL for a bucket that was never versioned.
Value GetVersioning(const S3Caller &caller, const string &name) {
	auto call = caller.Call("GetBucketVersioning", BucketInput(name));
	auto status = StructFieldByName(call.output, "Status");
	return status.IsNull() ? Value() : Value(StringValue::Get(status));
}

//! All four public-access blocks are set together; partial configurations are deliberately not offered.
void PutPublicAccessBlock(const S3Caller &caller, const string &name, bool blocked) {
	auto blocked_value = Value::BOOLEAN(blocked);
	auto configuration = Value::STRUCT({{"BlockPublicAcls", blocked_value},
	                                    {"IgnorePublicAcls", blocked_value},
	                                    {"BlockPublicPolicy", blocked_value},
	                                    {"RestrictPublicBuckets", blocked_value}});
	caller.Call("PutPublicAccessBlock",
	            Value::STRUCT({{"Bucket", Value(name)}, {"PublicAccessBlockConfiguration", std::move(configuration)}}));
}

//! True only when all four blocks are on; NULL when the bucket has no configuration of its own
//! (the account-level setting, if any, then applies).
Value GetPublicAccessBlock(const S3Caller &caller, const string &name) {
	auto call = caller.TryCall("GetPublicAccessBlock", BucketInput(name));
	if (!call.status.ok) {
		if (call.status.error_code == "NoSuchPublicAccessBlockConfiguration") {
			return Value();
		}
		S3Caller::ThrowS3Error("GetPublicAccessBlock", call.status);
	}
	auto configuration = StructFieldByName(call.output, "PublicAccessBlockConfiguration");
	auto flag = [&](const char *member) {
		auto value = StructFieldByName(configuration, member);
		return !value.IsNull() && BooleanValue::Get(value.DefaultCastAs(LogicalType::BOOLEAN));
	};
	return Value::BOOLEAN(flag("BlockPublicAcls") && flag("IgnorePublicAcls") && flag("BlockPublicPolicy") &&
	                      flag("RestrictPublicBuckets"));
}

//! An object to delete: key + version id, as ListObjectVersions reports them.
using ObjectBatch = vector<pair<string, string>>;

//! Every object version and delete marker, one page at a time. On an unversioned bucket this is
//! every object with version id "null", which DeleteObjects accepts, so one listing serves both
//! kinds of bucket. Each batch is at most 1000 entries, the DeleteObjects limit.
//! ListObjectVersions continues through TWO markers (key + version id), which the interpreter's
//! single-token paginator does not model - this loop is the pagination.
template <class FN>
void ForEachObjectBatch(ClientContext &context, const S3Caller &caller, const string &name, FN &&fn) {
	static constexpr idx_t BATCH_SIZE = 1000;
	string key_marker;
	string version_id_marker;
	while (true) {
		context.InterruptCheck();
		child_list_t<Value> inputs;
		inputs.emplace_back("Bucket", Value(name));
		inputs.emplace_back("MaxKeys", Value::INTEGER(static_cast<int32_t>(BATCH_SIZE)));
		if (!key_marker.empty()) {
			inputs.emplace_back("KeyMarker", Value(key_marker));
		}
		if (!version_id_marker.empty()) {
			inputs.emplace_back("VersionIdMarker", Value(version_id_marker));
		}
		auto call = caller.Call("ListObjectVersions", Value::STRUCT(std::move(inputs)));
		const auto &page = call.output;

		ObjectBatch batch;
		auto flush = [&]() {
			if (!batch.empty()) {
				fn(std::move(batch));
				batch.clear();
			}
		};
		auto collect = [&](const char *member) {
			auto list = StructFieldByName(page, member);
			if (list.IsNull()) {
				return;
			}
			for (auto &entry : ListValue::GetChildren(list)) {
				batch.emplace_back(StructFieldString(entry, "Key"), StructFieldString(entry, "VersionId"));
				if (batch.size() == BATCH_SIZE) {
					flush();
				}
			}
		};
		collect("Versions");
		collect("DeleteMarkers");
		flush();

		auto truncated = StructFieldByName(page, "IsTruncated");
		if (truncated.IsNull() || !BooleanValue::Get(truncated.DefaultCastAs(LogicalType::BOOLEAN))) {
			return;
		}
		auto next_key_marker = StructFieldString(page, "NextKeyMarker");
		auto next_version_id_marker = StructFieldString(page, "NextVersionIdMarker");
		if (next_key_marker == key_marker && next_version_id_marker == version_id_marker) {
			throw IOException("S3 ListObjectVersions returned a repeated continuation marker");
		}
		key_marker = next_key_marker;
		version_id_marker = next_version_id_marker;
	}
}

idx_t CountObjects(ClientContext &context, const S3Caller &caller, const string &name) {
	idx_t count = 0;
	ForEachObjectBatch(context, caller, name, [&](ObjectBatch &&batch) { count += batch.size(); });
	return count;
}

//! Delete everything in the bucket. Partial failures inside one batch are reported per object by
//! S3 rather than as a failed call, so they are checked explicitly; the first one is enough to
//! name, since the usual causes (Object Lock retention, MFA delete) apply to many objects at once.
idx_t EmptyBucket(ClientContext &context, const S3Caller &caller, const string &name) {
	idx_t deleted = 0;
	ForEachObjectBatch(context, caller, name, [&](ObjectBatch &&batch) {
		auto batch_size = batch.size();
		vector<Value> objects;
		for (auto &object : batch) {
			objects.push_back(Value::STRUCT({{"Key", Value(object.first)}, {"VersionId", Value(object.second)}}));
		}
		auto to_delete = Value::STRUCT(
		    {{"Objects", Value::LIST(objects[0].type(), std::move(objects))}, {"Quiet", Value::BOOLEAN(true)}});
		auto call =
		    caller.Call("DeleteObjects", Value::STRUCT({{"Bucket", Value(name)}, {"Delete", std::move(to_delete)}}));
		auto errors = StructFieldByName(call.output, "Errors");
		if (!errors.IsNull() && !ListValue::GetChildren(errors).empty()) {
			const auto &first = ListValue::GetChildren(errors)[0];
			throw IOException(
			    "S3 DeleteObjects failed for %llu of %llu objects after deleting %llu; first: '%s' %s - %s",
			    idx_t(ListValue::GetChildren(errors).size()), idx_t(batch_size), deleted,
			    StructFieldString(first, "Key"), StructFieldString(first, "Code"), StructFieldString(first, "Message"));
		}
		deleted += batch_size;
	});
	return deleted;
}

//===--------------------------------------------------------------------===//
// s3_buckets([region :=, secret :=])
//
// ListBuckets, paginated. Pagination also makes ListBuckets return BucketRegion, avoiding a
// per-bucket lookup.
//===--------------------------------------------------------------------===//

struct S3BucketsBindData : public S3BindData {
	S3BucketsBindData() : S3BindData("s3_buckets", "listing S3 buckets") {
	}
	string region;
};

struct S3BucketsState : public GlobalTableFunctionState {
	//! Resolved once at init; the caller's region never moves (ListBuckets is account-level).
	unique_ptr<S3Access> access;
	//! The requested BucketRegion filter; "" lists every region.
	string region_filter;
	//! The current page's buckets and the cursor into them.
	vector<Value> buckets;
	idx_t cursor = 0;
	string continuation_token;
	bool finished = false;
};

unique_ptr<FunctionData> S3BucketsBind(ClientContext &, TableFunctionBindInput &input,
                                       vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto result = make_uniq<S3BucketsBindData>();
	result->region = StringOption(input, "region", result->fn_name);
	result->secret_name = StringOption(input, "secret", result->fn_name);

	AddColumn(return_types, names, "name", LogicalType::VARCHAR);
	AddColumn(return_types, names, "region", LogicalType::VARCHAR);
	AddColumn(return_types, names, "created_at", LogicalType::TIMESTAMP_TZ);
	return std::move(result);
}

unique_ptr<GlobalTableFunctionState> S3BucketsInit(ClientContext &context, TableFunctionInitInput &input) {
	auto &data = input.bind_data->Cast<S3BucketsBindData>();
	CheckExternalAccess(context, data);
	AwsInstanceBinding aws_binding(DatabaseInstance::GetDatabase(context));

	auto result = make_uniq<S3BucketsState>();
	result->access = make_uniq<S3Access>(ResolveAccess(context, data.secret_name, data.region));
	// A configured endpoint region must not silently restrict an account-wide listing.
	result->region_filter = data.region;
	return std::move(result);
}

void S3BucketsFun(ClientContext &context, TableFunctionInput &input, DataChunk &output) {
	AwsInstanceBinding aws_binding(DatabaseInstance::GetDatabase(context));
	auto &state = input.global_state->Cast<S3BucketsState>();
	auto caller = MakeCaller(context, *state.access, state.access->StartRegion());

	while (state.cursor == state.buckets.size()) {
		if (state.finished) {
			return;
		}
		context.InterruptCheck();
		child_list_t<Value> inputs;
		inputs.emplace_back("MaxBuckets", Value::INTEGER(1000));
		if (!state.region_filter.empty()) {
			inputs.emplace_back("BucketRegion", Value(state.region_filter));
		}
		if (!state.continuation_token.empty()) {
			inputs.emplace_back("ContinuationToken", Value(state.continuation_token));
		}
		// paginate := false in spirit: the loop here streams page by page, so each call must
		// return one page. The input token advances manually.
		AwsSdkOp op;
		op.model = state.access->model;
		op.operation = &state.access->model->RequireOperation("ListBuckets");
		AwsCallOptions options;
		options.paginate = false;
		auto call = AwsSdkCall::Execute(caller.db, op, Value::STRUCT(std::move(inputs)), options,
		                                state.access->provider, caller.region);
		if (!call.status.ok) {
			S3Caller::ThrowS3Error("ListBuckets", call.status);
		}
		auto token = StructFieldString(call.output, "ContinuationToken");
		state.finished = token.empty();
		if (!state.finished && token == state.continuation_token) {
			throw IOException("S3 ListBuckets returned a repeated continuation token");
		}
		state.continuation_token = token;
		auto buckets = StructFieldByName(call.output, "Buckets");
		state.buckets = buckets.IsNull() ? vector<Value>() : ListValue::GetChildren(buckets);
		state.cursor = 0;
	}

	auto count = MinValue<idx_t>(state.buckets.size() - state.cursor, STANDARD_VECTOR_SIZE);
	for (idx_t i = 0; i < count; i++) {
		const auto &bucket = state.buckets[state.cursor + i];
		auto name = StructFieldByName(bucket, "Name");
		auto region = StructFieldByName(bucket, "BucketRegion");
		auto created = StructFieldByName(bucket, "CreationDate");
		output.data[0].Append(name);
		output.data[1].Append(region);
		output.data[2].Append(created);
	}
	output.CheckCardinality(count);
	state.cursor += count;
}

//===--------------------------------------------------------------------===//
// s3_create_bucket(name [, region :=, tags :=, versioning :=, block_public_access :=, secret :=, dry_run :=])
//
// CreateBucket, then the configuration S3 only accepts as separate calls. The `handle` column is
// the MAP every `name | handle` function takes in place of the name; it carries the region because
// an S3 bucket ARN, unlike a table bucket ARN, does not.
//===--------------------------------------------------------------------===//

struct CreateBucketBindData : public S3BindData {
	CreateBucketBindData() : S3BindData("s3_create_bucket", "creating S3 buckets") {
	}
	string name;
	string region;
	std::map<string, string> tags;
	BucketSettings settings;
	bool dry_run = false;
};

unique_ptr<FunctionData> CreateBucketBind(ClientContext &, TableFunctionBindInput &input,
                                          vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto result = make_uniq<CreateBucketBindData>();
	auto fn_name = result->fn_name;
	if (input.inputs[0].IsNull()) {
		throw InvalidInputException("%s: the bucket name must not be NULL", fn_name);
	}
	result->name = StringValue::Get(input.inputs[0]);
	if (result->name.empty()) {
		throw InvalidInputException("%s: the bucket name must not be empty", fn_name);
	}
	result->region = StringOption(input, "region", fn_name);
	result->secret_name = StringOption(input, "secret", fn_name);
	result->tags = TagsOption(input, fn_name, false).set;
	result->settings = SettingsOption(input, fn_name);
	result->dry_run = BoolOption(input, "dry_run", fn_name).value_or(false);

	AddColumn(return_types, names, "handle", LogicalType::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR));
	AddColumn(return_types, names, "name", LogicalType::VARCHAR);
	AddColumn(return_types, names, "region", LogicalType::VARCHAR);
	AddColumn(return_types, names, "arn", LogicalType::VARCHAR);
	return std::move(result);
}

void CreateBucketFun(ClientContext &context, TableFunctionInput &input, DataChunk &output) {
	AwsInstanceBinding aws_binding(DatabaseInstance::GetDatabase(context));
	auto &data = input.bind_data->Cast<CreateBucketBindData>();
	auto &state = input.global_state->Cast<OnceState>();
	if (state.done) {
		return;
	}
	state.done = true;

	auto access = ResolveAccess(context, data.secret_name, data.region);
	// The SDK would quietly fall back to us-east-1; a bucket is too durable to place by accident.
	if (access.region.empty()) {
		throw InvalidInputException(
		    "%s: no region resolved; pass region :=, set REGION on the secret, or set s3_region / AWS_REGION",
		    data.fn_name);
	}
	const auto &region = access.region;

	if (data.dry_run) {
		// Nothing above this point mutates; stop here and leave handle and ARN NULL, since no
		// bucket exists to name (the same contract s3tables_create_table_bucket's dry_run has).
		output.data[0].Append(Value(LogicalType::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR)));
		output.data[1].Append(Value(data.name));
		output.data[2].Append(Value(region));
		output.data[3].Append(Value());
		output.CheckCardinality(1);
		return;
	}

	auto caller = MakeCaller(context, access, region);
	// In us-east-1 CreateBucket answers 200 for a bucket the account already owns, where every other
	// region answers BucketAlreadyOwnedByYou. Taken at face value this call would reconfigure, and on
	// a later failure delete, a bucket it did not create. So the name is probed first there, and only
	// a clean NoSuchBucket proceeds. A creator racing between probe and create is not covered.
	if (region == "us-east-1") {
		auto probe = caller.TryCall("HeadBucket", BucketInput(data.name));
		if (probe.status.ok) {
			throw IOException("S3 CreateBucket refused: bucket '%s' already exists", data.name);
		}
		if (probe.status.http_status != 404) {
			throw IOException(
			    "S3 CreateBucket refused: bucket '%s' may already exist (HeadBucket answered HTTP %d, not "
			    "404) and us-east-1 would reuse it",
			    data.name, probe.status.http_status);
		}
	}
	child_list_t<Value> create_inputs;
	create_inputs.emplace_back("Bucket", Value(data.name));
	// us-east-1 is the one region that must be asked for by omitting the LocationConstraint.
	if (region != "us-east-1") {
		create_inputs.emplace_back("CreateBucketConfiguration", Value::STRUCT({{"LocationConstraint", Value(region)}}));
	}
	caller.Call("CreateBucket", Value::STRUCT(std::move(create_inputs)));

	// Provenance, so a bucket can say what made it long after this instance is gone; see the same
	// in s3tables_create_table_bucket. Caller-supplied tags win.
	auto tags = data.tags;
	tags.emplace("created-by", "duckdb");
	tags.emplace("duckdb-version", DuckDB::LibraryVersion());
	try {
		PutTags(caller, data.name, tags);
		if (data.settings.versioning.value_or(false)) {
			PutVersioning(caller, data.name, true);
		}
		if (data.settings.block_public_access) {
			PutPublicAccessBlock(caller, data.name, *data.settings.block_public_access);
		}
	} catch (std::exception &ex) {
		// A bucket that exists but is not what was asked for is worse than none, and this one is
		// empty and ours (see the us-east-1 probe above), so remove it: a retry after fixing the
		// cause then does not trip over BucketAlreadyOwnedByYou.
		auto cleanup = caller.TryCall("DeleteBucket", BucketInput(data.name));
		if (!cleanup.status.ok) {
			ErrorData error(ex);
			throw IOException("%s; bucket '%s' was created but could not be removed again (%s)", error.RawMessage(),
			                  data.name, cleanup.status.error_code);
		}
		throw;
	}

	output.data[0].Append(HandleFor(data.name, region));
	output.data[1].Append(Value(data.name));
	output.data[2].Append(Value(region));
	output.data[3].Append(Value(BucketArn(data.name, region)));
	output.CheckCardinality(1);
}

//===--------------------------------------------------------------------===//
// s3_get_bucket(name | handle [, region :=, secret :=])
//
// HeadBucket, then versioning and the public-access block, so an s3_update_bucket change can be
// verified without the console (tags are in s3_bucket_tags).
//===--------------------------------------------------------------------===//

struct BucketBindData : public S3BindData {
	BucketBindData(const char *fn_name, const char *action) : S3BindData(fn_name, action) {
	}
	BucketRef bucket;
};

unique_ptr<FunctionData> GetBucketBind(ClientContext &, TableFunctionBindInput &input,
                                       vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto result = make_uniq<BucketBindData>("s3_get_bucket", "reading S3 bucket configuration");
	result->bucket = BucketFromInput(input, result->fn_name);
	result->secret_name = StringOption(input, "secret", result->fn_name);

	AddColumn(return_types, names, "name", LogicalType::VARCHAR);
	AddColumn(return_types, names, "region", LogicalType::VARCHAR);
	AddColumn(return_types, names, "arn", LogicalType::VARCHAR);
	AddColumn(return_types, names, "versioning", LogicalType::VARCHAR);
	AddColumn(return_types, names, "block_public_access", LogicalType::BOOLEAN);
	return std::move(result);
}

void GetBucketFun(ClientContext &context, TableFunctionInput &input, DataChunk &output) {
	AwsInstanceBinding aws_binding(DatabaseInstance::GetDatabase(context));
	auto &data = input.bind_data->Cast<BucketBindData>();
	auto &state = input.global_state->Cast<OnceState>();
	if (state.done) {
		return;
	}
	state.done = true;

	auto access = ResolveAccess(context, data.secret_name, data.bucket.region);
	auto region = LocateBucket(context, access, data.bucket.name);
	auto caller = MakeCaller(context, access, region);

	output.data[0].Append(Value(data.bucket.name));
	output.data[1].Append(Value(region));
	output.data[2].Append(Value(BucketArn(data.bucket.name, region)));
	output.data[3].Append(GetVersioning(caller, data.bucket.name));
	output.data[4].Append(GetPublicAccessBlock(caller, data.bucket.name));
	output.CheckCardinality(1);
}

//===--------------------------------------------------------------------===//
// s3_bucket_tags(name | handle [, region :=, secret :=])
//
// GetBucketTagging as (key, value) rows.
//===--------------------------------------------------------------------===//

struct TagsState : public GlobalTableFunctionState {
	vector<std::pair<string, string>> rows;
	idx_t cursor = 0;
	bool ran = false;
};

unique_ptr<GlobalTableFunctionState> TagsInit(ClientContext &context, TableFunctionInitInput &input) {
	CheckExternalAccess(context, input.bind_data->Cast<S3BindData>());
	return make_uniq<TagsState>();
}

unique_ptr<FunctionData> BucketTagsBind(ClientContext &, TableFunctionBindInput &input,
                                        vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto result = make_uniq<BucketBindData>("s3_bucket_tags", "reading S3 bucket tags");
	result->bucket = BucketFromInput(input, result->fn_name);
	result->secret_name = StringOption(input, "secret", result->fn_name);

	AddColumn(return_types, names, "key", LogicalType::VARCHAR);
	AddColumn(return_types, names, "value", LogicalType::VARCHAR);
	return std::move(result);
}

void BucketTagsFun(ClientContext &context, TableFunctionInput &input, DataChunk &output) {
	AwsInstanceBinding aws_binding(DatabaseInstance::GetDatabase(context));
	auto &data = input.bind_data->Cast<BucketBindData>();
	auto &state = input.global_state->Cast<TagsState>();

	if (!state.ran) {
		auto access = ResolveAccess(context, data.secret_name, data.bucket.region);
		auto region = LocateBucket(context, access, data.bucket.name);
		auto caller = MakeCaller(context, access, region);
		for (auto &tag : GetTags(caller, data.bucket.name)) {
			state.rows.emplace_back(tag.first, tag.second);
		}
		state.ran = true;
	}

	idx_t remaining = state.rows.size() - state.cursor;
	idx_t to_emit = MinValue<idx_t>(remaining, STANDARD_VECTOR_SIZE);
	for (idx_t i = 0; i < to_emit; i++) {
		auto &row = state.rows[state.cursor + i];
		output.data[0].Append(Value(row.first));
		output.data[1].Append(Value(row.second));
	}
	output.CheckCardinality(to_emit);
	state.cursor += to_emit;
}

//===--------------------------------------------------------------------===//
// s3_update_bucket(name | handle [, tags :=, versioning :=, block_public_access :=, region :=, secret :=, dry_run :=])
//
// S3 has no UpdateBucket; this is the three Put calls behind the settings s3_create_bucket
// accepts, in the order tags, versioning, public-access block. A failure stops there and leaves
// the earlier changes in place; the error names the call that failed. Tags merge into the existing
// set rather than replace it, so updating one tag does not silently drop the provenance tags; a
// NULL value removes a key.
//===--------------------------------------------------------------------===//

struct UpdateBucketBindData : public BucketBindData {
	UpdateBucketBindData() : BucketBindData("s3_update_bucket", "updating S3 buckets") {
	}
	TagOption tags;
	BucketSettings settings;
	bool dry_run = false;
};

unique_ptr<FunctionData> UpdateBucketBind(ClientContext &, TableFunctionBindInput &input,
                                          vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto result = make_uniq<UpdateBucketBindData>();
	auto fn_name = result->fn_name;
	result->bucket = BucketFromInput(input, fn_name);
	result->secret_name = StringOption(input, "secret", fn_name);
	result->tags = TagsOption(input, fn_name, true);
	result->settings = SettingsOption(input, fn_name);
	result->dry_run = BoolOption(input, "dry_run", fn_name).value_or(false);

	if (result->tags.empty() && !result->settings.versioning && !result->settings.block_public_access) {
		throw InvalidInputException(
		    "%s: no change requested; pass a non-empty tags :=, versioning := or block_public_access :=", fn_name);
	}

	AddColumn(return_types, names, "status", LogicalType::VARCHAR);
	AddColumn(return_types, names, "name", LogicalType::VARCHAR);
	AddColumn(return_types, names, "region", LogicalType::VARCHAR);
	AddColumn(return_types, names, "tags", LogicalType::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR));
	AddColumn(return_types, names, "versioning", LogicalType::VARCHAR);
	AddColumn(return_types, names, "block_public_access", LogicalType::BOOLEAN);
	return std::move(result);
}

void UpdateBucketFun(ClientContext &context, TableFunctionInput &input, DataChunk &output) {
	AwsInstanceBinding aws_binding(DatabaseInstance::GetDatabase(context));
	auto &data = input.bind_data->Cast<UpdateBucketBindData>();
	auto &state = input.global_state->Cast<OnceState>();
	if (state.done) {
		return;
	}
	state.done = true;

	auto access = ResolveAccess(context, data.secret_name, data.bucket.region);
	auto region = LocateBucket(context, access, data.bucket.name);
	auto caller = MakeCaller(context, access, region);
	const auto &name = data.bucket.name;

	// Untouched settings come back NULL, so the row only states what this call decided.
	Value tags_out(LogicalType::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR));
	Value versioning_out;
	Value block_public_access_out;

	if (!data.tags.empty()) {
		auto tags = GetTags(caller, name);
		for (auto &tag : data.tags.set) {
			tags[tag.first] = tag.second;
		}
		for (auto &key : data.tags.unset) {
			tags.erase(key);
		}
		if (!data.dry_run) {
			PutTags(caller, name, tags);
		}
		tags_out = TagsValue(tags);
	}
	if (data.settings.versioning) {
		if (!data.dry_run) {
			PutVersioning(caller, name, *data.settings.versioning);
		}
		versioning_out = Value(*data.settings.versioning ? "Enabled" : "Suspended");
	}
	if (data.settings.block_public_access) {
		if (!data.dry_run) {
			PutPublicAccessBlock(caller, name, *data.settings.block_public_access);
		}
		block_public_access_out = Value::BOOLEAN(*data.settings.block_public_access);
	}

	output.data[0].Append(Value(data.dry_run ? "dry_run" : "updated"));
	output.data[1].Append(Value(name));
	output.data[2].Append(Value(region));
	output.data[3].Append(tags_out);
	output.data[4].Append(versioning_out);
	output.data[5].Append(block_public_access_out);
	output.CheckCardinality(1);
}

//===--------------------------------------------------------------------===//
// s3_delete_bucket(name | handle [, cascade :=, region :=, secret :=, dry_run :=])
//
// DeleteBucket only succeeds on an empty bucket and AWS offers no force flag, so emptying it is
// a client-side cascade: list every version and delete marker, DeleteObjects them in batches,
// then DeleteBucket. Unlike s3tables_delete_table_bucket there is no seal step: a Deny bucket
// policy would also lock out the owner if this process died mid-way, and overwriting an existing
// policy is not ours to do. A writer racing the cascade makes the final DeleteBucket fail with
// BucketNotEmpty; the objects already deleted are gone, which the error says.
//===--------------------------------------------------------------------===//

struct DeleteBucketBindData : public BucketBindData {
	DeleteBucketBindData() : BucketBindData("s3_delete_bucket", "deleting S3 buckets") {
	}
	bool cascade = false;
	bool dry_run = false;
};

unique_ptr<FunctionData> DeleteBucketBind(ClientContext &, TableFunctionBindInput &input,
                                          vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto result = make_uniq<DeleteBucketBindData>();
	auto fn_name = result->fn_name;
	result->bucket = BucketFromInput(input, fn_name);
	result->secret_name = StringOption(input, "secret", fn_name);
	result->cascade = BoolOption(input, "cascade", fn_name).value_or(false);
	result->dry_run = BoolOption(input, "dry_run", fn_name).value_or(false);

	AddColumn(return_types, names, "status", LogicalType::VARCHAR);
	AddColumn(return_types, names, "name", LogicalType::VARCHAR);
	AddColumn(return_types, names, "region", LogicalType::VARCHAR);
	AddColumn(return_types, names, "deleted_objects", LogicalType::BIGINT);
	AddColumn(return_types, names, "warning", LogicalType::VARCHAR);
	return std::move(result);
}

void DeleteBucketFun(ClientContext &context, TableFunctionInput &input, DataChunk &output) {
	AwsInstanceBinding aws_binding(DatabaseInstance::GetDatabase(context));
	auto &data = input.bind_data->Cast<DeleteBucketBindData>();
	auto &state = input.global_state->Cast<OnceState>();
	if (state.done) {
		return;
	}
	state.done = true;

	auto access = ResolveAccess(context, data.secret_name, data.bucket.region);
	auto region = LocateBucket(context, access, data.bucket.name);
	auto caller = MakeCaller(context, access, region);
	const auto &name = data.bucket.name;

	idx_t deleted_objects = 0;
	string warning;

	if (data.dry_run) {
		deleted_objects = CountObjects(context, caller, name);
		if (!data.cascade && deleted_objects > 0) {
			warning = "bucket is not empty and cascade := false, so the delete would fail";
		}
		output.data[0].Append(Value("dry_run"));
		output.data[1].Append(Value(name));
		output.data[2].Append(Value(region));
		output.data[3].Append(Value::BIGINT(NumericCast<int64_t>(deleted_objects)));
		output.data[4].Append(warning.empty() ? Value() : Value(warning));
		output.CheckCardinality(1);
		return;
	}

	if (data.cascade) {
		deleted_objects = EmptyBucket(context, caller, name);
	}

	auto outcome = caller.TryCall("DeleteBucket", BucketInput(name));
	if (!outcome.status.ok) {
		if (deleted_objects > 0) {
			throw IOException("S3 DeleteBucket failed after %llu objects were deleted: %s - %s", deleted_objects,
			                  outcome.status.error_code, outcome.status.error_message);
		}
		S3Caller::ThrowS3Error("DeleteBucket", outcome.status);
	}

	output.data[0].Append(Value("deleted"));
	output.data[1].Append(Value(name));
	output.data[2].Append(Value(region));
	output.data[3].Append(Value::BIGINT(NumericCast<int64_t>(deleted_objects)));
	output.data[4].Append(Value());
	output.CheckCardinality(1);
}

TableFunctionSet BucketFunctionSet(const char *name, const std::function<void(TypedKwargs &)> &options,
                                   table_function_t function, table_function_bind_t bind,
                                   table_function_init_global_t init) {
	auto map_vv = LogicalType::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR);
	TableFunctionSet set(name);
	set.AddFunction(TableFunction(
	    FunctionSignature().AddPositionalOnly("name", LogicalType::VARCHAR).WithTypedKwargs("options", options),
	    function, bind, init));
	set.AddFunction(
	    TableFunction(FunctionSignature().AddPositionalOnly("handle", map_vv).WithTypedKwargs("options", options),
	                  function, bind, init));
	return set;
}

} // namespace

//===--------------------------------------------------------------------===//
// Registration
//===--------------------------------------------------------------------===//

void S3Functions::Register(ExtensionLoader &loader) {
	auto map_vv = LogicalType::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR);
	auto with_region_secret = [](TypedKwargs &options) {
		options.Add("region", LogicalType::VARCHAR).Add("secret", LogicalType::VARCHAR);
	};
	const string category = "s3";

	loader.RegisterFunction(Documented(
	    TableFunction("s3_buckets", FunctionSignature().WithTypedKwargs("options", with_region_secret), S3BucketsFun,
	                  S3BucketsBind, S3BucketsInit),
	    "Lists the general-purpose S3 buckets the account owns, with each bucket's region and creation time. "
	    "`region` filters to one region; without it every region in the partition is listed.",
	    "FROM s3_buckets(region := 'eu-central-1')", category));

	FunctionSignature create_signature;
	create_signature.AddParameter("name", LogicalType::VARCHAR).WithTypedKwargs("options", [&](TypedKwargs &options) {
		options.Add("region", LogicalType::VARCHAR)
		    .Add("tags", map_vv)
		    .Add("versioning", LogicalType::BOOLEAN)
		    .Add("block_public_access", LogicalType::BOOLEAN)
		    .Add("secret", LogicalType::VARCHAR)
		    // Typed BOOLEAN rather than a string: a value that failed to parse would fall through to
		    // false and create a real bucket.
		    .Add("dry_run", LogicalType::BOOLEAN);
	});
	loader.RegisterFunction(Documented(
	    TableFunction("s3_create_bucket", std::move(create_signature), CreateBucketFun, CreateBucketBind, OnceInit),
	    "Creates a general-purpose S3 bucket in `region`, tags it with `created-by = duckdb` plus `tags`, and "
	    "optionally enables versioning and blocks public access. Returns a handle MAP the other s3_* functions "
	    "accept in place of the name. `dry_run` resolves region and credentials and makes no S3 call.",
	    "FROM s3_create_bucket('my-bucket', region := 'eu-central-1', versioning := true, tags := MAP {'team': "
	    "'data'})",
	    category));

	loader.RegisterFunction(
	    Documented(BucketFunctionSet("s3_get_bucket", with_region_secret, GetBucketFun, GetBucketBind, OnceInit),
	               "Returns one row for a bucket given by name or handle: its region as S3 reports it, ARN, "
	               "versioning status and whether all public access is blocked. Fails with NoSuchBucket when the "
	               "bucket does not exist.",
	               "FROM s3_get_bucket('my-bucket')", category));
	loader.RegisterFunction(
	    Documented(BucketFunctionSet("s3_bucket_tags", with_region_secret, BucketTagsFun, BucketTagsBind, TagsInit),
	               "Returns a bucket's tags as (key, value) rows; zero rows for an untagged bucket.",
	               "FROM s3_bucket_tags('my-bucket')", category));

	auto update_options = [map_vv](TypedKwargs &options) {
		options.Add("tags", map_vv)
		    .Add("versioning", LogicalType::BOOLEAN)
		    .Add("block_public_access", LogicalType::BOOLEAN)
		    .Add("region", LogicalType::VARCHAR)
		    .Add("secret", LogicalType::VARCHAR)
		    .Add("dry_run", LogicalType::BOOLEAN);
	};
	loader.RegisterFunction(Documented(
	    BucketFunctionSet("s3_update_bucket", update_options, UpdateBucketFun, UpdateBucketBind, OnceInit),
	    "Changes a bucket's tags, versioning and public-access block, in that order; pass non-empty tags or a setting. "
	    "`tags` merges into the existing set and a NULL value removes a key; `versioning := false` suspends, since "
	    "S3 cannot disable versioning. `dry_run` reports the result without writing.",
	    "FROM s3_update_bucket('my-bucket', tags := MAP {'owner': NULL}, block_public_access := true)", category));

	auto delete_options = [](TypedKwargs &options) {
		options.Add("cascade", LogicalType::BOOLEAN)
		    .Add("region", LogicalType::VARCHAR)
		    .Add("secret", LogicalType::VARCHAR)
		    .Add("dry_run", LogicalType::BOOLEAN);
	};
	loader.RegisterFunction(Documented(
	    BucketFunctionSet("s3_delete_bucket", delete_options, DeleteBucketFun, DeleteBucketBind, OnceInit),
	    "Deletes a bucket given by name or handle. S3 only deletes an empty bucket; `cascade := true` first removes "
	    "every object version and delete marker, irreversibly. `dry_run` counts what a cascade would remove.",
	    "FROM s3_delete_bucket('my-bucket', cascade := true)", category));
}

} // namespace duckdb
