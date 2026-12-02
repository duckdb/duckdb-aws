//! Test support for aws_sdk_call: aws_sdk_call_api_tests() runs direct unit tests of the
//! AwsSdkCall C++ API. Until round 4 this file also held aws_sdk_serialization_fixtures(),
//! which built every control-plane call BOTH through the typed aws-sdk-cpp clients (requests
//! captured, nothing sent) and through the interpreter and compared the signed requests -
//! 43/43 operations matched, after which the SDK service libraries were dropped. See the
//! round-4 history for that apparatus; the per-call equivalences it proved are pinned today
//! by the offline dry_run tests (test/sql/aws_sdk_call.test) and the stub response tests
//! (test/sql/env/aws_sdk_call_stub.test, aws_sdk_call_xml_stub.test).

#include "aws_http_client.hpp"
#include "aws_sdk_call.hpp"
#include "aws_sdk_call_functions.hpp"
#include "aws_sdk_endpoint_rules.hpp"
#include "aws_sdk_interpreter.hpp"
#include "aws_client.hpp"
#include "rds/rds_utils.hpp"
#include "utils/utils.hpp"

#include "duckdb.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

#include <aws/core/auth/AWSCredentialsProvider.h>

namespace duckdb {

namespace {

const char *FIXTURE_REGION = "us-east-1";
std::shared_ptr<Aws::Auth::AWSCredentialsProvider> FixtureCredentials() {
	// Static test-vector credentials: deterministic signing, nothing is sent.
	return Aws::MakeShared<Aws::Auth::SimpleAWSCredentialsProvider>(
	    "aws_sdk_fixtures", "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "FIXTURESESSIONTOKEN");
}

//===--------------------------------------------------------------------===//
// aws_sdk_call_api_tests([endpoint :=]): direct unit tests of the AwsSdkCall C++ API
// (aws_sdk_call.hpp). Offline cases always run (resolution, dry_run through both the
// ClientContext and the DatabaseInstance+credentials entries, validation, status Values);
// with `endpoint` pointing at the stub server the execute/pagination/retry cases run too.
//===--------------------------------------------------------------------===//

struct ApiTestRow {
	string test;
	bool pass;
	string detail;
};

struct ApiTestsState : public GlobalTableFunctionState {
	vector<ApiTestRow> rows;
	idx_t cursor = 0;
	bool ran = false;
};

struct ApiTestsBindData : public TableFunctionData {
	string endpoint;
};

unique_ptr<FunctionData> ApiTestsBind(ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &return_types,
                                      vector<Identifier> &names) {
	auto result = make_uniq<ApiTestsBindData>();
	for (auto &np : input.named_parameters) {
		if (StringUtil::CIEquals(np.first.GetIdentifierName(), "endpoint") && !np.second.IsNull()) {
			result->endpoint = StringValue::Get(np.second);
		}
	}
	names.emplace_back("test");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("pass");
	return_types.emplace_back(LogicalType::BOOLEAN);
	names.emplace_back("detail");
	return_types.emplace_back(LogicalType::VARCHAR);
	return std::move(result);
}

unique_ptr<GlobalTableFunctionState> ApiTestsInit(ClientContext &, TableFunctionInitInput &) {
	return make_uniq<ApiTestsState>();
}

//! A test body returns "" on pass and the mismatch on failure; thrown exceptions fail the case.
void RunApiTest(ApiTestsState &state, const string &name, const std::function<string()> &body) {
	ApiTestRow row;
	row.test = name;
	try {
		row.detail = body();
		row.pass = row.detail.empty();
	} catch (std::exception &ex) {
		row.pass = false;
		row.detail = string("exception: ") + ex.what();
	}
	state.rows.push_back(std::move(row));
}

template <class FUN>
string ExpectApiError(FUN &&fun, const string &must_contain) {
	try {
		fun();
	} catch (std::exception &ex) {
		if (StringUtil::Contains(ex.what(), must_contain)) {
			return string();
		}
		return StringUtil::Format("error does not mention '%s': %s", must_contain, ex.what());
	}
	return StringUtil::Format("expected an error mentioning '%s', got none", must_contain);
}

//! The offline dry_run cases pin options.endpoint: the resolver otherwise honors the
//! AWS_ENDPOINT_URL_* environment (by design), which would change the URLs these cases assert
//! whenever the stub-harness env is exported for the whole run.
const char *PINNED_S3TABLES_ENDPOINT = "https://s3tables.us-east-1.amazonaws.com";

Value StructChild(const Value &value, const string &child_name) {
	auto &type = value.type();
	for (idx_t i = 0; i < StructType::GetChildCount(type); i++) {
		if (StructType::GetChildName(type, i).GetIdentifierName() == child_name) {
			return StructValue::GetChildren(value)[i];
		}
	}
	throw InternalException("no struct child named '%s' in test result", child_name);
}

void RunApiTests(ClientContext &context, const ApiTestsBindData &data, ApiTestsState &state) {
	auto maxbuckets_input = Value::STRUCT({{"maxBuckets", Value::INTEGER(2)}});

	RunApiTest(state, "resolve kebab-case", [&] {
		auto op = AwsSdkCall::Resolve(context, "s3tables list-table-buckets");
		return op.operation->name == "ListTableBuckets" ? string() : "resolved to " + op.operation->name;
	});
	RunApiTest(state, "resolve PascalCase", [&] {
		auto op = AwsSdkCall::Resolve(context, "s3tables ListTableBuckets");
		return op.operation->name == "ListTableBuckets" ? string() : "resolved to " + op.operation->name;
	});
	RunApiTest(state, "resolve unknown service throws with candidates", [&] {
		return ExpectApiError([&] { AwsSdkCall::Resolve(context, "nosuchservice list-things"); },
		                      "unknown AWS service");
	});
	RunApiTest(state, "resolve unknown operation suggests the near miss", [&] {
		return ExpectApiError([&] { AwsSdkCall::Resolve(context, "s3tables list-table-bucket"); },
		                      "list-table-buckets");
	});
	RunApiTest(state, "input validation throws before any call", [&] {
		AwsCallOptions options;
		options.dry_run = true;
		return ExpectApiError([&] { AwsSdkCall::Execute(context, "s3tables get-table-bucket", Value(), options); },
		                      "required input member 'tableBucketARN'");
	});
	RunApiTest(state, "dry_run builds and signs, sends nothing", [&] {
		AwsCallOptions options;
		options.dry_run = true;
		options.region = "us-east-1";
		options.endpoint = PINNED_S3TABLES_ENDPOINT;
		auto result = AwsSdkCall::Execute(context, "s3tables list-table-buckets", maxbuckets_input, options);
		if (!result.status.ok || result.status.http_status >= 0) {
			return string("unexpected status");
		}
		if (!result.pages.empty() || !result.pages_json.empty()) {
			return string("dry_run produced pages");
		}
		if (result.request.method != "GET" ||
		    result.request.url != "https://s3tables.us-east-1.amazonaws.com/buckets?maxBuckets=2") {
			return result.request.method + " " + result.request.url;
		}
		bool signed_request = false;
		for (auto &header : result.request.headers) {
			if (StringUtil::CIEquals(header.first, "authorization")) {
				signed_request = StringUtil::StartsWith(header.second, "AWS4-HMAC-SHA256");
			}
		}
		return signed_request ? string() : string("no authorization header");
	});
	RunApiTest(state, "dry_run of the json protocol posts an x-amz-target", [&] {
		AwsCallOptions options;
		options.dry_run = true;
		options.region = "us-east-1";
		auto result = AwsSdkCall::Execute(context, "redshift-serverless list-workgroups", Value(), options);
		if (result.request.method != "POST") {
			return string("method ") + result.request.method;
		}
		for (auto &header : result.request.headers) {
			if (StringUtil::CIEquals(header.first, "x-amz-target")) {
				return header.second == "RedshiftServerless.ListWorkgroups" ? string() : header.second;
			}
		}
		return string("no x-amz-target header");
	});
	RunApiTest(state, "the DatabaseInstance + resolved-credential entry builds the same request", [&] {
		auto op = AwsSdkCall::Resolve(context, "s3tables list-table-buckets");
		AwsCallOptions options;
		options.dry_run = true;
		options.endpoint = PINNED_S3TABLES_ENDPOINT;
		auto credentials = Aws::MakeShared<Aws::Auth::SimpleAWSCredentialsProvider>(
		    "aws_sdk_api_tests", "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY");
		auto result = AwsSdkCall::Execute(DatabaseInstance::GetDatabase(context), op, maxbuckets_input, options,
		                                  credentials, "us-east-1");
		if (result.request.method != "GET" ||
		    result.request.url != "https://s3tables.us-east-1.amazonaws.com/buckets?maxBuckets=2") {
			return result.request.method + " " + result.request.url;
		}
		return string();
	});
	RunApiTest(state, "SigV4 path encoding follows authSchemes/signatureVersion, not the signing name", [&] {
		// Round-5 review F2: a "signing name starts with s3" heuristic mis-signed s3tables
		// and s3outposts, whose metadata is plain v4 (botocore double-encodes their
		// canonical paths). Only signatureVersion s3 (s3) / s3v4 (s3control) - or an
		// explicit authSchemes disableDoubleEncoding - selects the single encoding.
		auto s3tables = AwsSdkCall::Resolve(context, "s3tables list-table-buckets");
		if (!AwsSigningDoubleEncodesPath(*s3tables.model, nullptr)) {
			return string("s3tables must double-encode its canonical path");
		}
		auto s3 = AwsSdkCall::Resolve(context, "s3 list-buckets");
		if (AwsSigningDoubleEncodesPath(*s3.model, nullptr)) {
			return string("s3 must sign the single-encoded path");
		}
		AwsServiceModel s3v4_model; // s3control's metadata shape
		s3v4_model.signature_version = "s3v4";
		if (AwsSigningDoubleEncodesPath(s3v4_model, nullptr)) {
			return string("signatureVersion s3v4 must sign the single-encoded path");
		}
		AwsResolvedEndpoint resolved;
		resolved.has_disable_double_encoding = true;
		resolved.disable_double_encoding = true;
		if (AwsSigningDoubleEncodesPath(*s3tables.model, &resolved)) {
			return string("authSchemes disableDoubleEncoding=true must win over the metadata");
		}
		resolved.disable_double_encoding = false;
		if (!AwsSigningDoubleEncodesPath(*s3.model, &resolved)) {
			return string("authSchemes disableDoubleEncoding=false must win over the metadata");
		}
		return string();
	});
	RunApiTest(state, "the parsed-ruleset cache never serves a ruleset by model address", [&] {
		// Round-5 review F5: the cache was keyed by model POINTER, so a model allocated at a
		// dead model's address inherited its parsed ruleset. Two models built in turn in the
		// same stack slot reproduce the address reuse deterministically.
		auto resolve_with = [](const string &url) {
			AwsServiceModel model;
			model.service_name = "rulesetcachetest";
			model.api_version = "2024-01-01";
			model.endpoint_ruleset_json = R"({"version":"1.0","parameters":{},"rules":[{"type":"endpoint",)"
			                              R"("conditions":[],"endpoint":{"url":")" +
			                              url + R"("}}]})";
			return ResolveAwsEndpointRulesRaw(model, "{}").url;
		};
		auto first = resolve_with("https://first.example.com");
		auto second = resolve_with("https://second.example.com");
		if (first != "https://first.example.com" || second != "https://second.example.com") {
			return "resolved " + first + " then " + second;
		}
		return string();
	});
	RunApiTest(state, "the model cache hands out one stable instance per service", [&] {
		auto a = AwsSdkCall::Resolve(context, "s3tables list-table-buckets");
		auto b = AwsSdkCall::Resolve(context, "s3tables get-table-bucket");
		return a.model.get() == b.model.get() ? string() : string("two instances of one cached model");
	});
	RunApiTest(state, "the RDS connect token is a well-formed rds-db presigned URL", [&] {
		// The shape RDSClient::GeneratePresignedUrl produced, pinned structurally. Byte-level
		// parity with the SDK helper was proven by the round-4 fixture while the RDS client
		// was still linked (normalizing only X-Amz-Date/Signature and the credential-scope
		// date); this keeps guarding the scheme-less host prefix, the connect parameters and
		// the rds-db signing scope now that the SDK client is gone.
		auto token = Rds::GenerateAuthToken(FixtureCredentials(), "db.example.com", 5432, FIXTURE_REGION, "app_user");
		if (!StringUtil::StartsWith(token, "db.example.com:5432/?")) {
			return "unexpected prefix: " + token;
		}
		for (auto expected : {"Action=connect", "DBUser=app_user", "X-Amz-Expires=900",
		                      "X-Amz-Signature=", "X-Amz-Date=", "X-Amz-Security-Token=", "%2Frds-db%2Faws4_request",
		                      "X-Amz-Algorithm=AWS4-HMAC-SHA256"}) {
			if (!StringUtil::Contains(token, expected)) {
				return StringUtil::Format("missing '%s' in %s", expected, token);
			}
		}
		return string();
	});
	RunApiTest(state, "AwsCallStatus::ToValue matches AwsCallStatusType", [&] {
		AwsCallStatus status;
		status.ok = true;
		status.http_status = 200;
		status.request_id = "req";
		status.attempts = 1;
		auto value = status.ToValue();
		if (value.type() != AwsCallStatusType()) {
			return string("type ") + value.type().ToString();
		}
		if (StructChild(value, "ok") != Value::BOOLEAN(true) || !StructChild(value, "code").IsNull()) {
			return string("field values off");
		}
		return string();
	});

	if (data.endpoint.empty()) {
		return;
	}
	// Live cases against the stub server (scripts/aws_sdk_call_test/).
	RunApiTest(state, "execute paginates to the end, typed pages + raw JSON aligned", [&] {
		AwsCallOptions options;
		options.endpoint = data.endpoint;
		options.region = "us-east-1";
		options.json_pages = true; // both representations, to assert their alignment
		auto result = AwsSdkCall::Execute(context, "s3tables list-table-buckets",
		                                  Value::STRUCT({{"maxBuckets", Value::INTEGER(1)}}), options);
		if (!result.status.ok) {
			return string("status: ") + result.status.error_code;
		}
		if (result.pages.size() != 3 || result.pages_json.size() != 3 || result.page_status.size() != 3) {
			return StringUtil::Format("pages %llu / json %llu / status %llu", result.pages.size(),
			                          result.pages_json.size(), result.page_status.size());
		}
		if (result.output != result.pages[0]) {
			return string("output is not the first page");
		}
		auto buckets = StructChild(result.pages[0], "tableBuckets");
		auto first_name = StructChild(ListValue::GetChildren(buckets)[0], "name");
		return first_name == Value("b0") ? string() : "first bucket " + first_name.ToString();
	});
	RunApiTest(state, "a json_pages-only execution builds no typed pages", [&] {
		AwsCallOptions options;
		options.endpoint = data.endpoint;
		options.region = "us-east-1";
		options.typed_pages = false;
		options.json_pages = true;
		auto result = AwsSdkCall::Execute(context, "s3tables list-table-buckets",
		                                  Value::STRUCT({{"maxBuckets", Value::INTEGER(1)}}), options);
		if (!result.status.ok) {
			return string("status: ") + result.status.error_code;
		}
		if (result.pages_json.size() != 3 || result.page_status.size() != 3) {
			return StringUtil::Format("json %llu / status %llu", result.pages_json.size(), result.page_status.size());
		}
		if (!result.pages.empty() || !result.output.IsNull()) {
			return string("typed pages were built anyway");
		}
		return string();
	});
	RunApiTest(state, "an operation without modelled output yields one NULL page", [&] {
		AwsCallOptions options;
		options.endpoint = data.endpoint;
		options.region = "us-east-1";
		auto result = AwsSdkCall::Execute(
		    context, "s3tables delete-table-bucket",
		    Value::STRUCT({{"tableBucketARN", Value("arn:aws:s3tables:us-east-1:123456789012:bucket/x")}}), options);
		if (!result.status.ok || result.status.http_status != 204) {
			return StringUtil::Format("status %d %s", result.status.http_status, result.status.error_code);
		}
		if (result.pages.size() != 1 || !result.pages[0].IsNull()) {
			return string("expected exactly one NULL page");
		}
		return string();
	});
	RunApiTest(state, "a retried success reports the winning attempt", [&] {
		AwsCallOptions options;
		options.endpoint = data.endpoint;
		options.region = "us-east-1";
		auto result = AwsSdkCall::Execute(context, "redshift-serverless get-credentials",
		                                  Value::STRUCT({{"workgroupName", Value("wg-cpp-api")}}), options);
		if (!result.status.ok || result.status.attempts != 2) {
			return StringUtil::Format("ok=%d attempts=%d", result.status.ok, result.status.attempts);
		}
		if (!result.status.error_code.empty() || !result.status.error_message.empty()) {
			return string("stale error fields: ") + result.status.error_code;
		}
		return result.status.request_id == "req-ok" ? string() : "request_id " + result.status.request_id;
	});
	RunApiTest(state, "a service error lands in status (and raises only on request)", [&] {
		AwsCallOptions options;
		options.endpoint = data.endpoint;
		options.region = "us-east-1";
		auto inputs =
		    Value::STRUCT({{"tableBucketARN", Value("arn:aws:s3tables:us-east-1:123456789012:bucket/missing")}});
		auto result = AwsSdkCall::Execute(context, "s3tables get-table-bucket", inputs, options);
		if (result.status.ok || result.status.error_code != "NotFoundException" || result.status.http_status != 404) {
			return StringUtil::Format("status %d %s", result.status.http_status, result.status.error_code);
		}
		if (!result.pages.empty()) {
			return string("error produced pages");
		}
		options.raise_on_error = true;
		return ExpectApiError([&] { AwsSdkCall::Execute(context, "s3tables get-table-bucket", inputs, options); },
		                      "NotFoundException");
	});
}

void ApiTestsExec(ClientContext &context, TableFunctionInput &data_p, DataChunk &output) {
	auto &data = data_p.bind_data->Cast<ApiTestsBindData>();
	auto &state = data_p.global_state->Cast<ApiTestsState>();
	if (!state.ran) {
		RunApiTests(context, data, state);
		state.ran = true;
	}
	idx_t remaining = state.rows.size() - state.cursor;
	idx_t to_emit = MinValue<idx_t>(remaining, STANDARD_VECTOR_SIZE);
	for (idx_t i = 0; i < to_emit; i++) {
		auto &row = state.rows[state.cursor + i];
		output.data[0].SetValue(i, Value(row.test));
		output.data[1].SetValue(i, Value::BOOLEAN(row.pass));
		output.data[2].SetValue(i, row.detail.empty() ? Value(LogicalType::VARCHAR) : Value(row.detail));
	}
	output.SetCardinality(to_emit);
	state.cursor += to_emit;
}

} // namespace

void RegisterAwsSdkCallApiTests(ExtensionLoader &loader) {
	FunctionSignature api_tests_signature;
	api_tests_signature.WithTypedKwargs("options",
	                                    [](TypedKwargs &options) { options.Add("endpoint", LogicalType::VARCHAR); });
	TableFunction api_tests_fn("aws_sdk_call_api_tests", std::move(api_tests_signature), ApiTestsExec, ApiTestsBind,
	                           ApiTestsInit);
	loader.RegisterFunction(Documented(
	    std::move(api_tests_fn),
	    "Test support for the AwsSdkCall C++ API (aws_sdk_call.hpp): runs direct unit tests of Resolve and both "
	    "Execute entry points - dry_run signing, validation, status Values offline, and the execute/pagination/"
	    "retry paths when `endpoint` names a running stub server (scripts/aws_sdk_call_test/).",
	    "FROM aws_sdk_call_api_tests()", "aws_sdk"));
}

} // namespace duckdb
