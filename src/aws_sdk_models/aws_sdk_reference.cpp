//! Test support for aws_sdk_call: aws_sdk_call_api_tests() runs direct unit tests of the
//! AwsSdkCall C++ API. The per-call request equivalences between the interpreter and the
//! AWS SDK's generated clients are pinned by the offline dry_run tests
//! (test/sql/aws_sdk_call.test) and the stub response tests (test/sql/env/aws_sdk_call_stub.test,
//! aws_sdk_call_xml_stub.test); the conformance harness under scripts/aws_sdk_call_conformance
//! checks the serializers against botocore.

#include "aws_http_client.hpp"
#include "aws_sdk_call.hpp"
#include "aws_sdk_call_functions.hpp"
#include "aws_sdk_endpoint_rules.hpp"
#include "aws_sdk_interpreter.hpp"
#include "aws_client.hpp"
#include "utils/utils.hpp"

#include "duckdb.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/function/table_function_input.hpp"

namespace duckdb {

namespace {

const char *FIXTURE_REGION = "us-east-1";
AwsCredentialsSource FixtureCredentials() {
	// Static test-vector credentials: deterministic signing, nothing is sent.
	aws_sigv4::Credentials fixture;
	fixture.access_key_id = "AKIDEXAMPLE";
	fixture.secret_access_key = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
	fixture.session_token = "FIXTURESESSIONTOKEN";
	return [fixture]() {
		return fixture;
	};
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
	RunApiTest(state, "a signed operation with an empty credentials source fails before send", [&] {
		// A provider that resolves to nothing (an exhausted chain at call time): the request
		// must not go out unsigned - dry_run exercises the same build+sign path.
		auto op = AwsSdkCall::Resolve(context, "s3tables list-table-buckets");
		AwsCallOptions options;
		options.dry_run = true;
		options.endpoint = PINNED_S3TABLES_ENDPOINT;
		AwsCredentialsSource empty_credentials = []() {
			return aws_sigv4::Credentials();
		};
		return ExpectApiError(
		    [&] {
			    AwsSdkCall::Execute(DatabaseInstance::GetDatabase(context), op, maxbuckets_input, options,
			                        empty_credentials, "us-east-1");
		    },
		    "resolved credentials are empty");
	});
	RunApiTest(state, "the DatabaseInstance + resolved-credential entry builds the same request", [&] {
		auto op = AwsSdkCall::Resolve(context, "s3tables list-table-buckets");
		AwsCallOptions options;
		options.dry_run = true;
		options.endpoint = PINNED_S3TABLES_ENDPOINT;
		aws_sigv4::Credentials fixture;
		fixture.access_key_id = "AKIDEXAMPLE";
		fixture.secret_access_key = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
		AwsCredentialsSource credentials = [fixture]() {
			return fixture;
		};
		auto result = AwsSdkCall::Execute(DatabaseInstance::GetDatabase(context), op, maxbuckets_input, options,
		                                  credentials, "us-east-1");
		if (result.request.method != "GET" ||
		    result.request.url != "https://s3tables.us-east-1.amazonaws.com/buckets?maxBuckets=2") {
			return result.request.method + " " + result.request.url;
		}
		return string();
	});
	RunApiTest(state, "SigV4 path encoding follows authSchemes/signatureVersion, not the signing name", [&] {
		// Regression: a "signing name starts with s3" heuristic mis-signed s3tables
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
		// Regression: the cache was keyed by model POINTER, so a model allocated at a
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
		output.data[0].Append(Value(row.test));
		output.data[1].Append(Value::BOOLEAN(row.pass));
		output.data[2].Append(row.detail.empty() ? Value(LogicalType::VARCHAR) : Value(row.detail));
	}
	output.CheckCardinality(to_emit);
	state.cursor += to_emit;
}

//===--------------------------------------------------------------------===//
// aws_sdk_call_api_probe(op, inputs :=, options :=): ONE call through the C++ API
// (AwsSdkCall::Execute), its status and pages reported as a single row. This is the
// C++ leg of the cross-entry-point consistency suite
// (scripts/aws_sdk_call_test/run_entrypoint_consistency.py): the same operation runs
// through the SQL surfaces and through this probe, and the verdict, error code,
// attempts and page contents must agree.
//===--------------------------------------------------------------------===//

struct ApiProbeBindData : public TableFunctionData {
	string op;
	Value inputs;
	Value options;
	//! false = json_pages only (what SQL's variant mode uses; event streams need it)
	bool typed = true;
};

struct ApiProbeState : public GlobalTableFunctionState {
	bool done = false;
};

unique_ptr<FunctionData> ApiProbeBind(ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &return_types,
                                      vector<Identifier> &names) {
	auto result = make_uniq<ApiProbeBindData>();
	result->op = StringValue::Get(input.inputs[0]);
	for (auto &np : input.named_parameters) {
		auto name = np.first.GetIdentifierName();
		if (StringUtil::CIEquals(name, "inputs")) {
			result->inputs = np.second;
		} else if (StringUtil::CIEquals(name, "options")) {
			result->options = np.second;
		} else if (StringUtil::CIEquals(name, "typed") && !np.second.IsNull()) {
			result->typed = BooleanValue::Get(np.second.DefaultCastAs(LogicalType::BOOLEAN));
		}
	}
	names.emplace_back("ok");
	return_types.emplace_back(LogicalType::BOOLEAN);
	names.emplace_back("http_status");
	return_types.emplace_back(LogicalType::INTEGER);
	names.emplace_back("code");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("message");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("attempts");
	return_types.emplace_back(LogicalType::INTEGER);
	names.emplace_back("page_count");
	return_types.emplace_back(LogicalType::BIGINT);
	names.emplace_back("pages_json");
	return_types.emplace_back(LogicalType::LIST(LogicalType::VARCHAR));
	names.emplace_back("output_null");
	return_types.emplace_back(LogicalType::BOOLEAN);
	names.emplace_back("url");
	return_types.emplace_back(LogicalType::VARCHAR);
	return std::move(result);
}

unique_ptr<GlobalTableFunctionState> ApiProbeInit(ClientContext &, TableFunctionInitInput &) {
	return make_uniq<ApiProbeState>();
}

void ApiProbeExec(ClientContext &context, TableFunctionInput &data_p, DataChunk &output) {
	auto &data = data_p.bind_data->Cast<ApiProbeBindData>();
	auto &state = data_p.global_state->Cast<ApiProbeState>();
	if (state.done) {
		output.SetCardinality(0);
		return;
	}
	state.done = true;
	auto options = ParseAwsSdkCallOptions(data.options);
	options.json_pages = true;
	options.typed_pages = data.typed;
	auto result = AwsSdkCall::Execute(context, data.op, data.inputs, options);
	auto &status = result.status;
	output.data[0].Append(Value::BOOLEAN(status.ok));
	output.data[1].Append(status.http_status < 0 ? Value(LogicalType::INTEGER) : Value::INTEGER(status.http_status));
	output.data[2].Append(status.error_code.empty() ? Value(LogicalType::VARCHAR) : Value(status.error_code));
	output.data[3].Append(status.error_message.empty() ? Value(LogicalType::VARCHAR) : Value(status.error_message));
	output.data[4].Append(Value::INTEGER(status.attempts));
	output.data[5].Append(Value::BIGINT(NumericCast<int64_t>(result.pages_json.size())));
	vector<Value> pages;
	for (auto &page : result.pages_json) {
		pages.emplace_back(page);
	}
	output.data[6].Append(Value::LIST(LogicalType::VARCHAR, std::move(pages)));
	output.data[7].Append(Value::BOOLEAN(result.output.IsNull()));
	output.data[8].Append(result.request.url.empty() ? Value(LogicalType::VARCHAR) : Value(result.request.url));
	output.CheckCardinality(1);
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
	    "FROM aws_sdk_call_api_tests()", "aws_sdk-test"));

	FunctionSignature probe_signature;
	probe_signature.AddPositionalOnly("op", LogicalType::VARCHAR);
	probe_signature.AddKeywordOnly("inputs", LogicalType::ANY, Value());
	probe_signature.AddKeywordOnly("options", LogicalType::ANY, Value());
	probe_signature.AddKeywordOnly("typed", LogicalType::BOOLEAN, Value::BOOLEAN(true));
	TableFunction probe_fn("aws_sdk_call_api_probe", std::move(probe_signature), ApiProbeExec, ApiProbeBind,
	                       ApiProbeInit);
	loader.RegisterFunction(Documented(
	    std::move(probe_fn),
	    "Test support for the AwsSdkCall C++ API: executes ONE operation through AwsSdkCall::Execute with the same "
	    "op/inputs/options vocabulary as aws_sdk_call and reports the C++-level result as a single row (ok, "
	    "http_status, code, message, attempts, page_count, pages_json, output_null, url). The C++ leg of the "
	    "cross-entry-point consistency suite (scripts/aws_sdk_call_test/run_entrypoint_consistency.py).",
	    "FROM aws_sdk_call_api_probe('s3tables list-table-buckets', options := {region: 'us-east-1'})",
	    "aws_sdk-test"));
}

} // namespace duckdb
