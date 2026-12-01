//! Test support for aws_sdk_call: aws_sdk_serialization_fixtures() proves, offline, that the
//! model-driven interpreter serializes requests exactly as the AWS SDK's generated clients do.
//! For every control-plane call this extension makes today through typed SDK clients, the same
//! operation is built twice - once by the SDK client (its HTTP request captured instead of sent)
//! and once by the aws_sdk_call interpreter - and the two signed requests are compared field by
//! field. Volatile parts (x-amz-date, the signature, SDK bookkeeping headers) are excluded;
//! bodies and query strings are compared canonically (sorted keys / sorted parameters).

#include "aws_http_client.hpp"
#include "aws_sdk_call.hpp"
#include "aws_sdk_call_functions.hpp"
#include "aws_sdk_interpreter.hpp"
#include "aws_client.hpp"
#include "utils/utils.hpp"

#include "duckdb.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

#include <aws/core/auth/AWSCredentialsProvider.h>
#include <aws/redshift-serverless/RedshiftServerlessClient.h>
#include <aws/redshift-serverless/model/GetCredentialsRequest.h>
#include <aws/redshift-serverless/model/GetNamespaceRequest.h>
#include <aws/redshift-serverless/model/ListNamespacesRequest.h>
#include <aws/redshift-serverless/model/ListWorkgroupsRequest.h>
#include <aws/s3tables/S3TablesClient.h>
#include <aws/s3tables/model/CreateTableBucketRequest.h>
#include <aws/s3tables/model/DeleteNamespaceRequest.h>
#include <aws/s3tables/model/DeleteTableBucketPolicyRequest.h>
#include <aws/s3tables/model/DeleteTableBucketRequest.h>
#include <aws/s3tables/model/DeleteTableRequest.h>
#include <aws/s3tables/model/GetNamespaceRequest.h>
#include <aws/s3tables/model/GetTableBucketPolicyRequest.h>
#include <aws/s3tables/model/GetTableBucketRequest.h>
#include <aws/s3tables/model/GetTableMetadataLocationRequest.h>
#include <aws/s3tables/model/ListNamespacesRequest.h>
#include <aws/s3tables/model/ListTableBucketsRequest.h>
#include <aws/s3tables/model/ListTablesRequest.h>
#include <aws/s3tables/model/ListTagsForResourceRequest.h>
#include <aws/s3tables/model/PutTableBucketPolicyRequest.h>

namespace duckdb {

namespace {

const char *FIXTURE_REGION = "us-east-1";
const char *FIXTURE_BUCKET_ARN = "arn:aws:s3tables:us-east-1:123456789012:bucket/fixture-bucket";
const char *FIXTURE_POLICY = "{\"Version\":\"2012-10-17\"}";

std::shared_ptr<Aws::Auth::AWSCredentialsProvider> FixtureCredentials() {
	// Static test-vector credentials: both sides sign with the same identity, nothing is sent.
	return Aws::MakeShared<Aws::Auth::SimpleAWSCredentialsProvider>(
	    "aws_sdk_fixtures", "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "FIXTURESESSIONTOKEN");
}

struct Fixture {
	//! aws_sdk_call vocabulary: '<service> <kebab-operation>'
	string op;
	//! the same inputs, as the --cli-input-json form aws_sdk_call accepts
	string inputs_json;
	//! issues the same call through the typed SDK client (whose request is captured)
	std::function<void()> invoke_sdk;
};

//! The volatile or bookkeeping headers excluded from comparison. amz-sdk-invocation-id is a
//! per-request UUID (and signed, which is why the authorization signature cannot be compared
//! either); x-amz-date moves with the clock; user-agent is informational. content-length is
//! derived from the body bytes, and the SDK pretty-prints its JSON bodies where the interpreter
//! writes them compact - the bodies themselves are compared canonically instead.
bool IsVolatileHeader(const string &name) {
	auto lower = StringUtil::Lower(name);
	return lower == "authorization" || lower == "x-amz-date" || lower == "amz-sdk-invocation-id" ||
	       lower == "amz-sdk-request" || lower == "user-agent" || lower == "x-amz-api-version" ||
	       lower == "x-amz-content-sha256" || lower == "content-length";
}

//! scheme://host/path?query -> path and sorted query, so parameter order does not matter.
void SplitUrl(const string &url, string &host_and_path, vector<string> &query_params) {
	auto question = url.find('?');
	host_and_path = question == string::npos ? url : url.substr(0, question);
	if (question != string::npos) {
		query_params = StringUtil::Split(url.substr(question + 1), '&');
		std::sort(query_params.begin(), query_params.end());
	}
}

string DescribeHeaders(const vector<pair<string, string>> &headers) {
	vector<string> parts;
	for (auto &header : headers) {
		if (IsVolatileHeader(header.first)) {
			continue;
		}
		parts.push_back(StringUtil::Lower(header.first) + "=" + header.second);
	}
	std::sort(parts.begin(), parts.end());
	return StringUtil::Join(parts, "; ");
}

//! Compare the SDK-built and interpreter-built requests; empty result means they match.
string CompareRequests(const AwsCapturedRequest &sdk, const AwsSdkSignedRequest &interp) {
	vector<string> diffs;
	if (sdk.method != interp.method) {
		diffs.push_back(StringUtil::Format("method: sdk=%s interp=%s", sdk.method, interp.method));
	}
	string sdk_path, interp_path;
	vector<string> sdk_query, interp_query;
	SplitUrl(sdk.url, sdk_path, sdk_query);
	SplitUrl(interp.url, interp_path, interp_query);
	if (sdk_path != interp_path) {
		diffs.push_back(StringUtil::Format("url path: sdk=%s interp=%s", sdk_path, interp_path));
	}
	if (sdk_query != interp_query) {
		diffs.push_back(StringUtil::Format("query: sdk=%s interp=%s", StringUtil::Join(sdk_query, "&"),
		                                   StringUtil::Join(interp_query, "&")));
	}
	auto sdk_body = AwsCanonicalJson(sdk.body);
	auto interp_body = AwsCanonicalJson(interp.body);
	if (sdk_body != interp_body) {
		diffs.push_back(StringUtil::Format("body: sdk=%s interp=%s", sdk_body.empty() ? "<empty>" : sdk_body,
		                                   interp_body.empty() ? "<empty>" : interp_body));
	}
	auto sdk_headers = DescribeHeaders(sdk.headers);
	auto interp_headers = DescribeHeaders(interp.headers);
	if (sdk_headers != interp_headers) {
		diffs.push_back(StringUtil::Format("headers: sdk=[%s] interp=[%s]", sdk_headers, interp_headers));
	}
	return StringUtil::Join(diffs, " | ");
}

vector<Fixture> BuildFixtures(const std::shared_ptr<Aws::Auth::AWSCredentialsProvider> &credentials) {
	// Both clients are constructed lazily INSIDE the capture scope (see RunFixture): the SDK
	// binds its HTTP client at client construction.
	auto make_s3tables = [credentials]() {
		auto config = BuildClientConfigWithCa();
		config.region = FIXTURE_REGION;
		return Aws::S3Tables::S3TablesClient(credentials, config);
	};
	auto make_redshift = [credentials]() {
		auto config = BuildClientConfigWithCa();
		config.region = FIXTURE_REGION;
		return Aws::RedshiftServerless::RedshiftServerlessClient(credentials, config);
	};

	vector<Fixture> fixtures;
	auto arn = FIXTURE_BUCKET_ARN;

	fixtures.push_back({"s3tables list-table-buckets", R"({"maxBuckets": 2, "prefix": "fix"})", [=] {
		                    Aws::S3Tables::Model::ListTableBucketsRequest req;
		                    req.SetMaxBuckets(2);
		                    req.SetPrefix("fix");
		                    make_s3tables().ListTableBuckets(req);
	                    }});
	fixtures.push_back({"s3tables create-table-bucket", R"({"name": "fixture-bucket"})", [=] {
		                    Aws::S3Tables::Model::CreateTableBucketRequest req;
		                    req.SetName("fixture-bucket");
		                    make_s3tables().CreateTableBucket(req);
	                    }});
	fixtures.push_back({"s3tables get-table-bucket", StringUtil::Format(R"({"tableBucketARN": "%s"})", arn), [=] {
		                    Aws::S3Tables::Model::GetTableBucketRequest req;
		                    req.SetTableBucketARN(arn);
		                    make_s3tables().GetTableBucket(req);
	                    }});
	fixtures.push_back({"s3tables delete-table-bucket", StringUtil::Format(R"({"tableBucketARN": "%s"})", arn), [=] {
		                    Aws::S3Tables::Model::DeleteTableBucketRequest req;
		                    req.SetTableBucketARN(arn);
		                    make_s3tables().DeleteTableBucket(req);
	                    }});
	fixtures.push_back(
	    {"s3tables get-table-bucket-policy", StringUtil::Format(R"({"tableBucketARN": "%s"})", arn), [=] {
		     Aws::S3Tables::Model::GetTableBucketPolicyRequest req;
		     req.SetTableBucketARN(arn);
		     make_s3tables().GetTableBucketPolicy(req);
	     }});
	fixtures.push_back(
	    {"s3tables put-table-bucket-policy",
	     StringUtil::Format(R"({"tableBucketARN": "%s", "resourcePolicy": "{\"Version\":\"2012-10-17\"}"})", arn), [=] {
		     Aws::S3Tables::Model::PutTableBucketPolicyRequest req;
		     req.SetTableBucketARN(arn);
		     req.SetResourcePolicy(FIXTURE_POLICY);
		     make_s3tables().PutTableBucketPolicy(req);
	     }});
	fixtures.push_back(
	    {"s3tables delete-table-bucket-policy", StringUtil::Format(R"({"tableBucketARN": "%s"})", arn), [=] {
		     Aws::S3Tables::Model::DeleteTableBucketPolicyRequest req;
		     req.SetTableBucketARN(arn);
		     make_s3tables().DeleteTableBucketPolicy(req);
	     }});
	fixtures.push_back(
	    {"s3tables list-namespaces",
	     StringUtil::Format(R"({"tableBucketARN": "%s", "maxNamespaces": 1, "continuationToken": "tok"})", arn), [=] {
		     Aws::S3Tables::Model::ListNamespacesRequest req;
		     req.SetTableBucketARN(arn);
		     req.SetMaxNamespaces(1);
		     req.SetContinuationToken("tok");
		     make_s3tables().ListNamespaces(req);
	     }});
	fixtures.push_back(
	    {"s3tables get-namespace", StringUtil::Format(R"({"tableBucketARN": "%s", "namespace": "ns1"})", arn), [=] {
		     Aws::S3Tables::Model::GetNamespaceRequest req;
		     req.SetTableBucketARN(arn);
		     req.SetNamespace("ns1");
		     make_s3tables().GetNamespace(req);
	     }});
	fixtures.push_back(
	    {"s3tables delete-namespace", StringUtil::Format(R"({"tableBucketARN": "%s", "namespace": "ns1"})", arn), [=] {
		     Aws::S3Tables::Model::DeleteNamespaceRequest req;
		     req.SetTableBucketARN(arn);
		     req.SetNamespace("ns1");
		     make_s3tables().DeleteNamespace(req);
	     }});
	fixtures.push_back(
	    {"s3tables list-tables", StringUtil::Format(R"({"tableBucketARN": "%s", "namespace": "ns1"})", arn), [=] {
		     Aws::S3Tables::Model::ListTablesRequest req;
		     req.SetTableBucketARN(arn);
		     req.SetNamespace("ns1");
		     make_s3tables().ListTables(req);
	     }});
	fixtures.push_back({"s3tables delete-table",
	                    StringUtil::Format(R"({"tableBucketARN": "%s", "namespace": "ns1", "name": "t1"})", arn), [=] {
		                    Aws::S3Tables::Model::DeleteTableRequest req;
		                    req.SetTableBucketARN(arn);
		                    req.SetNamespace("ns1");
		                    req.SetName("t1");
		                    make_s3tables().DeleteTable(req);
	                    }});
	fixtures.push_back({"s3tables get-table-metadata-location",
	                    StringUtil::Format(R"({"tableBucketARN": "%s", "namespace": "ns1", "name": "t1"})", arn), [=] {
		                    Aws::S3Tables::Model::GetTableMetadataLocationRequest req;
		                    req.SetTableBucketARN(arn);
		                    req.SetNamespace("ns1");
		                    req.SetName("t1");
		                    make_s3tables().GetTableMetadataLocation(req);
	                    }});
	fixtures.push_back({"s3tables list-tags-for-resource", StringUtil::Format(R"({"resourceArn": "%s"})", arn), [=] {
		                    Aws::S3Tables::Model::ListTagsForResourceRequest req;
		                    req.SetResourceArn(arn);
		                    make_s3tables().ListTagsForResource(req);
	                    }});

	fixtures.push_back(
	    {"redshift-serverless get-credentials", R"({"workgroupName": "wg1", "durationSeconds": 900})", [=] {
		     Aws::RedshiftServerless::Model::GetCredentialsRequest req;
		     req.SetWorkgroupName("wg1");
		     req.SetDurationSeconds(900);
		     make_redshift().GetCredentials(req);
	     }});
	fixtures.push_back({"redshift-serverless get-namespace", R"({"namespaceName": "ns1"})", [=] {
		                    Aws::RedshiftServerless::Model::GetNamespaceRequest req;
		                    req.SetNamespaceName("ns1");
		                    make_redshift().GetNamespace(req);
	                    }});
	fixtures.push_back({"redshift-serverless list-namespaces", R"({"maxResults": 3, "nextToken": "tok"})", [=] {
		                    Aws::RedshiftServerless::Model::ListNamespacesRequest req;
		                    req.SetMaxResults(3);
		                    req.SetNextToken("tok");
		                    make_redshift().ListNamespaces(req);
	                    }});
	fixtures.push_back({"redshift-serverless list-workgroups", R"({"maxResults": 2})", [=] {
		                    Aws::RedshiftServerless::Model::ListWorkgroupsRequest req;
		                    req.SetMaxResults(2);
		                    make_redshift().ListWorkgroups(req);
	                    }});
	return fixtures;
}

//===--------------------------------------------------------------------===//
// aws_sdk_serialization_fixtures()
//===--------------------------------------------------------------------===//

struct FixtureRow {
	string op;
	bool match;
	string diff;
	string sdk_request;
	string interp_request;
};

struct FixturesState : public GlobalTableFunctionState {
	vector<FixtureRow> rows;
	idx_t cursor = 0;
	bool ran = false;
};

struct FixturesBindData : public TableFunctionData {};

unique_ptr<FunctionData> FixturesBind(ClientContext &, TableFunctionBindInput &, vector<LogicalType> &return_types,
                                      vector<Identifier> &names) {
	names.emplace_back("op");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("match");
	return_types.emplace_back(LogicalType::BOOLEAN);
	names.emplace_back("diff");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("sdk_request");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("interp_request");
	return_types.emplace_back(LogicalType::VARCHAR);
	return make_uniq<FixturesBindData>();
}

unique_ptr<GlobalTableFunctionState> FixturesInit(ClientContext &, TableFunctionInitInput &) {
	return make_uniq<FixturesState>();
}

string DescribeRequest(const string &method, const string &url, const string &body) {
	return method + " " + url + (body.empty() ? "" : " body=" + AwsCanonicalJson(body));
}

void RunFixtures(ClientContext &context, FixturesState &state) {
	AwsInstanceBinding aws_binding(DatabaseInstance::GetDatabase(context));
	auto credentials = FixtureCredentials();
	auto fixtures = BuildFixtures(credentials);

	for (auto &fixture : fixtures) {
		FixtureRow row;
		row.op = fixture.op;
		try {
			// SDK side: build + sign through the real generated client, capture instead of send.
			AwsCapturedRequest sdk_request;
			{
				AwsRequestCaptureScope capture;
				fixture.invoke_sdk();
				sdk_request = capture.Captured();
			}
			if (!sdk_request.captured) {
				throw IOException("the SDK client made no HTTP request");
			}

			// Interpreter side: the same call through the aws_sdk_call machinery (baked models,
			// JSON inputs path, same endpoint resolution and signer).
			AwsCallOptions options;
			options.region = FIXTURE_REGION;
			auto op = ResolveAwsSdkOp(context, fixture.op, options.models_path);
			auto inputs = NormalizeAwsSdkInputs(*op.model, *op.operation, Value(fixture.inputs_json));
			auto region = ResolveAwsSdkRegion(context, options, "");
			auto endpoint = ResolveAwsSdkEndpoint(*op.model, options, region);
			auto interp_request =
			    BuildAwsSdkRequest(*op.model, *op.operation, inputs.View(), region, endpoint, credentials);

			row.diff = CompareRequests(sdk_request, interp_request);
			row.match = row.diff.empty();
			row.sdk_request = DescribeRequest(sdk_request.method, sdk_request.url, sdk_request.body);
			row.interp_request = DescribeRequest(interp_request.method, interp_request.url, interp_request.body);
		} catch (std::exception &ex) {
			row.match = false;
			row.diff = string("exception: ") + ex.what();
		}
		state.rows.push_back(std::move(row));
	}
}

void FixturesExec(ClientContext &context, TableFunctionInput &data_p, DataChunk &output) {
	auto &state = data_p.global_state->Cast<FixturesState>();
	if (!state.ran) {
		RunFixtures(context, state);
		state.ran = true;
	}
	idx_t remaining = state.rows.size() - state.cursor;
	idx_t to_emit = MinValue<idx_t>(remaining, STANDARD_VECTOR_SIZE);
	for (idx_t i = 0; i < to_emit; i++) {
		auto &row = state.rows[state.cursor + i];
		output.data[0].SetValue(i, Value(row.op));
		output.data[1].SetValue(i, Value::BOOLEAN(row.match));
		output.data[2].SetValue(i, row.diff.empty() ? Value(LogicalType::VARCHAR) : Value(row.diff));
		output.data[3].SetValue(i, Value(row.sdk_request));
		output.data[4].SetValue(i, Value(row.interp_request));
	}
	output.SetCardinality(to_emit);
	state.cursor += to_emit;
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

void RegisterAwsSdkSerializationFixtures(ExtensionLoader &loader) {
	TableFunction fn("aws_sdk_serialization_fixtures", {}, FixturesExec, FixturesBind, FixturesInit);
	loader.RegisterFunction(Documented(
	    std::move(fn),
	    "Test support for aws_sdk_call: builds every control-plane call this extension makes today both through "
	    "the typed AWS SDK client (request captured, nothing sent) and through the model-driven interpreter, and "
	    "compares the two signed requests. `match` is true when they agree; `diff` pinpoints any disagreement.",
	    "FROM aws_sdk_serialization_fixtures()", "aws_sdk"));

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
