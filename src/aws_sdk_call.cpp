#include "aws_sdk_call_functions.hpp"

#include "aws_http_client.hpp"
#include "aws_sdk_interpreter.hpp"
#include "utils/utils.hpp"

#include "duckdb.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/vector_operations/vector_operations.hpp"
#include "duckdb/execution/expression_executor_state.hpp"
#include "duckdb/function/function_set.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

namespace duckdb {

namespace {

using Aws::Utils::Json::JsonValue;
using Aws::Utils::Json::JsonView;

string FromAws(const Aws::String &s) {
	return {s.data(), s.size()};
}

Aws::String ToAws(const string &s) {
	return {s.data(), s.size()};
}

//! Hard cap on followed pages, to catch a service that echoes the same token forever.
constexpr idx_t MAX_PAGES = 100000;

//===--------------------------------------------------------------------===//
// aws_sdk_call bind
//===--------------------------------------------------------------------===//

struct AwsSdkCallBindData : public TableFunctionData {
	AwsSdkOp op;
	//! The validated input tree, serialized (JsonValue is not copy-cheap; the text is)
	string inputs_json;
	AwsSdkCallOptions options;
	bool variant_mode = false;
	//! Set when the operation has a supported paginator and options.paginate is on
	optional_ptr<const AwsPaginator> paginator;
	//! Columns mode with a paginator: emit one row per result_key item
	bool unnest = false;
	//! Columns beyond call_status: (member, type); for unnest these are the item's members.
	vector<AwsMember> output_members;
	vector<LogicalType> output_types;
	//! unnest with a non-structure item: the single column's shape
	string item_shape;
};

Value NamedParam(TableFunctionBindInput &input, const char *key) {
	for (auto &np : input.named_parameters) {
		if (StringUtil::CIEquals(np.first.GetIdentifierName(), key)) {
			return np.second;
		}
	}
	return Value();
}

unique_ptr<FunctionData> AwsSdkCallBind(ClientContext &context, TableFunctionBindInput &input,
                                        vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto result = make_uniq<AwsSdkCallBindData>();
	if (input.inputs[0].IsNull()) {
		throw InvalidInputException("aws_sdk_call: op must not be NULL");
	}
	auto op_string = StringValue::Get(input.inputs[0]);

	result->options = ParseAwsSdkCallOptions(NamedParam(input, "options"));
	result->op = ResolveAwsSdkOp(context, op_string, result->options.models_path);
	auto &model = *result->op.model;
	auto &operation = *result->op.operation;

	auto inputs_value = NamedParam(input, "inputs");
	result->inputs_json = FromAws(NormalizeAwsSdkInputs(model, operation, inputs_value).View().WriteCompact());

	auto output_value = NamedParam(input, "output");
	string output_mode = "columns";
	if (!output_value.IsNull()) {
		output_mode = StringUtil::Lower(StringValue::Get(output_value));
		if (output_mode != "columns" && output_mode != "variant") {
			throw InvalidInputException("aws_sdk_call: output must be 'columns' or 'variant', got '%s'", output_mode);
		}
	}
	result->variant_mode = output_mode == "variant";

	// call_status is ALWAYS the first column. Every runtime-added column carries the call_
	// prefix: C2J member names never contain underscores, so these cannot collide with the model.
	names.emplace_back("call_status");
	return_types.push_back(AwsCallStatusType());

	if (result->options.dry_run) {
		names.emplace_back("call_request");
		return_types.push_back(AwsCallRequestType());
		return std::move(result);
	}

	if (result->options.paginate) {
		result->paginator = model.FindPaginator(operation.name);
	}

	if (result->variant_mode) {
		names.emplace_back("output");
		return_types.push_back(LogicalType::VARIANT());
		return std::move(result);
	}

	// Columns mode: types come from the model's output shape.
	if (operation.output_shape.empty()) {
		return std::move(result);
	}
	auto &output_shape = model.RequireShape(operation.output_shape);

	if (result->paginator) {
		// Unnest the result_key member: one row per item.
		const AwsMember *result_member = nullptr;
		for (auto &member : output_shape.members) {
			if (member.name == result->paginator->result_key) {
				result_member = &member;
				break;
			}
		}
		if (result_member) {
			auto &list_shape = model.RequireShape(result_member->shape);
			if (list_shape.type == AwsShapeType::LIST) {
				result->unnest = true;
				auto &item_shape = model.RequireShape(list_shape.list_member_shape);
				if (item_shape.type == AwsShapeType::STRUCTURE && !item_shape.is_union && !item_shape.members.empty()) {
					for (auto &member : item_shape.members) {
						result->output_members.push_back(member);
						result->output_types.push_back(AwsShapeToLogicalType(model, member.shape));
						names.emplace_back(member.name);
						return_types.push_back(result->output_types.back());
					}
				} else {
					// A list of scalars: one column named after the result_key member.
					result->item_shape = list_shape.list_member_shape;
					result->output_types.push_back(AwsShapeToLogicalType(model, result->item_shape));
					names.emplace_back(result_member->name);
					return_types.push_back(result->output_types.back());
				}
				return std::move(result);
			}
		}
		// The paginator exists but its result_key does not resolve to a list member: fall back
		// to the plain single-row schema (and no auto-pagination row fan-out).
		result->paginator = nullptr;
	}

	for (auto &member : output_shape.members) {
		result->output_members.push_back(member);
		result->output_types.push_back(AwsShapeToLogicalType(model, member.shape));
		names.emplace_back(member.name);
		return_types.push_back(result->output_types.back());
	}
	return std::move(result);
}

//===--------------------------------------------------------------------===//
// aws_sdk_call execution
//===--------------------------------------------------------------------===//

struct AwsSdkCallState : public GlobalTableFunctionState {
	bool ran = false;
	//! Row-major buffered result; column 0 is call_status. In variant mode column 1 holds the
	//! JSON text that becomes the VARIANT (as a VARCHAR Value).
	vector<vector<Value>> rows;
	idx_t cursor = 0;
};

unique_ptr<GlobalTableFunctionState> AwsSdkCallInit(ClientContext &, TableFunctionInitInput &) {
	return make_uniq<AwsSdkCallState>();
}

//! The JSON object the variant/status tree embeds as 'call_status'.
JsonValue CallStatusJson(const AwsSdkCallResult &result) {
	JsonValue status;
	status.WithBool("ok", result.ok);
	if (result.http_status >= 0) {
		status.WithInteger("http_status", result.http_status);
	}
	if (!result.error_code.empty()) {
		status.WithString("code", ToAws(result.error_code));
	}
	if (!result.error_message.empty()) {
		status.WithString("message", ToAws(result.error_message));
	}
	if (!result.request_id.empty()) {
		status.WithString("request_id", ToAws(result.request_id));
	}
	status.WithInteger("attempts", result.attempts);
	status.WithDouble("elapsed_ms", static_cast<double>(result.elapsed_micros) / 1000.0);
	return status;
}

std::shared_ptr<Aws::Auth::AWSCredentialsProvider> ResolveProvider(ClientContext &context, const string &secret_name,
                                                                   string &secret_region) {
	auto entry = FindAwsSecret(context, secret_name);
	auto &secret = entry->secret->Cast<KeyValueSecret>();
	secret_region = GetSecretString(secret, "region");
	return CredentialsProviderFromSecret(secret, "aws_sdk_call");
}

void RunAwsSdkCall(ClientContext &context, const AwsSdkCallBindData &data, AwsSdkCallState &state) {
	auto &model = *data.op.model;
	auto &operation = *data.op.operation;
	auto op_label = model.service_name + " " + AwsOperationToKebab(operation.name);

	AwsInstanceBinding aws_binding(DatabaseInstance::GetDatabase(context));
	string secret_region;
	auto provider = ResolveProvider(context, data.options.secret, secret_region);
	auto region = ResolveAwsSdkRegion(context, data.options, secret_region);
	auto endpoint = ResolveAwsSdkEndpoint(model, data.options, region);

	JsonValue inputs(ToAws(data.inputs_json));

	if (data.options.dry_run) {
		auto request = BuildAwsSdkRequest(model, operation, inputs.View(), region, endpoint, provider);
		AwsSdkCallResult status;
		status.ok = true;
		status.http_status = -1; // NULL in the row: nothing was sent
		vector<Value> row;
		row.push_back(AwsCallStatusValue(status));
		row.push_back(AwsCallRequestValue(request));
		state.rows.push_back(std::move(row));
		return;
	}

	optional_ptr<const AwsShape> output_shape;
	if (!operation.output_shape.empty()) {
		output_shape = &model.RequireShape(operation.output_shape);
	}

	string previous_token;
	for (idx_t page = 0; page < MAX_PAGES; page++) {
		auto result =
		    ExecuteAwsSdkCall(context, model, operation, inputs.View(), data.options, region, endpoint, provider);
		if (!result.ok) {
			if (data.options.raise_on_error) {
				ThrowAwsSdkCallError(op_label, result);
			}
			// A service error is a row, not an exception: call_status tells the story, the
			// output columns are NULL. A failing page ends a paginated scan the same way.
			vector<Value> row;
			row.push_back(AwsCallStatusValue(result));
			if (data.variant_mode) {
				row.emplace_back(Value(LogicalType::VARCHAR));
			} else {
				for (auto &type : data.output_types) {
					row.emplace_back(Value(type));
				}
			}
			state.rows.push_back(std::move(row));
			return;
		}

		auto status_value = AwsCallStatusValue(result);
		auto body = result.body.View();

		if (data.paginator && (data.unnest || data.variant_mode)) {
			// One row per item of the result_key list; call_status repeated per row.
			auto result_key = ToAws(data.paginator->result_key);
			if (body.KeyExists(result_key) && body.GetObject(result_key).IsListType()) {
				auto items = body.GetObject(result_key).AsArray();
				for (size_t i = 0; i < items.GetLength(); i++) {
					vector<Value> row;
					row.push_back(status_value);
					if (data.variant_mode) {
						row.emplace_back(AwsJsonToString(items[i]));
					} else if (!data.item_shape.empty()) {
						row.push_back(AwsJsonToValue(model, data.item_shape, data.output_types[0], items[i], true));
					} else {
						for (idx_t col = 0; col < data.output_members.size(); col++) {
							auto &member = data.output_members[col];
							auto key = ToAws(member.name);
							bool present = items[i].KeyExists(key);
							row.push_back(AwsJsonToValue(model, member.shape, data.output_types[col],
							                             present ? items[i].GetObject(key) : JsonView(), present));
						}
					}
					state.rows.push_back(std::move(row));
				}
			}
		} else {
			// One row per page (and without a paginator, exactly one page).
			vector<Value> row;
			row.push_back(status_value);
			if (data.variant_mode) {
				row.emplace_back(AwsJsonToString(body));
			} else {
				for (idx_t col = 0; col < data.output_members.size(); col++) {
					auto &member = data.output_members[col];
					Value value;
					if (member.location == "header") {
						auto it = result.response_headers.find(member.location_name);
						value = it == result.response_headers.end()
						            ? Value(data.output_types[col])
						            : Value(it->second).DefaultCastAs(data.output_types[col]);
					} else {
						auto key = ToAws(member.name);
						bool present = body.KeyExists(key);
						value = AwsJsonToValue(model, member.shape, data.output_types[col],
						                       present ? body.GetObject(key) : JsonView(), present);
					}
					row.push_back(std::move(value));
				}
			}
			state.rows.push_back(std::move(row));
		}

		// Follow the continuation token to the end, unless pagination is off (or not modelled).
		if (!data.paginator) {
			return;
		}
		auto output_token = ToAws(data.paginator->output_token);
		if (!body.KeyExists(output_token) || body.GetObject(output_token).IsNull()) {
			return;
		}
		auto token_node = body.GetObject(output_token);
		if (!token_node.IsString()) {
			return;
		}
		auto token = FromAws(token_node.AsString());
		if (token.empty() || token == previous_token) {
			return;
		}
		previous_token = token;
		inputs.WithString(ToAws(data.paginator->input_token), ToAws(token));
	}
	throw IOException("aws_sdk_call '%s': pagination did not terminate within %llu pages", op_label, MAX_PAGES);
}

void AwsSdkCallExec(ClientContext &context, TableFunctionInput &data_p, DataChunk &output) {
	auto &data = data_p.bind_data->Cast<AwsSdkCallBindData>();
	auto &state = data_p.global_state->Cast<AwsSdkCallState>();
	if (!state.ran) {
		RunAwsSdkCall(context, data, state);
		state.ran = true;
	}

	idx_t remaining = state.rows.size() - state.cursor;
	idx_t to_emit = MinValue<idx_t>(remaining, STANDARD_VECTOR_SIZE);
	if (to_emit == 0) {
		output.SetCardinality(0);
		return;
	}

	for (idx_t i = 0; i < to_emit; i++) {
		auto &row = state.rows[state.cursor + i];
		output.data[0].SetValue(i, row[0]);
		if (data.variant_mode && !data.options.dry_run) {
			continue; // handled below via the JSON -> VARIANT cast
		}
		for (idx_t col = 1; col < row.size(); col++) {
			output.data[col].SetValue(i, row[col]);
		}
	}
	if (data.variant_mode && !data.options.dry_run) {
		Vector json_vec(LogicalType::JSON(), to_emit);
		for (idx_t i = 0; i < to_emit; i++) {
			auto &json_text = state.rows[state.cursor + i][1];
			if (json_text.IsNull()) {
				json_vec.SetValue(i, Value(LogicalType::JSON()));
			} else {
				json_vec.SetValue(i, Value(StringValue::Get(json_text)).DefaultCastAs(LogicalType::JSON()));
			}
		}
		VectorOperations::DefaultCast(json_vec, output.data[1], to_emit);
	}
	output.SetCardinality(to_emit);
	state.cursor += to_emit;
}

//===--------------------------------------------------------------------===//
// aws_sdk_call_variant scalar
//===--------------------------------------------------------------------===//

void AwsSdkCallVariantExec(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
	AwsInstanceBinding aws_binding(DatabaseInstance::GetDatabase(context));

	auto count = args.size();
	Vector json_vec(LogicalType::JSON(), count);

	for (idx_t i = 0; i < count; i++) {
		auto op_value = args.data[0].GetValue(i);
		auto inputs_value = args.data[1].GetValue(i);
		auto options_value = args.ColumnCount() > 2 ? args.data[2].GetValue(i) : Value();
		if (op_value.IsNull()) {
			json_vec.SetValue(i, Value(LogicalType::JSON()));
			continue;
		}

		auto options = ParseAwsSdkCallOptions(options_value);
		auto op = ResolveAwsSdkOp(context, StringValue::Get(op_value), options.models_path);
		auto &model = *op.model;
		auto &operation = *op.operation;
		auto inputs = NormalizeAwsSdkInputs(model, operation, inputs_value);

		string secret_region;
		auto provider = ResolveProvider(context, options.secret, secret_region);
		auto region = ResolveAwsSdkRegion(context, options, secret_region);
		auto endpoint = ResolveAwsSdkEndpoint(model, options, region);

		JsonValue tree;
		if (options.dry_run) {
			auto request = BuildAwsSdkRequest(model, operation, inputs.View(), region, endpoint, provider);
			AwsSdkCallResult status;
			status.ok = true;
			status.http_status = -1;
			tree.WithObject("call_status", CallStatusJson(status));
			JsonValue request_json;
			request_json.WithString("method", ToAws(request.method));
			request_json.WithString("url", ToAws(request.url));
			JsonValue headers_json;
			headers_json.AsObject(JsonValue());
			for (auto &header : request.headers) {
				headers_json.WithString(ToAws(header.first), ToAws(header.second));
			}
			request_json.WithObject("headers", headers_json);
			request_json.WithString("body", ToAws(request.body));
			tree.WithObject("call_request", request_json);
		} else {
			// The scalar form makes ONE call: no auto-pagination (callers drive tokens themselves).
			auto call_result =
			    ExecuteAwsSdkCall(context, model, operation, inputs.View(), options, region, endpoint, provider);
			if (!call_result.ok && options.raise_on_error) {
				ThrowAwsSdkCallError(StringValue::Get(op_value), call_result);
			}
			if (call_result.ok) {
				tree = call_result.body;
			}
			tree.WithObject("call_status", CallStatusJson(call_result));
		}
		json_vec.SetValue(i, Value(FromAws(tree.View().WriteCompact())).DefaultCastAs(LogicalType::JSON()));
	}
	VectorOperations::DefaultCast(json_vec, result, count);
}

} // namespace

//===--------------------------------------------------------------------===//
// Registration
//===--------------------------------------------------------------------===//

void AwsSdkCallFunctions::Register(ExtensionLoader &loader) {
	FunctionSignature call_signature;
	call_signature.AddPositionalOnly("op", LogicalType::VARCHAR);
	call_signature.AddKeywordOnly("inputs", LogicalType::ANY, Value());
	call_signature.AddKeywordOnly("output", LogicalType::VARCHAR, Value());
	call_signature.AddKeywordOnly("options", LogicalType::ANY, Value());
	TableFunction call_fn("aws_sdk_call", std::move(call_signature), AwsSdkCallExec, AwsSdkCallBind, AwsSdkCallInit);
	loader.RegisterFunction(Documented(
	    std::move(call_fn),
	    "Calls any operation of an AWS 'json' or 'rest-json' protocol service, driven by the service's model: "
	    "`op` is '<service> <operation>' in CLI vocabulary, `inputs` the operation's input as a STRUCT (or a "
	    "--cli-input-json string), `output` 'columns' (default, model-typed columns) or 'variant', and `options` "
	    "how the call is made (region, endpoint, secret, retry, timeout, paginate, on_error, dry_run, models_path). "
	    "The synthetic call_status column always comes first; service errors become rows, not exceptions. "
	    "Operations with a modelled paginator are followed to the end and unnested to one row per item unless "
	    "options.paginate is false.",
	    "FROM aws_sdk_call('s3tables list-table-buckets', options := {region: 'us-east-1'})", "aws_sdk"));

	ScalarFunctionSet variant_set("aws_sdk_call_variant");
	ScalarFunction two_args("aws_sdk_call_variant", {LogicalType::VARCHAR, LogicalType::ANY}, LogicalType::VARIANT(),
	                        AwsSdkCallVariantExec);
	ScalarFunction three_args("aws_sdk_call_variant", {LogicalType::VARCHAR, LogicalType::ANY, LogicalType::ANY},
	                          LogicalType::VARIANT(), AwsSdkCallVariantExec);
	// The calls have side effects on the service; never constant-fold or reorder them away.
	two_args.SetStability(FunctionStability::VOLATILE);
	three_args.SetStability(FunctionStability::VOLATILE);
	// NULL inputs are legal (an operation without required members); only a NULL op short-circuits.
	two_args.SetNullHandling(FunctionNullHandling::SPECIAL_HANDLING);
	three_args.SetNullHandling(FunctionNullHandling::SPECIAL_HANDLING);
	variant_set.AddFunction(two_args);
	variant_set.AddFunction(three_args);
	loader.RegisterFunction(variant_set);
}

} // namespace duckdb
