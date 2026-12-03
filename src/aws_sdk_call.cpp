#include "aws_sdk_call_functions.hpp"

#include "aws_sdk_call.hpp"
#include "aws_sdk_endpoint_rules.hpp"
#include "aws_sdk_interpreter.hpp"
#include "utils/utils.hpp"

#include "duckdb.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/blob.hpp"
#include "utf8proc_wrapper.hpp"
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
	AwsCallOptions options;
	bool variant_mode = false;
	//! Set when the operation has a supported paginator and options.paginate is on;
	//! points into the model, or at `convention_paginator` for the convention fallback
	optional_ptr<const AwsPaginator> paginator;
	//! Owns a paginator synthesized by convention (AwsConventionPaginator)
	unique_ptr<AwsPaginator> convention_paginator;
	//! Columns mode with a paginator: emit one row per item of the PRIMARY result key
	bool unnest = false;
	//! Columns beyond call_status: (member, type); for unnest these are the item's members.
	vector<AwsMember> output_members;
	vector<LogicalType> output_types;
	//! unnest with a non-structure item: the single column's shape
	string item_shape;
	//! unnest with several result keys: positions (in the output shape) of the secondary
	//! result-key members, each a per-page column repeated on that page's rows. Their types
	//! sit at the TAIL of output_types, after the item columns.
	vector<idx_t> secondary_result_cols;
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
	auto inputs_json = NormalizeAwsSdkInputs(model, operation, inputs_value);
	// The input half of the trait gate, scoped to the members this call passes - at bind
	// time, dry_run included (Resolve ran the op/output half; Execute re-checks both).
	CheckAwsSdkTraitGateForInputs(model, operation, inputs_json.View());
	result->inputs_json = FromAws(inputs_json.View().WriteCompact());

	auto output_value = NamedParam(input, "output_format");
	string output_mode = "columns";
	if (!output_value.IsNull()) {
		output_mode = StringUtil::Lower(StringValue::Get(output_value));
		if (output_mode != "columns" && output_mode != "variant") {
			throw InvalidInputException("aws_sdk_call: output_format must be 'columns' or 'variant', got '%s'",
			                            output_mode);
		}
	}
	result->variant_mode = output_mode == "variant";

	// call_status is ALWAYS the first column. Every runtime-added column carries the call_
	// prefix: C2J member names never contain underscores, so these cannot collide with the model.
	names.emplace_back("call_status");
	return_types.push_back(AwsCallStatusType());

	if (result->options.dry_run) {
		// call_request second - and then the SAME output columns a real call would bind,
		// all NULL on the one emitted row, so a recipe chain written against the real
		// schema binds and runs under dry_run instead of stopping at the first call.
		names.emplace_back("call_request");
		return_types.push_back(AwsCallRequestType());
	}

	if (result->options.paginate) {
		result->paginator = model.FindPaginator(operation.name);
		if (!result->paginator) {
			auto convention = AwsConventionPaginator(model, operation);
			if (convention.supported) {
				result->convention_paginator = make_uniq<AwsPaginator>(std::move(convention));
				result->paginator = result->convention_paginator.get();
			}
		}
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
	if (output_shape.is_union && result->options.dry_run) {
		// A union output has no faithful columns shape (the real call refuses below); the
		// dry_run row is about the REQUEST, so it simply carries no output columns here.
		return std::move(result);
	}
	if (output_shape.is_union) {
		// Exactly one member of a union is ever set, so one column per member would be a row of
		// NULLs with a single value - there is no faithful columns shape for it. No real AWS
		// service models a union OUTPUT today (unions appear nested, which STRUCT columns carry
		// fine); reachable only through a models_path service, and variant mode handles it.
		throw InvalidInputException(
		    "aws_sdk_call: the output of '%s' is a union shape, which columns mode cannot represent; "
		    "use output_format := 'variant'",
		    operation.name);
	}

	if (result->paginator) {
		// Unnest the PRIMARY result key's member: one row per item.
		auto &result_keys = result->paginator->result_keys;
		const AwsMember *result_member = nullptr;
		for (auto &member : output_shape.members) {
			if (!result_keys.empty() && member.name == result_keys[0]) {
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
					// A list of scalars: one column named after the result-key member.
					result->item_shape = list_shape.list_member_shape;
					result->output_types.push_back(AwsShapeToLogicalType(model, result->item_shape));
					names.emplace_back(result_member->name);
					return_types.push_back(result->output_types.back());
				}
				// SECONDARY result keys (cloudwatch ListMetrics' OwningAccounts, kinesis
				// ListStreams' StreamSummaries): botocore accumulates every result key, so
				// none may be dropped - each becomes one column holding that PAGE's value,
				// repeated on the page's rows (list_distinct(flatten(list(col))) rebuilds
				// botocore's concatenation).
				for (idx_t key_idx = 1; key_idx < result_keys.size(); key_idx++) {
					for (idx_t member_idx = 0; member_idx < output_shape.members.size(); member_idx++) {
						auto &member = output_shape.members[member_idx];
						if (member.name != result_keys[key_idx]) {
							continue;
						}
						result->secondary_result_cols.push_back(member_idx);
						result->output_types.push_back(AwsShapeToLogicalType(model, member.shape));
						names.emplace_back(member.name);
						return_types.push_back(result->output_types.back());
						break;
					}
				}
				return std::move(result);
			}
		}
		// The paginator exists but its primary result key does not resolve to a list member:
		// fall back to the plain single-row schema (and no auto-pagination row fan-out).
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
JsonValue CallStatusJson(const AwsCallStatus &status) {
	JsonValue json;
	json.WithBool("ok", status.ok);
	if (status.http_status >= 0) {
		json.WithInteger("http_status", status.http_status);
	}
	if (!status.error_code.empty()) {
		json.WithString("code", ToAws(status.error_code));
	}
	if (!status.error_message.empty()) {
		json.WithString("message", ToAws(status.error_message));
	}
	if (!status.request_id.empty()) {
		json.WithString("request_id", ToAws(status.request_id));
	}
	json.WithInteger("attempts", status.attempts);
	json.WithDouble("elapsed_ms", static_cast<double>(status.elapsed_micros) / 1000.0);
	return json;
}

void RunAwsSdkCall(ClientContext &context, const AwsSdkCallBindData &data, AwsSdkCallState &state) {
	auto &model = *data.op.model;
	auto &operation = *data.op.operation;

	// The bind step already decided whether this call paginates (options.paginate AND a
	// supported paginator whose result_key the schema could unnest); mirror that decision.
	auto options = data.options;
	options.paginate = data.paginator != nullptr;
	// Each output mode consumes exactly one page representation; only that one is built.
	options.typed_pages = !data.variant_mode;
	options.json_pages = data.variant_mode;
	// Inputs were validated and canonicalized at bind time; replay the canonical JSON.
	auto inputs = operation.input_shape.empty() ? Value() : Value(data.inputs_json);

	auto result = AwsSdkCall::Execute(context, data.op, inputs, options);

	if (data.options.dry_run) {
		// One row: status, the signed request, and the output columns as typed NULLs (the
		// first page only - nothing was fetched), so downstream SQL binds and runs.
		vector<Value> row;
		row.push_back(result.status.ToValue());
		row.push_back(AwsCallRequestValue(result.request));
		if (data.variant_mode) {
			row.emplace_back(Value(LogicalType::VARIANT()));
		} else {
			for (auto &type : data.output_types) {
				row.emplace_back(Value(type));
			}
		}
		state.rows.push_back(std::move(row));
		return;
	}

	// The primary result key's member position in the output shape, for unnesting typed pages.
	idx_t result_key_col = DConstants::INVALID_INDEX;
	if (data.paginator && !data.paginator->result_keys.empty()) {
		auto &output_shape = model.RequireShape(operation.output_shape);
		for (idx_t i = 0; i < output_shape.members.size(); i++) {
			if (output_shape.members[i].name == data.paginator->result_keys[0]) {
				result_key_col = i;
				break;
			}
		}
	}

	// page_status always carries one entry per fetched page; pages/pages_json only the mode's form.
	for (idx_t page = 0; page < result.page_status.size(); page++) {
		auto status_value = result.page_status[page].ToValue();

		if (data.paginator && (data.unnest || data.variant_mode)) {
			// One row per item of the result_key list; call_status repeated per row.
			if (data.variant_mode) {
				// From the raw page JSON, so fields the model does not know survive. Rows
				// come from the PRIMARY result key; with several result keys, use
				// paginate := false (whole pages) to read the others.
				JsonValue body(ToAws(result.pages_json[page]));
				auto result_key = ToAws(data.paginator->result_keys[0]);
				auto view = body.View();
				if (!view.KeyExists(result_key) || !view.GetObject(result_key).IsListType()) {
					continue;
				}
				auto items = view.GetObject(result_key).AsArray();
				for (size_t i = 0; i < items.GetLength(); i++) {
					vector<Value> row;
					row.push_back(status_value);
					row.emplace_back(AwsJsonToString(items[i]));
					state.rows.push_back(std::move(row));
				}
				continue;
			}
			// Columns mode: the typed page Value carries the primary result key's list.
			if (result_key_col == DConstants::INVALID_INDEX || result.pages[page].IsNull()) {
				continue;
			}
			auto &page_children = StructValue::GetChildren(result.pages[page]);
			auto &list_value = page_children[result_key_col];
			if (list_value.IsNull()) {
				continue;
			}
			// How many leading columns the item itself fills (secondary result-key types
			// sit at the tail of output_types).
			idx_t item_columns = data.output_types.size() - data.secondary_result_cols.size();
			for (auto &item : ListValue::GetChildren(list_value)) {
				vector<Value> row;
				row.push_back(status_value);
				if (!data.item_shape.empty()) {
					// A list of scalars: the item is the single column.
					row.push_back(item);
				} else if (item.IsNull()) {
					for (idx_t col = 0; col < item_columns; col++) {
						row.emplace_back(Value(data.output_types[col]));
					}
				} else {
					for (auto &child : StructValue::GetChildren(item)) {
						row.push_back(child);
					}
				}
				// Secondary result keys: this page's value, repeated on the page's rows.
				for (auto member_idx : data.secondary_result_cols) {
					row.push_back(page_children[member_idx]);
				}
				state.rows.push_back(std::move(row));
			}
			continue;
		}

		if (data.variant_mode && result.page_status.size() == 1 && result.pages_json.size() > 1) {
			// An event-stream response: one VARIANT row per decoded event, same call_status.
			for (auto &event_json : result.pages_json) {
				vector<Value> row;
				row.push_back(status_value);
				row.emplace_back(event_json);
				state.rows.push_back(std::move(row));
			}
			continue;
		}
		// One row per page (and without a paginator, exactly one page).
		vector<Value> row;
		row.push_back(status_value);
		if (data.variant_mode) {
			// An event stream with zero events has no page JSON at all.
			if (page < result.pages_json.size()) {
				row.emplace_back(result.pages_json[page]);
			} else {
				row.emplace_back(Value(LogicalType::VARCHAR));
			}
		} else if (!data.output_members.empty()) {
			// The typed page STRUCT's children are exactly the bound output columns, in order.
			for (auto &child : StructValue::GetChildren(result.pages[page])) {
				row.push_back(child);
			}
		}
		state.rows.push_back(std::move(row));
	}

	if (!result.status.ok) {
		// A service error is a row, not an exception (Execute already threw for on_error =
		// 'raise'): call_status tells the story, the output columns are NULL. A failing page
		// ends a paginated scan the same way, after the rows of the pages that succeeded.
		vector<Value> row;
		row.push_back(result.status.ToValue());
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
	if (state.rows.empty() && data.options.empty_status) {
		// An OK call whose unnested listing is empty returns zero rows, which makes
		// call_status unobservable; empty_status := true emits one row with ok=true and
		// NULL output columns instead.
		vector<Value> row;
		row.push_back(result.status.ToValue());
		if (data.variant_mode) {
			row.emplace_back(Value(LogicalType::VARCHAR));
		} else {
			for (auto &type : data.output_types) {
				row.emplace_back(Value(type));
			}
		}
		state.rows.push_back(std::move(row));
	}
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
		output.CheckCardinality(0);
		return;
	}

	for (idx_t i = 0; i < to_emit; i++) {
		auto &row = state.rows[state.cursor + i];
		output.data[0].Append(row[0]);
		if (data.variant_mode && !data.options.dry_run) {
			continue; // handled below via the JSON -> VARIANT cast
		}
		for (idx_t col = 1; col < row.size(); col++) {
			output.data[col].Append(row[col]);
		}
	}
	if (data.variant_mode && !data.options.dry_run) {
		Vector json_vec(LogicalType::JSON(), to_emit);
		for (idx_t i = 0; i < to_emit; i++) {
			auto &json_text = state.rows[state.cursor + i][1];
			if (json_text.IsNull()) {
				json_vec.Append(Value(LogicalType::JSON()));
			} else {
				json_vec.Append(Value(StringValue::Get(json_text)).DefaultCastAs(LogicalType::JSON()));
			}
		}
		VectorOperations::DefaultCast(json_vec, output.data[1], to_emit);
	}
	output.CheckCardinality(to_emit);
	state.cursor += to_emit;
}

//===--------------------------------------------------------------------===//
// aws_sdk_call_variant scalar
//===--------------------------------------------------------------------===//

void AwsSdkCallVariantExec(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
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
		// The scalar form makes ONE call: no auto-pagination (callers drive tokens themselves).
		options.paginate = false;
		// Its tree is built from the raw page JSON; the typed form would go unread.
		options.typed_pages = false;
		options.json_pages = true;
		auto call = AwsSdkCall::Execute(context, StringValue::Get(op_value), inputs_value, options);

		JsonValue tree;
		if (options.dry_run) {
			tree.WithObject("call_status", CallStatusJson(call.status));
			JsonValue request_json;
			request_json.WithString("method", ToAws(call.request.method));
			request_json.WithString("url", ToAws(call.request.url));
			JsonValue headers_json;
			headers_json.AsObject(JsonValue());
			for (auto &header : call.request.headers) {
				headers_json.WithString(ToAws(header.first), ToAws(header.second));
			}
			request_json.WithObject("headers", headers_json);
			// Binary (CBOR) bodies are base64 in the JSON tree, like the columns form.
			if (Utf8Proc::IsValid(call.request.body.data(), call.request.body.size())) {
				request_json.WithString("body", ToAws(call.request.body));
			} else {
				request_json.WithString("body", ToAws(Blob::ToBase64(string_t(call.request.body))));
			}
			tree.WithObject("call_request", request_json);
		} else {
			if (call.status.ok) {
				tree = JsonValue(ToAws(call.pages_json.empty() ? string("{}") : call.pages_json[0]));
			}
			tree.WithObject("call_status", CallStatusJson(call.status));
		}
		json_vec.SetValue(i, Value(FromAws(tree.View().WriteCompact())).DefaultCastAs(LogicalType::JSON()));
	}
	VectorOperations::DefaultCast(json_vec, result, count);
}

//===--------------------------------------------------------------------===//
// aws_sdk_resolve_endpoint: the endpoint-rules engine as a scalar (for the
// smithy endpointTests vectors and for inspecting what a call would resolve)
//===--------------------------------------------------------------------===//

void ResolveEndpointExec(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
	auto count = args.size();
	for (idx_t i = 0; i < count; i++) {
		auto service = args.data[0].GetValue(i);
		auto params = args.data[1].GetValue(i);
		auto models_path = args.ColumnCount() > 2 ? args.data[2].GetValue(i) : Value();
		if (service.IsNull()) {
			result.SetValue(i, Value(LogicalType::VARCHAR));
			continue;
		}
		JsonValue reply;
		try {
			auto model = LoadAwsServiceModel(context, StringValue::Get(service),
			                                 models_path.IsNull() ? string() : StringValue::Get(models_path));
			auto resolved =
			    ResolveAwsEndpointRulesRaw(*model, params.IsNull() ? string("{}") : StringValue::Get(params));
			reply.WithString("url", ToAws(resolved.url));
			if (!resolved.signing_name.empty()) {
				reply.WithString("signingName", ToAws(resolved.signing_name));
			}
			if (!resolved.signing_region.empty()) {
				reply.WithString("signingRegion", ToAws(resolved.signing_region));
			}
			if (resolved.sigv4a_only) {
				reply.WithBool("sigv4aOnly", true);
			}
			if (resolved.has_disable_double_encoding) {
				reply.WithBool("disableDoubleEncoding", resolved.disable_double_encoding);
			}
			if (!resolved.headers.empty()) {
				JsonValue headers;
				headers.AsObject(JsonValue());
				for (auto &header : resolved.headers) {
					headers.WithString(ToAws(header.first), ToAws(header.second));
				}
				reply.WithObject("headers", headers);
			}
		} catch (std::exception &ex) {
			ErrorData error(ex);
			reply = JsonValue();
			reply.WithString("error", ToAws(error.RawMessage()));
		}
		result.SetValue(i, Value(FromAws(reply.View().WriteCompact())));
	}
}

//===--------------------------------------------------------------------===//
// aws_sdk_parse_response: the response path as a scalar (the protocol vectors'
// output direction, and offline response debugging)
//===--------------------------------------------------------------------===//

void ParseResponseExec(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
	auto count = args.size();
	for (idx_t i = 0; i < count; i++) {
		auto op = args.data[0].GetValue(i);
		auto status = args.data[1].GetValue(i);
		auto headers_json = args.data[2].GetValue(i);
		auto body = args.data[3].GetValue(i);
		auto body_is_base64 = args.data[4].GetValue(i);
		auto models_path = args.ColumnCount() > 5 ? args.data[5].GetValue(i) : Value();
		if (op.IsNull() || status.IsNull()) {
			result.SetValue(i, Value(LogicalType::VARCHAR));
			continue;
		}
		case_insensitive_map_t<string> headers;
		if (!headers_json.IsNull()) {
			JsonValue parsed(ToAws(StringValue::Get(headers_json)));
			if (!parsed.WasParseSuccessful()) {
				throw InvalidInputException("aws_sdk_parse_response: headers must be a JSON object");
			}
			for (const auto &entry : parsed.View().GetAllObjects()) {
				headers[FromAws(entry.first)] = FromAws(entry.second.AsString());
			}
		}
		string body_text;
		if (!body.IsNull()) {
			body_text = StringValue::Get(body);
			if (!body_is_base64.IsNull() && BooleanValue::Get(body_is_base64)) {
				body_text = Blob::FromBase64(string_t(body_text));
			}
		}
		auto reply = AwsSdkParseResponse(context, StringValue::Get(op),
		                                 status.DefaultCastAs(LogicalType::INTEGER).GetValue<int32_t>(), headers,
		                                 body_text, models_path.IsNull() ? string() : StringValue::Get(models_path));
		result.SetValue(i, Value(FromAws(reply.View().WriteCompact())));
	}
}

//===--------------------------------------------------------------------===//
// aws_sdk_implemented_traits: the trait-gate table as rows
//===--------------------------------------------------------------------===//

struct TraitsState : public GlobalTableFunctionState {
	idx_t cursor = 0;
};

unique_ptr<FunctionData> TraitsBind(ClientContext &, TableFunctionBindInput &, vector<LogicalType> &return_types,
                                    vector<Identifier> &names) {
	names.emplace_back("trait");
	return_types.push_back(LogicalType::VARCHAR);
	return nullptr;
}

unique_ptr<GlobalTableFunctionState> TraitsInit(ClientContext &, TableFunctionInitInput &) {
	return make_uniq<TraitsState>();
}

void TraitsExec(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<TraitsState>();
	auto &traits = AwsSdkImplementedTraits();
	idx_t to_emit = MinValue<idx_t>(traits.size() - state.cursor, STANDARD_VECTOR_SIZE);
	for (idx_t i = 0; i < to_emit; i++) {
		output.data[0].Append(Value(traits[state.cursor + i]));
	}
	output.CheckCardinality(to_emit);
	state.cursor += to_emit;
}

//===--------------------------------------------------------------------===//
// aws_sdk_models_version: provenance of the baked models
//===--------------------------------------------------------------------===//

void ModelsVersionExec(DataChunk &args, ExpressionState &state, Vector &result) {
	child_list_t<Value> values;
	values.emplace_back("botocore_version", Value(BAKED_AWS_BOTOCORE_VERSION));
	values.emplace_back("botocore_commit", Value(BAKED_AWS_BOTOCORE_COMMIT));
	values.emplace_back("botocore_date", Value(BAKED_AWS_BOTOCORE_DATE));
	// service_count is what THIS build compiled in (AWS_BAKED_SERVICES can restrict it);
	// generated_service_count is what the generator emitted into src/aws_models/.
	values.emplace_back("service_count", Value::UINTEGER(BAKED_AWS_MODEL_COUNT));
	values.emplace_back("generated_service_count", Value::UINTEGER(BAKED_AWS_GENERATED_SERVICE_COUNT));
	result.Reference(Value::STRUCT(std::move(values)), count_t(args.size()));
}

LogicalType ModelsVersionType() {
	return LogicalType::STRUCT({{"botocore_version", LogicalType::VARCHAR},
	                            {"botocore_commit", LogicalType::VARCHAR},
	                            {"botocore_date", LogicalType::VARCHAR},
	                            {"service_count", LogicalType::UINTEGER},
	                            {"generated_service_count", LogicalType::UINTEGER}});
}

} // namespace

//===--------------------------------------------------------------------===//
// Registration
//===--------------------------------------------------------------------===//

void AwsSdkCallFunctions::Register(ExtensionLoader &loader) {
	FunctionSignature call_signature;
	call_signature.AddPositionalOnly("op", LogicalType::VARCHAR);
	call_signature.AddKeywordOnly("inputs", LogicalType::ANY, Value());
	call_signature.AddKeywordOnly("output_format", LogicalType::VARCHAR, Value());
	call_signature.AddKeywordOnly("options", LogicalType::ANY, Value());
	TableFunction call_fn("aws_sdk_call", std::move(call_signature), AwsSdkCallExec, AwsSdkCallBind, AwsSdkCallInit);
	loader.RegisterFunction(Documented(
	    std::move(call_fn),
	    "Calls any operation of an AWS 'json' or 'rest-json' protocol service, driven by the service's model: "
	    "`op` is '<service> <operation>' in CLI vocabulary, `inputs` the operation's input as a STRUCT (or a "
	    "--cli-input-json string), `output_format` 'columns' (default, model-typed columns) or 'variant', and "
	    "`options` "
	    "how the call is made (region, endpoint, secret, retry, timeout, paginate, empty_status, on_error, dry_run, "
	    "models_path). The synthetic call_status column always comes first. "
	    "There are two error channels: a SERVICE error becomes a row whose call_status tells the story "
	    "(on_error := 'raise' turns it into an exception), while bind-time refusals - an unknown "
	    "service/operation/member, a missing required member, the trait gate - are always exceptions. "
	    "dry_run adds call_request second and keeps the real call's output columns, NULL on its one row, so "
	    "SQL written against the real schema binds and runs. A result key that is a list of scalars becomes one "
	    "column named after the list member (dynamodb list-tables -> TableNames, one name per row). An empty "
	    "listing returns zero rows - call_status included; options.empty_status := true emits one ok row with "
	    "NULL outputs instead. "
	    "Operations with a modelled paginator are followed to the end and unnested to one row per item of the "
	    "primary (first) result key unless options.paginate is false; a paginator with several result keys adds "
	    "one column per secondary key carrying that page's value, and one with a more_results member stops when "
	    "it turns false, like botocore. An operation without a modelled paginator still paginates when it follows "
	    "the token convention (a string NextToken/nextToken - or Marker/ContinuationToken - in both input and "
	    "output, a MaxResults/maxResults limit, exactly one list member in the output); botocore has no such "
	    "fallback, and options.paginate := false opts out.",
	    "FROM aws_sdk_call('s3tables list-table-buckets', options := {region: 'us-east-1'})", "aws_sdk"));

	ScalarFunctionSet variant_set("aws_sdk_call_variant");
	ScalarFunction two_args("aws_sdk_call_variant", {LogicalType::VARCHAR, LogicalType::ANY}, LogicalType::VARIANT(),
	                        AwsSdkCallVariantExec);
	ScalarFunction three_args("aws_sdk_call_variant", {LogicalType::VARCHAR, LogicalType::ANY, LogicalType::ANY},
	                          LogicalType::VARIANT(), AwsSdkCallVariantExec);
	// The calls have side effects on the service; never constant-fold or reorder them away.
	two_args.SetStability(FunctionStability::VOLATILE);
	three_args.SetStability(FunctionStability::VOLATILE);
	// Resolution/validation/serialization errors are thrown at execution time; an unmarked
	// throwing scalar escalates to an InternalException that invalidates the whole database.
	two_args.SetFallible();
	three_args.SetFallible();
	// NULL inputs are legal (an operation without required members); only a NULL op short-circuits.
	two_args.SetNullHandling(FunctionNullHandling::SPECIAL_HANDLING);
	three_args.SetNullHandling(FunctionNullHandling::SPECIAL_HANDLING);
	variant_set.AddFunction(two_args);
	variant_set.AddFunction(three_args);
	loader.RegisterFunction(variant_set);

	ScalarFunctionSet parse_set("aws_sdk_parse_response");
	ScalarFunction parse_five(
	    "aws_sdk_parse_response",
	    {LogicalType::VARCHAR, LogicalType::INTEGER, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::BOOLEAN},
	    LogicalType::VARCHAR, ParseResponseExec);
	ScalarFunction parse_six("aws_sdk_parse_response",
	                         {LogicalType::VARCHAR, LogicalType::INTEGER, LogicalType::VARCHAR, LogicalType::VARCHAR,
	                          LogicalType::BOOLEAN, LogicalType::VARCHAR},
	                         LogicalType::VARCHAR, ParseResponseExec);
	parse_five.SetFallible();
	parse_six.SetFallible();
	parse_set.AddFunction(parse_five);
	parse_set.AddFunction(parse_six);
	loader.RegisterFunction(parse_set);

	ScalarFunctionSet resolve_set("aws_sdk_resolve_endpoint");
	ScalarFunction resolve_two("aws_sdk_resolve_endpoint", {LogicalType::VARCHAR, LogicalType::VARCHAR},
	                           LogicalType::VARCHAR, ResolveEndpointExec);
	ScalarFunction resolve_three("aws_sdk_resolve_endpoint",
	                             {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR},
	                             LogicalType::VARCHAR, ResolveEndpointExec);
	resolve_two.SetFallible();
	resolve_three.SetFallible();
	resolve_set.AddFunction(resolve_two);
	resolve_set.AddFunction(resolve_three);
	loader.RegisterFunction(resolve_set);

	// Provenance of the baked models: what the generator read, and how many services this
	// build carries (AWS_BAKED_SERVICES can restrict the baked set at compile time).
	ScalarFunction models_version("aws_sdk_models_version", {}, ModelsVersionType(), ModelsVersionExec);
	loader.RegisterFunction(models_version);

	TableFunction traits_fn("aws_sdk_implemented_traits", {}, TraitsExec, TraitsBind, TraitsInit);
	loader.RegisterFunction(Documented(
	    std::move(traits_fn),
	    "Lists the C2J model traits the aws_sdk_call interpreter implements (the trait gate's single table, "
	    "src/aws_sdk_trait_gate.cpp). An operation whose model carries any trait outside this set is refused at "
	    "bind time instead of serializing a best-effort, non-conformant request.",
	    "FROM aws_sdk_implemented_traits()", "aws_sdk"));
}

} // namespace duckdb
