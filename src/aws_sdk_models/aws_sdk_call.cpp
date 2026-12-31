#include "aws_sdk_call_functions.hpp"

#include "aws_http_client.hpp"
#include "aws_sdk_call.hpp"
#include "aws_body_stats.hpp"
#include "aws_sdk_customizations.hpp"
#include "aws_sdk_endpoint_rules.hpp"
#include "aws_sdk_eventstream.hpp"
#include "aws_sdk_interpreter.hpp"
#include "aws_sdk_wire.hpp"
#include "utils/utils.hpp"

#include "duckdb.hpp"
#include "duckdb/common/error_data.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/blob.hpp"
#include "utf8proc_wrapper.hpp"
#include "duckdb/common/vector_operations/vector_operations.hpp"
#include "duckdb/execution/expression_executor_state.hpp"
#include "duckdb/function/function_set.hpp"
#include "duckdb/function/table_function_input.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

namespace duckdb {

namespace {

using aws_json::JsonValue;
using aws_json::JsonView;

string FromAws(const Aws::String &s) {
	return {s.data(), s.size()};
}

Aws::String ToAws(const string &s) {
	return {s.data(), s.size()};
}

//===--------------------------------------------------------------------===//
// aws_sdk_call bind
//===--------------------------------------------------------------------===//

struct AwsSdkCallBindData : public TableFunctionData {
	AwsSdkOp op;
	//! The validated input tree, serialized (JsonValue is not copy-cheap; the text is). A blob
	//! payload member is NOT in it (a placeholder holds its place): its bytes are `input_payload`.
	string inputs_json;
	//! The input's blob payload, by reference to the query's own value (or decoded once from
	//! base64 JSON text) - validated here, sent as is.
	AwsPayload input_payload;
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
	result->op = ResolveAwsSdkOp(context, op_string, result->options.models_source);
	auto &model = *result->op.model;
	auto &operation = *result->op.operation;

	auto inputs_value = NamedParam(input, "inputs");
	auto inputs_json = [&]() {
		AwsBodyPhase normalize_phase("bind.normalize");
		return NormalizeAwsSdkInputs(model, operation, inputs_value, &result->input_payload);
	}();
	// The input half of the trait gate, scoped to the members this call passes - at bind
	// time, dry_run included (Resolve ran the op/output half; Execute re-checks both).
	CheckAwsSdkTraitGateForInputs(model, operation, inputs_json.View());
	{
		AwsBodyPhase serialize_phase("bind.serialize_inputs");
		result->inputs_json = FromAws(inputs_json.View().WriteCompact());
	}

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

	// Streams never paginate (botocore: a streaming operation has no paginator). An
	// event-stream output can still match the convention paginator's shape (a token pair
	// plus one list member), but its pages are frames, not listings - resolving a
	// paginator here would unnest pages the stream never fills.
	if (result->options.paginate && AwsEventStreamOutputMember(model, operation).empty()) {
		result->paginator = model.FindPaginator(operation.name);
		if (!result->paginator) {
			if (!result->options.dry_run && model.HasUninterpretablePaginator(operation.name)) {
				// botocore DOES model a paginator here, this interpreter just cannot drive
				// it (JMESPath tokens, multi-marker continuation like S3
				// ListObjectVersions): refuse rather than silently return one page as if
				// it were the whole listing.
				throw NotImplementedException(
				    "aws_sdk_call: '%s''s modeled paginator is not supported yet; pass options.paginate := false "
				    "to fetch one explicit page and drive its markers yourself",
				    operation.name);
			}
			auto convention = AwsConventionPaginator(model, operation);
			if (convention.supported) {
				result->convention_paginator = make_uniq<AwsPaginator>(std::move(convention));
				result->paginator = result->convention_paginator.get();
			}
		}
	}
	// max_items counts the primary result key's items, so it needs the per-item row stream a
	// paginator produces; refused at bind rather than silently returning everything. dry_run
	// never calls (its one row is about the request), so it tolerates max_items - same
	// exemption the eager Execute makes.
	if (result->options.max_items > 0 && !result->paginator && !result->options.dry_run) {
		throw InvalidInputException("aws_sdk_call: options.max_items requires a paginated operation, and '%s' "
		                            "has no supported paginator (or options.paginate is false)",
		                            operation.name);
	}
	// The same bind-time promise in both output modes: a paginator whose primary result key
	// does not resolve to a LIST member produces no per-item rows (variant mode appends zero
	// item rows per page), so max_items could never fire - refuse it here exactly like the
	// columns-mode fallback below does, rather than silently streaming the whole listing.
	if (result->options.max_items > 0 && result->paginator && !result->options.dry_run) {
		bool primary_key_is_list = false;
		if (!operation.output_shape.empty() && !result->paginator->result_keys.empty()) {
			auto &op_output_shape = model.RequireShape(operation.output_shape);
			for (auto &member : op_output_shape.members) {
				if (member.name == result->paginator->result_keys[0]) {
					primary_key_is_list = model.RequireShape(member.shape).type == AwsShapeType::LIST;
					break;
				}
			}
		}
		if (!primary_key_is_list) {
			throw InvalidInputException("aws_sdk_call: options.max_items requires a paginated operation, and "
			                            "'%s''s paginator has no primary result-key list to count",
			                            operation.name);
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
		// fine); reachable only through a models_source service, and variant mode handles it.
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
		// max_items was already refused above for this case (dry_run excepted).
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
	bool started = false;
	//! The lazy page cursor (never constructed for dry_run, which synthesizes its one row).
	unique_ptr<AwsSdkCallPager> pager;
	//! Row-major buffer of the CURRENT page's not-yet-emitted rows; column 0 is call_status.
	//! In variant mode column 1 holds the JSON text that becomes the VARIANT (as a VARCHAR
	//! Value). Cleared once emitted - a LIMITed query holds one page, never the listing.
	vector<vector<Value>> rows;
	//! Columns mode: the received blob payload of a row (by row index into `rows`), emitted
	//! straight from the buffer into `payload_column`, whose Value in `rows` is a NULL
	//! placeholder.
	unordered_map<idx_t, AwsPayload> row_payloads;
	idx_t payload_column = DConstants::INVALID_INDEX;
	idx_t cursor = 0;
	//! Items of the primary result key emitted so far (options.max_items accounting).
	int64_t items_emitted = 0;
	//! Whether any row was buffered at all (options.empty_status).
	bool any_rows = false;
	//! The stream ended: pager exhausted, a failure rowed/thrown, or max_items reached.
	bool stream_done = false;
	//! The primary result key's member position in the output shape, for unnesting typed pages.
	idx_t result_key_col = DConstants::INVALID_INDEX;
	//! The latest OK page's status: what the empty_status row and the max_items trailing row
	//! report (an empty listing still fetched one OK page before the stream ended).
	AwsCallStatus last_ok_status;
};

//! Keeps a payload buffer alive for as long as the output vector that points into it.
struct AwsPayloadVectorHolder : public AuxiliaryDataHolder {
	explicit AwsPayloadVectorHolder(AwsPayload payload_p) : payload(std::move(payload_p)) {
	}
	idx_t GetAllocationSize() const override {
		return payload.Bytes().size();
	}
	AwsPayload payload;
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
	// Resume fields of the table function's trailing rows; the scalar form never sets them.
	if (status.page_offset >= 0 || !status.continuation_token.empty()) {
		json.WithString("continuation_token", ToAws(status.continuation_token));
		// The typed column is BIGINT; keep the JSON face identical in width.
		json.WithInt64("page_offset", status.page_offset < 0 ? 0 : status.page_offset);
	}
	return json;
}

//! A row whose output columns are all NULL: the failure row, the max_items trailing row and
//! the empty_status row - only call_status varies.
vector<Value> StatusOnlyRow(const AwsSdkCallBindData &data, const AwsCallStatus &status) {
	vector<Value> row;
	row.push_back(status.ToValue());
	if (data.options.dry_run) {
		row.push_back(Value(AwsCallRequestType()));
	}
	if (data.variant_mode) {
		row.emplace_back(Value(LogicalType::VARCHAR));
	} else {
		for (auto &type : data.output_types) {
			row.emplace_back(Value(type));
		}
	}
	return row;
}

//! Start the call: dry_run synthesizes its one row eagerly; everything else constructs the
//! page cursor - nothing is sent until the first page pull.
void StartAwsSdkCall(ClientContext &context, const AwsSdkCallBindData &data, AwsSdkCallState &state) {
	auto &model = *data.op.model;
	auto &operation = *data.op.operation;

	// The bind step already decided whether this call paginates (options.paginate AND a
	// supported paginator whose result_key the schema could unnest); mirror that decision.
	auto options = data.options;
	options.paginate = data.paginator != nullptr;
	// Each output mode consumes exactly one page representation; only that one is built.
	options.typed_pages = !data.variant_mode;
	options.json_pages = data.variant_mode;
	// Variant mode renders one row per decoded frame - the only surface allowed to execute
	// an event-stream operation.
	options.event_stream_rows = data.variant_mode;
	// A blob payload output comes back as the received buffer, emitted without a copy.
	options.raw_payload_pages = true;
	// Inputs were validated and canonicalized at bind time; replay the canonical JSON, with
	// the blob payload (kept aside at bind) by reference.
	auto inputs = operation.input_shape.empty() ? Value() : Value(data.inputs_json);

	if (data.options.dry_run) {
		// One row: status, the signed request, and the output columns as typed NULLs (the
		// first page only - nothing was fetched), so downstream SQL binds and runs.
		auto result = [&]() {
			AwsBodyPhase execute_phase("execute");
			return AwsSdkCall::Execute(context, data.op, inputs, data.input_payload, options);
		}();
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
		state.any_rows = true;
		state.stream_done = true;
		return;
	}

	// Columns mode, one row per page: the output column a blob payload is emitted into.
	if (!data.variant_mode && !data.unnest) {
		auto payload_member = AwsOutputBlobPayloadMember(model, operation);
		for (idx_t i = 0; i < data.output_members.size() && !payload_member.empty(); i++) {
			if (data.output_members[i].name == payload_member) {
				state.payload_column = i + 1; // column 0 is call_status
			}
		}
	}

	// The primary result key's member position in the output shape, for unnesting typed pages.
	if (data.paginator && !data.paginator->result_keys.empty()) {
		auto &output_shape = model.RequireShape(operation.output_shape);
		for (idx_t i = 0; i < output_shape.members.size(); i++) {
			if (output_shape.members[i].name == data.paginator->result_keys[0]) {
				state.result_key_col = i;
				break;
			}
		}
	}

	state.pager = AwsSdkCallPager::Start(context, data.op, inputs, data.input_payload, options);
}

//! Convert ONE fetched page into buffered rows; returns how many primary-result-key ITEM rows
//! it appended (what max_items counts - zero for the whole-page row shapes, which cannot bind
//! max_items in the first place).
idx_t AppendPageRows(const AwsSdkCallBindData &data, AwsSdkCallState &state, const AwsCallResult &result) {
	auto &model = *data.op.model;
	auto &operation = *data.op.operation;
	if (result.page_status.empty()) {
		return 0;
	}
	auto status_value = result.page_status[0].ToValue();
	idx_t item_rows = 0;

	if (data.paginator && (data.unnest || data.variant_mode)) {
		// One row per item of the result_key list; call_status repeated per row.
		if (data.variant_mode) {
			// From the raw page JSON, so fields the model does not know survive. Rows
			// come from the PRIMARY result key; with several result keys, use
			// paginate := false (whole pages) to read the others. Bounds-checked: no
			// result shape may turn a missing page into an InternalException (event
			// streams fill event_rows instead of pages_json, and a paginator never
			// binds to one - but a user model decides the shape, not this code).
			if (result.pages_json.empty()) {
				return 0;
			}
			JsonValue body(ToAws(result.pages_json[0]));
			auto result_key = ToAws(data.paginator->result_keys[0]);
			auto view = body.View();
			if (!view.KeyExists(result_key) || !view.GetObject(result_key).IsListType()) {
				return 0;
			}
			auto items = view.GetObject(result_key).AsArray();
			for (size_t i = 0; i < items.GetLength(); i++) {
				vector<Value> row;
				row.push_back(status_value);
				row.emplace_back(AwsJsonToString(items[i]));
				state.rows.push_back(std::move(row));
				item_rows++;
			}
			return item_rows;
		}
		// Columns mode: the typed page Value carries the primary result key's list.
		// Bounds-checked like the JSON read above.
		if (state.result_key_col == DConstants::INVALID_INDEX || result.pages.empty() || result.pages[0].IsNull()) {
			return 0;
		}
		auto &page_children = StructValue::GetChildren(result.pages[0]);
		auto &list_value = page_children[state.result_key_col];
		if (list_value.IsNull()) {
			return 0;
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
			item_rows++;
		}
		return item_rows;
	}

	if (data.variant_mode && !AwsEventStreamOutputMember(model, operation).empty()) {
		// An event-stream response: one VARIANT row per decoded frame, same call_status.
		// The rows arrive as VARIANT Values (a binary frame's payload rides as a BLOB,
		// which the page-JSON path could not carry). The stream discriminator holds for
		// ZERO frames too: a clean empty stream is zero rows - never one OK/NULL page row,
		// which would be indistinguishable from a single-null-frame stream. empty_status
		// stays the deliberate way to observe the status of an empty result.
		for (auto &event_row : result.event_rows) {
			vector<Value> row;
			row.push_back(status_value);
			row.push_back(event_row);
			state.rows.push_back(std::move(row));
		}
		return 0;
	}
	// One row per page (and without a paginator, exactly one page).
	vector<Value> row;
	row.push_back(status_value);
	bool has_payload = !result.payloads.empty() && result.payloads[0].IsSet();
	if (data.variant_mode && has_payload) {
		// The page is the blob payload alone (every other member of a payload-bound output
		// is header- or status-located, which page JSON never carries): a VARIANT holding
		// the BLOB itself, where page JSON could only carry base64 text.
		child_list_t<Value> members;
		auto member = AwsOutputBlobPayloadMember(model, operation);
		AwsBodyStats::Copy("response.variant_value", result.payloads[0].Bytes().size());
		members.emplace_back(member, Value::BLOB_RAW(result.payloads[0].Bytes()));
		row.push_back(Value::STRUCT(std::move(members)).DefaultCastAs(LogicalType::VARIANT()));
	} else if (data.variant_mode) {
		if (!result.pages_json.empty()) {
			row.emplace_back(result.pages_json[0]);
		} else {
			row.emplace_back(Value(LogicalType::VARCHAR));
		}
	} else if (!data.output_members.empty()) {
		// The typed page STRUCT's children are exactly the bound output columns, in order;
		// a blob payload's is a NULL placeholder, its bytes emitted from the buffer.
		for (auto &child : StructValue::GetChildren(result.pages[0])) {
			row.push_back(child);
		}
		if (has_payload) {
			state.row_payloads[state.rows.size()] = result.payloads[0];
		}
	}
	state.rows.push_back(std::move(row));
	return 0;
}

//! Pull ONE page from the cursor into the row buffer, applying the streaming failure
//! contract and max_items. Sets state.stream_done when the stream ended.
void PullAwsSdkCallPage(const AwsSdkCallBindData &data, AwsSdkCallState &state) {
	AwsCallResult page;
	{
		AwsBodyPhase execute_phase("execute");
		if (!state.pager->NextPage(page)) {
			// The listing ended cleanly (a stream never ends on its FIRST pull, so
			// last_ok_status holds the final OK page's status). An OK call whose unnested
			// listing is empty returns zero rows, which makes call_status unobservable;
			// empty_status := true emits one row with ok=true and NULL output columns instead.
			state.stream_done = true;
			if (!state.any_rows && data.options.empty_status) {
				state.rows.push_back(StatusOnlyRow(data, state.last_ok_status));
				state.any_rows = true;
			}
			return;
		}
	}

	if (!page.status.ok && page.page_status.empty()) {
		// An HTTP-level failure (an event-stream exception frame lands in event_rows and
		// page_status instead, handled below as rows). The streaming contract: rows already
		// delivered stay delivered - a LATER-page failure appends ONE TRAILING ERROR ROW
		// after them (on_error := 'raise' throws instead, mid-stream), carrying the
		// continuation token that refetches the failed page.
		auto status = page.status;
		if (state.pager->PagesFetched() > 1) {
			status.error_message += StringUtil::Format(
			    " (failed fetching page %llu with continuation token '%s'; the %llu earlier "
			    "page(s) were emitted - resume from call_status.continuation_token)",
			    state.pager->PagesFetched(), state.pager->CurrentPageToken(), state.pager->PagesFetched() - 1);
			status.continuation_token = state.pager->CurrentPageToken();
			status.page_offset = 0;
		}
		if (data.options.raise_on_error) {
			ThrowAwsSdkCallError(state.pager->OpLabel(), status);
		}
		state.rows.push_back(StatusOnlyRow(data, status));
		state.any_rows = true;
		state.stream_done = true;
		return;
	}

	if (!page.status.ok) {
		// An event-stream failure: the frames - the failing one included - ARE the rows,
		// each carrying the failed call_status. Raise mode throws without delivering them.
		if (data.options.raise_on_error) {
			ThrowAwsSdkCallError(state.pager->OpLabel(), page.status);
		}
		AppendPageRows(data, state, page);
		if (!state.rows.empty()) {
			state.any_rows = true;
		}
		state.stream_done = true;
		return;
	}
	state.last_ok_status = page.page_status.empty() ? page.status : page.page_status[0];

	auto appended = AppendPageRows(data, state, page);
	if (!state.rows.empty()) {
		state.any_rows = true;
	}

	// CLI parity --max-items: count the primary result key's items, truncate mid-page, and
	// surface the resume point (the token that refetches the CURRENT page + how many of its
	// items were already emitted) in one trailing status row - what awscli builds its
	// composite NextToken from.
	if (data.options.max_items > 0 && appended > 0) {
		auto allowed = data.options.max_items - state.items_emitted;
		auto emitted_of_page = NumericCast<int64_t>(appended);
		bool truncated_mid_page = emitted_of_page > allowed;
		if (truncated_mid_page) {
			state.rows.resize(state.rows.size() - NumericCast<idx_t>(emitted_of_page - allowed));
			emitted_of_page = allowed;
		}
		state.items_emitted += emitted_of_page;
		if (state.items_emitted >= data.options.max_items) {
			state.stream_done = true;
			if (truncated_mid_page || !state.pager->Finished()) {
				auto status = state.last_ok_status;
				status.continuation_token = state.pager->CurrentPageToken();
				status.page_offset = emitted_of_page;
				status.error_message = StringUtil::Format(
				    "max_items %lld reached before the listing ended; resume by refetching the page "
				    "call_status.continuation_token names and skipping call_status.page_offset item(s)",
				    data.options.max_items);
				state.rows.push_back(StatusOnlyRow(data, status));
			}
		}
	}
}

//! Appends one BLOB to `vector` that POINTS INTO the payload buffer instead of copying it into
//! the string heap; the vector keeps the buffer alive (auxiliary data) for as long as it lives.
void EmitPayload(Vector &vector, const AwsPayload &payload) {
	auto &bytes = payload.Bytes();
	if (bytes.size() > NumericLimits<uint32_t>::Maximum()) {
		throw InvalidInputException("aws_sdk_call: a %llu-byte payload does not fit a BLOB value (4 GiB at most)",
		                            static_cast<unsigned long long>(bytes.size()));
	}
	vector.Append(Value::BLOB_RAW(string()));
	auto index = vector.size() - 1;
	FlatVector::GetDataMutable<string_t>(vector)[index] =
	    string_t(bytes.data(), UnsafeNumericCast<uint32_t>(bytes.size()));
	StringVector::AddAuxiliaryData(vector, make_uniq<AwsPayloadVectorHolder>(payload));
}

void AwsSdkCallExec(ClientContext &context, TableFunctionInput &data_p, DataChunk &output) {
	auto &data = data_p.bind_data->Cast<AwsSdkCallBindData>();
	auto &state = data_p.global_state->Cast<AwsSdkCallState>();
	if (!state.started) {
		StartAwsSdkCall(context, data, state);
		state.started = true;
	}

	// Lazy: fetch the next page only when the engine asks for more rows - a LIMIT (or an
	// abandoned scan) never pays for pages past the last row it consumed, and the buffer
	// holds one page, never the whole listing.
	while (state.cursor == state.rows.size() && !state.stream_done) {
		state.rows.clear();
		state.row_payloads.clear();
		state.cursor = 0;
		PullAwsSdkCallPage(data, state);
	}

	idx_t remaining = state.rows.size() - state.cursor;
	idx_t to_emit = MinValue<idx_t>(remaining, STANDARD_VECTOR_SIZE);
	if (to_emit == 0) {
		output.CheckCardinality(0);
		return;
	}

	AwsBodyPhase emit_phase("sql.emit");
	for (idx_t i = 0; i < to_emit; i++) {
		auto &row = state.rows[state.cursor + i];
		output.data[0].Append(row[0]);
		if (data.variant_mode && !data.options.dry_run) {
			continue; // handled below via the JSON -> VARIANT cast
		}
		auto payload = state.row_payloads.find(state.cursor + i);
		for (idx_t col = 1; col < row.size(); col++) {
			auto &cell = row[col];
			if (col == state.payload_column && payload != state.row_payloads.end()) {
				EmitPayload(output.data[col], payload->second);
				continue;
			}
			if (!cell.IsNull() &&
			    (cell.type().id() == LogicalTypeId::BLOB || cell.type().id() == LogicalTypeId::VARCHAR) &&
			    StringValue::Get(cell).size() >= AwsBodyStats::BODY_SIZED_BYTES) {
				AwsBodyStats::Copy("sql.vector_append", StringValue::Get(cell).size());
			}
			output.data[col].Append(cell);
		}
	}
	if (data.variant_mode && !data.options.dry_run) {
		// Event-stream rows are already VARIANT Values (their payload can be a BLOB, which
		// JSON text cannot carry) - append them as built. A result is never mixed: either
		// every row is a decoded frame or every row is page JSON, so the first row decides.
		if (state.rows[state.cursor][1].type().id() == LogicalTypeId::VARIANT) {
			for (idx_t i = 0; i < to_emit; i++) {
				output.data[1].Append(state.rows[state.cursor + i][1]);
			}
		} else {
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
	}
	output.CheckCardinality(to_emit);
	state.cursor += to_emit;
}

//===--------------------------------------------------------------------===//
// aws_sdk_call scalar (one VARIANT per row)
//===--------------------------------------------------------------------===//

//! One row's call, fully resolved up front: running it touches no ClientContext state -
//! it signs with the snapshot and sends over `db`'s transport.
struct VariantCallJob {
	//! NULL op: no call, NULL result.
	bool skip = false;
	AwsSdkOp op;
	Value inputs;
	AwsCallOptions options;
	AwsCredentialsSource credentials;
	string region;
	//! Outcome: the JSON text of the variant tree, or the captured per-row error.
	string json;
	unique_ptr<ErrorData> error;
};

void RunVariantCallJob(DatabaseInstance &db, VariantCallJob &job) {
	try {
		auto call = AwsSdkCall::Execute(db, job.op, job.inputs, job.options, job.credentials, job.region);
		JsonValue tree;
		if (job.options.dry_run) {
			tree.WithObject("call_status", CallStatusJson(call.status));
			JsonValue request_json;
			request_json.WithString("method", ToAws(call.request.method));
			request_json.WithString("url", ToAws(call.request.url));
			auto headers_json = AwsJsonEmptyObject();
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
		job.json = FromAws(tree.View().WriteCompact());
	} catch (std::exception &ex) {
		// Captured, not thrown: the caller re-raises it as the chunk's error and stops
		// admitting the rows after it.
		job.error = make_uniq<ErrorData>(ex);
	} catch (...) {
		job.error = make_uniq<ErrorData>("aws_sdk_call: unknown error");
	}
}

void AwsSdkCallVariantExec(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetClientContext();
	auto &db = DatabaseInstance::GetDatabase(context);
	AwsInstanceBinding aws_binding(db);
	auto count = args.size();
	Vector json_vec(LogicalType::JSON(), count);

	// Resolution runs first, for the whole chunk (secret lookup, settings, model load);
	// each distinct (secret, region, target) resolves ONCE per chunk and its credentials
	// are snapshotted. The calls themselves then run SERIALLY, in row order.
	std::map<string, std::pair<AwsCredentialsSource, string>> resolved_cache;
	vector<VariantCallJob> jobs(count);
	for (idx_t i = 0; i < count; i++) {
		auto &job = jobs[i];
		auto op_value = args.data[0].GetValue(i);
		if (op_value.IsNull()) {
			job.skip = true;
			continue;
		}
		job.inputs = args.data[1].GetValue(i);
		auto options_value = args.ColumnCount() > 2 ? args.data[2].GetValue(i) : Value();
		job.options = ParseAwsSdkCallOptions(options_value);
		// The hook makes backoff waits and re-sends stop when the query is cancelled.
		AwsInstallInterruptCheck(job.options, context);
		// The scalar form makes ONE call: no auto-pagination (callers drive tokens themselves).
		job.options.paginate = false;
		// Its tree is built from the raw page JSON; the typed form would go unread.
		job.options.typed_pages = false;
		job.options.json_pages = true;
		job.op = AwsSdkCall::Resolve(context, StringValue::Get(op_value), job.options.models_source);
		// The auth class is part of the key: resolution skips credentials for an auth-none op
		// with no named secret, is SKIPPED entirely under options.unsigned, but THROWS for a
		// signed op, so neither an auth-none row's null resolution nor an unsigned row's empty
		// one may ever be reused by a signed row. The modeled target is part of the key too:
		// two buckets in one chunk may resolve DIFFERENT scoped secrets, so a row's
		// credentials must never be reused for a row acting on another target.
		// "\n" cannot appear in a secret name, region option or S3 bucket name.
		auto auth_class = job.options.unsigned_request                        ? "u\n"
		                  : (job.op.operation && job.op.operation->auth_none) ? "n\n"
		                                                                      : "s\n";
		auto target_path = job.options.secret.empty() ? AwsSdkCallTargetPath(job.op, job.inputs) : string();
		auto cache_key = auth_class + job.options.secret + "\n" + job.options.region + "\n" + target_path;
		auto cached = resolved_cache.find(cache_key);
		if (cached == resolved_cache.end()) {
			auto resolved = AwsSdkCall::ResolveCredentialsAndRegion(context, job.op, job.inputs, job.options);
			if (resolved.first) {
				auto snapshot = resolved.first();
				resolved.first = [snapshot]() {
					return snapshot;
				};
			}
			cached = resolved_cache.emplace(std::move(cache_key), std::move(resolved)).first;
		}
		job.credentials = cached->second.first;
		job.region = cached->second.second;
	}

	// The calls run serially, in row order, and STOP at the first failing row: with
	// mutating operations, no call may start after one has already failed - the rows
	// before the failure completed, the rows after it were never sent.
	for (auto &job : jobs) {
		if (!job.skip) {
			RunVariantCallJob(db, job);
			if (job.error) {
				job.error->Throw();
			}
		}
	}
	for (idx_t i = 0; i < count; i++) {
		if (jobs[i].skip) {
			json_vec.SetValue(i, Value(LogicalType::JSON()));
		} else {
			json_vec.SetValue(i, Value(jobs[i].json).DefaultCastAs(LogicalType::JSON()));
		}
	}
	VectorOperations::DefaultCast(json_vec, result, count);
}

//===--------------------------------------------------------------------===//
// aws_sdk_resolve_endpoint: the endpoint-rules engine as a scalar (for the
// smithy endpointTests vectors and for inspecting what a call would resolve)
//===--------------------------------------------------------------------===//

void ResolveEndpointExec(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetClientContext();
	auto count = args.size();
	for (idx_t i = 0; i < count; i++) {
		auto service = args.data[0].GetValue(i);
		auto params = args.data[1].GetValue(i);
		auto models_source = args.ColumnCount() > 2 ? args.data[2].GetValue(i) : Value();
		if (service.IsNull()) {
			result.SetValue(i, Value(LogicalType::VARCHAR));
			continue;
		}
		// An explicit models_source argument is validated like the other surfaces (the
		// empty string is refused); NULL/absent falls through to the aws_sdk_models_source
		// setting.
		string per_call_source;
		if (!models_source.IsNull()) {
			per_call_source = StringValue::Get(models_source);
			CheckAwsModelsSourceSpelling(per_call_source, "models_source");
		}
		JsonValue reply;
		try {
			auto model = LoadAwsServiceModel(context, StringValue::Get(service),
			                                 ResolveAwsModelsSource(context, per_call_source));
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
			if (!resolved.unsupported_auth_scheme.empty()) {
				reply.WithString("unsupportedAuthScheme", ToAws(resolved.unsupported_auth_scheme));
			}
			if (resolved.has_disable_double_encoding) {
				reply.WithBool("disableDoubleEncoding", resolved.disable_double_encoding);
			}
			if (!resolved.headers.empty()) {
				// One LIST per name, in first-seen order: the rules may attach the same
				// header several times, and the smithy endpoint tests expect every value.
				auto headers = AwsJsonEmptyObject();
				vector<string> names;
				for (auto &header : resolved.headers) {
					if (std::find(names.begin(), names.end(), header.first) == names.end()) {
						names.push_back(header.first);
					}
				}
				for (auto &name : names) {
					vector<string> values;
					for (auto &header : resolved.headers) {
						if (header.first == name) {
							values.push_back(header.second);
						}
					}
					aws_json::Array<JsonValue> array(values.size());
					for (idx_t value_idx = 0; value_idx < values.size(); value_idx++) {
						array[value_idx] = JsonValue().AsString(ToAws(values[value_idx]));
					}
					headers.WithArray(ToAws(name), array);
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
	auto &context = state.GetClientContext();
	auto count = args.size();
	for (idx_t i = 0; i < count; i++) {
		auto op = args.data[0].GetValue(i);
		auto status = args.data[1].GetValue(i);
		auto headers_json = args.data[2].GetValue(i);
		auto body = args.data[3].GetValue(i);
		auto body_is_base64 = args.data[4].GetValue(i);
		auto models_source = args.ColumnCount() > 5 ? args.data[5].GetValue(i) : Value();
		if (op.IsNull() || status.IsNull()) {
			result.SetValue(i, Value(LogicalType::VARCHAR));
			continue;
		}
		// An explicit models_source argument is validated like the other surfaces (the
		// empty string is refused); NULL/absent falls through to the aws_sdk_models_source
		// setting (inside ResolveAwsSdkOp, which AwsSdkParseResponse routes through).
		string per_call_source;
		if (!models_source.IsNull()) {
			per_call_source = StringValue::Get(models_source);
			CheckAwsModelsSourceSpelling(per_call_source, "models_source");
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
		                                 body_text, per_call_source);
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
// aws_sdk_customizations: the baked customization overlay's rules as rows
//===--------------------------------------------------------------------===//

struct CustomizationsState : public GlobalTableFunctionState {
	vector<AwsCustomizationListEntry> rows;
	idx_t cursor = 0;
};

unique_ptr<FunctionData> CustomizationsBind(ClientContext &, TableFunctionBindInput &,
                                            vector<LogicalType> &return_types, vector<Identifier> &names) {
	for (auto name : {"service", "operation", "phase", "kind", "handler"}) {
		names.emplace_back(name);
		return_types.push_back(LogicalType::VARCHAR);
	}
	return nullptr;
}

unique_ptr<GlobalTableFunctionState> CustomizationsInit(ClientContext &, TableFunctionInitInput &) {
	auto state = make_uniq<CustomizationsState>();
	state->rows = AwsSdkCustomizationList();
	return std::move(state);
}

void CustomizationsExec(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<CustomizationsState>();
	idx_t to_emit = MinValue<idx_t>(state.rows.size() - state.cursor, STANDARD_VECTOR_SIZE);
	for (idx_t i = 0; i < to_emit; i++) {
		auto &entry = state.rows[state.cursor + i];
		output.data[0].Append(Value(entry.service));
		output.data[1].Append(Value(entry.operation));
		output.data[2].Append(Value(entry.phase));
		output.data[3].Append(Value(entry.kind));
		output.data[4].Append(Value(entry.handler));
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
	// generated_service_count is what the generator emitted into src/aws_sdk_models/aws_models/.
	values.emplace_back("service_count", Value::UINTEGER(BAKED_AWS_MODEL_COUNT));
	values.emplace_back("generated_service_count", Value::UINTEGER(BAKED_AWS_GENERATED_SERVICE_COUNT));
	// The customization overlay bakes with its own provenance: which botocore handlers.py
	// the rules were derived from (normally the models' commit, but an overlay edit between
	// bumps regenerates only the overlay blob).
	values.emplace_back("customizations_source", Value(BAKED_AWS_CUSTOMIZATIONS_SOURCE));
	result.Reference(Value::STRUCT(std::move(values)), count_t(args.size()));
}

LogicalType ModelsVersionType() {
	return LogicalType::STRUCT({{"botocore_version", LogicalType::VARCHAR},
	                            {"botocore_commit", LogicalType::VARCHAR},
	                            {"botocore_date", LogicalType::VARCHAR},
	                            {"service_count", LogicalType::UINTEGER},
	                            {"generated_service_count", LogicalType::UINTEGER},
	                            {"customizations_source", LogicalType::VARCHAR}});
}

//===--------------------------------------------------------------------===//
// aws_sdk_models_sources: the places the configured models source reads, in
// precedence order
//===--------------------------------------------------------------------===//

//! The configured aws_sdk_models_source, canonical ('baked' when unset).
string ConfiguredModelsSource(ClientContext &context) {
	auto source = ResolveAwsModelsSource(context, string());
	return source.empty() ? string("baked") : source;
}

struct ModelsSourceRow {
	//! 'baked' | 'cli' | 'path'
	string source;
	//! "" renders NULL (the baked models have no location)
	string location;
	bool exists = false;
	//! The services the place offers; meaningful only when it exists
	idx_t service_count = 0;
	//! "" renders NULL (nothing readable names the botocore revision)
	string botocore_version;
};

struct ModelsSourcesState : public GlobalTableFunctionState {
	vector<ModelsSourceRow> rows;
	idx_t cursor = 0;
};

unique_ptr<FunctionData> ModelsSourcesBind(ClientContext &, TableFunctionBindInput &, vector<LogicalType> &return_types,
                                           vector<Identifier> &names) {
	names.emplace_back("position");
	return_types.push_back(LogicalType::UINTEGER);
	names.emplace_back("source");
	return_types.push_back(LogicalType::VARCHAR);
	names.emplace_back("location");
	return_types.push_back(LogicalType::VARCHAR);
	names.emplace_back("exists");
	return_types.push_back(LogicalType::BOOLEAN);
	names.emplace_back("service_count");
	return_types.push_back(LogicalType::UINTEGER);
	names.emplace_back("botocore_version");
	return_types.push_back(LogicalType::VARCHAR);
	return nullptr;
}

ModelsSourceRow DescribeFolderSource(FileSystem &fs, const string &source_name, const string &folder) {
	ModelsSourceRow row;
	row.source = source_name;
	row.location = folder;
	row.exists = fs.DirectoryExists(folder);
	if (row.exists) {
		row.service_count = ListAwsSourceServices(fs, folder).size();
		row.botocore_version = AwsBotocoreVersionOfDataDir(fs, folder);
	}
	return row;
}

unique_ptr<GlobalTableFunctionState> ModelsSourcesInit(ClientContext &context, TableFunctionInitInput &) {
	auto state = make_uniq<ModelsSourcesState>();
	auto &fs = FileSystem::GetFileSystem(context);
	auto source = ConfiguredModelsSource(context);
	if (source == "baked") {
		ModelsSourceRow row;
		row.source = "baked";
		row.exists = true;
		row.service_count = BAKED_AWS_MODEL_COUNT;
		row.botocore_version = BAKED_AWS_BOTOCORE_VERSION;
		state->rows.push_back(std::move(row));
	} else if (source == "cli") {
		// One row per search-path folder, in the precedence order loading walks; the
		// snapshot the SET took (or the first per-call use resolved).
		for (auto &entry : AwsCliModelsSearchPath(context)) {
			state->rows.push_back(DescribeFolderSource(fs, "cli", entry));
		}
	} else {
		state->rows.push_back(DescribeFolderSource(fs, "path", source));
	}
	return std::move(state);
}

void ModelsSourcesExec(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<ModelsSourcesState>();
	idx_t to_emit = MinValue<idx_t>(state.rows.size() - state.cursor, STANDARD_VECTOR_SIZE);
	for (idx_t i = 0; i < to_emit; i++) {
		auto &row = state.rows[state.cursor + i];
		output.data[0].Append(Value::UINTEGER(NumericCast<uint32_t>(state.cursor + i + 1)));
		output.data[1].Append(Value(row.source));
		output.data[2].Append(row.location.empty() ? Value(LogicalType::VARCHAR) : Value(row.location));
		output.data[3].Append(Value::BOOLEAN(row.exists));
		output.data[4].Append(row.exists ? Value::UINTEGER(NumericCast<uint32_t>(row.service_count))
		                                 : Value(LogicalType::UINTEGER));
		output.data[5].Append(row.botocore_version.empty() ? Value(LogicalType::VARCHAR) : Value(row.botocore_version));
	}
	output.CheckCardinality(to_emit);
	state.cursor += to_emit;
}

//===--------------------------------------------------------------------===//
// aws_sdk_models: the services the configured source offers, and what is cached
//===--------------------------------------------------------------------===//

struct ModelsListRow {
	string service;
	string api_version;
	//! 'baked' | 'cli' | 'path'
	string source;
	//! The folder the service resolves from ("" renders NULL: baked)
	string location;
	bool loaded = false;
};

struct ModelsListBindData : public TableFunctionData {
	bool all_sources = false;
};

struct ModelsListState : public GlobalTableFunctionState {
	vector<ModelsListRow> rows;
	idx_t cursor = 0;
};

unique_ptr<FunctionData> ModelsListBind(ClientContext &, TableFunctionBindInput &input,
                                        vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto bind_data = make_uniq<ModelsListBindData>();
	auto all_sources = input.named_parameters.find("all_sources");
	if (all_sources != input.named_parameters.end() && !all_sources->second.IsNull()) {
		bind_data->all_sources = BooleanValue::Get(all_sources->second);
	}
	names.emplace_back("service");
	return_types.push_back(LogicalType::VARCHAR);
	names.emplace_back("api_version");
	return_types.push_back(LogicalType::VARCHAR);
	names.emplace_back("source");
	return_types.push_back(LogicalType::VARCHAR);
	names.emplace_back("location");
	return_types.push_back(LogicalType::VARCHAR);
	names.emplace_back("loaded");
	return_types.push_back(LogicalType::BOOLEAN);
	return std::move(bind_data);
}

unique_ptr<GlobalTableFunctionState> ModelsListInit(ClientContext &context, TableFunctionInitInput &input) {
	auto &bind_data = input.bind_data->Cast<ModelsListBindData>();
	auto state = make_uniq<ModelsListState>();
	auto &fs = FileSystem::GetFileSystem(context);
	auto source = ConfiguredModelsSource(context);

	// What is cached right now, keyed the way the caches are: service + the folder it was
	// read from ("" for baked). Loading never evicts, so `loaded` only ever turns true.
	auto cached = ListAwsCachedModels(context);
	auto cache_key = [](const string &service, const string &location) {
		return service + "\n" + location;
	};
	set<string> cached_keys;
	for (auto &entry : cached) {
		cached_keys.insert(cache_key(entry.service, entry.source_path));
	}

	set<string> listed;
	auto add_root = [&](const string &source_name, const string &root, const string &location) {
		for (auto &entry : ListAwsSourceServices(fs, root)) {
			// Under 'cli' the first folder carrying a service wins; later folders' copies
			// are not reachable and are not listed.
			if (!listed.insert(entry.service).second) {
				continue;
			}
			ModelsListRow row;
			row.service = entry.service;
			row.api_version = entry.api_version;
			row.source = source_name;
			row.location = location;
			row.loaded = cached_keys.count(cache_key(entry.service, location)) > 0;
			state->rows.push_back(std::move(row));
		}
	};
	if (source == "baked") {
		add_root("baked", "baked", string());
	} else if (source == "cli") {
		for (auto &entry : AwsCliModelsSearchPath(context)) {
			add_root("cli", entry, entry);
		}
	} else {
		add_root("path", source, source);
	}

	if (bind_data.all_sources) {
		// Models still cached under a source that is not the configured one (the loader
		// records where each came from; a SET never evicts the other caches). Every one of
		// them is loaded by definition.
		set<string> listed_locations;
		for (auto &row : state->rows) {
			listed_locations.insert(cache_key(row.service, row.location));
		}
		vector<ModelsListRow> extras;
		for (auto &entry : cached) {
			if (listed_locations.count(cache_key(entry.service, entry.source_path))) {
				continue;
			}
			ModelsListRow row;
			row.service = entry.service;
			row.api_version = entry.api_version;
			row.source = entry.source_path.empty() ? "baked" : "path";
			row.location = entry.source_path;
			row.loaded = true;
			extras.push_back(std::move(row));
		}
		std::sort(extras.begin(), extras.end(), [](const ModelsListRow &a, const ModelsListRow &b) {
			return a.service == b.service ? a.location < b.location : a.service < b.service;
		});
		for (auto &row : extras) {
			state->rows.push_back(std::move(row));
		}
	}
	return std::move(state);
}

void ModelsListExec(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<ModelsListState>();
	idx_t to_emit = MinValue<idx_t>(state.rows.size() - state.cursor, STANDARD_VECTOR_SIZE);
	for (idx_t i = 0; i < to_emit; i++) {
		auto &row = state.rows[state.cursor + i];
		output.data[0].Append(Value(row.service));
		output.data[1].Append(Value(row.api_version));
		output.data[2].Append(Value(row.source));
		output.data[3].Append(row.location.empty() ? Value(LogicalType::VARCHAR) : Value(row.location));
		output.data[4].Append(Value::BOOLEAN(row.loaded));
	}
	output.CheckCardinality(to_emit);
	state.cursor += to_emit;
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
	    "Calls any operation of any AWS service (json, rest-json, query, rest-xml, ec2 and smithy-rpc-v2-cbor "
	    "protocols), driven by the service's model: "
	    "`op` is '<service> <operation>' in CLI vocabulary, `inputs` the operation's input as a STRUCT (or a "
	    "--cli-input-json string), `output_format` 'columns' (default, model-typed columns) or 'variant', and "
	    "`options` "
	    "how the call is made (region, endpoint, secret, retry, timeout, paginate, max_items, page_size, "
	    "empty_status, on_error, dry_run, "
	    "models_source). The synthetic "
	    "call_status column always comes first. "
	    "There are two error channels: a SERVICE error becomes a row whose call_status tells the story "
	    "(on_error := 'raise' turns it into an exception), while bind-time refusals - an unknown "
	    "service/operation/member, a missing required member, the trait gate - are always exceptions. "
	    "dry_run adds call_request second and keeps the real call's output columns, NULL on its one row, so "
	    "SQL written against the real schema binds and runs. A result key that is a list of scalars becomes one "
	    "column named after the list member (dynamodb list-tables -> TableNames, one name per row). An empty "
	    "listing returns zero rows - call_status included; options.empty_status := true emits one ok row with "
	    "NULL outputs instead. "
	    "Operations with a modelled paginator stream LAZILY, one page per pull, unnested to one row per item of "
	    "the primary (first) result key unless options.paginate is false - a LIMIT stops fetching after the page "
	    "that satisfies it, and each row carries its own page's call_status. Rows already emitted are never "
	    "recalled: a failure on a later page appends one trailing error row after them, naming the failed page "
	    "and carrying call_status.continuation_token (on_error := 'raise' throws mid-stream instead). "
	    "options.max_items bounds the emitted items with CLI --max-items semantics - mid-page truncation, one "
	    "trailing status row whose call_status.continuation_token and page_offset rebuild awscli's composite "
	    "resume token - and options.page_size sets the paginator's limit key on every page request. A paginator "
	    "with several result keys adds "
	    "one column per secondary key carrying that page's value, and one with a more_results member stops when "
	    "it turns false, like botocore. An operation without a modelled paginator still paginates when it follows "
	    "the token convention (a string NextToken/nextToken - or Marker/ContinuationToken - in both input and "
	    "output, a MaxResults/maxResults limit, exactly one list member in the output); botocore has no such "
	    "fallback, and options.paginate := false opts out.",
	    "FROM aws_sdk_call('s3tables list-table-buckets', options := {region: 'us-east-1'})", "aws_sdk"));

	// The scalar entry point shares the table function's name and keyword signature, minus
	// output_format: it always returns one VARIANT per row.
	FunctionSignature scalar_signature;
	scalar_signature.AddPositionalOnly("op", LogicalType::VARCHAR);
	scalar_signature.AddKeywordOnly("inputs", LogicalType::ANY, Value());
	scalar_signature.AddKeywordOnly("options", LogicalType::ANY, Value());
	scalar_signature.SetReturnType(LogicalType::VARIANT());
	ScalarFunction scalar_fn("aws_sdk_call", std::move(scalar_signature), AwsSdkCallVariantExec);
	// The calls have side effects on the service; never constant-fold or reorder them away.
	scalar_fn.SetStability(FunctionStability::VOLATILE);
	// Resolution/validation/serialization errors are thrown at execution time; an unmarked
	// throwing scalar escalates to an InternalException that invalidates the whole database.
	scalar_fn.SetFallible();
	// NULL inputs are legal (an operation without required members); only a NULL op short-circuits.
	scalar_fn.SetNullHandling(FunctionNullHandling::SPECIAL_HANDLING);
	loader.RegisterFunction(Documented(
	    std::move(scalar_fn),
	    "Scalar form of aws_sdk_call for scalar contexts and joins: aws_sdk_call(op, inputs := ..., options := ...) "
	    "makes one AWS call per row and returns the whole response as a VARIANT with call_status embedded. Same "
	    "vocabulary and options as the table function (there is no output_format: the result is always one "
	    "VARIANT), plus options.concurrency (default 8): a chunk's calls run with up "
	    "to that many in flight over pooled connections, resolved on the query thread, sent from workers - a "
	    "throwing row therefore surfaces only after its chunk's in-flight calls finish. VOLATILE (every evaluation "
	    "is a real call).",
	    "SELECT aws_sdk_call('sts get-caller-identity', options := {region: 'us-east-1'})", "aws_sdk"));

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
	// VOLATILE so the optimizer never constant-folds a probe call ahead of its filter: the
	// restricted-build self-skip in aws_sdk_models_version.test depends on the call being
	// evaluated only for surviving rows, as a documented property rather than as a side
	// effect of folding swallowing errors.
	parse_five.SetStability(FunctionStability::VOLATILE);
	parse_six.SetStability(FunctionStability::VOLATILE);
	parse_set.AddFunction(parse_five);
	parse_set.AddFunction(parse_six);
	loader.RegisterFunction(Documented(
	    std::move(parse_set),
	    "Parses a raw AWS HTTP response offline, exactly as aws_sdk_call would: "
	    "aws_sdk_parse_response(op, status, headers_json, body, body_is_base64 [, models_source]) returns the parsed "
	    "output or error tree as a JSON document. No network; built for response-parity harnesses and debugging. "
	    "This entry has no request context, so request-dependent response customizations model the AUTOMATIC case: "
	    "an S3 listing is URL-decoded as if aws_sdk_call had injected EncodingType=url itself (a live call where "
	    "the CALLER set EncodingType explicitly keeps the keys encoded).",
	    "SELECT aws_sdk_parse_response('s3tables list-table-buckets', 200, '{}', '{\"tableBuckets\": []}', false)",
	    "aws_sdk"));

	ScalarFunctionSet resolve_set("aws_sdk_resolve_endpoint");
	ScalarFunction resolve_two("aws_sdk_resolve_endpoint", {LogicalType::VARCHAR, LogicalType::VARCHAR},
	                           LogicalType::VARCHAR, ResolveEndpointExec);
	ScalarFunction resolve_three("aws_sdk_resolve_endpoint",
	                             {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR},
	                             LogicalType::VARCHAR, ResolveEndpointExec);
	resolve_two.SetFallible();
	resolve_three.SetFallible();
	// VOLATILE for the same probe-behind-a-filter reason as aws_sdk_parse_response above.
	resolve_two.SetStability(FunctionStability::VOLATILE);
	resolve_three.SetStability(FunctionStability::VOLATILE);
	resolve_set.AddFunction(resolve_two);
	resolve_set.AddFunction(resolve_three);
	loader.RegisterFunction(Documented(
	    std::move(resolve_set),
	    "Runs the service's endpoint-rules engine offline, exactly as aws_sdk_call would: "
	    "aws_sdk_resolve_endpoint(service, params_json [, models_source]) takes the raw ruleset parameters "
	    "(Region, UseFIPS, UseDualStack, Endpoint, ...) as a JSON object and returns the resolved endpoint - "
	    "url, signing name/region and auth-scheme notes - as a JSON document. No call is made.",
	    "SELECT aws_sdk_resolve_endpoint('s3tables', '{\"Region\": \"eu-central-1\"}')", "aws_sdk"));

	// Provenance of the baked models: what the generator read, and how many services this
	// build carries (AWS_BAKED_SERVICES can restrict the baked set at compile time).
	ScalarFunction models_version("aws_sdk_models_version", {}, ModelsVersionType(), ModelsVersionExec);
	loader.RegisterFunction(Documented(
	    std::move(models_version),
	    "Provenance of the baked AWS service models as one STRUCT: botocore version, commit and date the "
	    "generator read, how many services it generated and how many this build carries, and the source of the "
	    "customization overlay.",
	    "SELECT (aws_sdk_models_version()).botocore_version", "aws_sdk"));

	TableFunction traits_fn("aws_sdk_implemented_traits", {}, TraitsExec, TraitsBind, TraitsInit);
	loader.RegisterFunction(Documented(
	    std::move(traits_fn),
	    "Lists the C2J model traits the aws_sdk_call interpreter implements (the trait gate's single table, "
	    "src/aws_sdk_trait_gate.cpp). An operation whose model carries any trait outside this set is refused at "
	    "bind time instead of serializing a best-effort, non-conformant request.",
	    "FROM aws_sdk_implemented_traits()", "aws_sdk"));

	TableFunction models_sources_fn("aws_sdk_models_sources", {}, ModelsSourcesExec, ModelsSourcesBind,
	                                ModelsSourcesInit);
	loader.RegisterFunction(Documented(
	    std::move(models_sources_fn),
	    "Lists the places the configured aws_sdk_models_source reads service models from, one row per place in "
	    "precedence order: position, source ('baked', 'cli' or 'path'), location (the folder; NULL for the baked "
	    "models), whether it exists, how many services it offers, and the botocore revision when something readable "
	    "names one - the baked models answer their generator's version, a git checkout answers HEAD's commit, a "
	    "pip-installed botocore its package version, and the AWS CLI v2 bundle ships neither (NULL). 'baked' and a "
	    "folder are one row; 'cli' is one row per search-path folder (~/.aws/models, each AWS_DATA_PATH entry, the "
	    "installed CLI's data directory), as resolved when 'cli' was configured.",
	    "FROM aws_sdk_models_sources()", "aws_sdk"));

	FunctionSignature models_list_signature;
	models_list_signature.AddKeywordOnly("all_sources", LogicalType::BOOLEAN, Value::BOOLEAN(false));
	TableFunction models_list_fn("aws_sdk_models", std::move(models_list_signature), ModelsListExec, ModelsListBind,
	                             ModelsListInit);
	loader.RegisterFunction(Documented(
	    std::move(models_list_fn),
	    "Lists the services the configured aws_sdk_models_source offers, one row per service: service, its (latest) "
	    "api_version, source ('baked', 'cli' or 'path'), location (the folder the service resolves from; NULL for "
	    "the baked models - under 'cli' the first search-path folder carrying the service, the one a call would "
	    "read) and loaded (whether the model is already parsed into the cache; loading never evicts, so it only "
	    "ever turns true). all_sources := true appends every model still cached under a source that is NOT the "
	    "configured one - a SET to another source keeps the other caches intact, and this shows them.",
	    "FROM aws_sdk_models(all_sources := true)", "aws_sdk"));

	TableFunction customizations_fn("aws_sdk_customizations", {}, CustomizationsExec, CustomizationsBind,
	                                CustomizationsInit);
	loader.RegisterFunction(Documented(
	    std::move(customizations_fn),
	    "Lists the botocore-parity customizations the aws_sdk_call interpreter applies - client behavior botocore "
	    "keeps OUTSIDE the service models (its handlers.py BUILTIN_HANDLERS), expressed as the customization overlay "
	    "baked next to the models (scripts/aws_customizations.json; provenance in aws_sdk_models_version()). `kind` "
	    "names the rule's data-driven interpreter; `phase` is where it runs: model (model patches at load), input "
	    "(the canonical input tree), request (the serialized request), endpoint (endpoint-rules builtins), response "
	    "(the parsed output tree), error (error-body fields), retry (status-driven retries) or resolve (service "
	    "names). The full audit of botocore's handlers, including the ones deliberately not mirrored, is "
	    "docs/aws_sdk_call_customizations.md.",
	    "FROM aws_sdk_customizations()", "aws_sdk"));
}

} // namespace duckdb
