//! AwsSdkCall (aws_sdk_call.hpp): the model-driven interpreter as a C++ building block.
//! The SQL functions in aws_sdk_call.cpp are thin wrappers over this.

#include "aws_sdk_call.hpp"

#include "aws_http_client.hpp"
#include "aws_sdk_endpoint_rules.hpp"
#include "aws_sdk_eventstream.hpp"
#include "aws_sdk_interpreter.hpp"
#include "aws_sdk_wire.hpp"
#include "utils/utils.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/blob.hpp"
#include "duckdb/common/types/uuid.hpp"
#include "utf8proc_wrapper.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/database.hpp"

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

//! Credentials for a call: a named `secret` must resolve; unnamed, the single explicit AWS
//! secret, else the default credential-chain secret. FindAwsSecret throws when that is
//! ambiguous or finds nothing. The secret's own region comes back as the middle fallback of
//! ResolveAwsSdkRegion.
std::shared_ptr<Aws::Auth::AWSCredentialsProvider> ResolveProvider(ClientContext &context, const string &secret_name,
                                                                   string &secret_region) {
	auto entry = FindAwsSecret(context, secret_name);
	auto &secret = entry->secret->Cast<KeyValueSecret>();
	secret_region = GetSecretString(secret, "region");
	return CredentialsProviderFromSecret(secret, "aws_sdk_call");
}

//! One page's modelled output as a Value typed by the output shape: body members from the
//! response JSON (canonical, keyed by member names), header-located members from the
//! response headers, statusCode members from the HTTP status.
Value PageToValue(const AwsServiceModel &model, const AwsShape &output_shape, const LogicalType &type,
                  const AwsSdkCallResult &call) {
	D_ASSERT(type.id() == LogicalTypeId::STRUCT);
	auto body = call.body.View();
	vector<Value> children;
	for (idx_t i = 0; i < output_shape.members.size(); i++) {
		auto &member = output_shape.members[i];
		auto &child_type = StructType::GetChildType(type, i);
		if (member.location == "header") {
			auto it = call.response_headers.find(member.location_name);
			// Header timestamps default to RFC822 (IMF-fixdate), which the SQL cast cannot
			// parse - they must go through the wire-timestamp parser, not DefaultCastAs.
			auto header_text_to_value = [&](const string &text, const string &element_shape,
			                                const LogicalType &target) {
				if (model.RequireShape(element_shape).type == AwsShapeType::TIMESTAMP) {
					return AwsEpochSecondsToTimestampValue(AwsParseResponseTimestamp(text, member.name), member.name)
					    .DefaultCastAs(target);
				}
				return Value(text).DefaultCastAs(target);
			};
			if (it == call.response_headers.end()) {
				children.push_back(Value(child_type));
			} else if (member.json_value) {
				// jsonvalue headers arrive as base64 of the JSON text.
				children.push_back(Value(Blob::FromBase64(string_t(it->second))).DefaultCastAs(child_type));
			} else if (child_type.id() == LogicalTypeId::LIST) {
				// Header lists are comma-joined on the wire (quotes protect embedded commas).
				auto &element_shape = model.RequireShape(member.shape).list_member_shape;
				vector<Value> elements;
				for (auto &part : AwsSplitHeaderList(it->second)) {
					elements.push_back(header_text_to_value(part, element_shape, ListType::GetChildType(child_type)));
				}
				children.push_back(Value::LIST(ListType::GetChildType(child_type), std::move(elements)));
			} else {
				children.push_back(header_text_to_value(it->second, member.shape, child_type));
			}
			continue;
		}
		if (member.location == "headers") {
			// A header prefix map: every response header under the prefix becomes an entry.
			child_list_t<Value> entries;
			vector<Value> keys, values;
			for (auto &header : call.response_headers) {
				if (StringUtil::CIEquals(header.first.substr(0, member.location_name.size()), member.location_name)) {
					keys.emplace_back(header.first.substr(member.location_name.size()));
					values.emplace_back(header.second);
				}
			}
			children.push_back(
			    Value::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR, std::move(keys), std::move(values))
			        .DefaultCastAs(child_type));
			continue;
		}
		if (member.location == "statusCode") {
			children.push_back(Value::INTEGER(call.status.http_status).DefaultCastAs(child_type));
			continue;
		}
		auto key = ToAws(member.name);
		bool present = body.KeyExists(key);
		children.push_back(
		    AwsJsonToValue(model, member.shape, child_type, present ? body.GetObject(key) : JsonView(), present));
	}
	return Value::STRUCT(type, std::move(children));
}

} // namespace

AwsSdkOp AwsSdkCall::Resolve(ClientContext &context, const string &op, const string &models_path) {
	return ResolveAwsSdkOp(context, op, models_path);
}

AwsCallResult AwsSdkCall::Execute(ClientContext &context, const string &op, const Value &inputs,
                                  const AwsCallOptions &options) {
	return Execute(context, Resolve(context, op, options.models_path), inputs, options);
}

AwsCallResult AwsSdkCall::Execute(ClientContext &context, const AwsSdkOp &op, const Value &inputs,
                                  const AwsCallOptions &options) {
	auto &db = DatabaseInstance::GetDatabase(context);
	// Secret resolution may walk a credential chain whose SDK-internal HTTP must follow this
	// database's settings; the binding scopes the process-global client factory to it.
	AwsInstanceBinding aws_binding(db);
	string secret_region;
	auto credentials = ResolveProvider(context, options.secret, secret_region);
	auto region = ResolveAwsSdkRegion(context, options, secret_region);
	return Execute(db, op, inputs, options, credentials, region);
}

AwsCallResult AwsSdkCall::Execute(DatabaseInstance &db, const AwsSdkOp &op, const Value &inputs,
                                  const AwsCallOptions &options,
                                  const std::shared_ptr<Aws::Auth::AWSCredentialsProvider> &credentials,
                                  const string &region) {
	D_ASSERT(op.model && op.operation);
	auto &model = *op.model;
	auto &operation = *op.operation;
	AwsInstanceBinding aws_binding(db);

	auto inputs_json = NormalizeAwsSdkInputs(model, operation, inputs);
	ApplyAwsInputCustomizations(model, operation, inputs_json);

	// idempotencyToken members auto-fill with a fresh UUID when the caller left them out
	// (the token is what makes a retried create NOT duplicate the resource). One token per
	// Execute: every retry attempt and page re-signs the same value, like the SDKs. dry_run
	// uses a fixed value so its output is deterministic.
	if (!operation.input_shape.empty()) {
		for (auto &member : model.RequireShape(operation.input_shape).members) {
			if (!member.idempotency_token) {
				continue;
			}
			auto key = ToAws(member.name);
			auto view = inputs_json.View();
			if (view.KeyExists(key) && !view.GetObject(key).IsNull()) {
				continue;
			}
			auto token = options.dry_run ? string("00000000-0000-4000-8000-000000000000")
			                             : UUID::ToString(UUID::GenerateRandomUUID());
			inputs_json.WithString(key, ToAws(token));
		}
	}

	// The trait gate, scoped to the members this call actually passes. It also re-checks
	// the op/output half Resolve already ran: this entry takes a caller-resolved op, so no
	// path may serialize an operation whose reachable model traits are unimplemented.
	CheckAwsSdkTraitGateForInputs(model, operation, inputs_json.View());

	// Endpoint resolution: the model's endpoint ruleset when it ships one (driven by the
	// region, the FIPS/dual-stack/path-style options, context parameters bound from the
	// inputs, and any custom endpoint as the SDK::Endpoint builtin), else the env override
	// or the endpointPrefix template.
	auto endpoint_override = ResolveAwsSdkEndpointOverride(model, options);
	auto resolved = ResolveAwsEndpointRules(model, operation, inputs_json.View(), options, region, endpoint_override);
	auto endpoint = resolved.from_rules ? resolved.url : ResolveAwsSdkEndpoint(model, options, region);

	AwsCallResult result;
	if (options.dry_run) {
		result.request =
		    BuildAwsSdkRequest(model, operation, inputs_json.View(), region, endpoint, credentials, &resolved);
		result.status.ok = true;
		result.status.http_status = -1; // nothing was sent
		return result;
	}

	auto event_stream_member = AwsEventStreamOutputMember(model, operation);
	if (!event_stream_member.empty() && !options.dry_run && options.typed_pages) {
		throw InvalidInputException(
		    "the output of %s is an event stream; use output_format := 'variant' (one row per event)", operation.name);
	}

	optional_ptr<const AwsShape> output_shape;
	LogicalType output_type;
	if (options.typed_pages && !operation.output_shape.empty()) {
		output_shape = &model.RequireShape(operation.output_shape);
		output_type = AwsShapeToLogicalType(model, operation.output_shape);
	}

	auto op_label = model.service_name + " " + AwsOperationToKebab(operation.name);
	optional_ptr<const AwsPaginator> paginator;
	AwsPaginator convention_paginator;
	if (options.paginate) {
		paginator = model.FindPaginator(operation.name);
		if (!paginator) {
			convention_paginator = AwsConventionPaginator(model, operation);
			if (convention_paginator.supported) {
				paginator = &convention_paginator;
			}
		}
	}

	string previous_token;
	auto effective_region = region;
	bool region_redirected = false;
	for (idx_t page = 0; page < MAX_PAGES; page++) {
		auto call = ExecuteAwsSdkCall(db, model, operation, inputs_json.View(), options, effective_region, endpoint,
		                              credentials, &resolved);
		if (!call.status.ok && model.service_name == "s3" && call.status.http_status == 301) {
			// S3 answers 301 with the bucket's real region in x-amz-bucket-region when a
			// per-bucket request is signed for the wrong region. Retry ONCE in that region
			// (botocore's S3RegionRedirector: re-resolve the endpoint, re-sign); when not
			// retried, surface the region in the message - the row used to read bare
			// HTTP301 with nothing actionable in it.
			auto hint = call.response_headers.find("x-amz-bucket-region");
			auto bucket_region = hint == call.response_headers.end() ? string() : hint->second;
			if (!bucket_region.empty() && bucket_region != effective_region && !region_redirected) {
				region_redirected = true;
				effective_region = bucket_region;
				resolved = ResolveAwsEndpointRules(model, operation, inputs_json.View(), options, effective_region,
				                                   endpoint_override);
				endpoint = resolved.from_rules ? resolved.url : ResolveAwsSdkEndpoint(model, options, effective_region);
				call = ExecuteAwsSdkCall(db, model, operation, inputs_json.View(), options, effective_region, endpoint,
				                         credentials, &resolved);
				auto retry_hint = call.response_headers.find("x-amz-bucket-region");
				bucket_region =
				    retry_hint == call.response_headers.end() ? string() : retry_hint->second;
			}
			if (!call.status.ok && call.status.http_status == 301 && !bucket_region.empty() &&
			    call.status.error_message.empty()) {
				call.status.error_message =
				    bucket_region == effective_region
				        ? StringUtil::Format("S3 answered 301 with x-amz-bucket-region '%s' even though the request "
				                             "was signed for that region",
				                             bucket_region)
				        : StringUtil::Format(
				              "the bucket is in region '%s' (x-amz-bucket-region); the request was signed for '%s'",
				              bucket_region, effective_region);
			}
		}
		result.status = call.status;
		result.response_headers = call.response_headers;
		if (!call.status.ok) {
			if (options.raise_on_error) {
				ThrowAwsSdkCallError(op_label, call.status);
			}
			// Pages fetched before the failure stay in the result; status tells the story.
			return result;
		}

		if (options.typed_pages) {
			if (output_shape && output_type.id() == LogicalTypeId::STRUCT) {
				result.pages.push_back(PageToValue(model, *output_shape, output_type, call));
			} else if (output_shape) {
				// An output shape whose type is not a STRUCT (memberless/recursive degrade to
				// JSON, a union maps to UNION): the raw body JSON is the page.
				result.pages.push_back(Value(AwsJsonToString(call.body.View())).DefaultCastAs(LogicalType::JSON()));
			} else {
				// No modelled output (a bare 200/204): the page exists, its value is NULL.
				result.pages.emplace_back();
			}
		}
		if (options.json_pages) {
			if (!event_stream_member.empty()) {
				// One VARIANT row per event: the frame's type, its non-system headers, and
				// the payload (merged in when it is a JSON object, raw/base64 otherwise).
				for (auto &frame : DecodeAwsEventStream(call.raw_body)) {
					result.pages_json.push_back(FromAws(AwsEventFrameToJson(frame).View().WriteCompact()));
				}
			} else {
				result.pages_json.push_back(AwsJsonToString(call.body.View()));
			}
		}
		result.page_status.push_back(call.status);

		// Follow the continuation token to the end, unless pagination is off (or not modelled).
		if (!paginator) {
			break;
		}
		auto body = call.body.View();
		if (!paginator->more_results.empty()) {
			// botocore's PageIterator: when the paginator names a more_results member,
			// pagination continues only while it is true (kinesis ListStreams'
			// HasMoreStreams; the token alone does not decide).
			auto more_key = ToAws(paginator->more_results);
			if (!body.KeyExists(more_key) || !body.GetObject(more_key).IsBool() || !body.GetBool(more_key)) {
				break;
			}
		}
		auto output_token = ToAws(paginator->output_token);
		if (!body.KeyExists(output_token) || body.GetObject(output_token).IsNull()) {
			break;
		}
		auto token_node = body.GetObject(output_token);
		if (!token_node.IsString()) {
			break;
		}
		auto token = FromAws(token_node.AsString());
		if (token.empty() || token == previous_token) {
			break;
		}
		if (page + 1 >= MAX_PAGES) {
			throw IOException("aws_sdk_call '%s': pagination did not terminate within %llu pages", op_label, MAX_PAGES);
		}
		previous_token = token;
		inputs_json.WithString(ToAws(paginator->input_token), ToAws(token));
	}

	if (!result.pages.empty()) {
		result.output = result.pages.front();
	}
	return result;
}

} // namespace duckdb
