//! AwsSdkCall (aws_sdk_call.hpp): the model-driven interpreter as a C++ building block.
//! The SQL functions in aws_sdk_call.cpp are thin wrappers over this.

#include "aws_sdk_call.hpp"

#include "aws_bucket_region_cache.hpp"
#include "aws_http_client.hpp"
#include "aws_body_stats.hpp"
#include "aws_sdk_customizations.hpp"
#include "aws_sdk_endpoint_rules.hpp"
#include "aws_sdk_eventstream.hpp"
#include "aws_sdk_interpreter.hpp"
#include "aws_sdk_wire.hpp"
#include "aws_sdk_models_seams.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/limits.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/blob.hpp"
#include "duckdb/common/types/uuid.hpp"
#include "utf8proc_wrapper.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/http/http_util.hpp"
#include "duckdb/main/database.hpp"

namespace duckdb {

namespace {

using aws_json::JsonValue;
using aws_json::JsonView;

string FromAws(const std::string &s) {
	return {s.data(), s.size()};
}

std::string ToAws(const string &s) {
	return {s.data(), s.size()};
}

//! Hard cap on followed pages, to catch a service that echoes the same token forever.
constexpr idx_t MAX_PAGES = 100000;

//! One page's modelled output as a Value typed by the output shape: body members from the
//! response JSON (canonical, keyed by member names), header-located members from the
//! response headers, statusCode members from the HTTP status.
//! `raw_payload_member`: the member a raw payload (call.raw_payload) fills - as a BLOB Value
//! (one copy), or NULL when the caller takes the payload separately (`payload_aside`).
Value PageToValue(const AwsServiceModel &model, const AwsShape &output_shape, const LogicalType &type,
                  const AwsSdkCallResult &call, const string &raw_payload_member, bool payload_aside) {
	D_ASSERT(type.id() == LogicalTypeId::STRUCT);
	auto body = call.body.View();
	vector<Value> children;
	for (idx_t i = 0; i < output_shape.members.size(); i++) {
		auto &member = output_shape.members[i];
		auto &child_type = StructType::GetChildType(type, i);
		if (call.raw_payload.IsSet() && member.name == raw_payload_member) {
			if (payload_aside) {
				children.push_back(Value(child_type));
			} else {
				AwsBodyStats::Copy("response.value_blob", call.raw_payload.Bytes().size());
				children.push_back(Value::BLOB_RAW(call.raw_payload.Bytes()));
			}
			continue;
		}
		if (member.location == "header") {
			auto it = call.response_headers.find(member.location_name);
			// Header timestamps default to RFC822 (IMF-fixdate), which the SQL cast cannot
			// parse - they must go through the wire-timestamp parser, not DefaultCastAs.
			auto header_text_to_value = [&](const string &text, const string &element_shape,
			                                const LogicalType &target) {
				if (model.RequireShape(element_shape).type == AwsShapeType::TIMESTAMP) {
					double epoch_seconds;
					try {
						epoch_seconds = AwsParseResponseTimestamp(text, member.name);
					} catch (std::exception &) {
						// botocore's handle_expires_header: S3's Expires is unvalidated
						// user data; an unparseable value becomes NULL, not an error.
						if (AwsLenientTimestampHeader(model, member)) {
							return Value(target);
						}
						throw;
					}
					return AwsEpochSecondsToTimestampValue(epoch_seconds, member.name).DefaultCastAs(target);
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

//===--------------------------------------------------------------------===//
// AwsPayload
//===--------------------------------------------------------------------===//

AwsPayload AwsPayload::FromValue(const Value &value) {
	D_ASSERT(value.type().id() == LogicalTypeId::BLOB || value.type().id() == LogicalTypeId::VARCHAR);
	AwsPayload result;
	result.value = value;
	result.bytes = &StringValue::Get(result.value);
	return result;
}

AwsPayload AwsPayload::FromString(string bytes_p) {
	AwsPayload result;
	result.owned = make_shared_ptr<const string>(std::move(bytes_p));
	result.bytes = result.owned.get();
	return result;
}

const string &AwsPayload::Bytes() const {
	static const string empty;
	return bytes ? *bytes : empty;
}

AwsSdkOp AwsSdkCall::Resolve(ClientContext &context, const string &op, const string &models_source) {
	return ResolveAwsSdkOp(context, op, models_source);
}

AwsCallResult AwsSdkCall::Execute(ClientContext &context, const string &op, const Value &inputs,
                                  const AwsCallOptions &options) {
	return Execute(context, Resolve(context, op, options.models_source), inputs, options);
}

AwsCallResult AwsSdkCall::Execute(ClientContext &context, const AwsSdkOp &op, const Value &inputs,
                                  const AwsCallOptions &options) {
	return Execute(context, op, inputs, AwsPayload(), options);
}

namespace {

//! Credential + region resolution shared by the context-taking Execute and the pager's Start.
//! Caller holds the AwsInstanceBinding: secret resolution may walk a credential chain whose
//! SDK-internal HTTP must follow this database's settings. `inputs` feeds the modeled target
//! path (the S3 bucket/object the call acts on), which unnamed-secret lookup scores scopes
//! against; a NAMED secret resolves by name regardless.
std::pair<AwsCredentialsSource, string> ResolveCallCredentialsAndRegion(ClientContext &context, const AwsSdkOp &op,
                                                                        const Value &inputs,
                                                                        const AwsCallOptions &options) {
	string secret_region;
	AwsCredentialsSource credentials;
	auto target_path = options.secret.empty() ? AwsSdkCallTargetPath(op, inputs) : string();
	if (options.unsigned_request) {
		// options.unsigned (awscli --no-sign-request): empty credentials sign nothing, so the
		// request goes out anonymous. Credentials are never resolved - resolution could fail
		// (no chain) or succeed (and then silently be ignored); both are wrong for an
		// explicitly anonymous call. A named identity contradicts "anonymous", so the
		// combination is refused.
		if (!options.secret.empty()) {
			throw InvalidInputException("aws_sdk_call: options.unsigned cannot be combined with options.secret");
		}
	} else if (!op.operation || !op.operation->auth_none) {
		// Extension-supplied (utils): a named secret must resolve; unnamed, the scoped
		// lookup against the call's target, else the default credential-chain secret.
		credentials = ResolveAwsCredentialsSource(context, options.secret, "aws_sdk_call", secret_region, target_path);
	} else if (!options.secret.empty()) {
		// authtype none (e.g. sts assume-role-with-web-identity) sends unsigned, so missing
		// credentials must not stop the call - but a secret the caller NAMED must still
		// resolve (for its region, and so a typo'd name does not pass silently).
		credentials = ResolveAwsCredentialsSource(context, options.secret, "aws_sdk_call", secret_region);
	}
	// authtype none without a named secret: the request goes out unsigned, so no signing
	// credentials are fetched at all - the call must work with zero secrets anywhere, and
	// chain resolution can walk slow providers (IMDS, profile, process) it has no use for.
	auto region = ResolveAwsSdkRegion(context, options, secret_region);
	return {std::move(credentials), std::move(region)};
}

} // namespace

void AwsInstallInterruptCheck(AwsCallOptions &options, ClientContext &context) {
	if (options.interrupt_check) {
		return;
	}
	weak_ptr<ClientContext> weak_context = context.shared_from_this();
	options.interrupt_check = [weak_context]() {
		auto ctx = weak_context.lock();
		if (ctx) {
			ctx->BlockingInterruptCheck();
		}
	};
}

std::pair<AwsCredentialsSource, string> AwsSdkCall::ResolveCredentialsAndRegion(ClientContext &context,
                                                                                const AwsSdkOp &op, const Value &inputs,
                                                                                const AwsCallOptions &options) {
	return ResolveCallCredentialsAndRegion(context, op, inputs, options);
}

AwsCallResult AwsSdkCall::Execute(ClientContext &context, const AwsSdkOp &op, const Value &inputs,
                                  const AwsPayload &payload, const AwsCallOptions &options) {
	auto &db = DatabaseInstance::GetDatabase(context);
	AwsInstanceBinding aws_binding(db);
	auto resolved = ResolveCallCredentialsAndRegion(context, op, inputs, options);
	auto run_options = options;
	AwsInstallInterruptCheck(run_options, context);
	return Execute(db, op, inputs, payload, run_options, resolved.first, resolved.second);
}

AwsCallResult AwsSdkCall::Execute(DatabaseInstance &db, const AwsSdkOp &op, const Value &inputs,
                                  const AwsCallOptions &options, const AwsCredentialsSource &credentials,
                                  const string &region) {
	return Execute(db, op, inputs, AwsPayload(), options, credentials, region);
}

//===--------------------------------------------------------------------===//
// Input preparation shared by the call paths
//===--------------------------------------------------------------------===//

namespace {

//! Everything between the caller's inputs and a buildable request: the canonical input tree
//! (customizations applied, idempotency tokens filled, trait-gated) and its blob payload.
//! Shared by every call path, so each builds exactly the request a call sends.
JsonValue PrepareAwsSdkInputs(const AwsServiceModel &model, const AwsOperation &operation, const Value &inputs,
                              const AwsPayload &supplied_payload, bool fixed_idempotency_tokens, AwsPayload &payload,
                              AwsAppliedCustomizations &applied) {
	// The input's blob payload travels beside the tree, by reference; a payload the caller
	// supplied (validated earlier, e.g. at SQL bind) replaces whatever the inputs hold for it.
	auto inputs_json = [&]() {
		AwsBodyPhase normalize_phase("request.normalize");
		return NormalizeAwsSdkInputs(model, operation, inputs, &payload);
	}();
	if (supplied_payload.IsSet()) {
		payload = supplied_payload;
	}
	{
		AwsBodyPhase customizations_phase("request.input_customizations");
		ApplyAwsInputCustomizations(model, operation, inputs_json, &applied);
	}

	// idempotencyToken members auto-fill with a fresh UUID when the caller left them out
	// (the token is what makes a retried create NOT duplicate the resource). One token per
	// call: every retry attempt and page re-signs the same value, like the SDKs. dry_run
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
			auto token = fixed_idempotency_tokens ? string("00000000-0000-4000-8000-000000000000")
			                                      : UUID::ToString(UUID::GenerateRandomUUID());
			inputs_json.WithString(key, ToAws(token));
		}
	}

	// The trait gate, scoped to the members this call actually passes. It also re-checks
	// the op/output half Resolve already ran: this entry takes a caller-resolved op, so no
	// path may serialize an operation whose reachable model traits are unimplemented.
	{
		AwsBodyPhase trait_gate_phase("request.trait_gate");
		CheckAwsSdkTraitGateForInputs(model, operation, inputs_json.View());
	}

	return inputs_json;
}

} // namespace

//===--------------------------------------------------------------------===//
// The page cursor: everything Execute prepares before its page loop, plus the
// loop body as a pull. Execute() is the eager wrapper; AwsSdkCallPager streams.
//===--------------------------------------------------------------------===//

struct AwsSdkCallPager::Impl {
	DatabaseInstance &db;
	AwsSdkOp op;
	AwsCallOptions options;
	AwsCredentialsSource credentials;
	AwsPayload payload;
	JsonValue inputs_json;
	AwsAppliedCustomizations applied;
	string endpoint_override;
	AwsResolvedEndpoint resolved;
	string endpoint;
	string effective_region;
	bool region_redirected = false;
	const AwsServiceCustomizations *redirect_behavior = nullptr;
	//! AwsBucketRegionCache::Key of the call's Bucket input member ("" when absent).
	string bucket_region_key;
	string event_stream_member;
	optional_ptr<const AwsShape> output_shape;
	LogicalType output_type;
	string op_label;
	string output_payload_member;
	optional_ptr<const AwsPaginator> paginator;
	AwsPaginator convention_paginator;
	//! The token that fetched the CURRENT page ("" for the first page) / the next one.
	string current_token;
	string next_token;
	idx_t pages_fetched = 0;
	bool finished = false;

	Impl(DatabaseInstance &db_p, const AwsSdkOp &op_p, const Value &inputs, const AwsPayload &supplied_payload,
	     const AwsCallOptions &options_p, const AwsCredentialsSource &credentials_p, const string &region)
	    : db(db_p), op(op_p), options(options_p), credentials(credentials_p) {
		D_ASSERT(op.model && op.operation);
		auto &model = *op.model;
		auto &operation = *op.operation;
		// Preparation may resolve through the SDK (endpoint rules use no network, but the
		// credential chain behind `credentials` may have); scope the process-global client
		// factory to this database for anything that does.
		AwsInstanceBinding aws_binding(db);

		inputs_json =
		    PrepareAwsSdkInputs(model, operation, inputs, supplied_payload, options.dry_run, payload, applied);

		event_stream_member = AwsEventStreamOutputMember(model, operation);
		if (!event_stream_member.empty() && !options.dry_run && !options.event_stream_rows) {
			// Refused before anything is sent: a caller that is not rendering one row per frame
			// (the scalar form, the typed table mode) would collapse the stream to its first
			// frame and silently drop later events and exception frames.
			throw InvalidInputException("the output of %s is an event stream; use the table form "
			                            "aws_sdk_call(..., output_format := 'variant') (one row per event)",
			                            operation.name);
		}
		op_label = model.service_name + " " + AwsXformName(operation.name);
		output_payload_member = AwsOutputBlobPayloadMember(model, operation);
		if (options.typed_pages && !operation.output_shape.empty()) {
			output_shape = &model.RequireShape(operation.output_shape);
			output_type = AwsShapeToLogicalType(model, operation.output_shape);
		}

		// Streams never paginate (botocore: a streaming operation has no paginator) - an
		// event-stream response fills event_rows, never pages, so following a token would
		// mix frame batches that only look like listing pages.
		if (options.paginate && event_stream_member.empty()) {
			paginator = model.FindPaginator(operation.name);
			if (!paginator) {
				if (!options.dry_run && model.HasUninterpretablePaginator(operation.name)) {
					// botocore DOES model a paginator here, this interpreter just cannot
					// drive it (JMESPath tokens, multi-marker continuation like S3
					// ListObjectVersions): refuse rather than silently return one page as
					// if it were the whole listing.
					throw NotImplementedException(
					    "aws_sdk_call '%s': the operation's modeled paginator is not supported yet; pass "
					    "options.paginate := false to fetch one explicit page and drive its markers yourself",
					    op_label);
				}
				convention_paginator = AwsConventionPaginator(model, operation);
				if (convention_paginator.supported) {
					paginator = &convention_paginator;
				}
			}
			if (paginator && !paginator->input_token.empty()) {
				// The caller may SEED the marker in the inputs: the first page's resume
				// point is then that token, not "" - a max_items truncation on the first
				// fetched page must hand back the seed, or resuming replays from the start.
				auto token_key = ToAws(paginator->input_token);
				auto view = inputs_json.View();
				if (view.IsObject() && view.KeyExists(token_key) && view.GetObject(token_key).IsString()) {
					next_token = FromAws(view.GetObject(token_key).AsString());
				}
			}
		}

		// CLI parity --page-size: the paginator's limit key, injected into every page request.
		// Resolved independently of options.paginate (awscli sets it while driving tokens by
		// hand too), so a caller with paginate := false still gets it applied.
		if (options.page_size > 0) {
			if (options.page_size > NumericLimits<int32_t>::Maximum()) {
				throw InvalidInputException("aws_sdk_call '%s': options.page_size does not fit the service's limit "
				                            "member",
				                            op_label);
			}
			auto limit_paginator = paginator;
			AwsPaginator page_size_convention;
			if (!limit_paginator) {
				limit_paginator = model.FindPaginator(operation.name);
				if (!limit_paginator) {
					page_size_convention = AwsConventionPaginator(model, operation);
					if (page_size_convention.supported) {
						limit_paginator = &page_size_convention;
					}
				}
			}
			if (!limit_paginator || limit_paginator->limit_key.empty()) {
				throw InvalidInputException(
				    "aws_sdk_call '%s': options.page_size was given, but the operation's paginator has no limit key",
				    op_label);
			}
			// The limit member's own model type decides the JSON kind (MaxResults is usually
			// an integer, but a string-typed limit member must stay a string on the wire).
			bool string_limit = false;
			if (!operation.input_shape.empty()) {
				for (auto &member : model.RequireShape(operation.input_shape).members) {
					if (member.name == limit_paginator->limit_key) {
						string_limit = model.RequireShape(member.shape).type == AwsShapeType::STRING;
						break;
					}
				}
			}
			if (string_limit) {
				inputs_json.WithString(ToAws(limit_paginator->limit_key), ToAws(to_string(options.page_size)));
			} else {
				inputs_json.WithInteger(ToAws(limit_paginator->limit_key), NumericCast<int32_t>(options.page_size));
			}
			// The injected limit member is part of the EFFECTIVE inputs: it must pass the
			// same trait gate the caller's own members passed (PrepareAwsSdkInputs ran the
			// gate before the injection).
			AwsBodyPhase trait_gate_phase("request.trait_gate");
			CheckAwsSdkTraitGateForInputs(model, operation, inputs_json.View());
		}

		// The overlay's region_redirect behavior (botocore's S3RegionRedirectorv2): which
		// status carries a region hint in which header is data; the retry machinery is here.
		redirect_behavior = AwsRegionRedirectBehavior(model);
		effective_region = region;
		endpoint_override = ResolveAwsSdkEndpointOverride(model, options);
		if (redirect_behavior) {
			auto view = inputs_json.View();
			if (view.IsObject() && view.KeyExists("Bucket") && view.GetObject("Bucket").IsString()) {
				bucket_region_key =
				    AwsBucketRegionCache::Key(endpoint_override, FromAws(view.GetObject("Bucket").AsString()));
			}
			// The per-database bucket->region cache: a region learned from an earlier 301 or
			// HeadBucket answer routes this call right on its FIRST attempt; a stale entry
			// still gets NextPage's one 301 retry, which refreshes the cache.
			string cached_region;
			if (!bucket_region_key.empty() && AwsBucketRegionCache::Get(db).TryGet(bucket_region_key, cached_region)) {
				effective_region = cached_region;
			}
		}
		// Endpoint resolution: the model's endpoint ruleset when it ships one (driven by the
		// region, the FIPS/dual-stack/path-style options, context parameters bound from the
		// inputs, and any custom endpoint as the SDK::Endpoint builtin), else the env override
		// or the endpointPrefix template.
		resolved =
		    ResolveAwsEndpointRules(model, operation, inputs_json.View(), options, effective_region, endpoint_override);
		endpoint = resolved.from_rules ? resolved.url : ResolveAwsSdkEndpoint(model, options, effective_region);
	}

	//! dry_run: the signed request that would have been sent (nothing is fetched).
	AwsSdkSignedRequest DryRunRequest() {
		return BuildAwsSdkRequest(*op.model, *op.operation, inputs_json.View(), effective_region, endpoint, credentials,
		                          &resolved, &payload, &options);
	}

	//! One page: one HTTP round trip (plus the single region-redirect retry), parsed into
	//! `result`'s page vectors. False when the stream already ended. A failed page fills
	//! result.status, ends the stream, and does NOT throw - each entry point owns its
	//! failure contract.
	bool NextPage(AwsCallResult &result) {
		result = AwsCallResult();
		if (finished) {
			return false;
		}
		auto &model = *op.model;
		auto &operation = *op.operation;
		// Thread-locals do not survive across executor pulls: a pager's pages can be pulled
		// from different threads, so every page re-establishes the instance binding.
		AwsInstanceBinding aws_binding(db);

		current_token = next_token;
		if (pages_fetched > 0) {
			// The continuation token was injected into the inputs after the last page: the
			// EFFECTIVE inputs must pass the trait gate, and any input-dependent endpoint
			// decision (context parameters bound from the inputs) must be refreshed before
			// this page is requested.
			{
				AwsBodyPhase trait_gate_phase("request.trait_gate");
				CheckAwsSdkTraitGateForInputs(model, operation, inputs_json.View());
			}
			resolved = ResolveAwsEndpointRules(model, operation, inputs_json.View(), options, effective_region,
			                                   endpoint_override);
			endpoint = resolved.from_rules ? resolved.url : ResolveAwsSdkEndpoint(model, options, effective_region);
		}
		// ONE budget and clock for the logical page: the retries inside ExecuteAwsSdkCall and
		// the region-corrected re-send below share it, so a 301 followed by a 200 reports
		// every send in call_status.attempts, elapsed spans both legs, the retry allowance
		// never restarts mid-page, and the correction is booked as a correction (it consumes
		// no retry). This loop is the budget's coordinator: it judges the final response.
		AwsCallAttemptBudget attempt_budget(db, options);
		AwsSdkCallResult call;
		attempt_budget.budget.Run([&]() -> HTTPRetryDecision {
			call = ExecuteAwsSdkCall(db, model, operation, inputs_json.View(), options, effective_region, endpoint,
			                         credentials, attempt_budget, &resolved, applied.s3_listing_encoding_auto, &payload,
			                         /*raw_payload_out=*/true);
			if (!call.status.ok && redirect_behavior && call.status.http_status == redirect_behavior->redirect_status) {
				// S3 answers 301 with the bucket's real region in x-amz-bucket-region when a
				// per-bucket request is signed for the wrong region. Correct ONCE: re-resolve
				// the endpoint for that region and re-send, re-signed, under the same budget.
				auto hint = call.response_headers.find(redirect_behavior->redirect_region_header);
				auto bucket_region = hint == call.response_headers.end() ? string() : hint->second;
				if (!bucket_region.empty() && bucket_region != effective_region && !region_redirected) {
					region_redirected = true;
					effective_region = bucket_region;
					resolved = ResolveAwsEndpointRules(model, operation, inputs_json.View(), options, effective_region,
					                                   endpoint_override);
					endpoint =
					    resolved.from_rules ? resolved.url : ResolveAwsSdkEndpoint(model, options, effective_region);
					return HTTPRetryDecision::Correction();
				}
			}
			return call.status.ok ? HTTPRetryDecision::Success() : HTTPRetryDecision::Failure();
		});
		if (!call.status.ok && redirect_behavior && call.status.http_status == redirect_behavior->redirect_status) {
			// Not corrected (no hint, same region, or already corrected once): surface the
			// region hint in the message - the row used to read bare HTTP301 with nothing
			// actionable in it. The status-only error fallback may already have filled the
			// message with the bare reason phrase ("Moved Permanently"); the region hint is
			// strictly more actionable, so it also replaces that generic rendering - never a
			// modeled error message.
			auto hint = call.response_headers.find(redirect_behavior->redirect_region_header);
			auto bucket_region = hint == call.response_headers.end() ? string() : hint->second;
			auto generic_message = HTTPUtil::GetStatusMessage(HTTPUtil::ToStatusCode(call.status.http_status));
			if (!bucket_region.empty() &&
			    (call.status.error_message.empty() || call.status.error_message == generic_message)) {
				call.status.error_message =
				    bucket_region == effective_region
				        ? StringUtil::Format("the service answered %d with %s '%s' even though the request "
				                             "was signed for that region",
				                             redirect_behavior->redirect_status,
				                             redirect_behavior->redirect_region_header, bucket_region)
				        : StringUtil::Format("the resource is in region '%s' (%s); the request was signed for '%s'",
				                             bucket_region, redirect_behavior->redirect_region_header,
				                             effective_region);
			}
		}
		if (redirect_behavior && !bucket_region_key.empty()) {
			auto fact = call.response_headers.find(redirect_behavior->redirect_region_header);
			auto region_hint = fact == call.response_headers.end() ? string() : fact->second;
			AwsBucketRegionCache::Get(db).ObserveResponse(bucket_region_key, call.status.ok, call.status.http_status,
			                                              redirect_behavior->redirect_status, region_hint,
			                                              region_redirected, effective_region);
		}
		pages_fetched++;
		result.status = call.status;
		result.response_headers = call.response_headers;
		if (!call.status.ok) {
			finished = true;
			return true;
		}

		if (options.typed_pages) {
			if (output_shape && output_type.id() == LogicalTypeId::STRUCT) {
				AwsBodyPhase typed_page_phase("response.typed_page");
				result.pages.push_back(PageToValue(model, *output_shape, output_type, call, output_payload_member,
				                                   options.raw_payload_pages));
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
				// One VARIANT row per event. An exception or error frame is the stream's
				// failure channel - HTTP already answered 200 before the stream started -
				// so the call must not report ok once one is seen.
				for (auto &frame : DecodeAwsEventStream(call.raw_body)) {
					if (frame.message_type == "exception" || frame.message_type == "error") {
						call.status.ok = false;
						string code = frame.event_type;
						string message;
						for (auto &header : frame.headers) {
							if (header.first == ":error-code") {
								code = header.second;
							} else if (header.first == ":error-message") {
								message = header.second;
							}
						}
						// Invalid UTF-8 never reaches call_status.message: the decoder
						// sanitized the headers above, and a non-unicode payload (binary
						// in disguise, whatever the content type claims) is skipped here.
						if (message.empty() && !frame.payload.empty() &&
						    Utf8Proc::IsValid(frame.payload.data(), frame.payload.size()) &&
						    StringUtil::Contains(frame.content_type, "json")) {
							aws_json::JsonValue parsed(std::string(frame.payload.data(), frame.payload.size()));
							auto view = parsed.View();
							if (parsed.WasParseSuccessful() && view.IsObject()) {
								if (view.ValueExists("message")) {
									message = FromAws(view.GetString("message"));
								} else if (view.ValueExists("Message")) {
									message = FromAws(view.GetString("Message"));
								}
							}
						}
						call.status.error_code = code.empty() ? frame.message_type : code;
						call.status.error_message = message;
					}
					result.event_rows.push_back(AwsEventFrameToValue(frame));
				}
				result.status = call.status;
			} else {
				AwsBodyPhase json_page_phase("response.json_page");
				if (call.raw_payload.IsSet() && !options.raw_payload_pages) {
					// Page JSON is a JSON surface: the blob payload rides in it as base64.
					auto page = call.body.View().Materialize();
					auto encoded = Blob::ToBase64(string_t(call.raw_payload.Bytes()));
					AwsBodyStats::Copy("response.base64_encode", encoded.size());
					page.WithString(ToAws(output_payload_member), encoded);
					result.pages_json.push_back(AwsJsonToString(page.View()));
				} else {
					result.pages_json.push_back(AwsJsonToString(call.body.View()));
				}
			}
		}
		result.page_status.push_back(call.status);
		if (options.raw_payload_pages) {
			result.payloads.push_back(call.raw_payload);
		}
		// An event-stream failure above left result.status not ok; the stream is over either way.
		if (!call.status.ok) {
			finished = true;
			return true;
		}

		// Compute the NEXT page's token; the stream ends when there is none.
		next_token = string();
		if (!paginator) {
			finished = true;
			return true;
		}
		auto body = call.body.View();
		if (!paginator->more_results.empty()) {
			// botocore's PageIterator: when the paginator names a more_results member,
			// pagination continues only while it is true (kinesis ListStreams'
			// HasMoreStreams; the token alone does not decide).
			auto more_key = ToAws(paginator->more_results);
			if (!body.KeyExists(more_key) || !body.GetObject(more_key).IsBool() || !body.GetBool(more_key)) {
				finished = true;
				return true;
			}
		}
		auto output_token = ToAws(paginator->output_token);
		if (!body.KeyExists(output_token) || body.GetObject(output_token).IsNull()) {
			finished = true;
			return true;
		}
		auto token_node = body.GetObject(output_token);
		if (!token_node.IsString()) {
			finished = true;
			return true;
		}
		auto token = FromAws(token_node.AsString());
		if (token.empty() || token == current_token) {
			finished = true;
			return true;
		}
		if (pages_fetched >= MAX_PAGES) {
			// Hard cap on followed pages, to catch a service that echoes the same token forever.
			throw IOException("aws_sdk_call '%s': pagination did not terminate within %llu pages", op_label, MAX_PAGES);
		}
		next_token = token;
		inputs_json.WithString(ToAws(paginator->input_token), ToAws(token));
		return true;
	}
};

AwsSdkCallPager::AwsSdkCallPager() = default;
AwsSdkCallPager::~AwsSdkCallPager() = default;

unique_ptr<AwsSdkCallPager> AwsSdkCallPager::Start(ClientContext &context, const AwsSdkOp &op, const Value &inputs,
                                                   const AwsPayload &payload, const AwsCallOptions &options) {
	auto &db = DatabaseInstance::GetDatabase(context);
	AwsInstanceBinding aws_binding(db);
	auto credentials_and_region = ResolveCallCredentialsAndRegion(context, op, inputs, options);
	auto run_options = options;
	AwsInstallInterruptCheck(run_options, context);
	auto result = unique_ptr<AwsSdkCallPager>(new AwsSdkCallPager());
	result->impl = make_uniq<Impl>(db, op, inputs, payload, run_options, credentials_and_region.first,
	                               credentials_and_region.second);
	return result;
}

bool AwsSdkCallPager::NextPage(AwsCallResult &page) {
	return impl->NextPage(page);
}

const string &AwsSdkCallPager::CurrentPageToken() const {
	return impl->current_token;
}

idx_t AwsSdkCallPager::PagesFetched() const {
	return impl->pages_fetched;
}

bool AwsSdkCallPager::Finished() const {
	return impl->finished;
}

const string &AwsSdkCallPager::OpLabel() const {
	return impl->op_label;
}

AwsCallResult AwsSdkCall::Execute(DatabaseInstance &db, const AwsSdkOp &op, const Value &inputs,
                                  const AwsPayload &supplied_payload, const AwsCallOptions &options,
                                  const AwsCredentialsSource &credentials, const string &region) {
	D_ASSERT(op.model && op.operation);
	AwsInstanceBinding aws_binding(db);

	if (options.max_items > 0 && !options.dry_run) {
		// max_items means "truncate the ROW stream mid-page and surface a resume token",
		// which only the aws_sdk_call table function's stream can honor; silently returning
		// everything here would be worse than refusing.
		throw InvalidInputException("options.max_items is interpreted by the aws_sdk_call table function; this "
		                            "entry point returns whole results - bound the listing with max_items through "
		                            "FROM aws_sdk_call(...), or drive pages with options.paginate := false");
	}

	AwsSdkCallPager::Impl pager(db, op, inputs, supplied_payload, options, credentials, region);

	AwsCallResult result;
	if (options.dry_run) {
		result.request = pager.DryRunRequest();
		result.status.ok = true;
		result.status.http_status = -1; // nothing was sent
		return result;
	}

	AwsCallResult page;
	while (pager.NextPage(page)) {
		result.status = page.status;
		result.response_headers = std::move(page.response_headers);
		if (!page.status.ok && page.page_status.empty()) {
			// An HTTP-level failure (an event-stream exception frame lands in page_status
			// and event_rows instead, below). This eager entry keeps the discard-all
			// contract: a later-page failure fails the WHOLE call - partial listings are
			// indistinguishable from complete ones downstream, so no rows survive. The
			// error names the page and its continuation token; a caller that wants
			// page-at-a-time results drives the token with options.paginate := false (or
			// streams through AwsSdkCallPager, which keeps earlier pages).
			if (pager.pages_fetched > 1) {
				result.pages.clear();
				result.pages_json.clear();
				result.page_status.clear();
				result.payloads.clear();
				result.status.error_message += StringUtil::Format(
				    " (failed fetching page %llu with continuation token '%s'; the %llu earlier page(s) were "
				    "discarded - drive pages yourself with options.paginate := false to keep partial results)",
				    pager.pages_fetched, pager.current_token, pager.pages_fetched - 1);
			}
			if (options.raise_on_error) {
				ThrowAwsSdkCallError(pager.op_label, result.status);
			}
			return result;
		}
		for (auto &value : page.pages) {
			result.pages.push_back(std::move(value));
		}
		for (auto &text : page.pages_json) {
			result.pages_json.push_back(std::move(text));
		}
		for (auto &row : page.event_rows) {
			result.event_rows.push_back(std::move(row));
		}
		for (auto &status : page.page_status) {
			result.page_status.push_back(status);
		}
		for (auto &page_payload : page.payloads) {
			result.payloads.push_back(page_payload);
		}
		if (!page.status.ok) {
			// The event-stream failure channel honors on_error := 'raise' like the HTTP one
			// above: raise mode never delivers rows for a failed call.
			if (options.raise_on_error) {
				ThrowAwsSdkCallError(pager.op_label, result.status);
			}
			return result;
		}
	}

	if (!result.pages.empty()) {
		result.output = result.pages.front();
	}
	return result;
}

} // namespace duckdb
