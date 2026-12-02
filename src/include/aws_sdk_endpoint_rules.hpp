#pragma once

//===--------------------------------------------------------------------===//
// The endpoint-rules engine: interprets a service's endpoint-rule-set-1.json
// (the smithy rules language) against the call's parameters, like botocore's
// endpoint provider. Internal to the aws_sdk_call interpreter.
//===--------------------------------------------------------------------===//

#include "aws_sdk_call.hpp"
#include "aws_sdk_models.hpp"

#include <aws/core/utils/json/JsonSerializer.h>

namespace duckdb {

struct AwsResolvedEndpoint {
	//! False when the model carries no ruleset (callers fall back to the endpoint template).
	bool from_rules = false;
	string url;
	//! "" keeps the model's signing name / the call's region.
	string signing_name;
	string signing_region;
	//! The rules demand SigV4A (and nothing else): signing must refuse loudly.
	bool sigv4a_only = false;
	//! authSchemes carried an explicit disableDoubleEncoding (the S3 family rulesets do);
	//! when absent the signer falls back to the model's signatureVersion.
	bool has_disable_double_encoding = false;
	bool disable_double_encoding = false;
	//! Extra request headers the endpoint rules attach (rare; some S3 variants).
	vector<pair<string, string>> headers;
};

//! Evaluate the model's endpoint ruleset for one operation call. `endpoint_override` is the
//! user/env endpoint ("" for none): it becomes the SDK::Endpoint builtin, so the rules
//! decide how a custom endpoint is used (S3 keeps IP endpoints path-style, for example).
//! Throws InvalidInputException when the rules end in an error rule.
AwsResolvedEndpoint ResolveAwsEndpointRules(const AwsServiceModel &model, const AwsOperation &operation,
                                            Aws::Utils::Json::JsonView inputs, const AwsCallOptions &options,
                                            const string &region, const string &endpoint_override);

//! Test entry (the smithy endpointTests vectors): resolve with explicit raw parameter
//! values - a JSON object keyed by ruleset parameter names; no builtins, no context
//! parameters, only the ruleset's own defaults. Throws like the main entry.
AwsResolvedEndpoint ResolveAwsEndpointRulesRaw(const AwsServiceModel &model, const string &params_json);

} // namespace duckdb
