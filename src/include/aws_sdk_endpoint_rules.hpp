#pragma once

//===--------------------------------------------------------------------===//
// The endpoint-rules engine: interprets a service's endpoint-rule-set-1.json
// (the smithy rules language) against the call's parameters, like botocore's
// endpoint provider. Internal to the aws_sdk_call interpreter.
//===--------------------------------------------------------------------===//

#include "aws_sdk_call.hpp"
#include "aws_sdk_models.hpp"

#include "aws_json.hpp"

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
	//! Set when authSchemes names only schemes this interpreter does not implement (e.g.
	//! sigv4-s3express): signing must refuse rather than fall back to model SigV4.
	string unsupported_auth_scheme;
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
                                            aws_json::JsonView inputs, const AwsCallOptions &options,
                                            const string &region, const string &endpoint_override);

//! Test entry (the smithy endpointTests vectors): resolve with explicit raw parameter
//! values - a JSON object keyed by ruleset parameter names; no builtins, no context
//! parameters, only the ruleset's own defaults. Throws like the main entry.
AwsResolvedEndpoint ResolveAwsEndpointRulesRaw(const AwsServiceModel &model, const string &params_json);

//! The partition a region belongs to, per the baked partitions.json (explicit region list,
//! then regionRegex, then the "aws" partition as the fallback — the same matching the
//! rules-language aws.partition function applies, and botocore's client.meta.partition
//! reads). "" only if the baked partitions carry no "aws" fallback entry.
string AwsPartitionNameForRegion(const string &region);

//! Evaluate an operationContextParams JMESPath expression over the canonical input tree, the
//! way botocore's jmespath.search does; `present` false means null (the parameter stays
//! unset). Throws NotImplementedException for syntax outside the supported subset.
aws_json::JsonValue AwsEvaluateOperationContextParam(const string &expression, aws_json::JsonView inputs,
                                                     bool &present);

} // namespace duckdb
