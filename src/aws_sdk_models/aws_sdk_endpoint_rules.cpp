//! The endpoint-rules engine (aws_sdk_endpoint_rules.hpp).
//!
//! AWS ships every service's endpoint resolution as data: endpoint-rule-set-1.json, a
//! decision tree in the smithy rules language over typed parameters (region, FIPS,
//! dual-stack, a custom endpoint, service-specific context like the S3 bucket). This file
//! interprets that language: conditions (isSet, not, booleanEquals, stringEquals, getAttr,
//! substring, uriEncode, parseURL, isValidHostLabel, aws.partition, aws.parseArn,
//! aws.isVirtualHostableS3Bucket), endpoint/error/tree rules, "{Param}" / "{Var#attr}"
//! templates, and the partitions.json-backed aws.partition. Values are represented as
//! Aws JsonValue nodes; "unset" is an absent entry in the scope.

#include "aws_sdk_endpoint_rules.hpp"

#include "aws_sdk_customizations.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/set.hpp"
#include "duckdb/common/unordered_map.hpp"

#include "aws_json.hpp"
#include <cstring>
#include <mutex>
#include <regex>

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

//===--------------------------------------------------------------------===//
// Parsed-ruleset cache (parse each distinct ruleset once per process)
//===--------------------------------------------------------------------===//

struct ParsedRuleset {
	//! The text this entry was parsed from: a hit must match it exactly, so a hash
	//! collision can never serve another service's ruleset.
	string source;
	JsonValue doc;
};

//! Keyed by stable identity - service, api version and a hash of the ruleset text - never
//! by model address: a model freed and a new one allocated at the same address must not
//! inherit its predecessor's parsed ruleset. Bounded by the number of distinct rulesets.
std::mutex ruleset_cache_mutex;
unordered_map<string, shared_ptr<const ParsedRuleset>> ruleset_cache;

string RulesetCacheKey(const AwsServiceModel &model) {
	auto &text = model.endpoint_ruleset_json;
	return model.service_name + "@" + model.api_version + "#" + std::to_string(std::hash<string>()(text)) + ":" +
	       std::to_string(text.size());
}

shared_ptr<const ParsedRuleset> GetParsedRuleset(const AwsServiceModel &model) {
	auto key = RulesetCacheKey(model);
	{
		std::lock_guard<std::mutex> guard(ruleset_cache_mutex);
		auto it = ruleset_cache.find(key);
		if (it != ruleset_cache.end() && it->second->source == model.endpoint_ruleset_json) {
			return it->second;
		}
	}
	auto parsed = make_shared_ptr<ParsedRuleset>();
	parsed->source = model.endpoint_ruleset_json;
	parsed->doc = JsonValue(ToAws(model.endpoint_ruleset_json));
	if (!parsed->doc.WasParseSuccessful()) {
		throw InvalidInputException("service '%s': failed to parse endpoint-rule-set-1.json: %s", model.service_name,
		                            FromAws(parsed->doc.GetErrorMessage()));
	}
	std::lock_guard<std::mutex> guard(ruleset_cache_mutex);
	auto it = ruleset_cache.find(key);
	if (it != ruleset_cache.end() && it->second->source == model.endpoint_ruleset_json) {
		return it->second; // another thread parsed the same ruleset first; first wins
	}
	// Absent, or a (vanishingly unlikely) same-key different-text entry: this text wins
	// the slot; the displaced entry stays alive for whoever still holds it.
	ruleset_cache[key] = parsed;
	return parsed;
}

//===--------------------------------------------------------------------===//
// The evaluation scope: parameter and condition-assignment values
//===--------------------------------------------------------------------===//

struct Scope {
	unordered_map<string, JsonValue> values;

	//! Undo journal: each Set records what it replaced, so a rule's condition assignments
	//! can be rolled back when the rule finishes instead of deep-copying the whole scope
	//! per rule (S3's ruleset evaluates hundreds of rules per resolution).
	struct JournalEntry {
		string name;
		bool had_previous;
		JsonValue previous;
	};
	vector<JournalEntry> journal;

	bool IsSet(const string &name) const {
		return values.count(name) > 0;
	}
	JsonView Get(const string &name) const {
		return values.at(name).View();
	}
	void Set(const string &name, JsonValue value) {
		auto it = values.find(name);
		if (it == values.end()) {
			journal.push_back(JournalEntry {name, false, JsonValue()});
			values.emplace(name, std::move(value));
		} else {
			journal.push_back(JournalEntry {name, true, std::move(it->second)});
			it->second = std::move(value);
		}
	}
	idx_t Mark() const {
		return journal.size();
	}
	void Rollback(idx_t mark) {
		while (journal.size() > mark) {
			auto &entry = journal.back();
			if (entry.had_previous) {
				values[entry.name] = std::move(entry.previous);
			} else {
				values.erase(entry.name);
			}
			journal.pop_back();
		}
	}
};

//! Rolls a rule's assignments back when it goes out of scope (also on error-rule throws).
struct ScopeFrame {
	explicit ScopeFrame(Scope &scope_p) : scope(scope_p), mark(scope_p.Mark()) {
	}
	~ScopeFrame() {
		scope.Rollback(mark);
	}
	Scope &scope;
	idx_t mark;
};

//! An evaluation result: a JsonValue plus "unset".
struct EvalResult {
	bool set = false;
	JsonValue value;

	static EvalResult Unset() {
		return EvalResult();
	}
	static EvalResult Of(JsonValue v) {
		EvalResult result;
		result.set = true;
		result.value = std::move(v);
		return result;
	}
	static EvalResult Bool(bool b) {
		return Of(JsonValue().AsBool(b));
	}
	static EvalResult Str(const string &s) {
		return Of(JsonValue().AsString(ToAws(s)));
	}
	bool Truthy() const {
		if (!set) {
			return false;
		}
		auto view = value.View();
		if (view.IsBool()) {
			return view.AsBool();
		}
		return true;
	}
};

//===--------------------------------------------------------------------===//
// aws.partition: backed by the baked partitions.json
//===--------------------------------------------------------------------===//

struct PartitionEntry {
	string name;
	std::regex region_regex;
	set<string> regions;
	JsonValue outputs; // {name, dnsSuffix, dualStackDnsSuffix, supportsFIPS, supportsDualStack, implicitGlobalRegion}
};

const vector<PartitionEntry> &Partitions() {
	static std::mutex partitions_mutex;
	static bool parsed = false;
	static vector<PartitionEntry> partitions;
	std::lock_guard<std::mutex> guard(partitions_mutex);
	if (!parsed) {
		JsonValue doc(ToAws(InflateBakedAwsBlob(BAKED_AWS_PARTITIONS)));
		if (!doc.WasParseSuccessful()) {
			throw InternalException("failed to parse the baked partitions.json");
		}
		auto list = doc.View().GetArray("partitions");
		for (size_t i = 0; i < list.GetLength(); i++) {
			auto part = list[i];
			PartitionEntry entry;
			entry.name = FromAws(part.GetString("id"));
			if (part.KeyExists("regionRegex")) {
				entry.region_regex = std::regex(FromAws(part.GetString("regionRegex")));
			}
			if (part.KeyExists("regions")) {
				for (const auto &region_entry : part.GetObject("regions").GetAllObjects()) {
					entry.regions.insert(FromAws(region_entry.first));
				}
			}
			auto outputs = part.GetObject("outputs").Materialize();
			outputs.WithString("name", part.GetString("id"));
			entry.outputs = std::move(outputs);
			partitions.push_back(std::move(entry));
		}
		parsed = true;
	}
	return partitions;
}

EvalResult AwsPartition(const string &region) {
	const PartitionEntry *fallback = nullptr;
	for (auto &entry : Partitions()) {
		if (entry.name == "aws") {
			fallback = &entry;
		}
		if (entry.regions.count(region)) {
			return EvalResult::Of(entry.outputs.View().Materialize());
		}
	}
	for (auto &entry : Partitions()) {
		// A partition without a regionRegex has a default-constructed regex, which matches
		// nothing - no guard needed.
		if (std::regex_match(region, entry.region_regex)) {
			return EvalResult::Of(entry.outputs.View().Materialize());
		}
	}
	if (fallback) {
		return EvalResult::Of(fallback->outputs.View().Materialize());
	}
	return EvalResult::Unset();
}

//===--------------------------------------------------------------------===//
// The standard-library functions
//===--------------------------------------------------------------------===//

bool IsIpV4(const string &host) {
	int dots = 0;
	int digits = 0;
	for (auto c : host) {
		if (c == '.') {
			if (digits == 0) {
				return false;
			}
			dots++;
			digits = 0;
		} else if (c >= '0' && c <= '9') {
			digits++;
			if (digits > 3) {
				return false;
			}
		} else {
			return false;
		}
	}
	return dots == 3 && digits > 0;
}

bool IsIpV6Literal(const string &host) {
	return host.size() >= 2 && host.front() == '[' && host.back() == ']';
}

bool ValidHostLabel(const string &label) {
	if (label.empty() || label.size() > 63) {
		return false;
	}
	if (label.front() == '-' || label.back() == '-') {
		return false;
	}
	for (auto c : label) {
		if (!StringUtil::CharacterIsAlphaNumeric(c) && c != '-') {
			return false;
		}
	}
	return true;
}

EvalResult FnIsValidHostLabel(const string &value, bool allow_subdomains) {
	if (!allow_subdomains) {
		return EvalResult::Bool(ValidHostLabel(value));
	}
	if (value.empty()) {
		return EvalResult::Bool(false);
	}
	for (auto &label : StringUtil::Split(value, '.')) {
		if (!ValidHostLabel(label)) {
			return EvalResult::Bool(false);
		}
	}
	return EvalResult::Bool(true);
}

EvalResult FnParseUrl(const string &url) {
	auto scheme_end = url.find("://");
	if (scheme_end == string::npos) {
		return EvalResult::Unset();
	}
	auto scheme = url.substr(0, scheme_end);
	if (scheme != "http" && scheme != "https") {
		return EvalResult::Unset();
	}
	auto rest = url.substr(scheme_end + 3);
	if (rest.find('?') != string::npos) {
		return EvalResult::Unset(); // URLs with a query are invalid endpoint inputs
	}
	auto path_start = rest.find('/');
	auto authority = path_start == string::npos ? rest : rest.substr(0, path_start);
	// A URL without a path has path "" (NOT "/"): "{url#path}" templates append it verbatim.
	auto path = path_start == string::npos ? string() : rest.substr(path_start);
	if (authority.empty()) {
		return EvalResult::Unset();
	}
	auto normalized = path;
	if (normalized.empty() || normalized.back() != '/') {
		normalized += '/';
	}
	if (normalized.front() != '/') {
		normalized = "/" + normalized;
	}
	auto host = authority;
	auto port_sep = host.rfind(':');
	if (IsIpV6Literal(host)) {
		auto bracket = host.find(']');
		host = host.substr(0, bracket + 1);
	} else if (port_sep != string::npos) {
		host = host.substr(0, port_sep);
	}
	JsonValue result;
	result.WithString("scheme", ToAws(scheme));
	result.WithString("authority", ToAws(authority));
	result.WithString("path", ToAws(path));
	result.WithString("normalizedPath", ToAws(normalized));
	result.WithBool("isIp", IsIpV4(host) || IsIpV6Literal(host));
	return EvalResult::Of(std::move(result));
}

EvalResult FnParseArn(const string &text) {
	// arn:partition:service:region:account-id:resource...
	vector<string> parts;
	idx_t start = 0;
	for (idx_t i = 0; i < 5; i++) {
		auto colon = text.find(':', start);
		if (colon == string::npos) {
			return EvalResult::Unset();
		}
		parts.push_back(text.substr(start, colon - start));
		start = colon + 1;
	}
	auto resource = text.substr(start);
	if (parts[0] != "arn" || parts[1].empty() || parts[2].empty() || resource.empty()) {
		return EvalResult::Unset();
	}
	// The resource id splits on ':' and '/' (the smithy aws.parseArn rule).
	vector<string> resource_parts;
	string current;
	for (auto c : resource) {
		if (c == ':' || c == '/') {
			resource_parts.push_back(current);
			current.clear();
		} else {
			current += c;
		}
	}
	resource_parts.push_back(current);

	JsonValue result;
	result.WithString("partition", ToAws(parts[1]));
	result.WithString("service", ToAws(parts[2]));
	result.WithString("region", ToAws(parts[3]));
	result.WithString("accountId", ToAws(parts[4]));
	aws_json::Array<JsonValue> ids(resource_parts.size());
	for (idx_t i = 0; i < resource_parts.size(); i++) {
		ids[i] = JsonValue().AsString(ToAws(resource_parts[i]));
	}
	result.WithArray("resourceId", ids);
	return EvalResult::Of(std::move(result));
}

EvalResult FnIsVirtualHostableS3Bucket(const string &bucket, bool allow_dots) {
	if (bucket.size() < 3 || bucket.size() > 63) {
		return EvalResult::Bool(false);
	}
	auto label_ok = [](const string &label) {
		if (label.empty()) {
			return false;
		}
		auto lower_alnum = [](char c) {
			return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
		};
		if (!lower_alnum(label.front()) || !lower_alnum(label.back())) {
			return false;
		}
		for (auto c : label) {
			if (!lower_alnum(c) && c != '-') {
				return false;
			}
		}
		return true;
	};
	if (allow_dots) {
		if (IsIpV4(bucket)) {
			return EvalResult::Bool(false);
		}
		for (auto &label : StringUtil::Split(bucket, '.')) {
			if (!label_ok(label)) {
				return EvalResult::Bool(false);
			}
		}
		return EvalResult::Bool(true);
	}
	return EvalResult::Bool(label_ok(bucket));
}

string FnUriEncode(const string &text) {
	static const char *hex = "0123456789ABCDEF";
	string result;
	for (unsigned char c : text) {
		if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
		    c == '.' || c == '~') {
			result += static_cast<char>(c);
		} else {
			result += '%';
			result += hex[c >> 4];
			result += hex[c & 0xF];
		}
	}
	return result;
}

//! getAttr path: identifiers separated by '.', with optional [index] on a segment.
EvalResult GetAttr(JsonView value, const string &path) {
	JsonValue current = value.Materialize();
	idx_t i = 0;
	while (i < path.size()) {
		string name;
		while (i < path.size() && path[i] != '.' && path[i] != '[') {
			name += path[i++];
		}
		if (!name.empty()) {
			auto view = current.View();
			if (!view.IsObject() || !view.KeyExists(ToAws(name))) {
				return EvalResult::Unset();
			}
			current = view.GetObject(ToAws(name)).Materialize();
		}
		if (i < path.size() && path[i] == '[') {
			auto end = path.find(']', i);
			auto index = NumericCast<idx_t>(std::stoll(path.substr(i + 1, end - i - 1)));
			auto view = current.View();
			if (!view.IsListType()) {
				return EvalResult::Unset();
			}
			auto array = view.AsArray();
			if (index >= array.GetLength()) {
				return EvalResult::Unset();
			}
			current = array[index].Materialize();
			i = end + 1;
		}
		if (i < path.size() && path[i] == '.') {
			i++;
		}
	}
	auto view = current.View();
	if (view.IsNull()) {
		return EvalResult::Unset();
	}
	return EvalResult::Of(std::move(current));
}

//===--------------------------------------------------------------------===//
// Expression evaluation
//===--------------------------------------------------------------------===//

EvalResult EvalExpr(JsonView node, const Scope &scope);

string EvalTemplate(const string &text, const Scope &scope) {
	string result;
	idx_t i = 0;
	while (i < text.size()) {
		char c = text[i];
		if (c == '{' && i + 1 < text.size() && text[i + 1] == '{') {
			result += '{';
			i += 2;
			continue;
		}
		if (c == '}' && i + 1 < text.size() && text[i + 1] == '}') {
			result += '}';
			i += 2;
			continue;
		}
		if (c != '{') {
			result += c;
			i++;
			continue;
		}
		auto end = text.find('}', i);
		if (end == string::npos) {
			throw InvalidInputException("malformed endpoint-rules template '%s'", text);
		}
		auto reference = text.substr(i + 1, end - i - 1);
		auto hash = reference.find('#');
		EvalResult value;
		if (hash == string::npos) {
			if (!scope.IsSet(reference)) {
				throw InvalidInputException("endpoint-rules template references unset '%s'", reference);
			}
			value = EvalResult::Of(scope.Get(reference).Materialize());
		} else {
			auto var = reference.substr(0, hash);
			if (!scope.IsSet(var)) {
				throw InvalidInputException("endpoint-rules template references unset '%s'", var);
			}
			value = GetAttr(scope.Get(var), reference.substr(hash + 1));
		}
		if (!value.set) {
			throw InvalidInputException("endpoint-rules template '%s' resolved to nothing", reference);
		}
		auto view = value.value.View();
		if (view.IsString()) {
			result += FromAws(view.AsString());
		} else if (view.IsBool()) {
			result += view.AsBool() ? "true" : "false";
		} else {
			result += FromAws(view.WriteCompact());
		}
		i = end + 1;
	}
	return result;
}

string EvalStringArg(JsonView node, const Scope &scope, const char *what) {
	auto value = EvalExpr(node, scope);
	if (!value.set || !value.value.View().IsString()) {
		throw InvalidInputException("endpoint rules: %s must be a string", what);
	}
	return FromAws(value.value.View().AsString());
}

EvalResult EvalFn(JsonView node, const Scope &scope) {
	auto fn = FromAws(node.GetString("fn"));
	auto argv = node.GetArray("argv");
	auto arg = [&](size_t i) {
		return argv[i];
	};

	if (fn == "isSet") {
		auto value = EvalExpr(arg(0), scope);
		return EvalResult::Bool(value.set);
	}
	if (fn == "not") {
		auto value = EvalExpr(arg(0), scope);
		return EvalResult::Bool(!value.Truthy());
	}
	if (fn == "booleanEquals") {
		auto a = EvalExpr(arg(0), scope);
		auto b = EvalExpr(arg(1), scope);
		if (!a.set || !b.set) {
			return EvalResult::Bool(false);
		}
		return EvalResult::Bool(a.value.View().AsBool() == b.value.View().AsBool());
	}
	if (fn == "stringEquals") {
		auto a = EvalExpr(arg(0), scope);
		auto b = EvalExpr(arg(1), scope);
		if (!a.set || !b.set) {
			return EvalResult::Bool(false);
		}
		return EvalResult::Bool(FromAws(a.value.View().AsString()) == FromAws(b.value.View().AsString()));
	}
	if (fn == "getAttr") {
		auto value = EvalExpr(arg(0), scope);
		if (!value.set) {
			return EvalResult::Unset();
		}
		return GetAttr(value.value.View(), FromAws(arg(1).AsString()));
	}
	if (fn == "substring") {
		auto value = EvalExpr(arg(0), scope);
		if (!value.set || !value.value.View().IsString()) {
			return EvalResult::Unset();
		}
		auto text = FromAws(value.value.View().AsString());
		auto start = NumericCast<idx_t>(arg(1).AsInt64());
		auto stop = NumericCast<idx_t>(arg(2).AsInt64());
		bool reverse = arg(3).AsBool();
		for (auto c : text) {
			if (static_cast<unsigned char>(c) > 127) {
				return EvalResult::Unset();
			}
		}
		if (start >= stop || text.size() < stop) {
			return EvalResult::Unset();
		}
		if (!reverse) {
			return EvalResult::Str(text.substr(start, stop - start));
		}
		auto from_end_start = text.size() - stop;
		return EvalResult::Str(text.substr(from_end_start, stop - start));
	}
	if (fn == "uriEncode") {
		return EvalResult::Str(FnUriEncode(EvalStringArg(arg(0), scope, "uriEncode input")));
	}
	if (fn == "parseURL") {
		auto value = EvalExpr(arg(0), scope);
		if (!value.set || !value.value.View().IsString()) {
			return EvalResult::Unset();
		}
		return FnParseUrl(FromAws(value.value.View().AsString()));
	}
	if (fn == "isValidHostLabel") {
		auto value = EvalExpr(arg(0), scope);
		if (!value.set || !value.value.View().IsString()) {
			return EvalResult::Bool(false);
		}
		return FnIsValidHostLabel(FromAws(value.value.View().AsString()), arg(1).AsBool());
	}
	if (fn == "aws.partition") {
		return AwsPartition(EvalStringArg(arg(0), scope, "aws.partition region"));
	}
	if (fn == "aws.parseArn") {
		auto value = EvalExpr(arg(0), scope);
		if (!value.set || !value.value.View().IsString()) {
			return EvalResult::Unset();
		}
		return FnParseArn(FromAws(value.value.View().AsString()));
	}
	if (fn == "aws.isVirtualHostableS3Bucket") {
		auto value = EvalExpr(arg(0), scope);
		if (!value.set || !value.value.View().IsString()) {
			return EvalResult::Bool(false);
		}
		return FnIsVirtualHostableS3Bucket(FromAws(value.value.View().AsString()), arg(1).AsBool());
	}
	throw NotImplementedException("endpoint rules function '%s' is not implemented", fn);
}

EvalResult EvalExpr(JsonView node, const Scope &scope) {
	if (node.IsObject() && node.KeyExists("ref")) {
		auto name = FromAws(node.GetString("ref"));
		if (!scope.IsSet(name)) {
			return EvalResult::Unset();
		}
		return EvalResult::Of(scope.Get(name).Materialize());
	}
	if (node.IsObject() && node.KeyExists("fn")) {
		return EvalFn(node, scope);
	}
	if (node.IsString()) {
		// String literals may carry templates.
		return EvalResult::Str(EvalTemplate(FromAws(node.AsString()), scope));
	}
	return EvalResult::Of(node.Materialize());
}

//===--------------------------------------------------------------------===//
// Rule evaluation
//===--------------------------------------------------------------------===//

bool EvalConditions(JsonView rule, Scope &scope) {
	if (!rule.KeyExists("conditions")) {
		return true;
	}
	auto conditions = rule.GetArray("conditions");
	for (size_t i = 0; i < conditions.GetLength(); i++) {
		auto condition = conditions[i];
		auto value = EvalFn(condition, scope);
		if (!value.Truthy()) {
			return false;
		}
		if (condition.KeyExists("assign")) {
			scope.Set(FromAws(condition.GetString("assign")), std::move(value.value));
		}
	}
	return true;
}

bool EvalRules(JsonView rules, Scope &scope, AwsResolvedEndpoint &result);

bool EvalRule(JsonView rule, Scope &scope, AwsResolvedEndpoint &result) {
	// Condition assignments are visible to this rule's endpoint/error/subtree but not to
	// its siblings: the frame rolls them back when the rule is done.
	ScopeFrame frame(scope);
	if (!EvalConditions(rule, scope)) {
		return false;
	}
	auto type = FromAws(rule.GetString("type"));
	if (type == "error") {
		throw InvalidInputException("endpoint rules: %s", EvalTemplate(FromAws(rule.GetString("error")), scope));
	}
	if (type == "tree") {
		return EvalRules(rule.GetObject("rules"), scope, result);
	}
	if (type != "endpoint") {
		throw NotImplementedException("endpoint rules: unknown rule type '%s'", type);
	}
	auto endpoint = rule.GetObject("endpoint");
	auto url_node = endpoint.GetObject("url");
	if (url_node.IsString()) {
		result.url = EvalTemplate(FromAws(url_node.AsString()), scope);
	} else {
		auto value = EvalExpr(url_node, scope);
		if (!value.set || !value.value.View().IsString()) {
			throw InvalidInputException("endpoint rules: endpoint url did not resolve to a string");
		}
		result.url = FromAws(value.value.View().AsString());
	}
	if (endpoint.KeyExists("headers")) {
		for (const auto &header : endpoint.GetObject("headers").GetAllObjects()) {
			auto values = header.second;
			if (values.IsListType()) {
				auto array = values.AsArray();
				for (size_t i = 0; i < array.GetLength(); i++) {
					result.headers.emplace_back(FromAws(header.first),
					                            EvalTemplate(FromAws(array[i].AsString()), scope));
				}
			}
		}
	}
	if (endpoint.KeyExists("properties") && endpoint.GetObject("properties").KeyExists("authSchemes")) {
		auto schemes = endpoint.GetObject("properties").GetObject("authSchemes").AsArray();
		// Prefer sigv4. A resolution naming only schemes we do not implement is recorded for
		// a loud refusal at signing time (sigv4a separately, for its specific message):
		// signing with model SigV4 against an endpoint that asked for something else sends a
		// request the service must reject - or worse, accepts with the wrong identity.
		bool saw_sigv4 = false;
		bool saw_sigv4a = false;
		string first_unsupported;
		for (size_t i = 0; i < schemes.GetLength(); i++) {
			auto scheme = schemes[i];
			auto name = scheme.KeyExists("name") ? FromAws(scheme.GetString("name")) : string();
			if (name == "sigv4" && !saw_sigv4) {
				saw_sigv4 = true;
				if (scheme.KeyExists("signingName")) {
					result.signing_name = FromAws(scheme.GetString("signingName"));
				}
				if (scheme.KeyExists("signingRegion")) {
					result.signing_region = EvalTemplate(FromAws(scheme.GetString("signingRegion")), scope);
				}
				if (scheme.KeyExists("disableDoubleEncoding")) {
					// The S3 family's rulesets say so explicitly; the signer must not re-encode
					// the canonical path for them. Absent means double-encode (plain SigV4).
					result.has_disable_double_encoding = true;
					result.disable_double_encoding = scheme.GetBool("disableDoubleEncoding");
				}
			} else if (name == "sigv4a") {
				saw_sigv4a = true;
			} else if (name != "sigv4" && first_unsupported.empty()) {
				first_unsupported = name.empty() ? string("<unnamed>") : name;
			}
		}
		result.sigv4a_only = saw_sigv4a && !saw_sigv4;
		if (!saw_sigv4 && !saw_sigv4a) {
			result.unsupported_auth_scheme = first_unsupported;
		}
	}
	result.from_rules = true;
	return true;
}

bool EvalRules(JsonView rules, Scope &scope, AwsResolvedEndpoint &result) {
	auto array = rules.AsArray();
	for (size_t i = 0; i < array.GetLength(); i++) {
		if (EvalRule(array[i], scope, result)) {
			return true;
		}
	}
	return false;
}

//===--------------------------------------------------------------------===//
// Parameter assembly
//===--------------------------------------------------------------------===//

void SetBuiltin(Scope &scope, const string &param_name, const string &builtin, const AwsCallOptions &options,
                const string &region, const string &endpoint_override, bool force_path_style_op) {
	if (builtin == "AWS::Region") {
		if (!region.empty()) {
			scope.Set(param_name, JsonValue().AsString(ToAws(region)));
		}
	} else if (builtin == "AWS::UseFIPS") {
		scope.Set(param_name, JsonValue().AsBool(options.use_fips));
	} else if (builtin == "AWS::UseDualStack") {
		scope.Set(param_name, JsonValue().AsBool(options.use_dualstack));
	} else if (builtin == "SDK::Endpoint") {
		if (!endpoint_override.empty()) {
			scope.Set(param_name, JsonValue().AsString(ToAws(endpoint_override)));
		}
	} else if (builtin == "AWS::S3::ForcePathStyle") {
		// force_path_style_op: the overlay's customize_endpoint_resolver_builtins rule
		// forces path style per operation - s3 GetBucketLocation.
		scope.Set(param_name, JsonValue().AsBool(options.s3_force_path_style || force_path_style_op));
	} else if (builtin == "AWS::S3::Accelerate") {
		scope.Set(param_name, JsonValue().AsBool(options.s3_accelerate));
	} else if (builtin == "AWS::S3::UseGlobalEndpoint") {
		// us-east-1 S3 calls go to the REGIONAL endpoint (s3.us-east-1.amazonaws.com), like
		// the aws-sdk-cpp client this path replaced; AWS_S3_US_EAST_1_REGIONAL_ENDPOINT=legacy
		// opts back into the global endpoint (botocore's switch; its own default differs -
		// a deliberate compatibility decision).
		auto env = getenv("AWS_S3_US_EAST_1_REGIONAL_ENDPOINT"); // NOLINT(concurrency-mt-unsafe)
		scope.Set(param_name,
		          JsonValue().AsBool(options.s3_use_global_endpoint || (env && StringUtil::CIEquals(env, "legacy"))));
	} else {
		// Constant builtins carry botocore's client-config defaults, which are overlay data
		// (global.builtin_defaults): UseArnRegion, the UseGlobalEndpoint pair,
		// DisableMultiRegionAccessPoints, AccountIdEndpointMode. Builtins the overlay does
		// not name (AWS::Auth::AccountId without resolved credentials, ...) stay unset; the
		// parameter's default applies.
		auto defaults = AwsCustomizations().builtin_defaults.View();
		std::string key(builtin.data(), builtin.size());
		if (defaults.KeyExists(key)) {
			scope.Set(param_name, defaults.GetObject(key).Materialize());
		}
	}
}

//===--------------------------------------------------------------------===//
// operationContextParams: a JMESPath subset over the input tree
//===--------------------------------------------------------------------===//

//! The JMESPath the C2J models use for operationContextParams (botocore evaluates it with
//! jmespath.search over the API parameters): field access `a.b`, list projection `a[*].b`,
//! flatten `a[]`, multiselect lists `a.[b, c]`, and `keys(expr)`. Anything else throws
//! NotImplementedException - an endpoint parameter must never be silently left unset (that
//! is what the trait gate refused this trait for). Semantics follow the spec: projections
//! drop null results, and a flatten ends the projection on its left (`a[*].b[]` flattens
//! the projected list as a whole). Both the parser and the evaluator recurse per nesting
//! level, and the expression is user input (a models_source model), so each threads a
//! depth counter and refuses past a bound - deep nesting must fail closed, never
//! overflow the stack.
class JmesPathLite {
public:
	explicit JmesPathLite(const string &expression_p) : expression(expression_p) {
	}

	//! The value, or null (an unset JsonValue with present = false).
	JsonValue Evaluate(JsonView input, bool &present) {
		pos = 0;
		auto node = ParseExpression(0);
		SkipSpace();
		if (pos != expression.size()) {
			Unsupported();
		}
		return Eval(*node, input, present, 0);
	}

private:
	enum class StepKind { FIELD, PROJECT, FLATTEN, MULTISELECT };
	struct Node;
	struct Step {
		StepKind kind;
		string field;
		vector<unique_ptr<Node>> items; // MULTISELECT
	};
	struct Node {
		//! keys(<arg>) when set; otherwise a chain of steps.
		unique_ptr<Node> keys_arg;
		vector<Step> steps;
	};

	//! Real operationContextParams expressions nest a handful of levels (the deepest in the
	//! baked corpus is 2: a keys() or multiselect inside a projection), so these bounds only
	//! ever refuse hostile or broken models. The evaluator bound is separate and larger:
	//! EvalSteps/ProjectOver recurse once per projection or flatten STEP, which the parse
	//! nesting bound does not limit.
	static constexpr idx_t MAX_PARSE_DEPTH = 32;
	static constexpr idx_t MAX_EVAL_DEPTH = 128;

	[[noreturn]] void Unsupported() const {
		throw NotImplementedException("operationContextParams expression '%s' uses JMESPath syntax aws_sdk_call does "
		                              "not implement yet (supported: a.b, a[*].b, a[], a.[b, c], keys(a))",
		                              expression);
	}

	[[noreturn]] void TooDeep() const {
		// An expression this deep is long by construction - truncate it, or the error
		// itself carries megabytes of hostile input.
		auto head = expression.substr(0, 64);
		if (expression.size() > 64) {
			head += "...";
		}
		throw NotImplementedException("operationContextParams expression '%s' nests deeper than aws_sdk_call supports",
		                              head);
	}

	void SkipSpace() {
		while (pos < expression.size() && expression[pos] == ' ') {
			pos++;
		}
	}

	bool Accept(const char *token) {
		SkipSpace();
		auto len = strlen(token);
		if (expression.compare(pos, len, token) == 0) {
			pos += len;
			return true;
		}
		return false;
	}

	string ParseIdentifier() {
		SkipSpace();
		auto start = pos;
		while (pos < expression.size() &&
		       (StringUtil::CharacterIsAlphaNumeric(expression[pos]) || expression[pos] == '_')) {
			pos++;
		}
		if (start == pos || StringUtil::CharacterIsDigit(expression[start])) {
			Unsupported();
		}
		return expression.substr(start, pos - start);
	}

	unique_ptr<Node> ParseExpression(idx_t depth) {
		if (depth > MAX_PARSE_DEPTH) {
			TooDeep();
		}
		auto node = make_uniq<Node>();
		SkipSpace();
		if (expression.compare(pos, 5, "keys(") == 0) {
			pos += 5;
			node->keys_arg = ParseExpression(depth + 1);
			if (!Accept(")")) {
				Unsupported();
			}
			return node;
		}
		node->steps.push_back(Step {StepKind::FIELD, ParseIdentifier(), {}});
		while (true) {
			if (Accept("[*]")) {
				node->steps.push_back(Step {StepKind::PROJECT, string(), {}});
			} else if (Accept("[]")) {
				node->steps.push_back(Step {StepKind::FLATTEN, string(), {}});
			} else if (Accept(".")) {
				if (Accept("[")) {
					Step multi {StepKind::MULTISELECT, string(), {}};
					do {
						multi.items.push_back(ParseExpression(depth + 1));
					} while (Accept(","));
					if (!Accept("]")) {
						Unsupported();
					}
					node->steps.push_back(std::move(multi));
				} else {
					node->steps.push_back(Step {StepKind::FIELD, ParseIdentifier(), {}});
				}
			} else {
				return node;
			}
		}
	}

	JsonValue Eval(const Node &node, JsonView input, bool &present, idx_t depth) {
		if (depth > MAX_EVAL_DEPTH) {
			TooDeep();
		}
		if (node.keys_arg) {
			bool arg_present = false;
			auto arg = Eval(*node.keys_arg, input, arg_present, depth + 1);
			if (!arg_present || !arg.View().IsObject()) {
				// jmespath raises invalid-type for keys() of a non-object; botocore surfaces it.
				throw InvalidInputException("operationContextParams expression '%s': keys() needs an object",
				                            expression);
			}
			aws_json::Array<JsonValue> keys(arg.View().GetAllObjectsOrdered().size());
			idx_t i = 0;
			for (auto &entry : arg.View().GetAllObjectsOrdered()) {
				keys[i++] = JsonValue().AsString(entry.first);
			}
			present = true;
			return JsonValue().AsArray(keys);
		}
		return EvalSteps(node.steps, 0, node.steps.size(), input.Materialize(), true, present, depth + 1);
	}

	//! steps[begin, end) applied to `value`; `value_present` false means null.
	JsonValue EvalSteps(const vector<Step> &steps, idx_t begin, idx_t end, JsonValue value, bool value_present,
	                    bool &present, idx_t depth) {
		if (depth > MAX_EVAL_DEPTH) {
			TooDeep();
		}
		// A flatten ends every projection to its left: evaluate the left part whole first.
		for (idx_t k = begin; k < end; k++) {
			if (steps[k].kind == StepKind::FLATTEN) {
				bool left_present = false;
				auto left = EvalSteps(steps, begin, k, std::move(value), value_present, left_present, depth + 1);
				if (!left_present || !left.View().IsListType()) {
					present = false;
					return JsonValue();
				}
				vector<JsonValue> flat;
				auto outer = left.View().AsArray();
				for (size_t i = 0; i < outer.GetLength(); i++) {
					if (outer[i].IsListType()) {
						auto inner = outer[i].AsArray();
						for (size_t j = 0; j < inner.GetLength(); j++) {
							flat.push_back(inner[j].Materialize());
						}
					} else {
						flat.push_back(outer[i].Materialize());
					}
				}
				return ProjectOver(steps, k + 1, end, flat, present, depth + 1);
			}
		}
		for (idx_t k = begin; k < end; k++) {
			if (!value_present) {
				present = false;
				return JsonValue();
			}
			auto &step = steps[k];
			switch (step.kind) {
			case StepKind::FIELD: {
				auto view = value.View();
				if (!view.IsObject() || !view.KeyExists(step.field) || view.GetObject(step.field).IsNull()) {
					value_present = false;
					break;
				}
				value = view.GetObject(step.field).Materialize();
				break;
			}
			case StepKind::PROJECT: {
				if (!value.View().IsListType()) {
					present = false;
					return JsonValue();
				}
				vector<JsonValue> elements;
				auto list = value.View().AsArray();
				for (size_t i = 0; i < list.GetLength(); i++) {
					elements.push_back(list[i].Materialize());
				}
				return ProjectOver(steps, k + 1, end, elements, present, depth + 1);
			}
			case StepKind::MULTISELECT: {
				// Multiselect keeps nulls (only projections drop them).
				aws_json::Array<JsonValue> items(step.items.size());
				for (idx_t i = 0; i < step.items.size(); i++) {
					bool item_present = false;
					auto item = Eval(*step.items[i], value.View(), item_present, depth + 1);
					items[i] = item_present ? std::move(item) : JsonValue().AsNull();
				}
				value = JsonValue().AsArray(items);
				break;
			}
			case StepKind::FLATTEN:
				break; // handled above
			}
		}
		present = value_present && !value.View().IsNull();
		return present ? std::move(value) : JsonValue();
	}

	JsonValue ProjectOver(const vector<Step> &steps, idx_t begin, idx_t end, vector<JsonValue> &elements, bool &present,
	                      idx_t depth) {
		vector<JsonValue> kept;
		for (auto &element : elements) {
			bool element_present = false;
			auto result = EvalSteps(steps, begin, end, std::move(element), true, element_present, depth + 1);
			if (element_present) {
				kept.push_back(std::move(result));
			}
		}
		aws_json::Array<JsonValue> array(kept.size());
		for (idx_t i = 0; i < kept.size(); i++) {
			array[i] = std::move(kept[i]);
		}
		present = true;
		return JsonValue().AsArray(array);
	}

	const string &expression;
	idx_t pos = 0;
};

} // namespace

string AwsPartitionNameForRegion(const string &region) {
	// The same matching aws.partition uses: explicit region list first, then regionRegex,
	// then the "aws" partition as the fallback (botocore's DEFAULT_PARTITION).
	auto result = AwsPartition(region);
	if (!result.set || !result.value.View().IsObject()) {
		return string();
	}
	auto view = result.value.View();
	if (!view.KeyExists("name") || !view.GetObject("name").IsString()) {
		return string();
	}
	return FromAws(view.GetString("name"));
}

JsonValue AwsEvaluateOperationContextParam(const string &expression, JsonView inputs, bool &present) {
	return JmesPathLite(expression).Evaluate(inputs, present);
}

AwsResolvedEndpoint ResolveAwsEndpointRules(const AwsServiceModel &model, const AwsOperation &operation,
                                            JsonView inputs, const AwsCallOptions &options, const string &region,
                                            const string &endpoint_override) {
	AwsResolvedEndpoint result;
	if (model.endpoint_ruleset_json.empty()) {
		return result; // from_rules stays false: the caller falls back to the template
	}
	auto ruleset = GetParsedRuleset(model);
	auto doc = ruleset->doc.View();

	Scope scope;
	if (doc.KeyExists("parameters")) {
		for (const auto &entry : doc.GetObject("parameters").GetAllObjects()) {
			auto name = FromAws(entry.first);
			auto def = entry.second;
			if (def.KeyExists("builtIn")) {
				SetBuiltin(scope, name, FromAws(def.GetString("builtIn")), options, region, endpoint_override,
				           AwsForcePathStyleForOperation(model, operation));
			}
		}
	}
	// Context values override builtins, in botocore's precedence (regions.py
	// _resolve_param_from_context): staticContextParams, then member contextParams, then
	// operationContextParams - the first that yields a value wins.
	set<string> from_context;
	for (auto &entry : operation.static_context_params) {
		JsonValue value(ToAws(entry.second));
		if (value.WasParseSuccessful()) {
			scope.Set(entry.first, std::move(value));
			from_context.insert(entry.first);
		}
	}
	if (!operation.input_shape.empty()) {
		for (auto &member : model.RequireShape(operation.input_shape).members) {
			if (member.context_param.empty() || from_context.count(member.context_param)) {
				continue;
			}
			auto key = ToAws(member.name);
			if (inputs.KeyExists(key) && !inputs.GetObject(key).IsNull()) {
				scope.Set(member.context_param, inputs.GetObject(key).Materialize());
				from_context.insert(member.context_param);
			}
		}
	}
	for (auto &entry : operation.operation_context_params) {
		if (from_context.count(entry.first)) {
			continue;
		}
		bool present = false;
		auto value = AwsEvaluateOperationContextParam(entry.second, inputs, present);
		if (present) {
			scope.Set(entry.first, std::move(value));
			from_context.insert(entry.first);
		}
	}
	// Defaults for parameters still unset; required ones without a default fail loudly.
	if (doc.KeyExists("parameters")) {
		for (const auto &entry : doc.GetObject("parameters").GetAllObjects()) {
			auto name = FromAws(entry.first);
			auto def = entry.second;
			if (!scope.IsSet(name) && def.KeyExists("default")) {
				scope.Set(name, def.GetObject("default").Materialize());
			}
			if (!scope.IsSet(name) && def.KeyExists("required") && def.GetBool("required")) {
				throw InvalidInputException("endpoint rules: required parameter '%s' of service '%s' is not set", name,
				                            model.service_name);
			}
		}
	}

	if (!EvalRules(doc.GetObject("rules"), scope, result)) {
		throw InvalidInputException("endpoint rules of service '%s' matched no rule", model.service_name);
	}
	return result;
}

AwsResolvedEndpoint ResolveAwsEndpointRulesRaw(const AwsServiceModel &model, const string &params_json) {
	AwsResolvedEndpoint result;
	if (model.endpoint_ruleset_json.empty()) {
		throw InvalidInputException("service '%s' ships no endpoint ruleset", model.service_name);
	}
	auto ruleset = GetParsedRuleset(model);
	auto doc = ruleset->doc.View();

	JsonValue params(ToAws(params_json));
	if (!params.WasParseSuccessful()) {
		throw InvalidInputException("endpoint rules: params must be a JSON object");
	}
	Scope scope;
	for (const auto &entry : params.View().GetAllObjects()) {
		if (!entry.second.IsNull()) {
			scope.Set(FromAws(entry.first), entry.second.Materialize());
		}
	}
	if (doc.KeyExists("parameters")) {
		for (const auto &entry : doc.GetObject("parameters").GetAllObjects()) {
			auto name = FromAws(entry.first);
			auto def = entry.second;
			if (!scope.IsSet(name) && def.KeyExists("default")) {
				scope.Set(name, def.GetObject("default").Materialize());
			}
			if (!scope.IsSet(name) && def.KeyExists("required") && def.GetBool("required")) {
				throw InvalidInputException("endpoint rules: required parameter '%s' of service '%s' is not set", name,
				                            model.service_name);
			}
		}
	}
	if (!EvalRules(doc.GetObject("rules"), scope, result)) {
		throw InvalidInputException("endpoint rules of service '%s' matched no rule", model.service_name);
	}
	return result;
}

} // namespace duckdb
