//===--------------------------------------------------------------------===//
// botocore-parity customizations (botocore handlers.py BUILTIN_HANDLERS).
//
// botocore keeps a layer of behavior OUTSIDE the service models; a client built
// from the model alone either sends requests the service refuses (glacier
// version header, SSE-C key encoding) or returns wire encodings the SDKs never
// show their users (URL-encoded IAM policies, base64 console output). The rules
// are DATA: the customization overlay scripts/aws_customizations.json, baked
// next to the service models (aws_baked_customizations.cpp, validated against
// them at generation time, provenance in aws_sdk_models_version()). This file
// parses the overlay once and implements one small interpreter per rule `kind`;
// a kind this build does not know GATES every operation its rule matches
// (a `customization:<kind>` token through the trait gate), so new overlay rules
// are safe to ship before their interpreter exists.
// docs/aws_sdk_call_customizations.md audits all botocore entries against the
// overlay (the deliberately skipped ones live in its `skipped` array);
// test/sql/aws_sdk_customizations.test pins the rule table verbatim.
//===--------------------------------------------------------------------===//

#include "aws_sdk_customizations.hpp"

#include "aws_sdk_call_functions.hpp"
#include "aws_sdk_eventstream.hpp"
#include "aws_sdk_wire.hpp"
#include "aws_uri.hpp"
#include "aws_xml.hpp"
#include "duckdb.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/blob.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/function/table_function_input.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "aws_sdk_models_seams.hpp"

#include "aws_checksums.hpp"

#include <cstdlib>
#include <cstring>
#include <functional>

namespace duckdb {

using aws_json::JsonValue;
using aws_json::JsonView;

namespace {

string FromAws(const std::string &s) {
	return {s.data(), s.size()};
}

std::string ToAws(const string &s) {
	return {s.data(), s.size()};
}

bool HasHeader(const UnsignedRequest &request, const string &name) {
	for (auto &header : request.headers) {
		if (StringUtil::CIEquals(header.first, name)) {
			return true;
		}
	}
	return false;
}

//===--------------------------------------------------------------------===//
// Percent encoding/decoding, matching botocore's helpers bit for bit
//===--------------------------------------------------------------------===//

bool IsAlwaysSafe(char c) {
	// python urllib quote()'s always-safe set: ALPHA / DIGIT / "_.-~"
	return StringUtil::CharacterIsAlphaNumeric(c) || c == '_' || c == '.' || c == '-' || c == '~';
}

//! botocore utils.percent_encode: UTF-8 bytes, uppercase hex, `safe` chars kept.
string PercentEncode(const string &text, const string &safe) {
	static const char *HEX = "0123456789ABCDEF";
	string result;
	result.reserve(text.size());
	for (char c : text) {
		if (IsAlwaysSafe(c) || safe.find(c) != string::npos) {
			result += c;
		} else {
			auto byte = static_cast<unsigned char>(c);
			result += '%';
			result += HEX[byte >> 4];
			result += HEX[byte & 0xF];
		}
	}
	return result;
}

//! python urllib unquote: %XX sequences decode, malformed escapes pass through untouched.
//! `plus_as_space` is unquote_plus - what botocore's unquote_str does for S3 listings
//! (form encoding, where S3 writes a space as '+'); the IAM policy decode uses plain
//! unquote, where '+' is a literal plus.
string PercentDecode(const string &text, bool plus_as_space = false) {
	auto hex_value = [](char c) -> int {
		if (c >= '0' && c <= '9') {
			return c - '0';
		}
		if (c >= 'a' && c <= 'f') {
			return c - 'a' + 10;
		}
		if (c >= 'A' && c <= 'F') {
			return c - 'A' + 10;
		}
		return -1;
	};
	string result;
	result.reserve(text.size());
	for (idx_t i = 0; i < text.size(); i++) {
		if (plus_as_space && text[i] == '+') {
			result += ' ';
			continue;
		}
		if (text[i] == '%' && i + 2 < text.size()) {
			auto high = hex_value(text[i + 1]);
			auto low = hex_value(text[i + 2]);
			if (high >= 0 && low >= 0) {
				result += static_cast<char>((high << 4) | low);
				i += 2;
				continue;
			}
		}
		result += text[i];
	}
	return result;
}

//! python bytes.decode('utf-8', 'replace'): each maximal invalid subpart becomes ONE
//! U+FFFD - a truncated-but-well-started sequence is one replacement, every stray or
//! invalid byte its own (Unicode "maximal subpart" recommendation, what CPython does).
string ReplaceInvalidUtf8(const string &text) {
	static const char *REPLACEMENT = "\xEF\xBF\xBD"; // U+FFFD
	string result;
	result.reserve(text.size());
	idx_t i = 0;
	auto byte_at = [&](idx_t pos) {
		return static_cast<unsigned char>(text[pos]);
	};
	while (i < text.size()) {
		auto lead = byte_at(i);
		if (lead < 0x80) {
			result += text[i++];
			continue;
		}
		idx_t length;
		unsigned char second_min = 0x80, second_max = 0xBF;
		if (lead >= 0xC2 && lead <= 0xDF) {
			length = 2;
		} else if (lead >= 0xE0 && lead <= 0xEF) {
			length = 3;
			if (lead == 0xE0) {
				second_min = 0xA0; // overlong
			} else if (lead == 0xED) {
				second_max = 0x9F; // surrogates
			}
		} else if (lead >= 0xF0 && lead <= 0xF4) {
			length = 4;
			if (lead == 0xF0) {
				second_min = 0x90; // overlong
			} else if (lead == 0xF4) {
				second_max = 0x8F; // beyond U+10FFFF
			}
		} else {
			// 0x80-0xC1 stray continuation / overlong lead, 0xF5-0xFF invalid
			result += REPLACEMENT;
			i++;
			continue;
		}
		// Count the valid continuation bytes actually present; the replacement then
		// consumes the lead plus those - the maximal subpart - never a byte beyond.
		idx_t valid = 0;
		for (idx_t k = 1; k < length && i + k < text.size(); k++) {
			auto cont = byte_at(i + k);
			auto min = k == 1 ? second_min : static_cast<unsigned char>(0x80);
			auto max = k == 1 ? second_max : static_cast<unsigned char>(0xBF);
			if (cont < min || cont > max) {
				break;
			}
			valid++;
		}
		if (valid == length - 1) {
			result.append(text, i, length);
			i += length;
		} else {
			result += REPLACEMENT;
			i += 1 + valid;
		}
	}
	return result;
}

//===--------------------------------------------------------------------===//
// The overlay: parsing the baked JSON into rule structs
//===--------------------------------------------------------------------===//

//! kind -> the phase its interpreter runs in. Membership here IS "implemented": a kind
//! outside this map gates every operation its rule matches. Grow it only together with
//! the interpreter for the kind.
const map<string, string> &KindPhases() {
	static const map<string, string> KIND_PHASES = {
	    // request side, canonical input tree (before the trait gate and serialization)
	    {"encode_base64", "input"},
	    {"default_input", "input"},
	    {"strip_prefix", "input"},
	    {"sse_md5", "input"},
	    {"quote_copy_source", "input"},
	    {"validate", "input"},
	    {"set_encoding_type_url", "input"},
	    // request side, serialized request
	    {"header", "request"},
	    {"checksum_tree_hash", "request"},
	    {"get_to_post", "request"},
	    {"xml_escape_payload", "request"},
	    {"recursion_detection_header", "request"},
	    {"switch_host", "request"},
	    // endpoint resolution
	    {"force_path_style", "endpoint"},
	    // response side
	    {"decode_url_json", "response"},
	    {"decode_json", "response"},
	    {"decode_base64", "response"},
	    {"decode_url_listing", "response"},
	    {"payload_root_scalar", "response"},
	    {"lenient_timestamp_header", "response"},
	    {"handle_200_error", "response"},
	    // error parsing
	    {"oauth2_error_fields", "error"},
	};
	return KIND_PHASES;
}

vector<string> ParseStringArray(JsonView node) {
	vector<string> result;
	auto array = node.AsArray();
	for (size_t i = 0; i < array.GetLength(); i++) {
		result.push_back(FromAws(array[i].AsString()));
	}
	return result;
}

AwsCustomizationRule ParseRule(JsonView node, const string &fallback_phase) {
	AwsCustomizationRule rule;
	auto get = [&](const char *key) {
		return node.KeyExists(key) && node.GetObject(key).IsString() ? FromAws(node.GetString(key)) : string();
	};
	rule.kind = get("kind");
	rule.handler = get("handler");
	if (node.KeyExists("scope")) {
		auto scope = node.GetObject("scope");
		if (scope.IsListType()) {
			rule.operations = ParseStringArray(scope);
		} else if (FromAws(scope.AsString()) != "*") {
			rule.operations.push_back(FromAws(scope.AsString()));
		}
	}
	rule.member = get("member");
	rule.value = get("value");
	rule.name = get("name");
	rule.header = get("header");
	rule.check = get("check");
	rule.content_type = get("content_type");
	rule.member_prefix = get("member_prefix");
	rule.shape = get("shape");
	rule.location_name = get("location_name");
	rule.empty_maps_to = get("empty_maps_to");
	if (node.KeyExists("member_shapes")) {
		rule.member_shapes = ParseStringArray(node.GetObject("member_shapes"));
	}
	if (node.KeyExists("top_level")) {
		rule.top_level = ParseStringArray(node.GetObject("top_level"));
	}
	if (node.KeyExists("lists")) {
		for (const auto &entry : node.GetObject("lists").GetAllObjects()) {
			rule.lists.emplace_back(FromAws(entry.first), FromAws(entry.second.AsString()));
		}
	}
	auto phase = KindPhases().find(rule.kind);
	rule.implemented = phase != KindPhases().end();
	rule.phase = rule.implemented ? phase->second : fallback_phase;
	return rule;
}

AwsCustomizationOverlay ParseOverlayText(const string &json_text) {
	JsonValue doc((ToAws(json_text)));
	if (!doc.WasParseSuccessful()) {
		throw InternalException("the baked AWS customization overlay does not parse as JSON: %s",
		                        FromAws(doc.GetErrorMessage()));
	}
	AwsCustomizationOverlay overlay;
	auto view = doc.View();
	if (view.KeyExists("global")) {
		auto global = view.GetObject("global");
		if (global.KeyExists("protocol_priority")) {
			overlay.protocol_priority = ParseStringArray(global.GetObject("protocol_priority"));
		}
		if (global.KeyExists("builtin_defaults")) {
			overlay.builtin_defaults = global.GetObject("builtin_defaults").Materialize();
		}
		if (global.KeyExists("default_regions")) {
			overlay.default_regions = ParseStringArray(global.GetObject("default_regions"));
		}
		if (global.KeyExists("service_aliases")) {
			for (const auto &entry : global.GetObject("service_aliases").GetAllObjects()) {
				overlay.service_aliases[FromAws(entry.first)] = FromAws(entry.second.AsString());
			}
		}
	}
	if (view.KeyExists("signing") && view.GetObject("signing").KeyExists("single_encode_signature_versions")) {
		for (auto &version :
		     ParseStringArray(view.GetObject("signing").GetObject("single_encode_signature_versions"))) {
			overlay.single_encode_signature_versions.insert(version);
		}
	}
	if (view.KeyExists("model_patches")) {
		for (const auto &service : view.GetObject("model_patches").GetAllObjects()) {
			vector<AwsCustomizationModelPatch> patches;
			auto array = service.second.AsArray();
			for (size_t i = 0; i < array.GetLength(); i++) {
				auto node = array[i];
				AwsCustomizationModelPatch patch;
				auto get = [&](const char *key) {
					return node.KeyExists(key) ? FromAws(node.GetString(key)) : string();
				};
				patch.kind = get("kind");
				patch.label = get("label");
				patch.prefix = get("prefix");
				patch.shape = get("shape");
				patch.member = get("member");
				patch.when = get("when");
				patch.handler = get("handler");
				patches.push_back(std::move(patch));
			}
			overlay.model_patches[FromAws(service.first)] = std::move(patches);
		}
	}
	if (view.KeyExists("services")) {
		for (const auto &service : view.GetObject("services").GetAllObjects()) {
			AwsServiceCustomizations rules;
			auto sections = service.second;
			for (auto section : {"request", "response", "error"}) {
				if (!sections.KeyExists(section)) {
					continue;
				}
				auto &target = strcmp(section, "request") == 0    ? rules.request
				               : strcmp(section, "response") == 0 ? rules.response
				                                                  : rules.error;
				auto array = sections.GetObject(section).AsArray();
				for (size_t i = 0; i < array.GetLength(); i++) {
					target.push_back(ParseRule(array[i], section));
				}
			}
			if (sections.KeyExists("behavior") && sections.GetObject("behavior").KeyExists("region_redirect")) {
				auto redirect = sections.GetObject("behavior").GetObject("region_redirect");
				rules.has_region_redirect = true;
				rules.redirect_status = redirect.GetInteger("status");
				rules.redirect_region_header = FromAws(redirect.GetString("region_header"));
				rules.redirect_handler = redirect.KeyExists("handler") ? FromAws(redirect.GetString("handler")) : "";
			}
			overlay.services[FromAws(service.first)] = std::move(rules);
		}
	}
	return overlay;
}

bool RuleMatches(const AwsCustomizationRule &rule, const string &op_name) {
	if (rule.operations.empty()) {
		return true;
	}
	for (auto &op : rule.operations) {
		if (op == op_name) {
			return true;
		}
	}
	return false;
}

//! The rule sections that apply to a service: the "*" catch-all first, then the
//! service's own - so a service's rules run after the cross-service ones, in file order.
vector<const AwsServiceCustomizations *> SectionsFor(const AwsCustomizationOverlay &overlay,
                                                     const string &service_name) {
	vector<const AwsServiceCustomizations *> result;
	auto catch_all = overlay.services.find("*");
	if (catch_all != overlay.services.end()) {
		result.push_back(&catch_all->second);
	}
	auto own = overlay.services.find(service_name);
	if (own != overlay.services.end()) {
		result.push_back(&own->second);
	}
	return result;
}

vector<string> GateTokensFor(const AwsCustomizationOverlay &overlay, const string &service_name,
                             const string &op_name) {
	vector<string> tokens;
	for (auto *section : SectionsFor(overlay, service_name)) {
		for (auto *rules : {&section->request, &section->response, &section->error}) {
			for (auto &rule : *rules) {
				if (!rule.implemented && RuleMatches(rule, op_name)) {
					tokens.push_back("customization:" + rule.kind);
				}
			}
		}
	}
	return tokens;
}

//===--------------------------------------------------------------------===//
// Input-phase rule interpreters (canonical input tree)
//===--------------------------------------------------------------------===//

//! encode_base64 {member}: a text member goes on the wire base64-encoded
//! (base64_encode_user_data - ec2 RunInstances / autoscaling CreateLaunchConfiguration).
void ApplyEncodeBase64(const AwsCustomizationRule &rule, JsonValue &inputs) {
	auto key = ToAws(rule.member);
	auto view = inputs.View();
	if (view.KeyExists(key) && view.GetObject(key).IsString()) {
		auto text = FromAws(view.GetObject(key).AsString());
		inputs.WithString(key, ToAws(Blob::ToBase64(string_t(text))));
	}
}

//! default_input {member, value}: an absent member defaults to a fixed value
//! (inject_account_id - glacier requires accountId; '-' means "the credentials' account").
void ApplyDefaultInput(const AwsCustomizationRule &rule, const AwsServiceModel &model, const AwsOperation &operation,
                       JsonValue &inputs) {
	if (operation.input_shape.empty()) {
		return;
	}
	bool has_member = false;
	for (auto &member : model.RequireShape(operation.input_shape).members) {
		has_member = has_member || member.name == rule.member;
	}
	auto key = ToAws(rule.member);
	auto view = inputs.View();
	if (has_member && (!view.KeyExists(key) || view.GetObject(key).IsNull())) {
		inputs.WithString(key, ToAws(rule.value));
	}
}

//! strip_prefix {member_shapes}: members targeting those shapes keep only the part after
//! the last '/' (fix_route53_ids: route53 returns '/hostedzone/Z123' but accepts 'Z123',
//! so one operation's output feeds the next one's input). Keyed by the member's TARGET
//! SHAPE name, like botocore.
void ApplyStripPrefix(const AwsCustomizationRule &rule, const AwsServiceModel &model, const AwsOperation &operation,
                      JsonValue &inputs) {
	if (operation.input_shape.empty()) {
		return;
	}
	for (auto &member : model.RequireShape(operation.input_shape).members) {
		bool targeted = false;
		for (auto &shape_name : rule.member_shapes) {
			targeted = targeted || member.shape == shape_name;
		}
		if (!targeted) {
			continue;
		}
		auto key = ToAws(member.name);
		auto view = inputs.View();
		if (view.KeyExists(key) && view.GetObject(key).IsString()) {
			auto value = FromAws(view.GetObject(key).AsString());
			auto slash = value.find_last_of('/');
			if (slash != string::npos) {
				inputs.WithString(key, ToAws(value.substr(slash + 1)));
			}
		}
	}
}

//! sse_md5 {member_prefix}: the S3 SSE-C key goes on the wire base64-encoded with a
//! base64 MD5 alongside. Fires only when the caller did not supply the MD5 member - a
//! caller who passes both is taken at their word (their key is already base64), exactly
//! like botocore (sse_md5 / copy_source_sse_md5).
void ApplySseMd5(const AwsCustomizationRule &rule, JsonValue &inputs) {
	auto key_member = rule.member_prefix + "Key";
	auto md5_member = rule.member_prefix + "KeyMD5";
	auto view = inputs.View();
	if (!view.KeyExists(ToAws(key_member)) || !view.GetObject(ToAws(key_member)).IsString() ||
	    view.KeyExists(ToAws(md5_member))) {
		return;
	}
	auto key_bytes = FromAws(view.GetObject(ToAws(key_member)).AsString());
	auto digest = aws_checksums::Md5(key_bytes);
	inputs.WithString(ToAws(key_member), ToAws(Blob::ToBase64(string_t(key_bytes))));
	inputs.WithString(ToAws(md5_member),
	                  ToAws(Blob::ToBase64(string_t(digest.data(), NumericCast<uint32_t>(digest.size())))));
}

//! botocore's VERSION_ID_SUFFIX ('\?versionId=[^\s]+$') with re.search: the split point
//! is the LEFTMOST '?versionId=' whose whole tail is non-empty and whitespace-free -
//! not the rightmost. Returns the suffix start, or npos. (python \s also matches unicode
//! whitespace; the ASCII set is a documented, negligible divergence.)
idx_t CopySourceVersionIdSplit(const string &value) {
	static const char *MARKER = "?versionId=";
	static const char *WHITESPACE = " \t\r\n\f\v";
	for (auto marker = value.find(MARKER); marker != string::npos; marker = value.find(MARKER, marker + 1)) {
		if (marker + strlen(MARKER) < value.size() && value.find_first_of(WHITESPACE, marker) == string::npos) {
			return marker;
		}
	}
	return string::npos;
}

//! quote_copy_source {member}: the x-amz-copy-source header value must be URL-encoded
//! with '/' kept; a trailing '?versionId=...' stays verbatim (handle_copy_source_param;
//! botocore's SAFE_CHARS '-._~' + '/').
void ApplyQuoteCopySource(const AwsCustomizationRule &rule, JsonValue &inputs) {
	auto key = ToAws(rule.member);
	auto view = inputs.View();
	if (!view.KeyExists(key) || !view.GetObject(key).IsString()) {
		return;
	}
	auto value = FromAws(view.GetObject(key).AsString());
	string version_suffix;
	auto marker = CopySourceVersionIdSplit(value);
	if (marker != string::npos) {
		version_suffix = value.substr(marker);
		value = value.substr(0, marker);
	}
	inputs.WithString(key, ToAws(PercentEncode(value, "/") + version_suffix));
}

//! botocore's VALID_BUCKET: ^[a-zA-Z0-9.\-_]{1,255}$
bool ValidBucketName(const string &bucket) {
	if (bucket.empty() || bucket.size() > 255) {
		return false;
	}
	for (char c : bucket) {
		if (!StringUtil::CharacterIsAlphaNumeric(c) && c != '.' && c != '-' && c != '_') {
			return false;
		}
	}
	return true;
}

bool AllOf(const string &text, bool (*pred)(char)) {
	for (char c : text) {
		if (!pred(c)) {
			return false;
		}
	}
	return !text.empty();
}

//! botocore's VALID_S3_ARN: an access-point ARN
//! (arn:aws*:s3|s3-object-lambda:region?:12digits:accesspoint[/:]name) or an outposts ARN
//! (arn:aws*:s3-outposts:region:12digits:outpost[/:]id[/:]accesspoint[/:]name).
bool ValidS3Arn(const string &bucket) {
	auto parts = StringUtil::Split(bucket, ':');
	if (parts.size() < 6 || parts[0] != "arn" || !StringUtil::StartsWith(parts[1], "aws")) {
		return false;
	}
	auto is_region_char = [](char c) {
		return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
	};
	auto is_digit = [](char c) {
		return c >= '0' && c <= '9';
	};
	auto is_name_char = [](char c) {
		return StringUtil::CharacterIsAlphaNumeric(c) || c == '-' || c == '.';
	};
	auto is_id_char = [](char c) {
		return StringUtil::CharacterIsAlphaNumeric(c) || c == '-';
	};
	// The region may be empty for access points; the account must be 12 digits.
	for (char c : parts[3]) {
		if (!is_region_char(c)) {
			return false;
		}
	}
	if (parts[4].size() != 12 || !AllOf(parts[4], is_digit)) {
		return false;
	}
	// The resource part: ':' splits put 'accesspoint:name' into extra parts; rejoin.
	string resource = parts[5];
	for (idx_t i = 6; i < parts.size(); i++) {
		resource += ":" + parts[i];
	}
	auto resource_parts = StringUtil::Split(StringUtil::Replace(resource, ":", "/"), '/');
	if (parts[2] == "s3" || parts[2] == "s3-object-lambda") {
		return resource_parts.size() == 2 && resource_parts[0] == "accesspoint" && resource_parts[1].size() <= 63 &&
		       AllOf(resource_parts[1], is_name_char);
	}
	if (parts[2] == "s3-outposts" && !parts[3].empty()) {
		return resource_parts.size() == 4 && resource_parts[0] == "outpost" && resource_parts[1].size() <= 63 &&
		       AllOf(resource_parts[1], is_id_char) && resource_parts[2] == "accesspoint" &&
		       resource_parts[3].size() <= 63 && AllOf(resource_parts[3], is_id_char);
	}
	return false;
}

//! validate {member, check}: refuse bad values up front with botocore's
//! ParamValidationError semantics (validate_bucket_name / validate_ascii_metadata).
void ApplyValidate(const AwsCustomizationRule &rule, JsonView inputs) {
	auto key = ToAws(rule.member);
	if (rule.check == "bucket_name") {
		if (!inputs.KeyExists(key) || !inputs.GetObject(key).IsString()) {
			return;
		}
		auto bucket = FromAws(inputs.GetObject(key).AsString());
		if (!ValidBucketName(bucket) && !ValidS3Arn(bucket)) {
			throw InvalidInputException("Invalid bucket name \"%s\": bucket names may only contain letters, digits, "
			                            "'.', '-' and '_' (1-255 chars), or be an S3 access-point/outposts ARN",
			                            bucket);
		}
		return;
	}
	if (rule.check == "ascii_metadata") {
		// S3 user metadata rides HTTP headers; non-ASCII would be mangled, so refuse it up
		// front with a message that names the key, like botocore.
		if (!inputs.KeyExists(key) || !inputs.GetObject(key).IsObject()) {
			return;
		}
		for (const auto &entry : inputs.GetObject(key).GetAllObjects()) {
			auto meta_key = FromAws(entry.first);
			auto value = entry.second.IsString() ? FromAws(entry.second.AsString()) : string();
			for (char c : meta_key + value) {
				if (static_cast<unsigned char>(c) >= 0x80) {
					throw InvalidInputException(
					    "Non ascii characters found in S3 metadata for key \"%s\", value: \"%s\". "
					    "S3 metadata can only contain ASCII characters",
					    meta_key, value);
				}
			}
		}
		return;
	}
	throw NotImplementedException("customization validate check '%s' is not implemented", rule.check);
}

//! set_encoding_type_url {member}: S3 listing keys are arbitrary bytes XML 1.0 cannot
//! always carry; EncodingType=url makes S3 percent-encode them. Set only when the caller
//! did not choose - and remember that, because the response decode must not fire for a
//! caller-chosen encoding (set_list_objects_encoding_type_url).
void ApplySetEncodingTypeUrl(const AwsCustomizationRule &rule, JsonValue &inputs, AwsAppliedCustomizations *applied) {
	if (inputs.View().KeyExists(ToAws(rule.member))) {
		return;
	}
	inputs.WithString(ToAws(rule.member), "url");
	if (applied) {
		applied->s3_listing_encoding_auto = true;
	}
}

//===--------------------------------------------------------------------===//
// Request-phase rule interpreters (serialized unsigned request)
//===--------------------------------------------------------------------===//

//! recursion_detection_header: inside Lambda, botocore propagates the trace id so
//! recursive invocation loops can be detected; quote() with botocore's safe set.
//! Triggers on the env vars' PRESENCE, like python's `in os.environ`.
void ApplyRecursionDetectionHeader(UnsignedRequest &request) {
	auto lambda_name = getenv("AWS_LAMBDA_FUNCTION_NAME"); // NOLINT(concurrency-mt-unsafe)
	auto trace_id = getenv("_X_AMZN_TRACE_ID");            // NOLINT(concurrency-mt-unsafe)
	if (!lambda_name || !trace_id || HasHeader(request, "x-amzn-trace-id")) {
		return;
	}
	request.headers.emplace_back("X-Amzn-Trace-Id", PercentEncode(trace_id, "-=;:+&[]{}\"',"));
}

//! header {name, value}: a fixed header per service/operation. The value may carry the
//! {apiVersion} template (add_glacier_version's x-amz-glacier-version).
void ApplyHeader(const AwsCustomizationRule &rule, const AwsServiceModel &model, UnsignedRequest &request) {
	if (HasHeader(request, rule.name)) {
		return;
	}
	auto value = StringUtil::Replace(rule.value, "{apiVersion}", model.api_version);
	request.headers.emplace_back(rule.name, value);
}

//! checksum_tree_hash {header}: glacier's SHA256 tree hash of the body
//! (add_glacier_checksums; its companion x-amz-content-sha256 - the linear hash - is
//! what the signer computes as the payload hash anyway). The hash algorithm stays code
//! (AwsGlacierTreeHashHex); the header name is the data.
void ApplyChecksumTreeHash(const AwsCustomizationRule &rule, UnsignedRequest &request) {
	if (!HasHeader(request, rule.header)) {
		request.headers.emplace_back(rule.header, AwsGlacierTreeHashHex(request.body));
	}
}

//! get_to_post {content_type}: search strings can exceed URL length limits - the query
//! moves into a form-encoded POST (change_get_to_post, cloudsearchdomain Search).
void ApplyGetToPost(const AwsCustomizationRule &rule, UnsignedRequest &request) {
	if (request.method != "GET" || request.query.empty()) {
		return;
	}
	string body;
	for (auto &param : request.query) {
		if (!body.empty()) {
			body += "&";
		}
		body += param.first + "=" + AwsUri::StrictEncode(param.second);
	}
	request.query.clear();
	request.method = "POST";
	request.body = std::move(body);
	request.has_body = true;
	request.headers.emplace_back("content-type", rule.content_type);
}

//! xml_escape_payload: raw \r / \n inside XML text would be line-normalized by the
//! service's parser, corrupting customer keys; the escaped references survive.
//! Whole-document rewrite, byte for byte what botocore sends (its XML writer never
//! emits raw CR/LF itself).
void ApplyEscapeXmlPayload(UnsignedRequest &request) {
	if (!request.has_body) {
		return;
	}
	request.body = StringUtil::Replace(request.body, "\r", "&#xD;");
	request.body = StringUtil::Replace(request.body, "\n", "&#xA;");
}

//===--------------------------------------------------------------------===//
// Response-phase rule interpreters (parsed canonical output tree)
//===--------------------------------------------------------------------===//

//! decode_url_json {shape}: every output member targeting the shape is URL-decoded and
//! JSON-parsed into the canonical tree (json_decode_policies: IAM returns
//! urlencode(json.dumps(policy))). The typed VARCHAR column renders it back as compact
//! JSON text (::JSON gives the structure) and VARIANT output carries the parsed document.
//! A value that does not parse stays untouched. Mirrors _decode_policy_types: structure
//! members and list elements, keyed by the member's TARGET SHAPE name.
JsonValue DecodeUrlJsonNodes(const AwsCustomizationRule &rule, const AwsServiceModel &model, const string &shape_name,
                             JsonView node) {
	auto &shape = model.RequireShape(shape_name);
	if (shape.type == AwsShapeType::STRUCTURE && node.IsObject()) {
		JsonValue result = node.Materialize();
		for (auto &member : shape.members) {
			auto key = ToAws(member.name);
			if (!node.KeyExists(key)) {
				continue;
			}
			auto child = node.GetObject(key);
			auto &member_shape = model.RequireShape(member.shape);
			if (member.shape == rule.shape && member_shape.type == AwsShapeType::STRING && child.IsString()) {
				JsonValue parsed(ToAws(PercentDecode(FromAws(child.AsString()))));
				if (parsed.WasParseSuccessful()) {
					result.WithObject(key, std::move(parsed));
				}
			} else if (member_shape.type == AwsShapeType::STRUCTURE || member_shape.type == AwsShapeType::LIST) {
				result.WithObject(key, DecodeUrlJsonNodes(rule, model, member.shape, child));
			}
		}
		return result;
	}
	if (shape.type == AwsShapeType::LIST && node.IsListType()) {
		auto array = node.AsArray();
		aws_json::Array<JsonValue> out(array.GetLength());
		for (size_t i = 0; i < array.GetLength(); i++) {
			out[i] = DecodeUrlJsonNodes(rule, model, shape.list_member_shape, array[i]);
		}
		JsonValue result;
		result.AsArray(out);
		return result;
	}
	return node.Materialize();
}

//! decode_json {member}: the member is JSON-parsed into the canonical tree
//! (json_decode_template_body: cloudformation GetTemplate's TemplateBody; a YAML
//! template does not parse and stays the raw string).
void ApplyDecodeJson(const AwsCustomizationRule &rule, JsonValue &body) {
	auto key = ToAws(rule.member);
	auto view = body.View();
	if (!view.KeyExists(key) || !view.GetObject(key).IsString()) {
		return;
	}
	JsonValue parsed(view.GetObject(key).AsString());
	if (parsed.WasParseSuccessful()) {
		body.WithObject(key, std::move(parsed));
	}
}

//! decode_base64 {member}: the member is base64 of text (decode_console_output - ec2
//! GetConsoleOutput). Like python's b64decode, characters outside the base64 alphabet
//! (newline-wrapped console blobs!) are discarded before decoding; like
//! .decode('utf-8', 'replace'), invalid UTF-8 becomes U+FFFD per maximal subpart.
//! A value that still is not valid base64 stays untouched.
void ApplyDecodeBase64(const AwsCustomizationRule &rule, JsonValue &body) {
	auto key = ToAws(rule.member);
	auto view = body.View();
	if (!view.KeyExists(key) || !view.GetObject(key).IsString()) {
		return;
	}
	auto raw = FromAws(view.GetObject(key).AsString());
	string filtered;
	filtered.reserve(raw.size());
	for (char c : raw) {
		if (StringUtil::CharacterIsAlphaNumeric(c) || c == '+' || c == '/' || c == '=') {
			filtered += c;
		}
	}
	string decoded;
	try {
		decoded = Blob::FromBase64(string_t(filtered));
	} catch (std::exception &) {
		return;
	}
	body.WithString(key, ToAws(ReplaceInvalidUtf8(decoded)));
}

void DecodeTopLevelKey(JsonValue &body, const string &key) {
	auto view = body.View();
	auto aws_key = ToAws(key);
	if (view.KeyExists(aws_key) && view.GetObject(aws_key).IsString()) {
		body.WithString(aws_key,
		                ToAws(PercentDecode(FromAws(view.GetObject(aws_key).AsString()), /*plus_as_space=*/true)));
	}
}

void DecodeNestedKeys(JsonValue &body, const string &list_key, const string &child_key) {
	auto view = body.View();
	auto aws_list_key = ToAws(list_key);
	if (!view.KeyExists(aws_list_key) || !view.GetObject(aws_list_key).IsListType()) {
		return;
	}
	auto aws_child_key = ToAws(child_key);
	auto array = view.GetObject(aws_list_key).AsArray();
	aws_json::Array<JsonValue> out(array.GetLength());
	for (size_t i = 0; i < array.GetLength(); i++) {
		JsonValue item = array[i].Materialize();
		auto item_view = item.View();
		if (item_view.KeyExists(aws_child_key) && item_view.GetObject(aws_child_key).IsString()) {
			item.WithString(aws_child_key, ToAws(PercentDecode(FromAws(item_view.GetObject(aws_child_key).AsString()),
			                                                   /*plus_as_space=*/true)));
		}
		out[i] = std::move(item);
	}
	body.WithArray(aws_list_key, std::move(out));
}

//! decode_url_listing {top_level, lists}: decode the members S3 documents as encoded for
//! each listing shape - with botocore's unquote_plus ('+' is a space: the url encoding
//! S3 applies is the form encoding, which writes spaces as '+'). Only runs when the
//! response confirms EncodingType=url (it echoes the parameter back); which members per
//! operation is the rule's data (decode_list_object / _v2 / _versions).
void ApplyDecodeUrlListing(const AwsCustomizationRule &rule, JsonValue &body) {
	auto view = body.View();
	if (!view.KeyExists("EncodingType") || !view.GetObject("EncodingType").IsString() ||
	    FromAws(view.GetObject("EncodingType").AsString()) != "url") {
		return;
	}
	for (auto &key : rule.top_level) {
		DecodeTopLevelKey(body, key);
	}
	for (auto &entry : rule.lists) {
		DecodeNestedKeys(body, entry.first, entry.second);
	}
}

} // namespace

//===--------------------------------------------------------------------===//
// Public entry points
//===--------------------------------------------------------------------===//

const AwsCustomizationOverlay &AwsCustomizations() {
	static const AwsCustomizationOverlay overlay = [] {
		auto parsed = ParseOverlayText(InflateBakedAwsBlob(BAKED_AWS_CUSTOMIZATIONS));
		parsed.source = BAKED_AWS_CUSTOMIZATIONS_SOURCE;
		return parsed;
	}();
	return overlay;
}

vector<string> AwsCustomizationGateTokens(const AwsServiceModel &model, const AwsOperation &operation) {
	return GateTokensFor(AwsCustomizations(), model.service_name, operation.name);
}

void ApplyAwsInputCustomizations(const AwsServiceModel &model, const AwsOperation &operation, JsonValue &inputs,
                                 AwsAppliedCustomizations *applied) {
	for (auto *section : SectionsFor(AwsCustomizations(), model.service_name)) {
		for (auto &rule : section->request) {
			if (rule.phase != "input" || !RuleMatches(rule, operation.name)) {
				continue;
			}
			if (rule.kind == "encode_base64") {
				ApplyEncodeBase64(rule, inputs);
			} else if (rule.kind == "default_input") {
				ApplyDefaultInput(rule, model, operation, inputs);
			} else if (rule.kind == "strip_prefix") {
				ApplyStripPrefix(rule, model, operation, inputs);
			} else if (rule.kind == "sse_md5") {
				ApplySseMd5(rule, inputs);
			} else if (rule.kind == "quote_copy_source") {
				ApplyQuoteCopySource(rule, inputs);
			} else if (rule.kind == "validate") {
				ApplyValidate(rule, inputs.View());
			} else if (rule.kind == "set_encoding_type_url") {
				ApplySetEncodingTypeUrl(rule, inputs, applied);
			}
			// Unknown kinds never reach here: the trait gate refused the operation.
		}
	}
}

void ApplyAwsRequestCustomizations(const AwsServiceModel &model, const AwsOperation &operation,
                                   UnsignedRequest &request) {
	for (auto *section : SectionsFor(AwsCustomizations(), model.service_name)) {
		for (auto &rule : section->request) {
			if (rule.phase != "request" || !RuleMatches(rule, operation.name)) {
				continue;
			}
			if (rule.kind == "recursion_detection_header") {
				ApplyRecursionDetectionHeader(request);
			} else if (rule.kind == "header") {
				ApplyHeader(rule, model, request);
			} else if (rule.kind == "checksum_tree_hash") {
				ApplyChecksumTreeHash(rule, request);
			} else if (rule.kind == "get_to_post") {
				ApplyGetToPost(rule, request);
			} else if (rule.kind == "xml_escape_payload") {
				ApplyEscapeXmlPayload(request);
			}
			// switch_host applies at URL assembly - see AwsHostSwitchOverride.
		}
	}
}

void ApplyAwsResponseCustomizations(const AwsServiceModel &model, const AwsOperation &operation, JsonValue &body,
                                    bool s3_listing_encoding_auto) {
	for (auto *section : SectionsFor(AwsCustomizations(), model.service_name)) {
		for (auto &rule : section->response) {
			if (!RuleMatches(rule, operation.name)) {
				continue;
			}
			if (rule.kind == "decode_url_json") {
				if (!operation.output_shape.empty()) {
					body = DecodeUrlJsonNodes(rule, model, operation.output_shape, body.View());
				}
			} else if (rule.kind == "decode_json") {
				ApplyDecodeJson(rule, body);
			} else if (rule.kind == "decode_base64") {
				ApplyDecodeBase64(rule, body);
			} else if (rule.kind == "decode_url_listing") {
				if (s3_listing_encoding_auto) {
					ApplyDecodeUrlListing(rule, body);
				}
			}
			// payload_root_scalar / lenient_timestamp_header / handle_200_error hook at
			// their own call sites (AwsPayloadRootScalarEmptyMapsTo and friends below).
		}
	}
}

void ApplyAwsModelPatches(AwsServiceModel &model) {
	auto &overlay = AwsCustomizations();
	auto it = overlay.model_patches.find(model.service_name);
	if (it == overlay.model_patches.end()) {
		return;
	}
	for (auto &patch : it->second) {
		if (patch.when == "ruleset_present") {
			if (model.endpoint_ruleset_json.empty()) {
				continue;
			}
		} else if (!patch.when.empty()) {
			// A model patch mutates every operation at load; it cannot gate per-operation,
			// so an unknown condition must fail loudly instead of silently skipping.
			throw NotImplementedException("customization model-patch condition '%s' is not implemented", patch.when);
		}
		if (patch.kind == "strip_uri_label") {
			// botocore's remove_bucket_from_url_paths_from_model: the S3 endpoint ruleset
			// owns bucket placement (virtual host, access point, path style), so {Bucket}
			// leaves the requestUri templates; the member binds through its contextParam.
			const string segment = "/{" + patch.label + "}";
			for (auto &entry : model.operations) {
				auto &uri = entry.second.request_uri;
				if (StringUtil::StartsWith(uri, segment)) {
					uri = uri.substr(segment.size());
					if (uri.empty() || uri[0] == '?') {
						uri = "/" + uri;
					}
				}
			}
		} else if (patch.kind == "strip_host_prefix") {
			// botocore's remove_accid_host_prefix_from_model: the ruleset's url templates
			// already carry {AccountId}; applying both would double the label.
			for (auto &entry : model.operations) {
				if (entry.second.host_prefix == patch.prefix) {
					entry.second.host_prefix.clear();
				}
			}
		} else if (patch.kind == "drop_member") {
			// A member botocore's loader adds (sdk-extras) but only botocore's HANDLERS
			// consume - never the wire (rds-family SourceRegion feeds the unimplemented
			// inject_presigned_url customizations). Dropping it at load keeps the loud
			// unknown-member refusal, for the baked models and folder sources alike; a
			// model that does not carry the member is left alone.
			auto shape_it = model.shapes.find(patch.shape);
			if (shape_it == model.shapes.end()) {
				continue;
			}
			auto &shape = shape_it->second;
			for (idx_t member_idx = 0; member_idx < shape.members.size(); member_idx++) {
				if (shape.members[member_idx].name != patch.member) {
					continue;
				}
				// xml_order holds indices into members: drop the entry, shift the rest.
				vector<idx_t> xml_order;
				for (auto order_idx : shape.xml_order) {
					if (order_idx != member_idx) {
						xml_order.push_back(order_idx > member_idx ? order_idx - 1 : order_idx);
					}
				}
				shape.xml_order = std::move(xml_order);
				shape.members.erase(shape.members.begin() + NumericCast<int64_t>(member_idx));
				break;
			}
		} else {
			throw NotImplementedException("customization model-patch kind '%s' is not implemented", patch.kind);
		}
	}
}

string AwsServiceNameAlias(const string &service_name) {
	auto &aliases = AwsCustomizations().service_aliases;
	auto it = aliases.find(service_name);
	return it == aliases.end() ? service_name : it->second;
}

bool AwsRequiredInputMemberAutoFilled(const AwsServiceModel &model, const AwsMember &member) {
	if (member.idempotency_token) {
		return true; // generate_idempotent_uuid (filled after normalization)
	}
	// A default_input rule fills the member when absent (glacier accountId -> '-'); the
	// rule's operation scope is not narrowed here - normalization has no operation context,
	// and a member only matches where the rule's service actually models it.
	for (auto *section : SectionsFor(AwsCustomizations(), model.service_name)) {
		for (auto &rule : section->request) {
			if (rule.kind == "default_input" && rule.member == member.name) {
				return true;
			}
		}
	}
	return false;
}

bool AwsForcePathStyleForOperation(const AwsServiceModel &model, const AwsOperation &operation) {
	// GetBucketLocation exists to FIND a bucket's region; virtual-host addressing with the
	// wrong signing region is answered AuthorizationHeaderMalformed, so botocore always
	// sends it path-style against the regional endpoint.
	for (auto *section : SectionsFor(AwsCustomizations(), model.service_name)) {
		for (auto &rule : section->request) {
			if (rule.kind == "force_path_style" && RuleMatches(rule, operation.name)) {
				return true;
			}
		}
	}
	return false;
}

bool AwsLenientTimestampHeader(const AwsServiceModel &model, const AwsMember &member) {
	// S3's Expires response header carries unvalidated user data; botocore moves an
	// unparseable value aside instead of failing the response. Here it becomes NULL (the
	// typed schema is the model's, so there is no synthetic ExpiresString column).
	if (member.location != "header") {
		return false;
	}
	for (auto *section : SectionsFor(AwsCustomizations(), model.service_name)) {
		for (auto &rule : section->response) {
			if (rule.kind == "lenient_timestamp_header" && rule.location_name == member.location_name) {
				return true;
			}
		}
	}
	return false;
}

bool AwsS3Special200Error(const AwsServiceModel &model, const AwsOperation &operation, const string &body) {
	// S3 can start streaming a 200 for CopyObject-style operations and then embed the
	// error in the body. Mirrors _should_handle_200_error (skip when the payload is a
	// blob/string or an event stream - indistinguishable from data) and
	// _looks_like_special_case_error (an <Error> root, or a body that does not parse -
	// a truncated streamed response - both count).
	bool rule_matches = false;
	for (auto *section : SectionsFor(AwsCustomizations(), model.service_name)) {
		for (auto &rule : section->response) {
			rule_matches = rule_matches || (rule.kind == "handle_200_error" && RuleMatches(rule, operation.name));
		}
	}
	if (!rule_matches || operation.output_shape.empty() || body.empty() ||
	    !AwsEventStreamOutputMember(model, operation).empty()) {
		return false;
	}
	auto &output_shape = model.RequireShape(operation.output_shape);
	if (!output_shape.payload.empty()) {
		for (auto &member : output_shape.members) {
			if (member.name != output_shape.payload) {
				continue;
			}
			auto &payload_shape = model.RequireShape(member.shape);
			if (payload_shape.type == AwsShapeType::BLOB || payload_shape.type == AwsShapeType::STRING ||
			    payload_shape.type == AwsShapeType::CHARACTER) {
				return false;
			}
		}
	}
	try {
		auto root = ParseAwsXml(body);
		return root->name == "Error";
	} catch (std::exception &) {
		return true;
	}
}

string AwsHostSwitchOverride(const AwsServiceModel &model, const AwsOperation &operation, JsonView inputs) {
	const AwsCustomizationRule *switch_rule = nullptr;
	for (auto *section : SectionsFor(AwsCustomizations(), model.service_name)) {
		for (auto &rule : section->request) {
			if (rule.kind == "switch_host" && RuleMatches(rule, operation.name)) {
				switch_rule = &rule;
			}
		}
	}
	if (!switch_rule || !inputs.KeyExists(ToAws(switch_rule->member)) ||
	    !inputs.GetObject(ToAws(switch_rule->member)).IsString()) {
		return string();
	}
	auto endpoint = FromAws(inputs.GetObject(ToAws(switch_rule->member)).AsString());
	// botocore swaps in whatever the value parses as; only a real http(s) URL is honored
	// here - anything else would build an unusable request either way.
	if (!StringUtil::StartsWith(endpoint, "http://") && !StringUtil::StartsWith(endpoint, "https://")) {
		return string();
	}
	// scheme://host[:port] only; the operation's own path appends after it.
	auto scheme_end = endpoint.find("://") + 3;
	auto path_start = endpoint.find('/', scheme_end);
	return path_start == string::npos ? endpoint : endpoint.substr(0, path_start);
}

bool AwsOAuth2ErrorService(const AwsServiceModel &model) {
	for (auto *section : SectionsFor(AwsCustomizations(), model.service_name)) {
		for (auto &rule : section->error) {
			if (rule.kind == "oauth2_error_fields") {
				return true;
			}
		}
	}
	return false;
}

const AwsServiceCustomizations *AwsRegionRedirectBehavior(const AwsServiceModel &model) {
	auto &overlay = AwsCustomizations();
	auto it = overlay.services.find(model.service_name);
	if (it != overlay.services.end() && it->second.has_region_redirect) {
		return &it->second;
	}
	return nullptr;
}

string AwsPayloadRootScalarEmptyMapsTo(const AwsServiceModel &model, const AwsOperation &operation) {
	for (auto *section : SectionsFor(AwsCustomizations(), model.service_name)) {
		for (auto &rule : section->response) {
			if (rule.kind == "payload_root_scalar" && RuleMatches(rule, operation.name)) {
				return rule.empty_maps_to;
			}
		}
	}
	return string();
}

vector<AwsCustomizationListEntry> AwsSdkCustomizationList() {
	auto &overlay = AwsCustomizations();
	vector<AwsCustomizationListEntry> result;
	auto add = [&](const string &service, const string &operation, const string &phase, const string &kind,
	               const string &handler) {
		result.push_back({service, operation, phase, kind, handler});
	};
	for (auto &alias : overlay.service_aliases) {
		add(alias.first, "*", "resolve", "service_alias", "handle_service_name_alias");
	}
	for (auto &entry : overlay.model_patches) {
		for (auto &patch : entry.second) {
			// drop_member targets one shape member; naming it keeps the listing one row per rule.
			auto target = patch.kind == "drop_member" ? patch.shape + "." + patch.member : string("*");
			add(entry.first, target, "model", patch.kind, patch.handler);
		}
	}
	for (auto &entry : overlay.services) {
		for (auto *rules : {&entry.second.request, &entry.second.response, &entry.second.error}) {
			for (auto &rule : *rules) {
				if (rule.operations.empty()) {
					add(entry.first, "*", rule.phase, rule.kind, rule.handler);
				} else {
					for (auto &op : rule.operations) {
						add(entry.first, op, rule.phase, rule.kind, rule.handler);
					}
				}
			}
		}
		if (entry.second.has_region_redirect) {
			add(entry.first, "*", "retry", "region_redirect", entry.second.redirect_handler);
		}
	}
	return result;
}

//===--------------------------------------------------------------------===//
// aws_sdk_customizations_tests(): unit tests for the overlay parser and the
// parity-sensitive helpers (expectations pinned against python/botocore).
// Compiled in only when the AWS_SDK_CALL_TEST_FUNCTIONS build option is ON.
//===--------------------------------------------------------------------===//
#ifdef DUCKDB_AWS_SDK_CALL_TEST_FUNCTIONS

namespace {

struct CustomizationTestsState : public GlobalTableFunctionState {
	vector<AwsCustomizationTestRow> rows;
	idx_t cursor = 0;
	bool ran = false;
};

string Hex(const string &text) {
	static const char *HEX = "0123456789abcdef";
	string result;
	for (char c : text) {
		auto byte = static_cast<unsigned char>(c);
		result += HEX[byte >> 4];
		result += HEX[byte & 0xF];
	}
	return result;
}

void RunCase(vector<AwsCustomizationTestRow> &rows, const string &name, const std::function<string()> &run) {
	AwsCustomizationTestRow row;
	row.test = name;
	try {
		row.detail = run(); // empty = pass
		row.pass = row.detail.empty();
	} catch (std::exception &ex) {
		row.pass = false;
		row.detail = ex.what();
	}
	rows.push_back(std::move(row));
}

} // namespace

vector<AwsCustomizationTestRow> RunAwsCustomizationTests() {
	vector<AwsCustomizationTestRow> rows;

	RunCase(rows, "the baked overlay parses and every shipped rule kind is implemented", [] {
		for (auto &entry : AwsCustomizations().services) {
			for (auto *rules : {&entry.second.request, &entry.second.response, &entry.second.error}) {
				for (auto &rule : *rules) {
					if (!rule.implemented) {
						return "unimplemented kind in the shipped overlay: " + rule.kind;
					}
				}
			}
		}
		return string();
	});

	RunCase(rows, "an unknown rule kind becomes a customization:<kind> gate token", [] {
		auto overlay = ParseOverlayText(R"({"services": {"dynamodb": {"request": [
		    {"kind": "frobnicate", "scope": "ListTables", "handler": "future_handler"}]}}})");
		auto gated = GateTokensFor(overlay, "dynamodb", "ListTables");
		auto other_op = GateTokensFor(overlay, "dynamodb", "PutItem");
		auto other_service = GateTokensFor(overlay, "s3", "ListTables");
		if (gated.size() != 1 || gated[0] != "customization:frobnicate") {
			return "expected one customization:frobnicate token, got " + std::to_string(gated.size());
		}
		if (!other_op.empty() || !other_service.empty()) {
			return string("an unknown kind leaked outside its scope");
		}
		return string();
	});

	RunCase(rows, "an unknown RESPONSE rule kind gates too (responses arrive whole)", [] {
		auto overlay = ParseOverlayText(R"({"services": {"ec2": {"response": [
		    {"kind": "mystery", "scope": "*", "handler": "h"}]}}})");
		auto gated = GateTokensFor(overlay, "ec2", "DescribeInstances");
		return gated.size() == 1 && gated[0] == "customization:mystery" ? string() : string("token missing");
	});

	RunCase(rows, "a malformed overlay blob throws instead of silently dropping rules", [] {
		try {
			ParseOverlayText("{not json");
			return string("no exception");
		} catch (InternalException &) {
			return string();
		}
	});

	RunCase(rows, "CopySource splits at the LEFTMOST ?versionId= with a clean tail, like botocore's re.search", [] {
		// botocore VERSION_ID_SUFFIX = re.compile(r'\?versionId=[^\s]+$'), re.search.
		struct Case {
			string value;
			idx_t split; // npos = no split
		};
		vector<Case> cases = {
		    {"b/k?versionId=abc", 3},
		    // a key containing the literal text '?versionId=v1': botocore splits at the FIRST
		    {"b/k?versionId=v1?versionId=v2", 3},
		    {"b/k?versionId=", string::npos},      // empty tail: no match
		    {"b/k?versionId=v 1", string::npos},   // whitespace in the tail: no match
		    {"b/k?versionId=a b?versionId=c", 17}, // first tail has whitespace, second is clean
		    {"plain/key", string::npos},
		};
		for (auto &test_case : cases) {
			auto got = CopySourceVersionIdSplit(test_case.value);
			if (got != test_case.split) {
				return "for '" + test_case.value + "' expected split " + std::to_string(test_case.split) + " got " +
				       std::to_string(got);
			}
		}
		return string();
	});

	RunCase(rows, "invalid UTF-8 replacement matches python's 'replace' (one U+FFFD per maximal subpart)", [] {
		// Expectations generated with python3: bytes.decode('utf-8', 'replace').
		const string R = "\xEF\xBF\xBD";
		struct Case {
			string input;
			string expected;
		};
		vector<Case> cases = {
		    {"\xFF", R},                                                 // invalid lead
		    {"\xE2\x82", R},                                             // truncated 3-byte seq: ONE replacement
		    {"\xE2\x82\xAC", "\xE2\x82\xAC"},                            // valid (EURO SIGN)
		    {"\xF0\x28\x8C\x28", R + "(" + R + "("},                     // bad continuation after F0
		    {"\xC0\xAF", R + R},                                         // overlong lead + stray continuation
		    {"\xED\xA0\x80", R + R + R},                                 // surrogate: ED rejects A0, two strays
		    {"\x61\xF1\x80\x80\xE1\x80\xC2\x62", "a" + R + R + R + "b"}, // Unicode TR #36 example
		    {"\xF4\x90\x80\x80", R + R + R + R},                         // beyond U+10FFFF
		    {"\x80\x80", R + R},                                         // stray continuations
		    {"hello", "hello"},
		};
		for (auto &test_case : cases) {
			auto got = ReplaceInvalidUtf8(test_case.input);
			if (got != test_case.expected) {
				return "for 0x" + Hex(test_case.input) + " expected 0x" + Hex(test_case.expected) + " got 0x" +
				       Hex(got);
			}
		}
		return string();
	});

	RunCase(rows, "console-output base64 ignores whitespace like python's b64decode", [] {
		JsonValue body;
		body.WithString("Output", "aGVs\nbG8g  Y29uc29sZQ==");
		AwsCustomizationRule rule;
		rule.member = "Output";
		ApplyDecodeBase64(rule, body);
		auto got = FromAws(body.View().GetString("Output"));
		if (got != "hello console") {
			return "got '" + got + "'";
		}
		// Residual invalid base64 (9 data chars) stays raw, like botocore's except-clause.
		JsonValue raw;
		raw.WithString("Output", "not!base64");
		ApplyDecodeBase64(rule, raw);
		auto kept = FromAws(raw.View().GetString("Output"));
		return kept == "not!base64" ? string() : "raw value was mangled to '" + kept + "'";
	});

	RunCase(rows, "header value templates expand {apiVersion}", [] {
		AwsServiceModel model;
		model.api_version = "2012-06-01";
		AwsCustomizationRule rule;
		rule.name = "x-amz-glacier-version";
		rule.value = "{apiVersion}";
		UnsignedRequest request;
		ApplyHeader(rule, model, request);
		return request.headers.size() == 1 && request.headers[0].second == "2012-06-01"
		           ? string()
		           : string("template did not expand");
	});

	return rows;
}

//===--------------------------------------------------------------------===//
// Registration of the test function
//===--------------------------------------------------------------------===//

namespace {

unique_ptr<FunctionData> CustomizationTestsBind(ClientContext &, TableFunctionBindInput &,
                                                vector<LogicalType> &return_types, vector<Identifier> &names) {
	names.emplace_back("test");
	return_types.emplace_back(LogicalType::VARCHAR);
	names.emplace_back("pass");
	return_types.emplace_back(LogicalType::BOOLEAN);
	names.emplace_back("detail");
	return_types.emplace_back(LogicalType::VARCHAR);
	return nullptr;
}

unique_ptr<GlobalTableFunctionState> CustomizationTestsInit(ClientContext &, TableFunctionInitInput &) {
	return make_uniq<CustomizationTestsState>();
}

void CustomizationTestsExec(ClientContext &, TableFunctionInput &data_p, DataChunk &output) {
	auto &state = data_p.global_state->Cast<CustomizationTestsState>();
	if (!state.ran) {
		state.rows = RunAwsCustomizationTests();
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

} // namespace

void RegisterAwsSdkCustomizationTests(ExtensionLoader &loader) {
	TableFunction fn("aws_sdk_customizations_tests", {}, CustomizationTestsExec, CustomizationTestsBind,
	                 CustomizationTestsInit);
	loader.RegisterFunction(
	    Documented(std::move(fn),
	               "Test support for aws_sdk_call's customization overlay: runs the unit tests of the overlay "
	               "parser, the unknown-rule-kind gate and the botocore-parity helpers, one row per case.",
	               "FROM aws_sdk_customizations_tests()", "aws_sdk-test"));
}

#endif // DUCKDB_AWS_SDK_CALL_TEST_FUNCTIONS

} // namespace duckdb
