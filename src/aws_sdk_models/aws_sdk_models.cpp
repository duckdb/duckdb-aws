#include "aws_sdk_models.hpp"

#include "aws_sdk_customizations.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/file_system.hpp"
#include "duckdb/common/mutex.hpp"
#include "duckdb/common/set.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/storage/object_cache.hpp"

#include "aws_json.hpp"
#include <algorithm>
#include <regex>
#include <zlib.h>
#ifndef _WIN32
#include <climits>
#include <cstdlib>
#endif

namespace duckdb {

namespace {

using aws_json::JsonValue;
using aws_json::JsonView;

string FromAws(const std::string &s) {
	return {s.data(), s.size()};
}

string Inflate(const BakedAwsBlob &blob) {
	return InflateBakedAwsBlob(blob);
}

JsonValue ParseJson(const string &text, const char *what) {
	JsonValue value(std::string(text.data(), text.size()));
	if (!value.WasParseSuccessful()) {
		throw InvalidInputException("failed to parse %s: %s", what, FromAws(value.GetErrorMessage()));
	}
	return value;
}

AwsShapeType ParseShapeType(const string &type, const string &shape_name) {
	if (type == "structure") {
		return AwsShapeType::STRUCTURE;
	}
	if (type == "list") {
		return AwsShapeType::LIST;
	}
	if (type == "map") {
		return AwsShapeType::MAP;
	}
	if (type == "string") {
		return AwsShapeType::STRING;
	}
	if (type == "character") {
		return AwsShapeType::CHARACTER;
	}
	if (type == "integer") {
		return AwsShapeType::INTEGER;
	}
	if (type == "long") {
		return AwsShapeType::LONG;
	}
	if (type == "short") {
		return AwsShapeType::SHORT;
	}
	if (type == "byte") {
		return AwsShapeType::BYTE;
	}
	if (type == "float") {
		return AwsShapeType::FLOAT;
	}
	if (type == "double") {
		return AwsShapeType::DOUBLE;
	}
	if (type == "bigdecimal") {
		return AwsShapeType::BIG_DECIMAL;
	}
	if (type == "boolean") {
		return AwsShapeType::BOOLEAN;
	}
	if (type == "blob") {
		return AwsShapeType::BLOB;
	}
	if (type == "timestamp") {
		return AwsShapeType::TIMESTAMP;
	}
	if (type == "document") {
		return AwsShapeType::DOCUMENT;
	}
	throw NotImplementedException("AWS model shape '%s' has unsupported type '%s'", shape_name, type);
}

//! Parse an xmlNamespace entry ({"uri": ..., "prefix": ...} or a bare uri string) off
//! `container` into uri/prefix; both stay "" when the key is absent.
void ParseXmlNamespace(JsonView container, string &uri, string &prefix) {
	if (!container.KeyExists("xmlNamespace")) {
		return;
	}
	auto ns = container.GetObject("xmlNamespace");
	if (ns.IsObject()) {
		if (ns.KeyExists("uri")) {
			uri = FromAws(ns.GetString("uri"));
		}
		if (ns.KeyExists("prefix")) {
			prefix = FromAws(ns.GetString("prefix"));
		}
	} else if (ns.IsString()) {
		uri = FromAws(ns.AsString());
	}
}

//! Gate-token collection (see aws_sdk_trait_gate.cpp): every key beyond the structural
//! skeleton becomes a token; a few keys carry their value so the gate can discriminate
//! (location, timestampFormat, authtype). Keys documentation-stripping removes from baked
//! models still appear in raw botocore directories, so they are skeleton here.
bool IsStructuralShapeKey(const string &key) {
	static const char *const keys[] = {"type",  "members", "required",    "member",       "key",
	                                   "value", "payload", "memberOrder", "documentation"};
	for (auto k : keys) {
		if (key == k) {
			return true;
		}
	}
	return false;
}

void CollectMemberGateTokens(JsonView member_def, set<string> &tokens) {
	for (const auto &entry : member_def.GetAllObjects()) {
		auto key = FromAws(entry.first);
		if (key == "shape" || key == "documentation") {
			continue;
		}
		if (key == "location") {
			tokens.insert("member:location:" + FromAws(entry.second.AsString()));
		} else if (key == "timestampFormat") {
			tokens.insert("member:timestampFormat:" + FromAws(entry.second.AsString()));
		} else {
			tokens.insert("member:" + key);
		}
	}
}

void CollectShapeGateTokens(AwsShape &shape, JsonView def) {
	set<string> tokens;
	for (const auto &entry : def.GetAllObjects()) {
		auto key = FromAws(entry.first);
		if (IsStructuralShapeKey(key)) {
			continue;
		}
		if (key == "timestampFormat") {
			tokens.insert("shape:timestampFormat:" + FromAws(entry.second.AsString()));
		} else if (key == "flattened" && shape.type == AwsShapeType::MAP) {
			// Flattened lists and flattened maps have different implementation status.
			tokens.insert("shape:flattenedMap");
		} else {
			tokens.insert("shape:" + key);
		}
	}
	// A STRUCTURE member's own tokens are collected per member (AwsMember::gate_tokens, in
	// ParseShape), so the input-scoped gate can skip absent members. A list's member and a
	// map's key/value reference stay here: their traits apply to the container as a whole.
	for (auto key : {"member", "key", "value"}) {
		if (def.KeyExists(key) && def.GetObject(key).IsObject()) {
			CollectMemberGateTokens(def.GetObject(key), tokens);
		}
	}
	shape.gate_tokens.assign(tokens.begin(), tokens.end());
}

void CollectOperationGateTokens(AwsOperation &op, JsonView def) {
	set<string> tokens;
	for (const auto &entry : def.GetAllObjects()) {
		auto key = FromAws(entry.first);
		if (key == "name" || key == "input" || key == "output" || key == "errors" || key == "documentation" ||
		    key == "documentationUrl" || key == "examples" || key == "smoke") {
			continue;
		}
		if (key == "http") {
			continue; // method token below; requestUri/responseCode are skeleton
		}
		if (key == "httpChecksum" && entry.second.IsObject()) {
			for (const auto &sub : entry.second.GetAllObjects()) {
				tokens.insert("op:httpChecksum." + FromAws(sub.first));
			}
		} else if (key == "endpoint" && entry.second.IsObject()) {
			for (const auto &sub : entry.second.GetAllObjects()) {
				tokens.insert("op:endpoint." + FromAws(sub.first));
			}
		} else if (key == "endpointdiscovery") {
			// Optional discovery (botocore default: off) has no wire effect; required
			// discovery changes the endpoint and is gated separately.
			bool discovery_required =
			    entry.second.IsObject() && entry.second.KeyExists("required") && entry.second.GetBool("required");
			tokens.insert(discovery_required ? "op:endpointdiscovery.required" : "op:endpointdiscovery");
		} else if (key == "authtype") {
			tokens.insert("op:authtype:" + FromAws(entry.second.AsString()));
		} else if (key == "auth" && entry.second.IsListType()) {
			auto values = entry.second.AsArray();
			for (size_t i = 0; i < values.GetLength(); i++) {
				tokens.insert("op:auth:" + FromAws(values[i].AsString()));
			}
		} else {
			tokens.insert("op:" + key);
		}
	}
	tokens.insert("op:http.method:" + op.http_method);
	op.gate_tokens.assign(tokens.begin(), tokens.end());
}

AwsShape ParseShape(const string &name, JsonView def, const string &service, const string &source) {
	AwsShape shape;
	shape.name = name;
	shape.type = ParseShapeType(FromAws(def.GetString("type")), name);
	if (def.KeyExists("document") && def.GetBool("document")) {
		// Document shapes are usually spelled {"type":"structure","members":{},"document":true};
		// they carry arbitrary JSON, exactly like type "document".
		shape.type = AwsShapeType::DOCUMENT;
	}
	shape.is_union = def.KeyExists("union") && def.GetBool("union");
	shape.sparse = def.KeyExists("sparse") && def.GetBool("sparse");
	if (def.KeyExists("locationName")) {
		shape.shape_location_name = FromAws(def.GetString("locationName"));
	}
	ParseXmlNamespace(def, shape.shape_xml_namespace, shape.shape_xml_namespace_prefix);
	shape.exception = def.KeyExists("exception") && def.GetBool("exception");
	if (def.KeyExists("error")) {
		auto error = def.GetObject("error");
		if (error.KeyExists("code")) {
			shape.error_code = FromAws(error.GetString("code"));
		}
	}
	if (def.KeyExists("timestampFormat")) {
		shape.timestamp_format = FromAws(def.GetString("timestampFormat"));
	}
	if (def.KeyExists("enum")) {
		auto values = def.GetArray("enum");
		for (size_t i = 0; i < values.GetLength(); i++) {
			shape.enum_values.push_back(FromAws(values[i].AsString()));
		}
	}
	if (def.KeyExists("payload")) {
		shape.payload = FromAws(def.GetString("payload"));
	}
	shape.flattened = def.KeyExists("flattened") && def.GetBool("flattened");
	shape.streaming = def.KeyExists("streaming") && def.GetBool("streaming");
	shape.requires_length = def.KeyExists("requiresLength") && def.GetBool("requiresLength");
	switch (shape.type) {
	case AwsShapeType::STRUCTURE: {
		set<string> required;
		if (def.KeyExists("required")) {
			auto names = def.GetArray("required");
			for (size_t i = 0; i < names.GetLength(); i++) {
				required.insert(FromAws(names[i].AsString()));
			}
		}
		if (def.KeyExists("members")) {
			// NOTE: Aws::Map iteration is alphabetical, so the model's member order is not preserved
			// here. JSON bodies and query form bodies are order-insensitive on the wire; rest-xml
			// bodies are not (xs:sequence), which is why the BAKED models carry an explicit
			// "memberOrder" (pack_aws_models.py) that the block below restores. A raw botocore
			// folder read via aws_sdk_models_source stays alphabetical.
			for (const auto &entry : def.GetObject("members").GetAllObjects()) {
				AwsMember member;
				member.name = FromAws(entry.first);
				member.shape = FromAws(entry.second.GetString("shape"));
				if (entry.second.KeyExists("location")) {
					member.location = FromAws(entry.second.GetString("location"));
				}
				// The reference-resolution pass below fills in the target shape's own
				// locationName (else the member name) when the reference names none; an
				// explicit one is kept verbatim, even empty (a match-every-header prefix).
				if (entry.second.KeyExists("locationName")) {
					member.location_name = FromAws(entry.second.GetString("locationName"));
					member.location_name_explicit = true;
				}
				ParseXmlNamespace(entry.second, member.xml_namespace, member.xml_namespace_prefix);
				member.xml_attribute = entry.second.KeyExists("xmlAttribute") && entry.second.GetBool("xmlAttribute");
				if (entry.second.KeyExists("timestampFormat")) {
					member.timestamp_format = FromAws(entry.second.GetString("timestampFormat"));
				}
				if (entry.second.KeyExists("contextParam")) {
					auto context = entry.second.GetObject("contextParam");
					if (context.IsObject() && context.KeyExists("name")) {
						member.context_param = FromAws(context.GetString("name"));
					}
				}
				if (entry.second.KeyExists("queryName")) {
					member.query_name = FromAws(entry.second.GetString("queryName"));
				}
				member.flattened = entry.second.KeyExists("flattened") && entry.second.GetBool("flattened");
				member.streaming = entry.second.KeyExists("streaming") && entry.second.GetBool("streaming");
				member.idempotency_token =
				    entry.second.KeyExists("idempotencyToken") && entry.second.GetBool("idempotencyToken");
				member.host_label = entry.second.KeyExists("hostLabel") && entry.second.GetBool("hostLabel");
				member.json_value = entry.second.KeyExists("jsonvalue") && entry.second.GetBool("jsonvalue");
				member.required = required.count(member.name) > 0;
				set<string> member_tokens;
				CollectMemberGateTokens(entry.second, member_tokens);
				member.gate_tokens.assign(member_tokens.begin(), member_tokens.end());
				shape.members.push_back(std::move(member));
			}
		}
		if (def.KeyExists("memberOrder") || def.KeyExists("xmlOrder")) {
			// The model-file member order, kept SEPARATE from `members` (whose alphabetical order
			// is pinned behavior for columns mode): only the rest-xml body writer follows it.
			// "memberOrder" is what pack_aws_models.py bakes; "xmlOrder" is botocore's own key
			// for shapes whose XML order differs from the member listing.
			auto order_key = def.KeyExists("xmlOrder") ? "xmlOrder" : "memberOrder";
			auto order = def.GetArray(order_key);
			for (size_t i = 0; i < order.GetLength(); i++) {
				auto entry = FromAws(order[i].AsString());
				bool found = false;
				for (idx_t member_idx = 0; member_idx < shape.members.size(); member_idx++) {
					if (shape.members[member_idx].name == entry) {
						shape.xml_order.push_back(member_idx);
						found = true;
						break;
					}
				}
				if (!found) {
					// Validated like a dangling shape reference: the order drives the rest-xml
					// body writer, and an entry naming no member means the model is broken -
					// skipping it would silently reorder (or drop) what the wire requires.
					throw InvalidInputException("AWS service model '%s' (from %s): shape '%s' lists '%s' in its %s, "
					                            "but the shape has no member of that name",
					                            service, source, name, entry, order_key);
				}
			}
		}
		break;
	}
	case AwsShapeType::LIST: {
		auto member = def.GetObject("member");
		shape.list_member_shape = FromAws(member.GetString("shape"));
		if (member.KeyExists("locationName")) {
			shape.list_member_location_name = FromAws(member.GetString("locationName"));
		}
		ParseXmlNamespace(member, shape.list_member_xml_namespace, shape.list_member_xml_namespace_prefix);
		break;
	}
	case AwsShapeType::MAP: {
		auto key = def.GetObject("key");
		auto value = def.GetObject("value");
		shape.map_key_shape = FromAws(key.GetString("shape"));
		shape.map_value_shape = FromAws(value.GetString("shape"));
		if (key.KeyExists("locationName")) {
			shape.map_key_location_name = FromAws(key.GetString("locationName"));
		}
		if (value.KeyExists("locationName")) {
			shape.map_value_location_name = FromAws(value.GetString("locationName"));
		}
		ParseXmlNamespace(key, shape.map_key_xml_namespace, shape.map_key_xml_namespace_prefix);
		ParseXmlNamespace(value, shape.map_value_xml_namespace, shape.map_value_xml_namespace_prefix);
		break;
	}
	default:
		break;
	}
	CollectShapeGateTokens(shape, def);
	return shape;
}

//! A pagination config value this cut interprets: a plain member name, no JMESPath.
bool PlainName(JsonView value, string &out) {
	if (!value.IsString()) {
		return false;
	}
	auto text = FromAws(value.AsString());
	if (text.empty() || text.find('.') != string::npos || text.find('[') != string::npos ||
	    text.find("||") != string::npos) {
		return false;
	}
	out = text;
	return true;
}

bool IsPlainToken(JsonView parent, const char *key, string &out) {
	return parent.KeyExists(key) && PlainName(parent.GetObject(key), out);
}

void ParsePaginators(AwsServiceModel &model, const string &text) {
	auto doc = ParseJson(text, "paginators-1.json");
	auto view = doc.View();
	if (!view.KeyExists("pagination")) {
		return;
	}
	for (const auto &entry : view.GetObject("pagination").GetAllObjects()) {
		AwsPaginator paginator;
		auto def = entry.second;
		paginator.supported = IsPlainToken(def, "input_token", paginator.input_token) &&
		                      IsPlainToken(def, "output_token", paginator.output_token);
		// result_key: one plain member name, or a list of them (cloudwatch ListMetrics'
		// ["Metrics", "OwningAccounts"]); JMESPath expressions stay unsupported.
		if (paginator.supported && def.KeyExists("result_key")) {
			auto result_key = def.GetObject("result_key");
			if (result_key.IsListType()) {
				auto keys = result_key.AsArray();
				for (size_t i = 0; paginator.supported && i < keys.GetLength(); i++) {
					string key;
					paginator.supported = PlainName(keys[i], key);
					if (paginator.supported) {
						paginator.result_keys.push_back(std::move(key));
					}
				}
				paginator.supported = paginator.supported && !paginator.result_keys.empty();
			} else {
				string key;
				paginator.supported = PlainName(result_key, key);
				if (paginator.supported) {
					paginator.result_keys.push_back(std::move(key));
				}
			}
		} else {
			paginator.supported = false;
		}
		// more_results (kinesis ListStreams' HasMoreStreams): a plain member name, or the
		// whole entry is unsupported - ignoring it would paginate past the service's stop.
		if (paginator.supported && def.KeyExists("more_results")) {
			paginator.supported = PlainName(def.GetObject("more_results"), paginator.more_results);
		}
		if (paginator.supported && def.KeyExists("limit_key")) {
			paginator.limit_key = FromAws(def.GetString("limit_key"));
		}
		if (!paginator.supported) {
			paginator = AwsPaginator();
		}
		model.paginators[FromAws(entry.first)] = std::move(paginator);
	}
}

shared_ptr<AwsServiceModel> ParseServiceModel(const string &service, const string &service_json,
                                              const string &paginators_json, const string &source) {
	auto model = make_shared_ptr<AwsServiceModel>();
	model->service_name = service;

	auto doc = ParseJson(service_json, "service-2.json");
	auto view = doc.View();
	auto metadata = view.GetObject("metadata");
	auto get_meta = [&](const char *key) {
		return metadata.KeyExists(key) ? FromAws(metadata.GetString(key)) : string();
	};
	model->api_version = get_meta("apiVersion");
	model->protocol = get_meta("protocol");
	if (metadata.KeyExists("protocols") && metadata.GetObject("protocols").IsListType()) {
		// Dual-protocol services: resolve by botocore's priority order, so the interpreter
		// speaks what botocore (and the current AWS SDKs) would speak. The order is overlay
		// data (botocore utils.py PRIORITY_ORDERED_SUPPORTED_PROTOCOLS) - it HAS churned
		// (smithy-rpc-v2-cbor was inserted), and a silent mismatch flips a dual-protocol
		// service's whole wire format.
		auto protocols = metadata.GetArray("protocols");
		set<string> advertised;
		for (size_t i = 0; i < protocols.GetLength(); i++) {
			advertised.insert(FromAws(protocols[i].AsString()));
		}
		for (auto &candidate : AwsCustomizations().protocol_priority) {
			if (advertised.count(candidate)) {
				model->protocol = candidate;
				break;
			}
		}
	}
	model->json_version = get_meta("jsonVersion");
	model->target_prefix = get_meta("targetPrefix");
	model->endpoint_prefix = get_meta("endpointPrefix");
	model->signing_name = get_meta("signingName");
	model->signature_version = get_meta("signatureVersion");
	model->service_id = get_meta("serviceId");
	model->query_compatible = metadata.KeyExists("awsQueryCompatible");

	for (const auto &entry : view.GetObject("shapes").GetAllObjects()) {
		auto name = FromAws(entry.first);
		model->shapes[name] = ParseShape(name, entry.second, service, source);
	}
	// A member-level "flattened" is collected as the generic gate token "member:flattened"
	// before the target shapes are known. Refine it now that every shape is parsed: on a
	// structure member reference C2J merges the trait into the target shape, so the
	// implementation status is the target's kind - list ("member:flattened", mirroring
	// "shape:flattened") or map ("member:flattenedMap", mirroring "shape:flattenedMap").
	// A "flattened" on a list's member or a map's key/value reference keeps its own refused
	// token: no known model carries one and the serializers do not merge it there. A
	// "flattened": false is the default wrapped form and gates nothing.
	for (auto &entry : model->shapes) {
		auto &shape = entry.second;
		for (auto &member : shape.members) {
			auto generic = std::find(member.gate_tokens.begin(), member.gate_tokens.end(), "member:flattened");
			if (generic == member.gate_tokens.end()) {
				continue;
			}
			if (!member.flattened) {
				member.gate_tokens.erase(generic);
				continue;
			}
			auto target = model->shapes.find(member.shape);
			bool is_map = target != model->shapes.end() && target->second.type == AwsShapeType::MAP;
			*generic = is_map ? "member:flattenedMap" : "member:flattened";
		}
		// A list's member / a map's key/value reference: the token sits on the shape.
		auto generic = std::find(shape.gate_tokens.begin(), shape.gate_tokens.end(), "member:flattened");
		if (generic != shape.gate_tokens.end()) {
			*generic = "member:ref:flattened";
		}
	}
	// C2J reference resolution for locationName and xmlNamespace (botocore model.py
	// resolve_shape_ref): a trait on a member reference overrides the target shape's own,
	// and a target-shape trait fills in when the reference carries none - so a member
	// without a locationName takes the target shape's (S3's SSE-KMS / SimplePrefix
	// renames), and only then the member name. The serializers read only the merged
	// member/list/map fields, so the merge happens once here, now that every shape is
	// parsed.
	for (auto &entry : model->shapes) {
		auto &shape = entry.second;
		for (auto &member : shape.members) {
			auto target = model->shapes.find(member.shape);
			if (!member.location_name_explicit) {
				member.location_name = target != model->shapes.end() && !target->second.shape_location_name.empty()
				                           ? target->second.shape_location_name
				                           : member.name;
			}
			if (member.xml_namespace.empty() && target != model->shapes.end()) {
				member.xml_namespace = target->second.shape_xml_namespace;
				member.xml_namespace_prefix = target->second.shape_xml_namespace_prefix;
			}
		}
		if (shape.type == AwsShapeType::LIST) {
			auto target = model->shapes.find(shape.list_member_shape);
			if (target != model->shapes.end()) {
				if (shape.list_member_location_name.empty()) {
					// "" keeps the protocol default ("member") when the target names none.
					shape.list_member_location_name = target->second.shape_location_name;
				}
				if (shape.list_member_xml_namespace.empty()) {
					shape.list_member_xml_namespace = target->second.shape_xml_namespace;
					shape.list_member_xml_namespace_prefix = target->second.shape_xml_namespace_prefix;
				}
			}
		}
		if (shape.type == AwsShapeType::MAP) {
			// Same rule for the key/value entry names ("" keeps the "key"/"value" default)
			// and their xmlns declarations.
			auto key_target = model->shapes.find(shape.map_key_shape);
			if (key_target != model->shapes.end()) {
				if (shape.map_key_location_name.empty()) {
					shape.map_key_location_name = key_target->second.shape_location_name;
				}
				if (shape.map_key_xml_namespace.empty()) {
					shape.map_key_xml_namespace = key_target->second.shape_xml_namespace;
					shape.map_key_xml_namespace_prefix = key_target->second.shape_xml_namespace_prefix;
				}
			}
			auto value_target = model->shapes.find(shape.map_value_shape);
			if (value_target != model->shapes.end()) {
				if (shape.map_value_location_name.empty()) {
					shape.map_value_location_name = value_target->second.shape_location_name;
				}
				if (shape.map_value_xml_namespace.empty()) {
					shape.map_value_xml_namespace = value_target->second.shape_xml_namespace;
					shape.map_value_xml_namespace_prefix = value_target->second.shape_xml_namespace_prefix;
				}
			}
		}
	}
	// Model-file member order for shapes without an explicit memberOrder/xmlOrder: XML
	// request bodies are ordered (xs:sequence), and the parsed document itself knows the
	// order - GetAllObjectsOrdered walks each shape's members in document order, with
	// member names fully unescaped by the JSON parser (an escaped name is rare but legal).
	for (const auto &shape_entry : view.KeyExists("shapes")
	                                   ? view.GetObject("shapes").GetAllObjectsOrdered()
	                                   : std::vector<std::pair<std::string, aws_json::JsonView>>()) {
		auto shapes_it = model->shapes.find(FromAws(shape_entry.first));
		if (shapes_it == model->shapes.end()) {
			continue;
		}
		auto &shape = shapes_it->second;
		if (!shape.xml_order.empty() || shape.members.empty() || !shape_entry.second.KeyExists("members")) {
			continue;
		}
		for (const auto &member_entry : shape_entry.second.GetObject("members").GetAllObjectsOrdered()) {
			auto member_name = FromAws(member_entry.first);
			for (idx_t member_idx = 0; member_idx < shape.members.size(); member_idx++) {
				if (shape.members[member_idx].name == member_name) {
					shape.xml_order.push_back(member_idx);
					break;
				}
			}
		}
	}
	for (const auto &entry : view.GetObject("operations").GetAllObjects()) {
		AwsOperation op;
		op.name = FromAws(entry.first);
		auto def = entry.second;
		if (def.KeyExists("http")) {
			auto http = def.GetObject("http");
			if (http.KeyExists("method")) {
				op.http_method = FromAws(http.GetString("method"));
			}
			if (http.KeyExists("requestUri")) {
				op.request_uri = FromAws(http.GetString("requestUri"));
			}
		}
		if (def.KeyExists("input")) {
			auto input = def.GetObject("input");
			op.input_shape = FromAws(input.GetString("shape"));
			// The input reference's locationName/xmlNamespace name the root element of a
			// rest-xml request without a payload member (route53/s3control style); the
			// input shape's own fill in when the reference carries none - the same C2J
			// reference resolution the member merge above applies.
			if (input.KeyExists("locationName")) {
				op.input_location_name = FromAws(input.GetString("locationName"));
			}
			ParseXmlNamespace(input, op.input_xml_namespace, op.input_xml_namespace_prefix);
			auto target = model->shapes.find(op.input_shape);
			if (target != model->shapes.end()) {
				if (op.input_location_name.empty()) {
					op.input_location_name = target->second.shape_location_name;
				}
				if (op.input_xml_namespace.empty()) {
					op.input_xml_namespace = target->second.shape_xml_namespace;
					op.input_xml_namespace_prefix = target->second.shape_xml_namespace_prefix;
				}
			}
		}
		if (def.KeyExists("output")) {
			auto output = def.GetObject("output");
			op.output_shape = FromAws(output.GetString("shape"));
			if (output.KeyExists("resultWrapper")) {
				op.result_wrapper = FromAws(output.GetString("resultWrapper"));
			}
		}
		if (def.KeyExists("httpChecksumRequired") && def.GetBool("httpChecksumRequired")) {
			op.checksum_required = true;
		}
		if (def.KeyExists("httpChecksum")) {
			auto checksum = def.GetObject("httpChecksum");
			if (checksum.KeyExists("requestChecksumRequired") && checksum.GetBool("requestChecksumRequired")) {
				op.checksum_required = true;
			}
			if (checksum.KeyExists("requestAlgorithmMember")) {
				op.checksum_algorithm_member = FromAws(checksum.GetString("requestAlgorithmMember"));
			}
			if (checksum.KeyExists("requestValidationModeMember")) {
				op.checksum_validation_member = FromAws(checksum.GetString("requestValidationModeMember"));
			}
			if (checksum.KeyExists("responseAlgorithms") && checksum.GetObject("responseAlgorithms").IsListType()) {
				auto algorithms = checksum.GetArray("responseAlgorithms");
				for (size_t i = 0; i < algorithms.GetLength(); i++) {
					op.response_algorithms.push_back(FromAws(algorithms[i].AsString()));
				}
			}
		}
		if (def.KeyExists("endpoint")) {
			auto endpoint = def.GetObject("endpoint");
			if (endpoint.KeyExists("hostPrefix")) {
				op.host_prefix = FromAws(endpoint.GetString("hostPrefix"));
			}
		}
		if (def.KeyExists("authtype")) {
			auto authtype = FromAws(def.GetString("authtype"));
			op.auth_none = authtype == "none";
			op.unsigned_payload = authtype == "v4-unsigned-body";
		}
		if (def.KeyExists("unsignedPayload") && def.GetBool("unsignedPayload")) {
			op.unsigned_payload = true;
		}
		if (def.KeyExists("auth") && def.GetObject("auth").IsListType()) {
			auto auth = def.GetArray("auth");
			for (size_t i = 0; i < auth.GetLength(); i++) {
				if (FromAws(auth[i].AsString()) == "smithy.api#noAuth") {
					op.auth_none = true;
				}
			}
		}
		op.endpoint_operation = def.KeyExists("endpointoperation") && def.GetBool("endpointoperation");
		if (def.KeyExists("staticContextParams")) {
			for (const auto &entry : def.GetObject("staticContextParams").GetAllObjects()) {
				if (entry.second.IsObject() && entry.second.KeyExists("value")) {
					op.static_context_params.emplace_back(
					    FromAws(entry.first),
					    FromAws(entry.second.GetObject("value").Materialize().View().WriteCompact()));
				}
			}
		}
		if (def.KeyExists("operationContextParams")) {
			for (const auto &entry : def.GetObject("operationContextParams").GetAllObjectsOrdered()) {
				if (entry.second.IsObject() && entry.second.KeyExists("path")) {
					op.operation_context_params.emplace_back(FromAws(entry.first),
					                                         FromAws(entry.second.GetString("path")));
				}
			}
		}
		if (def.KeyExists("requestcompression") && def.GetObject("requestcompression").KeyExists("encodings")) {
			auto encodings = def.GetObject("requestcompression").GetArray("encodings");
			for (size_t i = 0; i < encodings.GetLength(); i++) {
				op.request_compression_encodings.push_back(FromAws(encodings[i].AsString()));
			}
		}
		CollectOperationGateTokens(op, def);
		model->operations[op.name] = std::move(op);
	}
	if (!paginators_json.empty()) {
		ParsePaginators(*model, paginators_json);
	}
	return std::move(model);
}

//===--------------------------------------------------------------------===//
// Cache
//===--------------------------------------------------------------------===//

//! Baked models only: immutable for the process lifetime, so one process-wide cache is
//! correct. External (models_source folder) models live in a PER-DATABASE cache instead -
//! see AwsExternalModelCache - because the folder's content is whatever THAT database's
//! filesystem serves; a process-global hit could hand one database another's model.
//! Neither cache is evicted when the setting changes: a model, once handed out, may still
//! be held by a running query, and a later switch back finds it again.
mutex model_cache_lock;
unordered_map<string, shared_ptr<const AwsServiceModel>> model_cache;

//! The per-database cache of external (models_source folder) models, in the database's ObjectCache.
struct AwsExternalModelCache : public ObjectCacheEntry {
	mutex lock;
	unordered_map<string, shared_ptr<const AwsServiceModel>> models;

	static string ObjectType() {
		return "aws_sdk_external_models";
	}
	string GetObjectType() override {
		return ObjectType();
	}
	optional_idx GetEstimatedCacheMemory() const override {
		return optional_idx(); // never evicted: a model, once handed out, stays valid
	}
};

optional_ptr<const BakedAwsModel> FindBakedModel(const string &service) {
	for (idx_t i = 0; i < BAKED_AWS_MODEL_COUNT; i++) {
		if (StringUtil::CIEquals(BAKED_AWS_MODELS[i]->service, service)) {
			return BAKED_AWS_MODELS[i];
		}
	}
	return nullptr;
}

//! The services of the CONFIGURED source only: the baked set for 'baked', the folder's
//! service directories for a folder source - never a union, because the source is the
//! whole model set.
vector<string> KnownServices(optional_ptr<FileSystem> fs, const string &models_source) {
	vector<string> result;
	if (!models_source.empty() && models_source != "baked") {
		if (fs && fs->DirectoryExists(models_source)) {
			fs->ListFiles(models_source, [&](const string &name, bool is_dir) {
				// A directory is a service only when some api version carries the model
				// (botocore list_available_services) - never suggest an unloadable name.
				if (is_dir && !LatestApiVersionDir(*fs, fs->JoinPath(models_source, name)).empty()) {
					result.push_back(name);
				}
			});
		}
		return result;
	}
	for (idx_t i = 0; i < BAKED_AWS_MODEL_COUNT; i++) {
		result.push_back(BAKED_AWS_MODELS[i]->service);
	}
	return result;
}

} // namespace

//! True when the api-version directory carries '<type>.json' in either accepted form
//! (plain, or gzipped as pip-installed botocore ships its models).
static bool AwsModelFileExists(FileSystem &fs, const string &version_dir, const string &type_name) {
	return fs.FileExists(fs.JoinPath(version_dir, type_name + ".json")) ||
	       fs.FileExists(fs.JoinPath(version_dir, type_name + ".json.gz"));
}

string LatestApiVersionDir(FileSystem &fs, const string &service_dir) {
	// botocore's determine_latest_version: the newest api-version directory that actually
	// carries the service model - one holding only paginators or waiters does not count.
	string latest;
	fs.ListFiles(service_dir, [&](const string &name, bool is_dir) {
		if (is_dir && name > latest && AwsModelFileExists(fs, fs.JoinPath(service_dir, name), "service-2")) {
			latest = name;
		}
	});
	return latest;
}

string ReadWholeFile(FileSystem &fs, const string &path) {
	auto handle = fs.OpenFile(path, FileFlags::FILE_FLAGS_READ);
	auto size = NumericCast<idx_t>(handle->GetFileSize());
	string result;
	result.resize(size);
	handle->Read(&result[0], size, 0);
	return result;
}

//! Inflate one gzip member. windowBits 16+MAX_WBITS accepts the gzip container only -
//! exactly what botocore's gzip.open reads; a zlib- or raw-deflate stream is refused.
//! Only the first member is read (botocore's gzip.open would concatenate members, but
//! every real model artifact is single-member).
static string GunzipText(const string &compressed, const string &path) {
	z_stream zs {};
	auto rc = inflateInit2(&zs, 16 + MAX_WBITS);
	if (rc != Z_OK) {
		throw InternalException("failed to initialize zlib for '%s' (inflateInit2 rc %d)", path, rc);
	}
	// zlib's next_in is non-const unless ZLIB_CONST is defined; inflate never writes it.
	zs.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(compressed.data()));
	zs.avail_in = NumericCast<uInt>(compressed.size());
	// The gzip trailer ends in ISIZE, the uncompressed size mod 2^32: the right first
	// allocation for model files. The trailer is part of the (user-supplied) file, so it is
	// only a hint: clamp it to deflate's maximum expansion of the bytes actually read
	// (1032:1), or a trailer forged to 0xFFFFFFFF would zero-fill 4 GiB here before the
	// stream is even looked at. The growth loop below covers a trailer that lies small.
	uint64_t size_hint = 0;
	if (compressed.size() >= 4) {
		auto trailer = reinterpret_cast<const unsigned char *>(compressed.data() + compressed.size() - 4);
		size_hint = uint64_t(trailer[0]) | (uint64_t(trailer[1]) << 8) | (uint64_t(trailer[2]) << 16) |
		            (uint64_t(trailer[3]) << 24);
		size_hint = MinValue<uint64_t>(size_hint, uint64_t(compressed.size()) * 1032);
	}
	string result;
	result.resize(MaxValue<uint64_t>(size_hint, 64));
	while (true) {
		zs.next_out = reinterpret_cast<Bytef *>(&result[zs.total_out]);
		zs.avail_out = NumericCast<uInt>(result.size() - zs.total_out);
		rc = inflate(&zs, Z_NO_FLUSH);
		if (rc == Z_STREAM_END) {
			break;
		}
		if ((rc == Z_OK || rc == Z_BUF_ERROR) && zs.avail_out == 0) {
			result.resize(result.size() * 2);
			continue;
		}
		// Models are user input (models_source): a broken file is an input error, never INTERNAL.
		bool truncated = rc == Z_OK || rc == Z_BUF_ERROR;
		inflateEnd(&zs);
		throw InvalidInputException("failed to decompress '%s': %s", path,
		                            truncated ? "truncated gzip stream" : "not a valid gzip stream");
	}
	result.resize(zs.total_out);
	inflateEnd(&zs);
	return result;
}

//! Read a model file ("service-2", "paginators-1", ...) from an api-version directory:
//! '<type>.json' first, then '<type>.json.gz' inflated - botocore JSONFileLoader.load_file's
//! probe order (loaders.py _JSON_OPEN_METHODS), so a directory carrying both forms reads the
//! same file here and under botocore. Returns the path read, "" when neither form exists.
static string TryReadAwsModelFile(FileSystem &fs, const string &version_dir, const string &type_name, string &out) {
	auto plain = fs.JoinPath(version_dir, type_name + ".json");
	if (fs.FileExists(plain)) {
		out = ReadWholeFile(fs, plain);
		return plain;
	}
	auto gz = fs.JoinPath(version_dir, type_name + ".json.gz");
	if (fs.FileExists(gz)) {
		out = GunzipText(ReadWholeFile(fs, gz), gz);
		return gz;
	}
	return string();
}

//! Read a model file and apply its '<type>.sdk-extras.json[.gz]' overlay when the version
//! directory carries one, exactly as botocore's loader does (loaders.py: load_service_model
//! runs every '<type>.<extras_type>-extras' file - the built-in extras type is 'sdk' -
//! through ExtrasProcessor._process, which deep-merges the file's "merge" object over the
//! model). pack_aws_models.py folds the same overlays into the baked blobs, so a service
//! reads identically baked and from a folder. Returns the model file's path, "" when absent.
static string ReadAwsModelFileWithExtras(FileSystem &fs, const string &version_dir, const string &type_name,
                                         string &out) {
	auto path = TryReadAwsModelFile(fs, version_dir, type_name, out);
	if (path.empty()) {
		return path;
	}
	string extras_text;
	auto extras_path = TryReadAwsModelFile(fs, version_dir, type_name + ".sdk-extras", extras_text);
	if (extras_path.empty()) {
		return path;
	}
	auto extras = ParseJson(extras_text, extras_path.c_str());
	auto merge = extras.View();
	if (!merge.KeyExists("merge") || !merge.GetObject("merge").IsObject()) {
		// botocore processes only the "merge" key; an extras file without one changes nothing.
		return path;
	}
	auto model_doc = ParseJson(out, path.c_str());
	model_doc.DeepMerge(merge.GetObject("merge"));
	out = FromAws(model_doc.View().WriteCompact());
	return path;
}

string InflateBakedAwsBlob(const BakedAwsBlob &blob) {
	// A blob is split into string-literal chunks (aws_baked_models.hpp explains why), so
	// stream them through one z_stream rather than reassembling a contiguous buffer.
	string result;
	result.resize(blob.uncompressed_size);
	z_stream zs {};
	auto rc = inflateInit(&zs);
	if (rc != Z_OK) {
		throw InternalException("failed to decompress a baked AWS service model (inflateInit rc %d)", rc);
	}
	zs.next_out = reinterpret_cast<Bytef *>(&result[0]);
	zs.avail_out = blob.uncompressed_size;
	uint32_t remaining = blob.compressed_size;
	for (uint32_t i = 0; i < blob.chunk_count && rc == Z_OK; i++) {
		auto len = MinValue<uint32_t>(remaining, BAKED_AWS_CHUNK_BYTES);
		// zlib's next_in is non-const unless ZLIB_CONST is defined; inflate never writes it.
		zs.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(blob.chunks[i]));
		zs.avail_in = len;
		remaining -= len;
		rc = inflate(&zs, i + 1 == blob.chunk_count ? Z_FINISH : Z_NO_FLUSH);
	}
	auto total_out = zs.total_out;
	inflateEnd(&zs);
	if (rc != Z_STREAM_END || total_out != blob.uncompressed_size) {
		throw InternalException("failed to decompress a baked AWS service model (zlib rc %d)", rc);
	}
	return result;
}

//===--------------------------------------------------------------------===//
// AwsServiceModel
//===--------------------------------------------------------------------===//

//! The pre-contract kebab form: diverges from botocore's xform_name on trailing
//! acronym+s names ('ListClientMetadataURLs' -> 'list-client-metadata-ur-ls') and on the
//! special-cased names (iSCSI, HITs, OAuth2, ...). It was the only kebab spelling
//! RequireOperation accepted before cli_name existed, so it stays accepted there as a
//! legacy alias. Lookup-only: nothing may EMIT this form - emit AwsXformName.
static string LegacyOperationKebab(const string &name) {
	auto is_upper = [](char c) {
		return c >= 'A' && c <= 'Z';
	};
	auto is_lower = [](char c) {
		return c >= 'a' && c <= 'z';
	};
	string result;
	for (idx_t i = 0; i < name.size(); i++) {
		char c = name[i];
		if (is_upper(c) && i > 0) {
			char prev = name[i - 1];
			bool next_is_lower = i + 1 < name.size() && is_lower(name[i + 1]);
			if (!is_upper(prev) || next_is_lower) {
				if (prev != '-') {
					result += '-';
				}
			}
		}
		result += StringUtil::CharacterToLower(c);
	}
	return result;
}

string AwsXformName(const string &name, char separator) {
	// botocore pre-seeds its _xform_cache with hand-maintained special cases (iSCSI,
	// PartiQL, OAuth2, WhatsApp, OTel, HITs - botocore/__init__.py); the algorithm below
	// would split them differently. Mirrored verbatim from botocore 1.45.9, stored in the
	// '-' form. A botocore bump that grows the table must be mirrored here.
	static const unordered_map<string, string> SPECIAL_CASES = {
	    {"CreateCachediSCSIVolume", "create-cached-iscsi-volume"},
	    {"DescribeCachediSCSIVolumes", "describe-cached-iscsi-volumes"},
	    {"DescribeStorediSCSIVolumes", "describe-stored-iscsi-volumes"},
	    {"CreateStorediSCSIVolume", "create-stored-iscsi-volume"},
	    {"ListHITsForQualificationType", "list-hits-for-qualification-type"},
	    {"ExecutePartiQLStatement", "execute-partiql-statement"},
	    {"ExecutePartiQLTransaction", "execute-partiql-transaction"},
	    {"ExecutePartiQLBatch", "execute-partiql-batch"},
	    {"CreateOAuth2Token", "create-oauth2-token"},
	    {"CreateOAuth2TokenWithIAM", "create-oauth2-token-with-iam"},
	    {"IntrospectOAuth2TokenWithIAM", "introspect-oauth2-token-with-iam"},
	    {"RevokeOAuth2TokenWithIAM", "revoke-oauth2-token-with-iam"},
	    {"AssociateWhatsAppBusinessAccount", "associate-whatsapp-business-account"},
	    {"CreateWhatsAppDataset", "create-whatsapp-dataset"},
	    {"CreateWhatsAppFlow", "create-whatsapp-flow"},
	    {"CreateWhatsAppMessageTemplate", "create-whatsapp-message-template"},
	    {"CreateWhatsAppMessageTemplateFromLibrary", "create-whatsapp-message-template-from-library"},
	    {"CreateWhatsAppMessageTemplateMedia", "create-whatsapp-message-template-media"},
	    {"DeleteWhatsAppFlow", "delete-whatsapp-flow"},
	    {"DeleteWhatsAppUsername", "delete-whatsapp-username"},
	    {"DeleteWhatsAppMessageMedia", "delete-whatsapp-message-media"},
	    {"DeleteWhatsAppMessageTemplate", "delete-whatsapp-message-template"},
	    {"DeprecateWhatsAppFlow", "deprecate-whatsapp-flow"},
	    {"DisassociateWhatsAppBusinessAccount", "disassociate-whatsapp-business-account"},
	    {"GetLinkedWhatsAppBusinessAccount", "get-linked-whatsapp-business-account"},
	    {"GetLinkedWhatsAppBusinessAccountPhoneNumber", "get-linked-whatsapp-business-account-phone-number"},
	    {"GetOTelEnrichment", "get-otel-enrichment"},
	    {"GetWhatsAppBusinessPublicKey", "get-whatsapp-business-public-key"},
	    {"GetWhatsAppCallPermission", "get-whatsapp-call-permission"},
	    {"GetWhatsAppFlow", "get-whatsapp-flow"},
	    {"GetWhatsAppFlowPreview", "get-whatsapp-flow-preview"},
	    {"GetWhatsAppMessageMedia", "get-whatsapp-message-media"},
	    {"GetWhatsAppMessageTemplate", "get-whatsapp-message-template"},
	    {"ListLinkedWhatsAppBusinessAccounts", "list-linked-whatsapp-business-accounts"},
	    {"ListWhatsAppFlowAssets", "list-whatsapp-flow-assets"},
	    {"ListWhatsAppFlows", "list-whatsapp-flows"},
	    {"ListWhatsAppMessageTemplates", "list-whatsapp-message-templates"},
	    {"ListWhatsAppTemplateLibrary", "list-whatsapp-template-library"},
	    {"ListWhatsAppUsernameSuggestions", "list-whatsapp-username-suggestions"},
	    {"PostWhatsAppMessageMedia", "post-whatsapp-message-media"},
	    {"PublishWhatsAppFlow", "publish-whatsapp-flow"},
	    {"PutWhatsAppBusinessPublicKey", "put-whatsapp-business-public-key"},
	    {"PutWhatsAppBusinessAccountEventDestinations", "put-whatsapp-business-account-event-destinations"},
	    {"SendWhatsAppConversionEvent", "send-whatsapp-conversion-event"},
	    {"SendWhatsAppMessage", "send-whatsapp-message"},
	    {"SendWhatsAppCallEvent", "send-whatsapp-call-event"},
	    {"StartOTelEnrichment", "start-otel-enrichment"},
	    {"StopOTelEnrichment", "stop-otel-enrichment"},
	    {"UpdateOTelEnrichment", "update-otel-enrichment"},
	    {"UpdateWhatsAppFlow", "update-whatsapp-flow"},
	    {"UpdateWhatsAppFlowAssets", "update-whatsapp-flow-assets"},
	    {"UpdateLinkedWhatsAppBusinessAccountPhoneNumber", "update-linked-whatsapp-business-account-phone-number"},
	    {"UpdateWhatsAppMessageTemplate", "update-whatsapp-message-template"},
	    {"UpdateWhatsAppUsername", "update-whatsapp-username"},
	};
	auto special = SPECIAL_CASES.find(name);
	if (special != SPECIAL_CASES.end()) {
		auto result = special->second;
		if (separator != '-') {
			std::replace(result.begin(), result.end(), '-', separator);
		}
		return result;
	}
	// botocore's xform_name, step for step, as linear scans with regex-sub semantics
	// (leftmost, non-overlapping; scanning resumes after each match) - std::regex was the
	// hot spot of the contract functions. A name already containing the separator is
	// returned unchanged (botocore treats it as already transformed).
	if (name.find(separator) != string::npos) {
		return name;
	}
	auto is_upper = [](char c) {
		return c >= 'A' && c <= 'Z';
	};
	auto is_lower = [](char c) {
		return c >= 'a' && c <= 'z';
	};
	auto is_lower_or_digit = [](char c) {
		return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
	};
	auto working = name;
	// re.search('[A-Z]{2,}s$'): a trailing acronym + plural-s becomes one word
	// ('GatewayARNs' -> 'Gateway' + sep + 'arns', never 'gateway-ar-ns').
	if (working.size() >= 3 && working.back() == 's') {
		auto run_end = working.size() - 1; // the final 's'
		auto run_start = run_end;
		while (run_start > 0 && is_upper(working[run_start - 1])) {
			run_start--;
		}
		if (run_end - run_start >= 2) {
			working = working.substr(0, run_start) + separator + StringUtil::Lower(working.substr(run_start));
		}
	}
	// re.sub('(.)([A-Z][a-z]+)', r'\1<sep>\2')
	string first_pass;
	first_pass.reserve(working.size() + 8);
	idx_t i = 0;
	while (i < working.size()) {
		if (i + 2 < working.size() && is_upper(working[i + 1]) && is_lower(working[i + 2])) {
			auto run_end = i + 2;
			while (run_end < working.size() && is_lower(working[run_end])) {
				run_end++;
			}
			first_pass += working[i];
			first_pass += separator;
			first_pass.append(working, i + 1, run_end - (i + 1));
			i = run_end;
		} else {
			first_pass += working[i++];
		}
	}
	// re.sub('([a-z0-9])([A-Z])', r'\1<sep>\2'), then lower.
	string result;
	result.reserve(first_pass.size() + 8);
	i = 0;
	while (i < first_pass.size()) {
		if (i + 1 < first_pass.size() && is_lower_or_digit(first_pass[i]) && is_upper(first_pass[i + 1])) {
			result += first_pass[i];
			result += separator;
			result += first_pass[i + 1];
			i += 2;
		} else {
			result += first_pass[i++];
		}
	}
	return StringUtil::Lower(result);
}

AwsRawModelFiles ReadAwsRawModelFiles(ClientContext &context, const AwsServiceModel &model) {
	AwsRawModelFiles result;
	if (model.source_path.empty()) {
		auto baked = FindBakedModel(model.service_name);
		if (!baked) {
			throw InternalException("AWS service model '%s' has no source path and is not baked", model.service_name);
		}
		result.api_version = baked->api_version;
		result.service_json = Inflate(baked->service_model);
		if (baked->paginators.chunks) {
			result.paginators_json = Inflate(baked->paginators);
		}
		if (baked->waiters.chunks) {
			result.waiters_json = Inflate(baked->waiters);
		}
		if (baked->ruleset.chunks) {
			result.ruleset_json = Inflate(baked->ruleset);
		}
		return result;
	}
	auto &fs = FileSystem::GetFileSystem(context);
	auto service_dir = fs.JoinPath(model.source_path, StringUtil::Lower(model.service_name));
	auto version = LatestApiVersionDir(fs, service_dir);
	if (version.empty()) {
		throw InvalidInputException("AWS service model '%s' was loaded from '%s', which no longer has an "
		                            "api-version directory",
		                            model.service_name, service_dir);
	}
	result.api_version = version;
	auto version_dir = fs.JoinPath(service_dir, version);
	ReadAwsModelFileWithExtras(fs, version_dir, "service-2", result.service_json);
	ReadAwsModelFileWithExtras(fs, version_dir, "paginators-1", result.paginators_json);
	ReadAwsModelFileWithExtras(fs, version_dir, "waiters-2", result.waiters_json);
	ReadAwsModelFileWithExtras(fs, version_dir, "endpoint-rule-set-1", result.ruleset_json);
	return result;
}

const AwsOperation &AwsServiceModel::RequireOperation(const string &op_name) const {
	// Accept the model's PascalCase name directly (case-insensitively) ...
	auto direct = operations.find(op_name);
	if (direct != operations.end()) {
		return direct->second;
	}
	// ... and the CLI's kebab-case form: the botocore xform_name the contract emits as
	// cli_name (every emitted cli_name must resolve back here), plus the legacy spelling
	// that was the only accepted kebab form before cli_name existed.
	auto lowered = StringUtil::Lower(op_name);
	for (const auto &entry : operations) {
		if (AwsXformName(entry.second.name) == lowered || LegacyOperationKebab(entry.second.name) == lowered) {
			return entry.second;
		}
	}
	vector<string> candidates;
	for (const auto &entry : operations) {
		candidates.push_back(AwsXformName(entry.second.name));
	}
	throw InvalidInputException("unknown operation '%s' for AWS service '%s'%s", op_name, service_name,
	                            StringUtil::CandidatesErrorMessage(candidates, lowered, "Did you mean"));
}

const AwsShape &AwsServiceModel::RequireShape(const string &shape_name) const {
	auto it = shapes.find(shape_name);
	if (it == shapes.end()) {
		// An input error, not an internal one: models are user input via models_source, so a
		// dangling reference must not invalidate the instance. For a baked model this is a
		// build bug, and a loud input error surfaces it just as well.
		throw InvalidInputException("AWS service model '%s' references undefined shape '%s'", service_name, shape_name);
	}
	return it->second;
}

optional_ptr<const AwsPaginator> AwsServiceModel::FindPaginator(const string &operation_name) const {
	auto it = paginators.find(operation_name);
	if (it == paginators.end() || !it->second.supported) {
		return nullptr;
	}
	return &it->second;
}

bool AwsServiceModel::HasUninterpretablePaginator(const string &operation_name) const {
	auto it = paginators.find(operation_name);
	return it != paginators.end() && !it->second.supported;
}

AwsPaginator AwsConventionPaginator(const AwsServiceModel &model, const AwsOperation &operation) {
	AwsPaginator result;
	// Only for operations WITHOUT a paginators-1 entry: a modelled entry - interpretable
	// or not - is botocore's word on how (or whether) the operation paginates. botocore
	// itself has NO convention fallback (can_paginate() is false for these operations);
	// paginating them is a deliberate, documented divergence, opted out of with
	// options.paginate := false.
	if (model.paginators.find(operation.name) != model.paginators.end()) {
		return result;
	}
	if (operation.input_shape.empty() || operation.output_shape.empty()) {
		return result;
	}
	auto in_it = model.shapes.find(operation.input_shape);
	auto out_it = model.shapes.find(operation.output_shape);
	if (in_it == model.shapes.end() || out_it == model.shapes.end()) {
		return result;
	}
	auto &input_shape = in_it->second;
	auto &output_shape = out_it->second;
	auto member_of_type = [&](const AwsShape &shape, const char *name, AwsShapeType type) -> const AwsMember * {
		for (auto &member : shape.members) {
			if (member.name != name) {
				continue;
			}
			auto target = model.shapes.find(member.shape);
			if (target != model.shapes.end() && target->second.type == type) {
				return &member;
			}
			return nullptr;
		}
		return nullptr;
	};
	// The token convention: a STRING token member in the input, answered by the matching
	// STRING member in the output (Marker-style listings answer with NextMarker).
	struct TokenPair {
		const char *input;
		const char *output;
		const char *output_fallback;
	};
	static constexpr TokenPair TOKEN_PAIRS[] = {
	    {"NextToken", "NextToken", nullptr},
	    {"nextToken", "nextToken", nullptr},
	    {"Marker", "NextMarker", "Marker"},
	    {"ContinuationToken", "NextContinuationToken", "ContinuationToken"},
	};
	for (auto &pair : TOKEN_PAIRS) {
		if (!member_of_type(input_shape, pair.input, AwsShapeType::STRING)) {
			continue;
		}
		if (member_of_type(output_shape, pair.output, AwsShapeType::STRING)) {
			result.input_token = pair.input;
			result.output_token = pair.output;
			break;
		}
		if (pair.output_fallback && member_of_type(output_shape, pair.output_fallback, AwsShapeType::STRING)) {
			result.input_token = pair.input;
			result.output_token = pair.output_fallback;
			break;
		}
	}
	if (result.input_token.empty()) {
		return result;
	}
	// A page-size limit must exist - without one the token pair may not be a listing at all.
	const AwsMember *limit = member_of_type(input_shape, "MaxResults", AwsShapeType::INTEGER);
	if (!limit) {
		limit = member_of_type(input_shape, "maxResults", AwsShapeType::INTEGER);
	}
	if (!limit) {
		limit = member_of_type(input_shape, "MaxResults", AwsShapeType::LONG);
	}
	if (!limit) {
		limit = member_of_type(input_shape, "maxResults", AwsShapeType::LONG);
	}
	if (!limit) {
		return result;
	}
	result.limit_key = limit->name;
	// The listing itself: exactly ONE top-level list member in the output. Zero or several
	// means the shape of the result is not the convention this fallback understands.
	for (auto &member : output_shape.members) {
		auto target = model.shapes.find(member.shape);
		if (target == model.shapes.end() || target->second.type != AwsShapeType::LIST) {
			continue;
		}
		if (!result.result_keys.empty()) {
			result.result_keys.clear();
			return result;
		}
		result.result_keys.push_back(member.name);
	}
	if (result.result_keys.empty()) {
		return result;
	}
	result.supported = true;
	return result;
}

string AwsServiceModel::SigningName() const {
	return signing_name.empty() ? endpoint_prefix : signing_name;
}

//===--------------------------------------------------------------------===//
// Loading
//===--------------------------------------------------------------------===//

void CheckAwsModelsSourceSpelling(const string &value, const string &where) {
	if (value.empty()) {
		throw InvalidInputException("%s must be 'baked' (the models compiled into the extension), 'cli' (the AWS CLI / "
		                            "botocore model search path: ~/.aws/models, the AWS_DATA_PATH folders, then the "
		                            "installed CLI's own data directory), or a botocore-layout folder "
		                            "(<folder>/<service>/<api-version>/service-2.json)",
		                            where);
	}
}

string NormalizeAwsModelsSource(FileSystem &fs, const string &value, const string &where) {
	CheckAwsModelsSourceSpelling(value, where);
	if (StringUtil::CIEquals(value, "baked")) {
		return "baked";
	}
	if (StringUtil::CIEquals(value, "cli")) {
		// The canonical keyword; the search path behind it is resolved where a database is
		// at hand - at SET, or at a per-call 'cli' first use (AwsCliModelsSearchPath).
		return "cli";
	}
	auto path = fs.ExpandPath(value);
	// A URL-shaped path (s3://...) is already absolute; everything else resolves against the
	// process working directory, so the cache key does not move with a later chdir.
	if (!fs.IsPathAbsolute(path) && path.find("://") == string::npos) {
		path = fs.JoinPath(FileSystem::GetWorkingDirectory(), path);
	}
	if (!fs.DirectoryExists(path)) {
		throw InvalidInputException("%s: '%s' is not an existing folder; expected 'baked', 'cli' or a botocore-layout "
		                            "folder (<folder>/<service>/<api-version>/service-2.json)",
		                            where, value);
	}
	return path;
}

//! The parent directory of a path, by the last separator; "" when there is none.
static string ParentDirectory(const string &path) {
	auto pos = path.find_last_of("/\\");
	return pos == string::npos ? string() : path.substr(0, pos);
}

//! Resolve symlinks (the `aws` on PATH is usually a symlink into the CLI v2 install,
//! whose data directory sits next to the real binary, not next to the link).
static string ResolveSymlinks(const string &path) {
#ifndef _WIN32
	char resolved[PATH_MAX];
	if (realpath(path.c_str(), resolved)) {
		return string(resolved);
	}
#endif
	return path;
}

//! Find the installed AWS CLI's model data: the first `aws` executable on PATH that has
//! `awscli/botocore/data` next to it - the CLI v2 layout (<install>/dist/aws with
//! <install>/dist/awscli/botocore/data), both for the official installers and the Windows
//! MSI. An `aws` without that directory (a v1 CLI: a Python script using the pip botocore)
//! does not end the scan - a later PATH entry may hold the v2 install. Every location
//! probed lands in `probed` for the not-found error.
static string FindAwsCliModelsDir(FileSystem &fs, vector<string> &probed) {
#ifdef _WIN32
	const char path_separator = ';';
	const vector<string> exe_names {"aws.exe", "aws.cmd"};
#else
	const char path_separator = ':';
	const vector<string> exe_names {"aws"};
#endif
	auto path_env = FileSystem::GetEnvVariable("PATH");
	for (auto &dir : StringUtil::Split(path_env, path_separator)) {
		if (dir.empty()) {
			continue;
		}
		for (auto &exe_name : exe_names) {
			auto exe = fs.JoinPath(dir, exe_name);
			if (!fs.FileExists(exe)) {
				continue;
			}
			for (auto &binary : {ResolveSymlinks(exe), exe}) {
				auto parent = ParentDirectory(binary);
				if (parent.empty()) {
					continue;
				}
				auto data = fs.JoinPath(fs.JoinPath(fs.JoinPath(parent, "awscli"), "botocore"), "data");
				if (std::find(probed.begin(), probed.end(), data) != probed.end()) {
					continue;
				}
				probed.push_back(data);
				if (fs.DirectoryExists(data)) {
					return data;
				}
			}
		}
	}
	return string();
}

vector<string> ResolveAwsCliModelsSearchPath(FileSystem &fs, const string &where) {
	vector<string> entries;
	// botocore's Loader search path, in its order: ~/.aws/models (CUSTOMER_DATA_PATH) ...
	entries.push_back(fs.ExpandPath("~/.aws/models"));
	// ... then each AWS_DATA_PATH entry; a relative entry binds to the working directory
	// NOW, so the resolved path does not move with a later chdir.
#ifdef _WIN32
	const char path_separator = ';';
#else
	const char path_separator = ':';
#endif
	for (auto &entry : StringUtil::Split(FileSystem::GetEnvVariable("AWS_DATA_PATH"), path_separator)) {
		if (entry.empty()) {
			continue;
		}
		auto path = fs.ExpandPath(entry);
		if (!fs.IsPathAbsolute(path)) {
			path = fs.JoinPath(FileSystem::GetWorkingDirectory(), path);
		}
		entries.push_back(path);
	}
	// ... and where botocore's BUILTIN_DATA_PATH would be, the installed CLI's own data
	// directory. 'cli' promises the CLI's models, so no installed CLI refuses the value
	// outright - the pip botocore package's data directory is deliberately NOT probed
	// (point a folder source at it instead).
	vector<string> probed;
	auto cli_data = FindAwsCliModelsDir(fs, probed);
	if (cli_data.empty()) {
		throw InvalidInputException(
		    "%s = 'cli' reads models the way the AWS CLI does - ~/.aws/models, the AWS_DATA_PATH folders, then the "
		    "installed CLI's own data directory - but no installed CLI was found (probed: %s). Install the AWS CLI "
		    "v2, or use 'baked' or a botocore-layout folder",
		    where, probed.empty() ? string("no 'aws' executable on PATH") : StringUtil::Join(probed, ", "));
	}
	entries.push_back(cli_data);
	return entries;
}

namespace {

//! The per-database snapshot of the 'cli' search path: taken when the setting is SET (so
//! relative AWS_DATA_PATH entries bind to the cwd at SET, and a missing CLI fails the SET),
//! or at a per-call 'cli' first use; every SET to 'cli' re-resolves it.
struct AwsCliSearchPathCache : public ObjectCacheEntry {
	mutex lock;
	bool resolved = false;
	vector<string> entries;

	static string ObjectType() {
		return "aws_cli_models_search_path";
	}
	string GetObjectType() override {
		return ObjectType();
	}
	optional_idx GetEstimatedCacheMemory() const override {
		return optional_idx(); // a handful of paths; never evicted
	}
};

} // namespace

void StoreAwsCliModelsSearchPath(ClientContext &context, vector<string> entries) {
	auto cache =
	    ObjectCache::GetObjectCache(context).GetOrCreate<AwsCliSearchPathCache>(AwsCliSearchPathCache::ObjectType());
	lock_guard<mutex> guard(cache->lock);
	cache->entries = std::move(entries);
	cache->resolved = true;
}

vector<string> AwsCliModelsSearchPath(ClientContext &context) {
	auto cache =
	    ObjectCache::GetObjectCache(context).GetOrCreate<AwsCliSearchPathCache>(AwsCliSearchPathCache::ObjectType());
	lock_guard<mutex> guard(cache->lock);
	if (!cache->resolved) {
		auto &fs = FileSystem::GetFileSystem(context);
		cache->entries = ResolveAwsCliModelsSearchPath(fs, "models source");
		cache->resolved = true;
	}
	return cache->entries;
}

string ResolveAwsModelsSource(ClientContext &context, const string &per_call_source) {
	if (!per_call_source.empty()) {
		return per_call_source;
	}
	Value setting;
	if (context.TryGetCurrentSetting("aws_sdk_models_source", setting) && !setting.IsNull()) {
		return StringValue::Get(setting);
	}
	return string();
}

//! Load `service` from ONE botocore-layout folder root, through the per-database cache: a
//! cached model wins; otherwise the folder is read, parsed and patched, and the parse is
//! inserted first-insert-wins - two threads that both missed parse the same model and the
//! loser adopts the winner's instance, so a model, once handed out, is never replaced and
//! anything derived from it (or keyed by it) stays valid for the cache's lifetime.
//! Returns nullptr when the root does not carry the service.
static shared_ptr<const AwsServiceModel> TryLoadAwsFolderModel(FileSystem &fs, AwsExternalModelCache &cache,
                                                               const string &root, const string &service_lower) {
	auto key = root + ":" + service_lower;
	{
		lock_guard<mutex> guard(cache.lock);
		auto it = cache.models.find(key);
		if (it != cache.models.end()) {
			return it->second;
		}
	}
	auto service_dir = fs.JoinPath(root, service_lower);
	if (!fs.DirectoryExists(service_dir)) {
		return nullptr;
	}
	// LatestApiVersionDir only reports a version that carries a service model, in one of
	// the two accepted forms.
	auto version = LatestApiVersionDir(fs, service_dir);
	if (version.empty()) {
		return nullptr;
	}
	auto version_dir = fs.JoinPath(service_dir, version);
	string service_json;
	auto service_json_path = ReadAwsModelFileWithExtras(fs, version_dir, "service-2", service_json);
	string paginators_json;
	ReadAwsModelFileWithExtras(fs, version_dir, "paginators-1", paginators_json);
	auto parsed = ParseServiceModel(service_lower, service_json, paginators_json, service_json_path);
	string ruleset_json;
	if (!ReadAwsModelFileWithExtras(fs, version_dir, "endpoint-rule-set-1", ruleset_json).empty()) {
		parsed->endpoint_ruleset_json = std::move(ruleset_json);
	}
	parsed->source_path = root;
	// The overlay's model_patches: applied at load, before anything else reads the model,
	// keyed by service name like everything else in the overlay.
	ApplyAwsModelPatches(*parsed);
	lock_guard<mutex> guard(cache.lock);
	auto inserted = cache.models.emplace(key, std::move(parsed));
	return inserted.first->second;
}

shared_ptr<const AwsServiceModel> LoadAwsServiceModel(ClientContext &context, const string &service,
                                                      const string &models_source) {
	auto &fs = FileSystem::GetFileSystem(context);
	// "" is the C++ callers' "nothing configured" spelling; the SQL surfaces never pass it.
	auto source =
	    models_source.empty() ? string("baked") : NormalizeAwsModelsSource(fs, models_source, "models source");
	auto service_lower = StringUtil::Lower(service);

	// Shared by every error below: candidates come from the configured source only; with
	// ~445 baked services, listing every name would drown the message, so only near-misses
	// print. The configured source is the whole model set - no source falls back to the
	// baked models, so a service absent from it is unknown even when a baked model exists.
	auto candidates_message = [&](const vector<string> &candidates) {
		return StringUtil::CandidatesErrorMessage(candidates, service_lower, "Did you mean");
	};

	if (source == "baked") {
		auto baked_cache_key = string("\x01") + "baked:" + service_lower;
		{
			lock_guard<mutex> guard(model_cache_lock);
			auto it = model_cache.find(baked_cache_key);
			if (it != model_cache.end()) {
				return it->second;
			}
		}
		auto baked_model = FindBakedModel(service);
		if (!baked_model) {
			throw InvalidInputException(
			    "unknown AWS service '%s'%s.\n%llu services are built in; other services need a botocore 'data' "
			    "folder, via options.models_source or SET aws_sdk_models_source",
			    service, candidates_message(KnownServices(&fs, source)),
			    static_cast<unsigned long long>(BAKED_AWS_MODEL_COUNT));
		}
		auto service_json = Inflate(baked_model->service_model);
		string paginators_json;
		if (baked_model->paginators.chunks) {
			paginators_json = Inflate(baked_model->paginators);
		}
		auto parsed = ParseServiceModel(baked_model->service, service_json, paginators_json, "the baked models");
		if (baked_model->ruleset.chunks) {
			parsed->endpoint_ruleset_json = Inflate(baked_model->ruleset);
		}
		ApplyAwsModelPatches(*parsed);
		// First insert wins, exactly like the folder cache (TryLoadAwsFolderModel).
		lock_guard<mutex> guard(model_cache_lock);
		auto inserted = model_cache.emplace(baked_cache_key, std::move(parsed));
		return inserted.first->second;
	}

	// External models are scoped to the DATABASE that supplied them: folders are read
	// through this database's filesystem, and their content is this database's business.
	auto external_cache =
	    ObjectCache::GetObjectCache(context).GetOrCreate<AwsExternalModelCache>("aws_sdk_external_models");

	if (source == "cli") {
		// The first search-path folder that carries the service wins, in botocore's order;
		// the per-root caches are the same ones a folder source uses, so 'cli' and a folder
		// configured to one of its entries share models.
		auto roots = AwsCliModelsSearchPath(context);
		for (auto &root : roots) {
			auto model = TryLoadAwsFolderModel(fs, *external_cache, root, service_lower);
			if (model) {
				return model;
			}
		}
		set<string> seen;
		vector<string> candidates;
		for (auto &root : roots) {
			for (auto &name : KnownServices(&fs, root)) {
				if (seen.insert(name).second) {
					candidates.push_back(name);
				}
			}
		}
		throw InvalidInputException(
		    "unknown AWS service '%s'%s.\nThe configured 'cli' search path (%s) is the only model source: a service "
		    "none of its folders contain is unknown, built-in services included (SET aws_sdk_models_source = 'baked' "
		    "restores the built-in set)",
		    service, candidates_message(candidates), StringUtil::Join(roots, ", "));
	}

	auto model = TryLoadAwsFolderModel(fs, *external_cache, source, service_lower);
	if (!model) {
		throw InvalidInputException(
		    "unknown AWS service '%s'%s.\nThe models source '%s' is the only model source: a service it does not "
		    "contain is unknown, built-in services included (SET aws_sdk_models_source = 'baked' restores the "
		    "built-in set)",
		    service, candidates_message(KnownServices(&fs, source)), source);
	}
	return model;
}

//===--------------------------------------------------------------------===//
// Model-source introspection (aws_sdk_models_sources() / aws_sdk_models())
//===--------------------------------------------------------------------===//

vector<AwsCachedModelEntry> ListAwsCachedModels(ClientContext &context) {
	vector<AwsCachedModelEntry> result;
	{
		lock_guard<mutex> guard(model_cache_lock);
		for (auto &entry : model_cache) {
			result.push_back({entry.second->service_name, entry.second->api_version, entry.second->source_path});
		}
	}
	auto external_cache =
	    ObjectCache::GetObjectCache(context).GetOrCreate<AwsExternalModelCache>("aws_sdk_external_models");
	lock_guard<mutex> guard(external_cache->lock);
	for (auto &entry : external_cache->models) {
		result.push_back({entry.second->service_name, entry.second->api_version, entry.second->source_path});
	}
	return result;
}

vector<AwsSourceServiceEntry> ListAwsSourceServices(FileSystem &fs, const string &root) {
	vector<AwsSourceServiceEntry> result;
	if (root == "baked") {
		// The manifest is sorted, so the baked array already lists services alphabetically.
		for (idx_t i = 0; i < BAKED_AWS_MODEL_COUNT; i++) {
			result.push_back({BAKED_AWS_MODELS[i]->service, BAKED_AWS_MODELS[i]->api_version});
		}
		return result;
	}
	if (!fs.DirectoryExists(root)) {
		return result;
	}
	fs.ListFiles(root, [&](const string &name, bool is_dir) {
		if (!is_dir) {
			return;
		}
		// Only directories some api version of which carries the service model count
		// (the same rule loading applies).
		auto version = LatestApiVersionDir(fs, fs.JoinPath(root, name));
		if (!version.empty()) {
			result.push_back({name, version});
		}
	});
	// ListFiles order is whatever the OS serves; sort for a deterministic listing.
	std::sort(result.begin(), result.end(),
	          [](const AwsSourceServiceEntry &a, const AwsSourceServiceEntry &b) { return a.service < b.service; });
	return result;
}

string AwsBotocoreVersionOfDataDir(FileSystem &fs, const string &data_dir) {
	auto package_dir = ParentDirectory(data_dir);
	if (package_dir.empty()) {
		return string();
	}
	// Only a botocore-shaped layout (<...>/botocore/data) carries a botocore identity;
	// probing further for an arbitrary folder would pick up whatever unrelated git
	// repository happens to enclose it.
	if (fs.ExtractName(package_dir) != "botocore") {
		return string();
	}
	// A git checkout: HEAD's commit. <checkout>/botocore/data -> <checkout>/.git.
	auto root = ParentDirectory(package_dir);
	auto git_dir = root.empty() ? string() : fs.JoinPath(root, ".git");
	if (!git_dir.empty() && fs.DirectoryExists(git_dir)) {
		auto head_path = fs.JoinPath(git_dir, "HEAD");
		if (fs.FileExists(head_path)) {
			auto head = ReadWholeFile(fs, head_path);
			StringUtil::Trim(head);
			if (!StringUtil::StartsWith(head, "ref: ")) {
				return head; // detached HEAD: the commit itself
			}
			auto ref = head.substr(5);
			StringUtil::Trim(ref);
			// A loose ref file, else the ref's line in packed-refs.
			auto loose_path = fs.JoinPath(git_dir, ref);
			if (fs.FileExists(loose_path)) {
				auto sha = ReadWholeFile(fs, loose_path);
				StringUtil::Trim(sha);
				return sha;
			}
			auto packed_path = fs.JoinPath(git_dir, "packed-refs");
			if (fs.FileExists(packed_path)) {
				for (auto &line : StringUtil::Split(ReadWholeFile(fs, packed_path), '\n')) {
					if (StringUtil::EndsWith(line, " " + ref)) {
						return line.substr(0, line.find(' '));
					}
				}
			}
		}
	}
	// A pip-installed botocore: __version__ in the package's __init__.py next to data/.
	auto init_path = fs.JoinPath(package_dir, "__init__.py");
	if (fs.FileExists(init_path)) {
		for (auto &line : StringUtil::Split(ReadWholeFile(fs, init_path), '\n')) {
			auto pos = line.find("__version__");
			if (pos == string::npos) {
				continue;
			}
			auto open_quote = line.find_first_of("'\"", pos);
			if (open_quote == string::npos) {
				continue;
			}
			auto close_quote = line.find(line[open_quote], open_quote + 1);
			if (close_quote != string::npos) {
				return line.substr(open_quote + 1, close_quote - open_quote - 1);
			}
		}
	}
	return string();
}

string AwsDnsSuffixForRegion(const string &region) {
	// Parsed once; partitions.json is a few KB.
	static mutex partitions_lock;
	static bool parsed = false;
	static vector<std::pair<std::regex, string>> partition_patterns;
	static unordered_map<string, string> explicit_regions;

	lock_guard<mutex> guard(partitions_lock);
	if (!parsed) {
		auto doc = ParseJson(Inflate(BAKED_AWS_PARTITIONS), "partitions.json");
		auto partitions = doc.View().GetArray("partitions");
		for (size_t partition_idx = 0; partition_idx < partitions.GetLength(); partition_idx++) {
			const auto &partition = partitions[partition_idx];
			auto suffix = FromAws(partition.GetObject("outputs").GetString("dnsSuffix"));
			if (partition.KeyExists("regions")) {
				for (const auto &entry : partition.GetObject("regions").GetAllObjects()) {
					explicit_regions[FromAws(entry.first)] = suffix;
				}
			}
			if (partition.KeyExists("regionRegex")) {
				partition_patterns.emplace_back(std::regex(FromAws(partition.GetString("regionRegex"))), suffix);
			}
		}
		parsed = true;
	}

	auto it = explicit_regions.find(region);
	if (it != explicit_regions.end()) {
		return it->second;
	}
	for (const auto &entry : partition_patterns) {
		if (std::regex_match(region, entry.first)) {
			return entry.second;
		}
	}
	return "amazonaws.com";
}

} // namespace duckdb
