//! The 'query' and 'rest-xml' wire protocols of the aws_sdk_call interpreter.
//!
//! query    - form-encoded POST bodies (Action=...&Version=...&<C2J-flattened members>) with
//!            XML responses wrapped in <OperationNameResponse><OperationNameResult>; used by
//!            cloudformation, rds and redshift.
//! rest-xml - uri/querystring/header members like rest-json, XML request bodies (the input's
//!            payload member, or the input structure itself as the document when the model
//!            names no payload - route53/s3control style), XML responses whose root element
//!            IS the output structure (or its payload member); used by s3, s3control,
//!            cloudfront and route53. Bucket operations ride S3's virtual-host addressing
//!            when the endpoint is the model's default.
//!
//! XML is read and written by the minimal parser in aws_xml.cpp - see the rationale there.

#include "aws_crc.hpp"
#include "aws_sdk_customizations.hpp"
#include "aws_sdk_wire.hpp"
#include "aws_body_stats.hpp"
#include "aws_uri.hpp"
#include "aws_xml.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/optional_ptr.hpp"

#include <cmath>
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/blob.hpp"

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
// query: C2J form-encoding (the flattening rules botocore's QuerySerializer
// and the SDK's generated query clients implement)
//===--------------------------------------------------------------------===//

//! The ec2 protocol's form-key for a member: queryName, else locationName with its first
//! letter upper-cased, else the member name.
string Ec2QueryKey(const AwsMember &member) {
	if (!member.query_name.empty()) {
		return member.query_name;
	}
	auto name = member.location_name; // defaults to the member name
	if (!name.empty()) {
		name[0] = StringUtil::CharacterToUpper(name[0]);
	}
	return name;
}

void SerializeQueryNode(const AwsServiceModel &model, const string &shape_name, JsonView node, const string &prefix,
                        vector<pair<string, string>> &params, bool ec2_variant, const string &member_format = string(),
                        bool member_flattened = false) {
	auto &shape = model.RequireShape(shape_name);
	switch (shape.type) {
	case AwsShapeType::STRUCTURE: {
		// botocore's query serializer walks the CALLER's dict, so the wire order of the
		// members is the caller's order (awscli: the argument table's model order), not
		// the cache's alphabetical member order. Byte parity of form bodies depends on it.
		for (const auto &entry : node.GetAllObjectsOrdered()) {
			if (entry.second.IsNull()) {
				continue;
			}
			auto entry_name = FromAws(std::string(entry.first));
			const AwsMember *found = nullptr;
			for (auto &member : shape.members) {
				if (member.name == entry_name) {
					found = &member;
					break;
				}
			}
			if (!found) {
				// Unknown keys were silently skipped before too (bind-time validation
				// refuses them earlier on the aws_sdk_call path).
				continue;
			}
			auto wire_name = ec2_variant ? Ec2QueryKey(*found) : found->location_name;
			auto child_prefix = prefix.empty() ? wire_name : prefix + "." + wire_name;
			SerializeQueryNode(model, found->shape, entry.second, child_prefix, params, ec2_variant,
			                   found->timestamp_format, found->flattened);
		}
		break;
	}
	case AwsShapeType::LIST: {
		auto array = node.AsArray();
		if (array.GetLength() == 0) {
			if (!ec2_variant) {
				// query: an empty list is sent as the bare key - how "clear this" is spelled.
				// ec2 omits empty lists entirely.
				params.emplace_back(prefix, "");
			}
			break;
		}
		string list_prefix;
		if (ec2_variant) {
			// ec2 lists always serialize as Key.N - no 'member' infix, flattened or not.
			list_prefix = prefix;
		} else if (shape.flattened || member_flattened) {
			// Flattened (on the shape or on the member reference): entries hang off the
			// parent; a locationName on the list's member replaces the last path segment.
			list_prefix = prefix;
			if (!shape.list_member_location_name.empty()) {
				auto dot = prefix.rfind('.');
				list_prefix =
				    (dot == string::npos ? string() : prefix.substr(0, dot + 1)) + shape.list_member_location_name;
			}
		} else {
			list_prefix =
			    prefix + "." + (shape.list_member_location_name.empty() ? "member" : shape.list_member_location_name);
		}
		for (size_t i = 0; i < array.GetLength(); i++) {
			SerializeQueryNode(model, shape.list_member_shape, array[i], list_prefix + "." + std::to_string(i + 1),
			                   params, ec2_variant);
		}
		break;
	}
	case AwsShapeType::MAP: {
		auto full_prefix = (shape.flattened || member_flattened) ? prefix : prefix + ".entry";
		auto key_name = shape.map_key_location_name.empty() ? "key" : shape.map_key_location_name;
		auto value_name = shape.map_value_location_name.empty() ? "value" : shape.map_value_location_name;
		idx_t i = 1;
		for (const auto &entry : node.GetAllObjects()) {
			auto base = full_prefix + "." + std::to_string(i++);
			params.emplace_back(base + "." + key_name, FromAws(entry.first));
			SerializeQueryNode(model, shape.map_value_shape, entry.second, base + "." + value_name, params,
			                   ec2_variant);
		}
		break;
	}
	default:
		params.emplace_back(prefix, AwsJsonScalarToText(node, shape, "query", member_format));
	}
}

//===--------------------------------------------------------------------===//
// rest-xml: request body serialization
//===--------------------------------------------------------------------===//

void WriteXmlShape(AwsXmlWriter &writer, const AwsServiceModel &model, const string &shape_name, JsonView node,
                   const string &member_format = string());

//! Call `fun(member)` for each member in model-file order (xml_order) when the baked model
//! carries it: rest-xml bodies are xs:sequence, so element order is part of the wire format.
template <class FUN>
void ForEachMemberInXmlOrder(const AwsShape &shape, FUN fun) {
	if (!shape.xml_order.empty()) {
		for (auto member_idx : shape.xml_order) {
			fun(shape.members[member_idx]);
		}
		return;
	}
	for (auto &member : shape.members) {
		fun(member);
	}
}

//! The attributes of one XML element, mirroring botocore's RestXMLSerializer: the xmlns
//! declaration (when the merged model carries one) first, then - when the element's content
//! is a structure - its xmlAttribute members (S3 Grantee's xsi:type), in model order.
vector<pair<string, string>> XmlElementAttrs(const AwsServiceModel &model, const string &ns_prefix,
                                             const string &ns_uri, optional_ptr<const AwsShape> content_shape,
                                             JsonView node) {
	vector<pair<string, string>> attrs;
	if (!ns_uri.empty()) {
		attrs.emplace_back(ns_prefix.empty() ? string("xmlns") : "xmlns:" + ns_prefix, ns_uri);
	}
	if (content_shape && content_shape->type == AwsShapeType::STRUCTURE) {
		ForEachMemberInXmlOrder(*content_shape, [&](const AwsMember &member) {
			if (!member.xml_attribute) {
				return;
			}
			auto key = ToAws(member.name);
			if (!node.KeyExists(key) || node.GetObject(key).IsNull()) {
				return;
			}
			attrs.emplace_back(member.location_name,
			                   AwsJsonScalarToText(node.GetObject(key), model.RequireShape(member.shape), "body",
			                                       member.timestamp_format));
		});
	}
	return attrs;
}

void WriteXmlMember(AwsXmlWriter &writer, const AwsServiceModel &model, const AwsMember &member, JsonView node) {
	auto &member_shape = model.RequireShape(member.shape);
	if (member_shape.type == AwsShapeType::LIST) {
		auto array = node.AsArray();
		auto inner_name =
		    member_shape.list_member_location_name.empty() ? "member" : member_shape.list_member_location_name;
		auto &entry_shape = model.RequireShape(member_shape.list_member_shape);
		auto entry_attrs = [&](JsonView entry) {
			return XmlElementAttrs(model, member_shape.list_member_xml_namespace_prefix,
			                       member_shape.list_member_xml_namespace, &entry_shape, entry);
		};
		if (member_shape.flattened || member.flattened) {
			// Repeated <locationName> elements straight under the parent.
			for (size_t i = 0; i < array.GetLength(); i++) {
				writer.Open(member.location_name, entry_attrs(array[i]));
				WriteXmlShape(writer, model, member_shape.list_member_shape, array[i]);
				writer.Close();
			}
		} else {
			writer.Open(member.location_name,
			            XmlElementAttrs(model, member.xml_namespace_prefix, member.xml_namespace, nullptr, node));
			for (size_t i = 0; i < array.GetLength(); i++) {
				writer.Open(inner_name, entry_attrs(array[i]));
				WriteXmlShape(writer, model, member_shape.list_member_shape, array[i]);
				writer.Close();
			}
			writer.Close();
		}
		return;
	}
	writer.Open(member.location_name,
	            XmlElementAttrs(model, member.xml_namespace_prefix, member.xml_namespace,
	                            member_shape.type == AwsShapeType::STRUCTURE ? &member_shape : nullptr, node));
	WriteXmlShape(writer, model, member.shape, node, member.timestamp_format);
	writer.Close();
}

void WriteXmlShape(AwsXmlWriter &writer, const AwsServiceModel &model, const string &shape_name, JsonView node,
                   const string &member_format) {
	auto &shape = model.RequireShape(shape_name);
	switch (shape.type) {
	case AwsShapeType::STRUCTURE: {
		ForEachMemberInXmlOrder(shape, [&](const AwsMember &member) {
			auto key = ToAws(member.name);
			// xmlAttribute members were already written as attributes of the enclosing element.
			if (!member.location.empty() || member.xml_attribute || !node.KeyExists(key) ||
			    node.GetObject(key).IsNull()) {
				return;
			}
			WriteXmlMember(writer, model, member, node.GetObject(key));
		});
		break;
	}
	case AwsShapeType::MAP: {
		// The WRAPPED form, under the already-open member element: <entry><key>k</key>
		// <value>v</value></entry>* with the merged key/value names and namespaces
		// (botocore's _serialize_type_map). The FLATTENED form repeats entries under the
		// parent, which this content-scoped writer cannot reach; the trait gate refuses
		// in:shape:/member:flattenedMap for XML requests before serialization starts.
		if (shape.flattened) {
			throw NotImplementedException("rest-xml request serialization of a flattened XML map ('%s') is not "
			                              "supported yet",
			                              shape.name);
		}
		auto key_name = shape.map_key_location_name.empty() ? "key" : shape.map_key_location_name;
		auto value_name = shape.map_value_location_name.empty() ? "value" : shape.map_value_location_name;
		auto &value_shape = model.RequireShape(shape.map_value_shape);
		for (const auto &entry : node.GetAllObjects()) {
			writer.Open("entry");
			writer.Open(key_name, XmlElementAttrs(model, shape.map_key_xml_namespace_prefix,
			                                      shape.map_key_xml_namespace, nullptr, entry.second));
			writer.Text(FromAws(entry.first));
			writer.Close();
			writer.Open(value_name,
			            XmlElementAttrs(model, shape.map_value_xml_namespace_prefix, shape.map_value_xml_namespace,
			                            value_shape.type == AwsShapeType::STRUCTURE ? &value_shape : nullptr,
			                            entry.second));
			WriteXmlShape(writer, model, shape.map_value_shape, entry.second);
			writer.Close();
			writer.Close();
		}
		break;
	}
	case AwsShapeType::LIST: {
		// A list reached as element CONTENT - a nested list, whose outer entry element is
		// already open: wrapped entries named by this list's own member locationName
		// (botocore recurses the same way; <member><member>x</member></member>).
		auto array = node.AsArray();
		auto inner_name = shape.list_member_location_name.empty() ? "member" : shape.list_member_location_name;
		auto &entry_shape = model.RequireShape(shape.list_member_shape);
		for (size_t i = 0; i < array.GetLength(); i++) {
			writer.Open(inner_name,
			            XmlElementAttrs(model, shape.list_member_xml_namespace_prefix, shape.list_member_xml_namespace,
			                            entry_shape.type == AwsShapeType::STRUCTURE ? &entry_shape : nullptr,
			                            array[i]));
			WriteXmlShape(writer, model, shape.list_member_shape, array[i]);
			writer.Close();
		}
		break;
	}
	default:
		writer.Text(AwsJsonScalarToText(node, shape, "body", member_format));
	}
}

//! S3 virtual-host addressing applies to DNS-compatible bucket names: 3-63 chars of
//! [a-z0-9-], no leading/trailing '-', and no dots (a dotted bucket breaks the TLS
//! wildcard certificate, so it stays path-style - same rule the SDK applies).
bool DnsCompatibleBucketName(const string &bucket) {
	if (bucket.size() < 3 || bucket.size() > 63) {
		return false;
	}
	for (auto c : bucket) {
		if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) {
			return false;
		}
	}
	return bucket.front() != '-' && bucket.back() != '-';
}

//===--------------------------------------------------------------------===//
// XML responses -> the canonical JSON tree, guided by the output shape
//===--------------------------------------------------------------------===//

JsonValue XmlToJsonByShape(const AwsServiceModel &model, const string &shape_name, const AwsXmlNode &node);

JsonValue XmlScalarToJson(const AwsShape &shape, const string &text) {
	JsonValue result;
	switch (shape.type) {
	case AwsShapeType::INTEGER:
	case AwsShapeType::SHORT:
	case AwsShapeType::BYTE:
	case AwsShapeType::LONG:
		try {
			return result.AsInt64(std::stoll(text));
		} catch (std::exception &) {
			throw InvalidInputException("expected an integer for XML element of shape '%s', got '%s'", shape.name,
			                            text);
		}
	case AwsShapeType::FLOAT:
	case AwsShapeType::DOUBLE:
	case AwsShapeType::BIG_DECIMAL:
		if (text == "NaN" || text == "Infinity" || text == "-Infinity") {
			// The canonical forms for non-finite floats (JSON numbers cannot carry them).
			return result.AsString(ToAws(text));
		}
		{
			// Longest-valid-prefix like the stod it replaces; locale-independent (the wire
			// always writes '.'). Nothing-parsed and overflow-to-inf both stay input errors.
			size_t consumed = 0;
			auto number = aws_json::LocaleIndependentStrtod(text, consumed);
			if (consumed == 0 || std::isinf(number)) {
				throw InvalidInputException("expected a number for XML element of shape '%s', got '%s'", shape.name,
				                            text);
			}
			return result.AsDouble(number);
		}
	case AwsShapeType::BOOLEAN:
		return result.AsBool(text == "true");
	default:
		// string/enum/timestamp/blob: text as-is (timestamps stay ISO8601 strings, blobs
		// stay base64) - AwsJsonToValue converts both into typed Values downstream.
		return result.AsString(ToAws(text));
	}
}

JsonValue XmlListToJson(const AwsServiceModel &model, const AwsShape &list_shape,
                        const vector<const AwsXmlNode *> &elements) {
	JsonValue result;
	aws_json::Array<JsonValue> array(elements.size());
	for (idx_t i = 0; i < elements.size(); i++) {
		array[i] = XmlToJsonByShape(model, list_shape.list_member_shape, *elements[i]);
	}
	return result.AsArray(array);
}

JsonValue XmlToJsonByShape(const AwsServiceModel &model, const string &shape_name, const AwsXmlNode &node) {
	auto &shape = model.RequireShape(shape_name);
	switch (shape.type) {
	case AwsShapeType::STRUCTURE: {
		JsonValue result;
		result = AwsJsonEmptyObject();
		for (auto &member : shape.members) {
			if (member.location == "header" || member.location == "headers" || member.location == "statusCode") {
				continue; // filled from the response headers by the caller
			}
			auto &member_shape = model.RequireShape(member.shape);
			if (member.xml_attribute) {
				// The member is an ATTRIBUTE of this element, named by its locationName
				// (S3 Grantee's xsi:type). botocore matches a prefixed name by its local
				// part under any prefix bound on the wire; mirror that, and never fall
				// through to the child-element lookup - the attribute must not leak there.
				auto local_part = [](const string &name) {
					auto colon = name.find(':');
					return colon == string::npos ? name : name.substr(colon + 1);
				};
				bool prefixed = member.location_name.find(':') != string::npos;
				for (auto &attr : node.attributes) {
					bool match = attr.first == member.location_name;
					if (!match && prefixed && attr.first.find(':') != string::npos &&
					    !StringUtil::StartsWith(attr.first, "xmlns:")) {
						match = local_part(attr.first) == local_part(member.location_name);
					}
					if (match) {
						result.WithObject(ToAws(member.name), XmlScalarToJson(member_shape, attr.second));
						break;
					}
				}
				continue;
			}
			if (member_shape.type == AwsShapeType::LIST && (member_shape.flattened || member.flattened)) {
				// Flattened (on the shape or on the member reference): repeated elements named by
				// the member's locationName (falling back to the list member's own name) directly
				// under this node.
				auto elements = node.Children(member.location_name);
				if (elements.empty() && !member_shape.list_member_location_name.empty()) {
					elements = node.Children(member_shape.list_member_location_name);
				}
				if (!elements.empty()) {
					result.WithObject(ToAws(member.name), XmlListToJson(model, member_shape, elements));
				}
				continue;
			}
			auto child = node.Child(member.location_name);
			if (!child) {
				continue;
			}
			if (member_shape.type == AwsShapeType::LIST) {
				auto inner_name =
				    member_shape.list_member_location_name.empty() ? "member" : member_shape.list_member_location_name;
				result.WithObject(ToAws(member.name), XmlListToJson(model, member_shape, child->Children(inner_name)));
				continue;
			}
			result.WithObject(ToAws(member.name), XmlToJsonByShape(model, member.shape, *child));
		}
		return result;
	}
	case AwsShapeType::MAP: {
		// <entry><key>..</key><value>..</value></entry>* (wrapped form only). A FLATTENED map's
		// entries repeat under the PARENT element, so this node-scoped parser would see a single
		// entry and no 'entry' children - an empty map, silently. No baked service models a
		// flattened XML map; refuse loudly (the request serializer does the same for XML maps)
		// rather than drop data for a user-supplied aws_sdk_models_source service.
		if (shape.flattened) {
			throw NotImplementedException("XML response parsing of a flattened XML map ('%s') is not supported",
			                              shape.name);
		}
		JsonValue result;
		result = AwsJsonEmptyObject();
		auto key_name = shape.map_key_location_name.empty() ? "key" : shape.map_key_location_name;
		auto value_name = shape.map_value_location_name.empty() ? "value" : shape.map_value_location_name;
		for (auto entry : node.Children("entry")) {
			auto value_node = entry->Child(value_name);
			if (!value_node) {
				continue;
			}
			result.WithObject(ToAws(entry->ChildText(key_name)),
			                  XmlToJsonByShape(model, shape.map_value_shape, *value_node));
		}
		return result;
	}
	case AwsShapeType::LIST:
		// Reached only when a list element is itself a list; C2J does not produce this.
		throw NotImplementedException("XML response parsing of a nested bare list ('%s') is not supported", shape.name);
	default:
		return XmlScalarToJson(shape, node.text);
	}
}

} // namespace

//===--------------------------------------------------------------------===//
// Public entry points (aws_sdk_wire.hpp)
//===--------------------------------------------------------------------===//

UnsignedRequest BuildAwsQueryRequest(const AwsServiceModel &model, const AwsOperation &operation, JsonView inputs,
                                     bool ec2_variant) {
	UnsignedRequest request;
	request.method = operation.http_method.empty() ? "POST" : operation.http_method;
	// Legacy query models ("?Operation=CancelJob" on importexport) carry a query string in
	// the template; the form body's Action is what counts and botocore sends the bare path.
	auto uri_template = operation.request_uri;
	auto question = uri_template.find('?');
	if (question != string::npos) {
		uri_template = uri_template.substr(0, question);
	}
	request.path_parts.emplace_back(PathPartKind::LITERAL, uri_template.empty() ? "/" : uri_template);

	vector<pair<string, string>> params;
	params.emplace_back("Action", operation.name);
	// Version right after Action: botocore's query serializer seeds the dict with
	// Action+Version before the members, and awscli bodies match it byte-wise.
	params.emplace_back("Version", model.api_version);
	if (!operation.input_shape.empty()) {
		SerializeQueryNode(model, operation.input_shape, inputs, string(), params, ec2_variant);
	}

	// Keys are plain C2J member paths ([A-Za-z0-9._]). Values follow botocore's urlencode
	// (quote_plus): the unreserved set matches StrictEncode's, except a space becomes '+'
	// in a form body, not %20 - StrictEncode only ever emits %20 for a space (a literal
	// '%' is %25), so the rewrite is exact.
	string body;
	for (auto &param : params) {
		if (!body.empty()) {
			body += "&";
		}
		body += param.first + "=" + StringUtil::Replace(AwsUri::StrictEncode(param.second), "%20", "+");
	}
	request.body = std::move(body);
	request.has_body = true;
	request.headers.emplace_back("content-type", "application/x-www-form-urlencoded; charset=utf-8");
	return request;
}

UnsignedRequest BuildAwsRestXmlRequest(const AwsServiceModel &model, const AwsOperation &operation, JsonView inputs,
                                       const string &endpoint_url, const string &region, const AwsPayload *payload) {
	UnsignedRequest request;
	request.method = operation.http_method;
	if (request.method == "PATCH") {
		// Same transport limitation the rest-json serializer refuses loudly.
		throw NotImplementedException("operation %s uses HTTP PATCH, which aws_sdk_call does not support yet",
		                              operation.name);
	}

	auto uri_template = operation.request_uri;
	string static_query;
	auto question = uri_template.find('?');
	if (question != string::npos) {
		static_query = uri_template.substr(question + 1);
		uri_template = uri_template.substr(0, question);
	}

	const AwsShape *input_shape = nullptr;
	if (!operation.input_shape.empty()) {
		input_shape = &model.RequireShape(operation.input_shape);
	}

	// S3 virtual-host addressing FALLBACK, live only for a model WITHOUT the endpoint
	// ruleset (an old models_source checkout): /{Bucket}... becomes
	// https://<bucket>.s3.<region>... when the endpoint is the model's default (an override
	// - stub, custom gateway - stays path-style, which every S3-compatible endpoint accepts)
	// and the name is DNS-compatible. When a ruleset ships (every baked s3 does), the
	// RULESET owns bucket placement - aws.isVirtualHostableS3Bucket and friends - and the
	// overlay's strip_uri_label patch removed /{Bucket} from the template, so this branch
	// is explicitly guarded off rather than relying on that stripping; its DNS predicate
	// (no dots) is deliberately narrower than the ruleset's (allow_dots on http).
	// Operations the overlay forces path-style (GetBucketLocation) stay path-style.
	if (model.endpoint_ruleset_json.empty() && model.endpoint_prefix == "s3" && input_shape &&
	    StringUtil::StartsWith(uri_template, "/{Bucket}") && endpoint_url == AwsDefaultEndpoint(model, region) &&
	    !AwsForcePathStyleForOperation(model, operation)) {
		if (inputs.KeyExists("Bucket") && inputs.GetObject("Bucket").IsString()) {
			auto bucket = FromAws(inputs.GetObject("Bucket").AsString());
			if (DnsCompatibleBucketName(bucket)) {
				// host_prefix is the literal text spliced in front of the endpoint host.
				request.host_prefix = bucket + ".";
				uri_template = uri_template.substr(strlen("/{Bucket}"));
				if (uri_template.empty()) {
					uri_template = "/";
				}
			}
		}
	}

	if (input_shape) {
		AwsExpandRequestUri(uri_template, *input_shape, inputs, model, request.path_parts);
	} else {
		request.path_parts.emplace_back(PathPartKind::LITERAL, uri_template);
	}
	if (!static_query.empty()) {
		for (auto &kv : StringUtil::Split(static_query, '&')) {
			auto eq = kv.find('=');
			if (eq == string::npos) {
				// "?tagging": S3 sends the bare key with no '=', and signs it that way.
				request.bare_query_keys.push_back(kv);
			} else {
				request.query.emplace_back(kv.substr(0, eq), kv.substr(eq + 1));
			}
		}
	}

	vector<pair<const AwsMember *, const AwsShape *>> deferred_query_maps;
	bool root_document_members = false;
	if (input_shape) {
		for (auto &member : input_shape->members) {
			auto key = ToAws(member.name);
			bool present = inputs.KeyExists(key) && !inputs.GetObject(key).IsNull();
			auto &member_shape = model.RequireShape(member.shape);
			if (member.location == "uri") {
				// The virtual-host bucket was consumed above; everything else by the template.
				continue;
			}
			if (member.location == "querystring") {
				if (present) {
					if (member_shape.type == AwsShapeType::MAP) {
						// Maps go last: their entries must not override modeled members' keys.
						deferred_query_maps.emplace_back(&member, &member_shape);
					} else {
						AwsAppendQueryMember(model, member, member_shape, inputs.GetObject(key), request.query);
					}
				}
				continue;
			}
			if (member.location == "header") {
				if (present) {
					request.headers.emplace_back(member.location_name,
					                             AwsHeaderValue(model, member, member_shape, inputs.GetObject(key)));
				}
				continue;
			}
			if (member.location == "headers") {
				if (present && inputs.GetObject(key).IsObject()) {
					for (const auto &entry : inputs.GetObject(key).GetAllObjects()) {
						request.headers.emplace_back(member.location_name + FromAws(entry.first),
						                             FromAws(entry.second.AsString()));
					}
				}
				continue;
			}
			if (member.location == "statusCode") {
				continue;
			}
			// A body member outside a payload: the input structure itself is the XML
			// document (route53/s3control style roots, built after this loop); botocore
			// serializes that body only when at least one body member is present.
			if (input_shape->payload.empty()) {
				if (present) {
					root_document_members = true;
				}
				continue;
			}
			if (member.name != input_shape->payload) {
				if (present) {
					throw NotImplementedException(
					    "operation %s models rest-xml body member '%s' next to payload '%s', which aws_sdk_call "
					    "does not support yet",
					    operation.name, member.name, input_shape->payload);
				}
				continue;
			}
			if (!present) {
				continue;
			}
			auto node = inputs.GetObject(key);
			if (member_shape.type == AwsShapeType::BLOB) {
				request.body = AwsBlobPayloadBody(node, payload);
			} else if (member_shape.type == AwsShapeType::STRING) {
				request.body = FromAws(node.AsString());
			} else {
				AwsXmlWriter writer;
				writer.Open(member.location_name,
				            XmlElementAttrs(model, member.xml_namespace_prefix, member.xml_namespace,
				                            member_shape.type == AwsShapeType::STRUCTURE ? &member_shape : nullptr,
				                            node));
				WriteXmlShape(writer, model, member.shape, node);
				writer.Close();
				request.body = writer.Finish();
			}
			request.has_body = true;
		}
	}

	for (auto &deferred : deferred_query_maps) {
		AwsAppendQueryMember(model, *deferred.first, *deferred.second, inputs.GetObject(ToAws(deferred.first->name)),
		                     request.query);
	}

	if (root_document_members) {
		// The input structure itself is the XML document: the root element is named by the
		// operation's input reference (<ChangeResourceRecordSetsRequest xmlns=...>), its
		// attributes follow the same rules as any structure element, and the body members
		// (everything WriteXmlShape does not skip as located or attribute-borne) nest under
		// it in model order.
		if (operation.input_location_name.empty()) {
			throw NotImplementedException(
			    "operation %s models rest-xml body members outside a payload but names no root element, which "
			    "aws_sdk_call does not support yet",
			    operation.name);
		}
		AwsXmlWriter writer;
		writer.Open(operation.input_location_name, XmlElementAttrs(model, operation.input_xml_namespace_prefix,
		                                                           operation.input_xml_namespace, input_shape, inputs));
		WriteXmlShape(writer, model, operation.input_shape, inputs);
		writer.Close();
		request.body = writer.Finish();
		request.has_body = true;
	}

	// No default Content-Type: botocore's rest-xml serializer adds none (a modelled
	// ContentType header member provides one when the caller sets it). Request checksums
	// are added protocol-independently by BuildUnsignedRequest.
	if (request.has_body && request.method != "POST" && request.method != "PUT") {
		// Same transport + SigV4 constraint the rest-json serializer documents.
		throw NotImplementedException(
		    "operation %s sends a request body on HTTP %s, which aws_sdk_call does not support yet", operation.name,
		    request.method);
	}
	return request;
}

aws_json::JsonValue AwsXmlResponseToJson(const AwsServiceModel &model, const AwsOperation &operation,
                                         const string &body) {
	JsonValue empty;
	empty = AwsJsonEmptyObject();
	if (operation.output_shape.empty()) {
		// e.g. DeleteStack: <DeleteStackResponse><ResponseMetadata/></DeleteStackResponse>.
		// Nothing modelled to read; the request id already came from the headers.
		return empty;
	}
	auto &output_shape = model.RequireShape(operation.output_shape);

	// A string/blob output payload is the raw body, not XML.
	if (model.protocol == "rest-xml" && !output_shape.payload.empty()) {
		for (auto &member : output_shape.members) {
			if (member.name != output_shape.payload) {
				continue;
			}
			auto &payload_shape = model.RequireShape(member.shape);
			if (payload_shape.type == AwsShapeType::STRING || payload_shape.type == AwsShapeType::CHARACTER ||
			    payload_shape.type == AwsShapeType::BLOB) {
				JsonValue result;
				result = AwsJsonEmptyObject();
				// Blob payloads are base64 in the canonical tree, like the JSON protocols:
				// the body can be arbitrary binary, which a JSON string cannot carry raw.
				auto text = payload_shape.type == AwsShapeType::BLOB ? Blob::ToBase64(string_t(body)) : body;
				AwsBodyStats::Copy("response.base64_encode", text.size());
				AwsBodyStats::Copy("response.to_aws", text.size());
				result.WithObject(ToAws(member.name), JsonValue().AsString(ToAws(text)));
				return result;
			}
			// A structure payload: the response root element IS that member.
			auto root = ParseAwsXml(body);
			JsonValue result;
			result = AwsJsonEmptyObject();
			result.WithObject(ToAws(member.name), XmlToJsonByShape(model, member.shape, *root));
			return result;
		}
		// Model defect, and models are user input (models_source): an input error, never INTERNAL.
		throw InvalidInputException("output shape '%s' names payload member '%s' that does not exist",
		                            output_shape.name, output_shape.payload);
	}

	auto root = ParseAwsXml(body);
	// A rest-xml output without a payload whose single scalar member IS the response root
	// element: <LocationConstraint>eu-central-1</LocationConstraint> - the generic walk
	// would look for a CHILD of that name inside the root and find nothing (botocore
	// cannot model this either; its parse_get_bucket_location handler reads the root's
	// text the same way).
	if (model.protocol == "rest-xml" && output_shape.payload.empty() && output_shape.members.size() == 1) {
		auto &member = output_shape.members[0];
		auto &member_shape = model.RequireShape(member.shape);
		bool scalar = member_shape.type != AwsShapeType::STRUCTURE && member_shape.type != AwsShapeType::LIST &&
		              member_shape.type != AwsShapeType::MAP;
		if (scalar && member.location.empty() && root->name == member.location_name) {
			auto text = root->text;
			if (text.empty()) {
				// The overlay's payload_root_scalar rule can name what an EMPTY value stands
				// for: a bucket in us-east-1 answers an empty LocationConstraint. botocore
				// hands the empty value through (None); mapping it to the region it stands
				// for is a deliberate, documented convenience divergence - parameterized as
				// overlay data (empty_maps_to), not a service literal here.
				text = AwsPayloadRootScalarEmptyMapsTo(model, operation);
			}
			JsonValue result;
			result.AsObject(JsonValue());
			result.WithObject(ToAws(member.name), XmlScalarToJson(member_shape, text));
			return result;
		}
	}
	const AwsXmlNode *result_node = root.get();
	if (model.protocol == "query" && !operation.result_wrapper.empty()) {
		auto wrapped = root->Child(operation.result_wrapper);
		if (!wrapped) {
			// botocore's Query parser looks the wrapper up unconditionally (a KeyError when
			// the root is not this operation's response document); parsing an unrelated
			// document as if it matched would report success on garbage. The message shape
			// ("has no '<X>' element") is read by front ends - keep it stable.
			throw InvalidInputException("the response document has no '%s' element", operation.result_wrapper);
		}
		result_node = wrapped;
	}
	return XmlToJsonByShape(model, operation.output_shape, *result_node);
}

bool ParseAwsXmlErrorBody(const string &body, string &code, string &message, string &request_id) {
	unique_ptr<AwsXmlNode> root;
	try {
		root = ParseAwsXml(body);
	} catch (std::exception &) {
		return false;
	}
	const AwsXmlNode *error = nullptr;
	if (root->name == "ErrorResponse") {
		// The query protocol: <ErrorResponse><Error><Code/><Message/></Error><RequestId/>
		error = root->Child("Error");
		request_id = root->ChildText("RequestId");
	} else if (root->name == "Error") {
		// S3's rest-xml: <Error><Code/><Message/><RequestId/></Error>
		error = root.get();
		request_id = root->ChildText("RequestId");
	} else if (root->name == "Response") {
		// The ec2 protocol: <Response><Errors><Error><Code/><Message/></Error></Errors><RequestID/>
		auto errors = root->Child("Errors");
		if (errors) {
			error = errors->Child("Error");
		}
		request_id = root->ChildText("RequestID");
		if (request_id.empty()) {
			request_id = root->ChildText("RequestId");
		}
	}
	if (!error) {
		return false;
	}
	code = error->ChildText("Code");
	message = error->ChildText("Message");
	return !code.empty() || !message.empty();
}

string AwsCrc64NvmeBase64(const string &data) {
	// CRC-64/NVMe: reflected polynomial 0x9A6C9329AC4BC9B5, init and xorout all-ones -
	// the checksum aws-checksums computes for the SDK's x-amz-checksum-crc64nvme header.
	uint64_t crc = aws_crc::Crc64Nvme(0, data.data(), data.size());

	char bytes[8];
	for (int i = 0; i < 8; i++) {
		bytes[i] = static_cast<char>((crc >> (56 - 8 * i)) & 0xFF);
	}
	return Blob::ToBase64(string_t(bytes, 8));
}

} // namespace duckdb
