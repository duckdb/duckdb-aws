//! The aws_sdk_call trait gate.
//!
//! A C2J model expresses wire behavior through traits (keys) on operations, shapes and
//! members. A trait the interpreter does not implement must never be silently ignored: a
//! best-effort request would reach AWS non-conformant (wrong host for endpoint.hostPrefix,
//! a duplicated resource for a missing idempotencyToken, a wrong timestamp encoding, ...).
//! So resolving an operation walks its model transitively, collects every trait as a token,
//! and REFUSES the operation up front - before anything is sent, dry_run included - unless
//! every token is in the IMPLEMENTED table below.
//!
//! This file is the single place that says what the interpreter implements. Grow the table
//! only together with the code that implements the trait; the conformance harness
//! (scripts/aws_sdk_call_conformance/) counts gated operations separately from pass/fail,
//! and test/sql/aws_sdk_trait_gate.test pins the table's exact contents.
//!
//! Token syntax (collection: aws_sdk_models.cpp):
//!   op:<key>                         operation-level key ("op:idempotent")
//!   op:http.method:<M>               the operation's HTTP method
//!   op:httpChecksum.<sub>            one httpChecksum entry
//!   op:endpoint.<sub>                one endpoint entry (hostPrefix)
//!   op:authtype:<v> / op:auth:<v>    auth modes, value-qualified
//!   in:/out: + shape:<key>           shape-level key in the input/output tree
//!   in:/out: + shape:timestampFormat:<v>
//!   in:/out: + member:<key>          member-level key
//!   in:/out: + member:location:<v>   value-qualified member location
//!   in:/out: + member:flattened[Map] flattened on a structure member reference, refined by
//!                                    the target's kind; member:ref:flattened is the same
//!                                    key on a list/map member reference (always refused)
//! A handful of tokens are implemented for some protocols only; that conditional logic is
//! ProtocolConditional() below, kept next to the table.

#include "aws_sdk_models.hpp"

#include "aws_sdk_customizations.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/set.hpp"
#include "duckdb/common/string_util.hpp"

#include <algorithm>
#include "aws_json.hpp"

namespace duckdb {

namespace {

//! Everything the interpreter implements (or that has no wire effect, marked "metadata").
//! KEEP SORTED within each group; the accessor sorts the flattened list for the tests.
const char *const IMPLEMENTED_TRAITS[] = {
    // --- operation level ---
    "op:auth:smithy.api#noAuth",                   // the request goes out unsigned
    "op:authtype:none",                            // same, the legacy spelling
    "op:authtype:v4-unsigned-body",                // signed with x-amz-content-sha256: UNSIGNED-PAYLOAD
    "op:deprecated",                               // metadata
    "op:deprecatedMessage",                        // metadata
    "op:deprecatedSince",                          // metadata
    "op:endpoint.hostPrefix",                      // host prefix expanded from hostLabel members
    "op:endpointdiscovery",                        // OPTIONAL discovery: off by default, like botocore
    "op:endpointoperation",                        // the DescribeEndpoints op: x-amz-api-version header
    "op:http.method:DELETE",                       //
    "op:http.method:GET",                          //
    "op:http.method:HEAD",                         //
    "op:http.method:PATCH",                        //
    "op:http.method:POST",                         //
    "op:http.method:PUT",                          //
    "op:httpChecksum.requestAlgorithmMember",      // caller-chosen checksum algorithm member
    "op:httpChecksum.requestChecksumRequired",     // x-amz-checksum header on the request body
    "op:httpChecksum.requestValidationModeMember", // ChecksumMode ENABLED validates the response
                                                   // checksum header against the buffered body
    "op:httpChecksum.responseAlgorithms",          // metadata: which checksums the response may carry
    "op:httpChecksumRequired",                     // legacy spelling of requestChecksumRequired
    "op:idempotent",                               // metadata: retry safety, no wire effect
    "op:readonly",                                 // metadata
    "op:requestcompression",                       // gzip bodies >= request_min_compression_size_bytes
                                                   // (botocore compress.py; before checksum + signing)
    "op:unsignedPayload",                          // v4-unsigned-body's modern spelling
    // --- shape level, either direction ---
    "shape:box",               // metadata: SQL values are nullable regardless
    "shape:document",          // document:true structures are DOCUMENT shapes (arbitrary JSON)
    "shape:deprecated",        // metadata
    "shape:deprecatedMessage", // metadata
    "shape:deprecatedSince",   // metadata
    "shape:enum",              // input values validated against the enum
    "shape:error",             // error-shape metadata (code); generic error path reads the wire
    "shape:exception",         // error-shape marker
    "shape:fault",             // error-shape marker (server fault)
    "shape:flattened",         // flattened LISTS: query + rest-xml, requests and responses
    "shape:locationName",      // the shape's own element name; a reference's locationName
                               // wins over it (C2J reference resolution, merged at parse)
    "shape:max",               // validation metadata the interpreter does not enforce
    "shape:min",               // validation metadata
    "shape:pattern",           // validation metadata
    "shape:retryable",         // error-shape metadata
    "shape:sensitive",         // metadata (values are never logged by the interpreter)
    "shape:synthetic",         // metadata
    "shape:union",             // exactly-one-member input validation; UNION output values
    "shape:wrapper",           // query protocol result wrapper (operation.resultWrapper drives it)
    "shape:xmlOrder",          // explicit XML member order; parsed like the baked memberOrder
    // --- timestampFormat (see AwsJsonScalarToText / AwsTransformJsonBodyTimestamps) ---
    "in:member:timestampFormat:iso8601",       // honored in every request context
    "in:member:timestampFormat:rfc822",        //
    "in:member:timestampFormat:unixTimestamp", //
    "in:shape:timestampFormat:iso8601",        //
    "in:shape:timestampFormat:rfc822",         //
    "in:shape:timestampFormat:unixTimestamp",  //
    "out:member:timestampFormat:iso8601",      // responses: ISO8601 strings cast cleanly
    "out:member:timestampFormat:rfc822",       // AwsParseResponseTimestamp parses IMF-fixdate
    "out:shape:timestampFormat:iso8601",       //
    "out:shape:timestampFormat:rfc822",        //
    // out unixTimestamp-in-XML is NOT implemented yet (ProtocolConditional below allows
    // the JSON-wire unixTimestamp case, which is the protocol default anyway).
    // --- member level, either direction ---
    "member:box",                  // metadata
    "member:contextParam",         // endpoint-rules parameter binding (consumed with the ruleset)
    "member:deprecated",           // metadata
    "member:deprecatedMessage",    // metadata
    "member:deprecatedSince",      // metadata
    "member:location:header",      // request headers; response headers into output members
    "member:location:headers",     // header prefix maps, both directions
    "member:location:querystring", // query-string members (scalar, list, map, map-of-list)
    "member:location:uri",         // requestUri template labels
    "member:locationName",         // wire names everywhere the serializers look
    "member:xmlAttribute",         // the member is an XML attribute of the enclosing element
    "member:xmlNamespace",         // xmlns the member's element declares (payload roots included)
    "shape:xmlNamespace",          // xmlns a structure's element declares (S3 Grantee's xmlns:xsi)
    // --- member level, direction-specific ---
    "in:member:flattened",            // flattened LISTS via a member reference, like shape:flattened
    "in:member:hostLabel",            // fills the operation's endpoint.hostPrefix labels
    "in:member:idempotencyToken",     // auto-filled UUID when absent (fixed under dry_run)
    "in:member:streaming",            // streaming blob members as BOUNDED blobs: the body is sent
                                      // whole with a plain SigV4 payload hash (no aws-chunked
                                      // framing, no streaming signature, no trailers)
    "in:shape:requiresLength",        // Content-Length is always sent: bodies are buffered whole
    "in:shape:streaming",             // same as in:member:streaming, trait on the blob shape
    "out:member:location:statusCode", // filled from the HTTP status
    "member:queryName",               // the ec2 protocol's form-key name; inert elsewhere
    "out:member:eventheader",         // event frame headers land in the per-event row
    "out:member:flattened",           // response side of member-level flattened lists
    "out:member:streaming",           // streaming blob responses buffered whole up to
                                      // options.max_body_size (default 64 MiB), exposed as
                                      // a BLOB column; above the cap the call is an error row
    "out:shape:streaming",            // same, trait on the blob shape
    "out:member:eventpayload",        // the event's payload member fills the row
    "out:shape:event",                // response event shapes decode to VARIANT rows
    "out:shape:eventstream",          // response event streams: one row per decoded frame
    // --- operation level, endpoint rules ---
    "op:operationContextParams", // JMESPath-bound endpoint parameters (aws_sdk_endpoint_rules.cpp's
                                 // subset; unsupported syntax throws rather than leaving the
                                 // parameter unset)
    "op:staticContextParams",    // endpoint-rules parameter binding
};

//! Tokens whose implementation status depends on the protocol. Returns true/false when the
//! (token, protocol) pair is decided here; nullopt-style fallthrough returns `decided=false`.
bool ProtocolConditional(const string &token, const string &protocol, bool &implemented) {
	bool xml_requests = protocol == "rest-xml";
	bool xml_responses = protocol == "rest-xml" || protocol == "query" || protocol == "ec2";
	// Flattened XML maps: the XML reader/writer refuse them; the query form-encoder and the
	// JSON protocols (where the trait has no wire meaning) handle them.
	if (token == "in:shape:flattenedMap") {
		implemented = !xml_requests;
		return true;
	}
	if (token == "out:shape:flattenedMap") {
		implemented = !xml_responses;
		return true;
	}
	// Member-level flattened on a MAP target (none exists in the baked models; the token is
	// refined by aws_sdk_models.cpp once the target shape is known): same status as the
	// shape-level trait.
	if (token == "in:member:flattenedMap") {
		implemented = !xml_requests;
		return true;
	}
	if (token == "out:member:flattenedMap") {
		implemented = !xml_responses;
		return true;
	}
	// jsonvalue headers (base64 of the JSON text): implemented for the JSON protocols'
	// request path; response decoding is protocol-agnostic.
	if (token == "in:member:jsonvalue") {
		implemented = !xml_requests;
		return true;
	}
	if (token == "out:member:jsonvalue") {
		implemented = true;
		return true;
	}
	// sparse lists/maps keep their nulls on JSON wires; the XML writer/reader do not.
	if (token == "in:shape:sparse") {
		implemented = !xml_requests && protocol != "query";
		return true;
	}
	if (token == "out:shape:sparse") {
		implemented = !xml_responses;
		return true;
	}
	// Response timestamps: an explicit unixTimestamp is the JSON-wire default (numbers parse
	// natively) but arrives as a bare number string in XML, which the response path does not
	// convert to TIMESTAMPTZ yet.
	if (token == "out:shape:timestampFormat:unixTimestamp" || token == "out:member:timestampFormat:unixTimestamp") {
		implemented = !xml_responses;
		return true;
	}
	return false;
}

bool TraitImplemented(const string &token, const string &protocol) {
	bool conditional_result = false;
	if (ProtocolConditional(token, protocol, conditional_result)) {
		return conditional_result;
	}
	// Entries may be direction-qualified ("in:shape:timestampFormat:rfc822") or shared by
	// both directions ("member:locationName"); check the full token, then the stripped one.
	auto stripped = token;
	if (StringUtil::StartsWith(stripped, "in:")) {
		stripped = stripped.substr(3);
	} else if (StringUtil::StartsWith(stripped, "out:")) {
		stripped = stripped.substr(4);
	}
	for (auto implemented : IMPLEMENTED_TRAITS) {
		if (token == implemented || stripped == implemented) {
			return true;
		}
	}
	return false;
}

void WalkShapeTree(const AwsServiceModel &model, const string &shape_name, const char *direction, set<string> &tokens,
                   set<string> &visited) {
	if (shape_name.empty() || !visited.insert(shape_name).second) {
		return;
	}
	auto it = model.shapes.find(shape_name);
	if (it == model.shapes.end()) {
		// A dangling reference must fail HERE, at resolve: the typed path would hit
		// RequireShape while building the schema, but a VARIANT call reads no output
		// shapes and would otherwise discover the broken model only after the send.
		throw InvalidInputException("the model references the undefined shape '%s'", shape_name);
	}
	auto &shape = it->second;
	for (auto &token : shape.gate_tokens) {
		tokens.insert(direction + token);
	}
	for (auto &member : shape.members) {
		for (auto &token : member.gate_tokens) {
			tokens.insert(direction + token);
		}
		WalkShapeTree(model, member.shape, direction, tokens, visited);
	}
	WalkShapeTree(model, shape.list_member_shape, direction, tokens, visited);
	WalkShapeTree(model, shape.map_key_shape, direction, tokens, visited);
	WalkShapeTree(model, shape.map_value_shape, direction, tokens, visited);
}

//! The input tree restricted to what the call actually passes: tokens of a shape count
//! when the walk REACHES it, member tokens (and the member's subtree) only when the
//! normalized inputs carry that member. The walk is guided by the input VALUE, which is
//! finite and acyclic, so no visited set is needed - a recursive shape is walked only as
//! deep as the data goes. An absent member has no wire effect: no serializer emits a
//! header, query parameter, uri label or body node for a member the canonical input tree
//! does not contain, so its traits cannot make the request non-conformant.
void WalkInputTreeScoped(const AwsServiceModel &model, const string &shape_name, aws_json::JsonView node,
                         set<string> &tokens) {
	if (shape_name.empty()) {
		return;
	}
	auto it = model.shapes.find(shape_name);
	if (it == model.shapes.end()) {
		return;
	}
	auto &shape = it->second;
	for (auto &token : shape.gate_tokens) {
		tokens.insert("in:" + token);
	}
	switch (shape.type) {
	case AwsShapeType::STRUCTURE:
		if (!node.IsObject()) {
			return;
		}
		for (auto &member : shape.members) {
			std::string key(member.name.data(), member.name.size());
			if (!node.KeyExists(key) || node.GetObject(key).IsNull()) {
				continue;
			}
			for (auto &token : member.gate_tokens) {
				tokens.insert("in:" + token);
			}
			WalkInputTreeScoped(model, member.shape, node.GetObject(key), tokens);
		}
		return;
	case AwsShapeType::LIST: {
		if (!node.IsListType()) {
			return;
		}
		auto array = node.AsArray();
		for (size_t i = 0; i < array.GetLength(); i++) {
			if (!array[i].IsNull()) {
				WalkInputTreeScoped(model, shape.list_member_shape, array[i], tokens);
			}
		}
		return;
	}
	case AwsShapeType::MAP: {
		if (!node.IsObject()) {
			return;
		}
		bool first = true;
		for (const auto &entry : node.GetAllObjects()) {
			if (first) {
				// Map keys are strings on every wire; their shape's own tokens (enum, ...)
				// count once when any entry exists.
				WalkInputTreeScoped(model, shape.map_key_shape, aws_json::JsonView(), tokens);
				first = false;
			}
			if (!entry.second.IsNull()) {
				WalkInputTreeScoped(model, shape.map_value_shape, entry.second, tokens);
			}
		}
		return;
	}
	default:
		return;
	}
}

//! The tokens every call carries regardless of its inputs: operation-level tokens plus
//! the full output tree (responses arrive whole; the caller does not choose their members).
//! A customization-overlay rule whose kind this build does not implement contributes a
//! `customization:<kind>` token here, so it is refused exactly like an unimplemented model
//! trait - new overlay rules are safe to ship before their interpreter exists.
void CollectUnconditionalTokens(const AwsServiceModel &model, const AwsOperation &operation, set<string> &tokens) {
	for (auto &token : operation.gate_tokens) {
		tokens.insert(token);
	}
	for (auto &token : AwsCustomizationGateTokens(model, operation)) {
		tokens.insert(token);
	}
	set<string> visited;
	WalkShapeTree(model, operation.output_shape, "out:", tokens, visited);
}

[[noreturn]] void ThrowUnimplementedTraits(const AwsServiceModel &model, const AwsOperation &operation,
                                           const vector<string> &unimplemented) {
	// The S3 data plane is deliberately out of scope: object bodies are streaming blobs
	// (GetObject, PutObject, ...), and DuckDB already streams them through httpfs. Say so.
	string httpfs_hint;
	if (model.service_name == "s3") {
		for (auto &token : unimplemented) {
			if (StringUtil::Contains(token, ":streaming")) {
				httpfs_hint = ". S3 object bodies stream through httpfs instead: read them with "
				              "read_parquet/read_csv/read_text on s3:// paths and write them with "
				              "COPY TO 's3://...'; aws_sdk_call covers the S3 control plane";
				break;
			}
		}
	}
	// The trailing "[gated: ...]" block is a CONTRACT: the stable, machine-readable
	// capability reason (one token per unimplemented trait) the conformance runners parse,
	// so the prose may be reworded without breaking them. The exception TYPE (Not
	// implemented) is the stable marker for every other capability refusal.
	throw NotImplementedException("operation %s uses model trait%s '%s' which aws_sdk_call does not implement yet%s "
	                              "[gated: %s]",
	                              operation.name, unimplemented.size() == 1 ? "" : "s",
	                              StringUtil::Join(unimplemented, "', '"), httpfs_hint,
	                              StringUtil::Join(unimplemented, " "));
}

void CheckTokens(const AwsServiceModel &model, const AwsOperation &operation, const set<string> &tokens) {
	vector<string> unimplemented;
	for (auto &token : tokens) {
		if (!TraitImplemented(token, model.protocol)) {
			unimplemented.push_back(token);
		}
	}
	if (!unimplemented.empty()) {
		ThrowUnimplementedTraits(model, operation, unimplemented);
	}
}

//! The PASS verdicts of the full-shape gate walks, memoized on the model: the walks are
//! pure functions of (model, operation, externally-handled set), and a repeated call pays
//! them on every bind otherwise. Failures are never cached - they throw, recomputing the
//! message each time. The key joins the handled tokens behind the operation name;
//! `variant` distinguishes the overloads (different walks, same empty handled set).
bool GatePassCached(const AwsServiceModel &model, const AwsOperation &operation, const char *variant,
                    const set<string> *externally_handled, string &key_out) {
	key_out = operation.name;
	key_out += '\n';
	key_out += variant;
	if (externally_handled) {
		for (auto &token : *externally_handled) {
			key_out += '\n';
			key_out += token;
		}
	}
	lock_guard<mutex> guard(model.bind_cache_lock);
	return model.gate_passed.count(key_out) > 0;
}

void RecordGatePass(const AwsServiceModel &model, const string &key) {
	lock_guard<mutex> guard(model.bind_cache_lock);
	model.gate_passed.insert(key);
}

//! CollectUnconditionalTokens, memoized on the model: the op-level + output-tree tokens are
//! a pure function of (model, operation), and the input-scoped gate needs them on every call.
set<string> CachedUnconditionalTokens(const AwsServiceModel &model, const AwsOperation &operation) {
	{
		lock_guard<mutex> guard(model.bind_cache_lock);
		auto entry = model.unconditional_gate_tokens.find(operation.name);
		if (entry != model.unconditional_gate_tokens.end()) {
			return entry->second;
		}
	}
	set<string> tokens;
	CollectUnconditionalTokens(model, operation, tokens);
	lock_guard<mutex> guard(model.bind_cache_lock);
	model.unconditional_gate_tokens.emplace(operation.name, tokens);
	return tokens;
}

} // namespace

const vector<string> &AwsSdkImplementedTraits() {
	static const vector<string> traits = [] {
		vector<string> result;
		for (auto trait : IMPLEMENTED_TRAITS) {
			result.emplace_back(trait);
		}
		std::sort(result.begin(), result.end());
		return result;
	}();
	return traits;
}

vector<string> AwsSdkCollectOpTraits(const AwsServiceModel &model, const AwsOperation &operation) {
	set<string> tokens;
	for (auto &token : operation.gate_tokens) {
		tokens.insert(token);
	}
	for (auto &token : AwsCustomizationGateTokens(model, operation)) {
		tokens.insert(token);
	}
	set<string> visited_in, visited_out;
	WalkShapeTree(model, operation.input_shape, "in:", tokens, visited_in);
	WalkShapeTree(model, operation.output_shape, "out:", tokens, visited_out);
	// Error shapes are NOT walked: the error path reads code/message/requestId generically
	// off the wire and never serializes an error shape, so their traits have no effect here.
	return vector<string>(tokens.begin(), tokens.end());
}

void CheckAwsSdkTraitGate(const AwsServiceModel &model, const AwsOperation &operation) {
	string cache_key;
	if (GatePassCached(model, operation, "full", nullptr, cache_key)) {
		return;
	}
	set<string> tokens;
	CollectUnconditionalTokens(model, operation, tokens);
	set<string> visited;
	WalkShapeTree(model, operation.input_shape, "in:", tokens, visited);
	CheckTokens(model, operation, tokens);
	RecordGatePass(model, cache_key);
}

void CheckAwsSdkTraitGate(const AwsServiceModel &model, const AwsOperation &operation,
                          const set<string> &externally_handled) {
	string cache_key;
	if (GatePassCached(model, operation, "full", &externally_handled, cache_key)) {
		return;
	}
	set<string> tokens;
	CollectUnconditionalTokens(model, operation, tokens);
	set<string> visited;
	WalkShapeTree(model, operation.input_shape, "in:", tokens, visited);
	// Tokens the caller implements itself (outside the interpreter) are not unimplemented
	// for that caller (a file system over S3 that moves object bodies itself, for example).
	for (auto &token : externally_handled) {
		tokens.erase(token);
	}
	CheckTokens(model, operation, tokens);
	RecordGatePass(model, cache_key);
}

void CheckAwsSdkTraitGateUnconditional(const AwsServiceModel &model, const AwsOperation &operation) {
	string cache_key;
	if (GatePassCached(model, operation, "unconditional", nullptr, cache_key)) {
		return;
	}
	set<string> tokens;
	CollectUnconditionalTokens(model, operation, tokens);
	CheckTokens(model, operation, tokens);
	RecordGatePass(model, cache_key);
}

void CheckAwsSdkTraitGateForInputs(const AwsServiceModel &model, const AwsOperation &operation,
                                   aws_json::JsonView inputs) {
	auto tokens = CachedUnconditionalTokens(model, operation);
	WalkInputTreeScoped(model, operation.input_shape, inputs, tokens);
	CheckTokens(model, operation, tokens);
}

} // namespace duckdb
