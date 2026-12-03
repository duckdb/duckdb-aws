#pragma once

#include "aws_baked_models.hpp"
#include "duckdb.hpp"
#include "duckdb/common/case_insensitive_map.hpp"

namespace duckdb {

//===--------------------------------------------------------------------===//
// C2J service model, parsed
//===--------------------------------------------------------------------===//

enum class AwsShapeType : uint8_t {
	STRUCTURE,
	LIST,
	MAP,
	STRING,
	CHARACTER,
	INTEGER,
	LONG,
	SHORT,
	BYTE,
	FLOAT,
	DOUBLE,
	BIG_DECIMAL,
	BOOLEAN,
	BLOB,
	TIMESTAMP,
	DOCUMENT
};

struct AwsMember {
	string name;
	string shape;
	//! "" (body), "uri", "querystring", "header", "headers" or "statusCode"
	string location;
	//! The name on the wire: the reference's locationName, else the target shape's own,
	//! else the member name (C2J reference resolution, merged by ParseServiceModel)
	string location_name;
	//! The reference carried its own locationName (even an EMPTY one - a "headers" prefix
	//! map matching every header): the merge must not override it
	bool location_name_explicit = false;
	//! rest-xml: the xmlns URI the member's XML element declares ("" for none): the member
	//! reference's xmlNamespace, else the target shape's (C2J reference resolution, merged
	//! by ParseServiceModel)
	string xml_namespace;
	//! The xmlns prefix: "" declares xmlns="uri", otherwise xmlns:<prefix>="uri"
	string xml_namespace_prefix;
	//! rest-xml: the member serializes as an XML ATTRIBUTE on the enclosing element
	//! (locationName is the attribute name - S3 Grantee's xsi:type), and response parsing
	//! reads it from the element's attributes
	bool xml_attribute = false;
	//! Member-level timestampFormat override ("" for none; shape-level and the location
	//! default apply in that order after it)
	string timestamp_format;
	bool required = false;
	//! Auto-filled with a UUID when absent (deterministic under dry_run)
	bool idempotency_token = false;
	//! Fills a {label} of the operation's endpoint.hostPrefix
	bool host_label = false;
	//! Header members carrying a JSON document: base64(JSON text) on the wire
	bool json_value = false;
	//! "flattened" on the member REFERENCE: C2J reference resolution merges it into the
	//! target shape, so the member's list serializes/parses exactly as if the list shape
	//! carried the trait (S3's *AndOperator Tags/Prefixes members are the known cases)
	bool flattened = false;
	//! "streaming" on the member REFERENCE (S3's Body members): same meaning as the trait
	//! on the target blob shape - see AwsShape::streaming
	bool streaming = false;
	//! contextParam: the endpoint-rules parameter this member's value binds to ("" for none)
	string context_param;
	//! ec2 protocol: the form-key name ("" -> upper-first locationName, else the member name)
	string query_name;
	//! Trait-gate tokens this member REFERENCE carries ("member:..." syntax,
	//! aws_sdk_trait_gate.cpp). Kept per member - not folded into the containing shape's
	//! gate_tokens - so the input-scoped gate can skip the tokens of members a call does
	//! not pass (an absent member has no wire effect).
	vector<string> gate_tokens;
};

struct AwsShape {
	string name;
	AwsShapeType type = AwsShapeType::STRUCTURE;
	bool is_union = false;
	bool exception = false;
	//! error.code when the shape is an exception, else ""
	string error_code;
	//! "", "iso8601", "unixTimestamp", "rfc822"
	string timestamp_format;
	vector<string> enum_values;
	//! structure: the members, in alphabetical order (Aws::Map iteration order at parse time),
	//! NOT model order — columns-mode output columns come out alphabetically too
	vector<AwsMember> members;
	//! structure (baked models only): indices into `members` in MODEL-file order, which is what
	//! rest-xml request bodies must follow (xs:sequence). Empty for a raw botocore directory
	//! (aws_sdk_models_path), where the alphabetical `members` order stands in.
	vector<idx_t> xml_order;
	//! structure: the member that is the HTTP payload ("" when the body is the whole structure)
	string payload;
	//! list: element shape
	string list_member_shape;
	//! list (query/rest-xml): the element name of one entry; "" means the protocol default
	//! ("member" for query and wrapped rest-xml lists)
	string list_member_location_name;
	//! list (rest-xml): the xmlns one entry element declares: the list's member reference,
	//! else the element shape's own (merged by ParseServiceModel)
	string list_member_xml_namespace;
	string list_member_xml_namespace_prefix;
	//! list/map (query/rest-xml): flattened = entries repeat under the parent, no wrapper element
	bool flattened = false;
	//! list/map (JSON protocols): null entries are kept as JSON null instead of dropped
	bool sparse = false;
	//! blob: a streaming payload member. The interpreter treats it as a BOUNDED blob: the
	//! request body is sent whole (plain SigV4 payload hash, no aws-chunked framing) and the
	//! response body is buffered up to options.max_body_size. A VARCHAR input value is taken
	//! as the RAW bytes (like the CLI's --body), not base64 - unlike plain blob members.
	bool streaming = false;
	//! blob (streaming): the service needs Content-Length up front. Always satisfied here -
	//! the body is buffered whole, so every request carries its exact Content-Length.
	bool requires_length = false;
	//! The shape's own XML element name (rest-xml roots without a payload, some list entries)
	string shape_location_name;
	//! The xmlns the shape's root element declares (rest-xml inputs without a payload)
	string shape_xml_namespace;
	string shape_xml_namespace_prefix;
	//! map: key and value shapes
	string map_key_shape;
	string map_value_shape;
	//! map (query/rest-xml): the wire names of one entry's key/value; "" means "key"/"value"
	string map_key_location_name;
	string map_value_location_name;
	//! map (rest-xml): the xmlns the key/value elements declare (reference, else the
	//! target shape's own - merged by ParseServiceModel)
	string map_key_xml_namespace;
	string map_key_xml_namespace_prefix;
	string map_value_xml_namespace;
	string map_value_xml_namespace_prefix;
	//! Trait-gate tokens: every C2J key this shape carries beyond the structural skeleton,
	//! plus the member tokens of a list's member / a map's key/value reference, in the
	//! gate's token syntax (aws_sdk_trait_gate.cpp). A STRUCTURE member's own tokens live
	//! on AwsMember::gate_tokens instead, so the input-scoped gate can skip absent members.
	//! The gate walks an operation's shapes and refuses anything not in the implemented set.
	vector<string> gate_tokens;
};

struct AwsPaginator {
	string input_token;
	string output_token;
	string limit_key;
	//! The listing members, botocore order: the FIRST is the primary list (unnested to one
	//! row per item); the others ride along as per-page columns. At least one entry when
	//! `supported`.
	vector<string> result_keys;
	//! A boolean output member that says whether more pages exist (kinesis ListStreams'
	//! HasMoreStreams); "" for none. When present, pagination continues only while it is
	//! true - exactly botocore's PageIterator semantics.
	string more_results;
	//! False when the paginator entry uses features this cut does not interpret
	//! (multiple/dotted tokens, JMESPath result keys): treated as "no paginator".
	bool supported = false;
};

struct AwsOperation {
	string name;
	string http_method = "POST";
	string request_uri = "/";
	//! Shape names; empty when the operation has no modelled input/output
	string input_shape;
	string output_shape;
	//! rest-xml: the root element of a request whose input structure itself is the XML
	//! document (no payload member) - the operation's input REFERENCE locationName /
	//! xmlNamespace, else the input shape's own, merged like any C2J reference.
	//! "" when the model names none (such an operation cannot serialize body members).
	string input_location_name;
	string input_xml_namespace;
	string input_xml_namespace_prefix;
	//! query protocol: the element wrapping the output inside <OperationNameResponse>
	string result_wrapper;
	//! The operation requires a request checksum (httpChecksumRequired, or
	//! httpChecksum.requestChecksumRequired); S3's Put/DeleteObjects ops carry this
	bool checksum_required = false;
	//! httpChecksum.requestAlgorithmMember: the input member naming the checksum algorithm
	string checksum_algorithm_member;
	//! httpChecksum.requestValidationModeMember: the input member that opts into response
	//! checksum validation (value ENABLED); empty when the operation has none
	string checksum_validation_member;
	//! httpChecksum.responseAlgorithms: the checksums the response may carry, model casing
	vector<string> response_algorithms;
	//! endpoint.hostPrefix: "{label}"s are filled from hostLabel input members
	string host_prefix;
	//! authtype none / auth [smithy.api#noAuth]: the request is sent unsigned
	bool auth_none = false;
	//! authtype v4-unsigned-body / unsignedPayload: signed with
	//! x-amz-content-sha256: UNSIGNED-PAYLOAD, like botocore
	bool unsigned_payload = false;
	//! endpointoperation: the DescribeEndpoints op itself; botocore adds x-amz-api-version
	bool endpoint_operation = false;
	//! staticContextParams: endpoint-rules parameter name -> value (as compact JSON text)
	vector<pair<string, string>> static_context_params;
	//! Trait-gate tokens: operation-level C2J keys beyond the structural skeleton
	//! (aws_sdk_trait_gate.cpp), e.g. "op:endpoint.hostPrefix", "op:http.method:PATCH".
	vector<string> gate_tokens;
};

class AwsServiceModel {
public:
	//! The name aws_sdk_call addresses the service by (the botocore data directory name)
	string service_name;
	string api_version;
	//! "json" or "rest-json" are interpreted; others error at call time
	string protocol;
	string json_version;
	string target_prefix;
	string endpoint_prefix;
	string signing_name;
	//! metadata signatureVersion ("v4", "s3", "s3v4", ...): "s3"/"s3v4" select botocore's
	//! S3SigV4Auth, whose canonical path is NOT re-encoded (single encoding).
	string signature_version;
	string service_id;
	//! metadata awsQueryCompatible: a query-origin service now speaking json/cbor; requests
	//! carry x-amzn-query-mode: true so errors keep the legacy query error codes
	bool query_compatible = false;
	//! The models_path directory this model was read from; empty for a baked-in model.
	string source_path;
	//! endpoint-rule-set-1.json ("" when the service ships none): drives endpoint resolution
	//! through the rules engine; without it the endpointPrefix template applies.
	string endpoint_ruleset_json;
	case_insensitive_map_t<AwsOperation> operations;
	case_insensitive_map_t<AwsShape> shapes;
	//! Keyed by operation name
	case_insensitive_map_t<AwsPaginator> paginators;

public:
	//! Resolve an operation by its model name or its CLI kebab-case form; throws with candidates.
	const AwsOperation &RequireOperation(const string &op_name) const;
	const AwsShape &RequireShape(const string &shape_name) const;
	optional_ptr<const AwsPaginator> FindPaginator(const string &operation_name) const;
	//! The signing name: metadata signingName, falling back to the endpoint prefix.
	string SigningName() const;
};

//! Translate a PascalCase operation name to its CLI kebab-case form (ListTableBuckets -> list-table-buckets).
string AwsOperationToKebab(const string &name);

//! Pagination by convention, for operations WITHOUT a paginators-1 entry (athena
//! list-work-groups, glue list-crawlers, ...): a STRING token member in both input and
//! output (NextToken/nextToken; Marker and ContinuationToken answered by their Next*
//! forms), an integer MaxResults/maxResults limit, and exactly one top-level list member
//! in the output (the result key). `supported` is false when the convention does not
//! apply. botocore has no such fallback - a deliberate, documented divergence; opt out
//! with options.paginate := false.
AwsPaginator AwsConventionPaginator(const AwsServiceModel &model, const AwsOperation &operation);

//! Load (and cache) the model for `service`. When models_path is empty, only baked services resolve;
//! otherwise <models_path>/<service>/<api-version>/service-2.json is read through DuckDB's FileSystem.
//! Throws with the known candidates when the service is not found.
shared_ptr<const AwsServiceModel> LoadAwsServiceModel(ClientContext &context, const string &service,
                                                      const string &models_path);

//! The DNS suffix for a region, from the baked partitions.json ("amazonaws.com", "amazonaws.com.cn", ...).
string AwsDnsSuffixForRegion(const string &region);

//! Decompress a baked blob (stored as string-literal chunks; see aws_baked_models.hpp).
string InflateBakedAwsBlob(const BakedAwsBlob &blob);

//===--------------------------------------------------------------------===//
// The trait gate (aws_sdk_trait_gate.cpp)
//
// A C2J model can carry traits the interpreter does not implement; serializing such an
// operation best-effort would put a silently non-conformant request on the wire. The gate
// walks an operation's input/output shapes transitively, collects every model key beyond
// the structural skeleton as a token, and refuses the operation up front (bind time; dry_run
// is not a bypass) unless every token is in the single implemented-set table.
//===--------------------------------------------------------------------===//

//! The implemented-set table, sorted: for the introspection function and tests.
const vector<string> &AwsSdkImplementedTraits();
//! All gate tokens an operation's model carries ("op:" level plus "in:"/"out:"-prefixed
//! shape and member tokens of the input/output shape trees), sorted and de-duplicated.
vector<string> AwsSdkCollectOpTraits(const AwsServiceModel &model, const AwsOperation &operation);
//! Throws NotImplementedException naming the operation and every unimplemented trait.
//! This is the whole-shape gate (inputs unknown): the full input tree is walked as if
//! every member were passed. Use it when the inputs are not available.
void CheckAwsSdkTraitGate(const AwsServiceModel &model, const AwsOperation &operation);
//! The unconditional part only: operation-level tokens plus the full OUTPUT tree
//! (responses arrive whole). Input-side tokens are checked where the inputs are known -
//! CheckAwsSdkTraitGateForInputs (aws_sdk_interpreter.hpp), run on every Execute.
void CheckAwsSdkTraitGateUnconditional(const AwsServiceModel &model, const AwsOperation &operation);

} // namespace duckdb
