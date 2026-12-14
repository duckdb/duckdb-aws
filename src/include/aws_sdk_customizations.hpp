#pragma once

//===--------------------------------------------------------------------===//
// aws_sdk_call: botocore-parity customizations that live OUTSIDE the service
// models (botocore handlers.py BUILTIN_HANDLERS). The rules are DATA - the
// customization overlay scripts/aws_customizations.json, validated against the
// models and baked next to them (src/aws_sdk_models/aws_models/aws_baked_customizations.cpp,
// provenance in aws_sdk_models_version()). This module parses the overlay once
// and implements one small interpreter per rule `kind`; a kind this build does
// not implement GATES every operation its rule matches (a `customization:<kind>`
// token through the trait gate), exactly like an unimplemented model trait.
// aws_sdk_customizations() lists the rules; docs/aws_sdk_call_customizations.md
// is the audit of all botocore entries against the overlay, and
// test/sql/aws_sdk_customizations.test pins the rule table verbatim.
//===--------------------------------------------------------------------===//

#include "aws_sdk_models.hpp"

#include "aws_json.hpp"

namespace duckdb {

struct UnsignedRequest;

//! One parsed overlay rule. `kind` picks the interpreter; the remaining fields
//! are that kind's parameters (which fields a kind reads is documented next to
//! its interpreter in aws_sdk_customizations.cpp). An empty `operations` means
//! every operation of the service.
struct AwsCustomizationRule {
	string kind;
	string phase;   //! input | request | endpoint | response | error (derived from kind)
	string handler; //! the botocore handlers.py function this rule mirrors
	vector<string> operations;
	bool implemented = false; //! false = unknown kind: matching operations are GATED

	string member;                      //! the input/output member the rule rewrites or checks
	string value;                       //! default_input value / header value template ({apiVersion})
	string name;                        //! header name
	string header;                      //! checksum_tree_hash header name
	string check;                       //! validate: bucket_name | ascii_metadata
	string content_type;                //! get_to_post body content type
	string member_prefix;               //! sse_md5: SSECustomer | CopySourceSSECustomer
	string shape;                       //! decode_url_json: the target shape name
	string location_name;               //! lenient_timestamp_header: the response header
	string empty_maps_to;               //! payload_root_scalar: what an empty value stands for
	vector<string> member_shapes;       //! strip_prefix: member TARGET shape names
	vector<string> top_level;           //! decode_url_listing: top-level members
	vector<pair<string, string>> lists; //! decode_url_listing: list member -> element key
};

//! A model mutation applied at load time, before anything else reads the model
//! (botocore's remove_*_from_model handlers).
struct AwsCustomizationModelPatch {
	string kind; //! strip_uri_label | strip_host_prefix | drop_member
	string label;
	string prefix;
	//! drop_member: the structure shape and the member removed from it at load
	string shape;
	string member;
	string when; //! ruleset_present (the only condition so far)
	string handler;
};

//! One service's rules, split by the pipeline side that applies them.
struct AwsServiceCustomizations {
	vector<AwsCustomizationRule> request;
	vector<AwsCustomizationRule> response;
	vector<AwsCustomizationRule> error;
	//! behavior.region_redirect (S3RegionRedirectorv2): retry once in the region a
	//! `redirect_status` response names in `redirect_region_header`.
	bool has_region_redirect = false;
	int32_t redirect_status = 0;
	string redirect_region_header;
	string redirect_handler;
};

//! The whole parsed overlay. Parsed once from the baked blob, immutable afterwards.
struct AwsCustomizationOverlay {
	string source; //! provenance line (BAKED_AWS_CUSTOMIZATIONS_SOURCE)
	vector<string> protocol_priority;
	aws_json::JsonValue builtin_defaults; //! endpoint-rules builtin -> default value
	vector<string> default_regions;
	map<string, string> service_aliases;
	set<string> single_encode_signature_versions;
	map<string, vector<AwsCustomizationModelPatch>> model_patches;
	map<string, AwsServiceCustomizations> services; //! "*" = every service
};

//! The parsed overlay (the single instance).
const AwsCustomizationOverlay &AwsCustomizations();

//! One row of the flattened rule listing (aws_sdk_customizations(); the SQL test pins it).
struct AwsCustomizationListEntry {
	string service;
	string operation;
	string phase;
	string kind;
	string handler;
};
vector<AwsCustomizationListEntry> AwsSdkCustomizationList();

//! Gate tokens for rules whose kind this build does not implement: one
//! `customization:<kind>` per unimplemented rule matching the operation. The trait
//! gate folds these in, so the operation is refused up front - new overlay rules
//! are safe to ship before their interpreter exists.
vector<string> AwsCustomizationGateTokens(const AwsServiceModel &model, const AwsOperation &operation);

//! Facts the input phase establishes that the response phase needs: botocore
//! URL-decodes S3 listings only when IT set EncodingType, not when the caller did.
struct AwsAppliedCustomizations {
	bool s3_listing_encoding_auto = false;
};

//! Request side, canonical input tree: botocore's before-parameter-build rewrites.
//! Runs before the trait gate and serialization; validation rules throw
//! InvalidInputException like botocore's ParamValidationError.
void ApplyAwsInputCustomizations(const AwsServiceModel &model, const AwsOperation &operation,
                                 aws_json::JsonValue &inputs, AwsAppliedCustomizations *applied = nullptr);

//! Request side, serialized request: botocore's before-call rewrites.
void ApplyAwsRequestCustomizations(const AwsServiceModel &model, const AwsOperation &operation,
                                   UnsignedRequest &request);

//! Response side: botocore's after-call rewrites of the parsed canonical output tree.
//! `s3_listing_encoding_auto` gates the S3 listing URL-decode exactly like botocore's
//! encoding_type_auto_set context flag.
void ApplyAwsResponseCustomizations(const AwsServiceModel &model, const AwsOperation &operation,
                                    aws_json::JsonValue &body, bool s3_listing_encoding_auto);

//! Model-load hook: the overlay's model_patches for this service (botocore's
//! remove-from-model handlers). An unknown patch kind or condition throws - a model
//! patch cannot gate per-operation, so it must fail loudly instead.
void ApplyAwsModelPatches(AwsServiceModel &model);

//! Resolve phase: the overlay's service_aliases (botocore SERVICE_NAME_ALIASES).
string AwsServiceNameAlias(const string &service_name);

//! Input validation: a REQUIRED member a customization fills when absent must not fail
//! normalization (a default_input rule - glacier's accountId - or an idempotency token).
bool AwsRequiredInputMemberAutoFilled(const AwsServiceModel &model, const AwsMember &member);

//! Endpoint phase: a force_path_style rule matches this operation (botocore's
//! customize_endpoint_resolver_builtins - s3 GetBucketLocation, whose whole point is
//! that the region is unknown).
bool AwsForcePathStyleForOperation(const AwsServiceModel &model, const AwsOperation &operation);

//! Response phase (header members): a lenient_timestamp_header rule matches - S3's
//! Expires header is unvalidated user data, so an unparseable value must become NULL,
//! not an error (botocore's handle_expires_header).
bool AwsLenientTimestampHeader(const AwsServiceModel &model, const AwsMember &member);

//! Response phase (status): a handle_200_error rule matches and the 200 body embeds an
//! error document - treat as a retryable 500 (botocore's _handle_200_error +
//! _update_status_code). Mirrors _should_handle_200_error + _looks_like_special_case_error.
bool AwsS3Special200Error(const AwsServiceModel &model, const AwsOperation &operation, const string &body);

//! Request phase (URL): a switch_host rule - the host comes from an input member
//! (botocore's switch_host_machinelearning). Returns "" when no switch applies;
//! otherwise the scheme://host[:port] to use in place of the resolved endpoint's.
string AwsHostSwitchOverride(const AwsServiceModel &model, const AwsOperation &operation, aws_json::JsonView inputs);

//! Error phase: an oauth2_error_fields rule - this service's error bodies follow the
//! OAuth2 standard ('error_description' instead of 'Message'; sso-oidc).
bool AwsOAuth2ErrorService(const AwsServiceModel &model);

//! Retry phase: the service's region_redirect behavior (S3's 301 + x-amz-bucket-region),
//! or nullptr. The retry/re-resolve machinery stays with the caller.
const AwsServiceCustomizations *AwsRegionRedirectBehavior(const AwsServiceModel &model);

//! Response phase (payload-root scalars): what an EMPTY payload-root value stands for
//! ("" = no mapping). s3 GetBucketLocation's empty LocationConstraint means us-east-1 -
//! a documented convenience divergence, parameterized by the overlay.
string AwsPayloadRootScalarEmptyMapsTo(const AwsServiceModel &model, const AwsOperation &operation);

//! Internal unit tests for the overlay parser and the parity-sensitive helpers
//! (aws_sdk_customizations_tests(); registered next to aws_xml_tests()).
struct AwsCustomizationTestRow {
	string test;
	bool pass;
	string detail;
};
vector<AwsCustomizationTestRow> RunAwsCustomizationTests();

} // namespace duckdb
