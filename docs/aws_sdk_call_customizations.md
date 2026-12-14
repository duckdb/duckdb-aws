# aws_sdk_call and botocore's built-in customizations

botocore ships behavior that lives OUTSIDE the service JSON models: 121 entries in
`botocore/handlers.py` `BUILTIN_HANDLERS` (plus 6 parameter-alias handlers appended by
`_add_parameter_aliases`), registered on client events (`before-parameter-build`,
`before-call`, `after-call`, `choose-signer`, `docs.*`, ...). The model-driven interpreter
follows the model, so every one of those handlers is a potential systematic gap. This
document audits all of them against botocore 1.44.19 (the pinned oracle checkout; the
audit originally ran on 1.44.17 and `handlers.py` is unchanged between the two) and
records, for each, what it does, whether it affects the wire or the parsed output, and this
repo's status. The implemented set is DATA: the customization overlay
`scripts/aws_customizations.json`, baked next to the service models
(`src/aws_sdk_models/aws_models/aws_baked_customizations.cpp`; provenance in `aws_sdk_models_version()`
as `customizations_source`), surfaced by `aws_sdk_customizations()` and pinned verbatim by
`test/sql/aws_sdk_customizations.test` so it only changes deliberately.

## The overlay

One file we own, keyed like the models (`service -> scope -> rule`), so a botocore bump or
a new quirk is a JSON edit, not a C++ change:

- **Validation at generation.** `scripts/pack_aws_models.py` (also
  `--customizations-only`) validates every service, operation, shape and member the
  overlay names against the botocore models before baking - a bump that renames or
  removes a target fails the regeneration instead of silently dropping a customization.
  The provenance block must name the commit being baked, so the overlay cannot silently
  lag the models.
- **Unknown rule kind = GATED.** Each rule's `kind` picks a small interpreter in
  `src/aws_sdk_customizations.cpp`. A kind the build does not implement contributes a
  `customization:<kind>` token through the trait gate, refusing every operation the rule
  matches up front - exactly like an unimplemented model trait, so new rules are safe to
  ship before their interpreter exists (`aws_sdk_customizations_tests()` pins this; the
  suite function exists in builds with `-DAWS_SDK_CALL_TEST_FUNCTIONS=ON` only).
- **Application points.** The overlay is applied data-driven on the request side
  (`ApplyAwsInputCustomizations` on the canonical input tree before the trait gate,
  `ApplyAwsRequestCustomizations` at the end of the request build - one conceptual
  request-side pass, split only because serialization sits between the two rule groups)
  and on the response side (`ApplyAwsResponseCustomizations` on the parsed canonical
  tree), plus a narrow model-load hook for `model_patches`. Rules that by nature fire
  elsewhere stay data but are *consulted* at their phase's call site: `force_path_style`
  (endpoint resolution), `lenient_timestamp_header` (header typing),
  `handle_200_error` (status rewrite), `oauth2_error_fields` (error parsing),
  `region_redirect` (retry loop), `switch_host` (URL assembly), `service_alias`
  (op resolution), `payload_root_scalar` (rest-xml root parse). The honest inventory is
  `aws_sdk_customizations()`'s `phase` column.
- **Globals.** `global.protocol_priority` (botocore's
  PRIORITY_ORDERED_SUPPORTED_PROTOCOLS), `global.builtin_defaults` (endpoint-rules
  builtins), `global.service_aliases`, `global.default_regions` (ours, not botocore's -
  see the comment in the file), and `signing.single_encode_signature_versions`
  (botocore's S3SigV4Auth selection set).
- **Deliberate skips** live in the overlay's `skipped` array with reasons, so the weekly
  bump watch diffs one artifact; the audit below is the narrative form.

## What the conformance harness already proves — and what it structurally cannot

The sweep's botocore side (`scripts/aws_sdk_call_conformance/botocore_oracle.py`) drives a
REAL botocore client and captures the request at `before-send`. Every `before-parameter-build`,
`before-call`, `before-endpoint-resolution`, `choose-signer` and `request-created` handler
therefore fires on the oracle side, and the 0-FAIL sweep covers them — **but only for the
generated inputs**, and only up to canonicalization. Four structural blind spots follow:

1. **Omission-triggered handlers never fire.** The generator fills EVERY member, so
   handlers that act when something is absent are dead in the sweep: `sse_md5` (no-ops
   because the generated `SSECustomerKeyMD5` is already present), `generate_idempotent_uuid`
   (token always supplied), `inject_account_id` (glacier `accountId` always supplied),
   `set_list_objects_encoding_type_url` (`EncodingType` always supplied — and its generated
   value happens to be the first enum value, `url`), `_handle_request_validation_mode_member`
   (mode member supplied), `inject_presigned_url_rds` (the `SourceRegion` trigger lives in
   `service-2.sdk-extras.json`, which neither the generator nor the interpreter reads).
2. **Content-triggered handlers never trigger on `x1`.** Generated strings are `x1`:
   `fix_route53_ids` (no `/` to strip), `handle_copy_source_param` (`x1` percent-encodes to
   itself), `validate_bucket_name` / `validate_ascii_metadata` (`x1` is valid), and the S3
   virtual-host-vs-path-style choice (`x1` is under 3 chars, so BOTH sides pick path style —
   `customize_endpoint_resolver_builtins`' GetBucketLocation path-style forcing is invisible).
3. **Canonicalization hides some effects.** The comparer strips `Expect` (hides
   `add_expect_header`), strips `Authorization`/`amz-sdk-*` (hides `choose-signer` outcomes
   and `add_retry_headers`), and parses XML bodies structurally (hides `escape_xml_payload`,
   whose entire point is the BYTES `&#xD;`/`&#xA;` vs raw `\r`/`\n`).
4. **`after-call` / `before-parse` handlers never fire at all** — the sweep compares
   requests and parses no responses. Every response-side customization was uncovered.

The new fixed-input oracle `scripts/aws_sdk_call_conformance/run_customizations_oracle.py`
(`make conformance-customizations`) closes 1–3 with inputs that make each live handler
fire (SSE-C key without MD5, CopySource with reserved characters and `?versionId=`,
`/hostedzone/`-prefixed route53 id, omitted glacier accountId, omitted idempotency token
with `uuid.uuid4` pinned on the oracle, DeleteObjects keys with `\r`/`\n`, ListObjectsV2
without EncodingType, a DNS-compatible bucket on GetBucketLocation) and byte-compares
requests; it closes 4 with response fixtures driven through a real botocore client (fake
transport returns the fixture, `after-call` handlers fire) compared against
`aws_sdk_parse_response`.

## The audit

Status legend: **model** — the information is in service-2.json and the generic
interpreter path already honors it; **code** — implemented in the interpreter itself (location
given); **overlay** — a rule in the customization overlay, with its `kind` named;
**skip** — deliberately not implemented, reason given; **n/a** — no counterpart exists in
this architecture (python-client plumbing, docs rendering).

### Request, wire-affecting

| handler (events) | what it does | status |
|---|---|---|
| `generate_idempotent_uuid` (before-parameter-build) | fills absent `idempotencyToken` members with a uuid4 | **model** — trait-driven (`aws_sdk_call_api.cpp`): fresh UUID per Execute, fixed token under `dry_run`; oracle-tested with uuid4 pinned |
| `base64_encode_user_data` (ec2.RunInstances, autoscaling.CreateLaunchConfiguration) | base64-encodes a text `UserData` | **overlay** — `encode_base64` on ec2 RunInstances / autoscaling CreateLaunchConfiguration |
| `inject_account_id` (glacier) | absent `accountId` defaults to `'-'` (current account) | **overlay** — `default_input` on glacier `*` (also exempts the required member from input validation) |
| `fix_route53_ids` (route53) | top-level members of shape `ResourceId`/`DelegationSetId`/`ChangeId` keep only the part after the last `/` (`/hostedzone/Z1` → `Z1`) | **overlay** — `strip_prefix` on route53 `*`, keyed by member target shape. Note: no shape named `DelegationSetId` exists in the current route53 model (a dead entry in botocore's own filter), and overlay validation is strict, so the overlay names only `ResourceId`/`ChangeId`; re-add it if a bump reintroduces the shape |
| `sse_md5` (9 s3 ops), `copy_source_sse_md5` (2 s3 ops) | when `(CopySource)SSECustomerKey` is set and its `...KeyMD5` is not: key → base64(key), MD5 member → base64(md5(key)) | **overlay** — `sse_md5` with `member_prefix` SSECustomer (9 ops) / CopySourceSSECustomer (2 ops) |
| `handle_copy_source_param` (s3 CopyObject, UploadPartCopy) | string `CopySource` percent-encodes (safe `-._~/`), preserving a trailing `?versionId=...` verbatim | **overlay** — `quote_copy_source`; string form only (botocore's dict form is a boto3 input convenience with no model counterpart). The split is botocore's `re.search`: the LEFTMOST `?versionId=` whose whole tail is non-empty and whitespace-free |
| `validate_bucket_name` (s3) | rejects `Bucket` values that match neither the bucket regex nor an access-point/outposts ARN | **overlay** — `validate` (check `bucket_name`) on s3 `*` |
| `validate_ascii_metadata` (s3 PutObject, CopyObject, CreateMultipartUpload) | rejects non-ASCII S3 `Metadata` keys/values up front (S3 would mangle them) | **overlay** — `validate` (check `ascii_metadata`) on the three write ops |
| `set_list_objects_encoding_type_url` (s3 ListObjects, ListObjectsV2, ListObjectVersions) | sets `EncodingType=url` when the caller did not, and remembers that it did (see `decode_list_object*` below) | **overlay** — `set_encoding_type_url` on the three listing ops |
| `escape_xml_payload` (s3 DeleteObjects, PutBucketLifecycleConfiguration) | rewrites raw `\r`/`\n` in the serialized XML body to `&#xD;`/`&#xA;` so S3's parser does not line-normalize customer keys | **overlay** — `xml_escape_payload`; byte-level, invisible to the sweep's XML-parsing comparer |
| `add_glacier_version` (glacier) | `x-amz-glacier-version: <apiVersion>` header | **overlay** — `header` with the `{apiVersion}` value template |
| `add_glacier_checksums` (glacier UploadArchive, UploadMultipartPart) | adds `x-amz-sha256-tree-hash` (and `x-amz-content-sha256`, which the SigV4 signer supplies anyway) | **overlay** — `checksum_tree_hash` (the header name is data; the tree-hash algorithm stays code, `AwsGlacierTreeHashHex`) |
| `add_accept_header` (apigateway) | `Accept: application/json` | **overlay** — `header` on apigateway `*` |
| `inject_api_version_header_if_needed` (before-call) | `x-amz-api-version` on the DescribeEndpoints operation of endpoint-discovery services | **earlier** — trait-driven (`operation.endpoint_operation`), stays with the generic request build |
| `change_get_to_post` (cloudsearchdomain.Search) | GET with query → form-encoded POST | **overlay** — `get_to_post` (the content type is data) |
| `switch_host_machinelearning` (machinelearning.Predict) | replaces the endpoint scheme+host with the caller's `PredictEndpoint` | **overlay** — `switch_host` (the member name is data; consulted at URL assembly) |
| `add_recursion_detection_header` (before-call) | inside Lambda (`AWS_LAMBDA_FUNCTION_NAME` + `_X_AMZN_TRACE_ID`) adds `X-Amzn-Trace-Id` | **overlay** — `recursion_detection_header` on service `*`; triggers on the env vars' presence like python's `in os.environ` |
| `remove_bucket_from_url_paths_from_model` (s3) | strips `/{Bucket}` from requestUri — the endpoint ruleset owns bucket placement | **overlay** — `model_patches` `strip_uri_label` (s3, s3control), applied at model load when a ruleset ships; sweep-pinned |
| `remove_accid_host_prefix_from_model` (s3-control) | strips the `{AccountId}.` hostPrefix — the ruleset's URL templates already carry it | **overlay** — `model_patches` `strip_host_prefix` (s3control); sweep-pinned |
| `customize_endpoint_resolver_builtins` (s3) | GetBucketLocation forces path-style (virtual-host + wrong signing region = AuthorizationHeaderMalformed); ARN buckets force vhost off; legacy `use_global_endpoint` handling | **overlay** — `force_path_style` on GetBucketLocation (consulted at endpoint resolution; the constant builtin defaults are `global.builtin_defaults`) / **skip** for the ARN and global-endpoint halves: ARN bucket addressing is an excluded area (SigV4A multi-region endpoints are refused loudly), and the interpreter has no legacy global-endpoint config |
| `inject_presigned_url_ec2` (ec2.CopySnapshot), `inject_presigned_url_rds` (rds ×5, neptune ×2, docdb ×2) | generates a cross-region presigned copy URL from the `SourceRegion` pseudo-parameter | **skip** — `SourceRegion` exists only in botocore's `service-2.sdk-extras.json`, not in the service model; the interpreter rejects unmodeled inputs loudly, so the broken path is unreachable. Cross-region encrypted copies work by passing `PreSignedUrl` explicitly (any SDK caller can produce one). Documented gap |
| `add_expect_header` (s3) | `Expect: 100-continue` on PUT/POST with a file-like body | **skip** — a transport negotiation, not a wire requirement; bodies here are buffered wholes and DuckDB's HTTP layer does not implement 100-continue. The harness strips the header on both sides |
| `add_retry_headers` (request-created) | `amz-sdk-invocation-id` / `amz-sdk-request` telemetry | **skip** — SDK retry telemetry with no service-visible semantics; nondeterministic (uuid per invocation), stripped by the harness |
| `convert_body_to_file_like_object` (s3 UploadPart, PutObject) | wraps python bytes in BytesIO | **n/a** — python client plumbing, no wire effect |
| parameter aliases (`ec2.*.Filter`→`Filters`, `logs.CreateExportTask.from`→`fromTime`, `cloudsearchdomain.Search.return`→`returnFields`; appended by `_add_parameter_aliases`) | accepts a python-friendly alias for a modeled name | **n/a** — inputs here use the model member names (`Filter`, `from`, `return`), which are not python identifiers in SQL |

### Signing

| handler (events) | what it does | status |
|---|---|---|
| `disable_signing` (cognito-identity GetId/GetOpenIdToken/UnlinkIdentity/GetCredentialsForIdentity, sts AssumeRoleWithSAML/AssumeRoleWithWebIdentity) | sends those operations unsigned | **model** — current models carry `authtype: none` / `smithy.api#noAuth` on exactly these operations; the interpreter sends `authtype: none` operations unsigned |
| `set_operation_specific_signer` (choose-signer) | per-operation auth: `none`, `bearer`, `v4-unsigned-body`/unsigned payload, `v4a`, s3 signer variants | **model** — `none` and `v4-unsigned-body`/`unsignedPayload` implemented (parity-tested); `v4a` refused loudly (no CRT signer, see coverage doc); `bearer` not supported — bearer-only services are a named exclusion |
| `_set_auth_scheme_preference_signer` (choose-signer) | client-config auth-scheme preference + env bearer tokens | **skip** — no auth-scheme-preference config surface, no bearer support |
| `remove_arn_from_signing_path` (before-sign.s3) | strips an ARN first segment from `auth_path` | **n/a** — `auth_path` feeds botocore's HmacV1 (SigV2) signer only; the interpreter signs SigV4 exclusively |
| `_set_extra_headers_for_unsigned_request` (before-sign.s3) | `STREAMING-UNSIGNED-PAYLOAD-TRAILER` for aws-chunked trailers | **n/a** — the interpreter never frames aws-chunked (deliberate) |
| `remove_content_type_header_for_presigning` (polly.SynthesizeSpeech) | presigned-URL cleanup | **n/a** — no presigned-URL surface |

### Response, output-affecting

| handler (events) | what it does | status |
|---|---|---|
| `json_decode_policies` (after-call.iam) | every output member of shape `policyDocumentType` is URL-decoded and JSON-parsed (IAM returns `urlencode(json.dumps(policy))`) | **overlay** — `decode_url_json` keyed by the target shape; decoded and parsed into the canonical tree; the typed column stays VARCHAR (compact JSON text, `::JSON` gives the structure), VARIANT/json output carries the parsed document |
| `json_decode_template_body` (after-call.cloudformation.GetTemplate) | `TemplateBody` JSON-parsed (YAML templates stay strings) | **overlay** — `decode_json` on the member (plain JSON parse; botocore does not URL-decode here) |
| `decode_console_output` (after-call.ec2.GetConsoleOutput) | `Output` base64-decoded to text (invalid UTF-8 replaced) | **overlay** — `decode_base64`; like python's b64decode, characters outside the base64 alphabet (wrapped console blobs) are discarded first, and invalid UTF-8 becomes U+FFFD per maximal subpart (python-pinned in `aws_sdk_customizations_tests()`) |
| `parse_get_bucket_location` (after-call.s3.GetBucketLocation) | the response root element IS the value; reads `root.text` | **model / overlay** — the payload-root-scalar parse is generic model-shape-driven (`aws_sdk_xml_protocols.cpp`); the one documented divergence - an empty value maps to `us-east-1` where botocore hands through None - is the overlay's `payload_root_scalar` rule (`empty_maps_to`) |
| `decode_list_object` / `_v2` / `_versions` (after-call.s3) | when `EncodingType=url` was AUTO-set: URL-decode `Key`/`Prefix`/`Delimiter`/markers in the parsed listing | **overlay** — `decode_url_listing`; which members per operation is the rule's data. Decoded exactly when the interpreter auto-set the encoding; a caller-passed `EncodingType` keeps encoded keys, like botocore. `aws_sdk_parse_response` (no request context) decodes whenever the response says `EncodingType=url` |
| `handle_expires_header` (before-parse.s3.*) | S3's `Expires` header is unvalidated user data; unparseable values are moved to a synthetic `ExpiresString` and `Expires` dropped | **model / overlay** — `lenient_timestamp_header`; the CURRENT S3 model already types `Expires` as a plain string (AWS's own fix for the same problem), so the raw value passes through; the lenient rule stays for older `aws_sdk_models_source` models where `Expires` is a timestamp — there an unparseable value becomes NULL instead of failing the typed conversion. No synthetic `ExpiresString` column (the typed schema is the model's) |
| `_handle_200_error` (before-parse.s3.*) + `_update_status_code` (needs-retry.s3.*) | S3 can embed an error in a 200 body (CopyObject et al.); treat as 500 and retry | **overlay** — `handle_200_error`; for s3 operations without a string/blob/eventstream payload, a 200 whose body is an `<Error>` document (or unparseable XML) becomes a retryable 500 error row |
| `_handle_sqs_compatible_error` (after-call.sqs.*) | maps SQS errors through `QueryErrorCode` | **earlier** — the code botocore stores there comes from the `x-amzn-query-error` header, which the error parser here already prefers for query-compatible services |
| `_map_oauth2_errors` (before-parse.sso-oidc.*) | OAuth2 error bodies: `error_description` → `Message` | **overlay** — `oauth2_error_fields`; an error body with `error_description` and no modeled message field fills `call_status.message` from it (the CODE stays the HTTP status, like botocore, which likewise maps only Message; pinned by the test) |

### Client-only (no counterpart by construction)

| handler (events) | what it does | status |
|---|---|---|
| `handle_service_name_alias` (choose-service-name) | `runtime.sagemaker` → `sagemaker-runtime` | **overlay** — `global.service_aliases`, applied at service resolution |
| `ClientMethodAlias` (getattr.*: mturk, socialmessaging, cloudwatch ×4, signin) | aliases awkward python method names (`list_hi_ts_...`) | **n/a** — operations resolve by PascalCase model name or its kebab form; the kebab form has the same acronym quirks botocore's xform does, and the PascalCase is always available |
| `add_generate_presigned_url` / `add_generate_presigned_post` (creating-client-class) | client presign methods | **n/a** — no presign surface (documented gap) |
| `add_generate_db_auth_token` (rds) / `add_dsql_generate_db_auth_token_methods` (dsql) | IAM DB auth-token helpers | **n/a** for the interpreter — this extension ships its own `Rds::GenerateAuthToken` on the ATTACH path |
| `check_openssl_supports_tls_version_1_2` (iot-data) | python ssl version warning | **n/a** |
| `remove_lex_v2_start_conversation`, `remove_qbusiness_chat`, `remove_bedrock_runtime_invoke_model_with_bidirectional_stream`, `remove_connecthealth_start_medical_scribe_listening_session`, `remove_polly_start_speech_synthesis_stream` (creating-client-class ×5) | removes h2 bidirectional-streaming methods python cannot drive | **covered** — request event streams are a named exclusion; the trait gate refuses them loudly |
| `DocumentModifiedShape`, `AutoPopulatedParam`, `HideParamFromOperations`, `document_*`, parameter-alias doc halves (docs.* ×24 + 3) | botocore API docs rendering | **n/a** |

## Totals

Of the 121 (+6 alias) entries: 24 docs-only, 21 python-client-only (`n/a`), 20 covered by
the model or the trait gate, and the whole wire- and output-affecting
set is overlay rules: glacier accountId, route53 ids, SSE-C MD5 (both prefixes),
CopySource quoting, bucket-name and metadata validation, listing EncodingType auto-set +
decode, DeleteObjects/lifecycle XML escaping, GetBucketLocation path style, machinelearning
Predict host switch, recursion-detection header, iam policy / cloudformation template /
ec2 console-output response decodes, s3 200-error retry semantics, lenient s3 Expires, and
sso-oidc OAuth2 error mapping. The deliberate skips are the cross-region presigned-URL
injectors (sdk-extras pseudo-parameter), `Expect: 100-continue`, SDK retry telemetry
headers, bearer/auth-preference signing, aws-chunked extras, and presign-only cleanups —
each with its reason above.
