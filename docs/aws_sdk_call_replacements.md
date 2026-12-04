# The aws-sdk-cpp → AwsSdkCall replacement map

Every AWS service call this extension makes, with how it runs through the model-driven
interpreter (`AwsSdkCall::Execute`, `src/include/aws_sdk_call.hpp`). As of round 5 the
interpreter speaks all six C2J wire protocols — 'json', 'rest-json', 'query', 'ec2',
'rest-xml' and 'smithy-rpc-v2-cbor' — resolves endpoints through each service's
endpoint-rule-set-1.json (the smithy rules language, partitions.json-backed), decodes
response event streams, and refuses anything it does not implement through a bind-time
trait gate. **Every service call is re-pointed**; the two presign helpers run on the core
SigV4 signer. Conformance is measured against botocore (docs/aws_sdk_call_testing.md and
docs/aws_sdk_call_coverage.md). What remains of aws-sdk-cpp is the auth surface:
credential providers (including STS assume-role / SSO / web-identity), the SigV4 signer,
and the core utilities the interpreter itself uses (JSON, URI, DateTime, base64,
HashingUtils for request checksums).

Status legend:

- **re-pointed** — runs through the interpreter. Equivalence was proven three ways while the
  SDK clients were still linked: `aws_sdk_serialization_fixtures()` compared the signed
  request of both paths for identical inputs (43/43 operations, including every one below);
  `test/sql/env/s3tables_interpreter_stub.test` ran the typed s3tables functions both ways
  against the offline stub and diffed full results; `test/sql/aws_sdk_call_live.test` diffed
  the listing functions both ways against real AWS. The response paths of the XML protocols
  are additionally pinned offline by `test/sql/env/aws_sdk_call_xml_stub.test`.
- **presign** — not an API call: a SigV4-presigned URL built on `Aws::Client::AWSAuthV4Signer`
  (aws-sdk-core), no service client. Parity with the SDK's `GeneratePresignedUrl` is pinned
  by the "RDS connect token" case of `aws_sdk_call_api_tests()` (normalizing only
  X-Amz-Date/Signature and the credential-scope date).

Replacement forms below name the op and the `inputs` STRUCT; `<caller>` stands for the
credentials provider + region the call site already resolved, used through the lower-level
entry `AwsSdkCall::Execute(db, op, inputs, options, provider, region)`.

## s3tables (rest-json, 13 ops) — all re-pointed

All routed through `S3TablesCaller` in `src/s3tables_functions.cpp`; pagination is followed
by the interpreter (modelled paginators), timestamps are formatted through the same SDK
`DateTime::ToGmtString(ISO_8601)` code, and failures keep the typed functions' exact
`"S3 Tables <Op> failed: <code> - <message>"` IOException shape.

| service op | replacement (op + inputs) | notes |
|---|---|---|
| ListTableBuckets | `Execute("s3tables list-table-buckets", NULL)` | Paginated; runs on TaskExecutor sweep threads, so the resolved model is passed in (no ClientContext there). |
| ListNamespaces | `Execute("s3tables list-namespaces", {tableBucketARN})` | Paginated. |
| ListTables | `Execute("s3tables list-tables", {tableBucketARN, namespace})` | Paginated. |
| CreateTableBucket | `Execute("s3tables create-table-bucket", {name, tags})` | Tag override rule (user tags beat the created-by/duckdb-version defaults) replicated with a std::map. |
| GetTableBucket | `Execute("s3tables get-table-bucket", {tableBucketARN})` | NotFoundException shape relied on by callers/tests — preserved from `x-amzn-errortype`. |
| GetTableMetadataLocation | `Execute("s3tables get-table-metadata-location", {tableBucketARN, namespace, name})` | |
| ListTagsForResource | `Execute("s3tables list-tags-for-resource", {resourceArn})` | |
| GetTableBucketPolicy | `Execute("s3tables get-table-bucket-policy", {tableBucketARN})` | "No policy" is the modelled NotFoundException — status checked, not thrown. |
| PutTableBucketPolicy | `Execute("s3tables put-table-bucket-policy", {tableBucketARN, resourcePolicy})` | Seal failure degrades to a warning. |
| DeleteTableBucketPolicy | `Execute("s3tables delete-table-bucket-policy", {tableBucketARN})` | Best-effort unseal: result ignored. |
| DeleteTable | `Execute("s3tables delete-table", {tableBucketARN, namespace, name})` | |
| DeleteNamespace | `Execute("s3tables delete-namespace", {tableBucketARN, namespace})` | |
| DeleteTableBucket | `Execute("s3tables delete-table-bucket", {tableBucketARN})` | 204/no-body success path covered by the stub test. |

## redshift-serverless ('json', 4 ops) — all re-pointed

All routed through `ServerlessCaller` in `src/redshift/redshift_serverless_utils.cpp`.
Site-specific InvalidConfigurationException messages preserved verbatim.

| service op | replacement (op + inputs) | notes |
|---|---|---|
| ListNamespaces | `Execute("redshift-serverless list-namespaces", NULL)` | Paginated; cross-account ownership check (RequireOwnedBy) identical. |
| ListWorkgroups | `Execute("redshift-serverless list-workgroups", NULL)` | Paginated; endpoint address/port read from the nested `endpoint` STRUCT. |
| GetNamespace | `Execute("redshift-serverless get-namespace", {namespaceName})` | |
| GetCredentials | `Execute("redshift-serverless get-credentials", {workgroupName, dbName?, durationSeconds?})` | **Mints live DB credentials** — dbPassword travels through the interpreter's response path; expiration formatted via the same SDK DateTime code. Covered by the fixtures (signed-request parity) and the retry case of the stub/API tests. |

## s3 (rest-xml, 16 ops) — all re-pointed

All routed through `S3Caller` in `src/s3_functions.cpp` (plus `MetadataCaller` in
`src/s3_metadata_functions.cpp`). S3's extras now come from the model data itself:
bucket addressing (virtual host, path style for dotted buckets and IP endpoints, access
points) is decided by S3's endpoint ruleset — botocore semantics, including the legacy
global endpoint for us-east-1 — with `urlEscapePath = false` signing, bare subresource
query keys (`?tagging`, signed without `=`), the CRC32 request checksum on
checksum-required operations (announced via x-amz-sdk-checksum-algorithm, exactly like
botocore; an explicit ChecksumAlgorithm input picks CRC32C/SHA1/SHA256/CRC64NVME), and the
bare `<Error><Code>` error shape.
HEAD errors arrive body-less — the status code is all callers get, as on the SDK path.

| service op | replacement (op + inputs) | notes |
|---|---|---|
| HeadBucket (LocateBucket + probe) | `Execute("s3 head-bucket", {Bucket})` | 404/403/301 distinguished by http_status; the redirect's `x-amz-bucket-region` is read off `AwsCallResult::response_headers`. |
| GetBucketTagging | `Execute("s3 get-bucket-tagging", {Bucket})` | "NoSuchTagSet" is the modelled "no tags" answer the caller swallows. |
| DeleteBucketTagging | `Execute("s3 delete-bucket-tagging", {Bucket})` | |
| PutBucketTagging | `Execute("s3 put-bucket-tagging", {Bucket, Tagging: {TagSet}})` | XML body + request checksum. |
| PutBucketVersioning | `Execute("s3 put-bucket-versioning", {Bucket, VersioningConfiguration})` | XML body. |
| GetBucketVersioning | `Execute("s3 get-bucket-versioning", {Bucket})` | |
| PutPublicAccessBlock | `Execute("s3 put-public-access-block", {Bucket, PublicAccessBlockConfiguration})` | XML body. |
| GetPublicAccessBlock | `Execute("s3 get-public-access-block", {Bucket})` | "NoSuchPublicAccessBlockConfiguration" is a modelled "none" answer. |
| ListObjectVersions | `Execute("s3 list-object-versions", {Bucket, MaxKeys, KeyMarker?, VersionIdMarker?})` | Dual-token paginator (KeyMarker + VersionIdMarker) is not modelled by the interpreter; `ForEachObjectBatch` loops the markers itself, exactly as the SDK path did. |
| DeleteObjects | `Execute("s3 delete-objects", {Bucket, Delete: {Objects, Quiet}})` | XML body + checksum; per-key failures come back in the flattened `Errors` list, reported row-wise. |
| ListBuckets | `Execute("s3 list-buckets", {MaxBuckets, BucketRegion?, ContinuationToken?})` | Account-level endpoint (no bucket). s3_buckets streams page-by-page, so it drives the token itself (`paginate: false`). |
| CreateBucket | `Execute("s3 create-bucket", {Bucket, CreateBucketConfiguration?})` | us-east-1 must OMIT the LocationConstraint body — the caller omits the member. |
| DeleteBucket (cleanup + delete) | `Execute("s3 delete-bucket", {Bucket})` | |
| GetBucketMetadataConfiguration | `Execute("s3 get-bucket-metadata-configuration", {Bucket})` | The output's payload member wraps the whole response root. |
| CreateBucketMetadataConfiguration | `Execute("s3 create-bucket-metadata-configuration", {Bucket, MetadataConfiguration})` | XML body + checksum. |
| DeleteBucketMetadataConfiguration | `Execute("s3 delete-bucket-metadata-configuration", {Bucket})` | |

## cloudformation (query, 5 ops) — all re-pointed

All routed through `CfnCaller` in `src/cloudformation_functions.cpp`. The query protocol is
form-encoded POST bodies (`Action=...&Version=...&` + the C2J flattening rules) with XML
responses unwrapped through `<OperationNameResponse>/<resultWrapper>`; errors keep the
`<ErrorResponse><Error><Code>` shape, so the "ValidationError" / "does not exist" matching
for the stack-gone answer is unchanged. `cloudformation_list_stacks` validates
`status_filter` against the model's StackStatus enum (what the SDK's mapper used to do).

| service op | replacement (op + inputs) | notes |
|---|---|---|
| GetTemplateSummary | `Execute("cloudformation get-template-summary", {TemplateURL \| TemplateBody})` | Declared-parameter defaults detected by member presence (JSON key), matching `DefaultValueHasBeenSet()`. |
| CreateStack | `Execute("cloudformation create-stack", {StackName, TemplateURL?, TemplateBody?, Parameters, Tags, Capabilities})` | List members flatten to `Parameters.member.N.ParameterKey` form keys. |
| DescribeStacks | `Execute("cloudformation describe-stacks", {StackName?})` | Paginated (NextToken); the no-argument region sweep passes the resolved model into TaskExecutor tasks. |
| DeleteStack | `Execute("cloudformation delete-stack", {StackName})` | StackName/ARN length trap, see convention notes. |
| ListStacks | `Execute("cloudformation list-stacks", {StackStatusFilter})` | Paginated. |

## redshift (query, 2 ops) — all re-pointed

Routed through `src/redshift/redshift_utils.cpp` (the functions now take the
`ClientContext`, which anchors model resolution; the AWS identity stays the
caller-resolved provider).

| service op | replacement (op + inputs) | notes |
|---|---|---|
| DescribeClusters | `Execute("redshift describe-clusters", {ClusterIdentifier?})` | Paginated via Marker; namespace-ARN suffix matching happens client-side. |
| GetClusterCredentialsWithIAM | `Execute("redshift get-cluster-credentials-with-iam", {ClusterIdentifier, DbName?, DurationSeconds?})` | Mints live DB credentials; Expiration is a modelled timestamp, formatted via the same SDK DateTime code. |

## rds — re-pointed + presign

| service op | replacement | notes |
|---|---|---|
| DescribeDBInstances | `Execute("rds describe-db-instances", {DBInstanceIdentifier?})` (`src/rds/rds_utils.cpp`) | Paginated via Marker. |
| GeneratePresignedUrl (`rds-db` connect token) | `Rds::GenerateAuthToken`: `AWSAuthV4Signer("rds-db").PresignRequest` over a hand-built `GET /?Action=connect&DBUser=...`, 900 s expiry, nothing sent | **presign** — the SDK helper was a signer presign one layer down; this calls the signer directly. Also used by the `rds` template secret (aws_secret.cpp). |

## sts — credential providers, not client calls

STS is used only inside the SDK's credential providers (`CredentialsProviderFromSecret`,
assume-role / web-identity chains in `src/aws_secret.cpp`). There is no client call to
re-point; replacing it means reimplementing credential resolution, which is out of scope for
the interpreter (it *consumes* providers through the lower-level Execute entry).

## Endpoints

Endpoint resolution runs the service's `endpoint-rule-set-1.json` through the rules engine
(`src/aws_sdk_endpoint_rules.cpp`; `aws_sdk_resolve_endpoint()` exposes it for inspection),
driven by the region, the `fips`/`dualstack`/`force_path_style`/`accelerate` options,
staticContextParams and member contextParams. `options.endpoint`, else
`AWS_ENDPOINT_URL_<SERVICE-ID>` / `AWS_ENDPOINT_URL`, becomes the SDK::Endpoint builtin, so
the RULES decide how a custom endpoint is used — S3 keeps IP-host endpoints (the stub,
MinIO-by-IP) path-style and virtual-hosts name endpoints, like botocore. A model without a
ruleset falls back to the endpointPrefix template. Offline tests that assert full URLs pin
`options.endpoint` to stay independent of the ambient environment.

The typed functions resolve their service model exactly like `aws_sdk_call` does: an
`aws_sdk_models_path` directory that contains the service (e.g. an `s3/` dir) **overrides
the baked model for the typed functions too**. That is how a newer model revision can be
tried out against the typed surface, and it is never silent — the resolution logs a warning
naming the overriding directory. (A raw botocore directory needs no `memberOrder` anymore:
the model loader recovers each shape's member order from the JSON text itself, so rest-xml
bodies keep the model-file order either way.)

## The remaining SDK footprint (round 4, measured on a 16-core aarch64 AL2023 host)

Linked: **aws-sdk-core + sso + sts + identity-management** — nothing else. They serve:

1. **The credential chain** (`src/aws_secret.cpp`): profile/SSO/STS-assume-role/
   web-identity/process/container/IMDS resolution. This is the bulk of what remains and
   the real project in dropping the SDK entirely.
2. **The SigV4 signer** (`Aws::Client::AWSAuthV4Signer`, in core): signs every interpreter
   request and presigns the RDS connect token. Reimplementable in a few hundred lines
   (HMAC-SHA256 over the canonical request; DuckDB ships SHA/HMAC primitives).
3. **Core utilities the interpreter uses**: the cJSON wrapper (`Aws::Utils::Json`),
   `Aws::Http::URI` (path-segment encoding), `DateTime` (ISO8601/RFC822 formatting),
   base64 and `StringUtils::URLEncode`. Each individually small.

Dropping the SDK entirely therefore means reimplementing the credential chain (or scoping
it: static keys + STS assume-role via the interpreter's own query protocol would cover
most uses — STS itself is a query-protocol service the interpreter could call), plus the
signer and utility shims. The interpreter has no remaining dependency on any SDK *service*
library, generated client, or model.

Measured before (round-3 head ccb178d) → after (this round), release builds, clean vcpkg
(`VCPKG_BINARY_SOURCES=clear`), suite run offline:

| metric | before | after |
|---|---|---|
| loadable extension, stripped | 54,819,520 B | 47,545,136 B (−13.3%) |
| loadable extension, unstripped | 70,046,550 B | 61,031,990 B |
| `nm \| grep -c _ZN3Aws` | 9,567 | 2,398 (service-client namespaces: 0) |
| vcpkg `aws-sdk-cpp` build | 44 s, 13 features | 40 s, 8 features |
| clean `make release` wall | 10m54s | 10m57s (unchanged) |
| offline test-suite wall | ~2.1 s | ~1.9 s (noise; the control-plane tests are offline) |

The build times are like-for-like: both sides were measured with a truly cold compiler
cache (this host wraps compilers in ccache; each build ran with a fresh empty `CCACHE_DIR`)
and `VCPKG_BINARY_SOURCES=clear`. Two notes on reading them: the duckdb vcpkg overlay
port's *default* features still include s3, dynamodb, kinesis and cognito-identity, so
vcpkg keeps building (but no longer linking) those; the manifest drop removes
cloudformation/rds/redshift/redshift-serverless/s3tables from the build. And a cold clean
build is dominated by compiling duckdb itself, which is why the wall clock does not move —
on this host the SDK was never the slow part of a clean build; the durable win is the
binary and the symbol surface, not build time.

(At the time of that measurement six services were baked, ~460 KB of compressed model
data; since then every botocore service model is baked in - ~455 services, ~4.6 MB
compressed, ~5 MB on the loadable extension - selectable at compile time with the
`AWS_BAKED_SERVICES` CMake option, provenance via `aws_sdk_models_version()`. The net
size win over the SDK's generated clients stands either way.)
