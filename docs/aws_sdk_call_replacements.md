# The aws-sdk-cpp → AwsSdkCall replacement map

Every AWS SDK client call this extension makes today, with its 1-1 replacement through the
model-driven interpreter (`AwsSdkCall::Execute`, `src/include/aws_sdk_call.hpp`), what blocks
it where blocked, and the risks a swap carries. This map is the plan for eventually removing
the aws-sdk-cpp client dependency; **the SDK is still linked and remains the default path**.

Status legend:

- **re-pointed** — already runs through the interpreter when `SET GLOBAL
  aws_use_model_interpreter = true` (default `false`; the SDK path stays the default).
  Equivalence is proven three ways: `aws_sdk_serialization_fixtures()` compares the signed
  request of both paths for identical inputs (18/18 in `test/sql/aws_sdk_call.test`);
  `test/sql/env/s3tables_interpreter_stub.test` runs every typed s3tables function both ways
  against the offline stub and diffs full results; `test/sql/aws_sdk_call_live.test` diffs
  the listing functions both ways against real AWS.
- **blocked: \<reason\>** — cannot re-point yet; the reason names the missing piece.

Replacement forms below name the op and the `inputs` STRUCT; `<caller>` stands for the
credentials provider + region the call site already resolved, used through the lower-level
entry `AwsSdkCall::Execute(db, op, inputs, options, provider, region)`.

## s3tables (rest-json, 13 ops) — all re-pointed

All routed through `S3TablesCaller` in `src/s3tables_functions.cpp`; pagination is followed
by the interpreter (modelled paginators), timestamps are formatted through the same SDK
`DateTime::ToGmtString(ISO_8601)` code, and failures keep the typed functions' exact
`"S3 Tables <Op> failed: <code> - <message>"` IOException shape.

| SDK call (file:line) | service op | replacement (op + inputs) | status / risk notes |
|---|---|---|---|
| `src/s3tables_functions.cpp:288` | ListTableBuckets | `Execute("s3tables list-table-buckets", NULL)` | re-pointed. Paginated; runs on TaskExecutor sweep threads, so the resolved model is passed in (no ClientContext there). |
| `src/s3tables_functions.cpp:506` | ListNamespaces | `Execute("s3tables list-namespaces", {tableBucketARN})` | re-pointed. Paginated. |
| `src/s3tables_functions.cpp:639` | ListTables | `Execute("s3tables list-tables", {tableBucketARN, namespace})` | re-pointed. Paginated. |
| `src/s3tables_functions.cpp:881` | CreateTableBucket | `Execute("s3tables create-table-bucket", {name, tags})` | re-pointed. Tag override rule (user tags beat the created-by/duckdb-version defaults) replicated with a std::map on both paths. |
| `src/s3tables_functions.cpp:961` | GetTableBucket | `Execute("s3tables get-table-bucket", {tableBucketARN})` | re-pointed. NotFoundException shape relied on by callers/tests — preserved from `x-amzn-errortype`. |
| `src/s3tables_functions.cpp:1043` | GetTableMetadataLocation | `Execute("s3tables get-table-metadata-location", {tableBucketARN, namespace, name})` | re-pointed. |
| `src/s3tables_functions.cpp:1113` | ListTagsForResource | `Execute("s3tables list-tags-for-resource", {resourceArn})` | re-pointed. |
| `src/s3tables_functions.cpp:1208` | GetTableBucketPolicy | `Execute("s3tables get-table-bucket-policy", {tableBucketARN})` | re-pointed. "No policy" is the modelled NotFoundException — status checked, not thrown. |
| `src/s3tables_functions.cpp:1377` | PutTableBucketPolicy | `Execute("s3tables put-table-bucket-policy", {tableBucketARN, resourcePolicy})` | re-pointed. Seal failure degrades to a warning on both paths. |
| `src/s3tables_functions.cpp:1227` | DeleteTableBucketPolicy | `Execute("s3tables delete-table-bucket-policy", {tableBucketARN})` | re-pointed. Best-effort unseal: result ignored on both paths. |
| `src/s3tables_functions.cpp:1297` | DeleteTable | `Execute("s3tables delete-table", {tableBucketARN, namespace, name})` | re-pointed. |
| `src/s3tables_functions.cpp:1311` | DeleteNamespace | `Execute("s3tables delete-namespace", {tableBucketARN, namespace})` | re-pointed. |
| `src/s3tables_functions.cpp:1411` | DeleteTableBucket | `Execute("s3tables delete-table-bucket", {tableBucketARN})` | re-pointed. 204/no-body success path covered by the stub test. |

## redshift-serverless ('json', 4 ops) — all re-pointed

All routed through `ServerlessCaller` in `src/redshift/redshift_serverless_utils.cpp`
(`RedshiftServerless::ResolveTarget` / `GetCredentials` now take the `ClientContext`, which
picks the path; the AWS identity stays the caller-resolved provider). Site-specific
InvalidConfigurationException messages preserved verbatim.

| SDK call (file:line) | service op | replacement (op + inputs) | status / risk notes |
|---|---|---|---|
| `src/redshift/redshift_serverless_utils.cpp:172` | ListNamespaces | `Execute("redshift-serverless list-namespaces", NULL)` | re-pointed. Paginated; cross-account ownership check (RequireOwnedBy) identical. |
| `src/redshift/redshift_serverless_utils.cpp:212` | ListWorkgroups | `Execute("redshift-serverless list-workgroups", NULL)` | re-pointed. Paginated; endpoint address/port read from the nested `endpoint` STRUCT. |
| `src/redshift/redshift_serverless_utils.cpp:256` | GetNamespace | `Execute("redshift-serverless get-namespace", {namespaceName})` | re-pointed. |
| `src/redshift/redshift_serverless_utils.cpp:359` | GetCredentials | `Execute("redshift-serverless get-credentials", {workgroupName, dbName?, durationSeconds?})` | re-pointed. **Mints live DB credentials** — dbPassword travels through the interpreter's response path; expiration formatted via the same SDK DateTime code. Not exercisable against the stub through SQL (only reachable via ATTACH); covered by the fixtures (signed-request parity) and the retry case of the stub/API tests. |

## s3 (rest-xml, 16 ops) — blocked: rest-xml protocol not implemented

The interpreter speaks 'json' and 'rest-json' only. Everything here additionally rides S3's
special endpoint rules (virtual-host bucket addressing, `s3.<region>.amazonaws.com`), which
the template endpoint resolver does not produce — these need the endpoint rule-set
interpreter as well as a rest-xml (de)serializer (tinyxml2 ships inside aws-sdk-core and is
already linked). Error handling in these functions relies on `GetExceptionName()` of XML
error bodies (`<Error><Code>`), a shape ParseErrorInfo does not read yet.

| SDK call (file:line) | service op | replacement once rest-xml exists | blocker / risk notes |
|---|---|---|---|
| `src/s3_functions.cpp:275` | HeadBucket | `Execute("s3 head-bucket", {Bucket})` | rest-xml; HEAD carries no body, errors arrive body-less (status-only) — error mapping differs from the XML-body ops. |
| `src/s3_functions.cpp:668` | HeadBucket (probe) | same | rest-xml; used as an existence probe, distinguishes 404/403/301 by exception name. |
| `src/s3_functions.cpp:296` | GetBucketTagging | `Execute("s3 get-bucket-tagging", {Bucket})` | rest-xml; "NoSuchTagSet" error is the modelled "no tags" answer the caller swallows. |
| `src/s3_functions.cpp:315` | DeleteBucketTagging | `Execute("s3 delete-bucket-tagging", {Bucket})` | rest-xml. |
| `src/s3_functions.cpp:333` | PutBucketTagging | `Execute("s3 put-bucket-tagging", {Bucket, Tagging: {TagSet}})` | rest-xml; XML body serialization + Content-MD5 the SDK adds on this op. |
| `src/s3_functions.cpp:357` | PutBucketVersioning | `Execute("s3 put-bucket-versioning", {Bucket, VersioningConfiguration})` | rest-xml; XML body. |
| `src/s3_functions.cpp:367` | GetBucketVersioning | `Execute("s3 get-bucket-versioning", {Bucket})` | rest-xml. |
| `src/s3_functions.cpp:388` | PutPublicAccessBlock | `Execute("s3 put-public-access-block", {Bucket, PublicAccessBlockConfiguration})` | rest-xml; XML body. |
| `src/s3_functions.cpp:399` | GetPublicAccessBlock | `Execute("s3 get-public-access-block", {Bucket})` | rest-xml; "NoSuchPublicAccessBlockConfiguration" is a modelled "none" answer. |
| `src/s3_functions.cpp:422` | ListObjectVersions | `Execute("s3 list-object-versions", {Bucket, Prefix?, KeyMarker?, VersionIdMarker?})` | rest-xml; dual-token paginator (KeyMarker + VersionIdMarker) — the current paginator interpreter handles single string tokens only. |
| `src/s3_functions.cpp:485` | DeleteObjects | `Execute("s3 delete-objects", {Bucket, Delete: {Objects, Quiet}})` | rest-xml; XML body + required Content-MD5 header; partial-failure response (per-key errors) the caller reports row-wise. |
| `src/s3_functions.cpp:560` | ListBuckets | `Execute("s3 list-buckets", NULL)` | rest-xml; account-level endpoint (no bucket), paginated via ContinuationToken. |
| `src/s3_functions.cpp:689` | CreateBucket | `Execute("s3 create-bucket", {Bucket, CreateBucketConfiguration?})` | rest-xml; us-east-1 must OMIT the LocationConstraint body — region-dependent request shape. |
| `src/s3_functions.cpp:713` | DeleteBucket (cleanup) | `Execute("s3 delete-bucket", {Bucket})` | rest-xml. |
| `src/s3_functions.cpp:999` | DeleteBucket | same | rest-xml. |
| `src/s3_metadata_functions.cpp:112` | GetBucketMetadataConfiguration | `Execute("s3 get-bucket-metadata-configuration", {Bucket})` | rest-xml; newest S3 surface — model/SDK drift risk, see pack_aws_models notes. |
| `src/s3_metadata_functions.cpp:217` | CreateBucketMetadataConfiguration | `Execute("s3 create-bucket-metadata-configuration", {Bucket, MetadataConfiguration})` | rest-xml; XML body + Content-MD5. |
| `src/s3_metadata_functions.cpp:254` | DeleteBucketMetadataConfiguration | `Execute("s3 delete-bucket-metadata-configuration", {Bucket})` | rest-xml. |

## cloudformation (query, 5 ops) — blocked: query protocol not implemented

The 'query' protocol is form-encoded POST bodies (`Action=DescribeStacks&Version=...&
StackName=...`) with XML responses — neither serializer exists yet. Error shape:
`<ErrorResponse><Error><Code>`; `cloudformation_functions.cpp` matches
"ValidationError"/"does not exist" messages for the stack-gone answer.

| SDK call (file:line) | service op | replacement once 'query' exists | blocker / risk notes |
|---|---|---|---|
| `src/cloudformation_functions.cpp:260` | GetTemplateSummary | `Execute("cloudformation get-template-summary", {TemplateURL \| TemplateBody})` | query protocol; 51,200-byte TemplateBody goes form-encoded. |
| `src/cloudformation_functions.cpp:419` | CreateStack | `Execute("cloudformation create-stack", {StackName, TemplateURL?, TemplateBody?, Parameters, Tags, ...})` | query protocol; list members flatten to `Parameters.member.N.ParameterKey` form keys. |
| `src/cloudformation_functions.cpp:561,679,924` | DescribeStacks | `Execute("cloudformation describe-stacks", {StackName?})` | query protocol; paginated (NextToken); "stack does not exist" arrives as ValidationError text the callers match on. |
| `src/cloudformation_functions.cpp:712` | DeleteStack | `Execute("cloudformation delete-stack", {StackName})` | query protocol; StackName/ARN length trap, see convention notes. |
| `src/cloudformation_functions.cpp:831` | ListStacks | `Execute("cloudformation list-stacks", {StackStatusFilter})` | query protocol; paginated. |

## redshift (query, 2 ops) — blocked: query protocol not implemented

| SDK call (file:line) | service op | replacement once 'query' exists | blocker / risk notes |
|---|---|---|---|
| `src/redshift/redshift_utils.cpp:33,72` | DescribeClusters | `Execute("redshift describe-clusters", {ClusterIdentifier?})` | query protocol; paginated via Marker; namespace-ARN suffix matching happens client-side. |
| `src/redshift/redshift_utils.cpp:112` | GetClusterCredentialsWithIAM | `Execute("redshift get-cluster-credentials-with-iam", {ClusterIdentifier, DbName?, DurationSeconds?})` | query protocol; mints live DB credentials. |

## rds — blocked: query protocol + a presign helper

| SDK call (file:line) | service op | replacement | blocker / risk notes |
|---|---|---|---|
| `src/rds/rds_utils.cpp:37` | DescribeDBInstances | `Execute("rds describe-db-instances", {DBInstanceIdentifier?})` | query protocol; paginated via Marker. |
| `src/rds/rds_utils.cpp:86` | GeneratePresignedUrl (`rds-db` connect token) | not an API call — needs a presign entry on the interpreter (SigV4 query-string signing of `GET /?Action=connect&DBUser=...`, 900s expiry, no request sent) | the SDK helper signs into the query string (X-Amz-Signature et al.); an `AwsSdkCall::Presign(...)` producing the URL would replace it. The commented-out `GenerateConnectAuthToken` (`rds_utils.cpp:76`) is the same thing one layer up. |

## sts — blocked: credential providers, not client calls

STS is used only inside the SDK's credential providers (`CredentialsProviderFromSecret`,
assume-role / web-identity chains in `src/aws_secret.cpp`). There is no client call to
re-point; replacing it means reimplementing credential resolution, which is out of scope for
the interpreter (it *consumes* providers through the lower-level Execute entry).

## How to flip the switch

```sql
SET GLOBAL aws_use_model_interpreter = true;   -- typed functions use the interpreter
SET GLOBAL aws_use_model_interpreter = false;  -- default: the aws-sdk-cpp clients
```

Both paths honor `AWS_ENDPOINT_URL_<SERVICE>` / `AWS_ENDPOINT_URL` (the SDK natively, the
interpreter via `ResolveAwsSdkEndpoint`), which is what lets
`test/sql/env/s3tables_interpreter_stub.test` run the typed functions both ways against the
local stub with no AWS account. The interpreter's full endpoint precedence is
`options.endpoint` > `AWS_ENDPOINT_URL_<SERVICE-ID>` > `AWS_ENDPOINT_URL` > the model's
default endpoint for the region — so offline tests that assert full URLs pin
`options.endpoint` to stay independent of the ambient environment.

With the switch on, the typed functions resolve their service model exactly like
`aws_sdk_call` does: an `aws_sdk_models_path` directory that contains the service (e.g. an
`s3tables/` dir) **overrides the baked model for the typed functions too**. That is how a
newer model revision can be tried out against the typed surface, and it is never silent — the
resolution logs a warning naming the overriding directory.
