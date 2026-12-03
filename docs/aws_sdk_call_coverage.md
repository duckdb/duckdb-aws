# aws_sdk_call conformance coverage (round 11, on rounds 9 + 10 merged)

The interpreter measured against botocore as the oracle: for every operation of every
service in a botocore `data` checkout (botocore 1.44.17 @ 68dc87f, 2026-12-01; 488
service directories), build the same request on both sides from a deterministic generated
input and diff method/URL/headers/body (signature-dependent headers stripped, bodies
decoded, query sorted). How to run everything:
[aws_sdk_call_testing.md](aws_sdk_call_testing.md); the harness itself:
`scripts/aws_sdk_call_conformance/` (`make conformance`).

**Since the bake-all change, the sweep runs `--baked`:** every botocore service model is
compiled into the extension (455 services, ~4.6 MB compressed; `aws_sdk_models_version()`
reports the provenance), and the DuckDB side resolves models from that baked set with no
`models_path` - the sweep now measures the bits that ship, baking pipeline included. The
first baked run caught exactly one class of bug the models_path runs structurally could
not: the generator's documentation-stripping ate shape members literally named `examples`
(9 FAILs across bedrock, bedrock-agentcore-control, qbusiness, qconnect). With that
fixed, the round-6 baked totals were identical to the round-6 models_path run: 19,971
PASS / 610 GATED / 114 EXCLUDED / 0 FAIL. The official protocol vectors re-ran unchanged
(566 pass / 0 fail / 88 gated / 78 ignored; local vectors 14/14) and the offline suite is
744 assertions / 24 cases green (a provenance + baked-resolution test was added).

**Round 7 implemented member-level `flattened`** (`in:/out: member:flattened` - a
`flattened: true` on a member *reference*, which C2J merges into the target shape; S3's
`*AndOperator`/`*OrOperator` `Tags`/`Prefixes` members are the real cases). The 17
operations previously gated by it now PASS, verified by re-running the sweep for the two
services whose models carry the trait: s3 (13 un-gated: the lifecycle / replication /
analytics / metrics / intelligent-tiering get+put+list family) now 98 PASS / 17 GATED /
4 EXCLUDED / 0 FAIL, and sqs (4 un-gated; its json protocol gives the legacy trait no
wire effect) now 23 PASS / 0 GATED / 0 FAIL. (Round 7 totals: 19,988 PASS / 593 GATED /
114 EXCLUDED / 0 FAIL.)

**Round 9 completed the rest-xml protocol** short of streaming object bodies. Four trait
families left the gate, every C2J reference now resolving like botocore's
`resolve_shape_ref` (reference traits win, target-shape traits fill in): **XML attributes
and element namespaces** both directions (`in:/out:member:xmlAttribute`,
`member:xmlNamespace` and `shape:xmlNamespace` with uri+prefix - the S3 Grantee
`xsi:type` case, byte-compared for all three grantee kinds by the new fixed-input oracle
`make conformance-restxml`), **shape-level locationName** renames (`shape:locationName` -
SSE-KMS / SSE-S3, SimplePrefix / PartitionedPrefix, DefaultStorageClassConfiguration;
empty structures now render ElementTree's self-closing `<SimplePrefix />`), **rest-xml
body members outside a payload** (the input structure itself is the document, rooted by
the operation's input-reference locationName + xmlNamespace - all 25 route53/s3control/s3
roots), and **wrapped XML map serialization** (s3control CreateJob's UserArguments).
rest-xml moves from 360 PASS / 102 GATED to **455 PASS / 7 GATED / 4 EXCLUDED / 0 FAIL** - route53 and cloudfront at
100%, the 7 remaining gated being s3's streaming family and one s3control PATCH. Totals
move to **20,083 PASS / 498 GATED / 114 EXCLUDED / 0 FAIL** (full 455-service re-run; the
reference-resolution merge touches every protocol and nothing else moved).

**Round 10 implemented streaming blobs as BOUNDED blobs** (see "Bounded streaming blobs"
below): `in:/out: member:streaming` and `shape:streaming`, `in:shape:requiresLength`,
`op:authtype:v4-unsigned-body` / `op:unsignedPayload`, and
`op:httpChecksum.requestValidationModeMember`. Every operation gated only by those traits
now PASSES - s3 put-object/upload-part/get-object/get-part and friends, glacier
upload-archive (with botocore's tree-hash customization), lambda invoke-async, ebs,
lex/lexv2-runtime, mediastore-data, omics, polly, codeartifact, lakeformation,
medical-imaging, kinesis-video and the rest of the 21 services carrying the traits.
On its own (based on round 8) round 10 moved the totals to 20,027 PASS / 554 GATED; zero streaming,
unsigned-payload or checksum-validation gates remain. The tables below carry the updated
numbers.

**Merged (rounds 9 + 10 together):** **20,122 PASS / 459 GATED / 114 EXCLUDED / 0 FAIL** (full 455-service re-run). rest-xml is at 461 PASS / 1 GATED (one s3control PATCH) - round 9's XML traits and round 10's bounded blobs together leave nothing else gated there; what remains overall is PATCH (424), required endpoint discovery (32) and three one-off traits.

**Round 11 closed a batch of behaviour gaps** on top of that (all offline-tested; the sweep
re-ran IDENTICAL at 20,122 / 459 / 114 / 0, since its generated inputs fill every member
and it parses no responses): the **input half of the trait gate is scoped to the members a
call passes** (op-level and output traits stay unconditional; `make conformance-scoped`
proves omitted members leave the request byte-identical to botocore's); **multi-result-key
paginators** (cloudwatch ListMetrics, kinesis ListStreams with `more_results`) unnest the
primary key and carry the others as per-page columns, and operations **without** a
modelled paginator paginate **by convention** (NextToken/MaxResults style; botocore has no
such fallback - opt out with `paginate := false`); S3 **301 region redirects** retry once in
`x-amz-bucket-region` like botocore's S3RegionRedirector; `s3 get-bucket-location` parses
its payload-root scalar (and maps the empty us-east-1 form); **dry_run keeps the real output
columns** (NULL) so recipe chains bind; `options.empty_status`; and the `aws.system-table`
recipe enables the **Glue catalog export and Athena** families through the interpreter. The
s3tables signing path (the system-tables listing functions) is pinned by three layers - the
stub now verifies SigV4 on every s3tables request (testing doc, layer 4).

Verdicts: **PASS** - byte-conformant with the request botocore sends. **GATED** - the
trait gate refused the operation up front (bind time, dry_run included) because its model
uses a trait the interpreter does not implement; nothing non-conformant can reach the
wire. Since round 11 the gate's INPUT half is scoped to the members a call actually
passes (an absent member has no wire effect; op-level and output-side traits still gate
unconditionally) - the sweep's generated inputs fill every member, so its GATED counts
are unchanged by the scoping, and `make conformance-scoped` byte-compares the
omitted-member requests against botocore. **EXCLUDED** - neither side applies: botocore itself cannot build the request from a
generated input (ARN-shaped parameters fed `x1`, bearer-token-only services, required
recursion beyond the generator's cap) or the operation is a named exclusion (request event
streams). **FAIL** - a real conformance difference; the green condition is FAIL = 0.

## The sweep, per protocol

| protocol | services | operations | pass | gated | excluded | fail |
|---|---|---|---|---|---|---|
| ec2 | 1 | 862 | 862 | 0 | 0 | 0 |
| json | 154 | 7,252 | 7,164 | 33 | 55 | 0 |
| query | 17 | 1,185 | 1,185 | 0 | 0 | 0 |
| rest-json | 272 | 10,611 | 10,131 | 425 | 55 | 0 |
| rest-xml | 4 | 466 | 461 | 1 | 4 | 0 |
| smithy-rpc-v2-cbor | 7 | 319 | 319 | 0 | 0 | 0 |
| **total** | **455** | **20,695** | **20,122** | **459** | **114** | **0** |

(Dual-protocol services count under the protocol botocore resolves - its priority order
puts json before smithy-rpc-v2-cbor, so the 7 cbor services here are the cbor-only ones;
the protocol itself is exercised by 15 + 35 official vector cases both directions and the
41 dual-protocol services' models parse under both.)

No service has a FAIL; there is no per-service failure table to show. Round 6 re-ran the
sweep after its fixes with an identical result - and, for the first time, actually signed
with the harness's fake credentials (see "Structural blind spots" below).

## The other layers

| layer | result |
|---|---|
| official protocol vectors (input + output, 6 protocols) | 621 pass / **0 fail** / 33 gated / 78 on botocore's own ignore list (round 8: 583 / 71 gated; round 9's rest-xml work un-gated 37 cases; round 11's input-scoped gate admits one more - a case whose gating trait sits on a member its params omit; round 10 alone left them unchanged, the official suites carry zero streaming cases - the remaining 33 are flattened XML maps, XML unixTimestamp responses and request event streams) |
| rest-xml fixed-input oracle (`make conformance-restxml`: the three Grantee kinds + x-amz-grant headers byte-compared against botocore's serializer, a mixed-grantee GetBucketAcl fixture against its parser) | **11 / 11 match** |
| repo-local protocol vectors (`test/aws_sdk_call_vectors`: sparse nulls json/rest-json/cbor both directions, CBOR timestamps past 2^63) | **14 / 14 pass** |
| smithy endpoint-rules vectors (aws-sdk-js-v3 corpus) | **11,942 / 11,942 pass**, URL **and** signing properties: the 811 cases with `authSchemes` expectations assert signingName / signingRegion / disableDoubleEncoding (2,933 skipped structurally: operationInputs-style cases, services without a botocore model) |
| SigV4 signature parity vs botocore's signer (`make conformance-sigv4`) | **16 / 16** Authorization headers byte-identical, incl. an UNSIGNED-PAYLOAD streaming case and (round 11) the s3tables ListNamespaces / GetTableMetadataLocation listing path |
| scoped-inputs oracle (`make conformance-scoped`: requests that OMIT optional members - PutObject without Body, a lifecycle rule without tags, UpdateFunctionCode without ZipFile - byte-compared against botocore) | **5 / 5 match** |
| event-stream decoder, crafted + fuzzed frames under ASAN | 13 crafted CRC-valid malformed frames pinned in SQL; 5,013 frames ASAN-clean (round 5's decoder: heap-buffer-overflow READ 65535) |
| offline stub tests (responses, pagination incl. multi-result-key / more_results / convention, retries, S3 301 redirect, event streams, bounded blobs, checksum validation, max_body_size; the stub VERIFIES SigV4 on every s3tables request) | 133 + 87 + 63 assertions green |
| moto server-mode integration (one op per protocol, error rows, the put/get round trip with tags + metadata + checksums + Range) | 40 assertions green, on a FRESH server |
| offline unit suite | 912 assertions / 25 cases green |

## Structural blind spots (why green is not the whole story)

The round-5 review found three real wire bugs in a fully green run, each in a spot no
layer could see. Round 6 fixed the bugs and closed what it could of the spots:

| blind spot | bug it hid (round 5) | round-6 coverage |
|---|---|---|
| the sweep's generator never emits NULLs; the official vectors have zero sparse cases | sparse list/map nulls silently dropped from JSON bodies (rds-data array params shift position) | local vectors, both directions, json/rest-json/cbor; testsvc pins |
| the sweep strips Authorization; the endpoint runner compared URLs only | s3tables / s3outposts single-encoded their canonical path (SignatureDoesNotMatch on reserved-char labels) | endpoint runner asserts authSchemes (811 cases); the encoding rule is one pinned helper |
| the trait gate tokenizes only explicit keys, not location defaults | default-rfc822 header timestamps threw in typed mode after a successful call | timestamps parse in every rendering; 31 vector cases un-gated |
| the sweep's secret silently failed to create (httpfs not loaded with autoload off) | every dry_run was signed with the host's real credential chain | harness fails closed, `aws_default_credentials=false`, verified AKIDEXAMPLE |

Still open: generated strings are all `x1` (uri-label encoding is vector-covered only), and
no layer compares Authorization byte-for-byte with botocore. Growing the generator (one
NULL per sparse member, reserved characters in one label per op) is the cheapest next step.

## Gated operations by trait (what the 459 are)

| trait | ops | why it is gated |
|---|---|---|
| `op:http.method:PATCH` | 424 | DuckDB's HTTP layer has no PATCH verb (core change needed) |
| `op:endpointdiscovery.required` | 32 | timestream-style per-account endpoint discovery (needs a DescribeEndpoints round trip + cache) |
| `in:member:enum` | 1 | a member-level enum key (one odd model) |
| `op:requestcompression` | 1 | gzip request bodies |
| `out:member:idempotencyToken` | 1 | an idempotency token on an OUTPUT member (one odd model) |

Round 10 emptied three rows of this table: `in:/out: streaming` (41 ops),
`op:authtype:v4-unsigned-body` / `op:unsignedPayload` (10) and
`op:httpChecksum.requestValidationModeMember` (3) - see the next section.

## Bounded streaming blobs (round 10): identical, deliberately different, and the cap

C2J marks some blob payloads `streaming` (s3 Put/GetObject bodies, glacier archives,
polly audio, ...). The interpreter treats them as **bounded blobs**:

**Identical to botocore:** the request body bytes, every modeled header (incl. the
caller-chosen `ChecksumAlgorithm`'s up-front `x-amz-checksum-*` value and glacier's
`x-amz-sha256-tree-hash`), the URL, UNSIGNED-PAYLOAD signing for
`v4-unsigned-body`/`unsignedPayload` operations (parity-harness-verified byte-for-byte),
response checksum validation semantics (`ChecksumMode` ENABLED, botocore's priority order
minus its CRT-only xxhash family and minus sha512 - aws-sdk-cpp has no SHA512 hash, and
S3, the only service modelling the trait, cannot store sha512 object checksums -
composite `-N` values skipped), an absent streaming
input = an empty body, and an empty response body = an empty blob member, never NULL.

**Deliberately different:** botocore frames a checksummed streaming upload over https as
`aws-chunked` with the checksum in a trailer and
`x-amz-content-sha256: STREAMING-UNSIGNED-PAYLOAD-TRAILER`. The interpreter always sends
the payload whole, with a normal SigV4 payload hash and the checksum as an up-front
header - S3 and every other service accept a plain signed PUT (it is what botocore itself
sends over plain http); the framing is an SDK transport choice, not a wire requirement.
The conformance harness unwraps the oracle's framing before comparison
(`common.unwrap_aws_chunked`; docs/aws_sdk_call_testing.md layer 3), so payload bytes and
checksum values still compare exactly. A SQL VARCHAR for a streaming blob is the raw
bytes (like the CLI's `--body`), not base64 - plain blob members keep the base64
convention.

**The cap:** request and response bodies live in memory, so response bodies are buffered
only up to `options.max_body_size` (default 64 MiB; bytes or a `KiB`/`MiB`/`GiB` string).
Above it the call is an error row, code `ResponseTooLarge`, whose message names the cap -
and for s3 points at httpfs (`FROM read_blob('s3://<bucket>/<key>')`), where large
objects belong. REQUEST bodies are whatever the caller materialized; `requiresLength`
operations are satisfied by construction (a buffered body always has an exact
Content-Length). Real event streams (`eventstream`/`event`/`eventpayload` on the INPUT
side - bidirectional bedrock/lex/transcribe-style operations) remain gated; RESPONSE
event streams were already implemented (one VARIANT row per frame).

## Named exclusions (the 114)

- **Request event streams** (5 operations: bidirectional streaming, e.g. bedrock/transcribe
  style): the transport cannot stream frames out. RESPONSE event streams are implemented -
  one VARIANT row per decoded frame, CRC-validated.
- **botocore cannot build the request either** (~100): access-point/KVS ARN parameters fed
  the generator's plain `x1` (48 + 6 + 2), bearer-token-only services the fake SigV4
  credentials cannot drive (40), a `"x1"`-rejecting timestamp-string parameter (4), required members beyond the generator's recursion cap (5), and single oddities (a missing optional
  dependency, an internal botocore AttributeError).

## SigV4A

No C2J model demands SigV4A through `authtype`; it appears only in endpoint-rules
`authSchemes` (S3 multi-region access points, a few cloudfront-keyvaluestore/sesv2/
route53globalresolver endpoints - and NOT any sts operation). The rules engine resolves
those endpoints correctly (vector-tested), but the aws-sdk-cpp CORE signer has no SigV4A
implementation (it lives in the CRT, which this build does not link), so a resolution
whose only auth scheme is sigv4a is refused loudly at signing. Implementing it means
linking aws-crt-cpp or hand-rolling ECDSA-P256 SigV4A - documented gap.

## Reading the trend

Round-4 baseline on this harness (before the gate and the round-5 traits): 7,625 PASS /
9,704 FAIL. The gate plus the trait work moved everything buildable to PASS or an explicit
GATE: 19,971 PASS / 0 FAIL after round 6 (whose fixes sit in the blind spots above),
19,988 PASS / 0 FAIL after round 7's member-level flattened, 20,083 PASS / 0 FAIL after
round 9 finished rest-xml, 20,027 PASS / 0 FAIL after round 10's bounded streaming blobs
(each on its own, both based on round 8, whose SigV4 path-encoding fix is invisible to this
sweep but guarded by the parity harness), and 20,122 PASS / 0 FAIL with both merged.
The gated set is the work queue for a future round, in exactly the order of the table above.
