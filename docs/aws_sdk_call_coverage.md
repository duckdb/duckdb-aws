# aws_sdk_call conformance coverage (round 9: rest-xml completed)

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
Streaming-gated s3 operations (GetObject, PutObject, ...) now refuse with a message
pointing at httpfs, which is where object bodies stream. rest-xml moves from 360 PASS /
102 GATED to **455 PASS / 7 GATED / 4 EXCLUDED / 0 FAIL** - route53 and cloudfront at
100%, the 7 remaining gated being s3's streaming family and one s3control PATCH. Totals
move to **20,083 PASS / 498 GATED / 114 EXCLUDED / 0 FAIL** (full 455-service re-run; the
reference-resolution merge touches every protocol and nothing else moved).

Verdicts: **PASS** - byte-conformant with the request botocore sends. **GATED** - the
trait gate refused the operation up front (bind time, dry_run included) because its model
uses a trait the interpreter does not implement; nothing non-conformant can reach the
wire. **EXCLUDED** - neither side applies: botocore itself cannot build the request from a
generated input (ARN-shaped parameters fed `x1`, bearer-token-only services, required
recursion beyond the generator's cap) or the operation is a named exclusion (request event
streams). **FAIL** - a real conformance difference; the green condition is FAIL = 0.

## The sweep, per protocol

| protocol | services | operations | pass | gated | excluded | fail |
|---|---|---|---|---|---|---|
| ec2 | 1 | 862 | 862 | 0 | 0 | 0 |
| json | 154 | 7,252 | 7,164 | 33 | 55 | 0 |
| query | 17 | 1,185 | 1,185 | 0 | 0 | 0 |
| rest-json | 272 | 10,611 | 10,098 | 458 | 55 | 0 |
| rest-xml | 4 | 466 | 455 | 7 | 4 | 0 |
| smithy-rpc-v2-cbor | 7 | 319 | 319 | 0 | 0 | 0 |
| **total** | **455** | **20,695** | **20,083** | **498** | **114** | **0** |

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
| official protocol vectors (input + output, 6 protocols) | 620 pass / **0 fail** / 34 gated / 78 on botocore's own ignore list (round 8: 583 / 71 gated; round 9's rest-xml work un-gated 37 cases, all passing - the remaining 34 are flattened XML maps, XML unixTimestamp responses and request event streams) |
| rest-xml fixed-input oracle (`make conformance-restxml`: the three Grantee kinds + x-amz-grant headers byte-compared against botocore's serializer, a mixed-grantee GetBucketAcl fixture against its parser) | **11 / 11 match** |
| repo-local protocol vectors (`test/aws_sdk_call_vectors`: sparse nulls json/rest-json/cbor both directions, CBOR timestamps past 2^63) | **14 / 14 pass** |
| smithy endpoint-rules vectors (aws-sdk-js-v3 corpus) | **11,942 / 11,942 pass**, URL **and** signing properties: the 811 cases with `authSchemes` expectations assert signingName / signingRegion / disableDoubleEncoding (2,933 skipped structurally: operationInputs-style cases, services without a botocore model) |
| event-stream decoder, crafted + fuzzed frames under ASAN | 13 crafted CRC-valid malformed frames pinned in SQL; 5,013 frames ASAN-clean (round 5's decoder: heap-buffer-overflow READ 65535) |
| offline stub tests (responses, pagination, retries, event streams) | 77 + 63 + 63 assertions green |
| moto server-mode integration (one op per protocol + error rows) | 19 assertions green |
| offline unit suite | 759 assertions / 24 cases green |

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

## Gated operations by trait (what the 498 are)

An operation can carry several gating traits, so the rows overlap (they sum to 514 over
498 operations; the s3 streaming family also carries unsigned-payload / checksum traits).

| trait | ops | why it is gated |
|---|---|---|
| `op:http.method:PATCH` | 424 | DuckDB's HTTP layer has no PATCH verb (core change needed) |
| `op:endpointdiscovery.required` | 32 | timestream-style per-account endpoint discovery (needs a DescribeEndpoints round trip + cache) |
| `in:/out:` `streaming` (shape or member) | 41 | streaming blob payloads: botocore chunks/trailers them; the transport buffers. The s3 data plane (GetObject, PutObject, ...) refuses with a message pointing at httpfs, which already streams object bodies |
| `op:authtype:v4-unsigned-body` / `op:unsignedPayload` | 10 | unsigned-payload signing modes |
| `op:httpChecksum.requestValidationModeMember` | 3 | response-checksum validation plumbing |
| `in:member:enum` | 1 | a member-level enum key (one odd model) |
| `op:requestcompression` | 1 | gzip request bodies |
| `out:member:idempotencyToken` | 1 | an idempotency token on an OUTPUT member (one odd model) |
| `in:shape:requiresLength` | 1 | content-length-required streaming input |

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
round 9 finished rest-xml (XML attributes/namespaces, shape-level locationName,
non-payload document roots, wrapped XML maps) - rest-xml now passes everything except
s3's streaming data plane (which httpfs covers) and one PATCH operation. The gated set is
the work queue for a future round, in exactly the order of the table above.
