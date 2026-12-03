# The aws_sdk_call test plan

How the model-driven AWS call interpreter is tested: the layers, what each one proves and
cannot catch, how to run every one locally, how they run in CI, and how to extend them
when a new trait, protocol or service lands. Current results live in
[aws_sdk_call_coverage.md](aws_sdk_call_coverage.md).

The design principle behind all of it is the **trait gate**
(`src/aws_sdk_trait_gate.cpp`): resolving an operation walks its model transitively and
refuses - at bind time, dry_run included - any C2J trait outside the single
implemented-set table. A model feature can therefore be *unimplemented* or *conformant*,
never *silently wrong on the wire*. Every layer below counts GATED separately from
PASS/FAIL, and growing the implemented set means moving operations from GATED to PASS
with the layers as the referee.

The gate's INPUT half is **scoped to the members a call actually passes**: operation-level
traits and the whole output tree gate unconditionally at resolve time (responses arrive
whole), while input-side traits are checked against the normalized input tree - at bind
for `aws_sdk_call` (dry_run included), and on every `Execute` (per row for the variant
scalar, whose inputs may differ row to row). An absent member has no wire effect - no
serializer emits a header, query parameter, uri label or body node for a member the
canonical input tree does not contain - so its traits cannot make the request
non-conformant; layer 3d proves the byte-equality against botocore, and
`test/sql/aws_sdk_trait_gate.test` pins per-location behavior (header, querystring, body
payload, members nested in list elements). A member that IS passed still refuses exactly
as before.

## Layer 0: the offline unit suite

`make test`, or `./build/release/test/unittest "test/*"` (the host needs python ≥ 3.10 for
`make test`'s wrapper). Runs in CI on every build; ~2 s.

- `test/sql/aws_sdk_call.test` — dry_run serialization pins per protocol, bind-time
  schemas, input validation, option errors.
- `test/sql/aws_sdk_trait_gate.test` — the implemented-trait table pinned VERBATIM (it
  must only ever change together with the code that implements a trait), gate refusals for
  request event streams, and positive pins for gate-adjacent traits (hostPrefix,
  idempotencyToken determinism under dry_run, jsonvalue headers).
- `test/sql/system_tables.test` — the `aws.system-table` recipe offline: S3 Metadata via
  macro stand-ins for the typed s3_* functions; the Glue catalog export and Athena via a
  stand-in for `aws_sdk_call_variant` that checks every call against the expected
  (operation, inputs) list AND forwards it to the real interpreter under dry_run, so the
  recipe's inputs are validated against the baked models with nothing sent. The file turns
  off sqllogictest's skip-on-"HTTP" (an accidental network call once skipped it whole).
- `test/sql/s3tables/s3tables_signing.test` — the wire requests of the system-tables
  listing path (ListNamespaces / GetTableMetadataLocation, bucket ARN as one encoded label).
- `test/sql/aws_sdk_endpoint_rules.test` — a representative offline slice of endpoint
  resolution against the baked rulesets, plus `aws_sdk_resolve_endpoint()` error rules.
- `test/sql/aws_sdk_eventstream_frames.test` — the event-stream decoder against 13
  CRC-VALID malformed frames (oversize name/string/bytes lengths, truncation at every
  field, a zero-length name, a wrapping headers_length, an unknown value type), each
  pinned to its error; frames come from `scripts/aws_sdk_call_test/eventstream_frames.py`.
- `aws_sdk_call_api_tests()` (run from aws_sdk_call.test) — C++-level pins, including the
  SigV4 canonical-path encoding rule (`AwsSigningDoubleEncodesPath`: s3/s3control single,
  s3tables/s3outposts and everyone else double, explicit authSchemes override) and the
  parsed-ruleset cache's identity keying (a model reusing a dead model's address).

**Proves:** the SQL surface and the exact behaviors the repo relies on. **Cannot catch:**
real response bodies, or model-specific behavior of the ~450 services the SQL pins do not
touch (every botocore service model is baked in; the sweep covers them all).

Extend: pin new behavior next to its neighbors; when the implemented-trait table changes,
re-pin the table block (the test fails loudly until you do).

## Layer 1: the official protocol vectors (primary conformance suite)

    make conformance-vectors        # BOTOCORE_CHECKOUT=/path/to/botocore to override

Runs `scripts/aws_sdk_call_conformance/run_protocol_vectors.py` over botocore's
`tests/unit/protocols/{input,output}/*.json`: ~730 cases across ec2, json (1.0/1.1,
query-compatible), query, rest-json, rest-xml and smithy-rpc-v2-cbor, both directions.
Input cases run `dry_run`; output cases run the parse-only entry
`aws_sdk_parse_response()`. Deterministic, offline, ~30 s; the only prerequisite is the
sparse botocore checkout. botocore's own `protocol-tests-ignore-list.json` is applied, and
the comparison mirrors the documented exemptions of botocore's own vector runner (it sends
no rest-xml Content-Type, no non-JSON rest-json payload Content-Type, joins header lists
with ',', and adds `; charset=utf-8` to form bodies).

The same target then runs the repo-local vectors in `test/aws_sdk_call_vectors/`
(same format, empty ignore list): sparse list/map nulls in both directions for json,
rest-json and smithy-rpc-v2-cbor, dense maps dropping wire nulls, and CBOR timestamps past
2^63. They exist because the official suites contain **zero sparse cases** - which is how
round 5 shipped sparse nulls silently dropped from JSON bodies with every layer green.
Add a local vector whenever a bug class turns out to have no official case.

**Proves:** every modelled trait's wire behavior in isolation, including edge cases no
real service exercises (non-finite floats, quoted header lists, label escaping, unions,
and - via the local vectors - sparse collections). **Cannot catch:** real-model interactions (the vectors' models are
synthetic) and endpoint resolution (their endpoints are fixed).

Expected state: FAIL 0; GATED = cases using gated traits (flattened XML maps, XML
unixTimestamp responses, request event streams); SKIP = botocore's own ignore list.
XML bodies compare canonically with runs of `<entry>` siblings SORTED: a C2J map is
unordered, and the DuckDB side's canonical tree iterates map keys alphabetically while
botocore keeps the caller's dict order - entry order is representation, not wire meaning. Local vectors: all PASS. Extend: new protocol = nothing (the runner picks up every vector file);
new trait = implement until its cases leave GATED.

## Layer 2: the endpoint-rules vectors

    make conformance-endpoints      # needs an aws-sdk-js-v3 sparse checkout, see Makefile

The complete official smithy `endpointTests` corpus (11,942 runnable cases over 450+
services) against the rules engine, via `aws_sdk_resolve_endpoint()`. Offline, ~1 min.

**Proves:** the whole rules language - partitions, FIPS/dual-stack, S3 virtual host /
access points / outposts / express, DSQL and sagemaker per-host rules, error rules - and,
since round 6, the resolved **signing properties**: the 811 cases whose expectation carries
`authSchemes` assert signingName, signingRegion, disableDoubleEncoding and sigv4a-only
resolutions, not just the URL. (Round 5 compared URLs only, so a mis-signing rule - s3tables
single-encoding its canonical path - was invisible here.)
**Cannot catch:** parameter BINDING (whether a call feeds the right contextParams in);
that is layer 3's and layer 4's job. Expected: PASS == runnable. ~2,900 cases are skipped
structurally: `operationInputs`-style cases (they need a full client) and vector services
absent from the botocore checkout.

## Layer 3: the all-services botocore-serializer sweep (breadth + fuzz)

    make conformance-sweep

`run_conformance.py`: every operation of every service in the checkout (488 service
directories, ~20,700 operations), deterministic generated inputs, byte-level comparison
against the captured botocore request (canonicalized; signature-dependent headers
stripped). ~15 min, offline after the pip install. The make target passes `--baked`: the
DuckDB side resolves from the models baked into the extension - the bits that ship - so
the sweep also proves the baking/minification pipeline, not just the interpreter
(BOTOCORE_CHECKOUT must be the revision `src/aws_models/` was generated from;
`aws_sdk_models_version()` prints it). This is also the crash-freedom fuzz: every operation must
end PASS, GATED or EXCLUDED - a FAIL names the first differing field, and an abort or an
internal error anywhere is a bug (one such finding: an unmarked-fallible scalar used to
invalidate the whole database).

**Proves:** the interpreter and botocore produce the same request for every operation
whose request botocore itself can build, real models included. **Cannot catch:** response
handling (nothing is sent), anything botocore also gets wrong, and three structural blind
spots worth keeping in mind before trusting a green run:

1. **The generator never emits NULLs** and every generated string is `x1`, so sparse
   serialization and uri-label percent-encoding are covered only by the vectors (layer 1),
   never by real models here.
2. **Signatures are stripped** before comparison, so signing is invisible here - and this
   is a whole BUG CLASS, not a corner: a request can be byte-identical to botocore's on
   the wire and still be signed over the wrong canonical path (round 8's fix: uri labels
   signed triple-encoded on double-encoding services, single-encoded with `%2F` acting as
   a path separator for greedy labels). Layer 2's authSchemes assertions and the api-test
   pins cover WHICH mode/name/region is chosen, but no layer above compares signature
   bytes; the SigV4 parity harness below is the only guard for the canonical request
   itself.
3. **The trait gate tokenizes only EXPLICIT model keys**, so location DEFAULTS (header
   timestamps default to RFC822) reach code paths whose explicit spelling may be gated -
   round 5's typed-mode crash on `s3 head-object`'s Last-Modified lived there.

**One deliberate divergence is normalized before comparison: aws-chunked framing on
streaming uploads.** For a checksummed STREAMING blob upload over https, botocore frames
the body as `aws-chunked` with the checksum in a trailer (`Content-Encoding: aws-chunked`,
`X-Amz-Trailer`, `X-Amz-Decoded-Content-Length`, body in hex-length chunks,
`x-amz-content-sha256: STREAMING-UNSIGNED-PAYLOAD-TRAILER`). The interpreter treats
streaming blobs as BOUNDED blobs instead: the body goes out whole with a normal SigV4
payload hash and the checksum as an up-front `x-amz-checksum-*` header - S3 and every
other service accept a plain signed PUT, so the framing is an SDK transport choice, not a
wire requirement (and the plain form is what botocore itself sends over plain http, or
when the body is not streaming). The harness unwraps the oracle's framing
(`common.unwrap_aws_chunked`): chunks are joined back into the raw payload, each trailer
checksum becomes a plain header, and the framing-only headers are dropped - so the payload
bytes AND the checksum value still must match byte-for-byte.

The runner signs with the fake `AKIDEXAMPLE` secret and fails closed: setup runs under
`.bail on`, `aws_default_credentials` is off, and a batch that never reaches its first
operation raises instead of reporting per-operation failures. (Before round 6 the secret
silently failed to create - httpfs was not loaded with autoload off - and every dry_run
was signed with the host's real credential chain.)

Expected: FAIL 0 (see the coverage doc for the GATED/EXCLUDED breakdown). Extend: nothing
to do for new services - re-run against a fresh checkout; regressions name the operation
and field.

## Layer 3b: SigV4 signature parity against botocore's signer

    make conformance-sigv4          # needs `pip install botocore` only, no checkout

`run_sigv4_parity.py`: a fixed set of operations whose request paths carry
percent-encoded uri labels (ARNs with ':' and '/', keys with spaces, values with literal
'%'), plus bare-path controls for every wire protocol. The DuckDB side signs via
`dry_run`; then botocore's own signer - `SigV4Auth` or `S3SigV4Auth`, matching the
service's canonical-path mode - re-signs the exact same wire request (same URL, headers,
body and timestamp) and the Authorization headers must match **byte-for-byte**. The
expected signatures are computed by botocore at run time, never stored: the oracle is
botocore's `auth.py`, so a botocore upgrade re-validates rather than invalidates the
cases. Offline, deterministic, ~5 s.

**Proves:** the canonical request - path encoding in both signer modes (the S3 family
signs the single/wire encoding, everything else the double), query canonicalization,
signed-header selection, payload hash and credential scope - produces the exact signature
AWS recomputes. A mismatch here is `SignatureDoesNotMatch` on a live call. This is the
only layer that can see a canonical-path bug: the sweep strips signature headers, moto
does not validate SigV4, and the endpoint vectors assert signing properties, not bytes
(see layer 3's blind spot 2). **Cannot catch:** per-model serialization differences (the
sweep's job) or services beyond its case list - extend the `CASES` table with any newly
interesting path shape, picking label values whose single and double encodings DIFFER
(reserved characters); a plain value signs identically in both modes and proves nothing.

One structural note for anyone touching the signer wiring: aws-sdk-cpp's
`AWSAuthV4Signer` with `urlEscapePath=true` encodes the stored path TWICE (once with the
SDK's legacy character exemptions `$&,:=@`, once strictly), which fits the SDK's own
"raw" wire style but can never reproduce botocore's canonical form from botocore's wire
bytes - this interpreter pins botocore's wire, so it always signs with
`urlEscapePath=false` (canonical = ONE strict encode of the stored path) and instead
stores the wire-encoded label for double-encoding services and the decoded label for the
S3 family. The storage choice, not the signer flag, carries the mode.

## Layer 3c: rest-xml fixed-input parity (the grantee oracle)

    make conformance-restxml        # needs `pip install botocore` only, no checkout

`run_restxml_oracle.py`: fixed-input rest-xml cases the sweep's generator structurally
cannot produce, byte-compared both ways against botocore at run time (nothing hand-typed).
The request side serializes the three S3 Grantee kinds - `xsi:type` picks DIFFERENT child
members per kind, while the generator fills every member at once - plus the header-only
x-amz-grant-* form of PutBucketAcl and the shape-locationName renames (SSE-KMS / SSE-S3,
SimplePrefix / PartitionedPrefix, DefaultStorageClassConfiguration); bodies must match
botocore's serializer byte-for-byte (modulo its leading `<?xml?>` declaration). The
response side runs a mixed-grantee GetBucketAcl fixture through `aws_sdk_parse_response`
and compares with botocore's rest-xml parser - the sweep never parses a response.
Offline, deterministic, ~5 s.

**Proves:** value-dependent XML serialization (attributes, namespaces, renames) and
model-driven response parsing against the real oracle. **Cannot catch:** anything outside
its case list - add a case whenever a trait's wire effect depends on the VALUE, not just
the presence, of an input.

## Layer 3d: scoped-inputs parity (absent members have no wire effect)

    make conformance-scoped         # needs `pip install botocore` only, no checkout

`run_scoped_inputs_oracle.py`: fixed inputs that OMIT optional members of different
location kinds on real models - a PutObject without its Body payload, a lifecycle rule
whose Filter.And has no Tags (inside a list element), an UpdateFunctionCode without its
ZipFile blob - byte-compared against the request botocore builds from the same inputs
(the sweep's comparison, canonicalized the same way). Offline, deterministic, ~5 s.

**Proves:** the soundness condition of the input-scoped trait gate - omitting a member
leaves no trace on the wire, so an operation admitted because its unimplemented traits sit
only on omitted members serializes exactly what botocore would send. (Which real models
still carry such traits shifts as the implemented set grows; the per-location gate
behaviour itself is pinned on testsvc in `test/sql/aws_sdk_trait_gate.test`.) **Cannot catch:** anything outside its case list; add a case
whenever scoping newly admits an operation class.

## Layer 4: offline integration - the stub server and moto

    python3 scripts/aws_sdk_call_test/stub_server.py &          # port 18931
    AWS_SDK_CALL_STUB_ENDPOINT=http://127.0.0.1:18931 \
        build/release/test/unittest "test/sql/env/aws_sdk_call_stub.test"     # + _xml_, s3tables_interpreter_
    python3 -m moto.server -p 19005 &                           # pip install 'moto[server]'
    AWS_SDK_CALL_MOTO_ENDPOINT=http://127.0.0.1:19005 \
    AWS_SDK_CALL_MODELS_PATH=/path/to/botocore/botocore/data \
        build/release/test/unittest "test/sql/env/aws_sdk_call_moto.test"

The stub tests pin the RESPONSE paths deterministically: pagination (modelled, multi
result keys with per-page secondary columns, `more_results` stops - the kinesis route
plants a trap token behind HasMoreStreams=false - and the convention fallback for
operations without a paginator), `empty_status`, the S3 301 region redirect (one retry,
re-signed for `x-amz-bucket-region`; a bucket that always 301s surfaces the region),
retry-after-throttle
status bookkeeping, XML/query result unwrapping, error rows, the event-stream decode
(frames crafted by the stub, CRCs validated), and the bounded-blob paths - a BINARY
streaming body into a BLOB column (columns and variant mode), the max_body_size error row,
s3 get-object with Range (206 + Content-Range) and response checksum validation
(ChecksumMode ENABLED: ok / mismatch / composite-multipart skip / mode-off ignore). The stub also VERIFIES the SigV4 signature
of every s3tables-scoped request against the fixture credentials (recomputed stdlib-side,
403 InvalidSignatureException on mismatch, like AWS), so the typed s3tables functions -
the path aws_system_tables() / aws_system_table() ride on, where the table-bucket ARN is
a percent-encoded uri label - cannot regress their canonical-path signing while
`s3tables_interpreter_stub.test` stays green; `test/sql/s3tables/s3tables_signing.test`
pins the same two wire requests offline and the parity harness (3b) pins their signatures
byte-for-byte. The moto leg exercises one operation per protocol end to end against an independent server
implementation with real request parsing - sts (query), dynamodb (json, with the
ResourceNotFoundException error row), s3 (rest-xml, with NoSuchBucket), ec2, apigateway
(rest-json) - plus a full PutObject/GetObject round trip: body, tags, metadata, content
type and CRC32 written, read back via get-object (ChecksumMode ENABLED), a Range read,
get-object-tagging, head-object, and an empty marker object. smithy-rpc-v2-cbor has no
moto-implemented service; its end-to-end leg is layer 1 plus the live canary. Each run is
seconds; neither is wired into CI yet (same stance as the refresh-test harness - see the
follow-ups). The stub takes an optional argv port (default 18931) so several checkouts
can run their own instance.

**Proves:** full request→response round trips including transport, retry and error paths.
**Cannot catch:** AWS-side semantics moto models differently.

## Memory safety: the event-stream decoder under ASAN

    CXX=clang++ scripts/aws_sdk_call_test/asan_eventstream/run.sh [decoder.cpp] [fuzz-count]

Compiles `src/aws_sdk_eventstream.cpp` with `-fsanitize=address` against the release
build's libduckdb (no ASAN build of DuckDB needed) and feeds it the 13 crafted frames plus
N seeded random mutations of a valid frame (default 5,000), each copied into an
exactly-sized heap buffer so any over-read lands in a redzone. ~30 s after `make release`.
Pass a different decoder file to A/B a change: round 5's decoder fails with
`heap-buffer-overflow READ of size 65535` on the first crafted frame; the current one is
clean over all 5,013. Not in CI yet (it needs clang with ASAN runtime).

## Layer 5: the live canary

    AWS_SDK_CALL_MODELS_PATH=... + the s3tables live env (S3TABLES_TEST_AVAILABLE etc.)
    build/release/test/unittest "test/sql/aws_sdk_call_live_canary.test"

One real call per wire protocol (sts, dynamodb, ec2, cloudwatchomni for cbor, s3tables
rest-json variant; rest-xml rides the existing s3/s3tables live tests), pagination on.
Credential-gated like every live test in this repo; run it once in a credentialed
environment per release.

## Known gaps (what GATED and EXCLUDED mean today)

- **Request event streams** (bidirectional operations, e.g. transcribe/bedrock streaming):
  the transport cannot stream frames out. Named exclusion; the gate refuses with
  `in:shape:eventstream`. RESPONSE event streams are implemented (one VARIANT row per
  frame).
- **HTTP PATCH** (~400 operations): DuckDB's HTTP layer has no PATCH verb
  (`GetRequestInfo`..`OptionsRequestInfo` only). Gated at bind; needs a core duckdb
  addition.
- **Bodies on GET/DELETE**: botocore sends them, the transport cannot; refused loudly at
  serialization time.
- **SigV4A**: endpoints whose rules resolve to sigv4a-only auth (S3 multi-region access
  points, a handful of cloudfront-keyvaluestore/sesv2 cases) are refused at signing - the
  aws-sdk-cpp CORE signer has no SigV4A implementation (it lives in the CRT, which this
  build does not link). sts itself needs no sigv4a for any operation; the gap is the MRAP
  endpoints, not services. The endpoint RESOLUTION for those cases is implemented and
  vector-tested; only signing refuses.
- **Required endpoint discovery** (`op:endpointdiscovery.required`, timestream):
  resolving the per-account endpoint needs a DescribeEndpoints round trip and a cache;
  optional discovery (dynamodb) is a no-op like botocore's default.
- Smaller gated traits, all named in the gate table and counted in the coverage doc:
  flattened XML maps, out-direction XML-unixTimestamp timestamps, sparse collections on
  XML wires, `requestcompression`, member-level `enum`. (Out-direction rfc822 left the
  gate in round 6; XML attributes, xmlNamespace in every position, shape-level
  locationName and non-payload rest-xml bodies left it in round 9; STREAMING blobs left it
  in round 10 as BOUNDED blobs - see the coverage doc's bounded-blob section; request event
  streams remain the gated exception.)
