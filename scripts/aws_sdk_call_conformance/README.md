# aws_sdk_call conformance harness

Measures the model-driven interpreter (`AwsSdkCall`, `src/include/aws_sdk_call.hpp`)
against two oracles: **botocore** (the exact requests it would put on the wire, captured
without sending anything) and the **official AWS test vectors** (the protocol test suites
botocore ships as data, and the smithy endpoint-rules test cases).

Prerequisites (network needed once):

    pip install botocore                    # the oracle; moto[server] for the integration leg
    git clone --depth 1 --filter=blob:none --sparse https://github.com/boto/botocore.git
    git -C botocore sparse-checkout set botocore/data tests/unit/protocols

The pieces (all driven through the DuckDB CLI with the freshly built extension; run them
via the `conformance*` make targets or directly):

- `run_protocol_vectors.py` — the official protocol test suites
  (`botocore/tests/unit/protocols/{input,output}/*.json`), both directions, all six
  protocols. Each case's embedded model is written as a `service-2.json`; the input
  direction runs `aws_sdk_call(... dry_run)`, the output direction runs
  `aws_sdk_parse_response()`. Applies botocore's own `protocol-tests-ignore-list.json` and
  mirrors its runner's documented exemptions (form-body charset, content types botocore
  does not send, list-header whitespace).
- `run_conformance.py` — the all-services sweep: for EVERY operation of EVERY service in a
  botocore data checkout, generate a deterministic input (`common.generate_shape`), build
  the request on both sides, canonicalize (sorted query, signature headers stripped,
  JSON/XML/form/CBOR bodies decoded) and diff. Verdicts: PASS / FAIL (first differing
  field recorded) / GATED (the trait gate refused up front) / EXCLUDED (request event
  streams, inputs the generator cannot build, operations botocore itself cannot
  serialize). This doubles as the generated-input fuzz: every operation must end in one of
  those verdicts, never a crash. With `--baked` (what `make conformance-sweep` passes) the
  DuckDB side resolves from the models baked into the extension instead of `models_source` -
  that is what ships, and it is the only layer that can catch a bug in the baking/
  minification itself (it did: a strip pass that ate members literally named `examples`).
  `--data` must then be the checkout the baked models were generated from
  (`aws_sdk_models_version()` prints it), or diffs are model-revision skew.
- `run_endpoint_tests.py` — the smithy `endpointTests` vectors (from an aws-sdk-js-v3
  sparse checkout, `codegen/sdk-codegen/aws-models`), driven through
  `aws_sdk_resolve_endpoint()` against the botocore checkout's rulesets.
- `run_sigv4_parity.py` — signature parity: a fixed case set of operations with
  percent-encoded uri labels (and bare-path controls) signed via `dry_run`, then re-signed
  by botocore's own `SigV4Auth`/`S3SigV4Auth` over the exact same wire request and
  timestamp; the Authorization headers must match byte-for-byte. Needs only the pip
  botocore (no checkout) - the baked models resolve the services. This is the only piece
  that compares signature BYTES; everything else strips them (the sweep) or asserts
  signing properties (the endpoint vectors).
- `run_restxml_oracle.py` — rest-xml fixed-input parity: the three S3 Grantee kinds
  (`xsi:type` picks DIFFERENT child members, which generated all-members inputs cannot
  exercise), the header-only x-amz-grant-* PutBucketAcl form and the shape-locationName
  renames, byte-compared against botocore's serializer at run time; plus a mixed-grantee
  GetBucketAcl fixture through `aws_sdk_parse_response` against botocore's parser. Needs
  only the pip botocore, like the sigv4 runner.
- `run_customizations_oracle.py` — fixed-input parity for the botocore-parity
  customizations (overlay: `scripts/aws_customizations.json`, interpreters:
  `src/aws_sdk_customizations.cpp`, audit:
  `docs/aws_sdk_call_customizations.md`). The sweep's real client fires botocore's
  handlers.py customizations, but its generated inputs never TRIGGER them; this runner's
  inputs do (an SSE-C key without its MD5, a CopySource with reserved characters, a
  `/hostedzone/` id, omitted glacier accountId / idempotency tokens, DeleteObjects keys
  with raw CR/LF byte-compared, ListObjectsV2 without EncodingType, GetBucketLocation on
  a DNS-compatible bucket, a Predict host switch, the Lambda recursion header) - and it
  feeds fixture RESPONSES through a real botocore client (after-call handlers run) to
  compare the decoded IAM policies, cloudformation template bodies, ec2 console output,
  URL-decoded S3 listings and the sso-oidc error mapping against
  `aws_sdk_parse_response`. Needs only the pip botocore.
- `run_scoped_inputs_oracle.py` — fixed-input parity for the input-scoped trait gate:
  requests that OMIT optional members (a PutObject without Body, a lifecycle rule without
  tags inside a list element, an UpdateFunctionCode without ZipFile) must serialize
  byte-identical to botocore from the same inputs - the sweep's generator fills every
  member, so it can never show that an absent member has no wire effect. Needs only the
  pip botocore.
- `run_moto_sweep.py` / `run_emulator_sweep.py` — the RESPONSE side: both botocore and
  aws_sdk_call call the same local server (moto, or AWS Emulator with moto as fallback:
  `run_emulator_sweep.py --backend emulator|moto`) with the same generated inputs, and the
  parsed results are diffed through the model - typed row, variant tree, full paginated
  result, error status/code/message. `run_moto_sweep.py` is the shared core (one
  long-lived DuckDB CLI co-process, the canonicalizer, verdicts, the report);
  `--subset` runs the checked-in CI subset `moto_ci_subset.json`. See
  the response-conformance layer of the harness.
- `botocore_oracle.py` / `duckdb_runner.py` / `common.py` — the shared plumbing: the
  before-send capture (nothing leaves the machine; the SDK::Endpoint builtin side effect
  of AWS_DATA_PATH is undone so endpoint rules resolve like a default client), the
  CLI batch driver, the generator and the canonicalizers.

Oracle notes that cost an afternoon each: point both sides at the SAME checkout
(AWS_DATA_PATH for botocore, `models_source` for the interpreter - or the baked models'
source checkout under `--baked`) or model revisions drift;
botocore treats a non-builtin data path as "customized endpoints.json" and injects the
legacy endpoint resolution as SDK::Endpoint, overriding the ruleset - the oracle resets
that builtin; the pip package gzips its data files, so a checkout is required for the
DuckDB side.
