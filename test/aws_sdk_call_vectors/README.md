# Repo-local protocol test vectors

Regression vectors in the exact format of botocore's official protocol suites
(`tests/unit/protocols/{input,output}/*.json`), for wire behaviors the official
suites do not cover. `make conformance-vectors` runs them with the same runner
(`scripts/aws_sdk_call_conformance/run_protocol_vectors.py --vectors test/aws_sdk_call_vectors`).

- `sparse.json` / `sparse-cbor.json` — sparse list/map nulls must reach the wire and
  survive parsing; dense maps drop wire nulls. The official botocore suites contain zero
  sparse cases (round-5 review finding F1: sparse nulls were silently dropped from JSON
  request bodies).

The ignore list is empty on purpose: every local case must run.
