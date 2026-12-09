PROJ_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))

# Configuration of extension
EXT_NAME=aws
EXT_CONFIG=${PROJ_DIR}extension_config.cmake

# Core extensions that we need for crucial testing
DEFAULT_TEST_EXTENSION_DEPS=httpfs;tpch;json;
# For cloud testing we also need these extensions
FULL_TEST_EXTENSION_DEPS=


# Only run this repository's tests. extension-ci-tools' build workflow sets the test selection to
# "complete", which turns the pattern into "*" and also picks up the test suites of the test
# dependency extensions (httpfs, ...) via their absolute paths under build/<type>/_deps/. Those
# paths exceed MAX_PATH on the Windows runners once a test creates its temp directory. Same
# approach as duckdb-httpfs; `make test T=...` still overrides this.
T ?= "test/*"

# Include the Makefile from extension-ci-tools
include extension-ci-tools/makefiles/duckdb_extension.Makefile

.PHONY: quack-redshift-setup quack-redshift-check quack-redshift-cleanup quack-redshift-manual-test
quack-redshift-setup:
	python3 "$(PROJ_DIR)scripts/quack_redshift.py" setup $(if $(filter 1,$(FORCE)),--force,)

quack-redshift-check:
	python3 "$(PROJ_DIR)scripts/quack_redshift.py" check $(if $(filter 1,$(FORCE)),--force,)

quack-redshift-cleanup:
	python3 "$(PROJ_DIR)scripts/quack_redshift.py" cleanup $(if $(filter 1,$(FORCE)),--force,)

quack-redshift-manual-test:
	python3 "$(PROJ_DIR)scripts/generate_manual_test_with_secrets.py" $(if $(filter 1,$(FORCE)),--force,)

.PHONY: sql-aws-session-token
sql-aws-session-token:
	@python3 "$(PROJ_DIR)scripts/generate_aws_secret.py" $(if $(filter 1,$(FORCE)),--force,)

.PHONY: docs docs-check
docs:
	python3 "$(PROJ_DIR)scripts/generate_function_docs.py" --build-dir "$(PROJ_DIR)build/release"

docs-check:
	python3 "$(PROJ_DIR)scripts/generate_function_docs.py" --build-dir "$(PROJ_DIR)build/release" --check

# The aws_sdk_call offline stub suites (scripts/aws_sdk_call_test/README.md): a fresh stub
# server on an ephemeral port, every stub-gated sqllogictest file, teardown.
.PHONY: test-stub
test-stub:
	bash "$(PROJ_DIR)scripts/aws_sdk_call_test/run_stub_tests.sh" "$(PROJ_DIR)build/release/test/unittest"

# The aws_sdk_call conformance harness (scripts/aws_sdk_call_conformance/README.md).
# Prerequisites: `pip install botocore` and a sparse botocore checkout:
#   git clone --depth 1 --filter=blob:none --sparse https://github.com/boto/botocore.git
#   git -C botocore sparse-checkout set botocore/data tests/unit/protocols
# BOTOCORE_CHECKOUT points at that clone (default: ./botocore). `conformance` runs the
# deterministic layers (official protocol vectors, signature/rest-xml/scoped-input/
# customization parity against the pip botocore, the all-services botocore-serializer
# sweep); `conformance-endpoints` additionally needs an aws-sdk-js-v3 sparse checkout
# (codegen/sdk-codegen/aws-models) in AWS_SDK_JS_CHECKOUT for the endpoint-rules vectors.
BOTOCORE_CHECKOUT ?= $(PROJ_DIR)botocore
AWS_SDK_JS_CHECKOUT ?= $(PROJ_DIR)aws-sdk-js-v3

.PHONY: conformance conformance-vectors conformance-sweep conformance-endpoints conformance-sigv4 conformance-restxml conformance-scoped conformance-customizations
conformance: conformance-vectors conformance-sigv4 conformance-restxml conformance-scoped conformance-customizations conformance-sweep

# Fixed-input parity for the botocore-parity customizations (needs only `pip install
# botocore`): inputs that make each handlers.py customization FIRE - the sweep's generated
# inputs never trigger them - byte-compared requests plus fixture responses driven through
# a real botocore client (after-call handlers run) against aws_sdk_parse_response.
conformance-customizations:
	cd "$(PROJ_DIR)scripts/aws_sdk_call_conformance" && python3 run_customizations_oracle.py \
	    --duckdb "$(PROJ_DIR)build/release/duckdb" \
	    --extension "$(PROJ_DIR)build/release/extension/aws/aws.duckdb_extension"

# Fixed-input parity for the input-scoped trait gate (needs only `pip install botocore`):
# requests that OMIT optional members must be byte-identical to botocore's - the
# sweep cannot show this, its generator fills every member.
conformance-scoped:
	cd "$(PROJ_DIR)scripts/aws_sdk_call_conformance" && python3 run_scoped_inputs_oracle.py \
	    --duckdb "$(PROJ_DIR)build/release/duckdb" \
	    --extension "$(PROJ_DIR)build/release/extension/aws/aws.duckdb_extension"

# rest-xml fixed-input parity (needs only `pip install botocore`): request bytes for the
# S3 Grantee kinds (xsi:type picks different members - the sweep's generated inputs cannot
# exercise that) and response parsing against botocore's parser (the sweep sends nothing).
conformance-restxml:
	cd "$(PROJ_DIR)scripts/aws_sdk_call_conformance" && python3 run_restxml_oracle.py \
	    --duckdb "$(PROJ_DIR)build/release/duckdb" \
	    --extension "$(PROJ_DIR)build/release/extension/aws/aws.duckdb_extension"

# Signature parity against botocore's signer (needs only `pip install botocore`, no
# checkout): the sweep strips signature headers, so this is the ONLY layer that proves
# the canonical-path encoding for percent-encoded uri labels in both signer modes.
conformance-sigv4:
	python3 "$(PROJ_DIR)scripts/aws_sdk_call_conformance/run_sigv4_parity.py" \
	    --duckdb "$(PROJ_DIR)build/release/duckdb" \
	    --extension "$(PROJ_DIR)build/release/extension/aws/aws.duckdb_extension"

conformance-vectors:
	python3 "$(PROJ_DIR)scripts/aws_sdk_call_conformance/run_protocol_vectors.py" \
	    --vectors "$(BOTOCORE_CHECKOUT)/tests/unit/protocols" \
	    --duckdb "$(PROJ_DIR)build/release/duckdb" \
	    --extension "$(PROJ_DIR)build/release/extension/aws/aws.duckdb_extension"
	python3 "$(PROJ_DIR)scripts/aws_sdk_call_conformance/run_protocol_vectors.py" \
	    --vectors "$(PROJ_DIR)test/aws_sdk_call_vectors" \
	    --duckdb "$(PROJ_DIR)build/release/duckdb" \
	    --extension "$(PROJ_DIR)build/release/extension/aws/aws.duckdb_extension"

# --baked: the DuckDB side resolves from the baked-in models (no models_path), which is
# what ships; BOTOCORE_CHECKOUT must match the revision src/aws_sdk_models/aws_models/ was
# generated from (aws_sdk_models_version() prints it), or diffs are model-revision skew.
conformance-sweep:
	python3 "$(PROJ_DIR)scripts/aws_sdk_call_conformance/run_conformance.py" \
	    --data "$(BOTOCORE_CHECKOUT)/botocore/data" \
	    --duckdb "$(PROJ_DIR)build/release/duckdb" \
	    --extension "$(PROJ_DIR)build/release/extension/aws/aws.duckdb_extension" \
	    --baked \
	    --report "$(PROJ_DIR)build/conformance_sweep.md"

# The RESPONSE side: botocore and aws_sdk_call call the same local server and their
# parsed results are diffed. Needs `pip install 'moto[server]'`; each run starts its own
# fresh moto on MOTO_SWEEP_PORT. `conformance-responses` is the deterministic subset (one
# passing operation per protocol x response shape class,
# scripts/aws_sdk_call_conformance/moto_ci_subset.json) and exits non-zero on any FAIL;
# `-full` sweeps everything moto implements; `conformance-responses-emulator` runs AWS
# Emulator as the primary backend with moto as fallback (needs the aws-emulator package
# and its release's scores.json.gz in EMULATOR_SCORES).
MOTO_SWEEP_PORT ?= 19210
EMULATOR_SCORES ?= $(PROJ_DIR)build/scores.json.gz
.PHONY: conformance-responses conformance-responses-full conformance-responses-emulator
conformance-responses:
	python3 "$(PROJ_DIR)scripts/aws_sdk_call_conformance/run_moto_sweep.py" --subset \
	    --data "$(BOTOCORE_CHECKOUT)/botocore/data" --port $(MOTO_SWEEP_PORT) \
	    --duckdb "$(PROJ_DIR)build/release/duckdb" \
	    --extension "$(PROJ_DIR)build/release/extension/aws/aws.duckdb_extension" \
	    --report "$(PROJ_DIR)build/conformance_responses_ci.md"

conformance-responses-full:
	python3 "$(PROJ_DIR)scripts/aws_sdk_call_conformance/run_moto_sweep.py" \
	    --data "$(BOTOCORE_CHECKOUT)/botocore/data" --port $(MOTO_SWEEP_PORT) \
	    --duckdb "$(PROJ_DIR)build/release/duckdb" \
	    --extension "$(PROJ_DIR)build/release/extension/aws/aws.duckdb_extension" \
	    --details "$(PROJ_DIR)build/conformance_responses.json" \
	    --report "$(PROJ_DIR)build/conformance_responses.md"

conformance-responses-emulator:
	python3 "$(PROJ_DIR)scripts/aws_sdk_call_conformance/run_emulator_sweep.py" \
	    --data "$(BOTOCORE_CHECKOUT)/botocore/data" --scores "$(EMULATOR_SCORES)" \
	    --moto-port $(MOTO_SWEEP_PORT) \
	    --duckdb "$(PROJ_DIR)build/release/duckdb" \
	    --extension "$(PROJ_DIR)build/release/extension/aws/aws.duckdb_extension" \
	    --details "$(PROJ_DIR)build/conformance_responses_emulator.json" \
	    --report "$(PROJ_DIR)build/conformance_responses_emulator.md"

conformance-endpoints:
	python3 "$(PROJ_DIR)scripts/aws_sdk_call_conformance/run_endpoint_tests.py" \
	    --models "$(AWS_SDK_JS_CHECKOUT)/codegen/sdk-codegen/aws-models" \
	    --data "$(BOTOCORE_CHECKOUT)/botocore/data" \
	    --duckdb "$(PROJ_DIR)build/release/duckdb" \
	    --extension "$(PROJ_DIR)build/release/extension/aws/aws.duckdb_extension"

# The standalone SigV4/SHA-256 and CRC suites build WITHOUT DuckDB and without
# aws-sdk-cpp, so they run in seconds (.github/workflows/NativeSuites.yml).
.PHONY: test-native-suites
test-native-suites:
	cmake -S test/aws_sigv4 -B build/components/aws_sigv4 -DCMAKE_BUILD_TYPE=Release
	cmake --build build/components/aws_sigv4
	ctest --test-dir build/components/aws_sigv4 --output-on-failure
	cmake -S test/aws_crc -B build/components/aws_crc -DCMAKE_BUILD_TYPE=Release
	cmake --build build/components/aws_crc
	ctest --test-dir build/components/aws_crc --output-on-failure

# The adversarial / consistency / oracle test classes (scripts/aws_sdk_call_test/README.md,
# scripts/aws_sdk_call_conformance/README.md). Each needs `make release` first; all
# offline, each exits nonzero on any failed assertion. BOTOCORE_CHECKOUT defaults like the
# conformance suite.
.PHONY: test-adversarial test-consistency test-trait-effects test-decoder-properties
.PHONY: test-asan-decoders test-botocore-oracles test-meta test-classes
test-adversarial:
	python3 "$(PROJ_DIR)scripts/aws_sdk_call_test/run_adversarial.py"

test-consistency:
	python3 "$(PROJ_DIR)scripts/aws_sdk_call_test/run_entrypoint_consistency.py"

test-trait-effects:
	python3 "$(PROJ_DIR)scripts/aws_sdk_call_test/run_trait_effects.py"

test-decoder-properties:
	python3 "$(PROJ_DIR)scripts/aws_sdk_call_test/run_decoder_properties.py"

# The body path: payload copy counts (moto), the Expect policy (stub), and blob-payload
# signature parity across input forms (botocore). All offline; need `make release`.
.PHONY: test-body-path
test-body-path:
	python3 "$(PROJ_DIR)scripts/aws_sdk_call_test/body_copy_count_test.py"
	python3 "$(PROJ_DIR)scripts/aws_sdk_call_test/expect_header_test.py"
	cd "$(PROJ_DIR)scripts/aws_sdk_call_conformance" && python3 run_blob_payload_parity.py \
	    --duckdb "$(PROJ_DIR)build/release/duckdb" \
	    --extension "$(PROJ_DIR)build/release/extension/aws/aws.duckdb_extension"

test-asan-decoders:
	bash "$(PROJ_DIR)scripts/aws_sdk_call_test/asan_decoders/run.sh"
	CXX=clang++ bash "$(PROJ_DIR)scripts/aws_sdk_call_test/asan_eventstream/run.sh"

test-botocore-oracles:
	BOTOCORE_CHECKOUT="$(BOTOCORE_CHECKOUT)" python3 \
	    "$(PROJ_DIR)scripts/aws_sdk_call_conformance/run_botocore_response_fixtures.py" \
	    --checkout "$(BOTOCORE_CHECKOUT)"
	python3 "$(PROJ_DIR)scripts/aws_sdk_call_conformance/run_s3_addressing_oracle.py"
	python3 "$(PROJ_DIR)scripts/aws_sdk_call_conformance/run_paginator_lint.py" "$(BOTOCORE_CHECKOUT)"
	BOTOCORE_CHECKOUT="$(BOTOCORE_CHECKOUT)" python3 \
	    "$(PROJ_DIR)scripts/aws_sdk_call_conformance/run_smoke_canary.py"

test-meta:
	BOTOCORE_CHECKOUT="$(BOTOCORE_CHECKOUT)" python3 \
	    "$(PROJ_DIR)scripts/aws_sdk_call_conformance/run_meta_tests.py"

# Every class in one invocation. test-asan-decoders is DELIBERATELY excluded: it needs
# clang++ on PATH (the other targets run anywhere with the release build); run it
# separately where clang is available.
test-classes: test-adversarial test-consistency test-trait-effects test-decoder-properties \
	test-botocore-oracles test-meta
