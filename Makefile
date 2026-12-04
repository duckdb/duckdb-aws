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

# The aws_sdk_call conformance harness (scripts/aws_sdk_call_conformance/README.md).
# Prerequisites: `pip install botocore` and a sparse botocore checkout:
#   git clone --depth 1 --filter=blob:none --sparse https://github.com/boto/botocore.git
#   git -C botocore sparse-checkout set botocore/data tests/unit/protocols
# BOTOCORE_CHECKOUT points at that clone (default: ./botocore). `conformance` runs the two
# deterministic CI layers (official protocol vectors + the all-services botocore-serializer
# sweep); `conformance-endpoints` additionally needs an aws-sdk-js-v3 sparse checkout
# (codegen/sdk-codegen/aws-models) in AWS_SDK_JS_CHECKOUT for the endpoint-rules vectors.
BOTOCORE_CHECKOUT ?= $(PROJ_DIR)botocore
AWS_SDK_JS_CHECKOUT ?= $(PROJ_DIR)aws-sdk-js-v3

.PHONY: conformance conformance-vectors conformance-sweep conformance-endpoints conformance-sigv4 conformance-restxml conformance-scoped
conformance: conformance-vectors conformance-sigv4 conformance-restxml conformance-scoped conformance-sweep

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
# what ships; BOTOCORE_CHECKOUT must match the revision src/aws_models/ was generated
# from (aws_sdk_models_version() prints it), or diffs are model-revision skew.
conformance-sweep:
	python3 "$(PROJ_DIR)scripts/aws_sdk_call_conformance/run_conformance.py" \
	    --data "$(BOTOCORE_CHECKOUT)/botocore/data" \
	    --duckdb "$(PROJ_DIR)build/release/duckdb" \
	    --extension "$(PROJ_DIR)build/release/extension/aws/aws.duckdb_extension" \
	    --baked \
	    --report "$(PROJ_DIR)build/conformance_sweep.md"

conformance-endpoints:
	python3 "$(PROJ_DIR)scripts/aws_sdk_call_conformance/run_endpoint_tests.py" \
	    --models "$(AWS_SDK_JS_CHECKOUT)/codegen/sdk-codegen/aws-models" \
	    --data "$(BOTOCORE_CHECKOUT)/botocore/data" \
	    --duckdb "$(PROJ_DIR)build/release/duckdb" \
	    --extension "$(PROJ_DIR)build/release/extension/aws/aws.duckdb_extension"

.PHONY: docs docs-check
docs:
	python3 "$(PROJ_DIR)scripts/generate_function_docs.py" --build-dir "$(PROJ_DIR)build/release"

docs-check:
	python3 "$(PROJ_DIR)scripts/generate_function_docs.py" --build-dir "$(PROJ_DIR)build/release" --check
