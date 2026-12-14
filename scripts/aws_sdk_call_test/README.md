# aws_sdk_call offline stub harness

`stub_server.py` is a tiny HTTP server shaped like the S3 Tables and Redshift Serverless
control planes, covering every HTTP method the interpreter can issue: paginated
`GET /buckets` over three fixed table buckets, a modelled `NotFoundException` for
`GET /buckets/<anything>`, `PUT /buckets` (CreateTableBucket), `DELETE /buckets/<arn>`
(a bodyless 204), the 'json'-protocol `POST /` for ListWorkgroups (paginated), and a
GetCredentials that alternates 429 ThrottlingException / 200 per call so the retry loop's
success-after-throttle path is deterministic. It lets `test/sql/env/aws_sdk_call_stub.test`
exercise the aws_sdk_call response path - auto-pagination, result unnesting, error rows,
retry status reset, VARIANT output - with no AWS account and no network beyond localhost.

The one-command flow runs EVERY stub-gated test file against a fresh stub on an
ephemeral port and tears it down:

    scripts/aws_sdk_call_test/run_stub_tests.sh [unittest-binary]

Or run it manually:

    python3 scripts/aws_sdk_call_test/stub_server.py 0 &   # 0 = ephemeral; prints
                                                           # "stub_server ready on http://..."
    AWS_SDK_CALL_STUB_ENDPOINT=<that address> \
        build/reldebug/test/unittest "test/sql/env/aws_sdk_call_stub.test"

A bare launch listens on fixed 127.0.0.1:18931 and refuses to start (loudly, exit 2) when
something already holds the port - an orphaned stub from an earlier run would otherwise
keep answering the tests with stale scenarios. Prefer the ephemeral form.

The test is gated on AWS_SDK_CALL_STUB_ENDPOINT, so it is skipped unless the stub is up
(not wired into CI yet, same as the refresh-test harness).

The stub also speaks the XML protocols: a query-protocol surface dispatched on the form
body's Action parameter (CloudFormation DescribeStacks with NextToken pagination and the
ValidationError shape, ListStacks, RDS DescribeDBInstances, Redshift DescribeClusters /
GetClusterCredentialsWithIAM) and a path-style rest-xml S3 surface (HeadBucket incl. the
body-less 404, Get/Put tagging with the NoSuchTagSet error, ListObjectVersions with its
dual-marker continuation, DeleteObjects per-key errors, paginated ListBuckets).
`test/sql/env/aws_sdk_call_xml_stub.test` exercises those response paths the same way,
and `test/sql/env/aws_bucket_region_cache_stub.test` pins the bucket->region cache against
the region-gated buckets (`redirect-bucket`, `moving-bucket` - movable with the unsigned
control `GET /stub-set-bucket-region?bucket=...&region=...` - and the `redirect-pool`
object surface), with request counts from
`/stub-transport-stats`:

    AWS_SDK_CALL_STUB_ENDPOINT=http://127.0.0.1:18931 \
        build/reldebug/test/unittest "test/sql/env/aws_sdk_call_xml_stub.test"

`test/sql/env/aws_bucket_region_cache_endpoint_scope.test` additionally needs a SECOND
stub process in AWS_SDK_CALL_STUB_ENDPOINT_B: it pins that the cache is scoped by
endpoint (two "deployments" holding the same bucket name in different regions must not
poison each other's entries). run_stub_tests.sh starts and exports both.

AWS_SDK_CALL_STUB_ENDPOINT is only read
by the stub tests themselves and is safe to export anywhere.

`test/sql/env/aws_sdk_call_api_tests_stub.test` drives `aws_sdk_call_api_tests()`, which
exists only in builds configured with `-DAWS_SDK_CALL_TEST_FUNCTIONS=ON` (release builds
ship without the fixed test-suite functions). Such builds export
`DUCKDB_AWS_TEST_FUNCTIONS=1` to un-gate the file; without it the file skips cleanly:

    make release EXT_FLAGS=-DAWS_SDK_CALL_TEST_FUNCTIONS=ON
    DUCKDB_AWS_TEST_FUNCTIONS=1 scripts/aws_sdk_call_test/run_stub_tests.sh
