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

Run it manually:

    python3 scripts/aws_sdk_call_test/stub_server.py &   # listens on 127.0.0.1:18931
    AWS_SDK_CALL_STUB_ENDPOINT=http://127.0.0.1:18931 \
        build/reldebug/test/unittest "test/sql/env/aws_sdk_call_stub.test"

The test is gated on AWS_SDK_CALL_STUB_ENDPOINT, so it is skipped unless the stub is up
(not wired into CI yet, same as the refresh-test harness).

The stub also speaks the XML protocols: a query-protocol surface dispatched on the form
body's Action parameter (CloudFormation DescribeStacks with NextToken pagination and the
ValidationError shape, ListStacks, RDS DescribeDBInstances, Redshift DescribeClusters /
GetClusterCredentialsWithIAM) and a path-style rest-xml S3 surface (HeadBucket incl. the
body-less 404, Get/Put tagging with the NoSuchTagSet error, ListObjectVersions with its
dual-marker continuation, DeleteObjects per-key errors, paginated ListBuckets).
`test/sql/env/aws_sdk_call_xml_stub.test` exercises those response paths the same way:

    AWS_SDK_CALL_STUB_ENDPOINT=http://127.0.0.1:18931 \
        build/reldebug/test/unittest "test/sql/env/aws_sdk_call_xml_stub.test"

test/sql/env/s3tables_interpreter_stub.test additionally runs the typed s3tables_*
functions against this stub twice and diffs the full results (both legs are the same
interpreter code since the aws-sdk-cpp service clients were dropped; the diff now pins
determinism). They reach the stub through the endpoint env var:

    AWS_SDK_CALL_STUB_ENDPOINT=http://127.0.0.1:18931 \
    AWS_ENDPOINT_URL_S3TABLES=http://127.0.0.1:18931 \
        build/reldebug/test/unittest "test/sql/env/s3tables_interpreter_stub.test"

Scope AWS_ENDPOINT_URL_S3TABLES to the stub-test invocations (as above) rather than
exporting it for a whole suite run: it redirects EVERY s3tables call, including tests that
deliberately expect a real-AWS failure (e.g. test/sql/s3tables/s3tables_resource.test's
bogus-credential create). The dry_run URL assertions are immune — they pin
options.endpoint — but live-error tests are not. AWS_SDK_CALL_STUB_ENDPOINT is only read
by the stub tests themselves and is safe to export anywhere.
