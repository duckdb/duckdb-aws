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

test/sql/env/s3tables_interpreter_stub.test additionally runs the typed s3tables_*
functions BOTH ways (aws_use_model_interpreter off = aws-sdk-cpp, on = the interpreter)
against this stub and diffs the full results; the SDK path reaches the stub through the
endpoint env var both paths honor:

    AWS_SDK_CALL_STUB_ENDPOINT=http://127.0.0.1:18931 \
    AWS_ENDPOINT_URL_S3TABLES=http://127.0.0.1:18931 \
        build/reldebug/test/unittest "test/sql/env/s3tables_interpreter_stub.test"
