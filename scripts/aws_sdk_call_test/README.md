# aws_sdk_call offline stub harness

`stub_server.py` is a tiny HTTP server shaped like the S3 Tables control plane: paginated
`GET /buckets` over three fixed table buckets, and a modelled `NotFoundException` for
`GET /buckets/<anything>`. It lets `test/sql/env/aws_sdk_call_stub.test` exercise the
aws_sdk_call response path - auto-pagination, result unnesting, error rows, VARIANT output -
deterministically, with no AWS account and no network beyond localhost.

Run it manually:

    python3 scripts/aws_sdk_call_test/stub_server.py &   # listens on 127.0.0.1:18931
    AWS_SDK_CALL_STUB_ENDPOINT=http://127.0.0.1:18931 \
        build/reldebug/test/unittest "test/sql/env/aws_sdk_call_stub.test"

The test is gated on AWS_SDK_CALL_STUB_ENDPOINT, so it is skipped unless the stub is up
(not wired into CI yet, same as the refresh-test harness).
