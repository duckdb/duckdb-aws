# Extension init cost: where LOAD aws spends its time

`LOAD aws` used to run `Aws::InitAPI` before registering anything, so every process that
loaded the extension paid the SDK's process-wide setup even when it never used an SDK
client - the model-driven `aws_sdk_call` path has its own signer and rides DuckDB's
transport. This page is the stage-timed profile, the two fixes, and how to re-measure.
The regression guards are `test/sql/env/aws_sdk_lazy_init.test` (structural: LOAD and the
interpreter path never initialize the SDK) and `scripts/init_profile/check_load_budget.sh`
(a wall-time budget).

## How to measure

```sh
scripts/init_profile/measure_load.sh [build/release] [samples]
```

One fresh process per sample - a startup cost amortized over an in-process loop
disappears from the numbers. Three blocks: the LOAD statement's wall/user time
(CLI `.timer`), the `LoadInternal` stage profile (one `duckdb_logs` row of type `aws` per stage;
enable logging for all types before the LOAD, since the LOAD registers the `aws` log type), and a
bare `dlopen()` of the loadable (dynamic
loader + static initializers, without DuckDB's LOAD machinery).

Absolute milliseconds drift with the machine and its load; wall vs CPU (user) is the
signal that matters here, because most of the baseline cost was *blocked* time (thread
spawns and handshakes), not computation.

## Where the time went

Measured before the fixes on a 64-core aarch64 Linux box (release build, 15 fresh
processes): LOAD **median 156 ms wall, 23 ms user CPU**; bare `dlopen` of the loadable
~2 ms; DuckDB's LOAD machinery ~1-2 ms; all function and setting registration together
~1 ms. **`Aws::InitAPI` was 99% of `LoadInternal`** (115 ms median), decomposed by A/B
with `SDKOptions::ioOptions` overrides on the same build:

| InitAPI component                                                         | ~ms |
|---------------------------------------------------------------------------|----:|
| default ClientBootstrap: EventLoopGroup (one event-loop thread per core) + 8-thread DefaultHostResolver, each with a ready handshake | ~101 |
| default TlsContext (s2n client context build)                              | ~12 |
| the rest: InitializeCrt, config/credentials cache manager, crypto factories, error mappers | ~7.6 |

The cost scales with the core count (one thread per core), which is why a laptop sees a
fraction of it and a large box sees all of it. None of those CRT io objects carry traffic
in this build: the SDK's own HTTP client is curl, the interpreter uses DuckDB's transport,
and no CRT-based client is ever constructed.

## The two fixes

1. **Defer `Aws::InitAPI` to first SDK use.** `EnsureAwsSdkInitialized()` (aws_client.hpp,
   once per process, never shut down) runs on the first code path that constructs SDK
   objects: `BuildClientConfigWithCa` (every control-plane client), `GetAwsProfile` (the
   SDK config loader), the `credential_chain` provider chain and the default provider, the
   direct profile providers. `LoadInternal` never calls it. The static-key path
   (`CredentialsProviderFromSecret`, a `SimpleAWSCredentialsProvider` value holder) stays
   SDK-free on purpose, so an `aws_sdk_call` session with config-style secrets never
   initializes the SDK at all. The HTTP client factory keeps being installed at LOAD;
   InitAPI finds it and only calls its `InitStaticState`.
2. **Shrink InitAPI when it does run.** The `SDKOptions` it receives size the CRT io stack
   to a one-thread event loop group and a one-thread resolver and skip the default TLS
   context (`EnsureAwsSdkInitialized` in aws_http_client.cpp).

After both, on an 18-core Apple M-series laptop (this branch, 15 fresh processes):

| measure | value |
|---|---:|
| LOAD statement, median wall | 4.0 ms |
| `LoadInternal` total (every stage is registration) | 0.47 ms |
| bare `dlopen` of the loadable | 3.5-6.8 ms |
| first SDK use (first `credential_chain` `CREATE SECRET`): deferred InitAPI + chain construction | 7 ms |
| second `credential_chain` `CREATE SECRET` | <1 ms |

The LOAD statement is now the dynamic loader plus DuckDB's own LOAD work; the 7 ms moved
to the first SDK-needing statement, paid once per process and only by sessions that use
SDK providers or clients. `aws_sdk_initialized()` (test support, VOLATILE) reports whether
the deferred init has run.

## Regression guards

`test/sql/env/aws_sdk_lazy_init.test` (run by `scripts/aws_sdk_call_test/run_stub_tests.sh`)
pins that LOAD leaves the SDK uninitialized, that a full interpreted `aws_sdk_call` round
trip against the local stub - model lookup, config-secret credentials, SigV4, DuckDB
transport, response parsing - still leaves it uninitialized, and that a `credential_chain`
secret is what finally initializes it.

```sh
scripts/init_profile/check_load_budget.sh [build/release] [budget_ms]
```

fails (exit 1) when the median LOAD statement wall time over 9 fresh processes exceeds
the budget. Default budget: **50 ms** - generous against the single-digit milliseconds
measured after the fixes (headroom for slower or loaded machines), tight against the
~156 ms failure mode this page is about. CI wiring is a follow-up; the script is
self-contained so any leg that has a release build can run it.
