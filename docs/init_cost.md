# Extension init cost: where LOAD aws spends its time

`LOAD aws` used to cost ~120-150 ms wall per process; a CLI linking the extension
statically paid the same at database open. This page is the stage-timed profile, the
fixes, and how to re-measure. The regression guard is
`scripts/init_profile/check_load_budget.sh` (see "Regression guard" below).

## How to measure

```sh
scripts/init_profile/measure_load.sh [build/release] [samples]
```

One fresh process per sample - a startup cost amortized over an in-process loop
disappears from the numbers. Three blocks: the LOAD statement's wall/user time
(CLI `.timer`), the `LoadInternal` stage profile (`DUCKDB_AWS_INIT_PROFILE=1`, one
stderr line per stage), and a bare `dlopen()` of the loadable (dynamic loader +
static initializers, without DuckDB's LOAD machinery).

Caveats, per the shared measuring discipline: this is a shared box, so absolute
milliseconds drift with load; wall vs CPU (user) is the signal that matters here,
because most of the baseline cost was *blocked* time (thread handshakes), not CPU.

## Baseline profile (2026-12-07, 64-core aarch64 AL2023, idle box, release build @ 33a17ef)

LOAD statement over 15 fresh processes: **median 156 ms wall, mean 23 ms user CPU**.
Bare `dlopen` of the 66 MB loadable: **~2 ms** (so the dynamic loader, relocations
and static initializers are NOT where the time goes). DuckDB-side LOAD machinery
(file open, metadata/footer read, entry lookup): ~1-2 ms. Everything else is
`LoadInternal`:

| stage                        | median ms |
|------------------------------|----------:|
| Aws::InitAPI (once)          |   115.1   |
| http factory + network fns   |     0.13  |
| secret functions + storage   |     0.10  |
| storage extensions           |     0.03  |
| cf + s3 functions/resources  |     0.25  |
| s3tables + system tables     |     0.15  |
| access grants                |     0.12  |
| aws_sdk_call functions       |     0.09  |
| contract + test functions    |     0.10  |
| aws-s3:// filesystem         |     0.03  |
| **TOTAL LoadInternal**       | **116.1** |

The baked-model registry and function registration were already lazy: all
registration together is ~1 ms. **`Aws::InitAPI` was 99% of the cost.**

Decomposition of the 115-121 ms inside `Aws::InitAPI` (A/B with
`SDKOptions::ioOptions` overrides, same build, same box):

| InitAPI component                                                         | ~ms |
|---------------------------------------------------------------------------|----:|
| default ClientBootstrap: EventLoopGroup (one epoll thread per core, 32 threads observed) + 8-thread DefaultHostResolver, each with a ready handshake | ~101 |
| default TlsContext (s2n/TLS client context build)                          | ~12 |
| the rest: InitializeCrt, config/credentials cache manager, crypto factories, error mappers | ~7.6 |

That is why user CPU was only ~25 ms while wall was ~150 ms: the cost is serial
thread-spawn+handshake latency, not computation. None of those IO objects can ever
carry traffic in this build - aws-sdk-cpp is compiled with NO_HTTP_CLIENT and every
request runs over DuckDB's transport - so the default bootstrap and TLS context are
pure dead weight.

## Fixes (one commit each, re-measured after each)

| change | LOAD median wall | LoadInternal | first SDK use |
|---|---:|---:|---:|
| baseline | ~156 ms | ~116 ms | - |
| minimal SDK io: 1-thread event loop group, 1-thread resolver, no default TLS context | ~15 ms | ~9 ms | unchanged |
| defer Aws::InitAPI to first SDK use | ~7 ms | ~1 ms | +~8 ms once |

(Numbers from this box; re-run `measure_load.sh` for current ones. The per-stage
profile prints with `DUCKDB_AWS_INIT_PROFILE=1` in any host, CLI or test runner.)

## Static-link note

This duckdb (2.0.1 layout) does not link the extension into the shell; the
`build/release/duckdb` binary autoloads the loadable, so the loadable profile above
is the measurable surface in this repo. A CLI that links the extension statically
pays the same `LoadInternal` cost at `DatabaseInstance` open minus the ~2 ms
dlopen + ~1-2 ms LOAD machinery; the fixes move it identically, since every
millisecond that mattered was inside `LoadInternal`.

## Regression guard

```sh
scripts/init_profile/check_load_budget.sh [build/release] [budget_ms]
```

Fails (exit 1) when the median LOAD statement wall time over 9 fresh processes
exceeds the budget. Default budget: **50 ms** - generous against the ~7 ms
measured after the fixes (headroom for slower/loaded machines), tight against the
~156 ms failure mode this page is about. CI wiring is a follow-up; the script is
self-contained so any leg that has a release build can run it.
