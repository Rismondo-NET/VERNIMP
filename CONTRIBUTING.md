# Contributing to VERNIMP

Start with a small, reproducible case. Include the server and agent versions, operating system, integration, expected result and observed result. Use synthetic names and test data. Follow the [security reporting instructions](SECURITY.md) for sensitive findings.

## License of contributions

VERNIMP is licensed under `AGPL-3.0-only`. By contributing you agree that your contribution is published under the same license. You keep your copyright.

Sign off every commit with `git commit -s`. The `Signed-off-by` line certifies the [Developer Certificate of Origin 1.1](https://developercertificate.org/): you wrote the change or have the right to submit it under this license. If you wrote it for an employer, make sure the employer agrees.

- **Do not paste code from elsewhere** unless its license can be combined with the AGPL. Say in the pull request where it comes from and keep its notice. Questions and answers on websites, vendor samples and generated code count too.
- **Dependencies** may be under Apache-2.0, BSD, ISC, MIT or MPL-2.0. `go test ./internal/archtest` refuses license texts nobody has reviewed, missing entries in [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES), files with somebody else's notice and images of unknown origin. It needs a complete Git checkout. It cannot recognize copied code without a notice, so that remains your responsibility.
- **A new or updated dependency** needs its license text in THIRD-PARTY-NOTICES under the heading `module@version — file`. The test names what is missing. Read a new or changed license text before you add its line to [license-texts.txt](internal/archtest/testdata/license-texts.txt).

## Build and test

Use the Go version in [go.mod](go.mod) and PowerShell 7. The Windows checks additionally use Node.js, Microsoft Edge, Windows PowerShell 5.1 and Pester 5.9.1 for both PowerShell editions. Linux runs the race detector and needs a C compiler. Go's additional unsafe-pointer checks stay on except in the SQLite driver and its C runtime (the `modernc.org` modules), where they can more than double the run time of database tests.

```sh
go build ./...
go test ./internal/archtest
pwsh -NoProfile -File ./tools/check.ps1
```

Run the full checks for the platforms your change affects. Keep all tests enabled. Use loopback services, generated keys, temporary directories and the injected clock. Never run a test against a real CA, DNS zone or device.

### Running the parallel checks

On pull requests to `main`, GitHub Actions runs the package and end-to-end jobs concurrently on standard Ubuntu runners. Four packages have dedicated jobs. The remaining packages run together. Each end-to-end job verifies the full assignment before running its two workers. Windows runners test the console, agent and worker. All jobs must pass. The local command above still runs the complete suite for the current platform.

Set `VERNIMP_LOCAL_QA_FAST=1` before running the checks. On Linux, up to three independent tests run concurrently per package. The E2E test runner builds one race-enabled binary for the selected workers and checks every assigned test name against the results.

On Windows, the console tests share a fresh development server build. Each test file starts its own server. Both PowerShell editions split the worker tests into groups with separate temporary directories. New files run in the group that handles host state until reviewed.

Unset the variable to disable these runner options. In both modes, tests can copy a freshly initialized database or archive into their own temporary directories. Each run executes the tests again.

### Checking a view while editing

Run the relevant console test file directly from the repository root. For example, the first-delivery view has an in-memory fixture that needs no device or server.

```sh
node --test --test-timeout=180000 web/brand/_review/first-delivery.test.mjs
```

This uses the same file and timeout as the console suite. Run the full checks before submitting.

### Measuring E2E balance

Collect two independent, complete verbose Go runs on the same revision with synthetic fixtures and the same race settings. Keep the logs outside the source tree. In PowerShell, replay the second run before and after updating the weights from the first.

```powershell
./tools/e2e-shards.ps1 -ReplayLog ../validation.log -ShardCount 3 -WorkersPerShard 2
./tools/e2e-shards.ps1 -TimingLog ../training.log | Set-Content -LiteralPath ./tools/e2e-weights.json -Encoding utf8NoBOM
./tools/e2e-shards.ps1 -ReplayLog ../validation.log -ShardCount 3 -WorkersPerShard 2
```

Both options read unprefixed `go test -count=1 -v` output. For sharded logs, pass the files of one run as an array. Each listed top-level test must pass exactly once. The slowest tenth receive weights relative to the mean of the other tests. Unlisted weights default to one.

Compare the largest `RecordedSeconds` value and the spread across workers. Replay sums test durations under the proposed assignment. It cannot predict changes in contention, compilation or queue time. For a live comparison, record the package and longest worker times separately, account for overlap, and measure total time through the final status.

## What to include

- Describe the operator-visible result and how to reproduce it. Add a regression test that fails before the change.
- Show what happens on timeout, an unknown outcome and a retry. Record intent before a remote change and reconcile before repeating it.
- Keep production approvals scoped to the intended action and objects. Keep credentials and key material out of logs, diagnostics and ordinary API responses.
- Keep adapters behind their manifests. Only a fresh server observation can verify a live endpoint.
- Update the [API contract](api/openapi.yaml), operator guides and setup coverage when behavior changes. Preserve existing database migrations.
- For UI changes, show desktop and narrow views with sample data. Check keyboard navigation and both color schemes.
- Describe upgrade and rollback implications. Distinguish tests with stand-ins from observations on actual systems.
