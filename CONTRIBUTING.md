# Contributing to VERNIMP

Start with a small, reproducible case. Include the server and agent versions, operating system, integration, expected result and observed result. Use synthetic names and test data. Follow the [security reporting instructions](SECURITY.md) for sensitive findings.

## Build and test

Use the Go version in [go.mod](go.mod) and PowerShell 7. The Windows checks additionally use Node.js, Microsoft Edge, Windows PowerShell 5.1 and Pester 5.9.1 for both PowerShell editions. Linux runs the race detector and needs a C compiler.

```sh
go build ./...
go test ./internal/archtest
pwsh -NoProfile -File ./tools/check.ps1
```

Run the full checks for the platforms your change affects. Keep all tests enabled. Use loopback services, generated keys, temporary directories and the injected clock. Never run a test against a real CA, DNS zone or device.

### Running the parallel checks

Set `VERNIMP_LOCAL_QA_FAST=1` before running the checks. On Linux, up to three independent tests run concurrently per package. The E2E test runner builds one race-enabled binary for the selected workers and checks every assigned test name against the results.

On Windows, the console tests share a fresh development server build. Each test file starts its own server. Both PowerShell editions split the worker tests into groups with separate temporary directories. New files run in the group that handles host state until reviewed.

Unset the variable to disable these runner options. In both modes, tests can copy a freshly initialized database or archive into their own temporary directories. Each run executes the tests again.

## What to include

- Describe the operator-visible result and how to reproduce it. Add a regression test that fails before the change.
- Show what happens on timeout, an unknown outcome and a retry. Record intent before a remote change and reconcile before repeating it.
- Keep production approvals scoped to the intended action and objects. Keep credentials and key material out of logs, diagnostics and ordinary API responses.
- Keep adapters behind their manifests. Only a fresh server observation can verify a live endpoint.
- Update the [API contract](api/openapi.yaml), operator guides and setup coverage when behavior changes. Preserve existing database migrations.
- For UI changes, show desktop and narrow views with sample data. Check keyboard navigation and both color schemes.
- Describe upgrade and rollback implications. Distinguish tests with stand-ins from observations on actual systems.
