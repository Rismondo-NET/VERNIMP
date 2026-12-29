# Contributing to VERNIMP

Start with a small, reproducible case. Include the server and agent versions, operating system, integration, expected result and observed result. Use synthetic names and test data. Follow the [security reporting instructions](SECURITY.md) for sensitive findings.

## Start without Go

- [Report an integration result](https://github.com/Rismondo-NET/VERNIMP/issues/new?template=integration-report.yml). Failures and partial results help too.
- [Point out a missing step](https://github.com/Rismondo-NET/VERNIMP/issues/new?template=documentation.yml) or fix one guide. Include the page, the step and what you expected to see.
- [Suggest a correction](https://github.com/Rismondo-NET/VERNIMP/issues/new?template=documentation.yml) to the English or German wording of a report that VERNIMP creates for customers. Identify the section and give invented sample text.
- [Describe one API exchange](https://github.com/Rismondo-NET/VERNIMP/issues/new?template=integration-request.yml) using a public vendor reference. Link the relevant version and section. Write your own small request and response with invented values. Leave out credentials, real configurations and captures.

### From a simulator to a tested result

A contributor can turn the example into a test fixture for an [adapter](internal/adapters). Cover a successful change and a failure, such as a timeout followed by a read-back. Record simulator coverage in the [consumer matrix](docs/consumers/README.md#supported-systems). A passing fixture alone cannot establish what a product does.

For an observation from your own lab, give the VERNIMP and agent versions, product edition, firmware or software version and environment (device, VM, container, vendor sandbox or simulator). Name the place on the system that uses the certificate and the operation. Separate first delivery, replacement, scheduled renewal and rollback.

Describe what the management API read back and what a fresh TLS connection served. Say whether the fingerprint matched, the name matched and the chain was trusted. Say when a check was unavailable. After review, update only the matrix entry for the operation and version observed. Keep the limits visible for everything else.

## Quick local checks

From the repository root, run the first command for guide links, image descriptions and issue forms. With the Go version in [go.mod](go.mod) and dependencies already available, it runs offline. The second command checks console wording in the guides with Node.js. Choose the check that fits your change.

```sh
go test -count=1 ./internal/archtest -run TestPublicDocs
node --test web/brand/_review/guide-words.test.mjs
```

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

For full CI, GitHub Actions runs 20 jobs side by side on standard runners, and a last one that needs all of them. One job does what needs no test suite: formatting, module tidiness, build, vet, the controls of the test split, the history scan and the Windows setup. The packages that take longest are divided into groups (`$testGroups` in [check.ps1](tools/check.ps1)), which seven jobs share. One job tests all other packages, so a new package needs no entry. Seven end-to-end jobs verify the full assignment before each runs its three workers. Two Windows runners test the console and one also tests the agent, and two share the worker tests. All jobs must pass: `tools/test-ci-gate.ps1` proves that a missing, skipped or cancelled job fails the run, and that every suite is still started once. No job uses a cache. The local command above still runs the complete suite for the current platform.

Set `VERNIMP_LOCAL_QA_FAST=1` before running the checks. On Linux, up to three independent tests run concurrently per package, and two in each of the two groups that run at once. The E2E test runner builds one race-enabled binary for the selected workers and checks every assigned test name against the results.

Both PowerShell editions split the worker tests into groups with separate temporary directories. New files run in the group that handles host state until reviewed.

Unset the variable to disable these runner options. In both modes, tests can copy a freshly initialized database or archive into their own temporary directories. Each run executes the tests again.

The scripts compile with `-trimpath`, so that all checkouts on a computer share the compiled packages. Without it, every new worktree compiles all packages again. For Go commands of your own, add it with `go env -w GOFLAGS=-trimpath`, or keep the flags you already have there and add this one.

The console tests share a fresh development server build and wait for the page itself, not for a fixed time. Each test file starts its own server. With `VERNIMP_LOCAL_QA_FAST=0`, every file builds its own server and waits for fixed times.

### Checking a view while editing

Run the relevant console test file directly from the repository root. For example, the first-delivery view has an in-memory fixture that needs no device or server.

```sh
node --test --test-timeout=180000 web/brand/_review/first-delivery.test.mjs
```

This uses the same file and timeout as the console suite. Run the full checks before submitting.

### CI for document pictures

A pull request that changes only PNG files directly in `docs/images/` or the screenshot generator can take the short run. [The classifier](tools/ci-changes.mjs) lists the exact paths. Deleting a picture can break a guide, so deletions, moves and copies get the full run. Markdown changes also get the full run. The short run scans the full history, tests the classifier and gate, and checks picture links, origins and PNG contents. It captures the demo when the generator changes. Preflight and the Windows installer build run only in full CI. Local preflight needs Node.js as well as Go, Git and PowerShell, and on Linux also Bash and jq.

Every day at 02:17 UTC, the full CI tests the latest commit on `main`. GitHub can delay or drop a scheduled run. The short run also needs the newest daily or manual run on `main` to be a complete, passing full run younger than 48 hours, counted from its creation. The run with the highest number decides, even if an older one is repeated later. If that cannot be confirmed, the pull request gets full CI. The job summary gives the reason.

A release needs a successful manual full CI run on exactly the release commit. The run of a pull request does not count, because it tests a temporary merge.

1. While the release commit is the newest commit on `main`, run `gh workflow run ci.yml --ref main` and wait for the result. The newest manual run on the commit decides.
2. Before you create the tag, run `tools/release-check.sh commit SHA` with the full commit ID.
3. Before you publish, run `tools/release-check.sh TAG ARCHIVE NOTES`. It repeats the check of the CI run and verifies the package.

The automatic check after publication verifies the package and the notes, not the CI run.

### Balancing the CI jobs

The split follows measured seconds. The numbers decide only where a test runs: a new test without a number joins by itself, and every job checks that each test runs exactly once. Renew them when one job takes several minutes longer than the others. Every job prints its times as `Phase compile and list`, `Phase tests` and `CPU busy`.

For the end-to-end jobs, save the logs of all jobs of a green run, one file per job, and print new weights from them:

```powershell
$run = 123456789
$jobs = (gh api "repos/{owner}/{repo}/actions/runs/$run/jobs?per_page=60" | ConvertFrom-Json).jobs | Where-Object name -Like 'E2E / *'
$logs = foreach ($job in $jobs) { gh api "repos/{owner}/{repo}/actions/jobs/$($job.id)/logs" > "../e2e-$($job.id).log"; "../e2e-$($job.id).log" }
$weights = ./tools/e2e-shards.ps1 -TimingLog $logs
$weights | Set-Content -LiteralPath ./tools/e2e-weights.json -Encoding utf8NoBOM
```

Pass the logs of two or three runs together, so that one slow machine does not decide. The times of each job count relative to its median test, because one machine can take twice as long as another. The checkout must have all tests of the runs. Tests that are newer than the runs are named in a warning and count as typical. The slowest tenth receive weights relative to the mean of the others. Compare the old and new balance with the logs of another green run of the same tests and `-ReplayLog $logs -ShardCount 7 -WorkersPerShard 3`: the largest `RecordedSeconds` should fall.

For the package jobs, the logs contain lines such as `store group 4/4 passed, 168 including subtests in 318601 ms.` Enter the mean of several green runs in `$groupSeconds` in [check.ps1](tools/check.ps1). Split a group that takes longer than about ten minutes: its log lists the slowest tests. When `Go / other` takes longest, move its slowest package into `$testGroups`, with an empty list if it stays in one piece. The logs of both Windows worker jobs together have the seconds of every file for [WorkerShards.ps1](worker/windows/tests/fixtures/WorkerShards.ps1).

Measured times cannot predict contention, compilation or waiting for a runner. Judge a change by the total time of the run.

## What to include

- Describe the operator-visible result and how to reproduce it. Add a regression test that fails before the change.
- Show what happens on timeout, an unknown outcome and a retry. Record intent before a remote change and reconcile before repeating it.
- Keep production approvals scoped to the intended action and objects. Keep credentials and key material out of logs, diagnostics and ordinary API responses.
- Keep adapters behind their manifests. Only a fresh server observation can verify a live endpoint.
- Update the [API contract](api/openapi.yaml), operator guides and setup coverage when behavior changes. Preserve existing database migrations.
- For UI changes, show desktop and narrow views with sample data. Check keyboard navigation and both color schemes.
- Describe upgrade and rollback implications. Distinguish tests with stand-ins from observations on actual systems.
