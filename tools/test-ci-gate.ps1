#Requires -Version 7.0
# The last job of the workflow decides over the whole run. Prove that it waits
# for every other job and accepts skips only from the named suites in short runs.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$workflow = (Get-Content -Raw -LiteralPath "$PSScriptRoot/../.github/workflows/ci.yml") -creplace "`r"

$suites = @(
    './tools/check.ps1 -Preflight'
    './tools/check.ps1 -PackageSuite other'
    './tools/check.ps1 -PackageSuite grouped -PackageJob ${{ matrix.part }} -PackageJobs ${{ strategy.job-total }}'
    './tools/e2e-shards.ps1 -ShardIndex ${{ matrix.shard }} -ShardCount ${{ strategy.job-total }} -WorkersPerShard 3'
    './tools/check-console.ps1'
    'go test ./internal/agent ./cmd/vernimp-agent -count=1'
    './worker/windows/Test-Worker.ps1 -Part ''${{ matrix.part }}/${{ strategy.job-total }}'''
)

function Get-GateFault([string] $Text) {
    $jobs = @([regex]::Matches(($Text -csplit '(?m)^jobs:$')[1], '(?m)^  ([\w-]+):$') | ForEach-Object { $_.Groups[1].Value })
    $gate = ($Text -csplit '(?m)^  verify:$')[1]
    if ($jobs.Count -lt 2 -or $jobs[-1] -cne 'verify' -or !$gate) { return 'no gate' }
    if ($gate -cnotmatch '(?m)^    if: always\(\)$') { return 'does not always run' }
    if ($gate -cnotmatch '(?m)^    needs: \[([\w, -]+)\]$') { return 'no list of jobs' }
    $needs = @($Matches[1] -csplit ', ')
    if (Compare-Object -CaseSensitive $needs @($jobs | Select-Object -SkipLast 1)) { return 'a job is missing from the list' }
    $required = @('classify', 'pictures')
    $conditional = @('checks', 'other', 'packages', 'e2e', 'console', 'worker')
    if (Compare-Object -CaseSensitive $needs ($required + $conditional)) { return 'unknown job' }
    if (!$Text.Contains("  pictures:`n    needs: classify`n    if: needs.classify.outputs.mode == 'short'`n")) { return 'wrong condition' }
    foreach ($job in $conditional) {
        if (!$Text.Contains("  ${job}:`n    needs: classify`n    if: needs.classify.outputs.mode == 'full'`n")) { return 'wrong condition' }
    }
    foreach ($line in @(
        '      mode: ${{ steps.changes.outputs.mode }}'
        '      capture: ${{ steps.changes.outputs.capture }}'
        '          if [[ "$GITHUB_EVENT_NAME" == pull_request ]] && git show "$BASE:tools/ci-changes.mjs" > "$RUNNER_TEMP/ci-changes.mjs"; then'
        '            node "$RUNNER_TEMP/ci-changes.mjs"'
        '            echo ''mode=full'' >> "$GITHUB_OUTPUT"'
        '          BASE: ${{ github.event.pull_request.base.sha }}'
        '          HEAD_SHA: ${{ github.event.pull_request.head.sha }}'
        '          MODE: ${{ needs.classify.outputs.mode }}'
        ('          REQUIRED: ' + (($required | ForEach-Object { '${{ needs.' + $_ + '.result }}' }) -join ' '))
        ('          SUITES: ' + (($conditional | ForEach-Object { '${{ needs.' + $_ + '.result }}' }) -join ' '))
    )) {
        if (!$Text.Contains("`n$line`n")) { return 'wrong result wiring' }
    }
    $checks = ($Text -csplit '(?m)^  checks:$')[1] -csplit '(?m)^  [\w-]+:$' | Select-Object -First 1
    $pictures = ($Text -csplit '(?m)^  pictures:$')[1] -csplit '(?m)^  [\w-]+:$' | Select-Object -First 1
    foreach ($line in @('          fetch-depth: 0', '          "$dir/gitleaks" git --no-banner --redact .')) {
        if (!$checks.Contains("`n$line`n") -or !$pictures.Contains("`n$line`n")) { return 'missing history scan' }
    }
    if (!$checks.Contains("`n        run: ./tools/check.ps1 -Preflight`n")) { return 'missing preflight' }
    foreach ($line in @(
        '          node tools/test-ci-changes.mjs'
        '          pwsh -NoProfile -File tools/test-ci-gate.ps1'
        "        run: go test -vet=off -trimpath -count=1 public_docs_test.go public_pictures_test.go licenses_test.go -run 'TestPublicDocs|TestRepositoryHoldsNoForeignFiles'"
        "        run: node --test --test-name-pattern='^documentation pairs' web/brand/_review/public-demo.test.mjs"
        "      - name: Capture the public demo and setup on loopback`n        if: needs.classify.outputs.capture != 'false'"
        '          node tools/public-demo-screenshots.mjs --out "$dir/wide" --review "$dir/narrow"'
    )) {
        if (!$pictures.Contains("`n$line`n")) { return 'missing required check' }
    }
    if ($gate -cnotmatch '(?s)\n        run: \|\n(.+)$') { return 'no command' }
    $command = 'MODE=$1 REQUIRED=$2 SUITES=$3' + "`n" + ($Matches[1] -creplace '(?m)^          ', '')
    if ($Text -cmatch '(?m)^\s*continue-on-error:') { return 'a failure is ignored' }
    # A suite that moves to another job must not get lost on the way. The jobs of
    # a matrix check their own number first.
    $start = "(?m)^ +(- )?run: (\|\n +if \(.+\) \{ throw '.+' \}\n +)?"
    foreach ($suite in $suites) {
        if ([regex]::Matches($Text, $start + [regex]::Escape($suite) + '$').Count -ne 1) { return "not exactly one start of $suite" }
    }
    if ([regex]::Matches($Text, '(?m)^ +(- )?if:').Count -ne (3 + $conditional.Count)) { return 'a job or step can be left out' }
    # Run the actual command with bash -e, as GitHub does. Windows has Git Bash.
    $bash = $IsWindows ? (Join-Path (git --exec-path) '../../../bin/bash.exe') : 'bash'
    foreach ($mode in 'full', 'short', 'unknown', '') {
        $expected = if ($mode -ceq 'short') { 'skipped' } else { 'success' }
        $picture = if ($mode -ceq 'short') { 'success' } else { 'skipped' }
        $good = @('success', $picture) + @($expected) * $conditional.Count
        $cases = @(, $good)
        if ($mode -cin 'full', 'short') {
            foreach ($i in 0..($good.Count - 1)) {
                foreach ($result in 'failure', 'cancelled', 'skipped', 'success', '') {
                    if ($result -ceq $good[$i]) { continue }
                    $bad = $good.Clone(); $bad[$i] = $result
                    $cases += , $bad
                }
            }
            $cases += , @($good | Select-Object -SkipLast 1)
            $cases += , @($good + 'success')
        }
        for ($i = 0; $i -lt $cases.Count; $i++) {
            $results = $cases[$i]
            $must = $results[0..1] -join ' '
            $rest = $results[2..($results.Count - 1)] -join ' '
            $null = & $bash -e -c $command gate $mode $must $rest 2>&1
            $accept = $i -eq 0 -and $mode -cin 'full', 'short'
            if (($LASTEXITCODE -eq 0) -ne $accept) { return "wrong answer for '$mode $($results -join ' ')'" }
        }
    }
}

$fault = Get-GateFault $workflow
if ($fault) { throw "The CI gate is not reliable: $fault." }
# The controls: a job outside the list, an ignored failure, a lenient command, a
# lost suite and a step with a condition.
$controls = [ordered]@{
    'a job is missing from the list' = $workflow.Replace("`n  verify:`n", "`n  unlisted:`n    runs-on: ubuntu-24.04`n  verify:`n")
    'a failure is ignored' = $workflow.Replace("    runs-on: windows-2025`n", "    continue-on-error: true`n    runs-on: windows-2025`n")
    'does not always run' = $workflow.Replace("    if: always()`n", '')
    'not exactly one start of go test*' = $workflow.Replace("        run: go test ./internal/agent ./cmd/vernimp-agent -count=1`n", "        run: go version`n")
    'not exactly one start of ./tools/check.ps1 -PackageSuite other' = $workflow.Replace("-PackageSuite other`n", "-PackageSuite other -E2EInMatrix`n")
    'not exactly one start of ./tools/check-console.ps1' = $workflow.Replace("      - run: ./tools/check-console.ps1`n", "      - name: |`n          ./tools/check-console.ps1`n        run: go version`n")
    'a job or step can be left out' = $workflow.Replace("      - name: Test the agent`n", "      - name: Test the agent`n        if: github.actor == 'example'`n")
    'missing history scan' = $workflow.Replace('fetch-depth: 0', 'fetch-depth: 1')
    'missing required check' = $workflow.Replace('node tools/public-demo-screenshots.mjs', 'node --version')
    'wrong condition' = $workflow.Replace("if: needs.classify.outputs.mode == 'full'", "if: always()")
    'wrong result wiring' = $workflow.Replace('needs.classify.result', 'needs.checks.result')
    "wrong answer for 'full failure *" = $workflow.Replace('test "$REQUIRED" = ''success skipped''', 'true')
    "wrong answer for 'short success success failure *" = $workflow.Replace('test "$SUITES" = ''skipped skipped skipped skipped skipped skipped''', 'true')
    "wrong answer for 'unknown *" = $workflow.Replace('*) exit 1', '*) true')
}
foreach ($control in $controls.GetEnumerator()) {
    if ($control.Value -ceq $workflow) { throw 'A control changed nothing.' }
    $fault = Get-GateFault $control.Value
    if ($fault -cnotlike $control.Key) { throw "The gate control found '$fault' instead of '$($control.Key)'." }
}
