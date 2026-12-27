#Requires -Version 7.0
# The last job of the workflow decides over the whole run. Prove that it waits
# for every other job and accepts nothing but success from each of them, and
# that the other jobs still start every suite.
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
    if ($gate -cnotmatch "RESULTS: \$\{\{ join\(needs\.\*\.result, ' '\) \}\}\n\s+run: (.+)\n?") { return 'no command' }
    $command = $Matches[1]
    if ($Text -cmatch '(?m)^\s*continue-on-error:') { return 'a failure is ignored' }
    # A suite that moves to another job must not get lost on the way. The jobs of
    # a matrix check their own number first.
    $start = "(?m)^ +(- )?run: (\|\n +if \(.+\) \{ throw '.+' \}\n +)?"
    foreach ($suite in $suites) {
        if ([regex]::Matches($Text, $start + [regex]::Escape($suite) + '$').Count -ne 1) { return "not exactly one start of $suite" }
    }
    if ([regex]::Matches($Text, '(?m)^ +(- )?if:').Count -ne 1) { return 'a job or step can be left out' }
    # GitHub runs the command with bash. Windows has the one that comes with Git.
    $bash = $IsWindows ? (Join-Path (git --exec-path) '../../../bin/bash.exe') : 'bash'
    $good = @($needs | ForEach-Object { 'success' })
    $cases = @(, $good)
    foreach ($i in 0..($good.Count - 1)) {
        foreach ($result in 'failure', 'cancelled', 'skipped', '') {
            $bad = $good.Clone(); $bad[$i] = $result
            $cases += , $bad
        }
    }
    $cases += , @($good | Select-Object -Skip 1)
    $cases += , @($good + 'success')
    $cases += , @('')
    for ($i = 0; $i -lt $cases.Count; $i++) {
        $env:RESULTS = $cases[$i] -join ' '
        try { $null = & $bash -e -c $command 2>&1 } finally { $env:RESULTS = $null }
        if (($LASTEXITCODE -eq 0) -ne ($i -eq 0)) { return "wrong answer for '$($cases[$i] -join ' ')'" }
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
    "wrong answer for 'failure *" = $workflow -creplace 'run: test "\$RESULTS" = .+', "run: test -n `"`$RESULTS`""
}
foreach ($control in $controls.GetEnumerator()) {
    if ($control.Value -ceq $workflow) { throw 'A control changed nothing.' }
    $fault = Get-GateFault $control.Value
    if ($fault -cnotlike $control.Key) { throw "The gate control found '$fault' instead of '$($control.Key)'." }
}
