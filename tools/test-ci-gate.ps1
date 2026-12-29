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
    './tools/check-console.ps1 -Part ${{ matrix.part }} -Parts ${{ strategy.job-total }}'
    'go test ./internal/agent ./cmd/vernimp-agent -count=1'
    './worker/windows/Test-Worker.ps1 -Part ''${{ matrix.part }}/${{ strategy.job-total }}'''
)

# These two jobs decide. Any change to them needs the same change here.
$classify = @'
    permissions:
      contents: read
      actions: read
    name: Classify changes
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    outputs:
      mode: ${{ steps.changes.outputs.mode }}
      capture: ${{ steps.changes.outputs.capture }}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false
      - id: changes
        env:
          BASE: ${{ github.event.pull_request.base.sha }}
          HEAD_SHA: ${{ github.event.pull_request.head.sha }}
          GH_TOKEN: ${{ github.token }}
        # Execute only the base revision. Missing files during rollout mean full CI.
        run: |
          if [[ "$GITHUB_EVENT_NAME" != pull_request || ! "$BASE" =~ ^[0-9a-f]{40}$ || "$GITHUB_REPOSITORY" != Rismondo-NET/VERNIMP ]]; then
            echo 'mode=full' >> "$GITHUB_OUTPUT"
            exit 0
          fi
          for file in ci-changes.mjs ci-health.mjs ci-full.jq; do
            if ! git show "$BASE:tools/$file" > "$RUNNER_TEMP/$file"; then
              echo 'mode=full' >> "$GITHUB_OUTPUT"
              echo 'Cannot load the base classifier. Running full CI.' >> "$GITHUB_STEP_SUMMARY"
              exit 0
            fi
          done
          node "$RUNNER_TEMP/ci-changes.mjs"
'@ -creplace "`r"
$verify = @'
    name: Verify all checks
    # Accept only the exact results for the selected run.
    if: always()
    needs: [classify, pictures, checks, other, packages, e2e, console, worker]
    permissions: {}
    runs-on: ubuntu-24.04
    timeout-minutes: 2
    steps:
      - env:
          MODE: ${{ needs.classify.outputs.mode }}
          REQUIRED: ${{ needs.classify.result }} ${{ needs.pictures.result }}
          SUITES: ${{ needs.checks.result }} ${{ needs.other.result }} ${{ needs.packages.result }} ${{ needs.e2e.result }} ${{ needs.console.result }} ${{ needs.worker.result }}
        run: |
          case "$MODE" in
            full) test "$REQUIRED" = 'success skipped' && test "$SUITES" = 'success success success success success success' ;;
            short) test "$GITHUB_EVENT_NAME" = pull_request && test "$REQUIRED" = 'success success' && test "$SUITES" = 'skipped skipped skipped skipped skipped skipped' ;;
            *) exit 1 ;;
          esac
'@ -creplace "`r"

function Get-GateFault([string] $Text) {
    # A job header with a comment or quotes would escape the list below.
    if (($Text -csplit '(?m)^jobs:$')[1] -cmatch '(?m)^ {0,3}(?! |#|\n|\z|[\w-]+:$)') { return 'unknown syntax' }
    if (!$Text.Contains("  schedule:`n    - cron: '17 2 * * *'`n")) { return 'wrong schedule' }
    $permissions = [regex]::Matches($Text, '(?m)^ *permissions:.*(?:\n +[a-z-]+: .*)*$')
    if ($permissions.Count -ne 3 -or $permissions[0].Value -cne "permissions:`n  contents: read" -or
        !$Text.Contains("  classify:`n    permissions:`n      contents: read`n      actions: read`n    name: Classify changes`n") -or
        !$Text.Contains("    permissions: {}`n") -or
        [regex]::Matches($Text, '(?m)^ +actions:').Count -ne 1 -or $Text -cmatch ': write|write-all') { return 'wrong permissions' }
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
        '          test "$(find "$dir/wide" -name ''*.png'' -type f | wc -l)" -eq 22'
        '          test "$(find "$dir/narrow" -name ''*.png'' -type f | wc -l)" -eq 22'
    )) {
        if (!$pictures.Contains("`n$line`n")) { return 'missing required check' }
    }
    if ($gate -cnotmatch '(?s)\n        run: \|\n(.+)$') { return 'no command' }
    $command = 'MODE=$1 REQUIRED=$2 SUITES=$3 GITHUB_EVENT_NAME=$4' + "`n" + ($Matches[1] -creplace '(?m)^          ', '')
    if ($Text -cmatch 'continue-on-error') { return 'a failure is ignored' }
    # A suite that moves to another job must not get lost on the way. The jobs of
    # a matrix check their own number first.
    $start = "(?m)^ +(- )?run: (\|\n +if \(.+\) \{ throw '.+' \}\n +)?"
    foreach ($suite in $suites) {
        if ([regex]::Matches($Text, $start + [regex]::Escape($suite) + '$').Count -ne 1) { return "not exactly one start of $suite" }
    }
    $console = ($Text -csplit '(?m)^  console:$')[1] -csplit '(?m)^  [\w-]+:$' | Select-Object -First 1
    if (!$console.Contains("`n      matrix:`n        part: [1, 2]`n    steps:`n") -or
        !$console.Contains('          if (${{ matrix.part }} -ne (1 + ${{ strategy.job-index }})) { throw ''Unexpected console part'' }' + "`n          " + $suites[4] + "`n") -or
        !$console.Contains("      - name: Test the agent`n        if: matrix.part == 1`n        run: " + $suites[5] + "`n")) {
        return 'wrong console split'
    }
    if ([regex]::Matches($Text, '(?m)^ +(- )?if:').Count -ne (4 + $conditional.Count)) { return 'a job or step can be left out' }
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
            foreach ($event in 'pull_request', 'schedule', 'workflow_dispatch') {
                if ($i -and $event -cne 'pull_request') { continue }
                $null = & $bash -e -c $command gate $mode $must $rest $event 2>&1
                $accept = $i -eq 0 -and ($mode -ceq 'full' -or ($mode -ceq 'short' -and $event -ceq 'pull_request'))
                if (($LASTEXITCODE -eq 0) -ne $accept) { return "wrong answer for '$mode $event $($results -join ' ')'" }
            }
        }
    }
    $first = (($Text -csplit '(?m)^  classify:\n')[1] -csplit '(?m)^  [\w-]+:$' | Select-Object -First 1).TrimEnd()
    if ($first -cne $classify -or ($Text -csplit '(?m)^  verify:\n')[1].TrimEnd() -cne $verify) { return 'wrong result wiring' }
}

$fault = Get-GateFault $workflow
if ($fault) { throw "The CI gate is not reliable: $fault." }
# The controls: a job outside the list, an ignored failure, a lenient command, a
# lost suite and a step with a condition.
$controls = [ordered]@{
    'wrong schedule' = $workflow.Replace("'17 2 * * *'", "'17 2 * * 1'")
    'wrong permissions' = $workflow.Replace("permissions:`n  contents: read", "permissions:`n  contents: read`n  actions: read")
    'wrong permissions*' = $workflow.Replace("  checks:`n", "  checks:`n    permissions:`n      actions: read`n")
    'wrong permission*' = $workflow.Replace('actions: read', 'actions: write')
    "wrong answer for 'short schedule *" = $workflow.Replace('test "$GITHUB_EVENT_NAME" = pull_request', 'true')
    'a job is missing from the list' = $workflow.Replace("`n  verify:`n", "`n  unlisted:`n    runs-on: ubuntu-24.04`n  verify:`n")
    'a failure is ignored' = $workflow.Replace("    runs-on: windows-2025`n", "    continue-on-error: true`n    runs-on: windows-2025`n")
    'does not always run' = $workflow.Replace("    if: always()`n", '')
    'not exactly one start of go test*' = $workflow.Replace("        run: go test ./internal/agent ./cmd/vernimp-agent -count=1`n", "        run: go version`n")
    'not exactly one start of ./tools/check.ps1 -PackageSuite other' = $workflow.Replace("-PackageSuite other`n", "-PackageSuite other -E2EInMatrix`n")
    'not exactly one start of ./tools/check-console.ps1*' = $workflow.Replace($suites[4], 'go version')
    'wrong console split' = $workflow.Replace('if: matrix.part == 1', 'if: matrix.part == 3')
    'a job or step can be left out' = $workflow.Replace("      - name: Verify the split and test the console`n", "      - name: Verify the split and test the console`n        if: github.actor == 'example'`n")
    'missing history scan' = $workflow.Replace('fetch-depth: 0', 'fetch-depth: 1')
    'missing required check' = $workflow.Replace('node tools/public-demo-screenshots.mjs', 'node --version')
    'wrong condition' = $workflow.Replace("if: needs.classify.outputs.mode == 'full'", "if: always()")
    'wrong result wiring' = $workflow.Replace('needs.classify.result', 'needs.checks.result')
    'wrong result wiring*' = $workflow.Replace('node "$RUNNER_TEMP/ci-changes.mjs"', 'echo mode=short >> "$GITHUB_OUTPUT"')
    'wrong result wirin*' = $workflow.Replace("      - id: changes`n", "      - id: other`n")
    'wrong result wiri*' = $workflow.Replace('github.event.pull_request.base.sha', 'github.event.pull_request.head.sha')
    'wrong result wir*' = $workflow.Replace('REQUIRED: ${{ needs.classify.result }} ${{ needs.pictures.result }}', 'REQUIRED: success skipped # ${{ needs.classify.result }}')
    'unknown syntax' = $workflow.Replace("`n  verify:`n", "`n  unlisted: # more`n    runs-on: ubuntu-24.04`n  verify:`n")
    'a failure is ignored*' = $workflow.Replace("      - name: Test the agent`n", "      - continue-on-error: true`n        name: Test the agent`n")
    'missing required check*' = $workflow.Replace('-eq 22', '-ge 0')
    "wrong answer for 'full pull_request failure *" = $workflow.Replace('test "$REQUIRED" = ''success skipped''', 'true')
    "wrong answer for 'short pull_request success success failure *" = $workflow.Replace('test "$SUITES" = ''skipped skipped skipped skipped skipped skipped''', 'true')
    "wrong answer for 'unknown *" = $workflow.Replace('*) exit 1', '*) true')
}
foreach ($control in $controls.GetEnumerator()) {
    if ($control.Value -ceq $workflow) { throw 'A control changed nothing.' }
    $fault = Get-GateFault $control.Value
    if ($fault -cnotlike $control.Key) { throw "The gate control found '$fault' instead of '$($control.Key)'." }
}

$console = Join-Path $PSScriptRoot 'check-console.ps1'
$all = @(Get-ChildItem "$PSScriptRoot/../web/brand/_review/*.test.mjs" -File -Name)
# Each job runs on its own computer. Plan every part under several cultures.
$culture = [cultureinfo]::CurrentCulture
$plans = @{ 1 = @(); 2 = @() }
try {
    foreach ($name in 'en-US', 'th-TH', 'sv-SE', 'tr-TR') {
        [cultureinfo]::CurrentCulture = $name
        foreach ($part in 1, 2) { $plans[$part] += (& $console -Plan -Part $part -Parts 2) -join '/' }
    }
} finally { [cultureinfo]::CurrentCulture = $culture }
foreach ($part in 1, 2) {
    if ($plans[$part].Count -ne 4 -or @($plans[$part] | Select-Object -Unique).Count -ne 1) {
        throw 'The console split depends on the culture of the computer.'
    }
}
$both = @($plans[1][0] -csplit '/') + @($plans[2][0] -csplit '/')
if (!$plans[1][0] -or !$plans[2][0] -or $both.Count -ne $all.Count -or (Compare-Object -CaseSensitive $all $both)) {
    throw 'Console parts must cover each test file exactly once.'
}
