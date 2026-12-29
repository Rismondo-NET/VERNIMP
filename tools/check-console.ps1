# Console tests run against local fixtures and a loopback-only development server.
[CmdletBinding()]
param(
    [ValidateRange(1, 2)] [int] $Part = 1,
    [ValidateRange(1, 2)] [int] $Parts = 1,
    [switch] $Plan
)

$ErrorActionPreference = 'Stop'

# Emit the start separately so an interrupted step identifies its last phase.
function Invoke-ConsolePhase([string] $Name, [scriptblock] $Action) {
    Write-Host "Console $Name started"
    $watch = [Diagnostics.Stopwatch]::StartNew()
    try { & $Action }
    finally { Write-Host "Console $Name elapsed $($watch.ElapsedMilliseconds) ms" }
}

$discovery = [Diagnostics.Stopwatch]::StartNew()
$root = Split-Path -Parent $PSScriptRoot
$review = Join-Path $root 'web/brand/_review'
# Sort by code point. Sort-Object follows the culture of the computer, and two
# jobs with another order would leave out one file and run another one twice.
$files = [IO.FileInfo[]]@(Get-ChildItem -LiteralPath $review -File -Filter '*.test.mjs')
[Array]::Sort([string[]]$files.Name, $files, [StringComparer]::Ordinal)
foreach ($required in 'console-reference.test.mjs', 'console-ux.test.mjs', 'console-ldaps.test.mjs', 'first-delivery.test.mjs', 'reporting.test.mjs') {
    if ($required -notin $files.Name) { throw "Missing console tests in $required" }
}
if ($Part -gt $Parts) { throw "Unexpected console part $Part of $Parts" }
if ($Parts -eq 2) {
    # Seconds per file from run 52430105049, rounded. Weights only affect
    # order. Discovery includes new and short files even without a weight.
    $seconds = @{
        'repair-dialog' = 171
        'registration-certificate' = 133
        'public-demo-first-run' = 115
        'renewal-recovery' = 86
        'console-ldaps' = 55
        'root-trust' = 52
        'dead-ends' = 47
        'adcs' = 39
        'agent-to-certificate' = 39
        'blackouts' = 36
        'frame' = 33
        'console-ux' = 31
        'tenant-registry' = 31
        'tables' = 26
        'server-settings' = 26
        'certificate-change' = 26
        'ssh-inventory' = 25
        'keyboard-hold' = 25
        'replace-device' = 22
        'secure-flow' = 22
        'issuing-ca-addresses' = 21
        'issuing-ca-form' = 20
        'place-window-browser' = 20
        'overview-states' = 19
        'secure-settings' = 19
        'scep-revision' = 19
        'table-views' = 19
        'secure-grants' = 17
        'agent-setup' = 17
        'release-notes-page' = 16
        'grant-duration' = 15
        'signin-window' = 15
        'confirm-again' = 15
        'mcp-tokens' = 14
        'scep-intune-profiles' = 14
        'secret-stores' = 14
        'trust-fold' = 13
        'ca-discard' = 13
        'adcs-crl' = 13
        'search' = 13
        'first-administrator' = 13
        'scep-intune-proposal' = 12
        'device-addresses' = 11
        'scep-device-identity' = 11
        'certificate-delete' = 11
        'kubernetes-target' = 11
        'public-demo' = 10
        'renewal-rename' = 10
        'validation-listener' = 10
        'ca-policy' = 10
        'ca-retire' = 9
        'weekly-mail' = 9
        'alert-to-fix' = 9
        'approval-after-form' = 9
        'dns-provider-picker' = 8
        'systems' = 8
        'sidebar' = 8
        'account-access' = 8
        'customer-reports' = 8
        'est-without-label-browser' = 8
        'scep-intune-names' = 8
        'setup-delivery' = 7
        'edit-revision' = 7
        'reporting' = 7
        'update-poll' = 7
        'replacements' = 6
        'scep-adcs' = 6
        'certificate-names' = 6
        'self-renewing' = 5
        'inventory' = 5
    }
    # Two concurrent files per part. Reserve both slots for the 121 s
    # agent step on part one. Start the longest files first in each part.
    $load = @(242, 0)
    $bins = @([Collections.Generic.List[object]]::new(), [Collections.Generic.List[object]]::new())
    $weight = { $seconds[$_.Name -creplace '\.test\.mjs$'] ?? 1 }
    foreach ($file in ($files | Sort-Object -Stable -Descending $weight)) {
        $i = $load[0] -le $load[1] ? 0 : 1
        $bins[$i].Add($file)
        $load[$i] += $seconds[$file.Name -creplace '\.test\.mjs$'] ?? 1
    }
    if (!$bins[0].Count -or !$bins[1].Count -or
        (Compare-Object -CaseSensitive $files.Name (@($bins[0].Name) + @($bins[1].Name)))) {
        throw 'Incomplete console split'
    }
    $files = $bins[$Part - 1]
}
if ($Plan) { return $files.Name }
$paths = $files.FullName
$reporter = ([Uri](Join-Path $review 'results.mjs')).AbsoluteUri
$report = [IO.Path]::GetTempFileName()
Write-Host "Console discovery elapsed $($discovery.ElapsedMilliseconds) ms"
$previous = $env:VERNIMP_TEST_SERVER, $env:TEMP, $env:TMP
$buildDir = $null
try {
    if ($env:VERNIMP_LOCAL_QA_FAST -cne '0') {
        # Share only the binary. Each test file still starts its own server.
        # What a test that was stopped leaves behind goes with this folder.
        $buildDir = [IO.Directory]::CreateTempSubdirectory('vernimp-console-')
        $env:TEMP = $env:TMP = $buildDir.FullName
        $env:VERNIMP_TEST_SERVER = Join-Path $buildDir.FullName 'vernimp-devserver.exe'
        Invoke-ConsolePhase 'shared devserver build' {
            go -C $root build -trimpath -o $env:VERNIMP_TEST_SERVER ./cmd/vernimp-devserver
            if ($LASTEXITCODE -ne 0) { throw 'Could not build the console test server.' }
        }
    }
    Invoke-ConsolePhase 'Node' {
        # Each file has an Edge and a server. More than two at a time starve on the four cores of the CI machine.
        # A file that leaves something open would otherwise hold the whole job until its limit.
        # A walk through many pages is one test. It takes up to 90 seconds here, and CI can need three times as long.
        node --test --test-concurrency=2 --test-force-exit --test-timeout=600000 `
            --test-reporter=spec --test-reporter-destination=stdout "--test-reporter=$reporter" "--test-reporter-destination=$report" @paths
        $code = $LASTEXITCODE
        $results = [IO.File]::ReadAllText($report) | ConvertFrom-Json -AsHashtable
        # A file that was skipped, or that ended without a test, is no success either.
        $bad = @(foreach ($name in $files.Name) {
            $r = $results[$name]
            if (!$r -or $r.passed + $r.failed -eq 0) { "$name has no result" }
            elseif ($r.failed) { "$name failed $($r.failed) of $($r.passed + $r.failed), first: $($r.first)" }
            elseif ($r.skipped + $r.todo) { "$name has $($r.skipped) skipped and $($r.todo) todo tests" }
        })
        $bad | ForEach-Object { Write-Host "FAILED: $_" }
        if ($code -ne 0 -or $bad) { throw "Console tests failed: $($bad.Count) of $($files.Count) files, exit code $code." }
    }
}
finally {
    Invoke-ConsolePhase 'cleanup' {
        [IO.File]::Delete($report)
        $env:VERNIMP_TEST_SERVER, $env:TEMP, $env:TMP = $previous
        if ($buildDir) {
            $left = @($buildDir.GetDirectories('vernimp-check-*', 'AllDirectories'))
            if ($left) { Write-Host "Browser profiles left behind: $($left.Count)" }
            try { $buildDir.Delete($true) } catch { Write-Host "Left $buildDir`: $($_.Exception.Message)" }
        }
    }
}
