# Console tests run against local fixtures and a loopback-only development server.
[CmdletBinding()]
param()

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
$files = @(Get-ChildItem -LiteralPath $review -File -Filter '*.test.mjs' | Sort-Object Name)
foreach ($required in 'console-reference.test.mjs', 'console-ux.test.mjs', 'console-ldaps.test.mjs', 'first-delivery.test.mjs', 'reporting.test.mjs') {
    if ($required -notin $files.Name) { throw "Missing console tests in $required" }
}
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
