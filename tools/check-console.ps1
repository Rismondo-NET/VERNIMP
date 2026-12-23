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
foreach ($required in 'console-ux.test.mjs', 'console-ldaps.test.mjs', 'first-delivery.test.mjs', 'reporting.test.mjs') {
    if ($required -notin $files.Name) { throw "Missing console tests in $required" }
}
$paths = $files.FullName
Write-Host "Console discovery elapsed $($discovery.ElapsedMilliseconds) ms"
$previous = $env:VERNIMP_TEST_SERVER
$buildDir = $null
try {
    if ($env:VERNIMP_LOCAL_QA_FAST -ceq '1') {
        # Share only the binary. Each test file still starts its own server.
        $buildDir = [IO.Directory]::CreateTempSubdirectory('vernimp-console-')
        $env:VERNIMP_TEST_SERVER = Join-Path $buildDir.FullName 'vernimp-devserver.exe'
        Invoke-ConsolePhase 'shared devserver build' {
            go -C $root build -o $env:VERNIMP_TEST_SERVER ./cmd/vernimp-devserver
            if ($LASTEXITCODE -ne 0) { throw 'Could not build the console test server.' }
        }
    }
    Invoke-ConsolePhase 'Node' {
        node --test --test-timeout=300000 @paths
        if ($LASTEXITCODE -ne 0) { throw "Console tests failed with exit code $LASTEXITCODE." }
    }
}
finally {
    Invoke-ConsolePhase 'cleanup' {
        $env:VERNIMP_TEST_SERVER = $previous
        if ($buildDir) { $buildDir.Delete($true) }
    }
}
