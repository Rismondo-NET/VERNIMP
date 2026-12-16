# Console tests run against local fixtures and a loopback-only development server.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$review = Join-Path $root 'web/brand/_review'
$files = @(Get-ChildItem -LiteralPath $review -File -Filter '*.test.mjs' | Sort-Object Name)
foreach ($required in 'console-ux.test.mjs', 'console-ldaps.test.mjs', 'first-delivery.test.mjs', 'reporting.test.mjs') {
    if ($required -notin $files.Name) { throw "Missing console tests in $required" }
}
$paths = $files.FullName
$previous = $env:VERNIMP_TEST_SERVER
$buildDir = $null
try {
    if ($env:VERNIMP_LOCAL_QA_FAST -ceq '1') {
        # Share only the binary. Each test file still starts its own server.
        $buildDir = [IO.Directory]::CreateTempSubdirectory('vernimp-console-')
        $env:VERNIMP_TEST_SERVER = Join-Path $buildDir.FullName 'vernimp-devserver.exe'
        go -C $root build -o $env:VERNIMP_TEST_SERVER ./cmd/vernimp-devserver
        if ($LASTEXITCODE -ne 0) { throw 'Could not build the console test server.' }
    }
    node --test --test-timeout=180000 @paths
    if ($LASTEXITCODE -ne 0) { throw "Console tests failed with exit code $LASTEXITCODE." }
}
finally {
    $env:VERNIMP_TEST_SERVER = $previous
    if ($buildDir) { $buildDir.Delete($true) }
}
