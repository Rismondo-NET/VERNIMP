# Console tests run against local fixtures and a loopback-only development server.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$review = Join-Path $root 'web/brand/_review'
$files = @(Get-ChildItem -LiteralPath $review -File -Filter '*.test.mjs' | Sort-Object Name)
foreach ($required in 'console-ux.test.mjs', 'first-delivery.test.mjs', 'reporting.test.mjs') {
    if ($required -notin $files.Name) { throw "Missing console tests in $required" }
}
$paths = $files.FullName
node --test --test-timeout=180000 @paths
if ($LASTEXITCODE -ne 0) { throw "Console tests failed with exit code $LASTEXITCODE." }
