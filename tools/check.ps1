#Requires -Version 7.0
<#
.SYNOPSIS
  The one check entry point, used locally and in CI.
.DESCRIPTION
  Formatting, module tidiness, build, vet, the repository rules (one clock, no
  skipped tests, architecture), then the Go suite with its duration. Locally,
  this runs all end-to-end shards (use -E2EParallel to run them concurrently).
  CI uses -E2EInMatrix because its separate matrix runs all shards. The race
  detector needs cgo and runs on Linux (CI, or this script under WSL).
#>
[CmdletBinding(DefaultParameterSetName = 'Local')]
param(
    [Parameter(ParameterSetName = 'Local')]
    [ValidateRange(1, 256)]
    [int] $E2EShardCount,
    [Parameter(ParameterSetName = 'Local')]
    [switch] $E2EParallel,
    [Parameter(Mandatory, ParameterSetName = 'Matrix')]
    [switch] $E2EInMatrix
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$bundled = Join-Path $root '.tools/go/bin'
if ($IsWindows -and (Test-Path (Join-Path $bundled 'go.exe'))) {
    $env:PATH = $bundled + [System.IO.Path]::PathSeparator + $env:PATH
}

$total = [System.Diagnostics.Stopwatch]::StartNew()

function Invoke-Step {
    param([string] $Name, [scriptblock] $Command)
    Write-Host "== $Name"
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    & $Command
    if ($LASTEXITCODE -ne 0) {
        Write-Host "FAILED: $Name (exit $LASTEXITCODE)"
        exit 1
    }
    Write-Host ('   ok in {0:n1} s' -f $watch.Elapsed.TotalSeconds)
}

Invoke-Step 'go version' { go version }

Invoke-Step 'format' {
    $unformatted = @(gofmt -l cmd internal worker tools/winres)
    if ($LASTEXITCODE -eq 0 -and $unformatted.Count -gt 0) {
        $unformatted | ForEach-Object { Write-Host "not gofmt-formatted: $_" }
        $global:LASTEXITCODE = 1
    }
}

Invoke-Step 'modules are tidy' { go mod tidy -diff }
Invoke-Step 'build' { go build ./... }
Invoke-Step 'vet' { go vet ./... }
Invoke-Step 'repository rules (clock, no-skip, architecture)' { go test ./internal/archtest/ -count=1 }
Invoke-Step 'release packager bridge argument' {
    & (Join-Path $PSScriptRoot 'test-package-bridge.ps1')
    $global:LASTEXITCODE = 0
}
Invoke-Step 'e2e worker coverage and failure propagation' {
    & (Join-Path $PSScriptRoot 'test-e2e-shards.ps1')
    $global:LASTEXITCODE = 0
}

$goFlags = @()
$suiteFlags = @()
if ($IsLinux) {
    $env:CGO_ENABLED = '1'
    $goFlags += '-race'
    # Under the race detector, long sequential packages share the CPUs with every
    # other test binary, and the 10-minute limit is per package. Run at most six
    # package binaries at once. Tests inside a package keep their own parallelism.
    # A smaller machine or a lower -p in GOFLAGS keeps its lower limit.
    $packageLimit = [Math]::Min(6, [Environment]::ProcessorCount)
    if ("$env:GOFLAGS" -match '(?:^|\s)-p=(\d+)(?:\s|$)') {
        $packageLimit = [Math]::Min($packageLimit, [int]$Matches[1])
    }
    $packageLimit = [Math]::Max(1, $packageLimit)
    $suiteFlags += "-p=$packageLimit"
    $suite = "Go packages outside e2e (race detector enabled, $packageLimit packages at a time)"
}
else {
    $suite = 'Go packages outside e2e (race detector runs on Linux: CI or WSL)'
}
$packages = @(go list @goFlags ./...)
if ($LASTEXITCODE -ne 0) { throw "Could not list Go packages (exit $LASTEXITCODE)." }
if (@($packages -clike '*/internal/e2e').Count -ne 1) {
    throw 'Expected exactly one internal/e2e package.'
}
if ($IsLinux -and $env:VERNIMP_LOCAL_QA_FAST -ceq '1') {
    # Six package processes share one host. Bound concurrent fixtures per
    # process without changing the Go scheduler or the package time limit.
    $goFlags += '-parallel=3'
}
$testArgs = @('test', '-count=1', '-timeout', '10m') + $goFlags + $suiteFlags + ($packages -cnotlike '*/internal/e2e')
$suiteWatch = [System.Diagnostics.Stopwatch]::StartNew()
Invoke-Step $suite { go @testArgs }
if (!$E2EInMatrix) {
    $shardArgs = @{ Parallel = $E2EParallel }
    if ($PSBoundParameters.ContainsKey('E2EShardCount')) {
        $shardArgs.ShardCount = $E2EShardCount
    }
    Invoke-Step 'e2e shards' { & (Join-Path $PSScriptRoot 'e2e-shards.ps1') @shardArgs }
}
$suiteSeconds = $suiteWatch.Elapsed.TotalSeconds

if ($IsWindows) {
    Invoke-Step 'console (Node and local Edge)' {
        & (Join-Path $PSScriptRoot 'check-console.ps1')
    }
}

$workerTests = @()
if (Test-Path 'worker') {
    $workerTests = @(Get-ChildItem 'worker' -Recurse -Filter '*.Tests.ps1')
}
if ($IsWindows -and $workerTests.Count -gt 0) {
    Invoke-Step 'worker suite (Windows PowerShell 5.1 and PowerShell 7)' {
        & (Join-Path $root 'worker/windows/Test-Worker.ps1')
    }
}
else {
    Write-Host ('== worker suite: {0} test file(s); not run here' -f $workerTests.Count)
}

Write-Host ('Test suite: {0:n1} s. Total: {1:n1} s.' -f $suiteSeconds, $total.Elapsed.TotalSeconds)
