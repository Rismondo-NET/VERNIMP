#Requires -Version 7.0
<#
.SYNOPSIS
  Runs the cross-version server upgrade and rollback rehearsal on its own.
.DESCRIPTION
  internal/installer/upgrade_rehearsal_test.go carries one installation through
  signed releases in every manifest shape (original, v0.1.17, schema 1, schema 1
  with inert metadata) with the real updater state machine and installer update
  host, and proves good updates, rollback with data restore, abort, crash
  resume, operator recovery and refusals. It touches no service, network
  beyond loopback, real host path or secret. tools/check.ps1 runs it too, as
  part of the installer package; this script runs only the rehearsal, repeated
  and shuffled, with the race detector on Linux.
#>
param(
    [ValidateRange(1, 100)]
    [int] $Count = 3
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$bundled = Join-Path $root '.tools/go/bin'
if ($IsWindows -and (Test-Path (Join-Path $bundled 'go.exe'))) {
    $env:PATH = $bundled + [System.IO.Path]::PathSeparator + $env:PATH
}

$goArgs = @('test', './internal/installer/', '-run', '^TestRehearsal', '-count', "$Count", '-shuffle', 'on', '-timeout', '10m', '-v')
if ($IsLinux) {
    $env:CGO_ENABLED = '1'
    $goArgs += '-race'
}
go @goArgs
exit $LASTEXITCODE
