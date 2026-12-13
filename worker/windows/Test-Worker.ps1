#Requires -Version 5.1
# Tests must never write to Root, CA, AuthRoot, TrustedPublisher or TrustedPeople
# under CurrentUser or LocalMachine, and must never trigger a Windows dialog.
# All persistent certificate tests create and delete their own per-run unique
# CurrentUser stores. Never run the install, start or uninstall scripts here.
[CmdletBinding()]
param([switch] $InChild)
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'The worker suite requires Windows.' }
if (!$InChild) {
    $repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
    $moduleDirs = @((Join-Path $repo '.tools/psmodules'))
    foreach ($dir in $moduleDirs) {
        if (Test-Path -LiteralPath $dir) { $env:PSModulePath = $dir + [IO.Path]::PathSeparator + $env:PSModulePath }
    }
    $suiteExit = 0
    foreach ($shell in @('powershell.exe','pwsh.exe')) {
        Write-Host "== Worker tests ($shell)"
        & $shell -NoLogo -NoProfile -NonInteractive -File $PSCommandPath -InChild
        if ($LASTEXITCODE -ne 0) { $suiteExit = 1 }
    }
    $global:LASTEXITCODE = $suiteExit
    if ($suiteExit -ne 0) { exit $suiteExit }
    return
}
Import-Module Pester -RequiredVersion 5.9.1 -ErrorAction Stop
$config = New-PesterConfiguration
$config.Run.Path = Join-Path $PSScriptRoot 'tests'
$config.Run.PassThru = $true
$config.Output.Verbosity = 'Detailed'
function Get-WorkerTestTrustSnapshot {
    foreach ($scope in @('CurrentUser','LocalMachine')) {
        foreach ($name in @('Root','CA','AuthRoot','TrustedPublisher','TrustedPeople')) {
            $path = "Cert:\$scope\$name"
            $thumbprints = @(if (Test-Path -LiteralPath $path) { Get-ChildItem -LiteralPath $path | ForEach-Object Thumbprint | Sort-Object })
            $scope + '/' + $name + ':' + $thumbprints.Count + ':' + ($thumbprints -join ',')
        }
    }
}
$trustBefore = @(Get-WorkerTestTrustSnapshot)
try { $result = Invoke-Pester -Configuration $config }
finally {
    if (@(Compare-Object $trustBefore @(Get-WorkerTestTrustSnapshot)).Count -ne 0) { throw 'Windows trust-store snapshot changed during the worker suite.' }
}
exit ([int]($result.Result -ne 'Passed' -or $result.TotalCount -eq 0 -or $result.SkippedCount -ne 0 -or $result.NotRunCount -ne 0))
