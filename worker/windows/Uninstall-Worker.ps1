#Requires -Version 5.1
[CmdletBinding()]
param([switch] $Force)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
. "$PSScriptRoot/Windows.ps1"
. "$PSScriptRoot/Clock.ps1"
. "$PSScriptRoot/Wire.ps1"
. "$PSScriptRoot/State.ps1"
try { Assert-WorkerRuntime; Assert-WorkerAdmin } catch { Write-Host $_.Exception.Message; exit 1 }
$lock = $null; $operationLock = $null
try {
    $directory = Get-WorkerDirectory
    Assert-WorkerStateTree $directory
    Initialize-WorkerTls # the identity file and the journal are read by the C# decoder
    $state = Read-WorkerIdentityState $directory
    if (!$Force) {
        try { $operationLock = Open-WorkerOperationLock $directory }
        catch { throw 'A worker operation is in flight. Stopping it can interrupt a delivery. Wait and retry; use -Force only when you accept that risk.' }
        if ($null -ne (Open-WorkerJournal $directory).Import) { throw 'An interrupted import is awaiting recovery. Allow the worker to recover it or use -Force to stop and recover it now.' }
    }
    # Stop the task, then hold both locks (a stopped process can take a moment to release them)
    # before the task is unregistered. If a lock never frees, the task stays registered.
    $locks = Enter-WorkerUninstall $directory (New-WorkerClock) { Stop-WorkerTask $directory } { Unregister-WorkerTask $directory } $operationLock
    $lock = $locks.Instance; $operationLock = $locks.Operation
    $journal = Open-WorkerJournal $directory
    if ($null -ne $journal.Import) {
        Repair-WorkerJournal $journal
    }
    Remove-WorkerIdentity $state.key
    # Leave identity and locks until last; partial failure can be inspected.
    foreach ($entry in Get-ChildItem -LiteralPath $directory -Force) {
        if ($entry.Name -notin @('identity.json','instance.lock','operation.lock')) { [IO.File]::Delete($entry.FullName) }
    }
    $operationLock.Dispose(); $operationLock = $null
    [IO.File]::Delete((Join-Path $directory 'operation.lock'))
    [IO.File]::Delete((Join-Path $directory 'identity.json'))
    $lock.Dispose(); $lock = $null
    [IO.File]::Delete((Join-Path $directory 'instance.lock'))
    [IO.Directory]::Delete($directory)
    Write-Host 'Worker removed. Delivered certificates and bindings were not changed. Revoke the host separately in VERNIMP.'
} catch {
    if ($_.Exception.Message -clike 'A worker operation is in flight.*' -or $_.Exception.Message -clike 'The worker is still running.*' -or $_.Exception.Message -clike 'An interrupted import is awaiting recovery.*') { Write-Host $_.Exception.Message }
    else { Write-Host 'Uninstall did not finish. Inspect the worker task and protected state before retrying.' }
    exit 1
} finally {
    if ($null -ne $operationLock) { $operationLock.Dispose() }
    if ($null -ne $lock) { $lock.Dispose() }
}
