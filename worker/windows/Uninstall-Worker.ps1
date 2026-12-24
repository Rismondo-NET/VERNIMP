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
# Work that only this agent can finish keeps its key and its journal.
function Assert-WorkerSettled([string] $Directory) {
    $open = @(Get-WorkerUnsettled $Directory (Open-WorkerJournal $Directory))
    if ($open.Count) { throw ('An unfinished change is recorded. Removing the worker removes that record. ' + ($open -join ' ') + ' Status-Worker.ps1 shows more. Let the worker finish it, or check it yourself and use -Force. Clear-WorkerHold.ps1 closes only a held change of IIS, with -HttpSysApp a change of an HTTP.sys application, with -LdapsSetup the first LDAPS setup, and with -ServiceChange a change of SQL Server, a report server, the IIS Management Service, AD FS or Web Application Proxy.') }
}
$lock = $null; $operationLock = $null
try {
    $directory = Get-WorkerDirectory
    Assert-WorkerStateTree $directory
    Initialize-WorkerTls # the identity file and the journal are read by the C# decoder
    if (!$Force) {
        try { $operationLock = Open-WorkerOperationLock $directory }
        catch { throw 'A worker operation is in flight. Stopping it can interrupt a delivery. Wait and retry; use -Force only when you accept that risk.' }
    }
    $state = Read-WorkerIdentityState $directory
    if (!$Force) { Assert-WorkerSettled $directory }
    # Stop the task, then hold both locks (a stopped process can take a moment to release them)
    # before the task is unregistered. If a lock never frees, the task stays registered.
    # What the agent recorded until it stopped counts too, so it is looked at again under both locks.
    # So does which agent it is: setup can have set the first one aside in the meantime, and connected a new one.
    $same = { if ((Read-WorkerIdentityState $directory).public_key -cne $state.public_key) { throw 'Another agent has taken the place of this one. Nothing was removed.' } }
    $locks = Enter-WorkerUninstall $directory (New-WorkerClock) { . $same; Stop-WorkerTask $directory } {
        . $same
        if (!$Force) { Assert-WorkerSettled $directory }
        Unregister-WorkerTask $directory
    } $operationLock
    $lock = $locks.Instance; $operationLock = $locks.Operation
    $journal = Open-WorkerJournal $directory
    if ($null -ne $journal.Import) {
        Repair-WorkerJournal $journal
    }
    foreach ($line in @(Get-WorkerUnsettled $directory (Open-WorkerJournal $directory))) { Write-Host ('Not settled. ' + $line) }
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
    if ($_.Exception.Message -clike 'A worker operation is in flight.*' -or $_.Exception.Message -clike 'The worker is still running.*' -or $_.Exception.Message -clike 'An unfinished change is recorded.*' -or $_.Exception.Message -clike 'Another agent *') { Write-Host $_.Exception.Message }
    else { Write-Host 'Uninstall did not finish. Inspect the worker task and protected state before retrying.' }
    exit 1
} finally {
    if ($null -ne $operationLock) { $operationLock.Dispose() }
    if ($null -ne $lock) { $lock.Dispose() }
}
