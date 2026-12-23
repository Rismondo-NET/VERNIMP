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
        $recorded = Open-WorkerJournal $directory
        if ($null -ne $recorded.Import) { throw 'An interrupted import is awaiting recovery. Allow the worker to recover it or use -Force to stop and recover it now.' }
        if ($null -ne $recorded.LdapsInit) { throw ('An unfinished first LDAPS setup is recorded (certificate SHA-256 ' + $recorded.LdapsInit.written + '). Removing the worker removes that record. Let it be settled first, or use -Force and check the NTDS Personal store yourself.') }
        $held = @(Get-WorkerServiceIntents $recorded -Kind service)
        if ($held.Count -gt 0) { throw ('An unfinished certificate change of a service is recorded (' + (Format-WorkerServiceIntent $held[0]) + '). Removing the worker removes that record. Status-Worker.ps1 shows what to check. Then run Clear-WorkerHold.ps1 -ServiceChange, or use -Force and check the service yourself.') }
        $open = @(Get-WorkerServiceIntents $recorded -Kind app)
        if ($open.Count -gt 0) { throw ('An unfinished certificate change of an HTTP.sys application is recorded (' + (Format-WorkerServiceIntent $open[0]) + '). Removing the worker removes that record. Read the binding from VERNIMP again or run Clear-WorkerHold.ps1 -HttpSysApp first, or use -Force and check netsh http show sslcert yourself.') }
    }
    # Stop the task, then hold both locks (a stopped process can take a moment to release them)
    # before the task is unregistered. If a lock never frees, the task stays registered.
    $locks = Enter-WorkerUninstall $directory (New-WorkerClock) { Stop-WorkerTask $directory } { Unregister-WorkerTask $directory } $operationLock
    $lock = $locks.Instance; $operationLock = $locks.Operation
    $journal = Open-WorkerJournal $directory
    if ($null -ne $journal.Import) {
        Repair-WorkerJournal $journal
    }
    if ($null -ne $journal.LdapsInit) {
        Write-Host ('The unfinished first LDAPS setup was not settled. The NTDS Personal store can still hold certificate SHA-256 ' + $journal.LdapsInit.written + ', which this agent added; check it on this domain controller.')
    }
    foreach ($intent in @(Get-WorkerServiceIntents $journal -Kind service)) {
        Write-Host ('An unfinished certificate change of a service was not settled. Check its certificate, and that it runs: ' + (Format-WorkerServiceIntent $intent))
    }
    foreach ($intent in @(Get-WorkerServiceIntents $journal -Kind app)) {
        Write-Host ('An unfinished certificate change of an HTTP.sys application was not settled. Check netsh http show sslcert for ' + (Format-WorkerServiceIntent $intent))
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
    if ($_.Exception.Message -clike 'A worker operation is in flight.*' -or $_.Exception.Message -clike 'The worker is still running.*' -or $_.Exception.Message -clike 'An interrupted import is awaiting recovery.*' -or
        $_.Exception.Message -clike 'An unfinished first LDAPS setup is recorded*' -or
        $_.Exception.Message -clike 'An unfinished certificate change of a* is recorded*') { Write-Host $_.Exception.Message }
    else { Write-Host 'Uninstall did not finish. Inspect the worker task and protected state before retrying.' }
    exit 1
} finally {
    if ($null -ne $operationLock) { $operationLock.Dispose() }
    if ($null -ne $lock) { $lock.Dispose() }
}
