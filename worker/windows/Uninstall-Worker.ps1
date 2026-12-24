#Requires -Version 5.1
[CmdletBinding()]
# -PublicKey is for the setup: it removes only the agent with this key, also with -Force, and its installed service first.
param([string] $PublicKey, [switch] $Force)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
. "$PSScriptRoot/Windows.ps1"
. "$PSScriptRoot/Clock.ps1"
. "$PSScriptRoot/Wire.ps1"
. "$PSScriptRoot/State.ps1"
try { Assert-WorkerRuntime; Assert-WorkerAdmin } catch { Write-Host $_.Exception.Message; exit 1 }
# Work that only this agent can finish keeps its key and its journal. $removed says what is already gone.
function Assert-WorkerSettled($recorded, [string] $removed) {
    if ($null -ne $recorded.Import) { throw ('An interrupted import is awaiting recovery. Allow the worker to recover it or use -Force to stop and recover it now.' + $removed) }
    if ($null -ne $recorded.LdapsInit) { throw ('An unfinished first LDAPS setup is recorded (certificate SHA-256 ' + $recorded.LdapsInit.written + '). Removing the worker removes that record. Let it be settled first, or use -Force and check the NTDS Personal store yourself.' + $removed) }
    $held = @(Get-WorkerServiceIntents $recorded -Kind service)
    if ($held.Count -gt 0) { throw ('An unfinished certificate change of a service is recorded (' + (Format-WorkerServiceIntent $held[0]) + '). Removing the worker removes that record. Status-Worker.ps1 shows what to check. Then run Clear-WorkerHold.ps1 -ServiceChange, or use -Force and check the service yourself.' + $removed) }
    $open = @(Get-WorkerServiceIntents $recorded -Kind app)
    if ($open.Count -gt 0) { throw ('An unfinished certificate change of an HTTP.sys application is recorded (' + (Format-WorkerServiceIntent $open[0]) + '). Removing the worker removes that record. Read the binding from VERNIMP again or run Clear-WorkerHold.ps1 -HttpSysApp first, or use -Force and check netsh http show sslcert yourself.' + $removed) }
}
$lock = $null; $operationLock = $null
try {
    $directory = Get-WorkerDirectory
    $service = $PublicKey -and (Get-WorkerLocalService 'VERNIMPAgent')
    Assert-WorkerStateTree $directory -ServiceInstalled:$service -AllowHistoryRename:$service
    Initialize-WorkerTls # the identity file and the journal are read by the C# decoder
    if (!$Force -or $PublicKey) {
        try { $operationLock = Open-WorkerOperationLock $directory }
        catch { throw 'A worker operation is in flight. Stopping it can interrupt a delivery. Wait and retry; use -Force only when you accept that risk.' }
    }
    $state = Read-WorkerIdentityState $directory
    if ($PublicKey -and $state.public_key -cne $PublicKey) { throw 'The agent on this computer is another one now. Nothing was removed.' }
    if (!$Force) {
        Assert-WorkerSettled (Open-WorkerJournal $directory)
    }
    if ($service) {
        # The operation lock stays held: the agent stops without beginning anything new.
        $start = [Diagnostics.ProcessStartInfo]::new([IO.Path]::Combine((Get-WorkerSystemFolder ProgramFiles), 'VERNIMP Agent', 'vernimp-agent.exe'), 'uninstall')
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardError = $true
        $process = [Diagnostics.Process]::Start($start)
        try {
            $said = $process.StandardError.ReadToEnd().Trim()
            $process.WaitForExit()
            if ($said) { Write-Host $said }
            if ($process.ExitCode -ne 0) { throw 'The agent service could not be removed. The key and the data of the agent were kept.' }
        } finally { $process.Dispose() }
        Assert-WorkerStateTree $directory
    }
    # Stop the task, then hold both locks (a stopped process can take a moment to release them)
    # before the task is unregistered. If a lock never frees, the task stays registered.
    # What the agent recorded until it stopped counts too, so it is looked at again under both locks.
    $locks = Enter-WorkerUninstall $directory (New-WorkerClock) { Stop-WorkerTask $directory } {
        if (!$Force) { Assert-WorkerSettled (Open-WorkerJournal $directory) $(if ($service) { ' The agent service is already removed. The key and the journal of the agent were kept. To let it finish, install it again with the setup of its own server.' }) }
        Unregister-WorkerTask $directory
    } $operationLock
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
        $_.Exception.Message -clike 'An unfinished first LDAPS setup is recorded*' -or $_.Exception.Message -clike 'The agent service could not be removed.*' -or $_.Exception.Message -clike 'The agent on this computer is another one now.*' -or
        $_.Exception.Message -clike 'An unfinished certificate change of a* is recorded*') { Write-Host $_.Exception.Message }
    else { Write-Host 'Uninstall did not finish. Inspect the worker task and protected state before retrying.' }
    exit 1
} finally {
    if ($null -ne $operationLock) { $operationLock.Dispose() }
    if ($null -ne $lock) { $lock.Dispose() }
}
