#Requires -Version 5.1
[CmdletBinding()]
param([switch] $Force)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
. "$PSScriptRoot/Windows.ps1"
. "$PSScriptRoot/Clock.ps1"
. "$PSScriptRoot/Wire.ps1"
. "$PSScriptRoot/State.ps1"
# After a rollback the files of an older agent are beside this script, so it builds the command itself.
$status = 'powershell -ExecutionPolicy Bypass -File "' + (Join-Path $PSScriptRoot 'Status-Worker.ps1') + '"'
$clear = 'powershell -ExecutionPolicy Bypass -File "' + (Join-Path $PSScriptRoot 'Clear-WorkerHold.ps1') + '"'
try { Assert-WorkerRuntime; Assert-WorkerAdmin } catch { Write-Host $_.Exception.Message; exit 1 }
# Work that only this agent can finish keeps its key and its journal.
function Assert-WorkerSettled([string] $Directory) {
    try { $journal = Open-WorkerJournal $Directory }
    catch { throw 'The records of the agent can''t be read, so a change can be unfinished. Nothing was removed. Check the services of this computer, then use -Force.' }
    $open = @(Get-WorkerUnsettled $Directory $journal)
    if ($open.Count) { throw ('An unfinished change is recorded. Removing the worker removes that record. ' + ($open -join ' ') + ' To see more, run ' + $status + ' in an elevated console. Let the worker finish it, or check it yourself and use -Force. ' + $clear + ' closes only a held change of IIS, with -HttpSysApp a change of an HTTP.sys application, with -LdapsSetup the first LDAPS setup, and with -ServiceChange a change of SQL Server, a report server, the IIS Management Service, AD FS, Web Application Proxy or Network Policy Server.') }
}
$lock = $null; $operationLock = $null
try {
    $directory = Get-WorkerDirectory
    if ($null -ne (Get-WorkerLocalService 'VERNIMPAgent')) { throw 'The agent runs as a Windows service. Nothing was removed. Uninstall VERNIMP Agent in Windows first. To delete its identity and records too, run this script again afterwards from Agent and scripts (.zip), which the console offers under Agents.' }
    # The shared secrets of a cut-off delivery do not wait for an identity or a journal that can be read, or for the folder.
    $clean = { try { Remove-WorkerNpsFiles } catch { Write-Host ('Look into the folders VERNIMP-Worker-NPS-... in ' + [IO.Path]::Combine([Environment]::SystemDirectory, 'config\systemprofile') + ' and delete them. They can hold the shared secrets of Network Policy Server.') } }
    # Connect again in the setup leaves the former agent beside the folder. This script never removes it.
    $parent = Split-Path -Parent $directory
    $asides = @(if ([IO.Directory]::Exists($parent)) { [IO.Directory]::GetDirectories($parent, (Split-Path -Leaf $directory) + '.before-*') })
    $aside = if ($asides.Count) { ' The setup set a former agent aside in ' + ($asides -join ', ') + '. It stays, with the key of that agent. Delete it when nothing in it is needed.' } else { '' }
    if (![IO.Directory]::Exists($directory)) {
        $task = try { Get-OwnedWorkerTask $directory } catch { 'not ours' }
        if ($null -ne $task) { throw ('The folder ' + $directory + ' is not there, but the task VERNIMP Worker is still registered. Nothing was removed. Check the task in Task Scheduler and delete it if no agent of this computer uses it.') }
        & $clean
        Write-Host ('The agent was already removed: ' + $directory + ' is not there.' + $aside); exit 0
    }
    Assert-WorkerStateTree $directory
    # A removal that was cut off at its very end leaves only its lock files, or the empty folder. Without a task
    # of the agent, this run finishes it, unless a program still holds a lock.
    $left = @(Get-ChildItem -LiteralPath $directory -Force | ForEach-Object Name)
    $task = try { Get-OwnedWorkerTask $directory } catch { 'not ours' }
    if ($null -eq $task -and !($left | Where-Object { $_ -cnotin @('instance.lock', 'operation.lock') })) {
        $free = [Collections.Generic.List[IDisposable]]::new()
        try {
            foreach ($name in $left) {
                $path = Join-Path $directory $name
                try { $free.Add([IO.File]::Open($path, 'Open', 'ReadWrite', 'None')) }
                catch { throw ('A program holds ' + $path + ', so the agent can still be running. Nothing was removed. Restart the computer, then run this again.') }
            }
        } finally { foreach ($held in $free) { $held.Dispose() } }
        foreach ($name in $left) { [IO.File]::Delete((Join-Path $directory $name)) }
        [IO.Directory]::Delete($directory)
        & $clean
        Write-Host ('The agent was already removed. ' + $(if ($left.Count) { 'Its lock files were left in ' + $directory + '.' } else { 'Its empty folder ' + $directory + ' was left.' }) + ' Nothing of it is left now.' + $aside)
        exit 0
    }
    Initialize-WorkerTls # the identity file and the journal are read by the C# decoder
    if (!$Force) {
        try { $operationLock = Open-WorkerOperationLock $directory }
        catch { throw 'A worker operation is in flight. Stopping it can interrupt a delivery. Wait and retry; use -Force only when you accept that risk.' }
    }
    & $clean
    try { $state = Read-WorkerIdentityState $directory }
    catch { throw ('The identity of the agent in ' + $directory + ' is missing or can''t be read. Nothing was removed, and its records stay, because without it the key of the agent can''t be found. Restore identity.json from a backup, then run this again.') }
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
    & $clean # -Force can have cut off a delivery only now.
    # Only -Force gets here with records that can't be read. Then the person is told to check the services.
    $read = { try { Open-WorkerJournal $directory } catch { if (!$Force) { throw } } }
    $journal = & $read
    if ($null -ne $journal -and $null -ne $journal.Import) {
        try { Repair-WorkerJournal $journal }
        catch { throw ('An unfinished certificate import can''t be undone: SHA-256 ' + $journal.Import.fingerprint + ' The key and the records of the agent are still there. Check that nothing protects or uses the files in ' + $directory + ', then run this again.') }
        $journal = & $read
    }
    foreach ($line in @(Get-WorkerUnsettled $directory $journal)) { Write-Host ('Not settled. ' + $line) }
    # The key goes after the records and before the file that names it: whatever stops this, it can be run again.
    foreach ($entry in Get-ChildItem -LiteralPath $directory -Force) {
        if ($entry.Name -in @('identity.json','instance.lock','operation.lock')) { continue }
        try { [IO.File]::Delete($entry.FullName) }
        catch { throw ('This file can''t be deleted: ' + $entry.FullName + ' The key of the agent is still there. Check who uses or protects the file, then run this again.') }
    }
    Remove-WorkerIdentity $state.key
    $operationLock.Dispose(); $operationLock = $null
    [IO.File]::Delete((Join-Path $directory 'operation.lock'))
    [IO.File]::Delete((Join-Path $directory 'identity.json'))
    $lock.Dispose(); $lock = $null
    [IO.File]::Delete((Join-Path $directory 'instance.lock'))
    [IO.Directory]::Delete($directory)
    Write-Host ('Worker removed. Delivered certificates and bindings were not changed. Revoke the host separately in VERNIMP.' + $aside)
} catch {
    if ($_.Exception.Message -clike 'A worker operation is in flight.*' -or $_.Exception.Message -clike 'The worker is still running.*' -or $_.Exception.Message -clike 'An unfinished change is recorded.*' -or $_.Exception.Message -clike 'The agent runs as a Windows service.*' -or $_.Exception.Message -clike 'Another agent *' -or $_.Exception.Message -clike 'This file can''t be deleted: *' -or $_.Exception.Message -clike 'An unfinished certificate import can''t be undone: *' -or $_.Exception.Message -clike 'The records of the agent can''t be read, *' -or $_.Exception.Message -clike 'A program holds *' -or $_.Exception.Message -clike 'The identity of the agent in *' -or $_.Exception.Message -clike 'The folder * is not there, but the task *') { Write-Host $_.Exception.Message }
    else { Write-Host 'Uninstall did not finish. Inspect the worker task and protected state before retrying.' }
    exit 1
} finally {
    if ($null -ne $operationLock) { $operationLock.Dispose() }
    if ($null -ne $lock) { $lock.Dispose() }
}
