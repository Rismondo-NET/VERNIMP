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
$lock = $null; $operationLock = $null; $guard = $null; $install = $null; $state = $null
try {
    $directory = Get-WorkerDirectory
    $destination = $directory + '.removing'
    if ($null -ne (Get-WorkerLocalService 'VERNIMPAgent')) { throw 'The agent runs as a Windows service. Nothing was removed. Uninstall VERNIMP Agent in Windows first. To delete its identity and records too, run this script again afterwards from Agent and scripts (.zip), which the console offers under Agents.' }
    $guard = Open-WorkerRemovalGuard
    Assert-WorkerAncestors $directory
    # The shared secrets of a cut-off delivery do not wait for an identity or a journal that can be read, or for the folder.
    $clean = { try { Remove-WorkerNpsFiles } catch { Write-Host ('Look into the folders VERNIMP-Worker-NPS-... in ' + [IO.Path]::Combine([Environment]::SystemDirectory, 'config\systemprofile') + ' and delete them. They can hold the shared secrets of Network Policy Server.') } }
    # Connect again in the setup leaves the former agent beside the folder. This script never removes it.
    $parent = Split-Path -Parent $directory
    $asides = @(if ([IO.Directory]::Exists($parent)) { [IO.Directory]::GetDirectories($parent, (Split-Path -Leaf $directory) + '.before-*') })
    $cleared = $false
    if ([IO.Directory]::Exists($destination)) {
        if (Test-Path -LiteralPath $directory) {
            throw "Another agent folder exists at $directory. Keep it in place. Move $destination to a protected backup as described in the agent guide before retrying."
        }
        if (Get-OwnedWorkerTask $directory) { throw "Another agent task exists. Check VERNIMP Worker in Task Scheduler before finishing removal in $destination." }
        $cleared = Remove-WorkerRemovalRemnant $destination
        if (!$cleared) { $directory = $destination }
    }
    $aside = if ($asides.Count) { ' The setup set a former agent aside in ' + ($asides -join ', ') + '. It stays, with the key of that agent. Delete it when nothing in it is needed.' } else { '' }
    if (![IO.Directory]::Exists($directory)) {
        $task = Get-OwnedWorkerTask $directory
        if ($null -ne $task) { throw ('The folder ' + $directory + ' is not there, but the task VERNIMP Worker is still registered. Nothing was removed. Check the task in Task Scheduler and delete it if no agent of this computer uses it.') }
        & $clean
        if ($cleared) { Write-Host (Get-WorkerRemovalNotice -Uncertain) }
        Write-Host ('The agent was already removed: ' + $directory + ' is not there.' + $aside); exit 0
    }
    # A task still registered for this folder might use its locks.
    $task = Get-OwnedWorkerTask $directory
    if ($null -ne $task) { Assert-WorkerStateTree $directory -Removal }
    elseif (Remove-WorkerRemovalRemnant $directory) {
        & $clean
        Write-Host ("The agent was already removed. Setup cleared its folder $directory. Nothing of it is left now." + $aside)
        exit 0
    }
    if ([IO.File]::Exists((Join-Path $directory 'removal.json'))) {
        if ($directory -cne $destination) { throw 'removal_changed' }
        Initialize-WorkerTls
        $notice = Complete-WorkerRemoval $directory $destination
        Write-Host ("Worker removed. Delivered certificates and bindings were not changed. Revoke the host separately in VERNIMP. $notice" + $aside)
        exit 0
    }
    Initialize-WorkerTls # the identity file and the journal are read by the C# decoder
    Assert-WorkerRemovalFiles $directory -Detached:($directory -ceq $destination)
    if ($directory -ceq $destination -and ![IO.File]::Exists((Join-Path $directory 'identity.json'))) {
        throw "Move the remaining files in $directory to a protected backup. No identity or removal decision remains. Run setup again."
    }
    # -Force accepts unfinished records, never another installer or a live delivery.
    try { $operationLock = Open-WorkerOperationLock $directory }
    catch { throw "A worker operation may be in flight. Check $directory\operation.lock permissions and the running task or delivery before trying again." }
    try {
        $file = Get-WorkerRemovalIdentityFile $directory
        $state = Read-WorkerIdentityState $directory $file
    }
    catch { throw ('The identity of the agent in ' + $directory + ' is missing or can''t be read. Nothing was removed, and its records stay, because without it the key of the agent can''t be found. Restore identity.json from a backup, then run this again.') }
    $digest = Get-WorkerRemovalDigest $directory
    $key = if ($state.public_key.Length -ge 16 -and @($asides | Where-Object { $_.EndsWith('.before-' + $state.public_key.Substring(0,16), [StringComparison]::OrdinalIgnoreCase) }).Count) {
        $null # A former agent may still need this key.
    } else { Open-WorkerRemovalKey $state.key $state.public_key }
    $checked = @{ File = $file; Digest = $digest; Present = $null -ne $key }
    if ($key) { $key.Dispose() }
    try { $install = [IO.File]::Open((Join-Path $directory 'agent-install.lock'), 'OpenOrCreate', 'ReadWrite', 'None') }
    catch { throw 'Another agent installation or update is running. Nothing was removed. Try again when it finishes.' }
    if (Get-WorkerLocalService 'VERNIMPAgent') { throw 'Another agent installation started. Nothing was removed.' }
    Assert-WorkerRemovalFiles $directory -Locked
    if ($Force) {
        try { $null = Open-WorkerJournal $directory }
        catch { Write-Host "The agent records in $directory can't be read. Check journal.jsonl and the other .jsonl files. With -Force, removal continues." }
    } else { Assert-WorkerSettled $directory }
    # Stop the task, then hold both locks (a stopped process can take a moment to release them)
    # before the task is unregistered. If a lock never frees, the task stays registered.
    # What the agent recorded until it stopped counts too, so it is looked at again under both locks.
    # So does which agent it is: setup can have set the first one aside in the meantime, and connected a new one.
    $same = {
        $current = Read-WorkerIdentityState $directory $file
        try {
            if ($current.public_key -cne $state.public_key -or $current.key -cne $state.key -or (Get-WorkerRemovalDigest $directory) -cne $digest) { throw 'Another agent has taken the place of this one. Nothing was removed.' }
        } finally { if ($current['receipt']) { $current.receipt.Dispose() } }
    }
    $locks = Enter-WorkerUninstall $directory (New-WorkerClock) { . $same; Assert-WorkerRemovalInstance $directory; Stop-WorkerTask $directory } {
        . $same
        if (!$Force) { Assert-WorkerSettled $directory }
        Assert-WorkerRemovalFiles $directory -Locked
        Unregister-WorkerTask $directory
    } $operationLock
    $lock = $locks.Instance; $operationLock = $locks.Operation
    & $clean
    # Only -Force gets here with records that can't be read. Then the person is told to check the services.
    $read = { try { Open-WorkerJournal $directory } catch { if (!$Force) { throw } } }
    $journal = & $read
    if ($null -ne $journal -and $null -ne $journal.Import) {
        try { Repair-WorkerJournal $journal }
        catch { throw ('An unfinished certificate import can''t be undone: SHA-256 ' + $journal.Import.fingerprint + ' The key and the records of the agent are still there. Check that nothing protects or uses the files in ' + $directory + ', then run this again.') }
        $journal = & $read
    }
    $checked.Records = @(Get-WorkerRemovalRecords $directory)
    if (!$Force) { Assert-WorkerSettled $directory }
    foreach ($line in @(Get-WorkerUnsettled $directory $journal)) { Write-Host ('Not settled. ' + $line) }
    . $same
    $install.Dispose(); $install = $null
    $operationLock.Dispose(); $operationLock = $null
    $lock.Dispose(); $lock = $null
    $notice = Complete-WorkerRemoval $directory $destination $checked
    if ($notice) { Write-Host $notice }
    Write-Host ('Worker removed. Delivered certificates and bindings were not changed. Revoke the host separately in VERNIMP.' + $aside)
    exit 0
} catch {
    if ($_.Exception.Message -clike 'Cannot open *' -or $_.Exception.Message -clike 'The worker is still running.*' -or $_.Exception.Message -clike 'An unfinished change is recorded.*' -or $_.Exception.Message -clike 'The agent runs as a Windows service.*' -or $_.Exception.Message -clike 'Another agent *' -or $_.Exception.Message -clike 'This file can''t be deleted: *' -or $_.Exception.Message -clike 'An unfinished certificate import can''t be undone: *' -or $_.Exception.Message -clike 'The records of the agent can''t be read, *' -or $_.Exception.Message -clike 'The identity of the agent in *' -or $_.Exception.Message -clike 'The folder * is not there, but the task *') { Write-Host $_.Exception.Message }
    elseif ($_.Exception.Message -clike 'A worker operation may be in flight.*' -or $_.Exception.Message -clike 'The agent folder could not be renamed.*' -or $_.Exception.Message -clike 'The agent key could not be removed.*') { Write-Host $_.Exception.Message }
    elseif ($_.Exception.Message -cmatch '^(Move |The worker is still running )') { Write-Host $_.Exception.Message }
    elseif ($_.Exception.Message -in 'worker_task_not_owned','worker_task_query_failed') { Write-Host 'Check access to Task Scheduler and verify the VERNIMP Worker task belongs to this installation before retrying.' }
    elseif ($_.Exception.Message -eq 'removal_changed') { Write-Host "The remaining files in $directory no longer match the removal decision. Restore the original records before trying again." }
    else { Write-Host 'Uninstall did not finish. Inspect the worker task and protected state before retrying.' }
    exit 1
} finally {
    if ($state -and $state['receipt']) { $state.receipt.Dispose() }
    if ($null -ne $install) { $install.Dispose() }
    if ($null -ne $operationLock) { $operationLock.Dispose() }
    if ($null -ne $lock) { $lock.Dispose() }
    if ($null -ne $guard) { $guard.Dispose() }
}
