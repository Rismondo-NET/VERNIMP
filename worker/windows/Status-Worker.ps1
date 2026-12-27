#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
. "$PSScriptRoot/Windows.ps1"
. "$PSScriptRoot/Wire.ps1"
. "$PSScriptRoot/State.ps1"
. "$PSScriptRoot/Adcs.ps1"
# After a rollback the files of an older agent are beside this script, so it builds the command itself.
$clear = 'powershell -ExecutionPolicy Bypass -File "' + (Join-Path $PSScriptRoot 'Clear-WorkerHold.ps1') + '"'
try { Assert-WorkerRuntime; Assert-WorkerAdmin } catch { Write-Host $_.Exception.Message; exit 1 }
try {
    $directory = Get-WorkerDirectory
    $serviceInstalled = $null -ne (Get-WorkerLocalService 'VERNIMPAgent')
    Assert-WorkerStateTree $directory -ServiceInstalled:$serviceInstalled -AllowHistoryRename
    Initialize-WorkerTls
    $state = Read-WorkerIdentityState $directory
    $phase = if ($state.client -ne '') { 'enrolled' } elseif (!$state.receipt.IsEmpty) { 'awaiting claim' } else { 'incomplete' }
    Write-Host ('Local state: ' + $phase)
    Write-Host ('Agent version (installed files): ' + (Get-WorkerAgentVersion $directory))
    if ([IO.File]::Exists((Join-Path $directory 'upgrade.pending'))) { Write-Host 'An upgrade was left unfinished. The worker undoes it at its next start; rerun the installer to upgrade.' }
    if ([IO.File]::Exists((Join-Path $directory 'task.suspended'))) { Write-Host 'An upgrade did not finish and left the worker task disabled, so the worker does not start. Run the installer again.' }
    # mode.json belongs to the scheduled task. An agent that runs as a service follows VERNIMP.
    $readOnly = !$serviceInstalled -and (Read-WorkerMode $directory)
    $mode = if ($serviceInstalled) { 'set in VERNIMP, on the page of this computer. VERNIMP-Setup.exe shows whether delivery is stopped here' }
    elseif ($readOnly) { 'read-only (inventory and read_binding; imports and bindings are refused)' } else { 'delivery enabled' }
    Write-Host ('Local mode: ' + $mode)
    Write-Host ('Certificate requests to AD CS: ' + $(switch (Get-WorkerEnrollmentPermission $directory) {
        'on' { 'allowed on this computer' }
        'file' { 'limited to the pairs in adcs-operations.json' }
        'invalid' { 'refused, because adcs-operations.json cannot be used' }
        default { if ($serviceInstalled) { 'not allowed. VERNIMP-Setup.exe allows them' } else { 'not allowed. Install-Worker.ps1 -AllowCertificateRequests or the agent setup allows them' } }
    }))
    # The task runs as SYSTEM: report what SYSTEM sees, not this administrator's own user hive.
    $logging = Get-WorkerSystemLoggingPolicy
    Write-Host ((Format-WorkerLoggingPolicy $logging 'SYSTEM''s user hive') + ' (as the SYSTEM task sees it)')
    try { $null = Get-Item -LiteralPath 'Registry::HKEY_USERS\S-1-5-18\SOFTWARE' -ErrorAction Stop }
    catch { Write-Host 'SYSTEM''s user hive (HKEY_USERS\S-1-5-18) could not be read, so its policy is unknown.' }
    if (!$readOnly -and (Get-WorkerLoggingRefusal $logging) -cne '') { Write-Host (Get-WorkerEventText 'powershell_logging_active') }
    try {
        foreach ($hold in @(Read-WorkerIisHolds $directory)) {
            Write-Host ('IIS writes held: ' + (Format-WorkerEndpoint $hold.ip $hold.port) + ' since ' + $hold.since + ' (' + $hold.reason + '). To release it after checking, run ' + $clear + ' in an elevated console.')
        }
    } catch { Write-Host ('The hold file (holds.json) cannot be read, so every IIS write is refused. To release it after checking, run ' + $clear + ' in an elevated console.') }
    $journal = $null
    try {
        $journal = Open-WorkerJournal $directory
        foreach ($line in @(Get-WorkerLdapsInitStatus $journal)) { Write-Host $line }
        foreach ($intent in @(Get-WorkerServiceIntents $journal -Kind service)) {
            Write-Host 'Service, unfinished certificate change:'
            foreach ($line in @(Get-WorkerServiceHoldLines $intent)) { Write-Host ('  ' + $line) }
            Write-Host ('The next start of the agent or the next delivery checks again. To release it after your own check, run ' + $clear + ' -ServiceChange in an elevated console.')
        }
        if (!(Get-Command Get-WorkerLostRecords -ErrorAction Ignore)) { Write-Host 'The agent on this computer is older than this script and does not know every record of a change: run the current VERNIMP-Setup.exe here, choose Update agent, then run this script again.' }
        else { foreach ($record in @(Get-WorkerLostRecords $journal)) { Write-Host ($record.Label + ': ' + (Get-WorkerEventText $record.Lost)) } }
        foreach ($intent in @(Get-WorkerServiceIntents $journal -Kind app)) {
            Write-Host ('HTTP.sys application, unfinished certificate change: ' + (Format-WorkerServiceIntent $intent))
            Write-Host ('The next read or delivery settles it if the port is otherwise unchanged. If not, check netsh http show sslcert and run ' + $clear + ' -HttpSysApp in an elevated console.')
        }
    } catch { Write-Host 'The journal cannot be read, so whether a first LDAPS setup or a change of an HTTP.sys application or a service is unfinished is unknown. Do not delete it.' }
    foreach ($line in @(Get-WorkerLocalKeyStatus $directory $journal)) { Write-Host $line }
    Write-Host ('Public key SHA-256: ' + $state.public_key)
    $path = Join-Path $directory 'worker.log'
    if ([IO.File]::Exists($path)) {
        foreach ($line in (Get-Content -LiteralPath $path -Tail 10)) {
            $text = Get-WorkerEventText (($line -split ' ')[-1]) # a code, or code:detail
            if ($text -ne '') { Write-Host ($line + '  - ' + $text) } else { Write-Host $line }
        }
    }
} catch { Write-Host 'Worker state is missing or unreadable, or directory permissions are unsafe.'; exit 1 }
