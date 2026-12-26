#Requires -Version 5.1
param([switch] $Diagnostics)
# The binary verifies all embedded files before it starts this entry point.
# Stdin is a private control stream. stdout carries only the typed replies.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version 3
. "$PSScriptRoot/Windows.ps1"
. "$PSScriptRoot/Clock.ps1"
. "$PSScriptRoot/Wire.ps1"
. "$PSScriptRoot/State.ps1"
. "$PSScriptRoot/Agent.ps1"

function Get-BinaryWorkerTask($Directory) {
    # Check that enumeration succeeded before treating a missing name as absence.
    $matches = @(Get-ScheduledTask | Where-Object { $_.TaskPath -eq '\' -and $_.TaskName -eq 'VERNIMP Worker' })
    if ($matches.Count -eq 0) { return }
    $task = Get-OwnedWorkerTask $Directory
    if ($null -eq $task) { throw 'worker_task_disappeared' }
    return $task
}

function Read-BinaryWorkerControl([string] $Line) {
    # This stream comes from the binary and carries no wire data or secrets.
    # The reviewed C# decoder only exists after Add-Type. Recovery must still
    # work when preparation failed before that compilation finished. The longest line carries a root.
    if ($Line.Length -gt 4096) { throw 'control_size' }
    $value = ConvertFrom-Json -InputObject $Line
    if ($value -isnot [pscustomobject]) { throw 'control_object' }
    $request = [Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
    foreach ($property in $value.PSObject.Properties) {
        $request.Add($property.Name, $property.Value)
    }
    Assert-WorkerShape $request @('action') @('version','budget_ms','mode','destination','request_tags','proposal','legacy_mode','agent_updates','update_id','rolled_back','committed','rollback_refused','agent_root')
    if ($request.Contains('request_tags')) {
        $route = if ($request.action -ceq 'request_certificate') { 'certificate-requests' } elseif ($request.action -ceq 'poll') { 'poll' } else { throw 'control_action' }
        Assert-WorkerRequestTags $request.request_tags $route
    }
    if ($request.Contains('proposal')) {
        if ($request.action -cne 'request_certificate' -or !$request.Contains('request_tags') -or !$request.Contains('destination')) { throw 'control_action' }
        Assert-WorkerPattern $request.proposal '\A(?:renewal|adoption):[0-9a-f]{64}\z'
    }
    if ($request.Contains('destination') -and $request.action -cne 'request_certificate') { throw 'control_action' }
    Assert-WorkerPattern $request.action '\A[a-z_]{1,24}\z'
    return ,$request
}

function Test-BinaryWorkerSharingError($ErrorRecord) {
    for ($ex = $ErrorRecord.Exception; $null -ne $ex; $ex = $ex.InnerException) {
        if ($ex -is [IO.IOException] -and ($ex.HResult -band 0xffff) -in @(32,33)) { return $true }
    }
    return $false
}

function Wait-BinaryWorkerInstanceLock($Directory, $Clock) {
    for ($attempt = 0; ; $attempt++) {
        try { return (Open-WorkerLock $Directory) }
        catch {
            if (!(Test-BinaryWorkerSharingError $_)) { throw 'worker_instance_lock_failed' }
            if ($attempt -ge 10) { throw 'worker_instance_lock_busy' }
            & $Clock.Wait 1
        }
    }
}

function Remove-BinaryWorkerCode($Code) {
    try {
        Set-Location -LiteralPath ([Environment]::SystemDirectory)
        $entries = @(Get-ChildItem -LiteralPath $Code -Force)
        foreach ($entry in $entries) {
            Assert-WorkerAcl $entry.FullName
            if ($entry.PSIsContainer) { throw 'state_subdirectory' }
        }
        foreach ($entry in $entries) { [IO.File]::Delete($entry.FullName) }
        [IO.Directory]::Delete($Code)
    } catch { throw 'worker_legacy_cleanup_failed' }
}

function Restore-BinaryWorkerTask($Directory, $Task, $Clock) {
    $marker = Join-Path $Directory 'task.suspended'
    if (![IO.File]::Exists($marker)) { return 204 }
    if ($null -eq $Task) { throw 'worker_legacy_task_restore_unconfirmed' }
    try {
        if (!$Task.Settings.Enabled) { $null = Enable-ScheduledTask -InputObject $Task }
        $current = Get-BinaryWorkerTask $Directory
        if ($null -ne $current -and $current.Settings.Enabled -and $current.State -ne 'Running') {
            $null = Start-WorkerTask
        }
    } catch {
        # A Scheduler exception does not establish whether the call took effect.
        # Both the success and exception paths read the resulting task below.
    }
    for ($attempt = 0; ; $attempt++) {
        try { $current = Get-BinaryWorkerTask $Directory }
        catch { throw 'worker_legacy_task_restore_unconfirmed' }
        if ($null -ne $current -and $current.Settings.Enabled -and $current.State -eq 'Running') {
            try { [IO.File]::Delete($marker) } catch { throw 'worker_legacy_restore_marker_failed' }
            return 200
        }
        if ($attempt -ge 5) { throw 'worker_legacy_task_restore_unconfirmed' }
        & $Clock.Wait 1
    }
}

function Get-BinaryWorkerFailure($ErrorRecord, [string] $Fallback) {
    $message = $ErrorRecord.Exception.Message
    if ($message -cin @(
        'control_size','control_object','control_action','control_state','control_budget','control_update',
        'worker_task_not_owned','worker_task_disappeared','worker_task_still_running',
        'worker_legacy_upgrade_pending','worker_legacy_operation_pending','worker_report_may_be_pending',
        'worker_operation_lock_busy','worker_operation_lock_failed','worker_instance_lock_busy','worker_instance_lock_failed',
        'journal_invalid','journal_incomplete','worker_legacy_task_active','worker_legacy_cleanup_failed',
        'worker_legacy_task_restore_unconfirmed','worker_legacy_restore_marker_failed'
    )) { return $message }
    return $Fallback
}

function Get-BinaryWorkerLegacyMode($Directory, $Marker) {
    if ([IO.File]::Exists($Marker) -or ![IO.File]::Exists((Join-Path $Directory 'mode.json'))) { return '' }
    try {
        if (Read-WorkerMode $Directory) { return 'inspect' }
        return 'deliver'
    } catch { return '' }
}

function Get-BinaryWorkerExpiry($Context) {
    if ($null -ne $Context.Client) { return (ConvertTo-WorkerUtc $Context.Client.NotAfter) }
    return '0001-01-01T00:00:00Z'
}

function Get-BinaryWorkerHolds($Directory) {
    return (@(Read-WorkerIisHolds $Directory).Count -gt 0)
}

function Set-BinaryWorkerLdapsInit($Reply, $Journal) {
    # A local status signal: the phase of an unfinished first LDAPS setup, absent when none is open.
    if ($null -ne $Journal -and $null -ne $Journal['LdapsInit']) { $Reply.ldaps_initialize = $Journal.LdapsInit.Phase }
}

function Write-BinaryWorkerUpdateNote($Directory,$Clock,[ValidateSet('worker_poll_payload_invalid','agent_update_offer_invalid')][string] $Event) {
    try {
        $line = (& $Clock.Utc).ToString('o') + ' ' + $Event + "`r`n"
        $path = Join-Path $Directory 'agent-update.log'
        $file = Get-Item -LiteralPath $path -ErrorAction SilentlyContinue
        if ($file -and $file.Length -ge 65536) { Write-WorkerText $path $line }
        else { [IO.File]::AppendAllText($path, $line, [Text.UTF8Encoding]::new($false)) }
    } catch { } # Diagnostics must not interfere with polling or rollback.
}

function New-BinaryWorkerReply($Answer) {
    return @{ status = $Answer.Status; retry_after = $Answer.RetryAfter }
}

function Set-BinaryWorkerClock($Reply, $Context, [string] $Failure) {
    # A clock that is wrong is the only reason for no answer that the service itself can name.
    $Reply.clock_offset = $Context.ClockOff
    if ($Failure -ceq 'clock') { $Reply.failure = 'clock' }
}

function Invoke-BinaryWorkerHttp($Context, [string] $Action, $Body, [string] $Report, [int] $Budget, [string] $RequestTags, $Proposal) {
    try {
        $optional = @{}
        if ($null -ne $Proposal) { $optional.Proposal = $Proposal }
        return (Invoke-WorkerRequest $Context $Action -Body $Body -ReportBody $Report -BudgetMs $Budget -RequestTags $RequestTags @optional)
    }
    catch { return @{ Status = 0; RetryAfter = 0; Failure = Get-WorkerRequestFailure $Context $_.Exception.Message } }
}

function Assert-BinaryWorkerUpdateLease($Lease) {
    Assert-WorkerShape $Lease @('id','lease','lease_seconds','operation')
    Assert-WorkerPattern $Lease.id '\Awau_[a-z0-9]{1,60}\z'
    Assert-WorkerId $Lease.lease
    if ($Lease.lease_seconds -isnot [long] -or $Lease.lease_seconds -lt 1 -or $Lease.lease_seconds -gt 300) { throw 'protocol_lease_time' }
    Assert-WorkerShape $Lease.operation @('kind','agent_update')
    Assert-WorkerPattern $Lease.operation.kind '\Aagent_update\z'
    Assert-WorkerShape $Lease.operation.agent_update @('version','sha256')
    Assert-WorkerAgentVersion $Lease.operation.agent_update.version
    Assert-WorkerFingerprint $Lease.operation.agent_update.sha256
}

function Save-BinaryWorkerUpdate($Context, $Lease, [int] $Budget, [string] $Directory) {
    $target = $Lease.operation.agent_update
    $answer = Invoke-BinaryWorkerHttp $Context 'agent' @{ version = $target.version; lease = $Lease.lease } '' $Budget
    if ($answer.Status -ne 200) { return $answer.Status }
    if ($answer.AgentSha256 -cne $target.sha256) { return 409 }
    $file = [IO.FileStream]::new((Join-Path $Directory 'agent-download.bin'), 'CreateNew', 'Write', 'None', 4096, 'WriteThrough')
    try {
        $file.Write($answer.Value, 0, $answer.Value.Length)
        $file.Flush($true)
    } finally { $file.Dispose() }
    return 200
}

function Save-BinaryWorkerProof($Context, $Lease, [int] $Budget, [string] $Directory) {
    # The server relays the release's publisher proof. Only the agent's own pins can accept it.
    $target = $Lease.operation.agent_update
    $answer = Invoke-BinaryWorkerHttp $Context 'agent_proof' @{ version = $target.version; lease = $Lease.lease } '' $Budget
    if ($answer.Status -ne 200) { return $answer.Status }
    $file = [IO.FileStream]::new((Join-Path $Directory 'agent-proof.json'), 'CreateNew', 'Write', 'None', 4096, 'WriteThrough')
    try {
        $file.Write($answer.Value, 0, $answer.Value.Length)
        $file.Flush($true)
    } finally { $file.Dispose() }
    return 200
}

# The binary extracts this entry point just below the protected state root.
# The child's filtered environment need not resolve CommonApplicationData.
$directory = ([IO.Directory]::GetParent($PSScriptRoot)).FullName
if ($Diagnostics) {
    # Separate local entry point, never a request on the service pipe.
    $localIdentity = $null
    try {
        Assert-WorkerAdmin
        Assert-WorkerRuntime
        Initialize-WorkerTls
        $localIdentity = Read-WorkerIdentityState $directory
        $snapshot = Get-WorkerLocalDiagnostics $directory (New-WorkerClock) $localIdentity.key
        $bytes = $script:WorkerUtf8.GetBytes((ConvertTo-Json -InputObject $snapshot -Compress -Depth 12))
        if ($bytes.Length -gt 131072) { exit 1 }
        [Console]::OpenStandardOutput().Write($bytes, 0, $bytes.Length)
    } catch { exit 1 }
    finally { if ($null -ne $localIdentity) { Clear-WorkerSecrets $localIdentity } }
    exit 0
}
$legacyMarker = Join-Path $directory 'agent-legacy-mode-sent'
$context = $null; $identity = $null; $journal = $null; $lease = $null
$lock = $null; $operationLock = $null; $root = $null; $report = $null
$reported = $false; $leaseEnd = 0.0; $leaseMode = ''
try {
    $clock = New-WorkerClock
    while ($null -ne ($line = [Console]::In.ReadLine())) {
        $reply = @{}
        $failure = 'control_invalid'
        try {
            $request = Read-BinaryWorkerControl $line
            $failure = 'worker_runtime_unsupported'
            Assert-WorkerRuntime
            $failure = 'operation_state'
            switch -CaseSensitive ($request.action) {
                'init' {
                    if ($null -ne $context) { throw 'control_state' }
                    Assert-WorkerSystem
                    Initialize-WorkerTls
                    $lock = Open-WorkerLock $directory
                    Clear-WorkerNpsFiles $directory (New-WorkerClock)
                    $identity = Read-WorkerIdentityState $directory
                    $root = Read-WorkerPinnedRoot $directory $identity
                    $context = New-WorkerContext $directory (ConvertTo-WorkerOrigin $identity.origin) $root $clock
                    $context.OwnKey = $identity.key
                    if ($identity.client -cne '') {
                        $certs = Get-WorkerCertificates
                        $context.Client = Find-WorkerCertificate $certs $identity.client
                        foreach ($cert in $certs) { if (![Object]::ReferenceEquals($context.Client, $cert)) { $cert.Dispose() } }
                        if ($null -eq $context.Client -or !(Test-WorkerKeyOwner $context.Client $identity.key $true)) { throw 'identity_key_attachment' }
                    }
                    $journal = Open-WorkerJournal $directory
                    $operationLock = Open-WorkerOperationLock $directory
                    try {
                        Repair-WorkerJournal $journal
                    } finally { $operationLock.Dispose(); $operationLock = $null }
                    $reply = @{ expiry = Get-BinaryWorkerExpiry $context; hostname = $identity.hostname; server = $context.Origin.Authority; legacy_mode = Get-BinaryWorkerLegacyMode $directory $legacyMarker; held = Get-BinaryWorkerHolds $directory }
                    Set-BinaryWorkerLdapsInit $reply $journal
                }
                { $_ -cin @('prepare', 'check_task', 'retire_task', 'restore_task') } {
                    if ($null -ne $context) { throw 'control_state' }
                    $failure = 'worker_legacy_admin_required'
                    Assert-WorkerAdmin
                    $task = $null
                    if ($request.action -cne 'restore_task') {
                        $failure = 'worker_legacy_task_query_failed'
                        $task = Get-BinaryWorkerTask $directory
                    }
                    switch -CaseSensitive ($request.action) {
                        'prepare' {
                            $failure = 'worker_legacy_compile_failed'
                            Initialize-WorkerTls
                            $failure = 'worker_legacy_identity_invalid'
                            $old = Read-WorkerIdentityState $directory
                            try { $root = Read-WorkerPinnedRoot $directory $old }
                            finally { $old.receipt.Dispose() }
                            try { $operationLock = Open-WorkerOperationLock $directory }
                            catch {
                                if (Test-BinaryWorkerSharingError $_) { throw 'worker_operation_lock_busy' }
                                throw 'worker_operation_lock_failed'
                            }
                            try {
                                if ([IO.File]::Exists((Join-Path $directory 'upgrade.pending'))) { throw 'worker_legacy_upgrade_pending' }
                                $failure = 'worker_legacy_journal_invalid'
                                $journal = Open-WorkerJournal $directory
                                if ($null -ne $journal.Import) { throw 'worker_legacy_operation_pending' }
                                if (Test-WorkerReportMayBePending $directory $journal $clock) { throw 'worker_report_may_be_pending' }
                                $failure = 'worker_legacy_task_suspend_failed'
                                if ($null -ne $task) { $null = Suspend-WorkerTask $directory $clock }
                                # Scheduler's state can change before the process has released the file handle.
                                $lock = Wait-BinaryWorkerInstanceLock $directory $clock
                            } finally {
                                if ($null -ne $lock) { $lock.Dispose(); $lock = $null }
                                $operationLock.Dispose(); $operationLock = $null
                            }
                            $reply.status = if ($null -ne $task) { 200 } else { 204 }
                        }
                        { $_ -cin @('check_task', 'retire_task') } {
                            $failure = 'worker_legacy_task_retire_failed'
                            if ($null -ne $task) {
                                if ($task.Settings.Enabled -or $task.State -eq 'Running') { throw 'worker_legacy_task_active' }
                                if ($request.action -ceq 'retire_task') { Unregister-WorkerTask $directory }
                            }
                            if ($request.action -ceq 'retire_task') { [IO.File]::Delete((Join-Path $directory 'task.suspended')) }
                        }
                        'restore_task' {
                            # The old bootstrap refuses subdirectories, even when preparation failed before suspension.
                            Remove-BinaryWorkerCode $PSScriptRoot
                            $reply.status = 204
                            if ([IO.File]::Exists((Join-Path $directory 'task.suspended'))) {
                                $failure = 'worker_legacy_task_restore_unconfirmed'
                                $task = Get-BinaryWorkerTask $directory
                                $reply.status = Restore-BinaryWorkerTask $directory $task $clock
                            }
                        }
                    }
                }
                { $_ -cin @('claim', 'renew', 'root', 'poll', 'settle', 'execute', 'report', 'finish', 'agent_download', 'agent_proof', 'request_certificate') } {
                    if ($null -eq $context) { throw 'control_state' }
                    Assert-WorkerShape $request @('action','budget_ms') @('version','mode','destination','request_tags','proposal','legacy_mode','agent_updates','update_id','rolled_back','committed','rollback_refused','agent_root')
                    $maxBudget = if ($request.action -ceq 'agent_download') { 300000 } else { 120000 }
                    if (($request.budget_ms -isnot [int] -and $request.budget_ms -isnot [long]) -or
                        $request.budget_ms -lt 1 -or $request.budget_ms -gt $maxBudget) { throw 'control_budget' }
                    $budget = [int]$request.budget_ms
                    switch -CaseSensitive ($request.action) {
                        'request_certificate' {
                            Assert-WorkerShape $request @('action','budget_ms') @('destination','request_tags','proposal')
                            $choice = $null
                            if ($request.Contains('destination')) {
                                $choice = $request['destination']
                                if ($choice -isnot [string] -or !$choice -or $choice.Length -gt 20 -or $choice.Contains(',') -or
                                    !(Get-WorkerRequestDestinations @('auto,' + $choice))) { throw 'control_action' }
                                if ($choice -cnotin ([string]$context['RequestDestinations']).Split(',')) {
                                    $reply.status = 409
                                    break
                                }
                            }
                            if ($request.Contains('proposal') -and ($choice -ceq 'windows_store' -or !$context['RequestScope'])) {
                                $reply.status = 409
                                break
                            }
                            if ($budget -gt 10000) { throw 'control_budget' }
                            if ($null -ne $lease -or $null -ne $operationLock -or $null -ne $report) { throw 'control_state' }
                            if ($null -eq $context.Client -or $context.Client.NotAfter.ToUniversalTime() -le (& $clock.Utc)) {
                                $reply.status = 401
                                break
                            }
                            # Local intent and outcome contain no wire data. Never replay a lost reply.
                            try { Write-WorkerLog $context 'certificate_request_intent' }
                            catch { $reply.failure = 'local_maintenance'; break }
                            $answer = Invoke-BinaryWorkerHttp $context 'certificate-requests' $choice '' $budget $request['request_tags'] $request['proposal']
                            $reply = New-BinaryWorkerReply $answer
                            $event = 'certificate_request_unknown'
                            if ($answer.Status -eq 202) { $event = 'certificate_request_accepted' }
                            elseif ($answer.Status -in @(400,401,403,404,405,409,429,501)) { $event = 'certificate_request_refused' }
                            try { Write-WorkerLog $context $event } catch { } # Preserve a known result.
                        }
                        { $_ -cin @('claim', 'renew') } {
                            $body = @{}
                            if ($request.action -ceq 'claim') {
                                if ($identity.receipt.IsEmpty) { $reply.status = 403; break }
                                $body.receipt = $identity.receipt
                            }
                            $answer = Invoke-BinaryWorkerHttp $context $request.action $body '' $budget
                            $clockFailure = [string]$answer['Failure']
                            try {
                                if ($answer.Status -eq 200) {
                                    try { Get-WorkerClientState $context $identity $answer.Value }
                                    catch {
                                        if ($_.Exception.Message -cne 'identity_clock') { throw }
                                        $clockFailure = 'clock'; $answer.Status = 0
                                    }
                                }
                                if ($request.action -ceq 'claim' -and $answer.Status -eq 202) { Save-WorkerPending $context $identity $answer.Value }
                            } finally { if ($answer.ContainsKey('Value')) { Clear-WorkerSecrets $answer.Value } }
                            $reply = New-BinaryWorkerReply $answer
                            $reply.expiry = Get-BinaryWorkerExpiry $context
                            Set-BinaryWorkerClock $reply $context $clockFailure
                        }
                        'root' {
                            Assert-WorkerShape $request @('action','budget_ms','agent_root')
                            if ($null -ne $lease -or $null -ne $operationLock -or $null -eq $context.Client) { throw 'control_state' }
                            $answer = Switch-WorkerRoot $context $identity $request.agent_root $budget
                            $reply = New-BinaryWorkerReply $answer
                            $reply.expiry = Get-BinaryWorkerExpiry $context
                            $reply.root_failure = $answer.RootFailure
                            Set-BinaryWorkerClock $reply $context $answer.RootFailure
                        }
                        'poll' {
                            if ($null -ne $lease -or $null -ne $operationLock) { throw 'control_state' }
                            Assert-WorkerShape $request @('action','budget_ms','version') @('agent_root','request_tags','legacy_mode','agent_updates','update_id','rolled_back','committed','rollback_refused')
                            Assert-WorkerPattern $request.version '\A[A-Za-z0-9.+-]{1,32}\z'
                            $body = @{ agent_version = $request.version }
                            if ($request.Contains('legacy_mode')) {
                                Assert-WorkerPattern $request.legacy_mode '\A(?:inspect|deliver)\z'
                                $body.legacy_mode = $request.legacy_mode
                            }
                            $sent = & $clock.Elapsed
                            $agentUpdates = $request.Contains('agent_updates')
                            if ($agentUpdates) {
                                if ($request.agent_updates -isnot [bool] -or !$request.agent_updates) { throw 'control_update' }
                                $updateID = ''
                                if ($request.Contains('update_id')) {
                                    Assert-WorkerPattern $request.update_id '\Awau_[a-z0-9]{1,60}\z'
                                    $updateID = $request.update_id
                                }
                                $rolledBack = $request.Contains('rolled_back')
                                if ($rolledBack -and (!$updateID -or $request.rolled_back -isnot [bool] -or !$request.rolled_back)) { throw 'control_update' }
                                $committed = $request.Contains('committed')
                                if ($committed -and ($rolledBack -or !$updateID -or $request.committed -isnot [bool] -or !$request.committed)) { throw 'control_update' }
                                $rollbackRefused = $request.Contains('rollback_refused')
                                if ($rollbackRefused -and ($rolledBack -or $committed -or !$updateID -or
                                    $request.rollback_refused -isnot [bool] -or !$request.rollback_refused)) { throw 'control_update' }
                                try {
                                    $answer = Invoke-WorkerRequest $context 'poll' -Body $body -BudgetMs $budget -BinaryAgent -UpdateId $updateID -RolledBack:$rolledBack -Committed:$committed -RollbackRefused:$rollbackRefused -RequestTags $request['request_tags'] -AgentRoot $request['agent_root']
                                } catch {
                                    if ($_.Exception.Message -ceq 'binary_poll_payload_invalid') {
                                        Write-BinaryWorkerUpdateNote $directory $clock 'worker_poll_payload_invalid'
                                    }
                                    $answer = @{ Status = 0; RetryAfter = 0; Failure = Get-WorkerRequestFailure $context $_.Exception.Message }
                                }
                            } else {
                                if ($request.Contains('update_id') -or $request.Contains('rolled_back') -or $request.Contains('committed') -or
                                    $request.Contains('rollback_refused')) { throw 'control_update' }
                                $answer = Invoke-BinaryWorkerHttp $context 'poll' $body '' $budget $request['request_tags']
                            }
                            $reply = New-BinaryWorkerReply $answer
                            Set-BinaryWorkerClock $reply $context ([string]$answer['Failure'])
                            $reply.held = Get-BinaryWorkerHolds $directory
                            Set-BinaryWorkerLdapsInit $reply $journal
                            if ($answer.Status -in @(200,204)) {
                                if ($answer.Status -eq 204) { Invoke-WorkerKeyMaintenance $context $journal }
                                # Replace on every authenticated poll, including an idle response.
                                $context.ConsoleRoles = [string]$answer['ConsoleRoles']
                                $context.ReadOnly = $answer.Mode -cne 'deliver'
                                $reply.settle = @(Get-WorkerBlockedChanges $journal $context).Count -gt 0 -or (Test-WorkerRootsUnfinished $context)
                                $reply.mode = $answer.Mode
                                $reply.console_url = $answer.ConsoleUrl
                                $context.RequestDestinations = ''
                                $context.RequestScope = ''
                                if ($answer['RequestDecisions'] -is [string]) {
                                    $decisions = Get-WorkerRequestDecisions @($answer['RequestDecisions']) $request['request_tags']
                                    if ($decisions) { $reply.request_decisions = $decisions }
                                }
                                if ($answer['RequestStatus'] -is [string]) {
                                    $requestStatus = Get-WorkerRequestStatus @($answer['RequestStatus'])
                                    if ($requestStatus) { $reply.request_status = $requestStatus }
                                }
                                # Only the binary's private reply stream carries the code.
                                if ($answer['RequestCode'] -is [string] -and $answer['RequestCode'] -cmatch '\A[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{10}\z') {
                                    $reply.request_code = $answer['RequestCode']
                                    if ($answer['RequestDestinations'] -is [string]) {
                                        $context.RequestDestinations = Get-WorkerRequestDestinations @($answer['RequestDestinations'])
                                        if ($context.RequestDestinations) {
                                            $reply.request_destinations = $context.RequestDestinations
                                            if ($answer['RequestScope'] -is [string] -and $answer['RequestScope'] -cmatch '\A[0-9a-f]{64}\z') {
                                                $context.RequestScope = $answer['RequestScope']
                                                $reply.request_scope = $context.RequestScope
                                            }
                                        }
                                    }
                                }
                                if ($agentUpdates) {
                                    if ($answer['AgentRoot']) { $reply.agent_root = $answer['AgentRoot'] }
                                    $reply.update_policy = $answer.UpdatePolicy
                                    $reply.update_ack = $answer.UpdateAck
                                }
                                if ($request.Contains('legacy_mode') -and $answer.Mode -cne '') {
                                    Write-WorkerText $legacyMarker 'reported'
                                }
                            }
                            if ($answer.Status -eq 200) {
                                $lease = $answer.Value
                                if ($agentUpdates -and $lease.operation.kind -ceq 'agent_update') {
                                    try { Assert-BinaryWorkerUpdateLease $lease }
                                    catch { Write-BinaryWorkerUpdateNote $directory $clock 'agent_update_offer_invalid'; throw }
                                    $target = $lease.operation.agent_update
                                    $reply.update = @{ id = $lease.id; version = $target.version; sha256 = $target.sha256 }
                                    if ($answer.RollbackOverrideSha256 -ceq $target.sha256) {
                                        $reply.update.rollback_override_sha256 = $answer.RollbackOverrideSha256
                                    }
                                } else {
                                    Assert-WorkerLease $lease
                                }
                                $context.SharedBinding = $answer.SharedBinding
                                $context.BindingDiscovery = $answer['BindingDiscovery'] -eq $true
                                $context.ExtendedDiscovery = $answer['ExtendedDiscovery'] -eq $true
                                $context.CertificateDetails = $answer['CertificateDetails'] -eq $true
                                $context.CertificateLabels = $answer['CertificateLabels'] -eq $true
                                $context.ServiceCatalogue = $answer['ServiceCatalogue'] -eq $true
                                $context.PolicyNames = $answer['PolicyNames'] -eq $true
                                $context.Exchange = $answer['Exchange'] -eq $true
                                $context.ExchangePlan = $answer['ExchangePlan'] -eq $true
                                $context.BindingInitialization = $answer['BindingInitialization'] -eq $true
                                $context.LdapsServedNames = $answer['LdapsServedNames'] -eq $true
                                $context.LdapsSelectServed = $answer['LdapsSelectServed'] -eq $true
                                $context.LegacyKey = $answer['LegacyKey'] -eq $true
                                $context.HeldBindings = $answer['HeldBindings'] -eq $true
                                $context.FailureReason = $answer.FailureReason
                                $context.FailureDetail = $answer.FailureDetail
                                $leaseEnd = $sent + $lease.lease_seconds - 2
                                $leaseMode = $answer.Mode
                                $reply.lease_seconds = $lease.lease_seconds
                            }
                        }
                        'agent_download' {
                            Assert-WorkerShape $request @('action','budget_ms')
                            if ($null -eq $lease -or $lease.operation.kind -cne 'agent_update' -or $null -ne $operationLock) { throw 'control_state' }
                            $remaining = [int][Math]::Floor(1000 * ($leaseEnd - (& $clock.Elapsed)))
                            if ($remaining -le 0 -or (Test-WorkerAgentUpdateBlocked $journal)) { $reply.status = 409; break }
                            $reply.status = Save-BinaryWorkerUpdate $context $lease ([Math]::Min($budget, $remaining)) $directory
                        }
                        'agent_proof' {
                            Assert-WorkerShape $request @('action','budget_ms')
                            if ($null -eq $lease -or $lease.operation.kind -cne 'agent_update' -or $null -ne $operationLock) { throw 'control_state' }
                            $remaining = [int][Math]::Floor(1000 * ($leaseEnd - (& $clock.Elapsed)))
                            if ($remaining -le 0 -or (Test-WorkerAgentUpdateBlocked $journal)) { $reply.status = 409; break }
                            $reply.status = Save-BinaryWorkerProof $context $lease ([Math]::Min($budget, $remaining)) $directory
                        }
                        'settle' {
                            # An open change that waited for the mode and the roles of the last poll.
                            if ($null -ne $lease -or $null -ne $operationLock) { throw 'control_state' }
                            Assert-WorkerShape $request @('action','budget_ms')
                            try { $operationLock = Open-WorkerOperationLock $directory } catch { $reply.failure = 'local_maintenance'; break }
                            try { Resume-WorkerServiceChanges $journal $context; Resume-WorkerRootTrust $context } finally { Close-WorkerExchange; $operationLock.Dispose(); $operationLock = $null }
                            $reply.held = Get-BinaryWorkerHolds $directory
                        }
                        'execute' {
                            if ($null -eq $lease -or $null -ne $operationLock -or $lease.operation.kind -ceq 'agent_update') { throw 'control_state' }
                            Assert-WorkerShape $request @('action','budget_ms','mode')
                            Assert-WorkerPattern $request.mode '\A(?:inspect|deliver)\z'
                            $elapsed = & $clock.Elapsed
                            $deadline = [Math]::Min($elapsed + $budget / 1000.0, $leaseEnd)
                            if ($journal.Seen.Contains($lease.id) -or $elapsed -ge $deadline) { break }
                            try { $operationLock = Open-WorkerOperationLock $directory } catch { $reply.failure = 'local_maintenance'; break }
                            $context.ReadOnly = $request.mode -cne 'deliver' -or $leaseMode -cne 'deliver'
                            $result = New-WorkerLeaseReport $context $journal $lease $deadline
                            $report = ConvertTo-Json -InputObject $result -Compress -Depth 12
                            $reply.has_report = $true
                            $reply.failed = $result.status -ceq 'failed'
                            $reply.held = Get-BinaryWorkerHolds $directory
                            Set-BinaryWorkerLdapsInit $reply $journal
                        }
                        'report' {
                            if ($null -eq $report -or $null -eq $operationLock) { throw 'control_state' }
                            $left = [int][Math]::Floor(1000 * ($leaseEnd - (& $clock.Elapsed)))
                            if ($left -le 0) { $reply.status = 410; break }
                            $answer = Invoke-BinaryWorkerHttp $context 'report' $null $report ([Math]::Min($budget, $left))
                            $reply = New-BinaryWorkerReply $answer
                            $reported = $answer.Status -eq 204
                            if ($reported) { Remove-WorkerEnrollmentReceipt $context $lease $result }
                        }
                        'finish' {
                            if ($null -ne $report -and !$reported) { Write-WorkerLog $context 'report_unknown' }
                            if ($null -ne $operationLock) { $operationLock.Dispose(); $operationLock = $null }
                            if ($null -ne $lease) { Clear-WorkerSecrets $lease; $lease = $null }
                            $report = $null
                            $reported = $false
                            $leaseMode = ''
                        }
                    }
                }
                default { throw 'control_action' }
            }
        } catch {
            # Never include exceptions, request text, or diagnostics in this channel.
            $safeCode = Get-BinaryWorkerFailure $_ $failure
            [Console]::Out.WriteLine((ConvertTo-Json -InputObject @{ failure = $safeCode } -Compress))
            exit 1
        }
        [Console]::Out.WriteLine((ConvertTo-Json -InputObject $reply -Compress))
    }
} catch { exit 1 }
finally {
    if ($null -ne $lease) { Clear-WorkerSecrets $lease }
    if ($null -ne $operationLock) { $operationLock.Dispose() }
    if ($null -ne $identity) { $identity.receipt.Dispose() }
    if ($null -ne $context -and $null -ne $context.Client) { $context.Client.Dispose() }
    if ($null -ne $root) { $root.Dispose() }
    if ($null -ne $lock) { $lock.Dispose() }
}
