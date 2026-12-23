#Requires -Version 5.1
# Run the bridge against a disposable legacy tree and a Scheduler stand-in.
BeforeAll {
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Clock.ps1"
    . "$base/Wire.ps1"
    . "$base/State.ps1"
    . "$base/Windows.ps1"
    Initialize-WorkerTls
    $powershell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell/v1.0/powershell.exe'
    function Invoke-TestBridge([string] $Action, [switch] $BridgeEnvironment, [hashtable[]] $Requests) {
        if ($null -eq $Requests) { $Requests = @(@{ action = $Action }) }
        $commands = @($Requests | ForEach-Object { ConvertTo-Json -Compress $_ })
        $entry = Join-Path $code 'Binary-Worker.ps1'
        if ($BridgeEnvironment) {
            # Use the original bridge's minimal environment to exercise its
            # paths without the new Windows location variables. Scheduler is a stand-in.
            $system = [Environment]::SystemDirectory
            $info = [Diagnostics.ProcessStartInfo]::new($powershell, ('-NoLogo -NoProfile -NonInteractive -File "' + $entry + '"'))
            $info.WorkingDirectory = $state
            $info.UseShellExecute = $false
            $info.RedirectStandardInput = $true
            $info.RedirectStandardOutput = $true
            $info.EnvironmentVariables.Clear()
            $info.EnvironmentVariables['SystemRoot'] = Split-Path -Parent $system
            $info.EnvironmentVariables['windir'] = Split-Path -Parent $system
            $info.EnvironmentVariables['COMSPEC'] = Join-Path $system 'cmd.exe'
            $info.EnvironmentVariables['PATH'] = $system + ';' + (Split-Path -Parent $powershell)
            $info.EnvironmentVariables['PSModulePath'] = Join-Path (Split-Path -Parent $powershell) 'Modules'
            $info.EnvironmentVariables['OS'] = 'Windows_NT'
            $info.EnvironmentVariables['TEMP'] = $code
            $info.EnvironmentVariables['TMP'] = $code
            $child = [Diagnostics.Process]::Start($info)
            try {
                foreach ($command in $commands) { $child.StandardInput.WriteLine($command) }
                $child.StandardInput.Close()
                $output = $child.StandardOutput.ReadToEnd()
                $child.WaitForExit()
            } finally { $child.Dispose() }
        } else {
            $output = $commands | & $powershell -NoLogo -NoProfile -NonInteractive -File $entry
        }
        $i = 0
        foreach ($line in ($output -split '\r?\n')) {
            if ($line -eq '') { continue }
            $reply = ConvertFrom-Json -InputObject $line
            if ($reply.PSObject.Properties['failure']) { throw ('bridge ' + $Requests[$i].action + ': ' + $reply.failure) }
            $reply
            $i++
        }
    }
}

Describe 'The binary takes over an idle script worker' {
    BeforeEach {
        $state = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        $code = Join-Path $state 'agent-code'
        $null = [IO.Directory]::CreateDirectory($code)
        foreach ($name in @('Binary-Worker.ps1','Bootstrap-Worker.ps1','Windows.ps1','RolesDirectory.ps1','RolesRemote.ps1','Services.ps1','ServiceTargets.ps1',
            'Clock.ps1','Adcs.ps1','Dns.ps1','Wire.ps1','State.ps1','Agent.ps1','HttpSys.cs','WindowsTargets.cs','Secrets.cs','TlsValidation.cs')) {
            [IO.File]::Copy((Join-Path $base $name), (Join-Path $code $name))
        }
        Write-WorkerText (Join-Path $state 'Wire.ps1') "`$script:WorkerV1 = @{ Version = '1'; Agent = '1.1.0' }"
        Write-WorkerText (Join-Path $state 'identity.json') (ConvertTo-Json -Compress @{
            origin = 'https://worker.lab:8444/'; hostname = 'win.lab'; root = ('a' * 64); public_key = ('a' * 64)
            id = 'worker_1'; client = ('b' * 64); receipt = ''; key = ('VernimpWorker-' + ('a' * 32))
        })
        $journal = Open-WorkerJournal $state
        $binding = @{ kind = 'iis'; params = @{ site = 'Default Web Site'; ip = '*'; port = '443'; hostname = '' } }
        foreach ($op in @(
            @{ id = 'op_completed'; written = ('c' * 64); previous = ('d' * 64); status = 'ok'; result = @{} },
            @{ id = 'op_held'; written = ('e' * 64); previous = ('c' * 64); status = 'failed'; result = @{ reason = 'binding_iis_other_changed'; held = $true } },
            @{ id = 'op_rollback'; written = ('c' * 64); previous = ('e' * 64); status = 'ok'; result = @{} }
        )) {
            Add-WorkerJournal $journal @{ phase = 'intent'; id = $op.id }
            Add-WorkerJournal $journal @{ phase = 'effect'; id = $op.id; effect = @{kind = 'bind'; binding = $binding; previous = $op.previous; written = $op.written} }
            Add-WorkerJournal $journal @{ phase = 'result'; id = $op.id; report = @{ id = $op.id; lease = 'lease'; status = $op.status; result = $op.result } }
        }
        Save-WorkerIisHolds $state @(@{ ip = '*'; port = '443'; since = '2026-12-10T05:00:00Z'; reason = 'binding_iis_other_changed'; operation = 'op_held' })
        [IO.File]::AppendAllText((Join-Path $code 'Wire.ps1'), @'

function Read-WorkerRoot { return $null }
'@)
        [IO.File]::AppendAllText((Join-Path $code 'Windows.ps1'), @'

$script:fixtureState = Split-Path -Parent $PSScriptRoot
$script:fixtureLog = Join-Path $script:fixtureState 'scheduler.log'
$script:fixtureIsRestore = [IO.File]::Exists((Join-Path $script:fixtureState 'task.suspended'))
$folder = [Security.SecurityElement]::Escape($script:fixtureState)
$windowsPowerShell = [Security.SecurityElement]::Escape([IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell\v1.0\powershell.exe'))
# Synthetic XML of the 1.1.0 registration. Only absolute paths and dates are
# substituted for the fixture. The ScheduledTasks module returns the alias SYSTEM.
[xml]$definition = @"
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task" version="1.4">
  <RegistrationInfo><URI>\VERNIMP Worker</URI></RegistrationInfo>
  <Triggers><BootTrigger/><TimeTrigger><Repetition><Interval>PT5M</Interval></Repetition><StartBoundary>2026-12-09T18:05:46+01:00</StartBoundary></TimeTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><StartWhenAvailable>true</StartWhenAvailable><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><IdleSettings><Duration>PT10M</Duration><WaitTimeout>PT1H</WaitTimeout><StopOnIdleEnd>true</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings><UseUnifiedSchedulingEngine>true</UseUnifiedSchedulingEngine></Settings>
  <Actions Context="Author"><Exec><Command>$windowsPowerShell</Command><Arguments>-NoLogo -NoProfile -NonInteractive -File "$folder\Bootstrap-Worker.ps1"</Arguments><WorkingDirectory>$folder</WorkingDirectory></Exec></Actions>
</Task>
"@
$script:fixtureTask = [pscustomobject]@{
    TaskName = 'VERNIMP Worker'; TaskPath = '\'; State = 'Running'; Settings = [pscustomobject]@{ Enabled = $true }
    Actions = @([pscustomobject]@{
        Arguments = $definition.Task.Actions.Exec.Arguments
        Execute = $definition.Task.Actions.Exec.Command
        WorkingDirectory = $definition.Task.Actions.Exec.WorkingDirectory
    })
    Principal = [pscustomobject]@{
        UserId = if ([IO.File]::Exists((Join-Path $script:fixtureState 'foreign-task'))) { 'different-user' }
                 elseif ([IO.File]::Exists((Join-Path $script:fixtureState 'use-sid'))) { $definition.Task.Principals.Principal.UserId }
                 else { 'SYSTEM' }
    }
}
$script:fixtureLock = $null
if ($script:fixtureIsRestore) {
    $script:fixtureTask.Settings.Enabled = $false
    $script:fixtureTask.State = 'Disabled'
} elseif (![IO.File]::Exists((Join-Path $script:fixtureState 'binary-mode-test'))) {
    $script:fixtureLock = [IO.File]::Open((Join-Path $script:fixtureState 'instance.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
}
function Get-WorkerDirectory { return $script:fixtureState }
function Assert-WorkerRuntime {}
function Assert-WorkerAdmin {}
function Assert-WorkerSystem {}
function Assert-WorkerAcl {}
function Get-ScheduledTask {
    [CmdletBinding()]param([string]$TaskName, [string]$TaskPath)
    return $script:fixtureTask
}
function Disable-ScheduledTask($InputObject) {
    [IO.File]::AppendAllText($script:fixtureLog, ('disabled' + [Environment]::NewLine))
    $script:fixtureTask.Settings.Enabled = $false
}
function Stop-ScheduledTask($InputObject) {
    [IO.File]::AppendAllText($script:fixtureLog, ('stopped' + [Environment]::NewLine))
    $script:fixtureTask.State = 'Disabled'
}
function Enable-ScheduledTask($InputObject) {
    [IO.File]::AppendAllText($script:fixtureLog, ('enabled' + [Environment]::NewLine))
    $script:fixtureTask.Settings.Enabled = $true
}
function Start-ScheduledTask($TaskName,$TaskPath) {
    [IO.File]::AppendAllText($script:fixtureLog, ('started' + [Environment]::NewLine))
    $script:fixtureTask.State = 'Running'
    throw 'simulated Scheduler reply lost after start'
}
'@)
        [IO.File]::AppendAllText((Join-Path $code 'Clock.ps1'), @'

function New-WorkerClock {
    return @{
        Elapsed = { 0.0 }
        Utc = { [datetime]'2026-12-10T05:00:00Z' }
        Wait = {
            param($Seconds)
            if ($null -ne $script:fixtureLock) {
                $script:fixtureLock.Dispose(); $script:fixtureLock = $null
                [IO.File]::AppendAllText($script:fixtureLog, ('lock released' + [Environment]::NewLine))
            }
        }
    }
}
'@)
    }

    It 'runs standalone diagnostics without entering the service loop, changing state or emitting identity data' {
        $journalHash = Get-WorkerFileHash (Join-Path $state 'journal.jsonl')
        $holdHash = Get-WorkerFileHash (Join-Path $state 'holds.json')
        [IO.File]::AppendAllText((Join-Path $code 'Agent.ps1'), @'

function Get-WorkerCertificates { return ,@() }
function Read-WorkerBindingDiscovery {
    return @{ coverage = @{ personal_store = 'read'; iis = 'unavailable' }; uses = @() }
}
function Invoke-WorkerRequest { throw 'not a service poll' }
'@)
        $output = & $powershell -NoLogo -NoProfile -NonInteractive -File (Join-Path $code 'Binary-Worker.ps1') -Diagnostics
        $LASTEXITCODE | Should -Be 0
        $output | Should -Not -Match 'VernimpWorker|https:|receipt|worker_1|client|public_key'
        $report = ConvertFrom-Json -InputObject $output
        $report.certificates.Count | Should -Be 0
        $report.discovery.coverage.iis | Should -BeExactly 'unavailable'
        Get-WorkerFileHash (Join-Path $state 'journal.jsonl') | Should -BeExactly $journalHash
        Get-WorkerFileHash (Join-Path $state 'holds.json') | Should -BeExactly $holdHash
    }

    It 'dispatches prepare, waits for the running task lock, and keeps the existing journal and holds' {
        $journalHash = Get-WorkerFileHash (Join-Path $state 'journal.jsonl')
        $holdHash = Get-WorkerFileHash (Join-Path $state 'holds.json')
        $reply = Invoke-TestBridge 'prepare'
        $reply | Should -Not -BeNullOrEmpty
        $reply.status | Should -Be 200
        @(Get-Content -LiteralPath (Join-Path $state 'scheduler.log')) | Should -Be @('disabled','stopped','lock released')
        Get-WorkerFileHash (Join-Path $state 'journal.jsonl') | Should -BeExactly $journalHash
        Get-WorkerFileHash (Join-Path $state 'holds.json') | Should -BeExactly $holdHash
    }

    It 'confirms an observed restart after the Scheduler reply is lost' {
        Write-WorkerText (Join-Path $state 'task.suspended') 'disabled by install'
        $reply = Invoke-TestBridge 'restore_task'
        $reply.status | Should -Be 200
        @(Get-Content -LiteralPath (Join-Path $state 'scheduler.log')) | Should -Be @('enabled','started')
        [IO.File]::Exists((Join-Path $state 'task.suspended')) | Should -BeFalse
        [IO.Directory]::Exists($code) | Should -BeFalse
    }

    It 'removes staged code without calling start when no takeover suspended the task' {
        $reply = Invoke-TestBridge 'restore_task'
        $reply.status | Should -Be 204
        [IO.File]::Exists((Join-Path $state 'scheduler.log')) | Should -BeFalse
        [IO.Directory]::Exists($code) | Should -BeFalse
    }

    It 'reports the operation lock contention before suspending anything' {
        $held = Open-WorkerOperationLock $state
        try {
            { Invoke-TestBridge 'prepare' } | Should -Throw -ExpectedMessage 'bridge prepare: worker_operation_lock_busy'
            [IO.File]::Exists((Join-Path $state 'scheduler.log')) | Should -BeFalse
        } finally { $held.Dispose() }
    }

    It 'recognizes the real task and the settled import under the bridge environment' {
        Write-WorkerText (Join-Path $state 'use-sid') 'use the XML principal'
        $path = Join-Path $state 'journal.jsonl'
        [IO.File]::Delete($path)
        $journal = Open-WorkerJournal $state
        for ($i = 0; $i -lt 48; $i++) {
            $id = 'op_' + $i
            Add-WorkerJournal $journal @{ phase = 'intent'; id = $id }
            if ($i -eq 11) {
                Add-WorkerJournal $journal @{
                    phase = 'import_intent'; id = $id; fingerprint = ('a' * 64)
                    key = ('VernimpDelivery-' + ('b' * 32)); had_leaf = $false; prior_key = $null; intermediates = @()
                }
            }
            Add-WorkerJournal $journal @{
                phase = 'result'; id = $id; report = @{ id = $id; lease = 'lease'; status = 'ok'; result = @{} }
            }
        }
        @(Get-Content -LiteralPath $path).Count | Should -Be 97
        $before = Get-WorkerFileHash $path
        (Invoke-TestBridge 'prepare' -BridgeEnvironment).status | Should -Be 200
        Get-WorkerFileHash $path | Should -BeExactly $before
    }

    It 'cleans up staging after refusing a task with a different principal' {
        Write-WorkerText (Join-Path $state 'foreign-task') 'fixture flag'
        { Invoke-TestBridge 'prepare' } | Should -Throw -ExpectedMessage 'bridge prepare: worker_task_not_owned'
        (Invoke-TestBridge 'restore_task').status | Should -Be 204
        [IO.Directory]::Exists($code) | Should -BeFalse
        [IO.File]::Exists((Join-Path $state 'scheduler.log')) | Should -BeFalse
    }

    It 'uses the lease poll mode even when the previous local setting allowed delivery' {
        Write-WorkerText (Join-Path $state 'binary-mode-test') 'use the binary fixture'
        Set-WorkerMode $state $false
        $identity = Get-Content -LiteralPath (Join-Path $state 'identity.json') -Raw | ConvertFrom-Json
        $identity.client = ''
        Write-WorkerText (Join-Path $state 'identity.json') (ConvertTo-Json -InputObject $identity -Compress)
        [IO.File]::AppendAllText((Join-Path $code 'Wire.ps1'), @'

$script:fixturePoll = 0
function Invoke-WorkerRequest($Context, $Route, $Body, $ReportBody, $BudgetMs) {
    if ($Route -eq 'report') { return @{ Status = 204; RetryAfter = 0 } }
    if ($Route -ne 'poll') { throw 'unexpected test request' }
    $script:fixturePoll++
    $mode = @('inspect','deliver','')[$script:fixturePoll - 1]
    return @{ Status = 200; RetryAfter = 0; Mode = $mode; ConsoleUrl = 'https://console.lab'
        SharedBinding = $false; FailureReason = $true; FailureDetail = $true
        Value = [ordered]@{
            id = ('op_mode_' + $script:fixturePoll); lease = 'fixture'; lease_seconds = [long]120
            operation = [ordered]@{
                kind = 'bind'; binding = [ordered]@{
                    kind = 'rdgw'; params = [ordered]@{}
                }
                previous = ''; fingerprint = ('a' * 64)
            }
        }
    }
}
'@)
        [IO.File]::AppendAllText((Join-Path $code 'Agent.ps1'), @'

$script:realWorkerOperation = ${function:Invoke-WorkerOperation}
function Invoke-WorkerOperation($Context, $Lease, $Deadline, $Journal, $Effect) {
    # Delivery is simulated. Inspect uses the reviewed read-only refusal before
    # its binding code can run, even if the request asks to enable delivery.
    if ($Context.ReadOnly) { return (& $script:realWorkerOperation $Context $Lease $Deadline $Journal $Effect) }
    return @{}
}
'@)
        $requests = @(@{ action = 'init' })
        for ($i = 1; $i -le 3; $i++) {
            $poll = @{ action = 'poll'; version = 'test'; budget_ms = 10000 }
            if ($i -eq 2) { $poll.legacy_mode = 'deliver' }
            $requests += @($poll, @{ action = 'execute'; mode = 'deliver'; budget_ms = 10000 },
                @{ action = 'report'; budget_ms = 10000 }, @{ action = 'finish'; budget_ms = 10000 })
        }
        $answers = @(Invoke-TestBridge -Action 'mode fixture' -Requests $requests -BridgeEnvironment)
        $answers[0].legacy_mode | Should -BeExactly 'deliver'
        @($answers[2].failed, $answers[6].failed, $answers[10].failed) | Should -Be @($true,$false,$true)
        [IO.File]::Exists((Join-Path $state 'agent-legacy-mode-sent')) | Should -BeTrue
        $restart = Invoke-TestBridge -Action 'init' -BridgeEnvironment
        $restart.legacy_mode | Should -BeNullOrEmpty
    }

    It 'writes an open service change back only after the console allowed it' {
        Write-WorkerText (Join-Path $state 'binary-mode-test') 'use the binary fixture'
        $identity = Get-Content -LiteralPath (Join-Path $state 'identity.json') -Raw | ConvertFrom-Json
        $identity.client = ''
        Write-WorkerText (Join-Path $state 'identity.json') (ConvertTo-Json -InputObject $identity -Compress)
        # The registry is a file here: one place of a report server has the new certificate, one the old.
        $from = [string[]]@(('bound|a=' + ('1' * 40)), ('bound|b=' + ('1' * 40)), ('http|a=' + ('1' * 40)))
        $to = [string[]]@(('bound|a=' + ('2' * 40)), ('bound|b=' + ('2' * 40)), ('http|a=' + ('2' * 40)))
        $parts = $from[0], $from[1], $to[2] -join "`n"
        Write-WorkerText (Join-Path $state 'selection.fixture') $parts
        [IO.File]::AppendAllText((Join-Path $code 'Agent.ps1'), @'

function Read-WorkerServiceState($Binding, [string[]] $Recorded = @(), [switch] $Local) {
    return @{ Kind = 'reporting_services'; Facts = [string[]]([IO.File]::ReadAllText((Join-Path $directory 'selection.fixture')).Trim() -split "`n") }
}
function Write-WorkerServiceState($State, [string[]] $Goal) { [IO.File]::WriteAllText((Join-Path $directory 'selection.fixture'), ($Goal -join "`n")) }
function Read-WorkerServiceSettings($State) { return '' }
'@)
        [IO.File]::AppendAllText((Join-Path $code 'Wire.ps1'), @'

$script:fixturePoll = 0
function Invoke-WorkerRequest($Context, $Route, $Body, $ReportBody, $BudgetMs) {
    if ($Route -ne 'poll') { throw 'unexpected test request' }
    $script:fixturePoll++
    if ($script:fixturePoll -eq 1) { return @{ Status = 0; RetryAfter = 0 } }
    return @{ Status = 204; RetryAfter = 0; Mode = @('inspect','deliver','deliver','deliver')[$script:fixturePoll - 2]; ConsoleRoles = @('reporting_services','wmsvc','reporting_services','reporting_services')[$script:fixturePoll - 2]; ConsoleUrl = 'https://console.lab' }
}
'@)
        $journal = Open-WorkerJournal $state
        Add-WorkerJournal $journal @{ phase = 'intent'; id = 'op_open' }
        $journal = Open-WorkerJournal $state
        Add-WorkerServiceEvent $journal @{ phase = 'service_intent'; id = 'op_open'; binding = [ordered]@{ kind = 'reporting_services'; params = [ordered]@{ instance = 'SSRS' } }
            previous = ('a' * 64); written = ('b' * 64); from = $from; to = $to; settings = ''; grant = ''; services = @(); stamp = '' }
        $poll = @{ action = 'poll'; version = 'test'; budget_ms = 10000 }
        $answers = @(Invoke-TestBridge -Action 'offline fixture' -Requests @(@{ action = 'init' }, $poll) -BridgeEnvironment)
        $answers[1].status | Should -Be 0
        [IO.File]::ReadAllText((Join-Path $state 'selection.fixture')).Trim() | Should -BeExactly $parts
        @((Open-WorkerJournal $state).RoleBindIntents.Values | Where-Object { $_.id -ceq 'op_open' })[0].held | Should -BeExactly 'binding_service_blocked'
        $settle = @{ action = 'settle'; budget_ms = 10000 }
        # No answer, inspect mode, another role. Each time the settle step itself refuses too.
        $answers = @(Invoke-TestBridge -Action 'refused fixture' -Requests @(@{ action = 'init' }, $poll, $settle, $poll, $settle, $poll, $settle) -BridgeEnvironment)
        @($answers | Where-Object { $_.PSObject.Properties['settle'] -and $_.settle }).Count | Should -Be 0
        [IO.File]::ReadAllText((Join-Path $state 'selection.fixture')).Trim() | Should -BeExactly $parts
        $answers = @(Invoke-TestBridge -Action 'allowed fixture' -Requests @(@{ action = 'init' }, $poll, $poll, $poll, $poll, $settle, $poll) -BridgeEnvironment)
        @($answers[2..4 + 6].settle) | Should -Be @($false, $false, $true, $false)
        [IO.File]::ReadAllText((Join-Path $state 'selection.fixture')).Trim() | Should -BeExactly ($from -join "`n")
        @((Open-WorkerJournal $state).RoleBindIntents.Values | Where-Object { $_.id -ceq 'op_open' }).Count | Should -Be 0
    }

    It 'sends one fixed request per explicit command and keeps the response private' {
        Write-WorkerText (Join-Path $state 'binary-mode-test') 'use the binary fixture'
        [IO.File]::AppendAllText((Join-Path $code 'Agent.ps1'), @'

function Get-WorkerCertificates {
    $item = [pscustomobject]@{ NotAfter = [datetime]'2027-01-01T00:00:00Z' }
    $item | Add-Member ScriptMethod Dispose {}
    return ,@($item)
}
function Find-WorkerCertificate($Certs) { return $Certs[0] }
function Test-WorkerKeyOwner { return $true }
$script:asked = 0
function Invoke-WorkerRequest($Context, $Route, $Body, $ReportBody, $BudgetMs, $RequestTags, [switch] $BinaryAgent, $UpdateId, [switch] $RolledBack, [switch] $Committed, [switch] $RollbackRefused, $Proposal) {
    if ($RequestTags -ceq ('b' * 32)) {
        $sent = New-WorkerCertificateRequest $Context $Body $RequestTags $Proposal
        if ($Route -ceq 'certificate-requests' -and $sent.destination -ceq 'iis' -and $sent.proposal.purpose -ceq 'renewal' -and
            $sent.proposal.selection -ceq ('c' * 64)) { return @{ Status = 202; RetryAfter = 0 } }
        throw 'wrong proposal'
    }
    if ($RequestTags -ceq ('a' * 32)) {
        if ($Route -ceq 'certificate-requests') { return @{ Status = 0; RetryAfter = 0 } }
        if ($Route -ceq 'poll') {
            return @{ Status = 204; RetryAfter = 0; Mode = 'inspect'; ConsoleUrl = ''; RequestStatus = 'approved'
                UpdatePolicy = 'manual'; UpdateAck = ''; RequestDecisions = ($RequestTags + '=declined') }
        }
    }
    if ($Route -ceq 'poll') {
        return @{ Status = 204; RetryAfter = 0; Mode = 'inspect'; ConsoleUrl = ''; RequestCode = 'ABCDEFGHJK'; RequestDestinations = 'auto,iis'; RequestScope = ('d' * 64) }
    }
    if ($Route -ceq 'certificate-requests' -and $Body -ceq 'iis' -and !$ReportBody -and $BudgetMs -eq 8000) {
        return @{ Status = 202; RetryAfter = 0 }
    }
    if ($Route -cne 'certificate-requests' -or $null -ne $Body -or $ReportBody -or $BudgetMs -ne 8000) { throw 'unexpected arguments' }
    $script:asked++
    if ($script:asked -eq 3) { throw 'ABCDEFGHJK' }
    return @{ Status = @(202,409,0,403)[$script:asked-1]; RetryAfter = 0; RequestCode = 'ABCDEFGHJK' }
}
'@)
        $send = @{ action = 'request_certificate'; budget_ms = 8000 }
        $poll = @{ action = 'poll'; version = 'test'; budget_ms = 10000 }
        $requests = @(@{ action = 'init' }, $poll, $send, $send, $send, $send, $poll)
        $before = Get-WorkerFileHash (Join-Path $state 'journal.jsonl')
        $answers = @(Invoke-TestBridge -Action 'send' -Requests $requests -BridgeEnvironment)
        @($answers[1..6].status) | Should -Be @(204,202,409,0,403,204)
        foreach ($answer in $answers[2..5]) {
            @($answer.PSObject.Properties.Name | Sort-Object) | Should -Be @('retry_after','status')
        }
        $log = [IO.File]::ReadAllText((Join-Path $state 'worker.log'))
        $log | Should -Not -Match 'ABCDEFGHJK'
        @([regex]::Matches($log, 'certificate_request_intent')).Count | Should -Be 4
        $log | Should -Match 'certificate_request_unknown'
        Get-WorkerFileHash (Join-Path $state 'journal.jsonl') | Should -BeExactly $before
        $pick = @{ action = 'request_certificate'; budget_ms = 8000; destination = 'iis' }
        $other = @{ action = 'request_certificate'; budget_ms = 8000; destination = 'rdgw' }
        $selected = @(Invoke-TestBridge -Action 'hint' -Requests @(@{ action = 'init' }, $pick, $poll, $other, $pick) -BridgeEnvironment)
        $selected[2].request_destinations | Should -BeExactly 'auto,iis'
        $hint = @{ action = 'request_certificate'; budget_ms = 8000; destination = 'iis'; request_tags = ('b' * 32); proposal = ('renewal:' + ('c' * 64)) }
        $review = @(Invoke-TestBridge -Action 'proposal' -Requests @(@{ action = 'init' }, $hint, $poll, $hint) -BridgeEnvironment)
        $review[2].request_scope | Should -BeExactly ('d' * 64)
        @($review[1..3].status) | Should -Be @(409,204,202)
        [IO.File]::ReadAllText((Join-Path $state 'worker.log')) | Should -Not -Match ('c' * 64)
        @($selected[1..4].status) | Should -Be @(409,204,409,202)
        $tag = 'a' * 32
        $tracked = @{ action = 'request_certificate'; budget_ms = 8000; request_tags = $tag }
        $read = @{ action = 'poll'; version = 'test'; budget_ms = 10000; request_tags = $tag; agent_updates = $true }
        $result = @(Invoke-TestBridge -Action 'tracked' -Requests @(@{ action = 'init' }, $tracked, $read) -BridgeEnvironment)
        $result[1].status | Should -Be 0
        $result[2].request_status | Should -BeExactly 'approved'
        $result[2].request_decisions | Should -BeExactly ($tag + '=declined')
        [IO.File]::ReadAllText((Join-Path $state 'worker.log')) | Should -Not -Match $tag
        $send.mode = 'deliver'
        { Invoke-TestBridge -Action 'extra' -Requests @(@{ action = 'init' }, $send) -BridgeEnvironment } | Should -Throw -ExpectedMessage 'bridge request_certificate: operation_state'
    }

    It 'refuses a certificate request without an identity or during a lease' {
        Write-WorkerText (Join-Path $state 'binary-mode-test') 'use the binary fixture'
        $identity = Get-Content -LiteralPath (Join-Path $state 'identity.json') -Raw | ConvertFrom-Json
        $identity.client = ''
        Write-WorkerText (Join-Path $state 'identity.json') (ConvertTo-Json -InputObject $identity -Compress)
        [IO.File]::AppendAllText((Join-Path $code 'Agent.ps1'), @'

function Invoke-WorkerRequest($Context, $Route) {
    if ($Route -cne 'poll') { throw 'unexpected send' }
    return @{ Status = 200; RetryAfter = 0; Mode = 'inspect'; ConsoleUrl = ''; SharedBinding = $false
        FailureReason = $true; FailureDetail = $true
        Value = [ordered]@{ id = 'op_test'; lease = 'fixture'; lease_seconds = [long]120
            operation = [ordered]@{ kind = 'inventory' } } }
}
'@)
        $init = @{ action = 'init' }
        $send = @{ action = 'request_certificate'; budget_ms = 10000 }
        $poll = @{ action = 'poll'; version = 'test'; budget_ms = 10000 }
        $answers = @(Invoke-TestBridge -Action 'pending' -Requests @($init,$send) -BridgeEnvironment)
        $answers[1].status | Should -Be 401
        { Invoke-TestBridge -Action 'lease' -Requests @($init,$poll,$send) -BridgeEnvironment } | Should -Throw -ExpectedMessage 'bridge request_certificate: control_state'
        [IO.File]::Exists((Join-Path $state 'worker.log')) | Should -BeFalse
    }

    It 'passes a well-formed request code from a successful poll to the binary only' {
        Write-WorkerText (Join-Path $state 'binary-mode-test') 'use the binary fixture'
        $identity = Get-Content -LiteralPath (Join-Path $state 'identity.json') -Raw | ConvertFrom-Json
        $identity.client = ''
        Write-WorkerText (Join-Path $state 'identity.json') (ConvertTo-Json -InputObject $identity -Compress)
        [IO.File]::AppendAllText((Join-Path $code 'Wire.ps1'), @'

function Invoke-WorkerRequest($Context, $Route, $Body, $ReportBody, $BudgetMs, [switch] $BinaryAgent, $UpdateId, [switch] $RolledBack, [switch] $Committed, [switch] $RollbackRefused) {
    if ($Route -cne 'poll') { throw 'unexpected test request' }
    $result = @{ Status = 204; RetryAfter = 0; Mode = 'inspect'; ConsoleUrl = ''; UpdatePolicy = 'manual'; UpdateAck = ''
        SharedBinding = $false; FailureReason = $true; FailureDetail = $true }
    switch -CaseSensitive ($Body.agent_version) {
        'code' { $result.RequestCode = 'ABCDEFGHJK'; $result.RequestStatus = 'pending' }
        'lower' { $result.RequestCode = 'abcdefghjk'; $result.RequestStatus = 'approved extra' }
        'failed' { $result.Status = 503; $result.RequestCode = 'ABCDEFGHJK'; $result.RequestStatus = 'approved' }
        'legacy' { }
        'paused' { $result.RequestStatus = 'declined' }
    }
    return $result
}
'@)
        $requests = @(@{ action = 'init' })
        foreach ($version in @('code','lower','failed','legacy','paused')) {
            $requests += @{ action = 'poll'; version = $version; budget_ms = 10000; agent_updates = $true }
        }
        $answers = @(Invoke-TestBridge -Action 'request code fixture' -Requests $requests -BridgeEnvironment)
        $answers[1].request_code | Should -BeExactly 'ABCDEFGHJK'
        $answers[1].request_status | Should -BeExactly 'pending'
        $answers[5].request_status | Should -BeExactly 'declined'
        $answers[5].PSObject.Properties['request_code'] | Should -BeNullOrEmpty
        $answers[1].mode | Should -BeExactly 'inspect'
        foreach ($i in 2..4) {
            $answers[$i].PSObject.Properties['request_code'] | Should -BeNullOrEmpty
            $answers[$i].PSObject.Properties['request_status'] | Should -BeNullOrEmpty
        }
        $answers[3].status | Should -Be 503
        $answers[4].status | Should -Be 204
        foreach ($name in @('agent-update.log','worker.log')) {
            $log = Join-Path $state $name
            if ([IO.File]::Exists($log)) { [IO.File]::ReadAllText($log) | Should -Not -Match 'ABCDEFGHJK' }
        }
    }

    It 'downloads only a typed software lease and its publisher proof in inspect mode and keeps the worker journal and holds' {
        Write-WorkerText (Join-Path $state 'binary-mode-test') 'use the binary fixture'
        $identity = Get-Content -LiteralPath (Join-Path $state 'identity.json') -Raw | ConvertFrom-Json
        $identity.client = ''
        Write-WorkerText (Join-Path $state 'identity.json') (ConvertTo-Json -InputObject $identity -Compress)
        $before = Get-WorkerFileHash (Join-Path $state 'journal.jsonl')
        [IO.File]::AppendAllText((Join-Path $code 'Wire.ps1'), @'

function Invoke-WorkerRequest($Context, $Route, $Body, $ReportBody, $BudgetMs, [switch] $BinaryAgent, $UpdateId, [switch] $RolledBack, [switch] $Committed, [switch] $RollbackRefused) {
    if ($Route -ceq 'agent' -and $Body.version -ceq '1.2.3' -and $Body.lease -ceq 'wls_fixture') {
        return @{ Status = 200; RetryAfter = 0; AgentSha256 = 'a' * 64; Value = [byte[]]@(1,2,3) }
    }
    if ($Route -ceq 'agent_proof' -and $Body.version -ceq '1.2.3' -and $Body.lease -ceq 'wls_fixture') {
        # Relayed as received: the bridge neither parses nor trusts the proof.
        return @{ Status = 200; RetryAfter = 0; Value = [Text.Encoding]::UTF8.GetBytes('{"manifest":"e30=","signature":"e30="}') }
    }
    if ($Route -cne 'poll' -or !$BinaryAgent) { throw 'unexpected test request' }
    if ($Body.agent_version -ceq '1.2.1') { throw 'binary_poll_payload_invalid' }
    if ($UpdateId -ceq 'wau_refused' -and (!$RollbackRefused -or $Committed -or $RolledBack)) { throw 'rollback refusal flag was dropped or combined with a result' }
    if ($UpdateId -ceq 'wau_fixture' -and !$Committed) { throw 'final commit flag was dropped' }
    $result = @{ Status = 204; RetryAfter = 0; Mode = 'inspect'; ConsoleUrl = ''; UpdatePolicy = 'manual'; UpdateAck = $UpdateId
        SharedBinding = $false; FailureReason = $true; FailureDetail = $true }
    if (!$UpdateId) {
        $result.Status = 200
        $result.RollbackOverrideSha256 = if ($Body.agent_version -ceq '1.2.0') { 'f' * 64 } else { 'a' * 64 }
        # Decode the actual wire field spelling, including the digits in SHA-256.
        $wire = '{"id":"wau_fixture","lease":"wls_fixture","lease_seconds":300,"operation":{"kind":"agent_update","agent_update":{"version":"1.2.3","sha256":"' + ('a' * 64) + '"}}}'
        $result.Value = ConvertFrom-WorkerJson ([Text.Encoding]::UTF8.GetBytes($wire))
    }
    return $result
}
'@)
        $requests = @(@{ action = 'init' }, @{ action = 'poll'; version = '1.2.1'; budget_ms = 10000; agent_updates = $true },
            @{ action = 'poll'; version = '1.2.2'; budget_ms = 10000; agent_updates = $true },
            @{ action = 'agent_proof'; budget_ms = 30000 }, @{ action = 'agent_download'; budget_ms = 240000 }, @{ action = 'finish'; budget_ms = 10000 },
            @{ action = 'poll'; version = '1.2.3'; budget_ms = 10000; agent_updates = $true; update_id = 'wau_fixture'; committed = $true },
            @{ action = 'poll'; version = '1.2.2'; budget_ms = 10000; agent_updates = $true; update_id = 'wau_refused'; rollback_refused = $true },
            @{ action = 'poll'; version = '1.2.0'; budget_ms = 10000; agent_updates = $true })
        $answers = @(Invoke-TestBridge -Action 'software fixture' -Requests $requests -BridgeEnvironment)
        $answers[1].status | Should -Be 0
        $answers[2].mode | Should -BeExactly 'inspect'
        $answers[2].update_policy | Should -BeExactly 'manual'
        $answers[2].update.version | Should -BeExactly '1.2.3'
        $answers[2].update.rollback_override_sha256 | Should -BeExactly ('a' * 64)
        $answers[3].status | Should -Be 200
        $answers[4].status | Should -Be 200
        $answers[6].update_ack | Should -BeExactly 'wau_fixture'
        $answers[7].update_ack | Should -BeExactly 'wau_refused'
        $answers[8].update.rollback_override_sha256 | Should -BeNullOrEmpty
        (Get-Content -LiteralPath (Join-Path $state 'agent-update.log')) | Should -Match '^\S+ worker_poll_payload_invalid$'
        [IO.File]::ReadAllBytes((Join-Path $state 'agent-download.bin')) | Should -Be @(1,2,3)
        [IO.File]::ReadAllText((Join-Path $state 'agent-proof.json')) | Should -BeExactly '{"manifest":"e30=","signature":"e30="}'
        Get-WorkerFileHash (Join-Path $state 'journal.jsonl') | Should -BeExactly $before
        @(Read-WorkerIisHolds $state).Count | Should -Be 1
    }
}
