#Requires -Version 5.1
# Run the bridge against a disposable legacy tree and a Scheduler stand-in. The bridge is always Windows PowerShell 5.1,
# so this file runs there only. What the shell of the test hands over itself is in Binary-Journal.
BeforeAll { Set-StrictMode -Version 3; . "$PSScriptRoot/fixtures/Takeover.ps1" }

Describe 'The binary takes over an idle script worker' {
    BeforeEach {
        $state = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        $code = Join-Path $state 'agent-code'
        New-TestTakeover $state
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

    It 'keeps unrecognized files and staged code together until the administrator moves the file' {
        $note = Join-Path $code 'notes.txt'
        [IO.File]::WriteAllText($note, 'keep')
        { Invoke-TestBridge 'restore_task' } | Should -Throw -ExpectedMessage 'bridge restore_task: worker_legacy_cleanup_failed'
        [IO.File]::ReadAllText($note) | Should -BeExactly 'keep'
        [IO.File]::Exists((Join-Path $code 'Binary-Worker.ps1')) | Should -BeTrue
        [IO.File]::Delete($note)
        (Invoke-TestBridge 'restore_task').status | Should -Be 204
    }

    It 'cleans up staging after refusing a task with a different principal' {
        Write-WorkerText (Join-Path $state 'foreign-task') 'fixture flag'
        { Invoke-TestBridge 'prepare' } | Should -Throw -ExpectedMessage 'bridge prepare: worker_task_not_owned'
        (Invoke-TestBridge 'restore_task').status | Should -Be 204
        [IO.Directory]::Exists($code) | Should -BeFalse
        [IO.File]::Exists((Join-Path $state 'scheduler.log')) | Should -BeFalse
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
        $answers[8].update.PSObject.Properties['rollback_override_sha256'] | Should -BeNullOrEmpty
        (Get-Content -LiteralPath (Join-Path $state 'agent-update.log')) | Should -Match '^\S+ worker_poll_payload_invalid$'
        [IO.File]::ReadAllBytes((Join-Path $state 'agent-download.bin')) | Should -Be @(1,2,3)
        [IO.File]::ReadAllText((Join-Path $state 'agent-proof.json')) | Should -BeExactly '{"manifest":"e30=","signature":"e30="}'
        Get-WorkerFileHash (Join-Path $state 'journal.jsonl') | Should -BeExactly $before
        @(Read-WorkerIisHolds $state).Count | Should -Be 1
    }
}
