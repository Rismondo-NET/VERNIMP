#Requires -Version 5.1
# The shell of the test writes the journal, the holds, the mode and the lock with the functions of the product; the bridge
# in Windows PowerShell 5.1 has to go on from there, and back. In both shells: this is where their formats meet.
BeforeAll { Set-StrictMode -Version 3; . "$PSScriptRoot/fixtures/Takeover.ps1" }

Describe 'The binary goes on from the state of the script worker' {
    BeforeEach {
        $state = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        $code = Join-Path $state 'agent-code'
        New-TestTakeover $state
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
        @(Read-WorkerIisHolds $state).Count | Should -Be 1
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

    It 'finishes an interrupted change of the trusted roots only after the console allowed it' {
        Write-WorkerText (Join-Path $state 'binary-mode-test') 'use the binary fixture'
        $identity = Get-Content -LiteralPath (Join-Path $state 'identity.json') -Raw | ConvertFrom-Json
        $identity.client = ''
        Write-WorkerText (Join-Path $state 'identity.json') (ConvertTo-Json -InputObject $identity -Compress)
        $receipt = Join-Path $state 'roots.json'
        [IO.File]::WriteAllText($receipt, '{"roots":[{"fingerprint":"' + ('a' * 64) + '","mark":"Added by VERNIMP 0123456789abcdef","state":"removing"}]}')
        # The trusted roots of the computer that runs the test are not touched.
        [IO.File]::AppendAllText((Join-Path $code 'Agent.ps1'), @'

function Complete-WorkerRootTrust($Directory, $MayWrite) { Set-WorkerRootReceipt $Directory ('a' * 64) '' '' }
'@)
        [IO.File]::AppendAllText((Join-Path $code 'Wire.ps1'), @'

$script:fixturePoll = 0
function Invoke-WorkerRequest($Context, $Route, $Body, $ReportBody, $BudgetMs) {
    if ($Route -ne 'poll') { throw 'unexpected test request' }
    $script:fixturePoll++
    return @{ Status = 204; RetryAfter = 0; Mode = @('inspect','deliver','deliver')[$script:fixturePoll - 1]; ConsoleRoles = ''; ConsoleUrl = 'https://console.lab' }
}
'@)
        $poll = @{ action = 'poll'; version = 'test'; budget_ms = 10000 }
        $settle = @{ action = 'settle'; budget_ms = 10000 }
        $answers = @(Invoke-TestBridge -Action 'inspect fixture' -Requests @(@{ action = 'init' }, $poll, $settle) -BridgeEnvironment)
        $answers[1].settle | Should -BeFalse
        [IO.File]::ReadAllText($receipt) | Should -Match 'removing'
        $answers = @(Invoke-TestBridge -Action 'deliver fixture' -Requests @(@{ action = 'init' }, $poll, $poll, $settle, $poll) -BridgeEnvironment)
        @($answers[1, 2, 4].settle) | Should -Be @($false, $true, $false)
        [IO.File]::ReadAllText($receipt) | Should -Not -Match 'removing'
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
}
