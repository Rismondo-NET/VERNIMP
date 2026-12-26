BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Clock.ps1"
    . "$base/Wire.ps1"
    . "$base/State.ps1"
    . "$base/Windows.ps1"
    . "$base/ServiceTargets.ps1"
    . "$base/Agent.ps1"
}

Describe 'Worker failure reason coverage' {
    It 'classifies and logs every named operation refusal' {
        $functions = @{}
        foreach ($file in @('Agent.ps1','Windows.ps1','RolesDirectory.ps1','RolesRemote.ps1','Services.ps1','ServiceTargets.ps1','Dns.ps1','Bootstrap-Worker.ps1','Wire.ps1','State.ps1','Clock.ps1')) {
            $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $base $file), [ref]$null, [ref]$null)
            foreach ($node in $ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
                $functions[$node.Name] = $node.Body
            }
        }
        $seen = [Collections.Generic.HashSet[string]]::new()
        $codes = [Collections.Generic.HashSet[string]]::new()
        # Get-WorkerRoleReport returns a policy source or local veto. A throw
        # with any of these names still needs a classified refusal.
        $stateWords = @('unreadable','none','on','off','delivery','keep','local','managed','blocked')
        # These return only the state of a service or its settings. A throw in them still counts.
        $stateFunctions = @('Compare-WorkerServiceState','Get-WorkerSqlTopology','Restart-WorkerServices')
        function Add-ReachableRefusals([string] $Name) {
            if (!$functions.ContainsKey($Name) -or !$seen.Add($Name)) { return }
            $body = $functions[$Name]
            foreach ($node in $body.FindAll({
                param($n)
                $n -is [Management.Automation.Language.ThrowStatementAst] -or $n -is [Management.Automation.Language.ReturnStatementAst]
            }, $true)) {
                # Literal throws, including code:detail producers, and helper return codes
                # that callers throw dynamically. Only the known helper state words are exempt.
                if ($node.Extent.Text -cmatch '^(throw|return)\s+\(?[''"]([a-z][a-z0-9_]*)(?:[''"]|:)') {
                    if ($Matches[1] -ceq 'throw' -or ($Matches[2] -cnotin $stateWords -and $Name -cnotin $stateFunctions)) { [void]$codes.Add($Matches[2]) }
                } elseif ($node.Extent.Text -cmatch '^throw\s+\(?\$([a-zA-Z_][a-zA-Z0-9_]*)(?:\))?$') {
                    $variable = $Matches[1]
                    # Check all literal assignments in this function, including branches.
                    foreach ($assignment in $body.FindAll({
                        param($n)
                        $n -is [Management.Automation.Language.AssignmentStatementAst] -and
                            $n.Operator -eq [Management.Automation.Language.TokenKind]::Equals -and
                            $n.Left -is [Management.Automation.Language.VariableExpressionAst]
                    }, $true)) {
                        if ($assignment.Left.VariablePath.UserPath -ieq $variable -and
                            $assignment.Right.Extent.Text -cmatch '^\(?[''"]([a-z][a-z0-9_]*)(?:[''"]|:)') {
                            [void]$codes.Add($Matches[1])
                        }
                    }
                }
            }
            foreach ($call in $body.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] }, $true)) {
                $next = $call.GetCommandName()
                # Provider failures are isolated by the per-provider catch and
                # become coverage states. Discovery.Tests exercises this boundary.
                if ($Name -eq 'Read-WorkerBindingDiscovery' -and $next -eq 'Read-WorkerProviderUses') { continue }
                # A permission that cannot be withdrawn after the setup it was for is logged there
                # and does not change the result. LdapsInitialization.Tests exercises this.
                if ($Name -eq 'Close-WorkerInitializeConsent' -and $next -eq 'Remove-WorkerInitializeConsent') { continue }
                if ($next) { Add-ReachableRefusals $next }
            }
        }
        Add-ReachableRefusals 'Invoke-WorkerOperation'
        # The outcome of a service change is handed on as a value and thrown by its caller.
        foreach ($match in [regex]::Matches($functions['Complete-WorkerServiceChange'].Extent.Text, '''(binding_[a-z_]+[a-z])''')) { [void]$codes.Add($match.Groups[1].Value) }
        foreach ($reason in $script:WorkerServiceHoldReasons) { [void]$codes.Add($reason) }
        # These are added as post-write checks and thrown together. TLS validation returns
        # its fixed codes through the request helper rather than throwing PowerShell literals.
        foreach ($match in [regex]::Matches($functions['Set-WorkerBindingHash'].Extent.Text, '\$problems \+= ''([a-z0-9_]+)''')) {
            [void]$codes.Add($match.Groups[1].Value)
        }
        foreach ($match in [regex]::Matches([IO.File]::ReadAllText((Join-Path $base 'TlsValidation.cs')), '"(tls_[a-z0-9_]+)"')) {
            [void]$codes.Add($match.Groups[1].Value)
        }
        foreach ($match in [regex]::Matches([IO.File]::ReadAllText((Join-Path $base 'HttpSys.cs')), '"(binding_[a-z0-9_]+)"')) {
            [void]$codes.Add($match.Groups[1].Value)
        }
        # A failed durable journal write or an unresolved import must restart recovery.
        # The poll and update paths never run a lease. An unusable folder becomes
        # binding_rdp_key_file before it can leave the RDP key lookup.
        $excluded = @('journal_incomplete','journal_invalid','journal_fault','pfx_rollback_uncertain',
            'binary_poll_payload_invalid','protocol_agent_hash','worker_system_path_unavailable')
        $missing = @(foreach ($code in $codes) {
            if ($code -cin $excluded) { continue }
            if ((ConvertTo-WorkerFailure $code 'bind').Code -cne $code) { $code }
        })
        ($missing -join ', ') | Should -BeExactly ''
        $log = New-WorkerContext $TestDrive $null $null (New-WorkerClock)
        foreach ($code in $codes) {
            if ($code -cnotin $excluded) { Write-WorkerLog $log $code }
        }
    }

    It 'reports only the platform exception type for <case>' -TestCases @(
        @{ case = 'bind'; kind = 'bind'; code = 'binding_failed'; type = 'System.UnauthorizedAccessException' }
        @{ case = 'import'; kind = 'import_pfx'; code = 'pfx_failed'; type = 'System.UnauthorizedAccessException' }
        @{ case = 'read'; kind = 'read_binding'; code = 'operation_failed'; type = 'System.UnauthorizedAccessException' }
        @{ case = 'a typed exception whose message resembles a refusal'; kind = 'read_binding'; code = 'operation_failed'; type = 'System.Management.Automation.RuntimeException' }
    ) {
        Mock Invoke-WorkerOperation {
            if ($type -ceq 'System.Management.Automation.RuntimeException') {
                throw [Management.Automation.RuntimeException]::new('binding_site_missing')
            }
            throw [InvalidOperationException]::new('wrapper with credential', [UnauthorizedAccessException]::new('C:\secret-sentinel'))
        }
        $dir = [IO.Directory]::CreateDirectory((Join-Path $TestDrive ([Guid]::NewGuid().ToString('N')))).FullName
        $ctx = New-WorkerContext $dir $null $null (New-WorkerClock)
        $ctx.FailureReason = $true
        $ctx.FailureDetail = $true
        $journal = Open-WorkerJournal $dir
        $lease = @{ id = 'op_' + $kind; lease = 'lease'; operation = @{ kind = $kind; binding = @{ kind = 'rdgw' } } }
        $report = New-WorkerLeaseReport $ctx $journal $lease 120
        $report.result.reason | Should -BeExactly $code
        $report.result.detail | Should -BeExactly $type
        $log = Get-Content -Raw (Join-Path $dir 'worker.log')
        $log | Should -Match ([regex]::Escape($code + ':' + $type))
        ($log + [IO.File]::ReadAllText($journal.Path)) | Should -Not -Match 'credential|secret-sentinel|binding_site_missing'
    }

    It 'logs an unlisted string code without attaching an exception type or sending the code' {
        Mock Invoke-WorkerOperation { throw 'unlisted_operation_refusal' }
        $dir = [IO.Directory]::CreateDirectory((Join-Path $TestDrive ([Guid]::NewGuid().ToString('N')))).FullName
        $ctx = New-WorkerContext $dir $null $null (New-WorkerClock)
        $ctx.FailureReason = $true
        $ctx.FailureDetail = $true
        $journal = Open-WorkerJournal $dir
        $lease = @{ id = 'op_unlisted'; lease = 'lease'; operation = @{ kind = 'read_binding'; binding = @{ kind = 'rdgw' } } }
        $report = New-WorkerLeaseReport $ctx $journal $lease 120
        $report.result.reason | Should -BeExactly 'operation_failed'
        $report.result.ContainsKey('detail') | Should -BeFalse
        (Get-Content -Raw (Join-Path $dir 'worker.log')) | Should -Match 'operation_failed:unlisted_operation_refusal'
        (Get-Content -Raw $journal.Path) | Should -Not -Match 'unlisted_operation_refusal|RuntimeException'
    }

    It 'omits a free-text string throw from the log and report' {
        Mock Invoke-WorkerOperation { throw 'failure reading C:\secret-sentinel' }
        $dir = [IO.Directory]::CreateDirectory((Join-Path $TestDrive ([Guid]::NewGuid().ToString('N')))).FullName
        $ctx = New-WorkerContext $dir $null $null (New-WorkerClock)
        $ctx.FailureReason = $true
        $ctx.FailureDetail = $true
        $journal = Open-WorkerJournal $dir
        $lease = @{ id = 'op_free_text'; lease = 'lease'; operation = @{ kind = 'read_binding'; binding = @{ kind = 'rdgw' } } }
        $report = New-WorkerLeaseReport $ctx $journal $lease 120
        $report.result.reason | Should -BeExactly 'operation_failed'
        $report.result.ContainsKey('detail') | Should -BeFalse
        ((Get-Content -Raw (Join-Path $dir 'worker.log')) + (Get-Content -Raw $journal.Path)) | Should -Not -Match 'secret-sentinel|RuntimeException'
    }
}
