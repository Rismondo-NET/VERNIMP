BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Clock.ps1"
    . "$base/Wire.ps1"
    . "$base/State.ps1"
    . "$base/Windows.ps1"
    . "$base/Agent.ps1"
    Initialize-WorkerTls

    function New-RoleTestLeaf([byte] $Number) {
        $hash = [byte[]]::new(20)
        $hash[0] = $Number
        $leaf = [pscustomobject]@{
            RawData = [byte[]]@($Number); HasPrivateKey = $true; Hash = $hash
            Thumbprint = [BitConverter]::ToString($hash).Replace('-', '')
        }
        $leaf | Add-Member ScriptMethod GetCertHash { return ,$this.Hash }
        $leaf | Add-Member ScriptMethod Dispose {}
        return $leaf
    }
    function New-RoleTestLease([string] $Id, $Operation) {
        $json = ConvertTo-Json -Compress -Depth 8 @{ id = $Id; lease = 'lease_test'; lease_seconds = 120; operation = $Operation }
        return ,(ConvertFrom-WorkerJson ($script:WorkerUtf8.GetBytes($json)))
    }
    function Invoke-RoleTestBind([string] $Id, [string] $Before, [string] $After) {
        $lease = New-RoleTestLease $Id @{ kind = 'bind'; binding = $binding; previous = $Before; fingerprint = $After }
        Assert-WorkerLease $lease
        return New-WorkerLeaseReport $ctx $journal $lease 120
    }
    function Read-RoleTestBinding {
        $lease = New-RoleTestLease 'op_read' @{ kind = 'read_binding'; binding = $binding }
        Assert-WorkerLease $lease
        return New-WorkerLeaseReport $ctx $journal $lease 120
    }
    function New-RoleEntry($Leaf, [string] $Owner, [string] $Name = '0.0.0.0', [string] $Mode = 'ip') {
        [pscustomobject]@{ Mode = $Mode; Name = $Name; AppId = $Owner; Store = 'MY'; Policy = 'same'; Found = $true; Hash = $Leaf.GetCertHash() }
    }
    function Add-RoleTestLdapsIntent([string] $Id, [string] $Before, [string] $After) {
        Add-WorkerJournal $journal @{ phase = 'intent'; id = $Id }
        [void]$journal.Seen.Add($Id)
        Add-WorkerRoleEvent $journal @{
            phase = 'bind_intent'; id = $Id; binding = $binding; previous = $Before; written = $After; scope = ''
        }
    }
}

Describe 'New role selectors and binding writes' {
    BeforeEach {
        $directory = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        [void][IO.Directory]::CreateDirectory($directory)
        Save-WorkerRoleConsent $directory
        $ctx = New-WorkerContext $directory $null $null @{ Elapsed = { 0.0 }; Utc = { [datetime]'2026-12-10T00:00:00Z' } }
        $ctx.ReadOnly = $false
        $ctx.FailureReason = $true
        $journal = Open-WorkerJournal $directory
        $script:old = New-RoleTestLeaf 1
        $script:new = New-RoleTestLeaf 2
        $script:active = $script:old
        $script:oldFp = Get-WorkerSha256 $old.RawData
        $script:newFp = Get-WorkerSha256 $new.RawData
        $journal.Imported[$newFp] = @{ Key = 'test-key' }
        $script:refuse = $false
        $script:lost = $false
        Mock Get-WorkerCertificates { $script:old; $script:new }
        Mock Get-WorkerLoggingPolicy { @{} }
        Mock Get-WorkerLoggingRefusal { '' }
        Mock Test-WorkerDeliveryKey { $true }
        Mock Assert-WorkerServingCertificate {}
        Mock Assert-WorkerCertificateValidity {}
        Mock Assert-WorkerKeyMatch {}
    }

    Context 'Named WinRM HTTPS listener' {
        BeforeEach {
            $binding = @{ kind = 'winrm_https'; params = @{ address = 'IP:192.0.2.3' } }
            Mock Get-WorkerGatewayState { @{ Present = $false } }
            Mock Get-Service {}
            Mock Get-WorkerHttpSysPortEntries { New-RoleEntry $script:active $script:WorkerWinRMAppId '192.0.2.3' }
            Mock Get-WSManInstance {
                [pscustomobject]@{ Address = 'IP:192.0.2.3'; Transport = 'HTTPS'; Port = '5986'; CertificateThumbprint = $script:active.Thumbprint }
                [pscustomobject]@{ Address = 'IP:192.0.2.3'; Transport = 'HTTP'; CertificateThumbprint = '' }
                [pscustomobject]@{ Address = '*'; Transport = 'HTTPS'; CertificateThumbprint = 'F' * 40 }
            }
            Mock Set-WSManInstance {
                if ($script:refuse) { throw 'provider-private-text-that-must-not-be-reported' }
                $script:active = if ($ValueSet.CertificateThumbprint -ceq $script:new.Thumbprint) { $script:new } else { $script:old }
                if ($script:lost) { throw 'provider-private-text-that-must-not-be-reported' }
            }
        }
        It 'reads, writes only the exact HTTPS listener property, and rolls back' {
            (Read-RoleTestBinding).result.fingerprint | Should -BeExactly $oldFp
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
            (Invoke-RoleTestBind 'op_rollback' $newFp $oldFp).status | Should -BeExactly 'ok'
            Should -Invoke Set-WSManInstance -Times 2 -Exactly -ParameterFilter {
                $ResourceURI -ceq 'winrm/config/Listener' -and $SelectorSet.Count -eq 2 -and $SelectorSet.Address -ceq 'IP:192.0.2.3' -and
                $SelectorSet.Transport -ceq 'HTTPS' -and $ValueSet.Count -eq 1 -and $ValueSet.ContainsKey('CertificateThumbprint')
            }
            Should -Invoke Get-WorkerHttpSysPortEntries -Times 2 -Exactly -ParameterFilter { $Port -eq 5986 }
        }
        It 'refuses a shared wildcard HTTPS port with <sharing>' -ForEach @(
            @{ sharing = 'a foreign owner' }
            @{ sharing = 'a WinRM registration with a different certificate' }
            @{ sharing = 'a non-SNI IIS binding' }
            @{ sharing = 'a configured SSTP listener' }
            @{ sharing = 'an RD Gateway' }
        ) {
            $binding.params.address = '*'
            Mock Get-WSManInstance {
                [pscustomobject]@{ Address = '*'; Transport = 'HTTPS'; Port = '443'; CertificateThumbprint = $script:active.Thumbprint }
            }
            Mock Get-WorkerHttpSysPortEntries { New-RoleEntry $script:active $script:WorkerWinRMAppId }
            switch ($sharing) {
                'a foreign owner' {
                    Mock Get-WorkerHttpSysPortEntries { New-RoleEntry $script:active $script:WorkerSstpAppId }
                }
                'a WinRM registration with a different certificate' {
                    Mock Get-WorkerHttpSysPortEntries { New-RoleEntry $script:new $script:WorkerWinRMAppId }
                }
                'a non-SNI IIS binding' {
                    Mock Get-Service { [pscustomobject]@{ Name = 'W3SVC' } }
                    Mock Open-WorkerIis {
                        $https = [pscustomobject]@{ Protocol = 'https'; BindingInformation = '*:443:portal.lab.example'; SslFlags = 0 }
                        $manager = [pscustomobject]@{ Sites = @([pscustomobject]@{ Bindings = @($https) }) }
                        $manager | Add-Member ScriptMethod Dispose {}
                        return $manager
                    }
                }
                'a configured SSTP listener' {
                    Mock Get-Service { [pscustomobject]@{ Name = 'RemoteAccess'; Status = 'Running' } }
                    Mock Test-Path { $true } -ParameterFilter { $LiteralPath -like '*\SstpSvc\Parameters' }
                    Mock Get-ItemProperty { [pscustomobject]@{ UseHTTPS = 1; Sha256CertificateHash = [byte[]]::new(32) } } -ParameterFilter { $LiteralPath -like '*\SstpSvc\Parameters' }
                }
                'an RD Gateway' {
                    Mock Get-WorkerGatewayState { @{ Present = $true; Configured = $true } }
                    Mock Get-WorkerGatewayPorts { @{ Http = 443; Rpc = 444 } }
                }
            }
            (Invoke-RoleTestBind 'op_shared' $oldFp $newFp).result.reason | Should -BeExactly 'binding_winrm_shared_port'
            Should -Invoke Set-WSManInstance -Times 0 -Exactly
            Should -Invoke Get-WorkerHttpSysPortEntries -Times 1 -Exactly -ParameterFilter { $Port -eq 443 }
            $journal.RoleBindIntents.Count | Should -Be 0
        }
        It 'allows port 443 when RRAS is <status> and the SSTP certificate hash has <length> bytes' -ForEach @(
            @{ status = 'Running'; length = 0 }
            @{ status = 'Stopped'; length = 32 }
        ) {
            $binding.params.address = '*'
            Mock Get-WSManInstance {
                [pscustomobject]@{ Address = '*'; Transport = 'HTTPS'; Port = '443'; CertificateThumbprint = $script:active.Thumbprint }
            }
            Mock Get-WorkerHttpSysPortEntries { New-RoleEntry $script:active $script:WorkerWinRMAppId }
            Mock Get-Service { throw 'unrelated service could not be enumerated' }
            Mock Get-Service { [pscustomobject]@{ Name = 'RemoteAccess'; Status = $status } } -ParameterFilter {
                'RemoteAccess' -in $Name -and @($Name | Where-Object { $_ -notin @('W3SVC','RemoteAccess','SstpSvc') }).Count -eq 0
            }
            Mock Test-Path { $true } -ParameterFilter { $LiteralPath -like '*\SstpSvc\Parameters' }
            Mock Get-ItemProperty { [pscustomobject]@{ UseHTTPS = 1; Sha256CertificateHash = [byte[]]::new($length) } } -ParameterFilter { $LiteralPath -like '*\SstpSvc\Parameters' }
            (Invoke-RoleTestBind 'op_unused_sstp' $oldFp $newFp).status | Should -BeExactly 'ok'
            Should -Invoke Set-WSManInstance -Times 1 -Exactly
        }
        It 'refuses a missing selector before any write' {
            $binding.params.address = 'IP:192.0.2.4'
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_winrm_listener_missing'
            Should -Invoke Set-WSManInstance -Times 0 -Exactly
        }
        It 'refuses duplicate HTTPS listeners for the same selector' {
            Mock Get-WSManInstance {
                foreach ($i in 1..2) {
                    [pscustomobject]@{ Address = 'IP:192.0.2.3'; Transport = 'HTTPS'; CertificateThumbprint = $script:old.Thumbprint }
                }
            }
            (Invoke-RoleTestBind 'op_duplicate' $oldFp $newFp).result.reason | Should -BeExactly 'binding_winrm_listener_missing'
            Should -Invoke Set-WSManInstance -Times 0 -Exactly
        }
        It 'records intent, reconciles a committed update after reopening, and preserves rollback' {
            $script:lost = $true
            $report = Invoke-RoleTestBind 'op_deliver' $oldFp $newFp
            $report.result.reason | Should -BeExactly 'binding_winrm_set_failed'
            [IO.File]::ReadAllText($journal.Path) | Should -Not -Match 'provider-private-text'
            $journal = Open-WorkerJournal $directory
            $journal.RoleBindIntents['winrm_https|IP:192.0.2.3'].previous | Should -BeExactly $oldFp
            (Read-RoleTestBinding).result.fingerprint | Should -BeExactly $newFp
            $script:lost = $false
            (Invoke-RoleTestBind 'op_repeat' $oldFp $newFp).status | Should -BeExactly 'ok'
            Should -Invoke Set-WSManInstance -Times 1 -Exactly
            $journal = Open-WorkerJournal $directory
            $journal.RoleBindIntents.Count | Should -Be 0
            $journal.Previous['winrm_https|IP:192.0.2.3'] | Should -BeExactly $oldFp
            (Invoke-RoleTestBind 'op_rollback' $newFp $oldFp).status | Should -BeExactly 'ok'
        }
        It 'requires local consent for a new role even with the legacy delivery mode enabled' {
            Set-WorkerMode $directory $false
            [IO.File]::Delete((Join-Path $directory 'delivery-consent.json'))
            (Read-RoleTestBinding).result.fingerprint | Should -BeExactly $oldFp
            (Invoke-RoleTestBind 'op_refused' $oldFp $newFp).result.reason | Should -BeExactly 'worker_role_consent_required'
            Should -Invoke Set-WSManInstance -Times 0 -Exactly
            Save-WorkerRoleConsent $directory
            (Invoke-RoleTestBind 'op_consented' $oldFp $newFp).status | Should -BeExactly 'ok'
        }
        It 'refuses WinRM when the local consent names only different kinds' {
            Write-WorkerText (Join-Path $directory 'delivery-consent.json') '{"version":"1.1.19","kinds":["iis","rdgw"]}'
            (Invoke-RoleTestBind 'op_refused' $oldFp $newFp).result.reason | Should -BeExactly 'worker_role_consent_required'
            Should -Invoke Set-WSManInstance -Times 0 -Exactly
        }
        It 'requires read-back after the provider reports success without changing WinRM' {
            Mock Set-WSManInstance {}
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_readback_mismatch'
            (Open-WorkerJournal $directory).RoleBindIntents.Count | Should -Be 1
        }
        It 'keeps the main journal readable by the 1.1.14 reader with an interrupted and then reconciled role' {
            $legacyReader = Join-Path $PSScriptRoot 'fixtures/Read-Journal114.ps1'
            $script:lost = $true
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_winrm_set_failed'
            $legacy = & $legacyReader $directory
            $legacy.Seen.Contains('op_deliver') | Should -BeTrue
            $legacy.Written.Count | Should -Be 0
            $journal = Open-WorkerJournal $directory
            $journal.RoleBindIntents.Count | Should -Be 1
            $script:lost = $false
            (Invoke-RoleTestBind 'op_retry' $oldFp $newFp).status | Should -BeExactly 'ok'
            $legacy = & $legacyReader $directory
            $legacy.Seen.Contains('op_retry') | Should -BeTrue
            $legacy.Written.Count | Should -Be 0
            $journal = Open-WorkerJournal $directory
            $journal.Written['winrm_https|IP:192.0.2.3'] | Should -BeExactly $newFp
            $journal.RoleBindIntents.Count | Should -Be 0

            Add-WorkerJournal $journal @{ phase = 'bind_intent'; id = 'op_deliver' }
            { & $legacyReader $directory } | Should -Throw '*journal_invalid*'
            $exclusive = [IO.File]::Open($journal.Path, 'Open', 'ReadWrite', 'None')
            $exclusive.Dispose()
        }
        It 'preserves the previous selection when the provider refused before writing' {
            $script:refuse = $true
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_winrm_set_failed'
            (Read-RoleTestBinding).result.fingerprint | Should -BeExactly $oldFp
            $journal.Written.Count | Should -Be 0
        }
        It 'keeps the previous completed rollback available after a later intent never selected its leaf' {
            $script:newer = New-RoleTestLeaf 3
            $newerFp = Get-WorkerSha256 $newer.RawData
            Mock Get-WorkerCertificates { $script:old; $script:new; $script:newer }
            $journal.Imported[$newerFp] = @{ Key = 'test-key' }
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
            $script:refuse = $true
            (Invoke-RoleTestBind 'op_unapplied' $newFp $newerFp).result.reason | Should -BeExactly 'binding_winrm_set_failed'
            $journal = Open-WorkerJournal $directory
            $script:refuse = $false
            (Invoke-RoleTestBind 'op_rollback' $newFp $oldFp).status | Should -BeExactly 'ok'
            $active.Thumbprint | Should -BeExactly $old.Thumbprint
        }
        It 'refuses to relink a broken imported key recorded on a role' {
            $journal.Written['winrm_https|IP:192.0.2.3'] = $newFp
            Mock Assert-WorkerKeyMatch { throw 'no private key' }
            Mock Invoke-WorkerRequest { throw 'unexpected artifact request' }
            $lease = @{ id = 'op_import'; lease = 'lease_test'; operation = @{ kind = 'import_pfx'; fingerprint = $newFp } }
            (New-WorkerLeaseReport $ctx $journal $lease 120).result.reason | Should -BeExactly 'import_leaf_selected'
            Should -Invoke Invoke-WorkerRequest -Times 0 -Exactly
        }
    }

    Context 'NTDS service store and local LDAPS selection' {
        BeforeEach {
            $binding = @{ kind = 'ldaps'; params = @{ dc_fqdn = 'dc.lab.example' } }
            $script:ntds = [pscustomobject]@{ Certificates = @($script:old) }
            $script:ntds | Add-Member ScriptMethod Add { param($Certificate) $this.Certificates = @($this.Certificates) + @($Certificate) }
            $script:ntds | Add-Member ScriptMethod Remove { param($Certificate) $this.Certificates = @($this.Certificates | Where-Object Thumbprint -CNE $Certificate.Thumbprint) }
            $script:ntds | Add-Member ScriptMethod Dispose {}
            Mock Open-WorkerNtdsStore { return $script:ntds }
            Mock Get-Service { [pscustomobject]@{ Status = 'Running' } } -ParameterFilter { $Name -ceq 'NTDS' }
            Mock Get-WorkerLocalFqdn { 'dc.lab.example' }
            Mock Read-WorkerLocalLdaps { return ,$script:active.GetCertHash() }
            Mock Assert-WorkerLdapsName {}
            Mock Update-WorkerLdapsSelection {
                if ($Fqdn -cne 'dc.lab.example') { throw 'unexpected DC selector' }
                if (!$script:refuse) { $script:active = $script:ntds.Certificates[0] }
                if ($script:lost -or $script:refuse) { throw 'binding_ldaps_refresh_failed' }
            }
        }
        It 'rotates precisely one NTDS context with no service restart and restores the previous context' {
            (Read-RoleTestBinding).result.fingerprint | Should -BeExactly $oldFp
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
            $ntds.Certificates.Count | Should -Be 1
            $ntds.Certificates[0].Thumbprint | Should -BeExactly $new.Thumbprint
            (Invoke-RoleTestBind 'op_restore' $newFp $oldFp).status | Should -BeExactly 'ok'
            $ntds.Certificates[0].Thumbprint | Should -BeExactly $old.Thumbprint
            Should -Invoke Update-WorkerLdapsSelection -Times 4 -Exactly
        }
        It 'requires a matching 636 leaf before accepting an already selected managed leaf' {
            (Invoke-RoleTestBind 'op_first' $oldFp $newFp).status | Should -BeExactly 'ok'
            $script:active = $old
            (Invoke-RoleTestBind 'op_already' $oldFp $newFp).result.reason | Should -BeExactly 'binding_ldaps_selection_uncertain'
            Should -Invoke Update-WorkerLdapsSelection -Times 2 -Exactly
        }
        It 'requires a matching 636 leaf before confirming a repeated rollback' {
            (Invoke-RoleTestBind 'op_first' $oldFp $newFp).status | Should -BeExactly 'ok'
            (Invoke-RoleTestBind 'op_rollback' $newFp $oldFp).status | Should -BeExactly 'ok'
            $script:active = $new
            (Invoke-RoleTestBind 'op_repeat_rollback' $newFp $oldFp).result.reason | Should -BeExactly 'binding_ldaps_selection_uncertain'
            Should -Invoke Update-WorkerLdapsSelection -Times 4 -Exactly
        }
        It 'closes the lost LDAPS response without refreshing a matching live leaf again' {
            Add-RoleTestLdapsIntent 'op_lost' $oldFp $newFp
            $ntds.Certificates = @($new)
            $script:active = $new
            $journal = Open-WorkerJournal $directory
            $journal.Imported[$newFp] = @{ Key = 'test-key' }
            (Invoke-RoleTestBind 'op_retry' $oldFp $newFp).status | Should -BeExactly 'ok'
            Should -Invoke Update-WorkerLdapsSelection -Times 0 -Exactly
            Should -Invoke Open-WorkerNtdsStore -Times 0 -Exactly -ParameterFilter { $Write }
            (Open-WorkerJournal $directory).Written['ldaps'] | Should -BeExactly $newFp
        }
        It 'settles a later intent and rolls back only the completed effect confirmed by the strict read' {
            (Invoke-RoleTestBind 'op_first' $oldFp $newFp).status | Should -BeExactly 'ok'
            Add-RoleTestLdapsIntent 'op_later' $newFp ('c' * 64)
            $journal = Open-WorkerJournal $directory
            (Invoke-RoleTestBind 'op_rollback' $newFp $oldFp).status | Should -BeExactly 'ok'
            $active.Thumbprint | Should -BeExactly $old.Thumbprint
            $saved = Open-WorkerJournal $directory
            $saved.Previous['ldaps'] | Should -BeExactly $newFp
            $saved.Written['ldaps'] | Should -BeExactly $oldFp
            $saved.LdapsWasRollback | Should -BeTrue
            $saved.RoleBindIntents.Count | Should -Be 0
        }
        It 'refuses a reversal when an administrator replaced the last delivered leaf during a stale intent' {
            $script:manual = New-RoleTestLeaf 4
            $manualFp = Get-WorkerSha256 $manual.RawData
            Mock Get-WorkerCertificates { $script:old; $script:new; $script:manual }
            (Invoke-RoleTestBind 'op_first' $oldFp $newFp).status | Should -BeExactly 'ok'
            Add-RoleTestLdapsIntent 'op_later' $newFp ('c' * 64)
            $ntds.Certificates = @($manual)
            $script:active = $manual
            $journal = Open-WorkerJournal $directory
            (Invoke-RoleTestBind 'op_reversal' $manualFp $oldFp).result.reason | Should -BeExactly 'binding_certificate_not_delivered'
            Should -Invoke Open-WorkerNtdsStore -Times 1 -Exactly -ParameterFilter { $Write }
            $ntds.Certificates[0].Thumbprint | Should -BeExactly $manual.Thumbprint
            $saved = Open-WorkerJournal $directory
            $saved.Written['ldaps'] | Should -BeExactly $newFp
            $saved.RoleBindIntents.Count | Should -Be 0
            Get-Content -Raw -LiteralPath $saved.RolePath | Should -Not -Match 'op_reversal'
        }
        It 'refuses to use a completed rollback as authority to deliver the preceding leaf after settling an intent' {
            (Invoke-RoleTestBind 'op_first' $oldFp $newFp).status | Should -BeExactly 'ok'
            (Invoke-RoleTestBind 'op_rollback' $newFp $oldFp).status | Should -BeExactly 'ok'
            Add-RoleTestLdapsIntent 'op_later' $oldFp ('c' * 64)
            $journal = Open-WorkerJournal $directory
            (Invoke-RoleTestBind 'op_undo_rollback' $oldFp $newFp).result.reason | Should -BeExactly 'binding_certificate_not_delivered'
            Should -Invoke Open-WorkerNtdsStore -Times 2 -Exactly -ParameterFilter { $Write }
            $saved = Open-WorkerJournal $directory
            $saved.Written['ldaps'] | Should -BeExactly $oldFp
            $saved.RoleBindIntents.Count | Should -Be 0
            Get-Content -Raw -LiteralPath $saved.RolePath | Should -Not -Match 'op_undo_rollback'
        }
        It 'reconciles an interrupted reversal only in the authorized direction (<direction>)' -ForEach @(
            @{ direction = 'reversal' }
            @{ direction = 'forward delivery' }
        ) {
            (Invoke-RoleTestBind 'op_first' $oldFp $newFp).status | Should -BeExactly 'ok'
            Add-RoleTestLdapsIntent 'op_later' $newFp ('c' * 64)
            $journal = Open-WorkerJournal $directory
            $meter = @{ Elapsed = 0.0 }
            $ctx.Clock.Elapsed = { $meter.Elapsed }.GetNewClosure()
            $script:expire = $true
            Mock Assert-WorkerKeyMatch { $meter.Elapsed = 119.0 } -ParameterFilter { $script:expire -and $script:ntds.Certificates.Count -eq 2 }
            (Invoke-RoleTestBind 'op_interrupted' $newFp $oldFp).result.reason | Should -BeExactly 'lease_expired'
            $script:expire = $false
            $meter.Elapsed = 0.0
            $journal = Open-WorkerJournal $directory
            $journal.RoleBindIntents['ldaps'].rollback | Should -BeTrue
            $ntds.Certificates.Count | Should -Be 2
            if ($direction -ceq 'reversal') {
                (Invoke-RoleTestBind 'op_retry' $newFp $oldFp).status | Should -BeExactly 'ok'
                $ntds.Certificates.Count | Should -Be 1
                $active.Thumbprint | Should -BeExactly $old.Thumbprint
                (Open-WorkerJournal $directory).RoleBindIntents.Count | Should -Be 0
            } else {
                $journal.Imported[$newFp] = @{ Key = 'test-key' }
                (Invoke-RoleTestBind 'op_retry' $oldFp $newFp).result.reason | Should -BeExactly 'binding_ldaps_intent_unsettled'
                Should -Invoke Open-WorkerNtdsStore -Times 2 -Exactly -ParameterFilter { $Write }
                $ntds.Certificates.Count | Should -Be 2
                $saved = Open-WorkerJournal $directory
                $saved.RoleBindIntents['ldaps'].id | Should -BeExactly 'op_interrupted'
                Get-Content -Raw -LiteralPath $saved.RolePath | Should -Not -Match 'op_retry'
            }
        }
        It 'refuses to open the store for a selector naming another DC' {
            $binding.params.dc_fqdn = 'other.lab.example'
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_ldaps_dc_unavailable'
            Should -Invoke Open-WorkerNtdsStore -Times 0 -Exactly
        }
        It 'refuses to overwrite a store with multiple entries' {
            $ntds.Certificates += @($new)
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_ldaps_store_ambiguous'
            Should -Invoke Open-WorkerNtdsStore -Times 0 -Exactly -ParameterFilter { $Write }
        }
        It 'refuses automatic machine-store selection before starting a delivery' {
            $ntds.Certificates = @()
            (Read-RoleTestBinding).result.reason | Should -BeExactly 'binding_ldaps_store_empty'
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_ldaps_store_empty'
            Should -Invoke Open-WorkerNtdsStore -Times 0 -Exactly -ParameterFilter { $Write }
        }
        It 'refuses a rotation before deletion if the previous key cannot be used' {
            $old.HasPrivateKey = $false
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_ldaps_previous_key_missing'
            Should -Invoke Open-WorkerNtdsStore -Times 0 -Exactly -ParameterFilter { $Write }
        }
        It 'requires the baseline store leaf to match the live leaf before any refresh' {
            $script:active = $new
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_ldaps_selection_uncertain'
            Should -Invoke Update-WorkerLdapsSelection -Times 0 -Exactly
            Should -Invoke Open-WorkerNtdsStore -Times 0 -Exactly -ParameterFilter { $Write }
        }
        It 'does not remove the previous context when the copy in NTDS has no key link' {
            $copyWithoutKey = New-RoleTestLeaf 2
            $copyWithoutKey.HasPrivateKey = $false
            $ntds | Add-Member NoteProperty CopyWithoutKey $copyWithoutKey
            $ntds | Add-Member -Force ScriptMethod Add { param($Certificate) $this.Certificates += @($this.CopyWithoutKey) }
            (Invoke-RoleTestBind 'op_no_link' $oldFp $newFp).result.reason | Should -BeExactly 'binding_ldaps_store_write_failed'
            @($ntds.Certificates.Thumbprint) | Should -Contain $old.Thumbprint
            Should -Invoke Update-WorkerLdapsSelection -Times 1 -Exactly
        }
        It 'refuses an extra context appearing when the write handle opens' {
            $script:otherLeaf = New-RoleTestLeaf 3
            Mock Open-WorkerNtdsStore {
                $script:ntds.Certificates += @($script:otherLeaf)
                return $script:ntds
            } -ParameterFilter { $Write }
            (Invoke-RoleTestBind 'op_store_changed' $oldFp $newFp).result.reason | Should -BeExactly 'binding_previous_mismatch'
            @($ntds.Certificates.Thumbprint) | Should -Be @($old.Thumbprint, $otherLeaf.Thumbprint)
            Should -Invoke Update-WorkerLdapsSelection -Times 1 -Exactly
        }
        It 'resumes a staged add, removes only the recorded previous context, then refreshes' {
            $meter = @{ Elapsed = 0.0 }
            $ctx.Clock.Elapsed = { $meter.Elapsed }.GetNewClosure()
            $script:expire = $true
            Mock Assert-WorkerKeyMatch { $meter.Elapsed = 119.0 } -ParameterFilter { $script:expire -and $script:ntds.Certificates.Count -eq 2 }
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'lease_expired'
            $ntds.Certificates.Count | Should -Be 2
            @($ntds.Certificates.Thumbprint) | Should -Contain $old.Thumbprint
            Should -Invoke Update-WorkerLdapsSelection -Times 1 -Exactly
            $script:expire = $false
            $meter.Elapsed = 0.0
            $journal = Open-WorkerJournal $directory
            $journal.Imported[$newFp] = @{ Key = 'test-key' }
            (Read-RoleTestBinding).result.fingerprint | Should -BeExactly $newFp
            (Invoke-RoleTestBind 'op_repeat' $oldFp $newFp).status | Should -BeExactly 'ok'
            $ntds.Certificates.Count | Should -Be 1
            $ntds.Certificates[0].Thumbprint | Should -BeExactly $new.Thumbprint
            $active.Thumbprint | Should -BeExactly $new.Thumbprint
            Should -Invoke Update-WorkerLdapsSelection -Times 2 -Exactly
        }
        It 'refuses a failed refresh preflight before opening NTDS for writing' {
            $script:refuse = $true
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_ldaps_refresh_failed'
            Should -Invoke Open-WorkerNtdsStore -Times 0 -Exactly -ParameterFilter { $Write }
            $journal.RoleBindIntents.Count | Should -Be 0
        }
        It 'recovers a removal already completed when refresh has not happened via <direction>' -ForEach @(
            @{ direction = 'resume' }, @{ direction = 'rollback' }
        ) {
            $meter = @{ Elapsed = 0.0 }
            $ctx.Clock.Elapsed = { $meter.Elapsed }.GetNewClosure()
            $ntds | Add-Member NoteProperty Meter $meter
            $ntds | Add-Member -Force ScriptMethod Remove {
                param($Certificate)
                $this.Certificates = @($this.Certificates | Where-Object Thumbprint -CNE $Certificate.Thumbprint)
                $this.Meter.Elapsed = 120.0
            }
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'lease_expired'
            Should -Invoke Update-WorkerLdapsSelection -Times 1 -Exactly
            $ntds.Certificates.Count | Should -Be 1
            $active.Thumbprint | Should -BeExactly $old.Thumbprint
            $meter.Elapsed = 0.0
            $journal = Open-WorkerJournal $directory
            if ($direction -ceq 'resume') {
                $journal.Imported[$newFp] = @{ Key = 'test-key' }
                (Invoke-RoleTestBind 'op_repeat' $oldFp $newFp).status | Should -BeExactly 'ok'
                $active.Thumbprint | Should -BeExactly $new.Thumbprint
                Should -Invoke Update-WorkerLdapsSelection -Times 2 -Exactly
            } else {
                $ntds | Add-Member -Force ScriptMethod Remove {
                    param($Certificate)
                    $this.Certificates = @($this.Certificates | Where-Object Thumbprint -CNE $Certificate.Thumbprint)
                }
                $new.HasPrivateKey = $false
                Mock Read-WorkerLocalLdaps { throw 'binding_ldaps_probe_unavailable' } -ParameterFilter { $script:ntds.Certificates[0] -eq $script:new }
                (Invoke-RoleTestBind 'op_rollback' $newFp $oldFp).status | Should -BeExactly 'ok'
                $active.Thumbprint | Should -BeExactly $old.Thumbprint
                Should -Invoke Update-WorkerLdapsSelection -Times 3 -Exactly
            }
            (Open-WorkerJournal $directory).RoleBindIntents.Count | Should -Be 0
        }
        It 'restores the previous context when the post-swap <failure> fails' -ForEach @(
            @{ failure = 'probe' }, @{ failure = 'refresh' }
        ) {
            if ($failure -ceq 'probe') {
                Mock Read-WorkerLocalLdaps { throw 'binding_ldaps_probe_unavailable' } -ParameterFilter { $script:active -eq $script:new }
            } else {
                Mock Update-WorkerLdapsSelection { throw 'binding_ldaps_refresh_failed' } -ParameterFilter { $script:ntds.Certificates[0] -eq $script:new }
            }
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_ldaps_restored'
            $ntds.Certificates.Count | Should -Be 1
            $ntds.Certificates[0].Thumbprint | Should -BeExactly $old.Thumbprint
            (Read-RoleTestBinding).result.fingerprint | Should -BeExactly $oldFp
            (Open-WorkerJournal $directory).RoleBindIntents.Count | Should -Be 0
        }
        It 'retains a restoration intent when both the new and restored contexts fail to serve' {
            Mock Update-WorkerLdapsSelection {
                $script:active = $script:ntds.Certificates[0]
                if ($script:active -eq $script:new) { $script:lost = $true }
            }
            Mock Read-WorkerLocalLdaps { throw 'binding_ldaps_probe_unavailable' } -ParameterFilter { $script:lost }
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_ldaps_restore_not_serving'
            $ntds.Certificates[0].Thumbprint | Should -BeExactly $old.Thumbprint
            $journal = Open-WorkerJournal $directory
            $journal.RoleBindIntents['ldaps'].restoring | Should -BeTrue
            $journal.Imported[$newFp] = @{ Key = 'test-key' }
            $script:lost = $false
            (Invoke-RoleTestBind 'op_repeat' $oldFp $newFp).result.reason | Should -BeExactly 'binding_ldaps_restored'
            (Open-WorkerJournal $directory).RoleBindIntents.Count | Should -Be 0
        }
        It 'rolls back the recorded new context with an unavailable probe and broken key' {
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
            $new.HasPrivateKey = $false
            Mock Read-WorkerLocalLdaps { throw 'binding_ldaps_probe_unavailable' } -ParameterFilter { $script:active -eq $script:new }
            Mock Assert-WorkerKeyMatch { throw 'broken key' } -ParameterFilter { !$Certificate.HasPrivateKey }
            $journal = Open-WorkerJournal $directory
            (Invoke-RoleTestBind 'op_restore' $newFp $oldFp).status | Should -BeExactly 'ok'
            $ntds.Certificates.Count | Should -Be 1
            $ntds.Certificates[0].Thumbprint | Should -BeExactly $old.Thumbprint
            Should -Invoke Assert-WorkerLdapsName -Times 1 -Exactly -ParameterFilter { $Rollback }
        }
        It 'finishes an interrupted rollback when the configured NTDS leaf is already the previous leaf' {
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
            $meter = @{ Elapsed = 0.0 }
            $ctx.Clock.Elapsed = { $meter.Elapsed }.GetNewClosure()
            $ntds | Add-Member NoteProperty Meter $meter
            $ntds | Add-Member -Force ScriptMethod Remove {
                param($Certificate)
                $this.Certificates = @($this.Certificates | Where-Object Thumbprint -CNE $Certificate.Thumbprint)
                $this.Meter.Elapsed = 120.0
            }
            $new.HasPrivateKey = $false
            Mock Read-WorkerLocalLdaps { throw 'binding_ldaps_probe_unavailable' } -ParameterFilter { $script:active -eq $script:new }
            (Invoke-RoleTestBind 'op_restore' $newFp $oldFp).result.reason | Should -BeExactly 'lease_expired'
            $meter.Elapsed = 0.0
            $journal = Open-WorkerJournal $directory
            $journal.RoleBindIntents['ldaps'].rollback | Should -BeTrue
            (Invoke-RoleTestBind 'op_retry_restore' $newFp $oldFp).status | Should -BeExactly 'ok'
            $active.Thumbprint | Should -BeExactly $old.Thumbprint
            (Open-WorkerJournal $directory).RoleBindIntents.Count | Should -Be 0
        }
        It 'treats a new delivery after an interrupted rollback as forward and auto-restores if it cannot serve' {
            (Invoke-RoleTestBind 'op_first' $oldFp $newFp).status | Should -BeExactly 'ok'
            $meter = @{ Elapsed = 0.0 }
            $ctx.Clock.Elapsed = { $meter.Elapsed }.GetNewClosure()
            $ntds | Add-Member NoteProperty Meter $meter
            $ntds | Add-Member -Force ScriptMethod Remove {
                param($Certificate)
                $this.Certificates = @($this.Certificates | Where-Object Thumbprint -CNE $Certificate.Thumbprint)
                $this.Meter.Elapsed = 120.0
            }
            (Invoke-RoleTestBind 'op_rollback' $newFp $oldFp).result.reason | Should -BeExactly 'lease_expired'
            $meter.Elapsed = 0.0
            $ntds | Add-Member -Force ScriptMethod Remove { param($Certificate) $this.Certificates = @($this.Certificates | Where-Object Thumbprint -CNE $Certificate.Thumbprint) }
            $journal = Open-WorkerJournal $directory
            $journal.Imported[$newFp] = @{ Key = 'test-key' }
            (Invoke-RoleTestBind 'op_inconsistent' $oldFp $newFp).result.reason | Should -BeExactly 'binding_ldaps_intent_unsettled'
            Should -Invoke Open-WorkerNtdsStore -Times 2 -Exactly -ParameterFilter { $Write }
            $script:active = $old
            Mock Assert-WorkerLdapsName { throw 'binding_certificate_usage' } -ParameterFilter { !$Rollback }
            (Invoke-RoleTestBind 'op_without_eku' $oldFp $newFp).result.reason | Should -BeExactly 'binding_certificate_usage'
            Mock Test-WorkerDeliveryKey { $false }
            (Invoke-RoleTestBind 'op_without_key' $oldFp $newFp).result.reason | Should -BeExactly 'binding_certificate_not_delivered'
            Mock Test-WorkerDeliveryKey { $true }
            Mock Assert-WorkerLdapsName {} -ParameterFilter { !$Rollback }
            Mock Read-WorkerLocalLdaps { throw 'binding_ldaps_probe_unavailable' } -ParameterFilter { $script:active -eq $script:new }
            (Invoke-RoleTestBind 'op_fresh' $oldFp $newFp).result.reason | Should -BeExactly 'binding_ldaps_restored'
            $ntds.Certificates[0].Thumbprint | Should -BeExactly $old.Thumbprint
            (Open-WorkerJournal $directory).RoleBindIntents.Count | Should -Be 0
        }
        It 'protects NTDS from a different pair until a strict read settles the old intent' {
            $script:newer = New-RoleTestLeaf 3
            $newerFp = Get-WorkerSha256 $newer.RawData
            Mock Get-WorkerCertificates { $script:old; $script:new; $script:newer }
            $meter = @{ Elapsed = 0.0 }
            $ctx.Clock.Elapsed = { $meter.Elapsed }.GetNewClosure()
            $ntds | Add-Member NoteProperty Meter $meter
            $ntds | Add-Member -Force ScriptMethod Remove {
                param($Certificate)
                $this.Certificates = @($this.Certificates | Where-Object Thumbprint -CNE $Certificate.Thumbprint)
                $this.Meter.Elapsed = 120.0
            }
            (Invoke-RoleTestBind 'op_first' $oldFp $newFp).result.reason | Should -BeExactly 'lease_expired'
            $meter.Elapsed = 0.0
            $ntds | Add-Member -Force ScriptMethod Remove { param($Certificate) $this.Certificates = @($this.Certificates | Where-Object Thumbprint -CNE $Certificate.Thumbprint) }
            $journal = Open-WorkerJournal $directory
            $journal.Imported[$newFp] = @{ Key = 'test-key' }
            $journal.Imported[$newerFp] = @{ Key = 'test-key' }
            (Read-RoleTestBinding).result.fingerprint | Should -BeExactly $newFp
            (Invoke-RoleTestBind 'op_unsettled' $newFp $newerFp).result.reason | Should -BeExactly 'binding_ldaps_intent_unsettled'
            Should -Invoke Open-WorkerNtdsStore -Times 1 -Exactly -ParameterFilter { $Write }
            Should -Invoke Update-WorkerLdapsSelection -Times 1 -Exactly
            $ntds.Certificates[0].Thumbprint | Should -BeExactly $new.Thumbprint
            $script:active = $new
            (Invoke-RoleTestBind 'op_renew' $newFp $newerFp).status | Should -BeExactly 'ok'
            (Open-WorkerJournal $directory).Previous['ldaps'] | Should -BeExactly $newFp
            [IO.File]::ReadAllText($journal.RolePath) | Should -Match '"reason":"store_and_ldaps_agree"'
            $active.Thumbprint | Should -BeExactly $newer.Thumbprint
        }
    }

    Context 'SSTP and HTTP.sys ownership' {
        BeforeEach {
            $binding = @{ kind = 'sstp'; params = @{} }
            $script:entries = @(New-RoleEntry $script:old $script:WorkerSstpAppId)
            Mock Get-WorkerGatewayState { @{ Present = $false } }
            Mock Get-Service { }
            Mock Get-WorkerHttpSysPortEntries {
                foreach ($entry in $script:entries) { $entry.PSObject.Copy() }
            }
            Mock Get-WorkerSstpConfiguredFingerprint { Get-WorkerSha256 $script:active.RawData }
            Mock Invoke-WorkerSstpCertificate {
                $script:active = if ((ConvertTo-WorkerHex $Hash) -ceq $script:newFp) { $script:new } else { $script:old }
                foreach ($entry in $script:entries) { $entry.Hash = $script:active.GetCertHash() }
                if ($script:refuse) { $script:entries[0].Policy = 'different' }
                if ($script:lost) { throw 'binding_sstp_set_failed' }
            }
        }
        It 'binds and restores the configured SHA-256 hash while retaining HTTP.sys ownership' {
            (Read-RoleTestBinding).result.fingerprint | Should -BeExactly $oldFp
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
            Should -Invoke Invoke-WorkerSstpCertificate -Times 1 -Exactly -ParameterFilter { (ConvertTo-WorkerHex $Hash) -ceq $script:newFp }
            (Invoke-RoleTestBind 'op_restore' $newFp $oldFp).status | Should -BeExactly 'ok'
        }
        It 'refuses an IIS-owned wildcard without the explicit IIS option' {
            $entries[0].AppId = $script:WorkerIisAppId
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_http_sys_foreign_owner'
            Should -Invoke Invoke-WorkerSstpCertificate -Times 0 -Exactly
        }
        It 'refuses a wildcard registration backed by a different certificate store' {
            $entries[0].Store = 'WebHosting'
            (Invoke-RoleTestBind 'op_store' $oldFp $newFp).result.reason | Should -BeExactly 'binding_other_store'
            Should -Invoke Invoke-WorkerSstpCertificate -Times 0 -Exactly
        }
        It 'rechecks the RRAS selection immediately before the write' {
            $script:readCount = 0
            Mock Get-WorkerSstpConfiguredFingerprint {
                if (++$script:readCount -eq 1) { return $script:oldFp }
                return $script:newFp
            }
            (Invoke-RoleTestBind 'op_intervening_write' $oldFp $newFp).result.reason | Should -BeExactly 'binding_previous_mismatch'
            Should -Invoke Invoke-WorkerSstpCertificate -Times 0 -Exactly
        }
        It 'refuses a shared IIS site even when HTTP.sys still identifies SSTP as owner' {
            Mock Get-Service { [pscustomobject]@{ Name = 'W3SVC' } }
            Mock Open-WorkerIis {
                $manager = [pscustomobject]@{ Sites = @([pscustomobject]@{ Bindings = @([pscustomobject]@{ Protocol = 'https'; BindingInformation = '*:443:' }) }) }
                $manager | Add-Member ScriptMethod Dispose {}
                return $manager
            }
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_sstp_shared_port'
            Should -Invoke Invoke-WorkerSstpCertificate -Times 0 -Exactly
        }
        It 'guards the explicitly chosen IIS wildcard when <scenario>' -ForEach @(
            @{ scenario = 'IIS and RRAS agree' }, @{ scenario = 'IIS was changed concurrently' }, @{ scenario = 'IIS binds only a specific address' }
        ) {
            $binding.params['option.sstp_owner'] = 'IIS wildcard'
            $entries[0].AppId = $script:WorkerIisAppId
            Mock Get-Service { [pscustomobject]@{ Name = 'W3SVC' } }
            $script:iisWildcard = [pscustomobject]@{
                Protocol = 'https'; BindingInformation = '*:443:'; SslFlags = 0
                CertificateHash = $old.GetCertHash(); CertificateStoreName = 'My'
            }
            Mock Open-WorkerIis {
                $manager = [pscustomobject]@{ Sites = @([pscustomobject]@{ Bindings = @($script:iisWildcard) }) }
                $manager | Add-Member ScriptMethod Dispose {}
                $manager | Add-Member ScriptMethod CommitChanges {}
                return $manager
            }
            if ($scenario -ceq 'IIS binds only a specific address') {
                $iisWildcard.BindingInformation = '192.0.2.3:443:'
                (Invoke-RoleTestBind 'op_specific' $oldFp $newFp).result.reason | Should -BeExactly 'binding_sstp_shared_port'
                Should -Invoke Invoke-WorkerSstpCertificate -Times 0 -Exactly
                return
            }
            if ($scenario -ceq 'IIS was changed concurrently') {
                Mock Invoke-WorkerSstpCertificate {
                    $script:active = $script:new
                    $script:entries[0].Hash = $script:new.GetCertHash()
                    $script:iisWildcard.CertificateHash = (New-RoleTestLeaf 3).GetCertHash()
                }
                (Invoke-RoleTestBind 'op_concurrent' $oldFp $newFp).result.reason | Should -BeExactly 'binding_sstp_selection_uncertain'
                (ConvertTo-WorkerHex $iisWildcard.CertificateHash) | Should -BeExactly (ConvertTo-WorkerHex (New-RoleTestLeaf 3).GetCertHash())
                return
            }
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
            (ConvertTo-WorkerHex $iisWildcard.CertificateHash) | Should -BeExactly (ConvertTo-WorkerHex $new.GetCertHash())
            $iisWildcard.CertificateHash = $old.GetCertHash()
            (Read-RoleTestBinding).result.reason | Should -BeExactly 'binding_sstp_selection_uncertain'
            $iisWildcard.CertificateHash = $new.GetCertHash()
            (Invoke-RoleTestBind 'op_restore' $newFp $oldFp).status | Should -BeExactly 'ok'
            (ConvertTo-WorkerHex $iisWildcard.CertificateHash) | Should -BeExactly (ConvertTo-WorkerHex $old.GetCertHash())
        }
        It 'rejects a provider success that changes HTTP.sys policy' {
            $script:refuse = $true
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_sstp_http_sys_changed'
        }
        It 'rejects a provider success that adds a second HTTP.sys registration' {
            Mock Invoke-WorkerSstpCertificate {
                $script:active = $script:new
                $script:entries[0].Hash = $script:new.GetCertHash()
                $script:entries += @(New-RoleEntry $script:new $script:WorkerSstpAppId '::')
            }
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_sstp_http_sys_changed'
        }
        It 'requires the RRAS hash to agree with the HTTP.sys hash on read' {
            $entries[0].Hash = $new.GetCertHash()
            (Read-RoleTestBinding).result.reason | Should -BeExactly 'binding_sstp_selection_uncertain'
        }
        It 'refuses SNI and IP-specific registrations before changing SSTP' -ForEach @(
            @{ mode = 'sni'; name = 'other.lab.example' }, @{ mode = 'ip'; name = '192.0.2.9' }, @{ mode = 'ccs'; name = '' }
        ) {
            $script:entries += @(New-RoleEntry $old $script:WorkerSstpAppId $name $mode)
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_sstp_shared_port'
            Should -Invoke Invoke-WorkerSstpCertificate -Times 0 -Exactly
        }
        It 'refuses an RD Gateway even when SSL registrations look like SSTP owns the port' {
            Mock Get-WorkerGatewayState { @{ Present = $true; Configured = $true } }
            Mock Get-WorkerGatewayPorts { @{ Http = 443; Rpc = 444 } }
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_http_sys_rdgw'
            Should -Invoke Invoke-WorkerSstpCertificate -Times 0 -Exactly
        }
        It 'does not accept an unknown write if HTTP.sys policy changed' {
            $script:refuse = $true
            $script:lost = $true
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_sstp_set_failed'
            $journal = Open-WorkerJournal $directory
            (Read-RoleTestBinding).result.reason | Should -BeExactly 'binding_https_role_scope_changed'
            (Invoke-RoleTestBind 'op_retry' $oldFp $newFp).result.reason | Should -BeExactly 'binding_https_role_scope_changed'
            Should -Invoke Invoke-WorkerSstpCertificate -Times 1 -Exactly
        }
        It 'reconciles a lost SSTP response when both the selected hash and registrations agree' {
            $script:lost = $true
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_sstp_set_failed'
            $journal = Open-WorkerJournal $directory
            (Read-RoleTestBinding).result.fingerprint | Should -BeExactly $newFp
            $script:lost = $false
            $journal.Imported[$newFp] = @{ Key = 'test-key' }
            (Invoke-RoleTestBind 'op_retry' $oldFp $newFp).status | Should -BeExactly 'ok'
            $journal = Open-WorkerJournal $directory
            $journal.RoleBindIntents.Count | Should -Be 0
            $entries[0].Policy = 'administrator-updated'
            (Read-RoleTestBinding).result.fingerprint | Should -BeExactly $newFp
            (Invoke-RoleTestBind 'op_restore' $newFp $oldFp).status | Should -BeExactly 'ok'
        }
    }

    Context 'A single local Remote Desktop deployment role' {
        BeforeEach {
            $binding = @{ kind = 'rds_role'; params = @{ role = 'RDPublishing' } }
            Mock Import-WorkerRemoteDesktop {}
            Mock Get-WorkerLocalFqdn { 'rds.lab.example' }
            Mock Find-WorkerRdsServers { [pscustomobject]@{ Server = 'rds.lab.example'; Roles = @('RDS-CONNECTION-BROKER','RDS-WEB-ACCESS') } }
            Mock Read-WorkerRdsCertificate { [pscustomobject]@{ Role = $Role; Thumbprint = $script:active.Thumbprint } }
            Mock Invoke-WorkerRdsCertificate {
                $script:active = if ($Thumbprint -ceq $script:new.Thumbprint) { $script:new } else { $script:old }
                if ($script:lost) { throw 'provider-message' }
            }
            Mock Get-WorkerGatewayState { @{ Present = $false } }
            Mock Get-WorkerHttpSysPortEntries { New-RoleEntry $script:active $script:WorkerIisAppId }
            Mock Open-WorkerIis {
                $site = [pscustomobject]@{
                    Name = 'Default Web Site'; Applications = @([pscustomobject]@{ Path = '/RDWeb' })
                    Bindings = @([pscustomobject]@{
                        Protocol = 'https'; BindingInformation = '*:443:'; SslFlags = 0; CertificateHash = $script:active.GetCertHash()
                    })
                }
                $manager = [pscustomobject]@{ Sites = @($site) }
                $manager | Add-Member ScriptMethod Dispose {}
                return $manager
            }
        }
        It 'writes and restores only the requested role on the local broker' -ForEach @(
            @{ selectedRole = 'RDPublishing' }, @{ selectedRole = 'RDRedirector' }, @{ selectedRole = 'RDWebAccess' }
        ) {
            $binding.params.role = $selectedRole
            (Read-RoleTestBinding).result.fingerprint | Should -BeExactly $oldFp
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
            (Invoke-RoleTestBind 'op_restore' $newFp $oldFp).status | Should -BeExactly 'ok'
            Should -Invoke Invoke-WorkerRdsCertificate -Times 2 -Exactly -ParameterFilter { $Role -ceq $selectedRole -and $Broker -ceq 'rds.lab.example' }
        }
        It 'refuses the missing module or role with a distinct safe cause' {
            Mock Import-WorkerRemoteDesktop { throw 'binding_rds_module_missing' }
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_rds_module_missing'
            Mock Import-WorkerRemoteDesktop {}
            Mock Read-WorkerRdsCertificate { }
            (Invoke-RoleTestBind 'op_again' $oldFp $newFp).result.reason | Should -BeExactly 'binding_rds_role_missing'
            Should -Invoke Invoke-WorkerRdsCertificate -Times 0 -Exactly
        }
        It 'refuses a deployment with an off-host role server' {
            Mock Find-WorkerRdsServers {
                [pscustomobject]@{ Server = 'rds.lab.example'; Roles = @('RDS-CONNECTION-BROKER') }
                [pscustomobject]@{ Server = 'other.lab.example'; Roles = @('RDS-WEB-ACCESS') }
            }
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_rds_deployment_not_local'
            Should -Invoke Invoke-WorkerRdsCertificate -Times 0 -Exactly
        }
        It 'refuses a broker record that names only an off-host server' {
            Mock Find-WorkerRdsServers { [pscustomobject]@{ Server = 'other.lab.example'; Roles = @('RDS-CONNECTION-BROKER') } }
            (Invoke-RoleTestBind 'op_off_host' $oldFp $newFp).result.reason | Should -BeExactly 'binding_rds_deployment_not_local'
            Should -Invoke Invoke-WorkerRdsCertificate -Times 0 -Exactly
        }
        It 'refuses Web Access when the local broker lacks that role' {
            $binding.params.role = 'RDWebAccess'
            Mock Find-WorkerRdsServers { [pscustomobject]@{ Server = 'rds.lab.example'; Roles = @('RDS-CONNECTION-BROKER') } }
            (Invoke-RoleTestBind 'op_missing_role' $oldFp $newFp).result.reason | Should -BeExactly 'binding_rds_role_missing'
            Should -Invoke Invoke-WorkerRdsCertificate -Times 0 -Exactly
        }
        It 'refuses a certificate report for a different RDS role' {
            Mock Read-WorkerRdsCertificate { [pscustomobject]@{ Role = 'RDRedirector'; Thumbprint = $script:old.Thumbprint } }
            (Invoke-RoleTestBind 'op_wrong_role' $oldFp $newFp).result.reason | Should -BeExactly 'binding_rds_role_missing'
            Should -Invoke Invoke-WorkerRdsCertificate -Times 0 -Exactly
        }
        It 'refuses RD Web Access on a foreign HTTP.sys endpoint before any write' {
            $binding.params.role = 'RDWebAccess'
            Mock Get-WorkerHttpSysPortEntries { New-RoleEntry $script:active $script:WorkerSstpAppId }
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_rds_web_shared_port'
            Should -Invoke Invoke-WorkerRdsCertificate -Times 0 -Exactly
        }
        It 'recovers the prior role thumbprint after an unknown outcome' {
            $script:lost = $true
            (Invoke-RoleTestBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_rds_set_failed'
            $journal = Open-WorkerJournal $directory
            (Read-RoleTestBinding).result.fingerprint | Should -BeExactly $newFp
            $script:lost = $false
            (Invoke-RoleTestBind 'op_restore' $newFp $oldFp).status | Should -BeExactly 'ok'
        }
    }
}

Describe 'Specialized worker wire and journal validation' {
    It 'rejects <kind> outside its typed selector set' -ForEach @(
        @{ kind = 'ldaps'; params = @{ dc_fqdn = 'dc' } }
        @{ kind = 'winrm_https'; params = @{ address = 'XX:192.0.2.1' } }
        @{ kind = 'sstp'; params = @{ 'option.sstp_owner' = 'Any owner' } }
        @{ kind = 'rds_role'; params = @{ role = 'RDGateway' } }
    ) {
        { Assert-WorkerBinding @{ kind = $kind; params = $params } } | Should -Throw
    }

    It 'rejects a role journal intent whose previous and written leaves are the same' {
        $journal = Open-WorkerJournal $TestDrive
        $same = 'a' * 64
        $row = @{
            phase = 'bind_intent'; id = 'op_same'; binding = @{ kind = 'ldaps'; params = @{ dc_fqdn = 'dc.lab.example' } }
            previous = $same; written = $same; scope = ''
        }
        { Set-WorkerRoleBindIntent $journal $row } | Should -Throw '*journal_invalid*'
    }

    It 'checks the declared IIS mode against sslFlags even when the binding has a hostname' {
        $params = @{ site = 'Default Web Site'; ip = '*'; port = '443'; hostname = 'app.lab.example'; 'option.iis_ssl_mode' = 'SNI' }
        $binding = [pscustomobject]@{ Protocol = 'https'; BindingInformation = '*:443:app.lab.example'; SslFlags = 0 }
        $manager = [pscustomobject]@{ Sites = @([pscustomobject]@{ Name = $params.site; Bindings = @($binding) }) }
        { Find-WorkerIisBinding $manager $params } | Should -Throw '*binding_iis_ssl_mode_mismatch*'
        $params['option.iis_ssl_mode'] = 'IP:port'
        (Find-WorkerIisBinding $manager $params).SslFlags | Should -Be 0
        $binding.SslFlags = 1
        { Find-WorkerIisBinding $manager $params } | Should -Throw '*binding_iis_ssl_mode_mismatch*'
        $params['option.iis_ssl_mode'] = 'SNI'
        (Find-WorkerIisBinding $manager $params).SslFlags | Should -Be 1
    }

    It 'disposes the reader when <journalFile> ends with an incomplete row' -ForEach @(
        @{ journalFile = 'journal.jsonl' }
        @{ journalFile = 'role-bindings.jsonl' }
    ) {
        $directory = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        [void][IO.Directory]::CreateDirectory($directory)
        $path = Join-Path $directory $journalFile
        [IO.File]::WriteAllText($path, '{"phase":"intent"')
        { Open-WorkerJournal $directory } | Should -Throw '*journal_incomplete*'
        try {
            $exclusive = [IO.File]::Open($path, 'Open', 'ReadWrite', 'None')
            $exclusive.Dispose()
        } catch {
            # A leaked reader fails the test. Finalize it so test-drive cleanup can proceed.
            [GC]::Collect()
            [GC]::WaitForPendingFinalizers()
            throw
        }
    }

    It 'rejects <state> and releases the journal file after validation fails' -ForEach @(
        @{ state = 'a role event for an unknown operation' }
        @{ state = 'a restoration without a restore marker' }
        @{ state = 'an unrecognized LDAPS observation reason' }
        @{ state = 'an invalid main journal row' }
    ) {
        $directory = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        [void][IO.Directory]::CreateDirectory($directory)
        $journal = Open-WorkerJournal $directory
        $binding = @{ kind = 'ldaps'; params = @{ dc_fqdn = 'dc.lab.example' } }
        $intent = @{ phase = 'bind_intent'; id = 'op_test'; binding = $binding; previous = ('a' * 64); written = ('b' * 64); scope = '' }
        $path = $journal.RolePath
        switch ($state) {
            'a role event for an unknown operation' {
                Write-WorkerJournalRow @{ Path = $path } $intent
            }
            'a restoration without a restore marker' {
                Add-WorkerJournal $journal @{ phase = 'intent'; id = 'op_test' }
                Write-WorkerJournalRow @{ Path = $path } $intent
                Write-WorkerJournalRow @{ Path = $path } @{ phase = 'bind_restored'; id = 'op_test'; binding = $binding }
            }
            'an unrecognized LDAPS observation reason' {
                Add-WorkerJournal $journal @{ phase = 'intent'; id = 'op_test' }
                Write-WorkerJournalRow @{ Path = $path } $intent
                Write-WorkerJournalRow @{ Path = $path } @{
                    phase = 'bind_observed'; id = 'op_test'; binding = $binding; observed = $intent.written; reason = 'other_reason'
                }
            }
            'an invalid main journal row' {
                $path = $journal.Path
                Add-WorkerJournal $journal @{ phase = 'bad_phase'; id = 'op_test' }
            }
        }
        { Open-WorkerJournal $directory } | Should -Throw '*journal_invalid*'
        $exclusive = [IO.File]::Open($path, 'Open', 'ReadWrite', 'None')
        $exclusive.Dispose()
    }
}

Describe 'Windows service role policy' {
    It 'requires all roles touched by shared services' {
        $sstp = @{kind='sstp'; params=@{'option.sstp_owner'='IIS wildcard'}}
        { Assert-WorkerBindingRoles $TestDrive $sstp 'sstp' } | Should -Throw -ExpectedMessage 'worker_role_consent_required'
        { Assert-WorkerBindingRoles $TestDrive $sstp 'iis+sstp' } | Should -Not -Throw
        $sstp.params['option.sstp_owner'] = 'SSTP only'
        { Assert-WorkerBindingRoles $TestDrive $sstp 'sstp' } | Should -Not -Throw
        $rds = @{kind='rds_role'; params=@{role='RDWebAccess'}}
        { Assert-WorkerBindingRoles $TestDrive $rds 'rds_role' } | Should -Throw
        { Assert-WorkerBindingRoles $TestDrive $rds 'iis+rds_role' } | Should -Not -Throw
        $rds.params.role = 'RDRedirector'
        { Assert-WorkerBindingRoles $TestDrive $rds 'iis+rds_role' } | Should -Throw
        { Assert-WorkerBindingRoles $TestDrive $rds 'rdp_listener+rds_role' } | Should -Not -Throw
        $rds.params.role = 'RDPublishing'
        { Assert-WorkerBindingRoles $TestDrive $rds 'rds_role' } | Should -Not -Throw
    }

    It 'reports local defaults until the console assigns a single role' {
        $ctx = @{ Directory = $TestDrive }
        Get-WorkerRoleReport $ctx | Should -BeExactly 'local:iis+rdgw+rdp_listener'
        $ctx.ConsoleRoles = 'ldaps'
        Get-WorkerRoleReport $ctx | Should -BeExactly 'managed:ldaps'
        { Assert-WorkerRoleConsent $TestDrive 'ldaps' $ctx.ConsoleRoles } | Should -Not -Throw
        { Assert-WorkerRoleConsent $TestDrive 'iis' $ctx.ConsoleRoles } | Should -Throw
        { Assert-WorkerRoleConsent $TestDrive 'ldaps' } | Should -Throw
        Test-Path (Join-Path $TestDrive 'delivery-consent.json') | Should -BeFalse
    }
    It 'restricts local permissions and rejects malformed or duplicated roles' {
        Save-WorkerRoleConsent $TestDrive
        foreach ($value in @('-', 'ldaps+ldaps', 'rdgw+ldaps', 'ldaps+other', 'LDAPS', 'ldaps+')) {
            { Assert-WorkerRoleConsent $TestDrive 'ldaps' $value } | Should -Throw
        }
        { Assert-WorkerRoleConsent $TestDrive 'ldaps' 'iis+ldaps' } | Should -Not -Throw
        Write-WorkerText (Join-Path $TestDrive 'roles-disabled') 'disabled'
        { Assert-WorkerRoleConsent $TestDrive 'ldaps' 'ldaps' } | Should -Throw
        Get-WorkerRoleReport @{ Directory = $TestDrive; ConsoleRoles = 'ldaps' } | Should -BeExactly 'blocked'
    }
}
