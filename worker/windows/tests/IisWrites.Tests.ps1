BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Clock.ps1"
    . "$base/Wire.ps1"
    . "$base/State.ps1"
    . "$base/Windows.ps1"
    . "$base/Agent.ps1"
    Initialize-WorkerTls
    function New-MockIisLeaf([byte[]] $Hash, [byte] $Byte) {
        $leaf = [pscustomobject]@{
            Hash = $Hash; RawData = [byte[]]@($Byte); HasPrivateKey = $true
            Thumbprint = [BitConverter]::ToString($Hash).Replace('-', '')
        }
        $leaf | Add-Member ScriptMethod GetCertHash { return ,$this.Hash }
        $leaf | Add-Member ScriptMethod Dispose {}
        return $leaf
    }
    function New-MockNativeIisEntry([byte[]] $Hash) {
        $entry = [Vernimp.Windows.HttpSysEntry]::new()
        $entry.Found = $true
        $entry.Hash = $Hash
        $entry.AppId = $script:WorkerIisAppId
        $entry.Store = 'My'
        return $entry
    }
    function Invoke-TestIisNativeRecheck($Expected, $Current) {
        # Exercise only the native wrapper's comparison. It has no kernel calls.
        $check = [Vernimp.Windows.HttpSys].GetMethod('AssertRegistration', [Reflection.BindingFlags]'NonPublic,Static')
        $check.Invoke($null, @([Guid]$script:WorkerIisAppId, $Expected, $Current))
    }
}

Describe 'An IIS HTTPS certificate write' {
    BeforeEach {
        $script:emptyIisEntry = @{ Found = $false; Hash = [byte[]]@(); AppId = ''; Store = ''; Policy = '' }
        $script:entry = $script:emptyIisEntry
        $script:policy = '1' * 64
        $script:overlay = $null
        $script:target = [pscustomobject]@{ Protocol = 'https'; BindingInformation = '*:9443:'; SslFlags = 0 }
        # IIS projects the kernel registration. Setting these properties on an existing
        # binding and committing it leaves the HTTP.sys registration unchanged.
        $script:target | Add-Member ScriptProperty CertificateHash {
            if ($null -ne $script:overlay) { return ,$script:overlay }
            return ,$script:entry.Hash
        } {}
        $script:target | Add-Member ScriptProperty CertificateStoreName {
            if ($null -ne $script:overlay) { return 'My' }
            return $script:entry.Store
        } {}
        $script:manager = [pscustomobject]@{ Sites = @(@{ Name = 'Default Web Site'; Bindings = @($script:target) }) }
        $script:manager | Add-Member ScriptMethod CommitChanges {}
        $script:manager | Add-Member ScriptMethod Dispose {}
        Mock Open-WorkerIis { $script:manager }
        Mock Get-WorkerGatewayState { @{ Present = $true; Configured = $true; Ports = @() } }
        Mock Get-WorkerGatewayPorts { @{ Http = 443; Rpc = 443 } }
        Mock Read-WorkerHttpSysEntry {
            if ($Ip -ceq '0.0.0.0' -and ([int]$script:target.SslFlags -band 1) -eq 0) { return $script:entry }
            return $script:emptyIisEntry
        }
        Mock Read-WorkerHttpSysSniEntry { $script:entry }
        $script:settings = 'ext'
        Mock Read-WorkerHttpSysExtended {
            if ($script:settings -ceq 'unreadable') { throw 'binding_http_sys_extended_unreadable' }
            return $script:settings
        }
        Mock Set-WorkerIisHttpSysEntry {}
        Mock Get-WorkerCertificates { ,@($script:oldIisLeaf, $script:newIisLeaf) }
        Mock Get-WorkerLoggingPolicy { @{ ModuleLogging = $false; Transcription = $false } }
        Mock Assert-WorkerServingCertificate {}
        Mock Assert-WorkerCertificateValidity {}
        Mock Assert-WorkerKeyMatch {}
        Mock Test-WorkerDeliveryKey { $true }
        $binding = @{ kind = 'iis'; params = @{ site = 'Default Web Site'; ip = '*'; port = '9443'; hostname = '' } }
        $script:oldIisLeaf = New-MockIisLeaf ([byte[]]@(1..20)) 1
        $script:newIisLeaf = New-MockIisLeaf ([byte[]]@(21..40)) 2
        $prior = Get-WorkerSha256 $script:oldIisLeaf.RawData
        $wanted = $script:newIisLeaf
        $next = Get-WorkerSha256 $wanted.RawData
        # Leave room for iis-created-<digest>.json.new under a long TEMP.
        # The directory must be fresh even if a random name collides.
        $dir = (New-Item -ItemType Directory -Path (Join-Path $TestDrive ([IO.Path]::GetRandomFileName())) -ErrorAction Stop).FullName
        $ctx = New-WorkerContext $dir $null $null (New-WorkerClock)
        $ctx.FailureReason = $true
        $ctx.ReadOnly = $false
        $journal = Open-WorkerJournal $dir
        $journal.Imported[$next] = @{ Key = 'test-delivery' }
        function New-IisEntry([byte[]] $Hash, [string] $Policy = $script:policy) {
            return @{ Found = $true; Hash = $Hash; AppId = $script:WorkerIisAppId; Store = 'My'; Policy = $Policy }
        }
        function Invoke-IisBind([string] $Id, [string] $Fingerprint, [string] $Previous) {
            $op = @{ kind = 'bind'; binding = $binding; fingerprint = $Fingerprint; previous = $Previous }
            $lease = @{ id = $Id; lease = 'lease'; lease_seconds = [long]120; operation = $op }
            Assert-WorkerLease $lease
            return New-WorkerLeaseReport $ctx $journal $lease 120
        }
    }

    It 'reports a no-op on an existing blank *:9443 HTTPS binding' {
        $holds = [Collections.Generic.List[string]]::new()
        $onHold = { param($Step, $Reason) $holds.Add($Step + ':' + $Reason) }
        { Set-WorkerBindingHash $binding $wanted {} @() '' $false $null $onHold } | Should -Throw -ExpectedMessage 'binding_iis_not_applied'
        $script:entry.Found | Should -BeFalse
        @($holds) | Should -Be @('arm:', 'failed:binding_iis_not_applied')
    }

    It 'records a native Win32 failure as an HRESULT with its actual Windows code' {
        $status = [ComponentModel.Win32Exception]::new(5, 'provider-message-sentinel')
        Mock Set-WorkerIisHttpSysEntry { throw $status }
        $report = Invoke-IisBind 'denied' $next ''
        $report.result.reason | Should -BeExactly 'binding_iis_commit_failed'
        $report.result.held | Should -BeTrue
        $rows = @(Get-Content -LiteralPath $journal.Path | ForEach-Object { ConvertFrom-Json $_ } | Where-Object phase -eq 'effect')
        $rows[-1].effect.commit_failed.hresult | Should -BeExactly '0x80070005'
        (Get-Content -Raw -LiteralPath $journal.Path) | Should -Not -Match 'provider-message-sentinel'
    }

    It 'releases its hold and journals no effect when the native writer refuses with <reason>' -TestCases @(
        @{ reason = 'binding_http_sys_absent_sni'; expected = 'absent' }
        @{ reason = 'binding_http_sys_unreadable'; expected = 'unreadable' }
    ) {
        $registration = if ($expected -eq 'absent') { [Vernimp.Windows.HttpSysEntry]::new() } else { $null }
        # This call stops at native argument validation, before any HTTP Server API call.
        Mock Set-WorkerIisHttpSysEntry {
            [Vernimp.Windows.HttpSys]::SetIisCertificate('test.example.test', $true, 9443, $registration, $Hash)
        }
        $report = Invoke-IisBind 'refused' $next ''
        $report.result.reason | Should -BeExactly $reason
        $report.result.ContainsKey('held') | Should -BeFalse
        @(Read-WorkerIisHolds $dir).Count | Should -Be 0
        (Get-Content -Raw -LiteralPath $journal.Path) | Should -Not -Match '"phase":"effect"'
    }

    It 'reports <reason> when the native recheck sees a different <change> before the first write' -TestCases @(
        @{ change = 'thumbprint'; reason = 'binding_previous_mismatch' }
        @{ change = 'owner'; reason = 'binding_http_sys_foreign_owner' }
        @{ change = 'store'; reason = 'binding_other_store' }
    ) {
        $script:entry = New-IisEntry $script:oldIisLeaf.Hash
        $expected = New-MockNativeIisEntry $script:oldIisLeaf.Hash
        $actual = New-MockNativeIisEntry $script:oldIisLeaf.Hash
        switch ($change) {
            'thumbprint' { $actual.Hash = $wanted.Hash }
            'owner' { $actual.AppId = [Guid]::Empty.ToString('D') }
            'store' { $actual.Store = 'WebHosting' }
        }
        Mock Set-WorkerIisHttpSysEntry { Invoke-TestIisNativeRecheck $expected $actual }
        $report = Invoke-IisBind 'raced' $next $prior
        $report.result.reason | Should -BeExactly $reason
        $report.result.ContainsKey('held') | Should -BeFalse
        @(Read-WorkerIisHolds $dir).Count | Should -Be 0
        (Get-Content -Raw -LiteralPath $journal.Path) | Should -Not -Match '"phase":"effect"'
    }

    It 'releases its hold on expiry after arming and before the first wildcard target' {
        $script:entry = New-IisEntry $script:oldIisLeaf.Hash
        Mock Read-WorkerHttpSysEntry { $script:entry }
        $holdSteps = [Collections.Generic.List[string]]::new()
        $hold = { param($Step, $Reason) $holdSteps.Add($Step) }
        $mayWrite = { if ($holdSteps.Count -gt 0) { throw 'lease_expired' } }
        { Set-WorkerBindingHash $binding $wanted $mayWrite @($script:oldIisLeaf) $prior $false $null $hold } | Should -Throw -ExpectedMessage 'lease_expired'
        @($holdSteps) | Should -Be @('arm', 'release')
        Should -Invoke Set-WorkerIisHttpSysEntry -Exactly -Times 0
    }

    It 'reports the other store when IIS already selects the requested certificate' {
        $script:entry = New-IisEntry $wanted.Hash
        $script:entry.Store = 'WebHosting'
        $script:overlay = $wanted.Hash # The IIS view sees My; HTTP.sys sees WebHosting.
        $report = Invoke-IisBind 'already_selected' $next $prior
        $report.result.reason | Should -BeExactly 'binding_other_store'
        $report.result.ContainsKey('held') | Should -BeFalse
        Should -Invoke Set-WorkerIisHttpSysEntry -Exactly -Times 0
    }

    It 'refuses a gateway port even when IIS already selects the requested certificate' {
        $binding.params.port = '443'
        $script:target.BindingInformation = '*:443:'
        $script:entry = New-IisEntry $wanted.Hash
        $report = Invoke-IisBind 'gateway_port' $next $next
        $report.result.reason | Should -BeExactly 'binding_http_sys_rdgw'
        $report.result.ContainsKey('held') | Should -BeFalse
        Should -Invoke Set-WorkerIisHttpSysEntry -Exactly -Times 0
    }

    It 'preserves the first wildcard effect and hold after <stop> at the second target' -TestCases @(
        @{ stop = 'expiry'; secondAttempts = 0 }, @{ stop = 'native refusal'; secondAttempts = 1 }
    ) {
        $script:entry = New-IisEntry $script:oldIisLeaf.Hash
        $script:ipv6Entry = New-IisEntry $script:oldIisLeaf.Hash
        $script:iisElapsed = 0.0
        $ctx.Clock.Elapsed = { $script:iisElapsed }
        $expected = New-MockNativeIisEntry $script:oldIisLeaf.Hash
        $actual = New-MockNativeIisEntry $script:oldIisLeaf.Hash
        $actual.AppId = [Guid]::Empty.ToString('D')
        Mock Read-WorkerHttpSysEntry { if ($Ip -eq '::') { return $script:ipv6Entry }; return $script:entry }
        Mock Set-WorkerIisHttpSysEntry {
            if ($Target.Name -eq '::') { Invoke-TestIisNativeRecheck $expected $actual; return }
            $script:entry = New-IisEntry $Hash
            if ($stop -eq 'expiry') { $script:iisElapsed = 111.0 }
        }
        $report = Invoke-IisBind 'partial' $next $prior
        $report.result.reason | Should -BeExactly 'binding_iis_commit_failed'
        $report.result.held | Should -BeTrue
        @(Read-WorkerIisHolds $dir)[0].reason | Should -BeExactly 'binding_iis_commit_failed'
        $reopened = Open-WorkerJournal $dir
        $reopened.Written[(Get-WorkerBindingKey $binding)] | Should -BeExactly $next
        Should -Invoke Set-WorkerIisHttpSysEntry -Exactly -Times 1 -ParameterFilter { $Target.Name -eq '0.0.0.0' }
        Should -Invoke Set-WorkerIisHttpSysEntry -Exactly -Times $secondAttempts -ParameterFilter { $Target.Name -eq '::' }
    }

    It 'creates a blank IPv4 wildcard and rolls back only that registration after restart' {
        $binding.params['option.iis_ssl_mode'] = 'IP:port'
        Mock Set-WorkerIisHttpSysEntry {
            $script:entry = if ($Hash.Length -eq 0) { $script:emptyIisEntry } else { New-IisEntry $Hash }
        }
        (Invoke-IisBind 'first' $next '').status | Should -BeExactly 'ok'
        $script:entry.Hash | Should -Be $wanted.Hash
        $key = Get-WorkerBindingKey $binding
        $legacy = & (Join-Path $PSScriptRoot 'fixtures/Read-Journal114.ps1') $dir
        $legacy.Written[$key] | Should -BeExactly $next
        $rows = @(Get-Content -LiteralPath $journal.Path | ForEach-Object { ConvertFrom-Json $_ } | Where-Object phase -eq 'effect')
        $rows.Count | Should -Be 2
        $rows[0].effect.http_sys.before | Should -BeExactly 'none'
        $rows[0].effect.http_sys.after | Should -BeExactly 'unreadable'
        $rows[1].effect.http_sys.before | Should -BeExactly 'none'
        $rows[1].effect.http_sys.after | Should -BeExactly $wanted.Thumbprint.ToLowerInvariant()
        $rows[0].effect.PSObject.Properties['iis_created'] | Should -BeNullOrEmpty
        $rows[1].effect.PSObject.Properties['iis_created'] | Should -BeNullOrEmpty
        $journal = Open-WorkerJournal $dir
        $journal.IisEffects[$key] | Should -BeExactly 'first'
        (Read-WorkerIisCreationPolicy $journal $key) | Should -BeExactly $script:policy
        (Invoke-IisBind 'clear' '' $next).status | Should -BeExactly 'ok'
        $script:entry.Found | Should -BeFalse
        $script:target.BindingInformation | Should -BeExactly '*:9443:'
        Should -Invoke Set-WorkerIisHttpSysEntry -Exactly -Times 1 -ParameterFilter { $Hash.Length -eq 0 -and $Target.Name -ceq '0.0.0.0' }
        $journal = Open-WorkerJournal $dir
        $journal.Written.ContainsKey($key) | Should -BeFalse
        (Read-WorkerIisCreationPolicy $journal $key) | Should -BeExactly ''
        (Invoke-IisBind 'repeat_clear' '' $next).status | Should -BeExactly 'ok'
        Should -Invoke Set-WorkerIisHttpSysEntry -Exactly -Times 2
    }

    It 'updates and restores an existing <name> registration' -TestCases @(
        @{ name = 'IPv4 wildcard'; sni = $false; targetName = '0.0.0.0' }
        @{ name = 'SNI hostname'; sni = $true; targetName = 'site.example.test' }
    ) {
        if ($sni) {
            $script:target.SslFlags = 1
            $binding.params.hostname = $targetName
            $script:target.BindingInformation += $targetName
        }
        $script:entry = New-IisEntry $script:oldIisLeaf.Hash
        Mock Set-WorkerIisHttpSysEntry { $script:entry = New-IisEntry $Hash $Target.Before.Policy }
        (Invoke-IisBind 'renew' $next $prior).status | Should -BeExactly 'ok'
        $script:entry.Hash | Should -Be $wanted.Hash
        $script:entry.Policy | Should -BeExactly $script:policy
        $journal = Open-WorkerJournal $dir
        (Invoke-IisBind 'restore_prior' $prior $next).status | Should -BeExactly 'ok'
        $script:entry.Hash | Should -Be $script:oldIisLeaf.Hash
        Should -Invoke Set-WorkerIisHttpSysEntry -Exactly -Times 2 -ParameterFilter { $Target.Sni -eq $sni -and $Target.Name -ceq $targetName -and $Target.Before.Found }
    }

    It 'keeps the TLS settings of a <name> binding with sslFlags <flags>' -TestCases @(
        @{ name = 'wildcard'; flags = 124; hostName = '' }
        @{ name = 'wildcard'; flags = 64; hostName = '' }
        @{ name = 'SNI'; flags = 125; hostName = 'site.example.test' }
        @{ name = 'SNI'; flags = 5; hostName = 'site.example.test' }
    ) {
        $script:target.SslFlags = $flags
        $binding.params.hostname = $hostName
        $script:target.BindingInformation += $hostName
        $script:entry = New-IisEntry $script:oldIisLeaf.Hash
        Mock Set-WorkerIisHttpSysEntry { $script:entry = New-IisEntry $Hash $Target.Before.Policy }
        (Invoke-IisBind 'renew' $next $prior).status | Should -BeExactly 'ok'
        $script:entry.Hash | Should -Be $wanted.Hash
        # A repeated bind proves the state again without a write.
        (Invoke-IisBind 'again' $next $next).status | Should -BeExactly 'ok'
        Should -Invoke Set-WorkerIisHttpSysEntry -Exactly -Times 1 -ParameterFilter { $Target.Sni -eq [bool]($flags -band 1) }
        (Invoke-IisBind 'restore_prior' $prior $next).status | Should -BeExactly 'ok'
        $script:entry.Hash | Should -Be $script:oldIisLeaf.Hash
        $script:target.SslFlags | Should -Be $flags
    }

    It 'reports a TLS setting that <what> lost during the write' -TestCases @(
        @{ what = 'HTTP.sys'; policy = '3'; flags = 64 }
        @{ what = 'the IIS binding'; policy = '1'; flags = 0 }
    ) {
        $script:target.SslFlags = 64
        $script:entry = New-IisEntry $script:oldIisLeaf.Hash
        $script:lost = @{ policy = $policy * 64; flags = $flags }
        Mock Set-WorkerIisHttpSysEntry { $script:entry = New-IisEntry $Hash $script:lost.policy; $script:target.SslFlags = $script:lost.flags }
        $report = Invoke-IisBind 'renew' $next $prior
        $report.status | Should -BeExactly 'failed'
        $report.result.reason | Should -BeExactly 'binding_iis_not_applied'
        $report.result.held | Should -BeTrue
    }

    It 'fails and holds the endpoint when the extended settings of the <name> entry are <after> after the write' -TestCases @(
        @{ name = 'wildcard'; flags = 0; hostName = ''; after = 'default' }
        @{ name = 'wildcard'; flags = 0; hostName = ''; after = 'unreadable' }
        @{ name = 'SNI'; flags = 1; hostName = 'site.example.test'; after = 'default' }
        @{ name = 'SNI'; flags = 1; hostName = 'site.example.test'; after = 'unreadable' }
    ) {
        $script:target.SslFlags = $flags
        $binding.params.hostname = $hostName
        $script:target.BindingInformation += $hostName
        $script:entry = New-IisEntry $script:oldIisLeaf.Hash
        $script:lost = $after
        Mock Set-WorkerIisHttpSysEntry { $script:entry = New-IisEntry $Hash $Target.Before.Policy; $script:settings = $script:lost }
        $report = Invoke-IisBind 'renew' $next $prior
        $report.status | Should -BeExactly 'failed'
        $report.result.reason | Should -BeExactly 'binding_http_sys_extended_changed'
        $report.result.held | Should -BeTrue
        # The hold file keeps a reason that earlier releases can read.
        @(Read-WorkerIisHolds $dir)[0].reason | Should -BeExactly 'check_not_completed'
        $script:settings = 'ext'
        foreach ($retry in 'retry', 'retry_2') { (Invoke-IisBind $retry $next $prior).result.reason | Should -BeExactly 'binding_iis_write_held' }
        (Invoke-IisBind 'same' $next $next).result.reason | Should -BeExactly 'binding_iis_write_held'
        Should -Invoke Set-WorkerIisHttpSysEntry -Exactly -Times 1
    }

    It 'delivers with a note on the host when Windows does not return some extended settings' {
        $script:entry = New-IisEntry $script:oldIisLeaf.Hash
        $script:settings = ('a' * 64) + ':unread=5'
        Mock Set-WorkerIisHttpSysEntry { $script:entry = New-IisEntry $Hash $Target.Before.Policy }
        (Invoke-IisBind 'renew' $next $prior).status | Should -BeExactly 'ok'
        [IO.File]::ReadAllText((Join-Path $dir 'worker.log')) | Should -Match 'http_sys_settings_unread:\*:9443'
        (Get-Content -Raw -LiteralPath $journal.Path) | Should -Not -Match 'http_sys_unread|unread='
    }

    It 'refuses before the write when the extended settings cannot be read, and sets no hold' {
        $script:entry = New-IisEntry $script:oldIisLeaf.Hash
        $script:settings = 'unreadable'
        $report = Invoke-IisBind 'renew' $next $prior
        $report.result.reason | Should -BeExactly 'binding_http_sys_extended_unreadable'
        $report.result.ContainsKey('held') | Should -BeFalse
        @(Read-WorkerIisHolds $dir).Count | Should -Be 0
        Should -Invoke Set-WorkerIisHttpSysEntry -Exactly -Times 0
    }

    It 'does not create an HTTP.sys entry for a binding with TLS settings' {
        $script:target.SslFlags = 68
        $ctx.FailureDetail = $true
        $report = Invoke-IisBind 'first' $next ''
        $report.result.reason | Should -BeExactly 'binding_iis_tls_flags_unsupported'
        $report.result.detail | Should -BeExactly 'disable_http2+disable_legacy_tls'
        Should -Invoke Set-WorkerIisHttpSysEntry -Exactly -Times 0
    }

    It 'refuses a clear without proof that the agent created the matching registration' {
        $script:entry = New-IisEntry $wanted.Hash
        $key = Get-WorkerBindingKey $binding
        $journal.Written[$key] = $next
        $journal.Previous[$key] = ''
        $journal.IisEffects[$key] = 'current_write'
        (Invoke-IisBind 'clear' '' $next).result.reason | Should -BeExactly 'binding_clear_requires_operator'
        Save-WorkerIisCreation $journal $key 'stale_write' $script:policy
        (Invoke-IisBind 'stale_creation' '' $next).result.reason | Should -BeExactly 'binding_clear_requires_operator'
        Save-WorkerIisCreation $journal $key 'current_write' ('2' * 64)
        (Invoke-IisBind 'changed_options' '' $next).result.reason | Should -BeExactly 'binding_clear_requires_operator'
        $script:entry.Hash | Should -Be $wanted.Hash
        Should -Invoke Set-WorkerIisHttpSysEntry -Exactly -Times 0
    }

    It 'reports an unreadable hold file during <phase>' -TestCases @(
        @{ phase = 'arm'; failAt = 2; writeCount = 0 }
        @{ phase = 'failed'; failAt = 3; writeCount = 1 }
    ) {
        $script:holdReads = 0
        Mock Read-WorkerIisHolds { if (++$script:holdReads -ge $failAt) { throw 'hold_state_unreadable' } }
        $report = Invoke-IisBind 'broken_hold' $next ''
        $report.status | Should -BeExactly 'failed'
        $report.result.reason | Should -BeExactly 'hold_state_unreadable'
        $report.result.held | Should -BeTrue
        Should -Invoke Set-WorkerIisHttpSysEntry -Exactly -Times $writeCount
    }

    It 'keeps the hold when only the <side> read-back reports the desired selection' -TestCases @(
        @{ side = 'IIS' }, @{ side = 'HTTP.sys' }
    ) {
        $script:entry = New-IisEntry $script:oldIisLeaf.Hash
        Mock Set-WorkerIisHttpSysEntry {
            if ($side -ceq 'IIS') { $script:overlay = $Hash }
            else {
                $script:entry = New-IisEntry $Hash
                $script:overlay = $script:oldIisLeaf.Hash
            }
        }
        $result = Invoke-IisBind 'nearly_applied' $next $prior
        $result.status | Should -BeExactly 'failed'
        $result.result.reason | Should -BeExactly 'binding_iis_not_applied'
        $result.result.held | Should -BeTrue
        @(Read-WorkerIisHolds $dir)[0].reason | Should -BeExactly 'check_not_completed'
        (Read-WorkerIisCreationPolicy (Open-WorkerJournal $dir) (Get-WorkerBindingKey $binding)) | Should -BeExactly ''
    }
}
