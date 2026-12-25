BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Clock.ps1"
    . "$base/Wire.ps1"
    . "$base/State.ps1"
    . "$base/Windows.ps1"
    . "$base/Agent.ps1"
    Initialize-WorkerTls
    function New-TestSecretText {
        $bytes = [byte[]]::new(32)
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
        return [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+','-').Replace('/','_')
    }
    function New-FakeContext {
        $timer = @{ Value = 0.0 }
        $c = New-WorkerContext $TestDrive $null $null @{
            Elapsed = { $timer.Value }.GetNewClosure()
            Utc = { [datetime]'2026-05-20T01:00:00Z' }
            Wait = { param($delay) $timer.Value += $delay }.GetNewClosure()
        }
        $c.ReadOnly = $false
        $c.Directory = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        $null = [IO.Directory]::CreateDirectory($c.Directory)
        return $c
    }
    function New-TestLease($Operation, $Id = 'op_1', $Lease = 'lease_1') {
        $json = ConvertTo-Json -Depth 8 -Compress -InputObject @{ id = $Id; lease = $Lease; lease_seconds = 120; operation = $Operation }
        return ,(ConvertFrom-WorkerJson ([Text.Encoding]::UTF8.GetBytes($json)))
    }
    # A real certificate with its private key (exported with a password, loaded back as an
    # ephemeral key, so nothing is stored anywhere).
    function New-KeyedLeaf([datetime] $Utc, [int] $Days, [string] $Usage, [bool] $Ca) {
        $rsa = [Security.Cryptography.RSA]::Create(2048)
        try {
            $csr = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=localhost', $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $null = $csr.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($Ca,$false,0,$true))
            if ($Usage) {
                $oids = [Security.Cryptography.OidCollection]::new()
                [void]$oids.Add([Security.Cryptography.Oid]::new($Usage))
                $null = $csr.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids,$false))
            }
            $cert = $csr.CreateSelfSigned($Utc.AddDays(-30), $Utc.AddDays($Days))
            try {
                $password = New-TestSecretText
                return @{ Pfx = $cert.Export('Pfx', $password); Password = $password; Fingerprint = (Get-WorkerSha256 $cert.RawData); Thumbprint = $cert.Thumbprint }
            } finally { $cert.Dispose() }
        } finally { $rsa.Dispose() }
    }
    function New-KeyedCopy($Leaf) {
        return [Security.Cryptography.X509Certificates.X509Certificate2]::new($Leaf.Pfx, $Leaf.Password, [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet)
    }
    function Get-TestLog($Context) {
        $path = Join-Path $Context.Directory 'worker.log'
        if (Test-Path -LiteralPath $path) { return ((Get-Content -LiteralPath $path) -join ' ') }
        return ''
    }
    function Get-TestResults($Journal) {
        return @([IO.File]::ReadLines($Journal.Path) | ForEach-Object { ConvertFrom-WorkerJson ([Text.Encoding]::UTF8.GetBytes($_)) } | Where-Object { $_.phase -eq 'result' })
    }
    function Get-TestStatuses($Journal) { return @(Get-TestResults $Journal | ForEach-Object { $_.report.status }) }
    $now = [datetime]'2026-05-20T01:00:00Z'
    $good = New-KeyedLeaf $now 30 '' $false
    $expired = New-KeyedLeaf $now -1 '' $false
    $clientOnly = New-KeyedLeaf $now 30 '1.3.6.1.5.5.7.3.2' $false
    $authority = New-KeyedLeaf $now 30 '' $true
    $other = New-KeyedLeaf $now 30 '' $false
    $clear = @{ ModuleLogging = $false; ScriptBlockLogging = $false; Transcription = $false }
}
Describe 'Managed bind refusals with real certificates' {
    BeforeEach {
        $ctx = New-FakeContext
        $journal = Open-WorkerJournal $ctx.Directory
        $script:leaf = $good
        $script:reads = 0
        $binding = @{ kind = 'rdgw'; params = @{} }
        Mock Get-WorkerLoggingPolicy { $clear }
        Mock Invoke-WorkerRequest { @{Status=204; RetryAfter=0} } -ParameterFilter { $Route -eq 'report' }
        Mock Get-WorkerCertificates { ,@((New-KeyedCopy $script:leaf)) }
        Mock Test-WorkerDeliveryKey { $true }
        Mock Set-WorkerBindingHash {}
    }
    It 'binds a valid managed leaf, so the refusals below are not blanket' {
        $journal.Imported[$good.Fingerprint] = @{ Key = 'managed' }
        Mock Read-WorkerSelection { if (++$script:reads -eq 1) { '' } else { $good.Fingerprint } }
        Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='bind'; binding=$binding; fingerprint=$good.Fingerprint; previous=''}) 0
        Should -Invoke Set-WorkerBindingHash -Times 1 -Exactly
        Get-TestStatuses $journal | Should -Be 'ok'
    }
    It 'refuses a leaf whose key link is not the delivered key' {
        $journal.Imported[$good.Fingerprint] = @{ Key = 'managed' }
        Mock Test-WorkerDeliveryKey { $false }
        Mock Read-WorkerSelection { '' }
        Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='bind'; binding=$binding; fingerprint=$good.Fingerprint; previous=''}) 0
        Should -Invoke Set-WorkerBindingHash -Times 0 -Exactly
        Get-TestStatuses $journal | Should -Be 'failed'
        Get-TestLog $ctx | Should -Match 'binding_certificate_not_delivered'
    }
    It 'refuses an expired, clientAuth-only or CA leaf even though it is managed' {
        Mock Read-WorkerSelection { '' }
        $n = 0
        foreach ($case in @(@($expired,'binding_certificate_validity'), @($clientOnly,'binding_certificate_usage'), @($authority,'binding_certificate_usage'))) {
            $script:leaf = $case[0]
            $journal.Imported[$case[0].Fingerprint] = @{ Key = 'managed' }
            Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='bind'; binding=$binding; fingerprint=$case[0].Fingerprint; previous=''} ('op_' + (++$n))) 0
            Get-TestLog $ctx | Should -Match $case[1]
        }
        Should -Invoke Set-WorkerBindingHash -Times 0 -Exactly
        @(Get-TestStatuses $journal | Select-Object -Unique) | Should -Be 'failed'
    }
    It 'refuses to bind while the leaf key does not sign for its certificate' {
        $journal.Imported[$other.Fingerprint] = @{ Key = 'managed' }
        $script:leaf = $other
        Mock Read-WorkerSelection { '' }
        Mock Assert-WorkerKeyMatch { throw 'pfx_key_mismatch' }
        Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='bind'; binding=$binding; fingerprint=$other.Fingerprint; previous=''}) 0
        Should -Invoke Set-WorkerBindingHash -Times 0 -Exactly
        Get-TestStatuses $journal | Should -Be 'failed'
    }
}
Describe 'Rollback exception and effect journal' {
    BeforeEach {
        Mock Read-WorkerHttpSysExtended { 'ext' }
        $ctx = New-FakeContext
        $journal = Open-WorkerJournal $ctx.Directory
        $binding = @{ kind = 'rdgw'; params = @{} }
        $script:certs = @($good, $other)
        Mock Get-WorkerLoggingPolicy { $clear }
        Mock Invoke-WorkerRequest { @{Status=204; RetryAfter=0} } -ParameterFilter { $Route -eq 'report' }
        Mock Get-WorkerCertificates { ,@($script:certs | ForEach-Object { New-KeyedCopy $_ }) }
        Mock Test-WorkerDeliveryKey { $true }
    }
    It 'rolls back to the previous certificate only while it is valid' {
        # The agent wrote M ($good) over F ($expired). F has since expired.
        $script:certs = @($good, $expired)
        $journal.Imported[$good.Fingerprint] = @{ Key = 'managed' }
        $journal.Previous['rdgw'] = $expired.Fingerprint
        $journal.Written['rdgw'] = $good.Fingerprint
        Mock Read-WorkerSelection { $good.Fingerprint }
        Mock Set-WorkerBindingHash {}
        Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='bind'; binding=$binding; fingerprint=$expired.Fingerprint; previous=$good.Fingerprint}) 0
        Should -Invoke Set-WorkerBindingHash -Times 0 -Exactly
        Get-TestLog $ctx | Should -Match 'binding_certificate_validity'
        # The same rollback to a leaf that is still valid goes through.
        $script:certs = @($good, $other)
        $journal.Previous['rdgw'] = $other.Fingerprint
        $script:reads = 0
        Mock Read-WorkerSelection { if (++$script:reads -eq 1) { $good.Fingerprint } else { $other.Fingerprint } }
        Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='bind'; binding=$binding; fingerprint=$other.Fingerprint; previous=$good.Fingerprint} 'op_2') 0
        Should -Invoke Set-WorkerBindingHash -Times 1 -Exactly -ParameterFilter { !$GrantKeyRead }
    }
    It 'refuses a rollback when the binding no longer holds what the agent wrote' {
        $journal.Previous['rdgw'] = $other.Fingerprint
        $journal.Written['rdgw'] = $good.Fingerprint
        # An administrator has since selected a third certificate on purpose.
        $third = 'c' * 64
        Mock Read-WorkerSelection { $third }
        Mock Set-WorkerBindingHash {}
        Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='bind'; binding=$binding; fingerprint=$other.Fingerprint; previous=$third}) 0
        Should -Invoke Set-WorkerBindingHash -Times 0 -Exactly
        Get-TestLog $ctx | Should -Match 'binding_certificate_not_delivered'
    }
    It 'records the effect when the write returns, so a failed read-back still leaves a usable rollback' {
        $journal.Imported[$good.Fingerprint] = @{ Key = 'managed' }
        # Gateway accepts SetCertificate, but CertHash still reads the old value.
        Mock Read-WorkerSelection { $other.Fingerprint }
        Mock Set-WorkerBindingHash { & $Written @{ http_sys = @{ before = ('a' * 40); after = ('b' * 40) } } }
        Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='bind'; binding=$binding; fingerprint=$good.Fingerprint; previous=$other.Fingerprint}) 0
        Get-TestStatuses $journal | Should -Be 'failed'
        $after = Open-WorkerJournal $ctx.Directory
        $after.Previous['rdgw'] | Should -BeExactly $other.Fingerprint
        $after.Written['rdgw'] | Should -BeExactly $good.Fingerprint
        $effectRow = @([IO.File]::ReadLines($journal.Path) | ForEach-Object { ConvertFrom-WorkerJson ([Text.Encoding]::UTF8.GetBytes($_)) } | Where-Object { $_.phase -eq 'effect' })
        $effectRow.Count | Should -Be 1
        $effectRow[0].effect.http_sys.before | Should -BeExactly ('a' * 40)
        $effectRow[0].effect.http_sys.after | Should -BeExactly ('b' * 40)
        # Later the read-back catches up and the server asks for the previous certificate back.
        Mock Read-WorkerSelection { $good.Fingerprint }
        Mock Set-WorkerBindingHash {}
        Invoke-WorkerLease $ctx $after (New-TestLease @{kind='bind'; binding=$binding; fingerprint=$other.Fingerprint; previous=$good.Fingerprint} 'op_rollback') 0
        Should -Invoke Set-WorkerBindingHash -Times 1 -Exactly -ParameterFilter { $Previous -ceq $good.Fingerprint }
    }
    It 'journals an HTTP.sys entry an IIS write changed beside its target, reports failed and keeps the rollback' {
        $journal.Imported[$good.Fingerprint] = @{ Key = 'managed' }
        $iisBinding = @{ kind = 'iis'; params = @{ site = 'A'; ip = '*'; port = '443'; hostname = 'a.example.test' } }
        $site = [pscustomobject]@{ Protocol = 'https'; BindingInformation = '*:443:a.example.test'; SslFlags = 1; CertificateHash = [byte[]]@(1..20); CertificateStoreName = 'My' }
        $script:iis = [pscustomobject]@{ Sites = @(@{ Name = 'A'; Bindings = @($site) }); Commits = 0 }
        $script:iis | Add-Member ScriptMethod CommitChanges {}
        $script:iis | Add-Member ScriptMethod Dispose {}
        Mock Open-WorkerIis { $script:iis }
        Mock Assert-WorkerPriorHash {}
        Mock Get-WorkerGatewayState { @{ Present = $false; Configured = $false; Hash = [byte[]]@(); Ports = @() } }
        $app = '4dc3e181-e14b-4a21-b022-59fc669b0914'
        Mock Read-WorkerHttpSysSniEntry { @{ Found = $true; Hash = $script:iis.Sites[0].Bindings[0].CertificateHash; AppId = $app; Store = 'My' } }
        Mock Set-WorkerIisHttpSysEntry {
            $script:iis.Commits++
            $script:iis.Sites[0].Bindings[0].CertificateHash = $Hash
        }
        # [::] is absent before the write and present after it.
        Mock Read-WorkerHttpSysEntry {
            if ($Ip -eq '::' -and $script:iis.Commits -gt 0) { return @{ Found = $true; Hash = [byte[]]@(21..40); AppId = $app; Store = 'My' } }
            return @{ Found = $false; Hash = [byte[]]@(); AppId = ''; Store = '' }
        }
        Mock Read-WorkerSelection { $other.Fingerprint }
        Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='bind'; binding=$iisBinding; fingerprint=$good.Fingerprint; previous=$other.Fingerprint}) 0
        $script:iis.Commits | Should -Be 1
        Get-TestStatuses $journal | Should -Be 'failed'
        Get-TestLog $ctx | Should -Match 'binding_http_sys_other_changed:\[::\]:443'
        # The rows survive a restart, with the change, and the rollback they allow.
        $after = Open-WorkerJournal $ctx.Directory
        $bindingKey = Get-WorkerBindingKey $iisBinding
        $after.Written[$bindingKey] | Should -BeExactly $good.Fingerprint
        $after.Previous[$bindingKey] | Should -BeExactly $other.Fingerprint
        $rows = @([IO.File]::ReadLines($journal.Path) | ForEach-Object { ConvertFrom-WorkerJson ([Text.Encoding]::UTF8.GetBytes($_)) } | Where-Object { $_.phase -eq 'effect' })
        $rows.Count | Should -Be 2
        $rows[0].effect.Contains('http_sys_others') | Should -BeFalse
        $rows[1].effect.http_sys.before | Should -BeExactly '0102030405060708090a0b0c0d0e0f1011121314'
        $rows[1].effect.http_sys_others.Count | Should -Be 1
        $rows[1].effect.http_sys_others[0].entry | Should -BeExactly '[::]:443'
        $rows[1].effect.http_sys_others[0].before | Should -BeExactly 'none'
        $rows[1].effect.http_sys_others[0].after | Should -BeExactly '15161718191a1b1c1d1e1f202122232425262728'
        # The journal takes nothing else in that field.
        $good_other = @{ entry = '0.0.0.0:443'; before = 'none'; after = 'unreadable' }
        $effect = @{ kind = 'bind'; binding = $iisBinding; previous = $other.Fingerprint; http_sys_others = [object[]]@($good_other) }
        { Set-WorkerJournalEffect $after 'op_1' $effect } | Should -Not -Throw
        foreach ($bad in @(
            [object[]]@(), [object[]]@($good_other, $good_other, $good_other), 'text',
            [object[]]@(@{ entry = 'a.example.test:443'; before = 'none'; after = 'none' }),
            [object[]]@(@{ entry = '0.0.0.0:443'; before = 'free text'; after = 'none' }),
            [object[]]@(@{ entry = '0.0.0.0:443'; before = 'none'; after = 'none'; note = 'x' })
        )) {
            $effect.http_sys_others = $bad
            { Set-WorkerJournalEffect $after 'op_1' $effect } | Should -Throw -Because (ConvertTo-Json -Compress -InputObject $bad)
        }
    }
    It 'reports ok for a repeated rollback whose target is already in place, and changes nothing' {
        # The first rollback put $other back over $good. Previous now holds $good and Written holds $other.
        $journal.Previous['rdgw'] = $good.Fingerprint
        $journal.Written['rdgw'] = $other.Fingerprint
        Mock Read-WorkerSelection { $other.Fingerprint }
        Mock Set-WorkerBindingHash {}
        Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='bind'; binding=$binding; fingerprint=$other.Fingerprint; previous=$good.Fingerprint}) 0
        Should -Invoke Set-WorkerBindingHash -Times 0 -Exactly
        Get-TestStatuses $journal | Should -Be 'ok'
    }
    It 'still refuses that request when the binding holds something else now, or the agent never wrote the certificate' {
        $journal.Previous['rdgw'] = $good.Fingerprint
        $journal.Written['rdgw'] = $other.Fingerprint
        $third = 'c' * 64
        Mock Read-WorkerSelection { $third }
        Mock Set-WorkerBindingHash {}
        Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='bind'; binding=$binding; fingerprint=$other.Fingerprint; previous=$third}) 0
        [void]$journal.Written.Remove('rdgw')
        Mock Read-WorkerSelection { $other.Fingerprint }
        Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='bind'; binding=$binding; fingerprint=$other.Fingerprint; previous=$good.Fingerprint} 'op_2') 0
        Should -Invoke Set-WorkerBindingHash -Times 0 -Exactly
        @(Get-TestStatuses $journal | Select-Object -Unique) | Should -Be 'failed'
        ([regex]::Matches((Get-TestLog $ctx), 'binding_certificate_not_delivered')).Count | Should -Be 2
    }
    It 'refuses an effect row with a malformed HTTP.sys record when the journal is read' {
        Add-WorkerJournal $journal @{ phase = 'intent'; id = 'op_x' }
        Add-WorkerJournal $journal @{ phase = 'effect'; id = 'op_x'; effect = @{ kind = 'bind'; binding = $binding; previous = ''; written = $good.Fingerprint; http_sys = @{ before = 'not a hash'; after = 'none' } } }
        { Open-WorkerJournal $ctx.Directory } | Should -Throw
    }
    It 'still reads a bind effect journalled before the written fingerprint was recorded' {
        Add-WorkerJournal $journal @{ phase = 'intent'; id = 'op_old' }
        Add-WorkerJournal $journal @{ phase = 'result'; id = 'op_old'; report = @{ id = 'op_old'; lease = 'l'; status = 'ok'; result = @{} }; effect = @{ kind = 'bind'; binding = $binding; previous = $other.Fingerprint } }
        $old = Open-WorkerJournal $ctx.Directory
        $old.Previous['rdgw'] | Should -BeExactly $other.Fingerprint
        $old.Written.ContainsKey('rdgw') | Should -BeFalse
    }
}
Describe 'RDP listener key access on an already selected certificate' {
    BeforeEach {
        $ctx = New-FakeContext
        $journal = Open-WorkerJournal $ctx.Directory
        $journal.Imported[$good.Fingerprint] = @{ Key = 'managed' }
        Mock Get-WorkerLoggingPolicy { $clear }
        Mock Invoke-WorkerRequest { @{Status=204; RetryAfter=0} } -ParameterFilter { $Route -eq 'report' }
        Mock Get-WorkerCertificates { ,@((New-KeyedCopy $good)) }
        Mock Test-WorkerDeliveryKey { $true }
        Mock Read-WorkerSelection { $good.Fingerprint }
        Mock Set-WorkerBindingHash {}
        Mock Grant-WorkerRdpKeyRead {}
    }
    It 'checks and grants NETWORK SERVICE read before reporting ok' {
        $op = @{kind='bind'; binding=@{kind='rdp_listener';params=@{}}; fingerprint=$good.Fingerprint; previous=''}
        Invoke-WorkerLease $ctx $journal (New-TestLease $op) 0
        Should -Invoke Grant-WorkerRdpKeyRead -Times 1 -Exactly
        Should -Invoke Set-WorkerBindingHash -Times 0 -Exactly
        Get-TestStatuses $journal | Should -Be 'ok'
    }
    It 'reports failed when the grant is refused, not ok' {
        Mock Grant-WorkerRdpKeyRead { throw 'binding_rdp_key_access_denied' }
        $op = @{kind='bind'; binding=@{kind='rdp_listener';params=@{}}; fingerprint=$good.Fingerprint; previous=''}
        Invoke-WorkerLease $ctx $journal (New-TestLease $op) 0
        Get-TestStatuses $journal | Should -Be 'failed'
    }
    It 'does not touch the key for other roles' {
        $op = @{kind='bind'; binding=@{kind='rdgw';params=@{}}; fingerprint=$good.Fingerprint; previous=''}
        Invoke-WorkerLease $ctx $journal (New-TestLease $op) 0
        Should -Invoke Grant-WorkerRdpKeyRead -Times 0 -Exactly
        Get-TestStatuses $journal | Should -Be 'ok'
    }
}
Describe 'Local mode and PowerShell logging refuse writes before any Windows call' {
    BeforeEach {
        $ctx = New-FakeContext
        $ctx.ModeFromDisk = $true
        $journal = Open-WorkerJournal $ctx.Directory
        $script:policy = $clear
        $fp = 'a' * 64
        Mock Get-WorkerLoggingPolicy { $script:policy }
        Mock Get-WorkerCertificates { throw 'unexpected Windows call' }
        Mock Install-WorkerPfx { throw 'unexpected Windows call' }
        Mock Set-WorkerBindingHash { throw 'unexpected Windows call' }
        Mock Invoke-WorkerRequest { @{Status=204; RetryAfter=0} } -ParameterFilter { $Route -eq 'report' }
        Mock Invoke-WorkerRequest { throw 'unexpected artifact request' } -ParameterFilter { $Route -eq 'artifact' }
        $import = @{ kind='import_pfx'; fingerprint=$fp; password=(New-TestSecretText); artifact_token=(New-TestSecretText) }
        $bind = @{ kind='bind'; binding=@{kind='rdgw';params=@{}}; fingerprint=$fp; previous='' }
    }
    It 'treats a missing mode file as read-only' {
        Test-Path -LiteralPath (Join-Path $ctx.Directory 'mode.json') | Should -BeFalse
        Invoke-WorkerLease $ctx $journal (New-TestLease $import) 0
        Invoke-WorkerLease $ctx $journal (New-TestLease $bind 'op_bind') 0
        Should -Invoke Get-WorkerCertificates -Times 0 -Exactly
        Should -Invoke Invoke-WorkerRequest -Times 0 -Exactly -ParameterFilter { $Route -eq 'artifact' }
        @(Get-TestStatuses $journal) | Should -Be @('failed','failed')
        ([regex]::Matches((Get-TestLog $ctx), 'worker_read_only')).Count | Should -Be 2
    }
    It 'refuses writes while Module Logging or Transcription is on, but not for Script Block Logging alone' {
        Set-WorkerMode $ctx.Directory $false
        $script:policy = @{ ModuleLogging = $true; ScriptBlockLogging = $false; Transcription = $false }
        Invoke-WorkerLease $ctx $journal (New-TestLease $import) 0
        $script:policy = @{ ModuleLogging = $false; ScriptBlockLogging = $false; Transcription = $true }
        Invoke-WorkerLease $ctx $journal (New-TestLease $bind 'op_bind') 0
        Should -Invoke Get-WorkerCertificates -Times 0 -Exactly
        Should -Invoke Invoke-WorkerRequest -Times 0 -Exactly -ParameterFilter { $Route -eq 'artifact' }
        ([regex]::Matches((Get-TestLog $ctx), 'powershell_logging_active')).Count | Should -Be 2
        # Script Block Logging records code text only; the worker's code holds no secret.
        $script:policy = @{ ModuleLogging = $false; ScriptBlockLogging = $true; Transcription = $false }
        Mock Get-WorkerCertificates { ,@() }
        Mock Read-WorkerSelection { '' }
        Invoke-WorkerLease $ctx $journal (New-TestLease $bind 'op_sbl') 0
        Get-TestLog $ctx | Should -Match 'binding_certificate_not_delivered'
    }
    It 'stops a lease with worker_mode_invalid, not a protocol or transport cause, when mode.json is corrupt' {
        foreach ($content in @('not json', '{"read_only":"yes"}', '{"read_only":false,"x":1}', '[]')) {
            [IO.File]::WriteAllText((Join-Path $ctx.Directory 'mode.json'), $content)
            { Invoke-WorkerLease $ctx $journal (New-TestLease $bind 'op_mode') 0 } | Should -Throw -ExpectedMessage 'worker_mode_invalid' -Because $content
        }
        # The loop turns that into its own log line, once, and not into transport_failed.
        $loop = @{ Failures = 0; Auth = 0; Suspended = $false; ModeInvalid = $false }
        1..3 | ForEach-Object { Get-WorkerFailureDelay $ctx $loop 'worker_mode_invalid' | Should -BeGreaterOrEqual 2 }
        $log = Get-TestLog $ctx
        ([regex]::Matches($log, 'worker_mode_invalid')).Count | Should -Be 1
        $log | Should -Not -Match 'transport_failed'
        (Get-WorkerEventText 'worker_mode_invalid') | Should -Match 'mode.json'
    }
    It 'still answers inventory under a logging policy' {
        Set-WorkerMode $ctx.Directory $true
        $script:policy = @{ ModuleLogging = $true; ScriptBlockLogging = $true; Transcription = $true }
        Mock Get-WorkerCertificates { ,@() }
        Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='inventory'}) 0
        Get-TestStatuses $journal | Should -Be 'ok'
    }
}
Describe 'inventory with a fingerprint reports only a managed, matching leaf' {
    BeforeEach {
        $ctx = New-FakeContext
        $journal = Open-WorkerJournal $ctx.Directory
        $journal.Imported[$good.Fingerprint] = @{ Key = 'managed' }
        Mock Get-WorkerLoggingPolicy { $clear }
        Mock Invoke-WorkerRequest { @{Status=204; RetryAfter=0} } -ParameterFilter { $Route -eq 'report' }
        Mock Get-WorkerCertificates { ,@((New-KeyedCopy $good), (New-KeyedCopy $other)) }
        Mock Test-WorkerDeliveryKey { $Certificate.Thumbprint -ceq $good.Thumbprint }
    }
    It 'omits a foreign leaf that has a key, and a managed leaf whose key no longer matches' {
        Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='inventory'; fingerprint=$other.Fingerprint} 'op_foreign') 0
        Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='inventory'; fingerprint=$good.Fingerprint} 'op_managed') 0
        Mock Assert-WorkerKeyMatch { throw 'pfx_key_mismatch' }
        Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='inventory'; fingerprint=$good.Fingerprint} 'op_broken') 0
        $found = @(Get-TestResults $journal | ForEach-Object { , @($_.report.result.certificates | ForEach-Object { $_.fingerprint }) })
        $found[0].Count | Should -Be 0
        $found[1] | Should -Be @($good.Fingerprint)
        $found[2].Count | Should -Be 0
    }
    It 'still lists every leaf with a key when no fingerprint is asked for' {
        Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='inventory'} 'op_all') 0
        $listed = @(Get-TestResults $journal | ForEach-Object { $_.report.result.certificates | ForEach-Object { $_.fingerprint } })
        $listed.Count | Should -Be 2
        $listed | Should -Contain $good.Fingerprint
        $listed | Should -Contain $other.Fingerprint
    }
    It 'leaves out the identity of this agent and of a former one that setup has set aside' {
        $ctx.OwnKey = 'VernimpWorker-' + '1' * 32
        Mock Test-WorkerKeyOwner { $Certificate.Thumbprint -ceq $other.Thumbprint -and $AnyAgent }
        Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='inventory'} 'op_former') 0
        @(Get-TestResults $journal | ForEach-Object { $_.report.result.certificates | ForEach-Object { $_.fingerprint } }) | Should -Be @($good.Fingerprint)
    }
}
Describe 'import_pfx never replaces the key of a certificate VERNIMP did not deliver' {
    BeforeEach {
        $ctx = New-FakeContext
        $journal = Open-WorkerJournal $ctx.Directory
        $script:rdp = @{ SSLCertificateSHA1HashType = 1 }
        $script:gateway = @{ Present = $false; Configured = $false; Hash = [byte[]]@() }
        $script:artifactCalls = 0
        $import = @{ kind='import_pfx'; fingerprint=$good.Fingerprint; password=(New-TestSecretText); artifact_token=(New-TestSecretText) }
        Mock Get-WorkerLoggingPolicy { $clear }
        Mock Invoke-WorkerRequest { @{Status=204; RetryAfter=0} } -ParameterFilter { $Route -eq 'report' }
        Mock Invoke-WorkerRequest { $script:artifactCalls++; @{Status=200; Value=[byte[]](1,2,3)} } -ParameterFilter { $Route -eq 'artifact' }
        Mock Get-WorkerCertificates { ,@((New-KeyedCopy $good)) }
        Mock Test-WorkerDeliveryKey { $false } # a key this worker did not deliver
        Mock Get-WorkerTerminalSetting { if ($script:rdp -is [scriptblock]) { & $script:rdp } else { $script:rdp } }
        Mock Get-WorkerGatewayState { $script:gateway }
        Mock Install-WorkerPfx {
            & $MayWrite
            $row = @{phase='import_intent';id=$Id;fingerprint=$Fingerprint;key=('VernimpDelivery-' + ('a' * 32));had_leaf=$false;prior_key=$null;intermediates=@()}
            Add-WorkerJournal $Journal $row
            $Journal.Import = $row
        }
    }
    It 'refuses a leaf present with a foreign key, whether or not anything uses it, and says why' {
        $cases = @(
            @{ Rdp = @{ SSLCertificateSHA1HashType = 1 }; Gateway = @{ Present = $false; Configured = $false; Hash = [byte[]]@() } },
            @{ Rdp = @{ SSLCertificateSHA1HashType = 3; SSLCertificateSHA1Hash = $good.Thumbprint.ToLowerInvariant() }; Gateway = @{ Present = $false; Configured = $false; Hash = [byte[]]@() } },
            @{ Rdp = @{ SSLCertificateSHA1HashType = 1 }; Gateway = @{ Present = $true; Configured = $true; Hash = [byte[]](New-KeyedCopy $good).GetCertHash() } }
        )
        $n = 0
        foreach ($case in $cases) {
            $script:rdp = $case.Rdp; $script:gateway = $case.Gateway
            Invoke-WorkerLease $ctx $journal (New-TestLease $import ('op_' + (++$n))) 0
        }
        $script:artifactCalls | Should -Be 0
        Should -Invoke Install-WorkerPfx -Times 0 -Exactly
        @(Get-TestStatuses $journal | Select-Object -Unique) | Should -Be 'failed'
        ([regex]::Matches((Get-TestLog $ctx), 'import_leaf_foreign_key')).Count | Should -Be 3
        Get-TestLog $ctx | Should -Not -Match 'import_leaf_selected'
        # The decision does not depend on what uses the certificate, so nothing is asked of the roles.
        Should -Invoke Get-WorkerTerminalSetting -Times 0 -Exactly
        (Get-WorkerEventText 'import_leaf_foreign_key') | Should -BeExactly 'This certificate is already installed with a key VERNIMP did not deliver. Remove it or let VERNIMP deliver a new certificate.'
    }
    It 'refuses a leaf the journal knows when its key link now points elsewhere' {
        $journal.Imported[$good.Fingerprint] = @{ Key = 'managed' } # but Test-WorkerDeliveryKey says the link is not that key
        Invoke-WorkerLease $ctx $journal (New-TestLease $import) 0
        $script:artifactCalls | Should -Be 0
        Get-TestLog $ctx | Should -Match 'import_leaf_foreign_key'
    }
    It 'imports a leaf that is present without any key, and one that is not installed' {
        Mock Get-WorkerCertificates { $copy = New-KeyedCopy $good; try { ,@([Security.Cryptography.X509Certificates.X509Certificate2]::new($copy.RawData)) } finally { $copy.Dispose() } }
        Invoke-WorkerLease $ctx $journal (New-TestLease $import) 0
        $script:artifactCalls | Should -Be 1
        Should -Invoke Install-WorkerPfx -Times 1 -Exactly
        Mock Get-WorkerCertificates { ,@() }
        Invoke-WorkerLease $ctx $journal (New-TestLease $import 'op_2') 0
        $script:artifactCalls | Should -Be 2
    }
    It 'still protects a role when the agent refetches its own leaf: RDP-Tcp selects it' {
        # The agent may have granted NETWORK SERVICE read on the old key; a new key lacks that grant.
        $journal.Imported[$good.Fingerprint] = @{ Key = 'managed' }
        Mock Test-WorkerDeliveryKey { $true }
        Mock Assert-WorkerKeyMatch { throw 'key unavailable' }
        $script:rdp = @{ SSLCertificateSHA1HashType = 3; SSLCertificateSHA1Hash = $good.Thumbprint }
        Invoke-WorkerLease $ctx $journal (New-TestLease $import) 0
        $script:artifactCalls | Should -Be 0
        Should -Invoke Install-WorkerPfx -Times 0 -Exactly
        Get-TestLog $ctx | Should -Match 'import_leaf_selected'
        Get-TestLog $ctx | Should -Not -Match 'import_leaf_foreign_key'
        $script:rdp = @{ SSLCertificateSHA1HashType = 1 }
        Invoke-WorkerLease $ctx $journal (New-TestLease $import 'op_2') 0
        $script:artifactCalls | Should -Be 1
    }
    It 'still protects a role when the agent refetches its own leaf: RD Gateway selects it, or a selection cannot be read' {
        $journal.Imported[$good.Fingerprint] = @{ Key = 'managed' }
        Mock Test-WorkerDeliveryKey { $true }
        Mock Assert-WorkerKeyMatch { throw 'key unavailable' }
        $copy = New-KeyedCopy $good
        $script:gateway = @{ Present = $true; Configured = $true; Hash = [byte[]]$copy.GetCertHash() }
        $copy.Dispose()
        Invoke-WorkerLease $ctx $journal (New-TestLease $import) 0
        Get-TestLog $ctx | Should -Match 'import_leaf_selected'
        $script:gateway = @{ Present = $false; Configured = $false; Hash = [byte[]]@() }
        $script:rdp = { throw 'binding_rdp_policy_or_invalid' }
        Invoke-WorkerLease $ctx $journal (New-TestLease $import 'op_2') 0
        Get-TestLog $ctx | Should -Match 'import_selection_unreadable'
        $script:artifactCalls | Should -Be 0
    }
    It 'does nothing for a delivered leaf whose key still signs' {
        $journal.Imported[$good.Fingerprint] = @{ Key = 'managed' }
        Mock Test-WorkerDeliveryKey { $true }
        Invoke-WorkerLease $ctx $journal (New-TestLease $import) 0
        $script:artifactCalls | Should -Be 0
        Get-TestStatuses $journal | Should -Be 'ok'
    }
}
Describe 'A refused, stale or failed lease disposes its secrets' {
    BeforeAll {
        function Test-SecretDisposed($Secret) {
            try { $null = $Secret.ImportPfx([byte[]]@(1,2,3), [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet); return $false }
            catch { $e = $_.Exception; while ($null -ne $e.InnerException) { $e = $e.InnerException }; return ($e -is [ObjectDisposedException]) }
        }
        function New-ImportLease($Id = 'op_1', [string] $Kind = 'import_pfx') {
            return (New-TestLease @{ kind=$Kind; fingerprint=('a' * 64); password=(New-TestSecretText); artifact_token=(New-TestSecretText) } $Id)
        }
    }
    BeforeEach {
        $ctx = New-FakeContext
        $journal = Open-WorkerJournal $ctx.Directory
        Mock Get-WorkerLoggingPolicy { $clear }
        Mock Invoke-WorkerRequest { @{Status=204; RetryAfter=0} } -ParameterFilter { $Route -eq 'report' }
    }
    It 'knows a live secret from a disposed one' {
        $live = [Vernimp.Windows.Secret]::Generate()
        Test-SecretDisposed $live | Should -BeFalse
        $live.Dispose()
        Test-SecretDisposed $live | Should -BeTrue
    }
    It 'disposes them when the lease is malformed' {
        $lease = New-ImportLease 'op_1' 'inventory' # secrets where the shape allows none
        $password = $lease.operation.password; $token = $lease.operation.artifact_token
        { Invoke-WorkerLease $ctx $journal $lease 0 } | Should -Throw
        Test-SecretDisposed $password | Should -BeTrue
        Test-SecretDisposed $token | Should -BeTrue
    }
    It 'disposes them when the lease was already seen' {
        $null = $journal.Seen.Add('op_seen')
        $lease = New-ImportLease 'op_seen'
        $password = $lease.operation.password; $token = $lease.operation.artifact_token
        Invoke-WorkerLease $ctx $journal $lease 0
        Test-SecretDisposed $password | Should -BeTrue
        Test-SecretDisposed $token | Should -BeTrue
    }
    It 'disposes them when the lease has already expired' {
        & $ctx.Clock.Wait 500
        $lease = New-ImportLease 'op_late'
        $password = $lease.operation.password; $token = $lease.operation.artifact_token
        Invoke-WorkerLease $ctx $journal $lease 0
        Test-SecretDisposed $password | Should -BeTrue
        Test-SecretDisposed $token | Should -BeTrue
    }
    It 'disposes them when the operation lock cannot be taken' {
        Mock Open-WorkerOperationLock { throw 'busy' }
        $lease = New-ImportLease 'op_busy'
        $password = $lease.operation.password; $token = $lease.operation.artifact_token
        { Invoke-WorkerLease $ctx $journal $lease 0 } | Should -Throw -ExpectedMessage 'worker_local_maintenance'
        Test-SecretDisposed $password | Should -BeTrue
        Test-SecretDisposed $token | Should -BeTrue
    }
    It 'disposes them when the worker is read-only' {
        $ctx.ReadOnly = $true
        $lease = New-ImportLease 'op_ro'
        $password = $lease.operation.password; $token = $lease.operation.artifact_token
        Invoke-WorkerLease $ctx $journal $lease 0
        Test-SecretDisposed $password | Should -BeTrue
        Test-SecretDisposed $token | Should -BeTrue
    }
}
Describe 'An IIS write that fails its check holds that address and port until a host administrator releases it' {
    BeforeEach {
        Mock Read-WorkerHttpSysExtended { 'ext' }
        $ctx = New-FakeContext
        $ctx.FailureReason = $true
        $journal = Open-WorkerJournal $ctx.Directory
        $journal.Imported[$good.Fingerprint] = @{ Key = 'managed' }
        $journal.Imported[$other.Fingerprint] = @{ Key = 'managed' }
        $iisBinding = @{ kind = 'iis'; params = @{ site = 'A'; ip = '*'; port = '443'; hostname = 'a.example.test' } }
        $script:app = '4dc3e181-e14b-4a21-b022-59fc669b0914'
        $script:fault = ''
        $script:sent = [Collections.Generic.List[string]]::new()
        $script:selected = $other.Fingerprint
        $site = [pscustomobject]@{ Protocol = 'https'; BindingInformation = '*:443:a.example.test'; SslFlags = 1; CertificateHash = [byte[]]@(1..20); CertificateStoreName = 'My' }
        $script:neighbour = [pscustomobject]@{ Protocol = 'https'; BindingInformation = '*:8443:'; SslFlags = 0; CertificateHash = [byte[]]@(21..40); CertificateStoreName = 'My' }
        $script:iis = [pscustomobject]@{ Sites = @(@{ Name = 'A'; Bindings = @($site) }, @{ Name = 'B'; Bindings = @($script:neighbour) }); Commits = 0 }
        $script:iis | Add-Member ScriptMethod CommitChanges {}
        Mock Set-WorkerIisHttpSysEntry {
            if ($script:fault -ceq 'commit') { throw 'the configuration is locked; secret-sentinel' }
            $script:iis.Commits++
            $script:iis.Sites[0].Bindings[0].CertificateHash = $Hash
            if ($script:fault -ceq 'commit_partial') { throw 'the configuration is locked; secret-sentinel' }
            if ($script:fault -cin @('iis','both')) { $script:neighbour.CertificateHash = [byte[]]@(41..60) }
        }
        $script:iis | Add-Member ScriptMethod Dispose {}
        Mock Open-WorkerIis { $script:iis }
        Mock Assert-WorkerPriorHash {}
        Mock Get-WorkerGatewayState { @{ Present = $false; Configured = $false; Hash = [byte[]]@(); Ports = @() } }
        Mock Read-WorkerHttpSysSniEntry {
            @{ Found = $true; Hash = $script:iis.Sites[0].Bindings[0].CertificateHash; AppId = $script:app; Store = 'My' }
        }
        Mock Read-WorkerHttpSysEntry {
            $written = $script:iis.Commits -gt 0
            if ($written -and $Ip -ceq '::' -and $script:fault -cin @('unverified','both')) { throw 'binding_http_sys_unreadable' }
            if ($written -and $Ip -ceq '::' -and $script:fault -cin @('changed','commit_partial')) { return @{ Found = $true; Hash = [byte[]]@(21..40); AppId = $script:app; Store = 'My' } }
            if ($Ip -ceq '0.0.0.0') {
                $store = if ($written -and $script:fault -ceq 'store_case') { 'MY' } else { 'My' }
                return @{ Found = $true; Hash = [byte[]]@(1..20); AppId = $script:app; Store = $store }
            }
            return @{ Found = $false; Hash = [byte[]]@(); AppId = ''; Store = '' }
        }
        Mock Read-WorkerSelection { $script:selected }
        Mock Get-WorkerLoggingPolicy { $clear }
        Mock Invoke-WorkerRequest { $script:sent.Add($ReportBody); @{Status=204; RetryAfter=0} } -ParameterFilter { $Route -eq 'report' }
        Mock Get-WorkerCertificates { ,@((New-KeyedCopy $good), (New-KeyedCopy $other)) }
        Mock Test-WorkerDeliveryKey { $true }
        function Send-Bind($Id, $Binding = $iisBinding, [string] $Fingerprint = $good.Fingerprint, [string] $Previous = $other.Fingerprint) {
            Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='bind'; binding=$Binding; fingerprint=$Fingerprint; previous=$Previous} $Id) 0
        }
        function Get-Sent([int] $Index) { return ConvertFrom-Json $script:sent[$Index] }
        function Get-HoldText { $path = Join-Path $ctx.Directory 'holds.json'; if (Test-Path -LiteralPath $path) { return [IO.File]::ReadAllText($path) } return '' }
    }
    It 'sets it after <name>, reports why, and a retry is refused rather than ok' -TestCases @(
        @{ name = 'another HTTP.sys entry changed'; fault = 'changed'; code = 'binding_http_sys_other_changed' }
        @{ name = 'another HTTP.sys entry cannot be read back'; fault = 'unverified'; code = 'binding_http_sys_other_unverified' }
        @{ name = 'something else in IIS changed'; fault = 'iis'; code = 'binding_iis_other_changed' }
    ) {
        $script:fault = $fault
        Send-Bind 'op_1'
        $script:iis.Commits | Should -Be 1
        $report = Get-Sent 0
        $report.status | Should -BeExactly 'failed'
        $report.result.reason | Should -BeExactly $code
        $report.result.held | Should -BeTrue
        $report.result.PSObject.Properties['also'] | Should -BeNullOrEmpty
        $holds = @(Read-WorkerIisHolds $ctx.Directory)
        $holds.Count | Should -Be 1
        $holds[0].ip + '|' + $holds[0].port + '|' + $holds[0].reason + '|' + $holds[0].operation | Should -BeExactly ('*|443|' + $code + '|op_1')
        Get-TestLog $ctx | Should -Match 'iis_hold_set:\*:443'
        # The retry of the same bind, with the certificate already selected, after a restart.
        $script:selected = $good.Fingerprint; $script:fault = ''
        $journal = Open-WorkerJournal $ctx.Directory
        Send-Bind 'op_2'
        $report = Get-Sent 1
        $report.status | Should -BeExactly 'failed'
        $report.result.reason | Should -BeExactly 'binding_iis_write_held'
        $report.result.held | Should -BeTrue
        $script:iis.Commits | Should -Be 1
        Get-TestLog $ctx | Should -Match 'binding_iis_write_held:\*:443'
    }
    It 'refuses a redeploy and a rollback there too, and every address of that port, but no other port' {
        $script:fault = 'changed'
        Send-Bind 'op_1'
        $script:fault = ''
        $specific = @{ kind = 'iis'; params = @{ site = 'A'; ip = '10.0.0.5'; port = '443'; hostname = '' } }
        Send-Bind 'op_2' $iisBinding $other.Fingerprint $good.Fingerprint
        Send-Bind 'op_3' $specific
        (Get-Sent 1).result.reason | Should -BeExactly 'binding_iis_write_held'
        (Get-Sent 2).result.reason | Should -BeExactly 'binding_iis_write_held'
        $script:iis.Commits | Should -Be 1
        $elsewhere = @{ ip = '*'; port = '8443'; hostname = '' }
        Find-WorkerIisHold $ctx.Directory $elsewhere | Should -BeNullOrEmpty
    }
    It 'covers by address: <held> over <asked> is <covered>' -TestCases @(
        @{ held = '10.0.0.5'; asked = '10.0.0.5'; covered = $true }
        @{ held = '10.0.0.5'; asked = '10.0.0.6'; covered = $false }
        @{ held = '10.0.0.5'; asked = '*'; covered = $true }
        @{ held = '*'; asked = 'fe80::1'; covered = $true }
        @{ held = '0.0.0.0'; asked = '10.0.0.5'; covered = $true }
        @{ held = '::'; asked = '10.0.0.5'; covered = $true }
    ) {
        Set-WorkerIisHold $ctx.Directory @{ ip = $held; port = '443' } 'check_not_completed' 'op_1' ([datetime]'2026-05-20T01:00:00Z')
        ($null -ne (Find-WorkerIisHold $ctx.Directory @{ ip = $asked; port = '443' })) | Should -Be $covered
    }
    It 'leaves no hold after a write that passed, whatever the store name''s case' {
        $script:fault = 'store_case'
        Send-Bind 'op_1'
        $script:iis.Commits | Should -Be 1
        (Get-Sent 0).status | Should -BeExactly 'ok'
        @(Read-WorkerIisHolds $ctx.Directory).Count | Should -Be 0
    }
    It 'keeps the hold when the commit throws, records the failure without its message, and refuses a retry' {
        $script:fault = 'commit'
        Send-Bind 'op_1'
        $report = Get-Sent 0
        $report.result.reason | Should -BeExactly 'binding_iis_commit_failed'
        $report.result.held | Should -BeTrue
        $report.result.PSObject.Properties['also'] | Should -BeNullOrEmpty
        @(Read-WorkerIisHolds $ctx.Directory)[0].reason | Should -BeExactly 'binding_iis_commit_failed'
        $text = [IO.File]::ReadAllText($journal.Path)
        $rows = @($text.TrimEnd("`n").Split("`n") | ForEach-Object { ConvertFrom-Json $_ } | Where-Object phase -eq 'effect')
        $rows.Count | Should -Be 2
        $last = $rows[1].effect
        $last.commit_failed.type | Should -Match 'Exception\z'
        $last.commit_failed.hresult | Should -Match '\A0x[0-9a-f]{8}\z'
        $last.commit_failed.iis | Should -BeExactly 'same'
        $last.http_sys.after | Should -BeExactly $last.http_sys.before
        ($text + (Get-TestLog $ctx) + ($script:sent -join '')) | Should -Not -Match 'secret-sentinel|configuration is locked'
        # Nothing was written, so what could be rolled back before stays as it was, also after a restart.
        $journal.Written.Count + $journal.Previous.Count | Should -Be 0
        $journal = Open-WorkerJournal $ctx.Directory
        $journal.Written.Count + $journal.Previous.Count | Should -Be 0
        $script:fault = ''; $script:selected = $good.Fingerprint
        Send-Bind 'op_2'
        (Get-Sent 1).result.reason | Should -BeExactly 'binding_iis_write_held'
        $script:iis.Commits | Should -Be 0
    }
    It 'records what a commit that threw part way left behind, and keeps its rollback' {
        $script:fault = 'commit_partial'
        Send-Bind 'op_1'
        $report = Get-Sent 0
        $report.result.reason | Should -BeExactly 'binding_iis_commit_failed'
        @($report.result.also) | Should -Be @('binding_http_sys_other_changed')
        @(Read-WorkerIisHolds $ctx.Directory)[0].reason | Should -BeExactly 'binding_iis_commit_failed'
        $reopened = Open-WorkerJournal $ctx.Directory
        $key = Get-WorkerBindingKey $iisBinding
        $reopened.Written[$key] | Should -BeExactly $good.Fingerprint
        $reopened.Previous[$key] | Should -BeExactly $other.Fingerprint
        [IO.File]::ReadAllText($journal.Path) | Should -Match '"http_sys_others"'
    }
    It 'tells both when HTTP.sys cannot be read back and the IIS configuration changed' {
        $script:fault = 'both'
        Send-Bind 'op_1'
        $report = Get-Sent 0
        $report.result.reason | Should -BeExactly 'binding_iis_other_changed' -Because 'a change outranks a read that failed'
        @($report.result.also) | Should -Be @('binding_http_sys_other_unverified')
        Get-TestLog $ctx | Should -Match 'binding_iis_other_changed .*binding_http_sys_other_unverified:\[::\]:443'
    }
    It 'says the IIS configuration is unverified when it cannot be read back, and holds' {
        $script:opened = 0
        Mock Open-WorkerIis { if (++$script:opened -gt 1) { throw 'no IIS' }; $script:iis }
        Send-Bind 'op_1'
        (Get-Sent 0).result.reason | Should -BeExactly 'binding_iis_other_unverified'
        @(Read-WorkerIisHolds $ctx.Directory)[0].reason | Should -BeExactly 'binding_iis_other_unverified'
    }
    It 'sends the log line''s detail only to a server that reads one' {
        $script:fault = 'changed'
        Send-Bind 'op_1'
        (Get-Sent 0).result.PSObject.Properties['detail'] | Should -BeNullOrEmpty
        $ctx.FailureDetail = $true
        $script:selected = $good.Fingerprint
        Send-Bind 'op_2'
        (Get-Sent 1).result.reason | Should -BeExactly 'binding_iis_write_held'
        (Get-Sent 1).result.detail | Should -BeExactly '*:443'
        $ctx.FailureReason = $false
        Send-Bind 'op_3'
        $script:sent[2] | Should -Match '"result":\{\}'
    }
    It 'keeps the hold set before the write when the check never finishes' {
        Mock Assert-WorkerHttpSysUnchanged { throw 'journal_fault' }
        { Send-Bind 'op_1' } | Should -Throw -ExpectedMessage 'journal_fault'
        @(Read-WorkerIisHolds $ctx.Directory)[0].reason | Should -BeExactly 'check_not_completed'
    }
    It 'sends the empty result to a server that does not say it reads reasons, and holds all the same' {
        $ctx.FailureReason = $false
        $script:fault = 'changed'
        Send-Bind 'op_1'
        $script:sent[0] | Should -Match '"result":\{\}'
        @(Read-WorkerIisHolds $ctx.Directory).Count | Should -Be 1
    }
    It 'refuses every IIS write while the hold file cannot be read, and not the other roles' {
        [IO.File]::WriteAllText((Join-Path $ctx.Directory 'holds.json'), '{"holds":')
        $script:selected = $good.Fingerprint
        Send-Bind 'op_1'
        (Get-Sent 0).result.reason | Should -BeExactly 'binding_iis_write_held'
        Send-Bind 'op_2' @{ kind = 'rdgw'; params = @{} }
        (Get-Sent 1).status | Should -BeExactly 'ok'
        foreach ($bad in @('[]', '{"holds":{}}', '{"holds":[{"ip":"*","port":"443"}]}', '{"holds":[],"more":1}')) {
            [IO.File]::WriteAllText((Join-Path $ctx.Directory 'holds.json'), $bad)
            { Read-WorkerIisHolds $ctx.Directory } | Should -Throw -ExpectedMessage 'hold_state_unreadable' -Because $bad
        }
    }
    It 'cannot be cleared by anything the server sends' {
        $script:fault = 'changed'
        Send-Bind 'op_1'
        $script:fault = ''; $script:selected = $good.Fingerprint
        $before = Get-HoldText
        $n = 1
        Send-Bind ('op_' + (++$n))
        Send-Bind ('op_' + (++$n)) $iisBinding $other.Fingerprint $good.Fingerprint
        Send-Bind ('op_' + (++$n)) @{ kind = 'rdgw'; params = @{} }
        Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='read_binding'; binding=$iisBinding} ('op_' + (++$n))) 0
        Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='inventory'} ('op_' + (++$n))) 0
        foreach ($forged in @(@{kind='clear_hold'}, @{kind='bind'; binding=$iisBinding; fingerprint=$good.Fingerprint; previous=''; clear_hold=$true})) {
            { Invoke-WorkerLease $ctx $journal (New-TestLease $forged ('op_' + (++$n))) 0 } | Should -Throw
        }
        Get-HoldText | Should -BeExactly $before
    }
    It 'is released only by the clear script and, for its own write, by the agent' {
        $callers = @{}
        foreach ($file in Get-ChildItem -LiteralPath (Split-Path -Parent $PSScriptRoot) -Filter '*.ps1') {
            $ast = [Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$null)
            foreach ($call in $ast.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] }, $true)) {
                $name = $call.GetCommandName()
                if ($name -cin @('Clear-WorkerIisHolds','Remove-WorkerIisHold','Save-WorkerIisHolds')) {
                    $callers[$name] = @(@($callers[$name]) + $file.Name | Where-Object { $_ } | Sort-Object -Unique)
                }
            }
        }
        $callers['Clear-WorkerIisHolds'] | Should -Be @('Clear-WorkerHold.ps1')
        $callers['Remove-WorkerIisHold'] | Should -Be @('Agent.ps1')
        $callers['Save-WorkerIisHolds'] | Should -Be @('State.ps1')
    }
    It 'is released when an administrator types CLEAR, and the bind then goes through' {
        $script:fault = 'changed'
        Send-Bind 'op_1'
        $script:fault = ''; $script:selected = $good.Fingerprint
        Mock Test-WorkerInputRedirected { $false }
        @(Clear-WorkerIisHolds $ctx { 'CLEAR' }) | Should -Be @('*:443')
        @(Read-WorkerIisHolds $ctx.Directory).Count | Should -Be 0
        Get-TestLog $ctx | Should -Match 'iis_hold_cleared:\*:443'
        Send-Bind 'op_2'
        (Get-Sent 1).status | Should -BeExactly 'ok'
    }
    It 'stays when <name>' -TestCases @(
        @{ name = 'the word is not CLEAR'; redirected = $false; answer = { 'clear' }; code = 'worker_hold_clear_cancelled' }
        @{ name = 'nothing is typed'; redirected = $false; answer = { '' }; code = 'worker_hold_clear_cancelled' }
        @{ name = 'the answer would be piped in'; redirected = $true; answer = { 'CLEAR' }; code = 'worker_hold_no_console' }
        @{ name = 'the session cannot ask'; redirected = $false; answer = { throw 'NonInteractive' }; code = 'worker_hold_no_console' }
    ) {
        Set-WorkerIisHold $ctx.Directory @{ ip = '*'; port = '443' } 'check_not_completed' 'op_1' ([datetime]'2026-05-20T01:00:00Z')
        $before = Get-HoldText
        Mock Test-WorkerInputRedirected { $redirected }
        { Clear-WorkerIisHolds $ctx $answer } | Should -Throw -ExpectedMessage $code
        Get-HoldText | Should -BeExactly $before
        Get-WorkerEventText $code | Should -Not -BeNullOrEmpty
    }
    It 'releases only what was shown, and nothing while the worker is working' {
        Mock Test-WorkerInputRedirected { $false }
        Set-WorkerIisHold $ctx.Directory @{ ip = '*'; port = '443' } 'check_not_completed' 'op_1' ([datetime]'2026-05-20T01:00:00Z')
        $busy = Open-WorkerOperationLock $ctx.Directory
        try { { Clear-WorkerIisHolds $ctx { 'CLEAR' } } | Should -Throw -ExpectedMessage 'worker_hold_busy' } finally { $busy.Dispose() }
        @(Read-WorkerIisHolds $ctx.Directory).Count | Should -Be 1
        $released = @(Clear-WorkerIisHolds $ctx {
            Set-WorkerIisHold $ctx.Directory @{ ip = '*'; port = '8443' } 'check_not_completed' 'op_2' ([datetime]'2026-05-20T01:00:00Z')
            'CLEAR'
        })
        $released | Should -Be @('*:443')
        @(Read-WorkerIisHolds $ctx.Directory | ForEach-Object { $_.port }) | Should -Be @('8443')
        [IO.File]::WriteAllText((Join-Path $ctx.Directory 'holds.json'), 'not json')
        Clear-WorkerIisHolds $ctx { 'CLEAR' }
        @(Read-WorkerIisHolds $ctx.Directory).Count | Should -Be 0
    }
}
