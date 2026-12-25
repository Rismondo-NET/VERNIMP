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
    function ConvertFrom-TestJson([string] $Text) { return ,(ConvertFrom-WorkerJson ([Text.Encoding]::UTF8.GetBytes($Text))) }
    function New-FakeContext {
        $script:ticker = @{ Value = 0.0 }
        $timer = $script:ticker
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
        return ,(ConvertFrom-TestJson $json)
    }
    function New-RdpTestLeaf([byte[]] $Hash, [byte] $Byte) {
        $leaf = [pscustomobject]@{
            RawData = [byte[]]@($Byte); HasPrivateKey = $true; Hash = $Hash
            Thumbprint = [BitConverter]::ToString($Hash).Replace('-', '')
        }
        $leaf | Add-Member ScriptMethod GetCertHash { return ,$this.Hash }
        $leaf | Add-Member ScriptMethod Dispose {}
        return $leaf
    }
    function New-RdpCimError([Microsoft.Management.Infrastructure.NativeErrorCode] $Code) {
        # Use the MI constructor so the exception carries the real provider status.
        # It needs no WMI connection or server-side instance.
        $type = [Microsoft.Management.Infrastructure.CimException]
        $ctor = $type.GetConstructors('NonPublic,Instance') | Where-Object { $_.GetParameters().Length -eq 3 }
        $status = [Enum]::ToObject($ctor.GetParameters()[0].ParameterType, [int]$Code)
        return $ctor.Invoke(@($status, 'provider-message-sentinel', $null))
    }
}
Describe 'RDP listener renewal through the Windows agent' {
    BeforeEach {
        $ctx = New-FakeContext
        $ctx.FailureReason = $true
        $ctx.FailureDetail = $true
        $journal = Open-WorkerJournal $ctx.Directory
        $script:priorLeaf = New-RdpTestLeaf ([byte[]]@(1..20)) 1
        $script:nextLeaf = New-RdpTestLeaf ([byte[]]@(21..40)) 2
        $previous = Get-WorkerSha256 $script:priorLeaf.RawData
        $fingerprint = Get-WorkerSha256 $script:nextLeaf.RawData
        $journal.Imported[$fingerprint] = @{ Key = 'test-delivery' }
        $lease = New-TestLease @{ kind = 'bind'; binding = @{ kind = 'rdp_listener'; params = @{} }; previous = $previous; fingerprint = $fingerprint }
        $script:rdpKeyFile = Join-Path $ctx.Directory 'test-key-file'
        [IO.File]::WriteAllBytes($script:rdpKeyFile, [byte[]]@())
        $script:rdpRow = New-CimInstance -ClientOnly -ClassName Win32_TSGeneralSetting -Property @{
            SSLCertificateSHA1HashType = 3; SSLCertificateSHA1Hash = $script:priorLeaf.Thumbprint
        }
        Mock Get-WorkerCertificates { ,@($script:priorLeaf, $script:nextLeaf) }
        Mock Get-WorkerLoggingPolicy { @{ ModuleLogging = $false; Transcription = $false } }
        Mock Assert-WorkerServingCertificate {}
        Mock Assert-WorkerKeyMatch {}
        Mock Test-WorkerDeliveryKey { $true }
        # Substitute the machine key lookup. Run the real ACL guard against a scratch file.
        Mock Grant-WorkerRdpKeyRead { Grant-WorkerRdpKeyFileRead $script:rdpKeyFile $MayWrite }
        Mock Get-Acl { [Security.AccessControl.FileSecurity]::new() } -ParameterFilter { $LiteralPath -eq $script:rdpKeyFile }
        Mock Set-Acl {} -ParameterFilter { $LiteralPath -eq $script:rdpKeyFile }
        Mock Get-CimInstance { $script:rdpRow } -ParameterFilter { $ClassName -eq 'Win32_TSGeneralSetting' }
        Mock Set-CimInstance { $InputObject.SSLCertificateSHA1Hash = $Property.SSLCertificateSHA1Hash }
    }

    It 'names the missing item reported by <command> during renewal' -TestCases @(
        @{ command = 'Get-Item'; reason = 'binding_rdp_key_file'; cimWrites = 0 }
        @{ command = 'Get-Acl'; reason = 'binding_rdp_key_acl_read_not_found'; cimWrites = 0 }
        @{ command = 'Set-Acl'; reason = 'binding_rdp_key_acl_write_not_found'; cimWrites = 0 }
    ) {
        Test-Path -LiteralPath $script:rdpKeyFile -PathType Leaf | Should -BeTrue
        $missingItem = { throw [Management.Automation.ItemNotFoundException]::new('missing-item-path-sentinel') }
        Mock $command $missingItem -ParameterFilter { $LiteralPath -eq $script:rdpKeyFile }
        $report = New-WorkerLeaseReport $ctx $journal $lease 120
        $report.status | Should -BeExactly 'failed'
        $report.result.reason | Should -BeExactly $reason
        $report.result.ContainsKey('detail') | Should -BeFalse
        (Get-Content -Raw -LiteralPath $journal.Path) | Should -Not -Match 'missing-item-path-sentinel|"phase":"effect"'
        Should -Invoke Set-CimInstance -Times $cimWrites -Exactly
    }

    It 'reports <status> from <command> as a missing listener' -TestCases @(
        @{ command = 'query'; status = 'InvalidClass'; cimWrites = 0 }
        @{ command = 'query'; status = 'InvalidNamespace'; cimWrites = 0 }
        @{ command = 'query'; status = 'NotFound'; cimWrites = 0 }
        @{ command = 'update'; status = 'NotFound'; cimWrites = 1 }
    ) {
        $script:cimError = New-RdpCimError $status
        if ($command -eq 'query') {
            Mock Get-CimInstance { throw $script:cimError } -ParameterFilter { $ClassName -eq 'Win32_TSGeneralSetting' }
        } else { Mock Set-CimInstance { throw $script:cimError } }
        $report = New-WorkerLeaseReport $ctx $journal $lease 120
        $report.result.reason | Should -BeExactly 'binding_rdp_listener_not_found'
        $report.result.ContainsKey('detail') | Should -BeFalse
        Should -Invoke Set-CimInstance -Times $cimWrites -Exactly
    }

    It 'reports no rows from a successful listener query as missing' {
        Mock Get-CimInstance {} -ParameterFilter { $ClassName -eq 'Win32_TSGeneralSetting' }
        (New-WorkerLeaseReport $ctx $journal $lease 120).result.reason | Should -BeExactly 'binding_rdp_listener_not_found'
        Should -Invoke Set-CimInstance -Times 0 -Exactly
    }

    It 'keeps the query failure code for <status> in read_binding and inventory' -TestCases @(
        @{ status = 'AccessDenied' }, @{ status = 'InvalidOperationTimeout' }, @{ status = 'Failed' }
    ) {
        $script:cimError = New-RdpCimError $status
        Mock Get-CimInstance { throw $script:cimError } -ParameterFilter { $ClassName -eq 'Win32_TSGeneralSetting' }
        $rdp = @{ kind = 'rdp_listener'; params = @{} }
        $read = New-TestLease @{ kind = 'read_binding'; binding = $rdp } 'op_read'
        $inventory = New-TestLease @{ kind = 'inventory'; bindings = @($rdp) } 'op_inventory'
        foreach ($request in @($read, $inventory)) {
            $report = New-WorkerLeaseReport $ctx $journal $request 120
            $report.result.reason | Should -BeExactly 'binding_role_missing_or_ambiguous'
            $report.result.ContainsKey('detail') | Should -BeFalse
        }
    }

    It 'grants NETWORK SERVICE the new key read permission before replacing the listener certificate' {
        $script:aclWritten = $false
        Mock Set-Acl {
            $rules = @($AclObject.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
            $rules.Count | Should -Be 1
            $rules[0].IdentityReference.Value | Should -BeExactly 'S-1-5-20'
            $rules[0].FileSystemRights -band [Security.AccessControl.FileSystemRights]::Read | Should -Be ([Security.AccessControl.FileSystemRights]::Read)
            $script:aclWritten = $true
        } -ParameterFilter { $LiteralPath -eq $script:rdpKeyFile }
        Mock Set-CimInstance {
            $script:aclWritten | Should -BeTrue
            $InputObject.SSLCertificateSHA1Hash = $Property.SSLCertificateSHA1Hash
        }
        (New-WorkerLeaseReport $ctx $journal $lease 120).status | Should -BeExactly 'ok'
        $script:rdpRow.SSLCertificateSHA1Hash | Should -BeExactly $script:nextLeaf.Thumbprint
        $journal.Written['rdp_listener'] | Should -BeExactly $fingerprint
    }

    It 'keeps the recorded listener write when the CIM read-back reports a missing item' {
        Mock Get-CimInstance {
            if ($script:rdpRow.SSLCertificateSHA1Hash -ceq $script:nextLeaf.Thumbprint) {
                throw (New-RdpCimError 'NotFound')
            }
            $script:rdpRow
        } -ParameterFilter { $ClassName -eq 'Win32_TSGeneralSetting' }
        $report = New-WorkerLeaseReport $ctx $journal $lease 120
        $report.status | Should -BeExactly 'failed'
        $report.result.reason | Should -BeExactly 'binding_rdp_listener_not_found'
        (Open-WorkerJournal $ctx.Directory).Written['rdp_listener'] | Should -BeExactly $fingerprint
    }
}
Describe 'Worker v1 operation decoding' {
    It 'accepts only canonical typed selectors and integers' {
        $binding = @{kind='iis';params=@{ site='Default Web Site'; ip='2001:db8::1'; port='443'; hostname='app.example.test' }}
        { Assert-WorkerLease (New-TestLease @{kind='read_binding';binding=$binding}) } | Should -Not -Throw
        $binding.params.ip = '2001:0db8::1'
        { Assert-WorkerLease (New-TestLease @{kind='read_binding';binding=$binding}) } | Should -Throw
        $binding.params.ip = '::ffff:192.0.2.1'
        { Assert-WorkerLease (New-TestLease @{kind='read_binding';binding=$binding}) } | Should -Throw
        $binding.params.ip = '::'
        $binding.params.port = 443
        { Assert-WorkerLease (New-TestLease @{kind='read_binding';binding=$binding}) } | Should -Throw
    }
    It 'refuses a hostile or undocumented operation before touching Windows or the journal' {
        $context = New-FakeContext
        $journal = Open-WorkerJournal $context.Directory
        Mock Get-WorkerCertificates { throw 'unexpected Windows call' }
        Mock Install-WorkerPfx { throw 'unexpected Windows call' }
        Mock Set-WorkerBindingHash { throw 'unexpected Windows call' }
        $rdgw = @{kind='rdgw';params=@{}}
        $lower = 'a' * 64
        { Invoke-WorkerLease $context $journal (New-TestLease @{kind='inventory';unexpected=$true}) 0 } | Should -Throw
        { Invoke-WorkerLease $context $journal (New-TestLease @{kind='remove_old';binding=$rdgw; fingerprint=$lower}) 0 } | Should -Throw
        { Invoke-WorkerLease $context $journal (New-TestLease @{kind='bind';binding=$rdgw;fingerprint=$lower.ToUpperInvariant();previous=''}) 0 } | Should -Throw
        { Invoke-WorkerLease $context $journal (New-TestLease @{kind='inventory'} '../op') 0 } | Should -Throw
        { Invoke-WorkerLease $context $journal (New-TestLease @{kind='read_binding';binding=@{kind='rdgw';params=@{path='no'}}}) 0 } | Should -Throw
        $extra = New-TestLease @{kind='inventory'}
        $extra.operation.kind = 'exec'
        { Invoke-WorkerLease $context $journal $extra 0 } | Should -Throw
        Should -Invoke Get-WorkerCertificates -Times 0 -Exactly
        Should -Invoke Install-WorkerPfx -Times 0 -Exactly
        Should -Invoke Set-WorkerBindingHash -Times 0 -Exactly
        Test-Path -LiteralPath $journal.Path | Should -BeFalse
    }
    It 'refuses duplicate, escaped and unknown fields and trailing JSON' {
        { ConvertFrom-TestJson '{"kind":"inventory","kind":"import_pfx"}' } | Should -Throw
        { ConvertFrom-TestJson '{"kind":"inventory","kind":"import_pfx"}' } | Should -Throw
        { ConvertFrom-TestJson '{"kind":"inventory"}{}' } | Should -Throw
        { Assert-WorkerLease (ConvertFrom-TestJson '{"id":"op","lease":"l","lease_seconds":12.0,"operation":{"kind":"inventory"}}') } | Should -Throw
    }
}
Describe 'Worker journal and operation boundaries' {
    BeforeEach {
        $ctx = New-FakeContext
        $journal = Open-WorkerJournal $ctx.Directory
        $fp = 'a' * 64
        $password = New-TestSecretText
        $token = New-TestSecretText
        $op = @{ kind='import_pfx'; fingerprint=$fp; password=$password; artifact_token=$token }
        $script:artifact = [byte[]](9,10,11)
        Mock Invoke-WorkerRequest { @{Status=200; Value=$script:artifact} } -ParameterFilter { $Route -eq 'artifact' }
        Mock Invoke-WorkerRequest { @{Status=204; RetryAfter=0} } -ParameterFilter { $Route -eq 'report' }
        Mock Get-WorkerCertificates { return ,@() }
        Mock Assert-WorkerKeyMatch {}
        Mock Get-WorkerLoggingPolicy { @{ModuleLogging=$false;ScriptBlockLogging=$false;Transcription=$false} }
        Mock Assert-WorkerLeafNotSelected {}
        Mock Install-WorkerPfx {
            & $MayWrite
            $row = @{phase='import_intent';id=$Id;fingerprint=$Fingerprint;key=('VernimpDelivery-' + ('a' * 32));had_leaf=$false;prior_key=$null;intermediates=@()}
            Add-WorkerJournal $Journal $row
            $Journal.Import = $row
        }
    }
    It 'records intent before fetch; clears artifact bytes and never journals secret fields' {
        Mock Install-WorkerPfx {
            ((Open-WorkerJournal $ctx.Directory).Seen.Contains('op_1')) | Should -BeTrue
            $Bytes[0] | Should -Be 9
            $row = @{phase='import_intent';id=$Id;fingerprint=$Fingerprint;key=('VernimpDelivery-' + ('a' * 32));had_leaf=$false;prior_key=$null;intermediates=@()}
            Add-WorkerJournal $Journal $row
            $Journal.Import = $row
        }
        Invoke-WorkerLease $ctx $journal (New-TestLease $op) 0
        $script:artifact[0] | Should -Be 0
        $rows = [IO.File]::ReadAllText($journal.Path)
        $rows.Contains($password) | Should -BeFalse
        $rows.Contains($token) | Should -BeFalse
        $rows | Should -Match '"phase":"intent"'
        $rows | Should -Match '"status":"ok"'
        Should -Invoke Install-WorkerPfx -Times 1 -Exactly
    }
    It 'does not fetch when the fingerprint is already installed with the worker-delivered key' {
        $journal.Imported[$fp] = @{Key='managed'}
        Mock Find-WorkerCertificate { @{ HasPrivateKey = $true } }
        Mock Test-WorkerDeliveryKey { $true }
        Mock Assert-WorkerKeyMatch {}
        Invoke-WorkerLease $ctx $journal (New-TestLease $op) 0
        Should -Invoke Invoke-WorkerRequest -Times 0 -Exactly -ParameterFilter { $Route -eq 'artifact' }
        Should -Invoke Install-WorkerPfx -Times 0 -Exactly
        [IO.File]::ReadAllText($journal.Path) | Should -Match '"status":"ok"'
    }
    It 'fetches again for a new lease if the recorded key link cannot sign' {
        $journal.Imported[$fp] = @{Key='managed'}
        Mock Find-WorkerCertificate { @{HasPrivateKey=$true} }
        Mock Test-WorkerDeliveryKey { $true }
        Mock Assert-WorkerKeyMatch { throw 'key unavailable' }
        Invoke-WorkerLease $ctx $journal (New-TestLease $op) 0
        Should -Invoke Invoke-WorkerRequest -Times 1 -Exactly -ParameterFilter { $Route -eq 'artifact' }
        Should -Invoke Install-WorkerPfx -Times 1 -Exactly
    }
    It 'refuses a certificate already present with a key the worker did not deliver, and fetches nothing' {
        Mock Find-WorkerCertificate { @{ HasPrivateKey = $true } }
        Invoke-WorkerLease $ctx $journal (New-TestLease $op) 0
        Should -Invoke Invoke-WorkerRequest -Times 0 -Exactly -ParameterFilter { $Route -eq 'artifact' }
        Should -Invoke Install-WorkerPfx -Times 0 -Exactly
        [IO.File]::ReadAllText($journal.Path) | Should -Match '"status":"failed"'
        (Get-Content -LiteralPath (Join-Path $ctx.Directory 'worker.log') -Raw) | Should -Match 'import_leaf_foreign_key'
    }
    It 'imports a certificate that is present without a key, and records it' {
        Mock Find-WorkerCertificate { @{ HasPrivateKey = $false } }
        Invoke-WorkerLease $ctx $journal (New-TestLease $op) 0
        Should -Invoke Install-WorkerPfx -Times 1 -Exactly
        $recorded = (Open-WorkerJournal $ctx.Directory).Imported[$fp]
        $recorded.Id | Should -BeExactly 'op_1'
        $recorded.At | Should -BeExactly (ConvertTo-WorkerUtc (& $ctx.Clock.Utc))
    }
    It 'refuses writes in local read-only mode without touching Windows or fetching an artifact' {
        [IO.File]::WriteAllText((Join-Path $ctx.Directory 'mode.json'), '{"read_only":true}')
        $ctx.ModeFromDisk = $true
        $binding = @{ kind='rdgw'; params=@{} }
        Invoke-WorkerLease $ctx $journal (New-TestLease $op) 0
        Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='bind';binding=$binding;fingerprint=$fp;previous=''} 'op_bind') 0
        Should -Invoke Get-WorkerCertificates -Times 0 -Exactly
        Should -Invoke Invoke-WorkerRequest -Times 0 -Exactly -ParameterFilter { $Route -eq 'artifact' }
        (Get-Content -LiteralPath (Join-Path $ctx.Directory 'worker.log')) -join ' ' | Should -Match 'worker_read_only.*worker_read_only'
        @(Get-Content -LiteralPath $journal.Path | Where-Object { $_ -match '"status":"failed","result":\{\}' }).Count | Should -Be 2
        Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='inventory'} 'op_inventory') 0
        Mock Get-WorkerBindingHash { ,([byte[]]@()) }
        Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='read_binding';binding=$binding} 'op_read') 0
        @(Get-Content -LiteralPath $journal.Path | Where-Object { $_ -match '"status":"ok"' }).Count | Should -Be 2
    }
    It 'does not fetch twice even when the artifact response is lost' {
        Mock Invoke-WorkerRequest { throw 'a secret-looking error' } -ParameterFilter { $Route -eq 'artifact' }
        Invoke-WorkerLease $ctx $journal (New-TestLease $op) 0
        $afterCrash = Open-WorkerJournal $ctx.Directory
        Invoke-WorkerLease $ctx $afterCrash (New-TestLease $op 'op_1' 'different_lease') 0
        Should -Invoke Invoke-WorkerRequest -Times 1 -Exactly -ParameterFilter { $Route -eq 'artifact' }
        Should -Invoke Install-WorkerPfx -Times 0 -Exactly
        [IO.File]::ReadAllText($journal.Path) | Should -Match '"status":"failed","result":\{\}'
        [IO.File]::ReadAllText($journal.Path) | Should -Not -Match 'secret-looking'
        [IO.File]::ReadAllText((Join-Path $ctx.Directory 'worker.log')) | Should -Not -Match 'secret-looking'
    }
    It 'never applies a replay after a crash at the intent boundary' {
        Add-WorkerJournal $journal @{phase='intent';id='op_1'}
        $afterCrash = Open-WorkerJournal $ctx.Directory
        Invoke-WorkerLease $ctx $afterCrash (New-TestLease $op) 0
        Should -Invoke Install-WorkerPfx -Times 0 -Exactly
        Should -Invoke Invoke-WorkerRequest -Times 0 -Exactly
    }
    It 'will not fetch an expired lease or install when the fetch consumes its remaining lease' {
        $script:ticker.Value =120
        Invoke-WorkerLease $ctx $journal (New-TestLease $op) 0
        Should -Invoke Invoke-WorkerRequest -Times 0 -Exactly
        $script:ticker.Value =0
        Mock Invoke-WorkerRequest { $script:ticker.Value =120; @{ Status=200; Value=$script:artifact } } -ParameterFilter { $Route -eq 'artifact' }
        Invoke-WorkerLease $ctx $journal (New-TestLease $op) 0
        Should -Invoke Install-WorkerPfx -Times 0 -Exactly
        Should -Invoke Invoke-WorkerRequest -Times 0 -Exactly -ParameterFilter { $Route -eq 'report' }
    }
    It 'refuses to open a torn final journal row' {
        [IO.File]::WriteAllText($journal.Path, '{"phase":"intent","id":"op_torn"}')
        { Open-WorkerJournal $ctx.Directory } | Should -Throw -ExpectedMessage 'journal_incomplete'
    }
    It 'does not touch Windows when durable intent cannot be written' {
        Mock Write-WorkerJournalRow { throw 'disk failed' }
        { Invoke-WorkerLease $ctx $journal (New-TestLease $op) 0 } | Should -Throw -ExpectedMessage 'journal_fault'
        Should -Invoke Install-WorkerPfx -Times 0 -Exactly
        Should -Invoke Invoke-WorkerRequest -Times 0 -Exactly
    }
    It 'retries identical report bytes after a lost reply, and does not rerun the operation' {
        $script:reports = [Collections.Generic.List[string]]::new()
        Mock Invoke-WorkerRequest {
            $script:reports.Add($ReportBody)
            if ($script:reports.Count -eq 1) { throw 'lost reply' }
            @{Status=204; RetryAfter=0}
        } -ParameterFilter { $Route -eq 'report' }
        Invoke-WorkerLease $ctx $journal (New-TestLease $op) 0
        $script:reports.Count | Should -Be 2
        $script:reports[0] | Should -BeExactly $script:reports[1]
        Should -Invoke Install-WorkerPfx -Times 1 -Exactly
    }
    It 'refuses a previous-fingerprint mismatch before changing a named selection' {
        Mock Get-WorkerCertificates { return ,@() }
        Mock Read-WorkerSelection { 'b' * 64 }
        Mock Find-WorkerCertificate { @{HasPrivateKey=$true} }
        Mock Test-WorkerDeliveryKey { $true }
        Mock Assert-WorkerServingCertificate {}
        $journal.Imported[$fp] = @{Key='managed'}
        Mock Set-WorkerBindingHash { throw 'unexpected mutation' }
        $binding = @{ kind='rdp_listener'; params=@{} }
        Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='bind';binding=$binding;fingerprint=$fp;previous=''}) 0
        Should -Invoke Set-WorkerBindingHash -Times 0 -Exactly
        [IO.File]::ReadAllText($journal.Path) | Should -Match '"status":"failed"'
    }
    It 'reads back the new binding, then reports only its fingerprint in a typed inventory' {
        $binding = @{ kind='iis'; params=@{ site='Example site'; ip='*'; port='443'; hostname='app.example.test' } }
        $rsa = [Security.Cryptography.RSA]::Create()
        $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=lab', $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $utc = & $ctx.Clock.Utc
        $cert = $request.CreateSelfSigned($utc.AddDays(-1), $utc.AddDays(1))
        try {
            $fp = Get-WorkerSha256 $cert.RawData
            $script:selection = $null
            Mock Get-WorkerCertificates { ,@([Security.Cryptography.X509Certificates.X509Certificate2]::new($cert)) }
            Mock Get-WorkerBindingHash { return ,$script:selection }
            Mock Set-WorkerBindingHash { & $MayWrite; $script:selection = $Certificate.GetCertHash() }
            Mock Test-WorkerDeliveryKey { $true }
            $journal.Imported[$fp] = @{Key='managed'}
            Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='bind';binding=$binding;fingerprint=$fp;previous=''}) 0
            (Open-WorkerJournal $ctx.Directory).Previous[(Get-WorkerBindingKey $binding)] | Should -BeExactly ''
            Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='inventory';bindings=@($binding)} 'op_inventory') 0
            Invoke-WorkerLease $ctx $journal (New-TestLease @{kind='read_binding';binding=$binding} 'op_read') 0
            Should -Invoke Set-WorkerBindingHash -Exactly -Times 1
            $results = @([IO.File]::ReadLines($journal.Path) | ForEach-Object { ConvertFrom-TestJson $_ } | Where-Object { $_.phase -eq 'result' })
            @($results.report.status | Select-Object -Unique) | Should -Be 'ok'
            $results[1].report.result.bindings[0].fingerprint | Should -BeExactly $fp
            $results[1].report.result.certificates[0].fingerprint | Should -BeExactly $fp
            $results[2].report.result.fingerprint | Should -BeExactly $fp
        } finally { $cert.Dispose(); $rsa.Dispose() }
    }
    It 'refuses an unmanaged certificate and permits only the previous certificate of this same binding without granting key access' {
        $binding = @{kind='rdp_listener';params=@{}}
        Mock Find-WorkerCertificate { @{HasPrivateKey=$true} }
        Mock Assert-WorkerServingCertificate {}
        Mock Assert-WorkerCertificateValidity {}
        Mock Grant-WorkerRdpKeyRead {}
        Mock Test-WorkerDeliveryKey { $true }
        Mock Read-WorkerSelection { 'b' * 64 }
        Mock Set-WorkerBindingHash {}
        $op = @{kind='bind';binding=$binding;fingerprint=$fp;previous=('b' * 64)}
        $journal.Previous['rdgw'] = $fp
        Invoke-WorkerLease $ctx $journal (New-TestLease $op 'op_unmanaged') 0
        Should -Invoke Set-WorkerBindingHash -Times 0 -Exactly
        Should -Invoke Assert-WorkerServingCertificate -Times 0 -Exactly
        # Previous alone is not enough: the binding must still hold exactly what the agent wrote.
        $journal.Previous['rdp_listener'] = $fp
        Invoke-WorkerLease $ctx $journal (New-TestLease $op 'op_never_written') 0
        Should -Invoke Set-WorkerBindingHash -Times 0 -Exactly
        $journal.Written['rdp_listener'] = 'c' * 64
        Invoke-WorkerLease $ctx $journal (New-TestLease $op 'op_changed_since') 0
        Should -Invoke Set-WorkerBindingHash -Times 0 -Exactly
        $journal.Written['rdp_listener'] = 'b' * 64
        $script:reads = 0
        Mock Read-WorkerSelection { if (++$script:reads -eq 1) { 'b' * 64 } else { 'a' * 64 } }
        Invoke-WorkerLease $ctx $journal (New-TestLease $op 'op_rollback') 0
        Should -Invoke Set-WorkerBindingHash -Times 1 -Exactly -ParameterFilter { !$GrantKeyRead -and $Previous -ceq ('b' * 64) }
        Should -Invoke Assert-WorkerCertificateValidity -Times 1 -Exactly
        Should -Invoke Assert-WorkerServingCertificate -Times 0 -Exactly
        Should -Invoke Grant-WorkerRdpKeyRead -Times 0 -Exactly
        $reopened = Open-WorkerJournal $ctx.Directory
        $reopened.Previous['rdp_listener'] | Should -BeExactly ('b' * 64)
        $reopened.Written['rdp_listener'] | Should -BeExactly $fp
    }
    It 'does not reread an old result as a new lease when the worker restarts' {
        Invoke-WorkerLease $ctx $journal (New-TestLease $op) 0
        Invoke-WorkerLease $ctx (Open-WorkerJournal $ctx.Directory) (New-TestLease $op) 0
        Should -Invoke Install-WorkerPfx -Times 1 -Exactly
        Should -Invoke Invoke-WorkerRequest -Times 1 -Exactly -ParameterFilter { $Route -eq 'report' }
    }
}
Describe 'Worker rhythm and state transitions' {
    It 'uses normal idle intervals for quarantine and logs each transition once' {
        $ctx = New-FakeContext
        $ctx.Client = @{ NotAfter = (& $ctx.Clock.Utc).AddDays(29) }
        $script:status = 409
        Mock Invoke-WorkerRequest { @{ Status=$script:status; RetryAfter=0 } }
        Mock Write-WorkerLog {}
        1..2 | ForEach-Object {
            $delay = Invoke-WorkerCycle $ctx @{} @{}
            $delay | Should -BeGreaterOrEqual 30
            $delay | Should -BeLessOrEqual 35
        }
        Should -Invoke Write-WorkerLog -Exactly -Times 1 -ParameterFilter { $Code -eq 'poll_on_hold' }
        $script:status = 204
        $null = Invoke-WorkerCycle $ctx @{} @{}
        Should -Invoke Write-WorkerLog -Exactly -Times 1 -ParameterFilter { $Code -eq 'poll_resumed' }
        Should -Invoke Invoke-WorkerRequest -Exactly -Times 0 -ParameterFilter { $Route -eq 'renew' }
    }
    It 'backs off for five minutes from the first authentication refusal, retaining identity and logging once' {
        $ctx = New-FakeContext
        $ctx.Client = @{ NotAfter = (& $ctx.Clock.Utc).AddDays(29) }
        $loop = @{ Failures = 0; Auth = 0; Suspended = $false }
        Mock Write-WorkerLog {}
        1..5 | ForEach-Object { (Get-WorkerFailureDelay $ctx $loop 'worker_auth') | Should -Be 300 }
        $loop.Suspended | Should -BeTrue
        $ctx.Client | Should -Not -BeNullOrEmpty
        Should -Invoke Write-WorkerLog -Exactly -Times 1 -ParameterFilter { $Code -eq 'auth_suspended_reinstate_in_console' }
    }
    It 'requires a new enough Windows build and prevents simultaneous state writers' {
        { Assert-WorkerBuild 14393 } | Should -Throw -ExpectedMessage '*17763*'
        { Assert-WorkerBuild 17763 } | Should -Not -Throw
        $ctx = New-FakeContext
        $handle = Open-WorkerLock $ctx.Directory
        try { { Open-WorkerLock $ctx.Directory } | Should -Throw }
        finally { $handle.Dispose() }
    }
}
Describe 'Worker static entry point constraints' {
    It 'keeps wall clock and waits in Clock.ps1' {
        $forbidden = '\b(?:Get-' + 'Date|Start-' + 'Sleep)\b|\[\s*(?:System\.)?DateTime(?:Offset)?\s*\]\s*::\s*(?:Utc)?Now\b'
        foreach ($file in Get-ChildItem -LiteralPath $base -Filter '*.ps1') {
            if ($file.Name -ne 'Clock.ps1') { [IO.File]::ReadAllText($file.FullName) | Should -Not -Match $forbidden }
        }
    }
    It 'reads enrolment securely; does not accept a code in parameters or restart roles' {
        [IO.File]::ReadAllText((Join-Path $base 'Install-Worker.ps1')) | Should -Match 'Read-Host [^\r\n]+ -AsSecureString'
        $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $base 'Install-Worker.ps1'), [ref]$null, [ref]$null)
        @($ast.ParamBlock.Parameters.Name.VariablePath.UserPath) | Should -Not -Contain 'Code'
        foreach ($file in Get-ChildItem -LiteralPath $base -Filter '*.ps1') {
            [IO.File]::ReadAllText($file.FullName) | Should -Not -Match '(?i)\b(?:Restart-Service|Invoke-Expression|Start-Transcript)\b'
        }
    }
}
