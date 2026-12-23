#Requires -Version 5.1
# Recovery of the first LDAPS setup: process loss, entries of others, what the undo leaves serving,
# the protection across agent updates and installer runs, and reads that cannot prove absence.
# Doubles only: the NTDS store, the controller's selection (renewServerCertificate), port 636, the
# NTDS service and the local name. Leaves are synthetic in-memory certificates; every directory is
# below TestDrive. Nothing touches a real certificate store, service, host or network.
BeforeAll {
    $base = Split-Path -Parent $PSScriptRoot
    $script:base = $base
    . "$base/Windows.ps1"; . "$base/Clock.ps1"; . "$base/Wire.ps1"; . "$base/State.ps1"; . "$base/Agent.ps1"
    . "$base/Bootstrap-Worker.ps1" -DefineOnly
    Initialize-WorkerTls
    $script:now = [datetime]'2026-12-14T10:00:00Z'
    $script:fqdn = 'dc.lab.example'
    function New-Leaf {
        param([string[]] $Dns = @('dc.lab.example'), [string] $Subject = 'CN=dc.lab.example', [string] $Eku = 'server')
        $key = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        $req = [Security.Cryptography.X509Certificates.CertificateRequest]::new($Subject, $key, [Security.Cryptography.HashAlgorithmName]::SHA256)
        if ($Dns.Count) {
            $san = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
            foreach ($d in $Dns) { $san.AddDnsName($d) }
            $req.CertificateExtensions.Add($san.Build())
        }
        if ($Eku -ne 'none') {
            $oids = [Security.Cryptography.OidCollection]::new()
            [void]$oids.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.1'))
            $req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids, $false))
        }
        return $req.CreateSelfSigned([DateTimeOffset]'2026-12-01T00:00:00Z', [DateTimeOffset]'2027-03-01T00:00:00Z')
    }
    function Get-Fp($Cert) { return Get-WorkerSha256 $Cert.RawData }
    function New-Directory {
        $path = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        [void][IO.Directory]::CreateDirectory($path)
        return $path
    }
}

Describe 'Recovery of the first LDAPS setup with a controller double' {
    BeforeAll {
        function New-NtdsDouble {
            $s = [pscustomobject]@{ }
            $s | Add-Member ScriptProperty Certificates { [Collections.Generic.List[object]]@($dc.Ntds | ForEach-Object { [Security.Cryptography.X509Certificates.X509Certificate2]::new($_) }) }
            $s | Add-Member ScriptMethod Add { param($Certificate)
                $entry = if ($dc.KeyLinkLost) { [Security.Cryptography.X509Certificates.X509Certificate2]::new($Certificate.RawData) } else { [Security.Cryptography.X509Certificates.X509Certificate2]::new($Certificate) }
                $dc.Ntds.Add($entry); $dc.Writes.Add('add') }
            $s | Add-Member ScriptMethod Remove { param($Certificate)
                $fp = Get-WorkerSha256 $Certificate.RawData
                $keep = @($dc.Ntds | Where-Object { (Get-WorkerSha256 $_.RawData) -cne $fp }); $dc.Ntds.Clear(); foreach ($k in $keep) { $dc.Ntds.Add($k) }
                $dc.Writes.Add('remove') }
            $s | Add-Member ScriptMethod Dispose { }
            return $s
        }
        function New-Run([string] $Directory) {
            $c = New-WorkerContext $Directory $null $null @{ Elapsed = { 0.0 }; Utc = { $script:now } }
            $c.ReadOnly = $false; $c.FailureReason = $true; $c.FailureDetail = $true; $c.BindingInitialization = $true
            return $c
        }
        function Open-Journal {
            $j = Open-WorkerJournal $ctx.Directory
            foreach ($fp in $script:managed) { $j.Imported[$fp] = @{ Id = 'op_import'; At = '2026-12-14T09:00:00Z'; Key = 'VernimpDelivery-' + ('0' * 32) } }
            return $j
        }
        function Invoke-Lease($Op) {
            $script:leaseNo++
            $json = ConvertTo-Json -Compress -Depth 8 @{ id = ('op_{0:d3}' -f $script:leaseNo); lease = 'lease_test'; lease_seconds = 120; operation = $Op }
            $lease = ConvertFrom-WorkerJson ($script:WorkerUtf8.GetBytes($json))
            Assert-WorkerLease $lease
            $r = New-WorkerLeaseReport $ctx $journal $lease 120
            $out = @{ status = $r.status; reason = ''; detail = ''; result = $r.result }
            if ($r.status -cne 'ok') { $out.reason = $r.result.reason; if ($r.result.Contains('detail')) { $out.detail = $r.result.detail } }
            return $out
        }
        function Invoke-Init([string] $Mode, [string] $Fp, [string] $Prev) {
            return Invoke-Lease @{ kind = 'initialize_binding'; binding = $binding; fingerprint = $Fp; previous = $Prev; initialize = $Mode }
        }
        function Get-InitRows {
            $p = Join-Path $ctx.Directory 'ldaps-initialize.jsonl'
            if (![IO.File]::Exists($p)) { return @() }
            return @(foreach ($line in [IO.File]::ReadAllLines($p)) { ConvertFrom-WorkerJson ($script:WorkerUtf8.GetBytes($line)) })
        }
        function Restart-From([int] $Rows, $Ntds, $Served, [bool] $Consent = $true) {
            # Process loss: only the first $Rows rows of the setup's journal were on disk.
            $from = $ctx.Directory
            $into = New-Directory
            [IO.File]::Copy((Join-Path $from 'delivery-consent.json'), (Join-Path $into 'delivery-consent.json'))
            [IO.File]::WriteAllLines((Join-Path $into 'journal.jsonl'), @([IO.File]::ReadAllLines((Join-Path $from 'journal.jsonl')) | Select-Object -First 1))
            [IO.File]::WriteAllLines((Join-Path $into 'ldaps-initialize.jsonl'), @([IO.File]::ReadAllLines((Join-Path $from 'ldaps-initialize.jsonl')) | Select-Object -First $Rows))
            if ($Consent) { Save-WorkerInitializeConsent $into $now 24 }
            $dc.Ntds.Clear(); foreach ($e in @($Ntds)) { if ($null -ne $e) { $dc.Ntds.Add($e) } }
            $dc.Served = $Served
            $dc.Writes.Clear(); $dc.Renews = 0
            $script:ctx = New-Run $into
            $script:journal = Open-Journal
        }
    }
    BeforeEach {
        $script:leaseNo = 0
        $script:binding = @{ kind = 'ldaps'; params = @{ dc_fqdn = 'dc.lab.example' } }
        $script:dc = @{ Ntds = [Collections.Generic.List[object]]::new(); Machine = [Collections.Generic.List[object]]::new(); Auto = $null; Served = $null
            IgnoreRenew = $false; KeyLinkLost = $false; Unreadable = $false; ProbeUnknown = $false; Writes = [Collections.Generic.List[string]]::new(); Renews = 0 }
        $script:managed = @()
        $script:ctx = New-Run (New-Directory)
        Save-WorkerRoleConsent $ctx.Directory
        Save-WorkerInitializeConsent $ctx.Directory $now 24
        Mock Get-WorkerLoggingRefusal { '' }
        Mock Get-Service { [pscustomobject]@{ Status = 'Running' } } -ParameterFilter { $Name -ceq 'NTDS' }
        Mock Get-WorkerLocalFqdn { 'dc.lab.example' }
        Mock Get-WorkerCertificates { return ,[Collections.Generic.List[object]]@($dc.Machine | ForEach-Object { [Security.Cryptography.X509Certificates.X509Certificate2]::new($_) }) }
        Mock Test-WorkerDeliveryKey { return ((Get-WorkerSha256 $Certificate.RawData) -cin $script:managed) }
        Mock Open-WorkerNtdsStore { if ($dc.Unreadable) { throw 'binding_ldaps_store_unavailable' }; return (New-NtdsDouble) }
        Mock Read-WorkerLdapsProbe {
            if ($dc.ProbeUnknown) { return [ordered]@{ outcome = 'unknown' } }
            if ($null -eq $dc.Served) { return [ordered]@{ outcome = 'closed_without_certificate' } }
            return [ordered]@{ outcome = 'certificate'; fingerprint = (Get-WorkerSha256 $dc.Served.RawData) }
        }
        Mock Read-WorkerLocalLdaps { if ($null -eq $dc.Served) { throw 'binding_ldaps_probe_unavailable' }; return ,$dc.Served.GetCertHash() }
        Mock Update-WorkerLdapsSelection {
            $dc.Renews++
            if (!$dc.IgnoreRenew) {
                $dc.Served = if ($dc.Ntds.Count -eq 1 -and $dc.Ntds[0].HasPrivateKey) { $dc.Ntds[0] } elseif ($dc.Ntds.Count -eq 0) { $dc.Auto } else { $dc.Served }
            }
        }
        Mock Remove-WorkerInitializeConsent { try { [IO.File]::Delete((Join-Path $Directory 'initialize-consent.json')) } catch { } }
    }

    Context 'process loss, then an entry of others and the own entry provably absent' {
        BeforeEach {
            $script:target = New-Leaf; $script:targetFp = Get-Fp $target
            $script:managed = @($targetFp); $dc.Machine.Add($target)
            $script:journal = Open-Journal
            (Invoke-Init 'first_activation' $targetFp '').status | Should -BeExactly 'ok'
            @(Get-InitRows | ForEach-Object { $_.phase }) | Should -Be @('init_intent','init_written','init_done')
            $script:foreign = New-Leaf; $script:foreignFp = Get-Fp $foreign
            $dc.Machine.Add($foreign)
        }
        It 'the same setup resumed after <phase>: closes it, keeps the entry of others, and only a fresh preflight decides (it refuses)' -ForEach @(
            @{ phase = 'init_intent'; rows = 1 }
            @{ phase = 'init_written'; rows = 2 }
        ) {
            Restart-From $rows @($foreign) $foreign
            $journal.LdapsInit.Phase | Should -BeExactly $(if ($rows -eq 1) { 'intent' } else { 'written' })
            $r = Invoke-Init 'first_activation' $targetFp ''
            $r.reason | Should -BeExactly 'binding_initialize_prestate_changed' -Because 'a store that is not empty allows no first setup'
            $journal.LdapsInit | Should -BeNullOrEmpty
            $last = (Get-InitRows)[-1]
            $last.phase | Should -BeExactly 'init_abandoned'
            $last.others | Should -Be 1
            @($dc.Ntds | ForEach-Object { Get-Fp $_ }) | Should -BeExactly @($foreignFp)
            @($dc.Writes).Count | Should -Be 0
            $dc.Renews | Should -Be 0
            (Open-WorkerJournal $ctx.Directory).LdapsInitLast.phase | Should -BeExactly 'init_abandoned'
            (@(Get-WorkerLdapsInitStatus $journal) -join ' ') | Should -Match 'NTDS Personal did not hold.*Other entries left unchanged: 1.*Check what port 636 serves'
        }
        It 'the same setup after its consent expired: still closes (resume asks for no consent), then refuses for the consent' {
            Restart-From 2 @($foreign) $foreign $false
            (Invoke-Init 'first_activation' $targetFp '').reason | Should -BeExactly 'worker_initialize_consent_required'
            $journal.LdapsInit | Should -BeNullOrEmpty
            @($dc.Writes).Count | Should -Be 0
        }
        It 'the normal agent run reaches it: read_binding closes it and reads what is selected' {
            Restart-From 2 @($foreign) $foreign
            $r = Invoke-Lease @{ kind = 'read_binding'; binding = $binding }
            $r.status | Should -BeExactly 'ok'
            $r.result.fingerprint | Should -BeExactly $foreignFp
            $journal.LdapsInit | Should -BeNullOrEmpty
            (Get-InitRows)[-1].phase | Should -BeExactly 'init_abandoned'
            @($dc.Writes).Count | Should -Be 0
            $dc.Renews | Should -Be 0
        }
        It 'a new preflight reaches it: closes it and reports the store as it is, with no pending setup' {
            Restart-From 1 @($foreign) $foreign
            $r = Invoke-Lease @{ kind = 'preflight_binding'; binding = $binding; fingerprint = $targetFp }
            $r.status | Should -BeExactly 'ok'
            $r.result.Contains('pending') | Should -BeFalse
            $r.result.ntds.count | Should -Be 1
            (Get-WorkerLdapsInitializationState $r.result $targetFp).state | Should -BeExactly 'rotation'
            $journal.LdapsInit | Should -BeNullOrEmpty
            @($dc.Writes).Count | Should -Be 0
        }
        It 'another first setup reaches it: closes it, then refuses after its own fresh read, with no write' {
            Restart-From 2 @($foreign) $foreign
            (Invoke-Init 'adopt_served' $foreignFp $foreignFp).reason | Should -BeExactly 'binding_initialize_prestate_changed'
            $journal.LdapsInit | Should -BeNullOrEmpty
            @($dc.Ntds | ForEach-Object { Get-Fp $_ }) | Should -BeExactly @($foreignFp)
            @($dc.Writes).Count | Should -Be 0
        }
        It 'the own entry next to one of others: stays open on every path, says so, and writes nothing' {
            Restart-From 2 @($dc.Ntds[0], $foreign) $foreign
            $own = $dc.Ntds | Where-Object { (Get-Fp $_) -ceq $targetFp }
            $own | Should -Not -BeNullOrEmpty
            (Invoke-Init 'first_activation' $targetFp '').reason | Should -BeExactly 'binding_ldaps_intent_unsettled'
            (Invoke-Lease @{ kind = 'read_binding'; binding = $binding }).reason | Should -BeExactly 'binding_ldaps_initialize_pending'
            (Invoke-Lease @{ kind = 'preflight_binding'; binding = $binding; fingerprint = $targetFp }).result.pending.phase | Should -BeExactly 'written'
            $journal.LdapsInit.Phase | Should -BeExactly 'written'
            $dc.Ntds.Count | Should -Be 2
            @($dc.Writes).Count | Should -Be 0
            (@(Get-WorkerLdapsInitStatus $journal) -join ' ') | Should -Match 'unfinished first LDAPS setup is recorded \(first_activation, certificate SHA-256 [a-f0-9]{64}, phase written\)'
        }
    }

    Context 'reads that prove nothing' {
        BeforeEach {
            $script:target = New-Leaf; $script:targetFp = Get-Fp $target
            $script:managed = @($targetFp); $dc.Machine.Add($target)
            $script:journal = Open-Journal
            (Invoke-Init 'first_activation' $targetFp '').status | Should -BeExactly 'ok'
            $script:foreign = New-Leaf
        }
        It 'an NTDS store that cannot be read: the setup stays open on every path and nothing is closed' {
            Restart-From 2 @($foreign) $foreign
            $dc.Unreadable = $true
            $before = @(Get-InitRows).Count
            (Invoke-Init 'first_activation' $targetFp '').reason | Should -BeExactly 'binding_ldaps_store_unavailable'
            (Invoke-Lease @{ kind = 'read_binding'; binding = $binding }).reason | Should -BeExactly 'binding_ldaps_initialize_pending'
            $pre = Invoke-Lease @{ kind = 'preflight_binding'; binding = $binding; fingerprint = $targetFp }
            $pre.result.ntds.state | Should -BeExactly 'unavailable'
            $pre.result.pending.phase | Should -BeExactly 'written'
            (Invoke-Init 'adopt_served' (Get-Fp $foreign) (Get-Fp $foreign)).reason | Should -BeExactly 'binding_ldaps_initialize_pending'
            @(Get-InitRows).Count | Should -Be $before
            $journal.LdapsInit.Phase | Should -BeExactly 'written'
        }
        It 'an empty store after process loss: other paths wait for the same setup, which resumes it' {
            Restart-From 1 @() $null
            (Invoke-Lease @{ kind = 'read_binding'; binding = $binding }).reason | Should -BeExactly 'binding_ldaps_initialize_pending'
            $journal.LdapsInit.Phase | Should -BeExactly 'intent'
            (Invoke-Init 'first_activation' $targetFp '').status | Should -BeExactly 'ok'
            @(Get-InitRows | ForEach-Object { $_.phase }) | Should -Be @('init_intent','init_abandoned','init_intent','init_written','init_done')
        }
        It 'a TLS probe that cannot tell after the write: never reported done, the own entry is removed, and the return is unproven' {
            $dc.ProbeUnknown = $true
            Restart-From 2 @($dc.Ntds[0]) $null
            $r = Invoke-Init 'first_activation' $targetFp ''
            $r.status | Should -BeExactly 'failed'
            $r.reason | Should -BeExactly 'binding_ldaps_initialize_return_unproven'
            $r.detail | Should -BeExactly 'unknown'
            $dc.Ntds.Count | Should -Be 0
            $journal.LdapsInit | Should -BeNullOrEmpty
            $journal.LdapsInitialized | Should -BeNullOrEmpty
            (Get-InitRows)[-1].place | Should -BeExactly 'unknown'
        }
    }

    Context 'a record no job settles any more: the host administrator closes it (Clear-WorkerHold.ps1 -LdapsSetup)' {
        BeforeEach {
            $script:target = New-Leaf; $script:targetFp = Get-Fp $target
            $script:managed = @($targetFp); $dc.Machine.Add($target)
            $script:journal = Open-Journal
            (Invoke-Init 'first_activation' $targetFp '').status | Should -BeExactly 'ok'
            Mock Test-WorkerInputRedirected { $false }
            function Close-Record([scriptblock] $Answer = { 'CLEAR' }) {
                $closed = Close-WorkerLdapsInitByAdministrator $ctx $Answer
                $script:journal = Open-Journal
                return $closed
            }
            function Get-Text { [IO.File]::ReadAllText((Join-Path $ctx.Directory 'ldaps-initialize.jsonl')) }
            function Test-Consent { [IO.File]::Exists((Join-Path $ctx.Directory 'initialize-consent.json')) }
        }
        It 'closes an intent whose store is empty and whose port 636 is closed again; writes only its journal and withdraws the consent' {
            Restart-From 1 @() $null
            Close-Record | Should -BeTrue
            $last = (Get-InitRows)[-1]
            $last.phase | Should -BeExactly 'init_abandoned'
            $last.by | Should -BeExactly 'administrator'
            $last.others | Should -Be 0
            @(Get-InitRows | ForEach-Object { $_.phase }) | Should -Be @('init_intent','init_abandoned')
            $dc.Writes.Count | Should -Be 0
            $dc.Renews | Should -Be 0
            Test-Consent | Should -BeFalse
            $journal.LdapsInit | Should -BeNullOrEmpty
            $journal.LdapsInitLast.by | Should -BeExactly 'administrator'
            [IO.File]::ReadAllText((Join-Path $ctx.Directory 'worker.log')) | Should -Match 'ldaps_init_closed'
            @(Get-WorkerLdapsInitStatus $journal) -join ' ' | Should -Match 'closed by a host administrator'
            # The old job, resent: no record is revived and nothing is written without a new consent.
            (Invoke-Init 'first_activation' $targetFp '').reason | Should -BeExactly 'worker_initialize_consent_required'
            $dc.Writes.Count | Should -Be 0
            $pre = Invoke-Lease @{ kind = 'preflight_binding'; binding = $binding; fingerprint = $targetFp }
            $pre.result.Contains('pending') | Should -BeFalse
            $pre.result.consent | Should -BeFalse
            # A new setup only with a new consent (and, on the server, a new approval).
            Save-WorkerInitializeConsent $ctx.Directory $now 24
            (Invoke-Init 'first_activation' $targetFp '').status | Should -BeExactly 'ok'
            @(Get-InitRows | ForEach-Object { $_.phase }) | Should -Be @('init_intent','init_abandoned','init_intent','init_written','init_done')
        }
        It 'closes a written record whose entry is gone once port 636 shows the state from before' {
            Restart-From 2 @() $null
            Close-Record | Should -BeTrue
            (Get-InitRows)[-1].phase | Should -BeExactly 'init_abandoned'
            $dc.Writes.Count | Should -Be 0
        }
        It 'closes a recovery whose removal was done but not recorded, as recovered with the place returned' {
            Restart-From 2 @() $null
            Add-WorkerLdapsInitEvent $journal @{ phase = 'init_recover'; id = $journal.LdapsInit.id; binding = $journal.LdapsInit.binding }
            Close-Record | Should -BeTrue
            $last = (Get-InitRows)[-1]
            $last.phase | Should -BeExactly 'init_recovered'
            $last.place | Should -BeExactly 'returned'
            $last.by | Should -BeExactly 'administrator'
            @(Get-WorkerLdapsInitStatus $journal) -join ' ' | Should -Match 'A host administrator closed the record'
        }
        It 'closes an adoption whose store is empty and whose port 636 serves the adopted leaf again' {
            $leaf = New-Leaf; $fp = Get-Fp $leaf
            $dc.Ntds.Clear(); $dc.Machine.Clear(); $dc.Machine.Add($leaf); $dc.Served = $leaf; $dc.Auto = $leaf
            $script:ctx = New-Run (New-Directory); Save-WorkerRoleConsent $ctx.Directory; Save-WorkerInitializeConsent $ctx.Directory $now 24
            $script:journal = Open-Journal
            (Invoke-Init 'adopt_served' $fp $fp).status | Should -BeExactly 'ok'
            Restart-From 1 @() $leaf
            $closedId = $journal.LdapsInit.id
            Close-Record | Should -BeTrue
            (Get-InitRows)[-1].phase | Should -BeExactly 'init_abandoned'
            $script:journal = Open-Journal
            $ctx.LdapsSelectServed = $true
            $operation = @{binding=$binding; fingerprint=$fp; previous=$fp; initialize='adopt_served'}
            { Invoke-WorkerLdapsInitialization $ctx $operation $journal $closedId {} } | Should -Throw '*binding_initialize_prestate_changed*'
            $dc.Writes.Count | Should -Be 0
            (Invoke-Init 'adopt_served' $fp $fp).status | Should -BeExactly 'ok'
        }
        It 'keeps the record open and writes nothing when <name>' -ForEach @(
            @{ name = 'port 636 still serves the certificate of the setup'; code = 'worker_ldaps_init_place_changed'; setup = { Restart-From 2 @() $script:target } }
            @{ name = 'port 636 cannot be read'; code = 'worker_ldaps_init_place_unknown'; setup = { Restart-From 1 @() $null; $dc.ProbeUnknown = $true } }
            @{ name = 'the own entry is in the store'; code = 'worker_ldaps_init_entry_present'; setup = { Restart-From 2 @($dc.Ntds[0]) $script:target } }
            @{ name = 'the store cannot be read'; code = 'worker_ldaps_init_unreadable'; setup = { Restart-From 1 @() $null; $dc.Unreadable = $true } }
            @{ name = 'NTDS is not running'; code = 'worker_ldaps_init_unreadable'; setup = { Restart-From 1 @() $null; Mock Get-Service { [pscustomobject]@{ Status = 'Stopped' } } -ParameterFilter { $Name -ceq 'NTDS' } } }
            @{ name = 'CLEAR is not typed'; code = 'worker_ldaps_init_close_cancelled'; setup = { Restart-From 1 @() $null }; answer = { 'clear' } }
            @{ name = 'nothing is typed'; code = 'worker_ldaps_init_close_cancelled'; setup = { Restart-From 1 @() $null }; answer = { '' } }
            @{ name = 'the session cannot ask'; code = 'worker_ldaps_init_no_console'; setup = { Restart-From 1 @() $null }; answer = { throw 'NonInteractive' } }
            @{ name = 'the answer would be piped in'; code = 'worker_ldaps_init_no_console'; setup = { Restart-From 1 @() $null; Mock Test-WorkerInputRedirected { $true } } }
        ) {
            & $setup
            $rows = Get-Text
            $writes = $dc.Writes.Count
            $question = if ($answer) { $answer } else { { 'CLEAR' } }
            { Close-WorkerLdapsInitByAdministrator $ctx $question } | Should -Throw -ExpectedMessage $code
            Get-Text | Should -BeExactly $rows
            $dc.Writes.Count | Should -Be $writes
            $dc.Renews | Should -Be 0
            Test-Consent | Should -BeTrue
            (Open-Journal).LdapsInit | Should -Not -BeNullOrEmpty
            Get-WorkerEventText $code | Should -Not -BeNullOrEmpty
        }
        It 'closes nothing while the worker runs an operation, or when the record changed while the question stood' {
            Restart-From 1 @() $null
            $rows = Get-Text
            $busy = Open-WorkerOperationLock $ctx.Directory
            try { { Close-WorkerLdapsInitByAdministrator $ctx { 'CLEAR' } } | Should -Throw -ExpectedMessage 'worker_ldaps_init_busy' } finally { $busy.Dispose() }
            Get-Text | Should -BeExactly $rows
            { Close-WorkerLdapsInitByAdministrator $ctx {
                # The same setup is resumed meanwhile and records its write.
                $other = Open-Journal
                Add-WorkerLdapsInitEvent $other @{ phase = 'init_written'; id = $other.LdapsInit.id; binding = $other.LdapsInit.binding }
                'CLEAR'
            } } | Should -Throw -ExpectedMessage 'worker_ldaps_init_changed'
            (Open-Journal).LdapsInit.Phase | Should -BeExactly 'written'
        }
        It 'with only entries of others in the store: closes by the same rule as every other path, without "by"' {
            $foreign = New-Leaf
            Restart-From 2 @($foreign) $foreign
            Close-Record | Should -BeTrue
            $last = (Get-InitRows)[-1]
            $last.phase | Should -BeExactly 'init_abandoned'
            $last.others | Should -Be 1
            $last.Contains('by') | Should -BeFalse
            $dc.Ntds.Count | Should -Be 1
            $dc.Writes.Count | Should -Be 0
        }
        It 'says so and changes nothing when no setup is open' {
            Close-Record | Should -BeFalse
            @(Get-InitRows | ForEach-Object { $_.phase }) | Should -Be @('init_intent','init_written','init_done')
            Test-Consent | Should -BeFalse # removed by init_done, as before
        }
        It 'is called only by Clear-WorkerHold.ps1, and only with -LdapsSetup' {
            $callers = @()
            foreach ($file in Get-ChildItem -LiteralPath $script:base -Filter '*.ps1') {
                $ast = [Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$null)
                foreach ($call in $ast.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] }, $true)) {
                    if ($call.GetCommandName() -ceq 'Close-WorkerLdapsInitByAdministrator') { $callers += $file.Name }
                }
            }
            $callers | Should -Be @('Clear-WorkerHold.ps1')
            $text = [IO.File]::ReadAllText((Join-Path $script:base 'Clear-WorkerHold.ps1'))
            $text | Should -Match 'if \(\$LdapsSetup\) \{\s+\$closed = Close-WorkerLdapsInitByAdministrator'
            $text | Should -Match 'elseif \(\$HttpSysApp\) \{\s+\$closed = @\(Clear-WorkerHttpSysAppIntents'
        }
    }

    Context 'the undo compares the place, not only its own entry' {
        BeforeEach {
            $script:target = New-Leaf; $script:targetFp = Get-Fp $target
            $script:managed = @($targetFp); $dc.Machine.Add($target)
            $script:journal = Open-Journal
        }
        It 'first_activation whose entry has no usable key, and an empty store makes the controller serve the imported leaf: unproven, not reverted' {
            $dc.KeyLinkLost = $true
            $dc.Auto = $target   # Windows selects the managed leaf in LocalMachine\My on its own
            $r = Invoke-Init 'first_activation' $targetFp ''
            $r.reason | Should -BeExactly 'binding_ldaps_initialize_return_unproven'
            $r.detail | Should -BeExactly 'changed'
            $dc.Ntds.Count | Should -Be 0 -Because 'its own selection is removed'
            (Get-Fp $dc.Served) | Should -BeExactly $targetFp -Because 'what port 636 serves is reported, not hidden'
            @($dc.Machine | ForEach-Object { Get-Fp $_ }) | Should -BeExactly @($targetFp) -Because 'nothing in LocalMachine\My is deleted'
            @($dc.Writes) | Should -Be @('add','remove')
            $journal.LdapsInit | Should -BeNullOrEmpty
            (Get-InitRows)[-1].place | Should -BeExactly 'changed'
            (@(Get-WorkerLdapsInitStatus (Open-WorkerJournal $ctx.Directory)) -join ' ') | Should -Match 'did NOT show'
            (Get-Content -LiteralPath (Join-Path $ctx.Directory 'worker.log') -Raw) | Should -Match 'binding_ldaps_initialize_return_unproven:changed'
        }
        It 'the same with nothing selectable: the store is empty and port 636 closes again, which is reverted' {
            $dc.KeyLinkLost = $true
            (Invoke-Init 'first_activation' $targetFp '').reason | Should -BeExactly 'binding_ldaps_initialize_reverted'
            (Get-InitRows)[-1].place | Should -BeExactly 'returned'
        }
        It 'adopt_served undone: back to the adopted leaf is reverted; another leaf served then is unproven' -ForEach @(
            @{ name = 'returned'; other = $false; reason = 'binding_ldaps_initialize_reverted' }
            @{ name = 'changed'; other = $true; reason = 'binding_ldaps_initialize_return_unproven' }
        ) {
            $served = New-Leaf; $servedFp = Get-Fp $served
            $dc.Machine.Clear(); $dc.Machine.Add($served); $dc.Auto = $served; $dc.Served = $served
            $script:managed = @()
            $dc.KeyLinkLost = $true
            if ($other) { $dc.Auto = New-Leaf }
            (Invoke-Init 'adopt_served' $servedFp $servedFp).reason | Should -BeExactly $reason
            (Get-InitRows)[-1].place | Should -BeExactly $name
            $dc.Ntds.Count | Should -Be 0
        }
        It 'a refresh that fails after the removal is never a proven return, even when port 636 shows the state from before: <name>' -ForEach @(
            @{ name = 'first_activation, port 636 closed'; mode = 'first_activation' }
            @{ name = 'adopt_served, the adopted leaf served'; mode = 'adopt_served' }
        ) {
            $dc.KeyLinkLost = $true
            $fp = $targetFp; $prev = ''
            if ($mode -ceq 'adopt_served') {
                $served = New-Leaf; $fp = Get-Fp $served; $prev = $fp
                $dc.Machine.Clear(); $dc.Machine.Add($served); $dc.Auto = $served; $dc.Served = $served
                $script:managed = @()
            }
            # The entry has no usable key, so it is removed at once; the refresh after that fails.
            Mock Update-WorkerLdapsSelection { $dc.Renews++; throw 'binding_ldaps_refresh_failed' }
            $r = Invoke-Init $mode $fp $prev
            $r.reason | Should -BeExactly 'binding_ldaps_initialize_return_unproven'
            $r.detail | Should -BeExactly 'unknown'
            (Get-InitRows)[-1].place | Should -BeExactly 'unknown'
            $dc.Ntds.Count | Should -Be 0 -Because 'its own entry is removed all the same'
            $dc.Renews | Should -Be 1 -Because 'the refresh was asked for and failed'
            $journal.LdapsInit | Should -BeNullOrEmpty
            Test-WorkerAgentUpdateBlocked $journal | Should -BeFalse
        }
        It 'process loss after the removal: the resumed setup compares the place again and reports the leaf it now serves' {
            $dc.KeyLinkLost = $true
            (Invoke-Init 'first_activation' $targetFp '').reason | Should -BeExactly 'binding_ldaps_initialize_reverted'
            @(Get-InitRows | ForEach-Object { $_.phase }) | Should -Be @('init_intent','init_recover','init_recovered')
            # Lost after the removal, before the last row; meanwhile Windows picks the managed leaf.
            Restart-From 2 @() $null
            $dc.Auto = $target
            $journal.LdapsInit.Phase | Should -BeExactly 'recovering'
            $r = Invoke-Init 'first_activation' $targetFp ''
            $r.reason | Should -BeExactly 'binding_ldaps_initialize_return_unproven'
            $r.detail | Should -BeExactly 'changed'
            @($dc.Writes).Count | Should -Be 0
            $journal.LdapsInit | Should -BeNullOrEmpty
        }
        It 'process loss after the removal with an entry of others now in the store: no refresh, kept, and unproven' {
            $dc.KeyLinkLost = $true
            (Invoke-Init 'first_activation' $targetFp '').reason | Should -BeExactly 'binding_ldaps_initialize_reverted'
            $foreign = New-Leaf
            Restart-From 2 @($foreign) $null
            $r = Invoke-Init 'first_activation' $targetFp ''
            $r.reason | Should -BeExactly 'binding_ldaps_initialize_return_unproven'
            $r.detail | Should -BeExactly 'changed'
            $dc.Renews | Should -Be 0 -Because 'the entry of others is not this agent''s to bring into effect'
            @($dc.Ntds | ForEach-Object { Get-Fp $_ }) | Should -BeExactly @(Get-Fp $foreign)
            @($dc.Writes).Count | Should -Be 0
        }
        It 'a removal that cannot be shown keeps the setup open as recovery_unproven' {
            $dc.KeyLinkLost = $true
            Mock Remove-WorkerNtdsInitialEntry { }   # the platform call returns, the entry stays
            (Invoke-Init 'first_activation' $targetFp '').reason | Should -BeExactly 'binding_ldaps_initialize_recovery_unproven'
            $journal.LdapsInit.Phase | Should -BeExactly 'recovering'
            Test-WorkerAgentUpdateBlocked $journal | Should -BeTrue
        }
    }

    Context 'candidates Windows could select by the subject CN' {
        BeforeEach {
            $script:target = New-Leaf; $script:targetFp = Get-Fp $target
            $script:managed = @($targetFp); $dc.Machine.Add($target)
            $script:journal = Open-Journal
        }
        It 'counts a leaf whose CN is the controller and whose SAN names another host, and refuses to write: <name>' -ForEach @(
            @{ name = 'exact CN'; subject = 'CN=dc.lab.example' }
            @{ name = 'upper-case CN'; subject = 'CN=DC.LAB.EXAMPLE, O=Example' }
            @{ name = 'CN with a trailing dot'; subject = 'CN=dc.lab.example.' }
            @{ name = 'CN in a multi-valued name'; subject = 'CN=dc.lab.example + OU=Servers, O=Example' }
        ) {
            $other = New-Leaf -Dns @('other.lab.example') -Subject $subject
            $dc.Machine.Add($other)
            $pre = Invoke-Lease @{ kind = 'preflight_binding'; binding = $binding; fingerprint = $targetFp }
            $pre.result.machine.count | Should -Be 2
            $cn = @($pre.result.machine.candidates | Where-Object { $_.fingerprint -ceq (Get-Fp $other) })[0]
            $cn.names_dc | Should -BeFalse -Because 'the strict name rule is unchanged'
            $cn.cn_names_dc | Should -BeTrue
            (Get-WorkerLdapsInitializationState $pre.result $targetFp).reason | Should -BeExactly 'binding_ldaps_candidates_present'
            (Invoke-Init 'first_activation' $targetFp '').reason | Should -BeExactly 'binding_initialize_prestate_changed'
            @($dc.Writes).Count | Should -Be 0
        }
        It 'never pins such a leaf: not pinnable, the strict name check refuses it' {
            $cnOnly = New-Leaf -Dns @('other.lab.example')
            $facts = Get-WorkerLdapsLeafFacts $cnOnly $fqdn $now $journal
            Test-WorkerLdapsCandidate $facts | Should -BeTrue
            Test-WorkerLdapsPinnable $facts | Should -BeFalse
            { Assert-WorkerLdapsName $cnOnly $fqdn } | Should -Throw -ExpectedMessage 'binding_ldaps_certificate_name'
            $script:managed = @(Get-Fp $cnOnly)
            $dc.Machine.Clear(); $dc.Machine.Add($cnOnly)
            $script:journal = Open-Journal
            (Invoke-Init 'first_activation' (Get-Fp $cnOnly) '').reason | Should -BeExactly 'binding_initialize_target_unusable'
            @($dc.Writes).Count | Should -Be 0
        }
        It 'adds the CN fact only where the strict rule does not already name the controller, and not for another CN' {
            (Get-WorkerLdapsLeafFacts (New-Leaf) $fqdn $now $journal).Contains('cn_names_dc') | Should -BeFalse
            $f = Get-WorkerLdapsLeafFacts (New-Leaf -Dns @('other.lab.example') -Subject 'CN=dc2.lab.example') $fqdn $now $journal
            $f.Contains('cn_names_dc') | Should -BeFalse
            Test-WorkerLdapsCandidate $f | Should -BeFalse
            Test-WorkerLdapsCandidate (Get-WorkerLdapsLeafFacts (New-Leaf -Dns @('other.lab.example') -Subject 'CN=sub.dc.lab.example') $fqdn $now $journal) | Should -BeFalse
        }
    }
}

Describe 'Agent updates and installer runs keep an open first setup protected' {
    BeforeAll {
        function New-Release([string] $Number) {
            $path = New-Directory
            [IO.File]::WriteAllText((Join-Path $path 'Wire.ps1'), ([IO.File]::ReadAllText((Join-Path $base 'Wire.ps1')) -creplace "Agent = '[0-9]+\.[0-9]+\.[0-9]+'", "Agent = '$Number'"))
            foreach ($name in (Get-WorkerReleaseFiles $path)) {
                if ($name -cne 'Wire.ps1') { [IO.File]::Copy((Join-Path $base $name), (Join-Path $path $name)) }
            }
            return $path
        }
        function Add-OpenSetup([string] $Directory, [string] $Phase = 'written') {
            $j = Open-WorkerJournal $Directory
            Add-WorkerJournal $j @{ phase = 'intent'; id = 'op_init' }
            [void]$j.Seen.Add('op_init')
            $b = @{ kind = 'ldaps'; params = @{ dc_fqdn = 'dc.lab.example' } }
            Add-WorkerLdapsInitEvent $j @{ phase = 'init_intent'; id = 'op_init'; binding = $b; mode = 'first_activation'; written = ('a' * 64); baseline = '' }
            if ($Phase -cne 'intent') { Add-WorkerLdapsInitEvent $j @{ phase = 'init_written'; id = 'op_init'; binding = $b } }
        }
    }
    BeforeEach {
        $script:installed = New-Release (Get-WorkerCodeRelease $base)
        function New-Root([string] $Name) {
            $key = [Security.Cryptography.RSA]::Create(2048)
            $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=$Name", $key, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
            return ,$request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(1)).RawData
        }
        function Set-Identity([byte[]] $Root, [byte[]] $AgentRoot) {
            $state = [ordered]@{ origin = 'https://worker.lab.example/'; hostname = 'dc.lab.example'; root = Get-WorkerSha256 $Root; key = 'VernimpWorker-' + ('a' * 32); public_key = ''; receipt = ''; id = 'wrk_test'; client = '' }
            if ($AgentRoot) { $state.agent_root = [Convert]::ToBase64String($AgentRoot) }
            [IO.File]::WriteAllText((Join-Path $installed 'identity.json'), ($state | ConvertTo-Json -Compress))
            [IO.File]::WriteAllBytes((Join-Path $installed 'root.cer'), $Root)
        }
        Set-Identity (New-Root 'installation')
        Set-WorkerMode $installed $false
        $script:clock = @{ Wait = { param($seconds) }; Utc = { [DateTime]::UtcNow.AddHours(1) } }
        $script:task = [Collections.Generic.List[string]]::new()
    }
    It 'refuses an older release under an open setup, also with -AllowDowngrade, and changes nothing' -ForEach @(
        @{ name = 'older'; offered = '1.1.30' }
        @{ name = 'unreadable'; offered = '' }
    ) {
        Add-OpenSetup $installed
        $release = if ($offered) { New-Release $offered } else { $r = New-Release '1.1.30'; [IO.File]::WriteAllText((Join-Path $r 'Wire.ps1'), '# no number'); $r }
        $digest = Get-WorkerCodeDigest $installed
        $rows = [IO.File]::ReadAllText((Join-Path $installed 'ldaps-initialize.jsonl'))
        $refused = try { Update-WorkerInstallation $release $installed $clock 'keep' $true { $script:task.Add('stop') } { $script:task.Add('start') }; 'installed' } catch { $_.Exception.Message }
        $refused | Should -BeExactly $(if ($offered) { 'worker_ldaps_initialize_open' } else { 'worker_release_incomplete' })
        Get-WorkerCodeDigest $installed | Should -BeExactly $digest
        [IO.File]::ReadAllText((Join-Path $installed 'ldaps-initialize.jsonl')) | Should -BeExactly $rows
        @($script:task) | Should -Not -Contain 'stop'
        (Get-WorkerEventText 'worker_ldaps_initialize_open') | Should -Match 'also not with -AllowDowngrade'
    }
    It 'keeps an open HTTP.sys application change from a release that does not read it: <offered>' -ForEach @(
        @{ offered = '1.1.39'; expected = 'worker_service_binding_open' }
        @{ offered = '1.1.40'; expected = 'installed' }
        @{ offered = '1.1.99'; expected = 'installed' }
    ) {
        $b = @{ kind = 'http_sys_app'; params = @{ address = '0.0.0.0'; port = '8443'; app_id = '7f3c1a52-0b6e-4d18-9c47-2a5d8e6b9f10' } }
        $j = Open-WorkerJournal $installed
        Add-WorkerJournal $j @{ phase = 'intent'; id = 'op_app' }
        [void]$j.Seen.Add('op_app')
        Add-WorkerRoleEvent $j @{ phase = 'bind_intent'; id = 'op_app'; binding = $b; previous = ('b' * 64); written = ('a' * 64); scope = ('c' * 64) }
        $release = New-Release $offered
        # A difference in the code, so that the same release number also runs the check.
        [IO.File]::AppendAllText((Join-Path $release 'Clock.ps1'), "`n# other build`n")
        $digest = Get-WorkerCodeDigest $installed
        $result = try { Update-WorkerInstallation $release $installed $clock 'keep' $true { $script:task.Add('stop') } { $script:task.Add('start') } 6>$null; 'installed' } catch { $_.Exception.Message }
        $result | Should -BeExactly $expected
        if ($expected -cne 'installed') {
            Get-WorkerCodeDigest $installed | Should -BeExactly $digest
            @($script:task) | Should -Not -Contain 'stop'
            (Get-WorkerEventText $expected) | Should -Match 'also not with -AllowDowngrade'
        }
        $j = Open-WorkerJournal $installed
        $j.RoleBindIntents.Count | Should -Be 1
        Test-WorkerAgentUpdateBlocked $j | Should -BeTrue
        if ($expected -cne 'installed') {
            Add-WorkerRoleEvent $j @{ phase = 'bind_unapplied'; id = 'op_app'; binding = $b }
            Update-WorkerInstallation $release $installed $clock 'keep' $true { } { } 6>$null
            Get-WorkerCodeRelease $installed | Should -BeExactly $offered
        }
    }
    It 'still installs an older release with -AllowDowngrade when no setup is open (the existing rule)' {
        $release = New-Release '1.1.30'
        Update-WorkerInstallation $release $installed $clock 'keep' $true { $script:task.Add('stop') } { $script:task.Add('start') } 6>$null
        Get-WorkerCodeRelease $installed | Should -BeExactly '1.1.30'
    }
    It 'keeps an agent that trusts the root of its tenant from a release that does not know it: <how>, <offered>' -ForEach @(
        @{ how = 'installed with it'; offered = '1.1.42'; expected = 'worker_tenant_root' }
        @{ how = 'changed to it'; offered = '1.1.42'; expected = 'worker_tenant_root' }
        @{ how = 'after an interrupted step back'; offered = '1.1.42'; expected = 'worker_tenant_root' }
        @{ how = 'changed to it'; offered = '1.1.43'; expected = 'installed' }
        @{ how = 'not at all'; offered = '1.1.42'; expected = 'installed' }
    ) {
        $tenant = New-Root ('a' + ('0' * 32) + '.agents.vernimp.invalid')
        if ($how -ceq 'installed with it') { Set-Identity $tenant }
        if ($how -cin @('changed to it','after an interrupted step back')) { Set-Identity (New-Root 'installation') $tenant }
        $script:installed = $installed
        # The agent of a later release, so that 1.1.43 is a step back as well.
        [IO.File]::WriteAllText((Join-Path $installed 'Wire.ps1'), ([IO.File]::ReadAllText((Join-Path $installed 'Wire.ps1')) -creplace "Agent = '[0-9.]+'", "Agent = '1.1.99'"))
        $release = New-Release $offered
        if ($how -ceq 'after an interrupted step back') {
            [IO.File]::Move((Join-Path $installed 'Wire.ps1'), (Join-Path $installed 'Wire.ps1.old'))
            [IO.File]::Copy((Join-Path $release 'Wire.ps1'), (Join-Path $installed 'Wire.ps1'))
            [IO.File]::WriteAllText((Join-Path $installed 'upgrade.pending'), "replace Wire.ps1`n")
        }
        $digest = Get-WorkerCodeDigest $installed
        $identity = Get-WorkerFileHash (Join-Path $installed 'identity.json')
        $result = try { Update-WorkerInstallation $release $installed $clock 'keep' $true { $script:task.Add('stop') } { $script:task.Add('start') } 6>$null; 'installed' } catch { $_.Exception.Message }
        $result | Should -BeExactly $expected
        Get-WorkerFileHash (Join-Path $installed 'identity.json') | Should -BeExactly $identity
        if ($expected -cne 'installed') {
            Get-WorkerCodeDigest $installed | Should -BeExactly $digest
            @($script:task) | Should -Not -Contain 'stop'
            (Get-WorkerEventText $expected) | Should -Match 'also not with -AllowDowngrade.*use release 1\.1\.43 or later'
        } else { Get-WorkerCodeRelease $installed | Should -BeExactly $offered }
    }
    It 'installs a newer release under an open setup and the setup stays open and protected afterwards' {
        Add-OpenSetup $installed 'intent'
        $release = New-Release '1.1.99'
        Update-WorkerInstallation $release $installed $clock 'keep' $false { $script:task.Add('stop') } { $script:task.Add('start') } 6>$null
        Get-WorkerCodeRelease $installed | Should -BeExactly '1.1.99'
        $j = Open-WorkerJournal $installed
        $j.LdapsInit.Phase | Should -BeExactly 'intent'
        Test-WorkerAgentUpdateBlocked $j | Should -BeTrue
        @($script:task) | Should -Be @('stop','start')
    }
    It 'fetches no new agent while a first setup or an import is open, and does again once it ended' {
        $j = Open-WorkerJournal $installed
        Test-WorkerAgentUpdateBlocked $j | Should -BeFalse
        Add-OpenSetup $installed
        $j = Open-WorkerJournal $installed
        Test-WorkerAgentUpdateBlocked $j | Should -BeTrue
        Add-WorkerLdapsInitEvent $j @{ phase = 'init_abandoned'; id = 'op_init'; binding = $j.LdapsInit.binding; others = 0 }
        Test-WorkerAgentUpdateBlocked (Open-WorkerJournal $installed) | Should -BeFalse
        Test-WorkerAgentUpdateBlocked @{ Import = @{ id = 'x' }; LdapsInit = $null } | Should -BeTrue
    }
    It 'the binary bridge asks that rule before both agent download and agent proof, and reports the open phase' {
        $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $base 'Binary-Worker.ps1'), [ref]$null, [ref]$null)
        $text = $ast.Extent.Text
        foreach ($action in @('agent_download', 'agent_proof')) {
            $clause = [regex]::Match($text, "'" + $action + "' \{(?s:.*?)\n\s{24}\}")
            $clause.Success | Should -BeTrue
            $clause.Value | Should -Match 'Test-WorkerAgentUpdateBlocked \$journal\)\) \{ \$reply\.status = 409; break \}'
        }
        ([regex]::Matches($text, 'Set-BinaryWorkerLdapsInit \$reply \$journal')).Count | Should -Be 3
    }
    It 'the uninstaller refuses an open setup unless forced and names the entry when forced' {
        $text = [IO.File]::ReadAllText((Join-Path $base 'Uninstall-Worker.ps1'))
        $text | Should -Match 'if \(\$null -ne \$recorded\.LdapsInit\) \{ throw'
        $text | Should -Match 'The unfinished first LDAPS setup was not settled'
        $text | Should -Match 'if \(\$open\.Count -gt 0\) \{ throw \(''An unfinished certificate change of an HTTP\.sys application is recorded'
        $text | Should -Match 'if \(\$held\.Count -gt 0\) \{ throw \(''An unfinished certificate change of a service is recorded'
        $text | Should -Match '-clike ''An unfinished certificate change of a\* is recorded\*'''
        $text | Should -Match 'An unfinished certificate change of a service was not settled'
        $text | Should -Match 'An unfinished certificate change of an HTTP\.sys application was not settled'
    }
}

Describe 'Journal rows of how a first setup ended' {
    BeforeEach {
        $script:dir = New-Directory
        $script:b = @{ kind = 'ldaps'; params = @{ dc_fqdn = 'dc.lab.example' } }
        $j = Open-WorkerJournal $dir
        Add-WorkerJournal $j @{ phase = 'intent'; id = 'op_init' }
        [void]$j.Seen.Add('op_init')
        Add-WorkerLdapsInitEvent $j @{ phase = 'init_intent'; id = 'op_init'; binding = $b; mode = 'first_activation'; written = ('b' * 64); baseline = '' }
        $script:j = $j
        function Add-RawRow([string] $Line) { [IO.File]::AppendAllText((Join-Path $dir 'ldaps-initialize.jsonl'), $Line + "`n") }
    }
    It 'keeps "<place>" from a recovered row across a restart' -ForEach @(@{ place = 'returned' }, @{ place = 'changed' }, @{ place = 'unknown' }) {
        Add-WorkerLdapsInitEvent $j @{ phase = 'init_recover'; id = 'op_init'; binding = $b }
        Add-WorkerLdapsInitEvent $j @{ phase = 'init_recovered'; id = 'op_init'; binding = $b; place = $place }
        $again = Open-WorkerJournal $dir
        $again.LdapsInit | Should -BeNullOrEmpty
        $again.LdapsInitLast.place | Should -BeExactly $place
    }
    It 'still reads rows without the new fields' {
        Add-RawRow ('{"phase":"init_abandoned","id":"op_init","binding":{"kind":"ldaps","params":{"dc_fqdn":"dc.lab.example"}}}')
        $again = Open-WorkerJournal $dir
        $again.LdapsInitLast.phase | Should -BeExactly 'init_abandoned'
        $again.LdapsInitLast.others | Should -Be 0
    }
    It 'refuses a malformed <name>' -ForEach @(
        @{ name = 'place'; row = '{"phase":"init_recover","id":"op_init","binding":{"kind":"ldaps","params":{"dc_fqdn":"dc.lab.example"}}}'; bad = '{"phase":"init_recovered","id":"op_init","binding":{"kind":"ldaps","params":{"dc_fqdn":"dc.lab.example"}},"place":"gone"}' }
        @{ name = 'negative count'; row = ''; bad = '{"phase":"init_abandoned","id":"op_init","binding":{"kind":"ldaps","params":{"dc_fqdn":"dc.lab.example"}},"others":-1}' }
        @{ name = 'textual count'; row = ''; bad = '{"phase":"init_abandoned","id":"op_init","binding":{"kind":"ldaps","params":{"dc_fqdn":"dc.lab.example"}},"others":"1"}' }
        @{ name = 'unknown field'; row = ''; bad = '{"phase":"init_abandoned","id":"op_init","binding":{"kind":"ldaps","params":{"dc_fqdn":"dc.lab.example"}},"reset":true}' }
    ) {
        if ($row) { Add-RawRow $row }
        Add-RawRow $bad
        # A row of an unknown shape stops the journal from loading, as every other malformed row does.
        $why = try { $null = Open-WorkerJournal $dir; 'loaded' } catch { $_.Exception.Message }
        $why | Should -BeIn @('journal_invalid', 'protocol_field')
    }
    It 'keeps who closed the record, and only for a record shown back as before' {
        Add-WorkerLdapsInitEvent $j @{ phase = 'init_abandoned'; id = 'op_init'; binding = $b; others = 0; by = 'administrator' }
        (Open-WorkerJournal $dir).LdapsInitLast.by | Should -BeExactly 'administrator'
    }
    It 'refuses "by" on a row that <name>' -ForEach @(
        @{ name = 'left entries of others'; row = ''; bad = '{"phase":"init_abandoned","id":"op_init","binding":{"kind":"ldaps","params":{"dc_fqdn":"dc.lab.example"}},"others":2,"by":"administrator"}' }
        @{ name = 'has no count'; row = ''; bad = '{"phase":"init_abandoned","id":"op_init","binding":{"kind":"ldaps","params":{"dc_fqdn":"dc.lab.example"}},"by":"administrator"}' }
        @{ name = 'names someone else'; row = ''; bad = '{"phase":"init_abandoned","id":"op_init","binding":{"kind":"ldaps","params":{"dc_fqdn":"dc.lab.example"}},"others":0,"by":"server"}' }
        @{ name = 'did not return'; row = '{"phase":"init_recover","id":"op_init","binding":{"kind":"ldaps","params":{"dc_fqdn":"dc.lab.example"}}}'; bad = '{"phase":"init_recovered","id":"op_init","binding":{"kind":"ldaps","params":{"dc_fqdn":"dc.lab.example"}},"place":"changed","by":"administrator"}' }
    ) {
        if ($row) { Add-RawRow $row }
        Add-RawRow $bad
        $why = try { $null = Open-WorkerJournal $dir; 'loaded' } catch { $_.Exception.Message }
        $why | Should -BeIn @('journal_invalid', 'protocol_field')
    }
    It 'reports the detail of an unproven return only as one of its two words' {
        $w = ConvertTo-WorkerFailure 'binding_ldaps_initialize_return_unproven:changed' 'initialize_binding'
        $w.Code | Should -BeExactly 'binding_ldaps_initialize_return_unproven'
        $w.Detail | Should -BeExactly 'changed'
        (ConvertTo-WorkerFailure 'binding_ldaps_initialize_return_unproven:other' 'initialize_binding').Code | Should -BeExactly 'operation_failed'
    }
}
