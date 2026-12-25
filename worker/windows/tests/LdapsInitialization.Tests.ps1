# The first setup of the local LDAPS binding: preflight_binding and initialize_binding.
# Every store, probe and certificate is an in-memory double. Nothing here reads or writes a real
# certificate store, NTDS, a service or the network (the probe classifier runs against loopback
# listeners this test owns).
BeforeAll {
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Clock.ps1"
    . "$base/Wire.ps1"
    . "$base/State.ps1"
    . "$base/Windows.ps1"
    . "$base/Agent.ps1"
    Initialize-WorkerTls

    $script:fqdn = 'dc.lab.example'
    function New-InitLeaf([byte] $Number) {
        $hash = [byte[]]::new(20)
        $hash[0] = $Number
        $leaf = [pscustomobject]@{
            RawData = [byte[]]@($Number); HasPrivateKey = $true; Hash = $hash
            Thumbprint = [BitConverter]::ToString($hash).Replace('-', '')
            NotBefore = [datetime]'2026-01-01T00:00:00Z'; NotAfter = [datetime]'2027-06-01T00:00:00Z'
        }
        $leaf | Add-Member ScriptMethod GetCertHash { return ,$this.Hash }
        $leaf | Add-Member ScriptMethod Dispose {}
        return $leaf
    }
    function New-InitLease([string] $Id, $Operation) {
        $json = ConvertTo-Json -Compress -Depth 8 @{ id = $Id; lease = 'lease_test'; lease_seconds = 120; operation = $Operation }
        return ,(ConvertFrom-WorkerJson ($script:WorkerUtf8.GetBytes($json)))
    }
    function Invoke-InitTest([string] $Id, [string] $Mode, [string] $Fingerprint, [string] $Previous) {
        $lease = New-InitLease $Id @{ kind = 'initialize_binding'; binding = $binding; fingerprint = $Fingerprint; previous = $Previous; initialize = $Mode }
        Assert-WorkerLease $lease
        return New-WorkerLeaseReport $ctx $journal $lease 120
    }
    function Invoke-PreflightTest([string] $Id, [string] $Target = '') {
        $op = @{ kind = 'preflight_binding'; binding = $binding }
        if ($Target) { $op.fingerprint = $Target }
        $lease = New-InitLease $Id $op
        Assert-WorkerLease $lease
        return New-WorkerLeaseReport $ctx $journal $lease 120
    }
    function Read-InitTestBinding {
        $lease = New-InitLease ('op_read_' + [Guid]::NewGuid().ToString('N').Substring(0, 8)) @{ kind = 'read_binding'; binding = $binding }
        Assert-WorkerLease $lease
        return New-WorkerLeaseReport $ctx $journal $lease 120
    }
    function Get-InitRows { if ([IO.File]::Exists($journal.InitPath)) { @([IO.File]::ReadAllLines($journal.InitPath) | ForEach-Object { (ConvertFrom-Json $_).phase }) } }
    function Get-NtdsPrints { @($script:ntds.Certificates | ForEach-Object { Get-WorkerSha256 $_.RawData }) }
}

Describe 'Lease shapes of the first LDAPS setup' {
    BeforeAll { $binding = @{ kind = 'ldaps'; params = @{ dc_fqdn = 'dc.lab.example' } } }
    It 'accepts the two explicit choices and refuses everything else' {
        $a = 'a' * 64; $b = 'b' * 64
        $good = @(
            @{ kind = 'preflight_binding'; binding = $binding },
            @{ kind = 'preflight_binding'; binding = $binding; fingerprint = $a },
            @{ kind = 'initialize_binding'; binding = $binding; fingerprint = $a; previous = $a; initialize = 'adopt_served' },
            @{ kind = 'initialize_binding'; binding = $binding; fingerprint = $a; previous = ''; initialize = 'first_activation' }
        )
        foreach ($op in $good) { { Assert-WorkerLease (New-InitLease 'op_shape' $op) } | Should -Not -Throw }
        $iis = @{ kind = 'iis'; params = @{ site = 'Default'; ip = '*'; port = '443'; hostname = '' } }
        $bad = @(
            @{ kind = 'preflight_binding'; binding = $iis },
            @{ kind = 'preflight_binding'; binding = $binding; previous = '' },
            @{ kind = 'initialize_binding'; binding = $binding; fingerprint = $a; previous = $b; initialize = 'adopt_served' },
            @{ kind = 'initialize_binding'; binding = $binding; fingerprint = $a; previous = $b; initialize = 'first_activation' },
            @{ kind = 'initialize_binding'; binding = $binding; fingerprint = $a; previous = ''; initialize = 'rotate' },
            @{ kind = 'initialize_binding'; binding = $binding; fingerprint = $a; previous = '' },
            @{ kind = 'initialize_binding'; binding = $iis; fingerprint = $a; previous = ''; initialize = 'first_activation' },
            @{ kind = 'bind'; binding = $binding; fingerprint = $a; previous = ''; initialize = 'first_activation' },
            @{ kind = 'import_pfx'; fingerprint = $a; initialize = 'first_activation' }
        )
        foreach ($op in $bad) { { Assert-WorkerLease (New-InitLease 'op_shape' $op) } | Should -Throw }
    }
}

Describe 'The state rule matches workerchan.Assess' {
    # The same cases as TestAssessRule in internal/workerchan/binding_initialization_test.go.
    BeforeAll {
        $script:A = 'a' * 64; $script:B = 'b' * 64
        function L([string] $Fp, [bool] $Managed = $false) { [ordered]@{ fingerprint = $Fp; present = $true; has_key = $true; key_usable = $true; names_dc = $true; valid_now = $true; usage = 'server_auth'; managed = $Managed } }
        function N([string] $Fp) { Get-WorkerLdapsAbsentLeaf $Fp }
        function P($Probe, $Ntds, $Machine, $Served = $null, $Target = $null, $Pending = $null) {
            $p = [ordered]@{ probe = $Probe; ntds = $Ntds; machine = $Machine; consent = $true }
            if ($null -ne $Served) { $p.served = $Served }
            if ($null -ne $Target) { $p.target = $Target }
            if ($null -ne $Pending) { $p.pending = $Pending }
            return $p
        }
        function Served([string] $Fp) { [ordered]@{ outcome = 'certificate'; fingerprint = $Fp } }
        $script:closed = [ordered]@{ outcome = 'closed_without_certificate' }
        $script:unknown = [ordered]@{ outcome = 'unknown' }
        $script:empty = [ordered]@{ state = 'read'; count = 0 }
        function One([string] $Fp) { [ordered]@{ state = 'read'; count = 1; entries = @([ordered]@{ fingerprint = $Fp; has_key = $true }) } }
        $script:none = [ordered]@{ state = 'read'; count = 0 }
        function C { param([object[]] $Leaves) [ordered]@{ state = 'read'; count = $Leaves.Count; candidates = $Leaves } }
    }
    It '<name>' -ForEach @(
        @{ name = 'healthy single baseline'; target = ''; make = { P (Served $A) (One $A) (C @(L $A)) (L $A) }; state = 'rotation'; reason = ''; baseline = 'A' }
        @{ name = 'single entry, other served'; target = ''; make = { P (Served $B) (One $A) $none (N $B) }; state = 'refused'; reason = 'binding_ldaps_selection_uncertain'; baseline = '' }
        @{ name = 'single entry, probe unknown'; target = ''; make = { P $unknown (One $A) $none }; state = 'unknown'; reason = 'binding_ldaps_probe_unavailable'; baseline = '' }
        @{ name = 'single entry, closed'; target = ''; make = { P $closed (One $A) $none }; state = 'refused'; reason = 'binding_ldaps_selection_uncertain'; baseline = '' }
        @{ name = 'two entries'; target = ''; make = { P (Served $A) ([ordered]@{ state = 'read'; count = 2; entries = @(@{ fingerprint = $A }, @{ fingerprint = $B }) }) $none (N $A) }; state = 'refused'; reason = 'binding_ldaps_store_ambiguous'; baseline = '' }
        @{ name = 'store unreadable'; target = ''; make = { P (Served $A) ([ordered]@{ state = 'unavailable'; count = 0 }) $none (N $A) }; state = 'unknown'; reason = 'binding_ldaps_store_unavailable'; baseline = '' }
        @{ name = 'pending'; target = 'A'; make = { P $closed $empty $none $null (L $A $true) ([ordered]@{ mode = 'first_activation'; fingerprint = $A; phase = 'written' }) }; state = 'pending'; reason = 'binding_ldaps_initialize_pending'; baseline = '' }
        @{ name = 'adopt the served leaf'; target = ''; make = { P (Served $A) $empty (C @(L $A)) (L $A) }; state = 'adopt_served'; reason = ''; baseline = 'A' }
        @{ name = 'adopt the served target, absent store'; target = 'A'; make = { P (Served $A) ([ordered]@{ state = 'absent'; count = 0 }) (C @(L $A)) (L $A) (L $A) }; state = 'adopt_served'; reason = ''; baseline = 'A' }
        @{ name = 'served is not the target'; target = 'B'; make = { P (Served $A) ([ordered]@{ state = 'absent'; count = 0 }) (C @(L $A)) (L $A) (N $B) }; state = 'refused'; reason = 'binding_ldaps_served_not_target'; baseline = '' }
        @{ name = 'served leaf not local'; target = ''; make = { P (Served $A) $empty $none (N $A) }; state = 'refused'; reason = 'binding_ldaps_served_not_local'; baseline = '' }
        @{ name = 'served key unusable'; target = ''; make = { $l = L $A; $l.key_usable = $false; P (Served $A) $empty (C @($l)) $l }; state = 'refused'; reason = 'binding_ldaps_served_key_unusable'; baseline = '' }
        @{ name = 'served without explicit usage'; target = ''; make = { $l = L $A; $l.usage = 'any'; P (Served $A) $empty (C @($l)) $l }; state = 'refused'; reason = 'binding_ldaps_served_not_eligible'; baseline = '' }
        @{ name = 'served, machine store unreadable'; target = ''; make = { P (Served $A) $empty ([ordered]@{ state = 'unavailable'; count = 0 }) }; state = 'unknown'; reason = 'binding_ldaps_machine_store_unavailable'; baseline = '' }
        @{ name = 'empty store, probe unknown'; target = 'A'; make = { P $unknown $empty $none $null (N $A) }; state = 'unknown'; reason = 'binding_ldaps_probe_unavailable'; baseline = '' }
        @{ name = 'first activation before import'; target = 'A'; make = { P $closed $empty $none $null (N $A) }; state = 'first_activation'; reason = ''; baseline = '' }
        @{ name = 'first activation after import'; target = 'A'; make = { P $closed $empty (C @(L $A $true)) $null (L $A $true) }; state = 'first_activation'; reason = ''; baseline = '' }
        @{ name = 'nothing served, no target'; target = ''; make = { P $closed $empty $none }; state = 'no_certificate'; reason = ''; baseline = '' }
        @{ name = 'closed, but a candidate'; target = 'A'; make = { P $closed $empty (C @(L $B)) $null (N $A) }; state = 'refused'; reason = 'binding_ldaps_candidates_present'; baseline = '' }
        @{ name = 'closed, candidates beyond the list'; target = 'A'; make = { P $closed $empty ([ordered]@{ state = 'read'; count = 17; candidates = @(L $A $true) }) $null (L $A $true) }; state = 'refused'; reason = 'binding_ldaps_candidates_present'; baseline = '' }
        @{ name = 'closed, machine store unreadable'; target = 'A'; make = { P $closed $empty ([ordered]@{ state = 'unavailable'; count = 0 }) }; state = 'unknown'; reason = 'binding_ldaps_machine_store_unavailable'; baseline = '' }
        @{ name = 'target present, not managed'; target = 'B'; make = { P $closed $empty (C @(L $B)) $null (L $B) }; state = 'refused'; reason = 'binding_initialize_target_unusable'; baseline = '' }
    ) {
        $fp = @{ '' = ''; 'A' = $A; 'B' = $B }
        $got = Get-WorkerLdapsInitializationState (& $make) $fp[$target]
        $got.state | Should -BeExactly $state
        $got.reason | Should -BeExactly $reason
        $got.baseline | Should -BeExactly $fp[$baseline]
    }
}

Describe 'Preflight and first setup of the local LDAPS binding' {
    BeforeEach {
        $directory = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        [void][IO.Directory]::CreateDirectory($directory)
        $script:now = [datetime]'2026-12-14T10:00:00Z'
        Save-WorkerRoleConsent $directory
        Save-WorkerInitializeConsent $directory $now 24
        $meter = @{ Elapsed = 0.0 }
        $script:meter = $meter
        $script:expireAt = ''
        $ctx = New-WorkerContext $directory $null $null @{ Elapsed = { $meter.Elapsed }.GetNewClosure(); Utc = { [datetime]'2026-12-14T10:00:00Z' } }
        $ctx.ReadOnly = $false
        $ctx.FailureReason = $true
        $ctx.BindingInitialization = $true
        $ctx.LdapsSelectServed = $true
        $journal = Open-WorkerJournal $directory
        $binding = @{ kind = 'ldaps'; params = @{ dc_fqdn = 'dc.lab.example' } }
        $script:served = New-InitLeaf 1   # what the controller picked from LocalMachine\My on its own
        $script:target = New-InitLeaf 2   # a leaf VERNIMP imported
        $script:foreign = New-InitLeaf 3
        $script:servedFp = Get-WorkerSha256 $served.RawData
        $script:targetFp = Get-WorkerSha256 $target.RawData
        $script:foreignFp = Get-WorkerSha256 $foreign.RawData
        $script:machine = @($served)
        $script:auto = $served          # what an empty NTDS store makes the controller serve
        $script:active = $served        # what port 636 serves now; $null: closes without a certificate
        $script:probeUnknown = $false
        $script:refuse = $false
        $script:facts = @{}
        $script:ntds = [pscustomobject]@{ Certificates = @() }
        $script:ntds | Add-Member ScriptMethod Add { param($Certificate) $this.Certificates = @($this.Certificates) + @($Certificate) }
        $script:ntds | Add-Member ScriptMethod Remove { param($Certificate) $this.Certificates = @($this.Certificates | Where-Object Thumbprint -CNE $Certificate.Thumbprint) }
        $script:ntds | Add-Member ScriptMethod Dispose {}
        Mock Get-WorkerLoggingRefusal { '' }
        Mock Open-WorkerNtdsStore {
            if ($Write -and $script:expireAt -ceq 'write') { $script:meter.Elapsed = 115.0 }
            return $script:ntds
        }
        Mock Get-Service { [pscustomobject]@{ Status = 'Running' } } -ParameterFilter { $Name -ceq 'NTDS' }
        Mock Get-WorkerLocalFqdn { 'dc.lab.example' }
        # The shape of the real Get-WorkerCertificates: one collection, not a stream of leaves.
        Mock Get-WorkerCertificates { return ,[Collections.Generic.List[object]]@($script:machine) }
        Mock Assert-WorkerLdapsName {}
        Mock Assert-WorkerKeyMatch {}
        Mock Read-WorkerLdapsProbe {
            if ($script:expireAt -ceq 'probe' -and @($script:ntds.Certificates).Count -gt 0) { $script:meter.Elapsed = 115.0 }
            if ($script:probeUnknown) { return [ordered]@{ outcome = 'unknown' } }
            if ($null -eq $script:active) { return [ordered]@{ outcome = 'closed_without_certificate' } }
            return [ordered]@{ outcome = 'certificate'; fingerprint = (Get-WorkerSha256 $script:active.RawData) }
        }
        Mock Read-WorkerLocalLdaps { if ($null -eq $script:active) { throw 'binding_ldaps_probe_unavailable' }; return ,$script:active.GetCertHash() }
        Mock Update-WorkerLdapsSelection {
            if ($Fqdn -cne 'dc.lab.example') { throw 'unexpected DC selector' }
            if ($script:refuse) { throw 'binding_ldaps_refresh_failed' }
            $script:active = if (@($script:ntds.Certificates).Count -eq 1) { $script:ntds.Certificates[0] } else { $script:auto }
        }
        Mock Get-WorkerLdapsLeafFacts {
            $fp = Get-WorkerSha256 $Certificate.RawData
            $f = [ordered]@{ fingerprint = $fp; present = $true; has_key = $true; key_usable = $true; names_dc = $true; valid_now = $true; usage = 'server_auth'
                managed = $Journal.Imported.ContainsKey($fp) }
            if ($script:facts.ContainsKey($fp)) { foreach ($k in $script:facts[$fp].Keys) { $f[$k] = $script:facts[$fp][$k] } }
            return $f
        }
    }

    It 'reads a single completed NTDS selection under worker strict mode without changing the store' {
        $script:machine = @($served, $target)
        $script:ntds.Certificates = @($target)
        $script:active = $target
        $journal.Written[(Get-WorkerBindingKey $binding)] = $targetFp
        $report = & { Set-StrictMode -Version 3; Read-InitTestBinding }
        $report.status | Should -BeExactly 'ok'
        $report.result.fingerprint | Should -BeExactly $targetFp
        Should -Invoke Open-WorkerNtdsStore -Times 0 -Exactly -ParameterFilter { $Write }
        Should -Invoke Update-WorkerLdapsSelection -Times 0 -Exactly
    }

    It 'refuses a second unrelated NTDS entry after a completed selection under worker strict mode' {
        $script:machine = @($served, $target, $foreign)
        $script:ntds.Certificates = @($target, $foreign)
        $script:active = $target
        $journal.Written[(Get-WorkerBindingKey $binding)] = $targetFp
        $report = & { Set-StrictMode -Version 3; Read-InitTestBinding }
        $report.result.reason | Should -BeExactly 'binding_ldaps_store_ambiguous'
        Should -Invoke Open-WorkerNtdsStore -Times 0 -Exactly -ParameterFilter { $Write }
        Should -Invoke Update-WorkerLdapsSelection -Times 0 -Exactly
    }

    Context 'preflight' {
        It 'reports only what it observed and needs the feature on the lease' {
            $ctx.BindingInitialization = $false
            (Invoke-PreflightTest 'op_pre_0').result.reason | Should -BeExactly 'operation_refused'
            $ctx.BindingInitialization = $true
            $report = Invoke-PreflightTest 'op_pre_1' $servedFp
            $report.status | Should -BeExactly 'ok'
            $r = $report.result
            $r.probe.outcome | Should -BeExactly 'certificate'
            $r.probe.fingerprint | Should -BeExactly $servedFp
            $r.ntds.state | Should -BeExactly 'read'
            $r.ntds.count | Should -Be 0
            $r.machine.count | Should -Be 1
            $r.served.present | Should -BeTrue
            $r.target.fingerprint | Should -BeExactly $servedFp
            $r.consent | Should -BeTrue
            $r.Contains('pending') | Should -BeFalse
            (Get-WorkerLdapsInitializationState $r $servedFp).state | Should -BeExactly 'adopt_served'
            Should -Invoke Open-WorkerNtdsStore -Times 0 -Exactly -ParameterFilter { $Write }
            Should -Invoke Update-WorkerLdapsSelection -Times 0 -Exactly
            # The report passes the server's strict decoder shape: no field beyond the documented ones.
            @($r.Keys) | Should -Be @('probe','ntds','machine','served','target','consent','can_select_served')
        }
        It 'includes names only for the certificate on port 636 when this lease requests them' {
            $ctx.LdapsServedNames = $true
            $served | Add-Member NoteProperty FriendlyName 'Directory service'
            $served | Add-Member NoteProperty SubjectName ([Security.Cryptography.X509Certificates.X500DistinguishedName]::new("CN=$fqdn"))
            Mock Get-WorkerSanDnsNames { 'dc.lab.example' }
            $r = (Invoke-PreflightTest 'op_pre_names' $targetFp).result
            $r.served_names.friendly_name | Should -BeExactly 'Directory service'
            $r.served_names.common_name | Should -BeExactly $fqdn
            @($r.served_names.dns_names) | Should -Contain $fqdn
            $r.served.fingerprint | Should -BeExactly $servedFp
            (Get-WorkerLdapsInitializationState $r $targetFp).reason | Should -BeExactly 'binding_ldaps_served_not_target'
            $served.FriendlyName = 'unsafe@example.test'
            $r = (Invoke-PreflightTest 'op_pre_unsafe' $targetFp).result
            $r.served_names.Contains('friendly_name') | Should -BeFalse
            $script:probeUnknown = $true
            (Invoke-PreflightTest 'op_pre_no_probe').result.Contains('served_names') | Should -BeFalse
            Should -Invoke Open-WorkerNtdsStore -Times 0 -Exactly -ParameterFilter { $Write }
        }
        It 'does not take a failed probe or an unreadable store as "no certificate"' {
            $script:probeUnknown = $true
            $r = (Invoke-PreflightTest 'op_pre_2' $targetFp).result
            $r.probe.outcome | Should -BeExactly 'unknown'
            (Get-WorkerLdapsInitializationState $r $targetFp).state | Should -BeExactly 'unknown'
            $script:probeUnknown = $false
            $script:active = $null
            Mock Get-WorkerCertificates { throw 'store' }
            $r = (Invoke-PreflightTest 'op_pre_3' $targetFp).result
            $r.machine.state | Should -BeExactly 'unavailable'
            $r.Contains('target') | Should -BeFalse
            (Get-WorkerLdapsInitializationState $r $targetFp).state | Should -BeExactly 'unknown'
            Mock Open-WorkerNtdsStore { throw 'binding_ldaps_store_unavailable' }
            (Invoke-PreflightTest 'op_pre_4' $targetFp).result.ntds.state | Should -BeExactly 'unavailable'
        }
        It 'refuses a host that is not the named running controller as a settled read' {
            Mock Get-WorkerLocalFqdn { 'other.lab.example' }
            (Invoke-PreflightTest 'op_pre_5').result.reason | Should -BeExactly 'binding_ldaps_dc_unavailable'
        }
    }

    Context 'withdrawing the local consent' {
        It 'fails when a file stays, removes the others all the same, and says it in words' {
            Save-WorkerRoleConsent $directory; Save-WorkerEnrollmentConsent $directory
            Write-WorkerText (Join-Path $directory 'initialize-consent.json') '{}'
            $reader = [IO.File]::Open((Join-Path $directory 'initialize-consent.json'), 'Open', 'Read', 'Read')
            try {
                { Remove-WorkerInitializeConsent $directory } | Should -Throw -ExpectedMessage 'worker_consent_not_withdrawn'
                { Remove-WorkerHostConsent $directory } | Should -Throw -ExpectedMessage 'worker_consent_not_withdrawn'
                @('delivery', 'initialize', 'enrollment' | Where-Object { Test-Path -LiteralPath (Join-Path $directory "$_-consent.json") }) | Should -Be @('initialize')
                # A setup that is complete stays complete. The log names what stayed.
                Close-WorkerInitializeConsent $ctx | Should -BeFalse
                [IO.File]::ReadAllText((Join-Path $directory 'worker.log')) | Should -Match 'worker_consent_not_withdrawn'
                # Also when the log can't be written.
                $log = [IO.File]::Open((Join-Path $directory 'worker.log'), 'Open', 'ReadWrite', 'None')
                try { Close-WorkerInitializeConsent $ctx | Should -BeFalse } finally { $log.Dispose() }
            } finally { $reader.Dispose() }
            Remove-WorkerHostConsent $directory
            Remove-WorkerHostConsent $directory
            Close-WorkerInitializeConsent $ctx | Should -BeTrue
            Get-WorkerEventText 'worker_consent_not_withdrawn' | Should -Match 'may still count'
        }
    }

    Context 'adopt the served certificate' {
        It 'keeps the previous wire format and consent rules when the server does not offer selection' {
            $ctx.LdapsSelectServed = $false
            Remove-WorkerInitializeConsent $directory
            (Invoke-PreflightTest 'op_pre' $servedFp).result.Contains('can_select_served') | Should -BeFalse
            (Invoke-InitTest 'op_adopt' 'adopt_served' $servedFp $servedFp).result.reason | Should -BeExactly 'worker_initialize_consent_required'
            Get-NtdsPrints | Should -BeNullOrEmpty
        }
        It 'selects the current certificate with the LDAPS role without first activation consent' {
            Remove-WorkerInitializeConsent $directory
            $facts = (Invoke-PreflightTest 'op_pre' $servedFp).result
            $facts.consent | Should -BeFalse
            $facts.can_select_served | Should -BeTrue
            (Invoke-InitTest 'op_adopt' 'adopt_served' $servedFp $servedFp).status | Should -BeExactly 'ok'
            Get-NtdsPrints | Should -Be @($servedFp)
        }
        It 'refuses a selection when the LDAPS role was withdrawn after review' {
            Remove-WorkerInitializeConsent $directory
            (Invoke-PreflightTest 'op_pre' $servedFp).result.can_select_served | Should -BeTrue
            [IO.File]::Delete((Join-Path $directory 'delivery-consent.json'))
            (Invoke-PreflightTest 'op_next' $servedFp).result.can_select_served | Should -BeExactly $false
            (Invoke-InitTest 'op_adopt' 'adopt_served' $servedFp $servedFp).result.reason | Should -BeExactly 'worker_role_consent_required'
            Get-NtdsPrints | Should -BeNullOrEmpty
        }
        It 'pins exactly the served leaf, with no PFX, and reports success once it is served from NTDS' {
            $report = Invoke-InitTest 'op_adopt' 'adopt_served' $servedFp $servedFp
            $report.status | Should -BeExactly 'ok'
            Get-NtdsPrints | Should -Be @($servedFp)
            Get-InitRows | Should -Be @('init_intent','init_written','init_done')
            [IO.File]::Exists((Join-Path $directory 'initialize-consent.json')) | Should -BeFalse -Because 'the consent is used up'
            $saved = Open-WorkerJournal $directory
            $saved.LdapsInitialized | Should -BeExactly $servedFp
            $saved.LdapsInit | Should -BeNullOrEmpty
            $saved.Written.ContainsKey('ldaps') | Should -BeFalse -Because 'ordinary rotation reads the host, not this setup'
            [IO.File]::Exists($saved.RolePath) | Should -BeFalse
            Test-WorkerRoleLeafRecorded $saved $servedFp | Should -BeTrue
            # Ordinary rotation sees one entry that is served.
            (Read-InitTestBinding).result.fingerprint | Should -BeExactly $servedFp
        }
        It 'answers a lost response again without writing' {
            (Invoke-InitTest 'op_adopt' 'adopt_served' $servedFp $servedFp).status | Should -BeExactly 'ok'
            $journal = Open-WorkerJournal $directory
            (Invoke-InitTest 'op_adopt_again' 'adopt_served' $servedFp $servedFp).status | Should -BeExactly 'ok'
            Should -Invoke Open-WorkerNtdsStore -Times 1 -Exactly -ParameterFilter { $Write }
            # A new setup is refused: the store is no longer empty.
            Save-WorkerInitializeConsent $directory $now 24
            (Invoke-InitTest 'op_first_now' 'first_activation' $targetFp '').result.reason | Should -BeExactly 'binding_initialize_prestate_changed'
        }
        It 'refuses when what is served changed since the preflight' {
            $script:machine = @($served, $foreign)
            $script:active = $foreign
            (Invoke-InitTest 'op_adopt' 'adopt_served' $servedFp $servedFp).result.reason | Should -BeExactly 'binding_initialize_prestate_changed'
            Should -Invoke Open-WorkerNtdsStore -Times 0 -Exactly -ParameterFilter { $Write }
            Get-InitRows | Should -BeNullOrEmpty
        }
        It 'refuses when the served key does not sign' {
            $script:facts[$servedFp] = @{ key_usable = $false }
            (Invoke-InitTest 'op_adopt' 'adopt_served' $servedFp $servedFp).result.reason | Should -BeExactly 'binding_initialize_prestate_changed'
            Should -Invoke Open-WorkerNtdsStore -Times 0 -Exactly -ParameterFilter { $Write }
        }
        It 'removes its own entry again when the key of the pinned copy does not sign' {
            Mock Assert-WorkerKeyMatch { throw 'no key' } -ParameterFilter { @($script:ntds.Certificates).Count -gt 0 }
            (Invoke-InitTest 'op_adopt' 'adopt_served' $servedFp $servedFp).result.reason | Should -BeExactly 'binding_ldaps_initialize_reverted'
            Get-NtdsPrints | Should -BeNullOrEmpty
            Get-InitRows | Should -Be @('init_intent','init_recover','init_recovered')
            (Open-WorkerJournal $directory).LdapsInit | Should -BeNullOrEmpty
            $active.Thumbprint | Should -BeExactly $served.Thumbprint -Because 'the controller still selects on its own'
        }
    }

    Context 'first activation' {
        BeforeEach {
            $script:machine = @($target)
            $script:auto = $null
            $script:active = $null
            $journal.Imported[$targetFp] = @{ Key = 'test-key' }
        }
        It 'pins the managed target where nothing was served' {
            (Invoke-InitTest 'op_first' 'first_activation' $targetFp '').status | Should -BeExactly 'ok'
            Get-NtdsPrints | Should -Be @($targetFp)
            Get-InitRows | Should -Be @('init_intent','init_written','init_done')
            Should -Invoke Update-WorkerLdapsSelection -Times 1 -Exactly
        }
        It 'removes only its own entry and reports an unknown return when the refresh fails' {
            $script:refuse = $true
            $ctx.FailureDetail = $true
            $failure = (Invoke-InitTest 'op_first' 'first_activation' $targetFp '').result
            $failure.reason | Should -BeExactly 'binding_ldaps_initialize_return_unproven'
            $failure.detail | Should -BeExactly 'unknown'
            Get-NtdsPrints | Should -BeNullOrEmpty
            Get-InitRows | Should -Be @('init_intent','init_written','init_recover','init_recovered')
            (Open-WorkerJournal $directory).LdapsInit | Should -BeNullOrEmpty
            [IO.File]::Exists((Join-Path $directory 'initialize-consent.json')) | Should -BeTrue -Because 'only a completed setup uses the consent up'
        }
        It 'never treats an unknown probe as nothing served' {
            $script:probeUnknown = $true
            (Invoke-InitTest 'op_first' 'first_activation' $targetFp '').result.reason | Should -BeExactly 'binding_initialize_prestate_changed'
            Should -Invoke Open-WorkerNtdsStore -Times 0 -Exactly -ParameterFilter { $Write }
        }
        It 'refuses while another certificate could be selected on its own' {
            $script:machine = @($target, $foreign)
            (Invoke-InitTest 'op_first' 'first_activation' $targetFp '').result.reason | Should -BeExactly 'binding_initialize_prestate_changed'
            Should -Invoke Open-WorkerNtdsStore -Times 0 -Exactly -ParameterFilter { $Write }
        }
        It 'refuses a target this agent did not import, or one that is not there' {
            $journal.Imported.Remove($targetFp)
            (Invoke-InitTest 'op_first' 'first_activation' $targetFp '').result.reason | Should -BeExactly 'binding_initialize_target_unusable'
            $journal.Imported[$targetFp] = @{ Key = 'test-key' }
            $script:machine = @()
            (Invoke-InitTest 'op_first_2' 'first_activation' $targetFp '').result.reason | Should -BeExactly 'binding_initialize_target_unusable'
            Should -Invoke Open-WorkerNtdsStore -Times 0 -Exactly -ParameterFilter { $Write }
        }
        It 'refuses a target whose usage is not explicit server authentication' {
            $script:facts[$targetFp] = @{ usage = 'any' }
            (Invoke-InitTest 'op_first' 'first_activation' $targetFp '').result.reason | Should -BeExactly 'binding_initialize_target_unusable'
        }
        It 'does not add over an entry that appeared when the store opened for writing, and keeps it' {
            Mock Open-WorkerNtdsStore { $script:ntds.Certificates = @($script:foreign); return $script:ntds } -ParameterFilter { $Write }
            (Invoke-InitTest 'op_first' 'first_activation' $targetFp '').result.reason | Should -BeExactly 'binding_initialize_prestate_changed'
            Get-NtdsPrints | Should -Be @($foreignFp)
            Get-InitRows | Should -Be @('init_intent','init_abandoned')
        }
        It 'removes only its own entry when the copy in NTDS has no key, never the foreign one' {
            $copy = New-InitLeaf 2
            $copy.HasPrivateKey = $false
            $script:ntds | Add-Member NoteProperty Copy $copy
            $script:ntds | Add-Member -Force ScriptMethod Add { param($Certificate) $this.Certificates = @($this.Certificates) + @($this.Copy) }
            (Invoke-InitTest 'op_first' 'first_activation' $targetFp '').result.reason | Should -BeExactly 'binding_ldaps_initialize_reverted'
            Get-NtdsPrints | Should -BeNullOrEmpty
            Get-InitRows | Should -Be @('init_intent','init_recover','init_recovered')
        }
        It 'keeps the intent open and says so when its entry cannot be shown removed' {
            $script:refuse = $true
            $script:ntds | Add-Member -Force ScriptMethod Remove { param($Certificate) throw 'access denied' }
            (Invoke-InitTest 'op_first' 'first_activation' $targetFp '').result.reason | Should -BeExactly 'binding_ldaps_initialize_recovery_unproven'
            $saved = Open-WorkerJournal $directory
            $saved.LdapsInit.Phase | Should -BeExactly 'recovering'
            # The next same request finishes the recovery, and only that.
            $script:ntds | Add-Member -Force ScriptMethod Remove { param($Certificate) $this.Certificates = @($this.Certificates | Where-Object Thumbprint -CNE $Certificate.Thumbprint) }
            $journal = $saved
            $failure = (Invoke-InitTest 'op_first_again' 'first_activation' $targetFp '').result
            $failure.reason | Should -BeExactly 'binding_ldaps_initialize_return_unproven'
            $failure.Contains('detail') | Should -BeFalse -Because 'this lease did not offer failure details'
            (Open-WorkerJournal $directory).LdapsInitLast.place | Should -BeExactly 'unknown'
            Get-NtdsPrints | Should -BeNullOrEmpty
            (Open-WorkerJournal $directory).LdapsInit | Should -BeNullOrEmpty
        }
        It 'resumes after a lease ended between intent and write' {
            $script:expireAt = 'write'
            (Invoke-InitTest 'op_first' 'first_activation' $targetFp '').result.reason | Should -BeExactly 'lease_expired'
            $script:expireAt = ''; $meter.Elapsed = 0.0
            Get-NtdsPrints | Should -BeNullOrEmpty
            $journal = Open-WorkerJournal $directory
            $journal.Imported[$targetFp] = @{ Key = 'test-key' }
            $journal.LdapsInit.Phase | Should -BeExactly 'intent'
            # Pending: other LDAPS work and reads wait for it; a preflight says so.
            (Read-InitTestBinding).result.reason | Should -BeExactly 'binding_ldaps_initialize_pending'
            (Invoke-PreflightTest 'op_pre' $targetFp).result.pending.phase | Should -BeExactly 'intent'
            $bind = New-InitLease 'op_bind' @{ kind = 'bind'; binding = $binding; previous = ''; fingerprint = $targetFp }
            (New-WorkerLeaseReport $ctx $journal $bind 120).result.reason | Should -BeExactly 'binding_ldaps_initialize_pending'
            (Invoke-InitTest 'op_other' 'adopt_served' $servedFp $servedFp).result.reason | Should -BeExactly 'binding_ldaps_initialize_pending'
            (Invoke-InitTest 'op_first_again' 'first_activation' $targetFp '').status | Should -BeExactly 'ok'
            Get-InitRows | Should -Be @('init_intent','init_abandoned','init_intent','init_written','init_done')
            Get-NtdsPrints | Should -Be @($targetFp)
        }
        It 'resumes a refresh that was pending after a crash, without a second write' {
            $script:expireAt = 'probe'
            (Invoke-InitTest 'op_first' 'first_activation' $targetFp '').result.reason | Should -BeExactly 'lease_expired'
            $script:expireAt = ''; $meter.Elapsed = 0.0
            Get-NtdsPrints | Should -Be @($targetFp)
            Should -Invoke Update-WorkerLdapsSelection -Times 0 -Exactly
            $journal = Open-WorkerJournal $directory
            $journal.LdapsInit.Phase | Should -BeExactly 'written'
            # Consent was for the setup; finishing it does not need it again.
            Remove-WorkerInitializeConsent $directory
            (Invoke-InitTest 'op_first_again' 'first_activation' $targetFp '').status | Should -BeExactly 'ok'
            Should -Invoke Open-WorkerNtdsStore -Times 1 -Exactly -ParameterFilter { $Write }
            Get-InitRows | Should -Be @('init_intent','init_written','init_done')
        }
        It 'leaves an entry it cannot tell apart from a foreign one to a person' {
            $script:expireAt = 'probe'
            (Invoke-InitTest 'op_first' 'first_activation' $targetFp '').result.reason | Should -BeExactly 'lease_expired'
            $script:expireAt = ''; $meter.Elapsed = 0.0
            $script:ntds.Certificates = @($script:ntds.Certificates) + @($foreign)
            $journal = Open-WorkerJournal $directory
            (Invoke-InitTest 'op_first_again' 'first_activation' $targetFp '').result.reason | Should -BeExactly 'binding_ldaps_intent_unsettled'
            Get-NtdsPrints | Should -Be @($targetFp, $foreignFp)
            (Open-WorkerJournal $directory).LdapsInit.Phase | Should -BeExactly 'written'
        }
    }

    Context 'local gates' {
        BeforeEach {
            $script:machine = @($target); $script:auto = $null; $script:active = $null
            $journal.Imported[$targetFp] = @{ Key = 'test-key' }
        }
        It 'needs <name>' -ForEach @(
            @{ name = 'the feature on the lease'; set = { $ctx.BindingInitialization = $false }; reason = 'operation_refused' }
            @{ name = 'delivery mode'; set = { $ctx.ReadOnly = $true }; reason = 'worker_read_only' }
            @{ name = 'no PowerShell logging of secrets'; set = { Mock Get-WorkerLoggingRefusal { 'powershell_logging_active' } }; reason = 'powershell_logging_active' }
            @{ name = 'delivery consent for LDAPS'; set = { [IO.File]::Delete((Join-Path $directory 'delivery-consent.json')) }; reason = 'worker_role_consent_required' }
            @{ name = 'its own consent'; set = { Remove-WorkerInitializeConsent $directory }; reason = 'worker_initialize_consent_required' }
            @{ name = 'a current consent'; set = { Save-WorkerInitializeConsent $directory ([datetime]'2026-12-13T09:00:00Z') 24 }; reason = 'worker_initialize_consent_required' }
            @{ name = 'no unsettled LDAPS rotation'; set = {
                Add-WorkerJournal $journal @{ phase = 'intent'; id = 'op_rot' }; [void]$journal.Seen.Add('op_rot')
                Add-WorkerRoleEvent $journal @{ phase = 'bind_intent'; id = 'op_rot'; binding = $binding; previous = $servedFp; written = $targetFp; scope = '' } }; reason = 'binding_ldaps_intent_unsettled' }
        ) {
            & $set
            (Invoke-InitTest 'op_gate' 'first_activation' $targetFp '').result.reason | Should -BeExactly $reason
            Should -Invoke Open-WorkerNtdsStore -Times 0 -Exactly -ParameterFilter { $Write }
            Get-InitRows | Should -BeNullOrEmpty
        }
        It 'does not accept a consent dated too far ahead' {
            $json = ConvertTo-Json -Compress ([ordered]@{ version = $script:WorkerV1.Agent; kinds = @('ldaps'); until = ConvertTo-WorkerUtc ([datetime]'2027-12-14T10:00:00Z') })
            Write-WorkerText (Join-Path $directory 'initialize-consent.json') $json
            Test-WorkerInitializeConsent $directory $now | Should -BeFalse
            Test-WorkerInitializeConsent $directory ([datetime]'2027-12-13T10:00:00Z') | Should -BeTrue
        }
        It 'never lets an ordinary bind or import write a first setup' {
            $bind = New-InitLease 'op_bind' @{ kind = 'bind'; binding = $binding; previous = ''; fingerprint = $targetFp }
            (New-WorkerLeaseReport $ctx $journal $bind 120).status | Should -BeExactly 'failed'
            Get-NtdsPrints | Should -BeNullOrEmpty
            Should -Invoke Open-WorkerNtdsStore -Times 0 -Exactly -ParameterFilter { $Write }
        }
    }

    Context 'journal' {
        It 'refuses rows out of order' {
            Add-WorkerJournal $journal @{ phase = 'intent'; id = 'op_x' }; [void]$journal.Seen.Add('op_x')
            { Set-WorkerLdapsInitEvent $journal @{ phase = 'init_done'; id = 'op_x'; binding = $binding; observed = 'a' * 64 } } | Should -Throw
            { Set-WorkerLdapsInitEvent $journal @{ phase = 'init_intent'; id = 'op_unknown'; binding = $binding; mode = 'first_activation'; written = 'a' * 64; baseline = '' } } | Should -Throw
            { Set-WorkerLdapsInitEvent $journal @{ phase = 'init_intent'; id = 'op_x'; binding = $binding; mode = 'adopt_served'; written = 'a' * 64; baseline = 'b' * 64 } } | Should -Throw
            Set-WorkerLdapsInitEvent $journal @{ phase = 'init_intent'; id = 'op_x'; binding = $binding; mode = 'first_activation'; written = 'a' * 64; baseline = '' }
            { Set-WorkerLdapsInitEvent $journal @{ phase = 'init_done'; id = 'op_x'; binding = $binding; observed = 'a' * 64 } } | Should -Throw
            { Set-WorkerLdapsInitEvent $journal @{ phase = 'init_recovered'; id = 'op_x'; binding = $binding } } | Should -Throw
            { Set-WorkerLdapsInitEvent $journal @{ phase = 'init_intent'; id = 'op_x'; binding = $binding; mode = 'first_activation'; written = 'a' * 64; baseline = '' } } | Should -Throw
        }
        It 'fails closed on a damaged first-setup journal' {
            Add-WorkerJournal $journal @{ phase = 'intent'; id = 'op_y' }
            [IO.File]::WriteAllText($journal.InitPath, '{"phase":"init_written","id":"op_y","binding":{"kind":"ldaps","params":{"dc_fqdn":"dc.lab.example"}}}' + "`n")
            { Open-WorkerJournal $directory } | Should -Throw
        }
    }
}

Describe 'Usage of a leaf for LDAPS' {
    It 'calls <name> <usage>' -ForEach @(
        @{ name = 'a leaf without EKU'; eku = ''; ca = $false; usage = 'any' }
        @{ name = 'a server-authentication leaf'; eku = '1.3.6.1.5.5.7.3.1'; ca = $false; usage = 'server_auth' }
        @{ name = 'a client-authentication leaf'; eku = '1.3.6.1.5.5.7.3.2'; ca = $false; usage = 'other' }
        @{ name = 'a CA'; eku = '1.3.6.1.5.5.7.3.1'; ca = $true; usage = 'other' }
    ) {
        # An ephemeral in-memory key; nothing is stored.
        $rsa = [Security.Cryptography.RSA]::Create(2048)
        try {
            $csr = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=dc.lab.example', $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $null = $csr.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($ca, $false, 0, $true))
            if ($eku) {
                $oids = [Security.Cryptography.OidCollection]::new()
                [void]$oids.Add([Security.Cryptography.Oid]::new($eku))
                $null = $csr.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids, $false))
            }
            $leaf = $csr.CreateSelfSigned([DateTimeOffset]::new(2026, 1, 1, 0, 0, 0, [TimeSpan]::Zero), [DateTimeOffset]::new(2027, 1, 1, 0, 0, 0, [TimeSpan]::Zero))
            try { Get-WorkerLdapsLeafUsage $leaf | Should -BeExactly $usage } finally { $leaf.Dispose() }
        } finally { $rsa.Dispose() }
    }
}

Describe 'Probe classifier' {
    BeforeAll {
        if (!('VernimpTest.LoopbackPeer' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using System.Reflection;
namespace VernimpTest {
    public sealed class LoopbackPeer : IDisposable {
        private readonly TcpListener listener;
        private readonly Thread thread;
        public int Port { get { return ((IPEndPoint)listener.LocalEndpoint).Port; } }
        // mode: "close" closes after reading the client hello; "reset" resets; "answer" sends bytes then closes; "silent" holds the connection.
        public LoopbackPeer(string mode) : this(mode, 1) { }
        private LoopbackPeer(string mode, int count) {
            listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            thread = new Thread(() => {
                try {
                    for (int i = 0; i < count; i++) {
                        using (TcpClient c = listener.AcceptTcpClient()) {
                            var s = c.GetStream();
                            var buffer = new byte[4096];
                            if (s.Read(buffer, 0, buffer.Length) == 0) continue;
                            if (mode == "answer") { s.Write(new byte[] { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28 }, 0, 7); }
                            if (mode == "reset") { c.LingerState = new LingerOption(true, 0); }
                            if (mode == "silent") {
                                // Withhold the response and verify the timed-out client closes its socket.
                                c.ReceiveTimeout = 10000;
                                try { while (s.Read(buffer, 0, buffer.Length) != 0) { } }
                                catch (System.IO.IOException e) {
                                    var se = e.InnerException as SocketException;
                                    if (se == null || (se.SocketErrorCode != SocketError.ConnectionReset && se.SocketErrorCode != SocketError.ConnectionAborted)) throw;
                                }
                                clientClosed = true;
                            }
                        }
                    }
                } catch { }
            });
            thread.IsBackground = true;
            thread.Start();
        }
        private bool clientClosed;
        public bool SawClientClose() { return thread.Join(3000) && clientClosed; }

        public static int[] ProbeBurst(MethodInfo probe) {
            const int lanes = 4, rounds = 4;
            var results = new int[lanes * rounds];
            using (var peer = new LoopbackPeer("reset", results.Length))
            using (var gate = new Barrier(lanes)) {
                var tasks = new Task[lanes];
                for (int i = 0; i < lanes; i++) {
                    int lane = i;
                    tasks[i] = Task.Factory.StartNew(() => {
                        gate.SignalAndWait();
                        for (int j = 0; j < rounds; j++) {
                            object[] args = { "dc.lab.example", peer.Port, null };
                            results[lane * rounds + j] = (int)probe.Invoke(null, args);
                        }
                    }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
                }
                Task.WaitAll(tasks);
            }
            return results;
        }
        public void Dispose() { try { listener.Stop(); } catch { } }
    }
}
'@
        }
        $script:probe = [Vernimp.Windows.DirectoryCertificate].GetMethod('Probe', [Reflection.BindingFlags]'NonPublic,Static')
        function Invoke-Probe([int] $Port) {
            $arguments = [object[]]@('dc.lab.example', $Port, $null)
            $outcome = $script:probe.Invoke($null, $arguments)
            return @{ Outcome = $outcome; Raw = $arguments[2] }
        }
    }
    It 'calls a peer that closes after the hello, without a byte, closed without certificate' {
        $peer = [VernimpTest.LoopbackPeer]::new('close')
        try { $r = Invoke-Probe $peer.Port } finally { $peer.Dispose() }
        $r.Outcome | Should -Be ([Vernimp.Windows.DirectoryCertificate]::ProbeClosedWithoutCertificate)
        $r.Raw | Should -BeNullOrEmpty
    }
    It 'calls a reset after the hello closed without certificate' {
        $peer = [VernimpTest.LoopbackPeer]::new('reset')
        try { $r = Invoke-Probe $peer.Port } finally { $peer.Dispose() }
        $r.Outcome | Should -Be ([Vernimp.Windows.DirectoryCertificate]::ProbeClosedWithoutCertificate)
    }
    It 'classifies concurrent and back-to-back resets without interfering with other probes' {
        $outcomes = [VernimpTest.LoopbackPeer]::ProbeBurst($script:probe)
        $outcomes.Count | Should -Be 16
        foreach ($outcome in $outcomes) {
            $outcome | Should -Be ([Vernimp.Windows.DirectoryCertificate]::ProbeClosedWithoutCertificate)
        }
    }
    It 'preserves the result of every probe when successful connects share a completion' {
        # Loopback does not promise synchronous completion. Put the unchanged probe
        # body in the fixture namespace so only TcpClient's connect timing differs.
        if (!('VernimpTest.CompletedConnect.DirectoryCertificate' -as [type])) {
            $source = [IO.File]::ReadAllText((Join-Path $base 'WindowsTargets.cs'))
            $client = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'fixtures/CompletedConnect.cs'))
            Add-Type -TypeDefinition ($source.Replace('namespace Vernimp.Windows {', 'namespace VernimpTest.CompletedConnect {') + "`n" + $client)
        }
        $probe = [VernimpTest.CompletedConnect.DirectoryCertificate].GetMethod('Probe', [Reflection.BindingFlags]'NonPublic,Static')
        $outcomes = [VernimpTest.LoopbackPeer]::ProbeBurst($probe)
        $outcomes.Count | Should -Be 16
        foreach ($outcome in $outcomes) {
            $outcome | Should -Be ([Vernimp.Windows.DirectoryCertificate]::ProbeClosedWithoutCertificate)
        }
    }
    It 'calls a peer that answered anything unknown' {
        $peer = [VernimpTest.LoopbackPeer]::new('answer')
        try { $r = Invoke-Probe $peer.Port } finally { $peer.Dispose() }
        $r.Outcome | Should -Be ([Vernimp.Windows.DirectoryCertificate]::ProbeUnknown)
    }
    It 'calls a refused connection unknown' {
        $peer = [VernimpTest.LoopbackPeer]::new('close'); $port = $peer.Port; $peer.Dispose()
        (Invoke-Probe $port).Outcome | Should -Be ([Vernimp.Windows.DirectoryCertificate]::ProbeUnknown)
    }
    It 'calls a timeout unknown' {
        $peer = [VernimpTest.LoopbackPeer]::new('silent')
        try {
            (Invoke-Probe $peer.Port).Outcome | Should -Be ([Vernimp.Windows.DirectoryCertificate]::ProbeUnknown)
            $peer.SawClientClose() | Should -BeTrue
        } finally { $peer.Dispose() }
    }
    It 'turns a failure to probe into unknown' {
        (Read-WorkerLdapsProbe '').outcome | Should -BeExactly 'unknown' -Because 'an empty name is refused before any connection is made'
    }
}
