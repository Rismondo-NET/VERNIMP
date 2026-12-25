#Requires -Version 5.1
# Capacity of an explicit inspection's inventory: the largest report the worker can build
# must stay within the report limit (131072 UTF-8 bytes, Wire.ps1 and the server's
# workerchan.MaxReport) and the result row it journals must stay readable by
# Open-WorkerJournal (131072 characters per line), with and without certificate details
# and discovery. Synthetic leaves are generated in memory; every provider read is mocked;
# no store, registry, network or real worker process is touched.

BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Clock.ps1"
    . "$base/Wire.ps1"
    . "$base/Windows.ps1"
    . "$base/Agent.ps1"
    . "$base/State.ps1"
    Initialize-WorkerTls
    . "$PSScriptRoot/fixtures/InventoryCapacity.ps1"
    $script:FixedUtc = [datetime]::new(2026, 12, 14, 0, 0, 0, [DateTimeKind]::Utc)
    $script:Sets = @{ short = (New-CapacityCertificateSet short); budget = (New-CapacityCertificateSet budget); localized = (New-CapacityCertificateSet localized) }
    $script:Fixture = $null
    $script:Case = 0

    function Invoke-CapacityCase([string] $Details, [string] $Discovery) {
        $set = if ($Details -ceq 'none') { $script:Sets.short } else { $script:Sets[$Details] }
        $script:Fixture = @{ Certificates = $set; Discovery = $null }
        $clock = @{ Elapsed = { 0.0 }; Utc = { $script:FixedUtc }; Wait = { throw 'capacity_unexpected_wait' } }
        $directory = Join-Path $TestDrive ('case-' + (++$script:Case))
        [void][IO.Directory]::CreateDirectory($directory)
        $context = New-WorkerContext $directory $null $null $clock
        if ($Details -cne 'none') { $context.CertificateDetails = $true }
        if ($Discovery -cne 'none') {
            $script:Fixture.Discovery = New-CapacityDiscovery $Discovery $set
            $context.BindingDiscovery = $true
            $context.ExtendedDiscovery = $script:Fixture.Discovery.Extended
            if ($null -ne $script:Fixture.Discovery.Tomcat) {
                # The collector's snapshot, written as the Java tool writes it, one hour before the lease.
                $file = Join-Path $directory 'tomcat-inventory.json'
                [IO.File]::WriteAllText($file, (ConvertTo-Json -InputObject $script:Fixture.Discovery.Tomcat -Depth 4 -Compress))
                [IO.File]::SetLastWriteTimeUtc($file, $script:FixedUtc.AddHours(-1))
            }
        }
        $m = Measure-CapacityLease $context $directory ('op_' + ('x' * 77))
        return $m
    }
}

Describe 'Inventory capacity of an explicit inspection' {
    BeforeAll {
        # The operation disposes what it reads; hand it copies of the same leaves.
        Mock Get-WorkerCertificates { , @(foreach ($c in $script:Fixture.Certificates) { [Security.Cryptography.X509Certificates.X509Certificate2]::new($c) }) }
        Mock Send-WorkerReport { $script:CapturedBody = $Body; $true }
        Mock Get-WorkerGatewayState { @{ Present = $true; Configured = $true; Hash = $script:Fixture.Discovery.GatewayHash } }
        Mock Get-WorkerGatewayPorts { @{ Http = 443; Rpc = 443 } }
        Mock Get-WorkerTerminalSetting { @{ SSLCertificateSHA1HashType = 3; SSLCertificateSHA1Hash = $script:Fixture.Discovery.RdpThumbprint } }
        Mock Get-WorkerLocalHttpsListeners { $script:Fixture.Discovery.WinRM }
        Mock Get-WorkerSstpConfiguredFingerprint { $script:Fixture.Discovery.SstpFingerprint }
        Mock Get-Service { throw 'not installed' }
        Mock Get-Service { [pscustomobject]@{ Status = 'Running' } } -ParameterFilter { $Name -eq 'NTDS' -or $Name -eq 'MSExchangeServiceHost' }
        Mock Get-WorkerLocalFqdn { $script:Fixture.Discovery.Fqdn }
        Mock Get-WorkerDirectoryLeaf { $script:Fixture.Discovery.DirectoryLeaf }
        Mock Open-WorkerNtdsStore {
            $d = $script:Fixture.Discovery
            $store = [pscustomobject]@{ Certificates = @(foreach ($c in @($d.Ntds | Select-Object -First $d.NtdsCount)) { [Security.Cryptography.X509Certificates.X509Certificate2]::new($c) }) }
            $store | Add-Member ScriptMethod Dispose {}
            $store
        }
        Mock Open-WorkerIis {
            $manager = [pscustomobject]@{ Sites = $script:Fixture.Discovery.Sites }
            $manager | Add-Member ScriptMethod Dispose {}
            $manager
        }
        Mock Get-WorkerHttpSysPortEntries { $script:Fixture.Discovery.HttpSys }
        Mock Get-WorkerAdfsSslBindings { throw 'not installed' }
        Mock Get-WorkerAdfsIdentities { throw 'not installed' }
        Mock Assert-WorkerAcl {}
        Mock Set-WorkerBindingHash { throw 'must never write' }
    }
    AfterAll { foreach ($set in $script:Sets.Values) { foreach ($c in $set) { $c.Dispose() } } }

    It 'fills the discovery cap with valid long places in the <Discovery> profile' -ForEach @(
        @{ Discovery = 'cap'; Place = 320; Shared = 2 }, @{ Discovery = 'realistic'; Place = 276; Shared = 2 }, @{ Discovery = 'extended'; Place = 320; Shared = 2 }
        @{ Discovery = 'exchange'; Place = 320; Shared = 75 }, @{ Discovery = 'exchange-realistic'; Place = 280; Shared = 75 }
    ) {
        $m = Invoke-CapacityCase 'none' $Discovery
        $m.Uses | Should -Be 160 -Because 'the fixture must reach the discovery cap, or the case proves nothing'
        $m.MaxPlace | Should -Be $Place
        $m.Shared | Should -Be $Shared
        $m.Coverage.iis | Should -BeExactly 'read'
        $m.Coverage.http_sys | Should -BeExactly 'read'
        if ($Discovery -like 'exchange*') {
            $m.Coverage.exchange | Should -BeExactly 'partial'
            $m.Coverage.tomcat | Should -BeExactly 'truncated'
        }
    }

    It 'fills the 32768-byte details budget with all 256 leaves in the budget set' {
        $m = Invoke-CapacityCase 'budget' 'none'
        $m.WithDetails | Should -Be 256
        $m.DetailBytes | Should -Be 32768
    }

    It 'gives every leaf the largest permitted details in the localized set' {
        $d = Get-WorkerCertificateDetails $script:Sets.localized[0]
        $d.name.Length | Should -Be 64
        $d.issuer.Length | Should -Be 64
        @($d.dns_names).Count | Should -Be 4
        foreach ($n in $d.dns_names) { $n.Length | Should -Be 253 }
        $d.more_dns_names | Should -BeTrue
        $script:WorkerUtf8.GetByteCount($d.name) | Should -BeGreaterThan 64 -Because 'the localized names must hold multi-byte letters'
    }

    It 'fails the lease with inventory_limit instead of journaling a result it could not read back' {
        $script:Fixture = @{ Certificates = $script:Sets.short; Discovery = $null }
        # Not a valid discovery report: only its size matters, to reach the last guard before the journal.
        Mock Read-WorkerBindingDiscovery { @{ coverage = @{ personal_store = 'read' }; uses = @(foreach ($i in 1..160) { @{ provider = 'iis'; place = ('p' * 1000); fingerprint = ('a' * 64) } }) } }
        Mock Write-WorkerLog {}
        $clock = @{ Elapsed = { 0.0 }; Utc = { $script:FixedUtc }; Wait = { throw 'capacity_unexpected_wait' } }
        $directory = Join-Path $TestDrive ('case-' + (++$script:Case))
        [void][IO.Directory]::CreateDirectory($directory)
        $context = New-WorkerContext $directory $null $null $clock
        $context.BindingDiscovery = $true
        $context.FailureReason = $true
        $m = Measure-CapacityLease $context $directory ('op_' + ('y' * 77))
        ('{0} {1} gate={2} reopen={3}' -f $m.Status, $m.Reason, $m.SizeGate, $m.Reopen) | Should -BeExactly 'failed inventory_limit gate=passed reopen=ok' -Because ('journal row {0} characters' -f $m.JournalLineChars)
        Should -Invoke Write-WorkerLog -Times 1 -Exactly -ParameterFilter { $Code -ceq 'inventory_limit' }
    }
    It 'keeps <Details> details with <Discovery> discovery within the report and journal limits' -ForEach @(
        @{ Details = 'none'; Discovery = 'none' }
        @{ Details = 'short'; Discovery = 'none' }
        @{ Details = 'localized'; Discovery = 'none' }
        @{ Details = 'none'; Discovery = 'realistic' }
        @{ Details = 'none'; Discovery = 'cap' }
        @{ Details = 'none'; Discovery = 'extended' }
        @{ Details = 'short'; Discovery = 'realistic' }
        @{ Details = 'short'; Discovery = 'cap' }
        @{ Details = 'short'; Discovery = 'extended' }
        @{ Details = 'localized'; Discovery = 'realistic' }
        @{ Details = 'localized'; Discovery = 'cap' }
        @{ Details = 'localized'; Discovery = 'extended' }
        @{ Details = 'budget'; Discovery = 'cap' }
        @{ Details = 'budget'; Discovery = 'extended' }
        @{ Details = 'none'; Discovery = 'exchange' }
        @{ Details = 'short'; Discovery = 'exchange-realistic' }
        @{ Details = 'short'; Discovery = 'exchange' }
        @{ Details = 'budget'; Discovery = 'exchange-realistic' }
        @{ Details = 'budget'; Discovery = 'exchange' }
        @{ Details = 'localized'; Discovery = 'exchange-realistic' }
        @{ Details = 'localized'; Discovery = 'exchange' }
        @{ Details = 'budget'; Discovery = 'exchange-boundary' }
    ) {
        $m = Invoke-CapacityCase $Details $Discovery
        # Required content is never shed: every leaf with its fingerprint and expiry.
        $m.Status | Should -BeExactly 'ok'
        $m.Certificates | Should -Be 256
        if ($Discovery -cne 'none') {
            foreach ($k in @('personal_store','iis','http_sys','rdgw','rdp_listener','winrm_https','ldaps','sstp','rds_role')) {
                $m.Coverage.PSObject.Properties[$k] | Should -Not -BeNullOrEmpty -Because "the server requires coverage for $k"
            }
            $m.Uses | Should -BeLessOrEqual 160
        }
        # The server's own bound for all details of one report.
        $m.DetailBytes | Should -BeLessOrEqual 49152
        # Shippable: the worker's own size gate accepts the body, and so would the server; and the
        # journal written for this lease opens again after a restart.
        ('gate={0} reopen={1}' -f $m.SizeGate, $m.Reopen) | Should -BeExactly 'gate=passed reopen=ok' -Because ('report {0} bytes, journal row {1} characters' -f $m.ReportBytes, $m.JournalLineChars)
        $m.ReportBytes | Should -BeLessOrEqual 131072
        $m.JournalLineChars | Should -BeLessOrEqual 131072
    }
}
