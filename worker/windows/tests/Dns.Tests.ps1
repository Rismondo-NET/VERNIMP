BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Wire.ps1"
    . "$base/Dns.ps1"
    . "$base/Agent.ps1"
    # Stubs let Pester mock the cmdlets on machines without the DNS role.
    function Get-DnsServerResourceRecord { [CmdletBinding()] param($ZoneName, $Name, $RRType, [switch] $Node) throw 'unmocked_dns_call' }
    function Add-DnsServerResourceRecord { [CmdletBinding()] param($ZoneName, $Name, [switch] $Txt, $DescriptiveText, $TimeToLive) throw 'unmocked_dns_call' }
    function Remove-DnsServerResourceRecord { [CmdletBinding()] param($ZoneName, $InputObject, [switch] $Force) throw 'unmocked_dns_call' }
}

Describe 'Worker DNS challenge operation' {
    BeforeEach {
        $script:ours = '0123456789012345678901234567890123456789012'
        $script:foreign = [pscustomobject]@{ RecordData = [pscustomobject]@{ DescriptiveText = @('other') } }
        $script:owned = [pscustomobject]@{ RecordData = [pscustomobject]@{ DescriptiveText = @($script:ours) } }
        $script:records = @($script:foreign)
        $script:dns = @{ zone = 'example.test'; name = '_acme-challenge.host'; value = $script:ours; action = 'present' }
        Mock Get-WorkerDnsZones { 'example.test' }
        Mock Initialize-WorkerDns {}
        Mock Get-DnsServerResourceRecord { $script:records }
        Mock Add-DnsServerResourceRecord { $script:records += $script:owned }
        Mock Remove-DnsServerResourceRecord { $script:records = @($script:foreign) }
    }

    It 'adds only the one TXT value and reads it back' {
        Invoke-WorkerDnsChallenge $script:dns {} {} | Should -BeOfType ([hashtable])
        Should -Invoke Get-DnsServerResourceRecord -Times 2 -Exactly -ParameterFilter { $Node -and $ZoneName -eq 'example.test' -and $Name -eq '_acme-challenge.host' -and $RRType -eq 'TXT' }
        Should -Invoke Add-DnsServerResourceRecord -Times 1 -Exactly -ParameterFilter { $Txt -and $DescriptiveText -ceq $script:ours }
        Invoke-WorkerDnsChallenge $script:dns {} {} | Out-Null
        Should -Invoke Add-DnsServerResourceRecord -Times 1 -Exactly
    }

    It 'removes only the matching record object' {
        $script:dns.action = 'remove'
        $script:records += $script:owned
        Invoke-WorkerDnsChallenge $script:dns {} {} | Out-Null
        Should -Invoke Remove-DnsServerResourceRecord -Times 1 -Exactly -ParameterFilter { $Force -and [object]::ReferenceEquals($InputObject, $script:owned) }
        $script:records.Count | Should -Be 1
    }

    It 'preserves multi-string and case-variant values during cleanup' {
        $script:dns.action = 'remove'
        $script:dns.value = 'A' + $script:ours.Substring(1)
        $script:records = @(
            [pscustomobject]@{ RecordData = [pscustomobject]@{ DescriptiveText = @($script:dns.value.Substring(0,20), $script:dns.value.Substring(20)) } }
            [pscustomobject]@{ RecordData = [pscustomobject]@{ DescriptiveText = @($script:dns.value.ToLowerInvariant()) } }
        )
        Invoke-WorkerDnsChallenge $script:dns {} {} | Out-Null
        Should -Invoke Remove-DnsServerResourceRecord -Times 0 -Exactly
    }

    It 'rejects malformed zone <zone> even if it is locally listed' -TestCases @(
        @{zone = 'Example.test'}
        @{zone = 'example.test.'}
        @{zone = 'example..test'}
        @{zone = '*.example.test'}
        @{zone = "example.test`n"}
        @{zone = "$([char]0x212A).example.test"}
    ) {
        param($zone)
        $script:dns.zone = $zone
        Mock Get-WorkerDnsZones { $script:dns.zone }
        { Invoke-WorkerDnsChallenge $script:dns {} {} } | Should -Throw '*protocol_value*'
        Should -Invoke Get-DnsServerResourceRecord -Times 0 -Exactly
    }

    It 'rejects Windows DNS error <code> during cleanup' -TestCases @(
        @{code = '9601'}
        @{code = '97010'}
        @{code = '5'}
    ) {
        param($code)
        $script:dns.action = 'remove'
        $script:dnsTestCode = $code
        Mock Get-DnsServerResourceRecord {
            $ex = [InvalidOperationException]::new('synthetic read failure')
            throw [Management.Automation.ErrorRecord]::new($ex, "WIN32 $script:dnsTestCode,Get-DnsServerResourceRecord", 'ObjectNotFound', $null)
        }
        { Invoke-WorkerDnsChallenge $script:dns {} {} } | Should -Throw '*dns_worker_read_failed*'
        Should -Invoke Remove-DnsServerResourceRecord -Times 0 -Exactly
    }

    It 'refuses a zone absent from the local allowlist before accessing DNS' {
        Mock Get-WorkerDnsZones { 'child.example.test' }
        { Invoke-WorkerDnsChallenge $script:dns {} {} } | Should -Throw '*dns_worker_zone_refused*'
        Should -Invoke Get-DnsServerResourceRecord -Times 0 -Exactly
        Should -Invoke Add-DnsServerResourceRecord -Times 0 -Exactly
    }

    It 'refuses an invalid challenge owner <name>' -TestCases @(
        @{name = '_acme-challengex.host'}
        @{name = '_ACME-CHALLENGE'}
        @{name = '_acme-challenge.'}
        @{name = '_acme-challenge..host'}
        @{name = '_acme-challenge.*'}
        @{name = '_acme-challenge.host._acme-challenge'}
        @{name = 'host._acme-challenge'}
        @{name = '@'}
        @{name = "_acme-challenge.$([char]0x212A)"}
    ) {
        param($name)
        $script:dns.name = $name
        { Invoke-WorkerDnsChallenge $script:dns {} {} } | Should -Throw '*protocol_value*'
        Should -Invoke Get-DnsServerResourceRecord -Times 0 -Exactly
    }

    It 'refuses an overlong fully qualified challenge owner' {
        $label = 'a' * 63
        $script:dns.zone = "$label.$label.$label.test"
        $script:dns.name = "_acme-challenge.$label"
        Mock Get-WorkerDnsZones { $script:dns.zone }
        { Invoke-WorkerDnsChallenge $script:dns {} {} } | Should -Throw '*protocol_value*'
        Should -Invoke Get-DnsServerResourceRecord -Times 0 -Exactly
    }

    It 'refuses non-string zones and extra operation fields before accessing DNS' {
        $script:dns.zone = @('example.test')
        { Invoke-WorkerDnsChallenge $script:dns {} {} } | Should -Throw '*protocol_value*'
        $script:dns.zone = 'example.test'
        $script:dns.server = 'other-dc'
        { Invoke-WorkerDnsChallenge $script:dns {} {} } | Should -Throw '*protocol_field*'
        Should -Invoke Get-DnsServerResourceRecord -Times 0 -Exactly
    }

    It 'refuses to write when the zone is removed from the allowlist after the read' {
        Mock Get-DnsServerResourceRecord { $script:records; Mock Get-WorkerDnsZones { 'other.example.test' } }
        { Invoke-WorkerDnsChallenge $script:dns {} {} } | Should -Throw '*dns_worker_zone_refused*'
        Should -Invoke Add-DnsServerResourceRecord -Times 0 -Exactly
    }

    It 'treats Windows DNS status <code> as an absent record on cleanup' -TestCases @(
        @{code = '9701'}
        @{code = '9714'}
    ) {
        param($code)
        $script:dns.action = 'remove'
        $script:dnsTestCode = $code
        Mock Get-DnsServerResourceRecord {
            $ex = [InvalidOperationException]::new('synthetic record missing')
            throw [Management.Automation.ErrorRecord]::new($ex, "WIN32 $script:dnsTestCode", 'ObjectNotFound', $null)
        }
        Invoke-WorkerDnsChallenge $script:dns {} {} | Out-Null
        Should -Invoke Remove-DnsServerResourceRecord -Times 0 -Exactly
    }

    It 'checks DNS after a mutation throws' {
        Mock Add-DnsServerResourceRecord { $script:records += $script:owned; throw 'synthetic write failure' }
        Invoke-WorkerDnsChallenge $script:dns {} {} | Out-Null
        Should -Invoke Get-DnsServerResourceRecord -Times 2 -Exactly
    }

    It 'reports an unknown write when read-back does not show the value' {
        Mock Add-DnsServerResourceRecord { throw 'synthetic write failure containing data' }
        { Invoke-WorkerDnsChallenge $script:dns {} {} } | Should -Throw '*dns_worker_write_unknown*'
        Should -Invoke Get-DnsServerResourceRecord -Times 2 -Exactly
    }

    It 'keeps wildcard and base values apart through lost responses and lagging reads (<first> first)' -TestCases @(
        @{first = 'wildcard'}
        @{first = 'base'}
    ) {
        param($first)
        $values = @{ wildcard = 'w' * 43; base = 'b' * 43 }
        $order = if ($first -eq 'wildcard') { @('wildcard','base') } else { @('base','wildcard') }
        $script:lag = $null
        # Reads hide a just-written change once, as a lagging secondary would.
        Mock Get-DnsServerResourceRecord {
            $lagging = $script:lag; $script:lag = $null
            @($script:records | Where-Object { -not [object]::ReferenceEquals($_, $lagging) })
            if ($lagging -and $lagging -notin $script:records) { $lagging }
        }
        Mock Add-DnsServerResourceRecord {
            $record = [pscustomobject]@{ RecordData = [pscustomobject]@{ DescriptiveText = @($DescriptiveText) } }
            $script:records += $record; $script:lag = $record
            throw 'synthetic lost response'
        }
        Mock Remove-DnsServerResourceRecord {
            $script:records = @($script:records | Where-Object { -not [object]::ReferenceEquals($_, $InputObject) })
            $script:lag = $InputObject
            throw 'synthetic lost response'
        }
        foreach ($action in 'present','remove') {
            foreach ($key in $order) {
                $op = @{ zone = 'example.test'; name = '_acme-challenge.host'; value = $values[$key]; action = $action }
                { Invoke-WorkerDnsChallenge $op {} {} } | Should -Throw '*dns_worker_write_unknown*'
                Invoke-WorkerDnsChallenge $op {} {} | Should -BeOfType ([hashtable])
            }
            $texts = @($script:records | ForEach-Object { $_.RecordData.DescriptiveText[0] })
            if ($action -eq 'present') { $texts | Sort-Object | Should -Be @($values.base, 'other', $values.wildcard) }
        }
        Should -Invoke Add-DnsServerResourceRecord -Times 2 -Exactly
        Should -Invoke Add-DnsServerResourceRecord -Times 1 -Exactly -ParameterFilter { $DescriptiveText -ceq $values.wildcard }
        Should -Invoke Remove-DnsServerResourceRecord -Times 2 -Exactly
        $script:records.Count | Should -Be 1
        [object]::ReferenceEquals($script:records[0], $script:foreign) | Should -BeTrue
    }

    It 'returns no write when the lease is too close to expiring' {
        { Invoke-WorkerDnsChallenge $script:dns {} { throw 'lease_expired' } } | Should -Throw '*lease_expired*'
        Should -Invoke Add-DnsServerResourceRecord -Times 0 -Exactly
    }

    It 'validates the typed lease and dispatches it without touching the certificate store' {
        $lease = @{ id = 'dns_op'; lease = 'dns_lease'; lease_seconds = [long]120; operation = @{ kind = 'dns_challenge'; dns = $script:dns } }
        Assert-WorkerLease $lease
        $context = @{ ReadOnly = $false; Clock = @{ Elapsed = { 0 } } }
        Invoke-WorkerOperation $context $lease 120 @{} $null | Out-Null
        Should -Invoke Add-DnsServerResourceRecord -Times 1 -Exactly
    }

    It 'refuses a DNS lease in local read-only mode before accessing DNS' {
        $lease = @{ operation = @{ kind = 'dns_challenge'; dns = $script:dns } }
        $context = @{ ReadOnly = $true; Clock = @{ Elapsed = { 0 } } }
        { Invoke-WorkerOperation $context $lease 120 @{} $null } | Should -Throw '*worker_read_only*'
        Should -Invoke Get-DnsServerResourceRecord -Times 0 -Exactly
    }
}
