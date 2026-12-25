#Requires -Version 5.1
# Display names for an explicit inspection (feature certificate-details). Synthetic
# certificates only, generated in memory at test time: no store, no key file, no network.
BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Clock.ps1"
    . "$base/Wire.ps1"
    . "$base/Windows.ps1"
    . "$base/Agent.ps1"
    . "$base/State.ps1"
    Initialize-WorkerTls
    # Source stays ASCII; Windows PowerShell reads a file without BOM as ANSI.
    $script:OUml = [string][char]0x00D6
    $script:Cyrillic = -join @([char]0x041F, [char]0x043B, [char]0x043E, [char]0x0445, [char]0x043E, [char]0x0439)
    function New-TestCertificate([string] $Subject, [scriptblock] $San) {
        $rsa = [Security.Cryptography.RSA]::Create(2048)
        try {
            $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new($Subject, $rsa,
                [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
            if ($San) {
                $builder = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
                & $San $builder
                $request.CertificateExtensions.Add($builder.Build($false))
            }
            $now = [DateTimeOffset]::UtcNow
            return $request.CreateSelfSigned($now.AddDays(-1), $now.AddDays(30))
        } finally { $rsa.Dispose() }
    }
    function Invoke-TestInventory($Operation, [switch] $Details, [switch] $Labels) {
        $context = New-WorkerContext $TestDrive $null $null (New-WorkerClock)
        if ($Details) { $context.CertificateDetails = $true }
        if ($Labels) { $context.CertificateLabels = $true }
        $inventory = Invoke-WorkerOperation $context @{ id = 'op_x'; lease = 'lease_x'; operation = $Operation } 120 @{ Imported = @{} } @{}
        # Through the wire encoding and back, as the server would read the report.
        $body = ConvertTo-Json -InputObject @{ result = $inventory } -Compress -Depth 12
        return (ConvertFrom-WorkerJson ($script:WorkerUtf8.GetBytes($body))).result
    }
}

Describe 'Certificate details for an explicit inspection' {
    BeforeAll {
        $script:hostName = 'Host ' + $script:OUml + 'sterreich 01'
        $script:host1 = New-TestCertificate ('CN=' + $script:hostName + ', O=Example Org, E=admin@example.test') {
            param($b)
            $b.AddDnsName('WWW.Example.test'); $b.AddDnsName('www.example.test'); $b.AddDnsName('*.example.test')
            $b.AddEmailAddress('admin@example.test'); $b.AddUserPrincipalName('user@example.test')
            $b.AddIpAddress([Net.IPAddress]::Parse('192.0.2.10')); $b.AddUri([uri]'https://example.test/x')
            $b.AddDnsName('bad_name.example.test'); $b.AddDnsName('a.example.test'); $b.AddDnsName('b.example.test'); $b.AddDnsName('c.example.test')
        }
        # An rfc822Name that also reads as a DNS name must still not be taken for one.
        $script:person = New-TestCertificate 'CN=someone@example.test' { param($b) $b.AddEmailAddress('someone@example.test'); $b.AddEmailAddress('mailbox.example.test') }
        $script:upper = New-TestCertificate 'CN=Upper' { param($b) $b.AddDnsName('ONLY.Example.TEST') }
        $script:plain = New-TestCertificate ('CN=' + $script:Cyrillic) $null
    }
    AfterAll { foreach ($c in @($script:host1, $script:person, $script:plain, $script:upper)) { if ($c) { $c.Dispose() } } }

    It 'labels the real CN, never a fallback simple name, and keeps only bounded DNS SANs in LDAPS' {
        $d = Get-WorkerLdapsServedNames $script:host1
        $d.common_name | Should -BeExactly $script:hostName
        @($d.dns_names) | Should -Be @('www.example.test', '*.example.test', 'a.example.test', 'b.example.test')
        $d.more_dns_names | Should -BeTrue
        (Get-WorkerLdapsServedNames $script:person).Contains('common_name') | Should -BeFalse
        $org = New-TestCertificate 'O=Organization only' $null
        try { (Get-WorkerLdapsServedNames $org).Contains('common_name') | Should -BeFalse }
        finally { $org.Dispose() }
    }

    It 'reads one simple name, the issuer and only valid DNS names, lowercase and bounded' {
        $d = Get-WorkerCertificateDetails $script:host1
        $d.name | Should -BeExactly $script:hostName
        $d.issuer | Should -BeExactly $script:hostName
        @($d.dns_names) | Should -Be @('www.example.test', '*.example.test', 'a.example.test', 'b.example.test')
        $d.more_dns_names | Should -BeTrue
        @($d.Keys) | Should -Be @('name', 'issuer', 'dns_names', 'more_dns_names')
        @((Get-WorkerCertificateDetails $script:upper).dns_names) | Should -Be @('only.example.test')
    }
    It 'never carries an e-mail, UPN, IP, URI, distinguished name or raw data' {
        $json = ConvertTo-Json -InputObject (Get-WorkerCertificateDetails $script:host1) -Compress
        $json | Should -Not -Match '@|192\.0\.2|https|example\.test/x|O=|E=|CN=|bad_name|Example Org'
        $json | Should -Not -Match ([regex]::Escape($script:host1.Thumbprint))
        $json | Should -Not -Match ([regex]::Escape($script:host1.SerialNumber))
        $json | Should -Not -Match ([regex]::Escape([Convert]::ToBase64String($script:host1.RawData).Substring(0, 24)))
        $json.Length | Should -BeLessThan 400
    }
    It 'leaves out a name it may not show instead of failing' {
        $d = Get-WorkerCertificateDetails $script:person
        $d.Contains('name') | Should -BeFalse
        $d.Contains('issuer') | Should -BeFalse
        $d.Contains('dns_names') | Should -BeFalse
        $d = Get-WorkerCertificateDetails $script:plain
        $d.Count | Should -Be 0
        (ConvertTo-Json -InputObject $d -Compress) | Should -BeExactly '{}'
    }
    It 'keeps the other parts when one part cannot be read' {
        $broken = [pscustomobject]@{ Extensions = $script:host1.Extensions }
        $broken | Add-Member ScriptMethod GetNameInfo { param($type, $issuer) if ($issuer) { 'Issuing CA' } else { throw 'unreadable subject' } }
        $d = Get-WorkerCertificateDetails $broken
        $d.Contains('name') | Should -BeFalse
        $d.issuer | Should -BeExactly 'Issuing CA'
        @($d.dns_names).Count | Should -Be 4
        Mock New-Object { throw 'CertEnroll unavailable' } -ParameterFilter { $ComObject }
        $d = Get-WorkerCertificateDetails $script:host1
        $d.name | Should -BeExactly $script:hostName
        $d.Contains('dns_names') | Should -BeFalse
        $d.Contains('more_dns_names') | Should -BeFalse
        (Get-WorkerCertificateDetails ([pscustomobject]@{})).Count | Should -Be 0
    }
    It 'refuses names the server would refuse, using the same character class and bounds' {
        foreach ($bad in @('CN=x,O=y', "a`nb", "a`tb", '<b>', 'a@b', ('a' * 65), $script:Cyrillic, 'x"y', "a'b", 'a&b', 'a=b', ' ', '-lead', '.lead')) {
            Get-WorkerDisplayName $bad | Should -BeExactly '' -Because $bad
        }
        Get-WorkerDisplayName '  Example CA (R3), Inc. +1 /x:y  ' | Should -BeExactly 'Example CA (R3), Inc. +1 /x:y'
        Get-WorkerDisplayName ('a' * 64) | Should -BeExactly ('a' * 64)
        Get-WorkerDisplayName ($script:OUml * 64) | Should -BeExactly ($script:OUml * 64)
        Get-WorkerDisplayName '*.example.test' | Should -BeExactly '*.example.test'
        foreach ($bad in @('*', '*.', 'a.*.b', '*.*.b', 'A.b', 'a..b', 'a.b.', '-a.b', 'a-.b', (('a' * 64) + '.b'), 'a b', 'a_b.c')) {
            Test-WorkerDetailDnsName $bad | Should -BeFalse -Because $bad
        }
        Test-WorkerDetailDnsName '*.example.test' | Should -BeTrue
        Test-WorkerDetailDnsName ((('a' * 63) + '.') * 3 + ('a' * 61)) | Should -BeTrue
        Test-WorkerDetailDnsName ((('a' * 63) + '.') * 3 + ('a' * 62)) | Should -BeFalse
    }
}

Describe 'Inventory with certificate details' {
    BeforeAll {
        $script:certs = @(
            (New-TestCertificate 'CN=one.example.test, O=Example Org' { param($b) $b.AddDnsName('one.example.test'); $b.AddEmailAddress('one@example.test') }),
            (New-TestCertificate 'CN=two.example.test' { param($b) $b.AddDnsName('two.example.test') })
        )
        # The operation disposes what it reads; hand it copies of the same leaves.
        Mock Get-WorkerCertificates { , @(foreach ($c in $script:certs) { [Security.Cryptography.X509Certificates.X509Certificate2]::new($c) }) }
    }
    AfterAll { foreach ($c in $script:certs) { $c.Dispose() } }

    It 'adds details only when this lease offered them, and keeps the fingerprint as identity' {
        $plain = Invoke-TestInventory @{ kind = 'inventory' }
        @($plain.certificates).Count | Should -Be 2
        foreach ($c in $plain.certificates) { $c.Contains('details') | Should -BeFalse }
        $detailed = Invoke-TestInventory @{ kind = 'inventory' } -Details
        @($detailed.certificates).Count | Should -Be 2
        foreach ($i in 0..1) {
            $detailed.certificates[$i].fingerprint | Should -BeExactly $plain.certificates[$i].fingerprint
            $detailed.certificates[$i].not_after | Should -BeExactly $plain.certificates[$i].not_after
        }
        $one = @($detailed.certificates | Where-Object { $_.fingerprint -ceq (Get-WorkerSha256 $script:certs[0].RawData) })
        $one.Count | Should -Be 1
        $one[0].details.name | Should -BeExactly 'one.example.test'
        $one[0].details.issuer | Should -BeExactly 'one.example.test'
        @($one[0].details.dns_names) | Should -Be @('one.example.test')
    }
    It 'reports the Windows label and real CN only on an explicit inspection with both capabilities' {
        $script:certs[0].FriendlyName = 'Gateway listener'
        try {
            $with = Invoke-TestInventory @{ kind = 'inventory' } -Details -Labels
            $one = @($with.certificates | Where-Object { $_.fingerprint -ceq (Get-WorkerSha256 $script:certs[0].RawData) })
            $one.Count | Should -Be 1
            $one[0].details.friendly_name | Should -BeExactly 'Gateway listener'
            $one[0].details.common_name | Should -BeExactly 'one.example.test'
            $legacy = Invoke-TestInventory @{ kind = 'inventory' } -Details
            (ConvertTo-Json -InputObject $legacy -Depth 12) | Should -Not -Match 'friendly_name|common_name'
            $plain = Invoke-TestInventory @{ kind = 'inventory' } -Labels
            (ConvertTo-Json -InputObject $plain -Depth 12) | Should -Not -Match 'details'
        } finally { $script:certs[0].FriendlyName = '' }
    }
    It 'reports nothing but fingerprint, expiry and the four detail fields' {
        $detailed = Invoke-TestInventory @{ kind = 'inventory' } -Details
        foreach ($c in $detailed.certificates) {
            @($c.Keys | Sort-Object) | Should -Be @('details', 'fingerprint', 'not_after')
            foreach ($k in $c.details.Keys) { $k | Should -BeIn @('name', 'issuer', 'dns_names', 'more_dns_names') }
        }
        (ConvertTo-Json -InputObject $detailed -Compress -Depth 12) | Should -Not -Match '@|O=|CN=|Example Org'
    }
    It 'never adds details to a delivery read-back or a selector read' {
        $fp = Get-WorkerSha256 $script:certs[0].RawData
        # A targeted read-back only reports a managed leaf; make sure the path ran.
        Mock Test-WorkerManagedLeaf { $true }
        $targeted = Invoke-TestInventory @{ kind = 'inventory'; fingerprint = $fp } -Details
        @($targeted.certificates).Count | Should -Be 1
        foreach ($c in $targeted.certificates) { $c.Contains('details') | Should -BeFalse }
        Mock Read-WorkerBindingResult { @{ fingerprint = $fp } }
        $selected = Invoke-TestInventory @{ kind = 'inventory'; bindings = @(@{ kind = 'rdgw'; params = @{} }) } -Details
        @($selected.certificates).Count | Should -Be 2
        foreach ($c in $selected.certificates) { $c.Contains('details') | Should -BeFalse }
    }
    It 'stops adding details at the budget and stays below the report limit' {
        $many = @(foreach ($n in 1..300) {
            $leaf = [pscustomobject]@{ RawData = [BitConverter]::GetBytes([int64]$n); HasPrivateKey = $true; Archived = $false; NotAfter = [datetime]::new(2040, 1, 1, 0, 0, 0, [DateTimeKind]::Utc) }
            $leaf | Add-Member ScriptMethod Dispose {}
            $leaf
        })
        Mock Get-WorkerCertificates { , $many }
        $long = { param($c) $c + ('a' * 61) + '.' + ('b' * 63) + '.' + ('c' * 63) + '.test' }
        Mock Get-WorkerCertificateDetails {
            [ordered]@{ name = ($script:OUml * 64); issuer = ($script:OUml * 64); dns_names = [string[]]@(foreach ($c in 'a', 'b', 'c', 'd') { & $long $c }); more_dns_names = $true }
        }
        $context = New-WorkerContext $TestDrive $null $null (New-WorkerClock)
        $context.CertificateDetails = $true
        $context.BindingDiscovery = $true
        Mock Read-WorkerBindingDiscovery { @{ coverage = @{ personal_store = 'read' }; uses = @() } }
        $inventory = Invoke-WorkerOperation $context @{ id = 'op_x'; lease = 'lease_x'; operation = @{ kind = 'inventory' } } 120 @{ Imported = @{} } @{}
        $inventory.certificates.Count | Should -Be 256
        $with = @($inventory.certificates | Where-Object { $_.Contains('details') })
        $with.Count | Should -BeGreaterThan 0
        $with.Count | Should -BeLessThan 256
        $detailBytes = 0
        foreach ($c in $with) { $detailBytes += $script:WorkerUtf8.GetByteCount((ConvertTo-Json -InputObject $c.details -Compress)) }
        $detailBytes | Should -BeLessOrEqual 32768
        # The server's own bound for all details of one report (48 KiB) and the report limit.
        $detailBytes | Should -BeLessOrEqual 49152
        $body = ConvertTo-Json -InputObject @{ id = 'op_x'; lease = 'lease_x'; status = 'ok'; result = $inventory } -Compress -Depth 12
        $script:WorkerUtf8.GetByteCount($body) | Should -BeLessThan 131072
    }
    It 'reads no names once the lease is nearly over' {
        $clock = New-WorkerClock
        $context = New-WorkerContext $TestDrive $null $null $clock
        $context.CertificateDetails = $true
        Mock Get-WorkerCertificateDetails { throw 'must not be called' }
        $deadline = (& $clock.Elapsed) + 14
        $inventory = Invoke-WorkerOperation $context @{ id = 'op_x'; lease = 'lease_x'; operation = @{ kind = 'inventory' } } $deadline @{ Imported = @{} } @{}
        @($inventory.certificates).Count | Should -Be 2
        foreach ($c in $inventory.certificates) { $c.Contains('details') | Should -BeFalse }
        Should -Invoke Get-WorkerCertificateDetails -Times 0 -Exactly
    }
}

Describe 'Negotiation per lease' {
    It 'follows the current poll and drops the feature when the next poll does not offer it' {
        $ctx = New-WorkerContext $TestDrive $null $null (New-WorkerClock)
        $ctx.Client = @{ NotAfter = (& $ctx.Clock.Utc).AddDays(30) }
        $ctx['CertificateDetails'] | Should -BeNullOrEmpty
        $script:offer = @{ Status = 204; RetryAfter = 0; CertificateDetails = $true }
        Mock Invoke-WorkerRequest { $script:offer }
        $null = Invoke-WorkerCycle $ctx @{} @{}
        $ctx.CertificateDetails | Should -BeTrue
        $script:offer.Remove('CertificateDetails')
        $null = Invoke-WorkerCycle $ctx @{} @{}
        $ctx.CertificateDetails | Should -BeFalse
        $script:offer.CertificateDetails = $true
        $script:offer.Status = 503
        { Invoke-WorkerCycle $ctx @{} @{} } | Should -Throw '*worker_poll_failed*'
        $script:offer.Status = 204
        $script:offer.CertificateDetails = $false
        $null = Invoke-WorkerCycle $ctx @{} @{}
        $ctx.CertificateDetails | Should -BeFalse
    }
}
