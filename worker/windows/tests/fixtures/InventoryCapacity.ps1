# Synthetic data for the inventory capacity tests. Everything is generated in memory at
# test time: ECDSA P-256 leaves under a throwaway issuing CA, no store, no key file, no
# network. Names use the reserved example.test domain. Source stays ASCII (Windows
# PowerShell reads a file without BOM as ANSI); localized letters come from \u escapes.

$script:CapacityChars = 'abcdefghijklmnopqrstuvwxyz0123456789'
# Fixed instants: the inventory never checks validity, and tests must not read the wall clock.
$script:CapacityNotBefore = [DateTimeOffset]::new(2026, 12, 1, 0, 0, 0, [TimeSpan]::Zero)
$script:CapacityNotAfter = [DateTimeOffset]::new(2027, 3, 1, 12, 0, 0, [TimeSpan]::Zero)

function New-CapacityLabel([int] $Length, [string] $Tag) {
    $text = $Tag
    $i = 0
    while ($text.Length -lt $Length) { $text += $script:CapacityChars[$i % $script:CapacityChars.Length]; $i++ }
    return $text.Substring(0, $Length)
}

# A valid DNS name of exactly $Length characters (at most 253) under example.test.
function New-CapacityDnsName([int] $Length, [string] $Tag) {
    $suffix = '.example.test'
    $left = $Length - $suffix.Length
    if ($Length -gt 253 -or $left -lt $Tag.Length) { throw 'capacity_dns_length' }
    $labels = [Collections.Generic.List[string]]::new()
    $first = $true
    while ($left -gt 0) {
        $n = [Math]::Min(63, $left)
        # Never leave exactly the separator: shorten this label so the next one has a character.
        if ($left -gt 63 -and $left - 63 -eq 1) { $n = 61 }
        $labels.Add((New-CapacityLabel $n $(if ($first) { $Tag } else { '' })))
        $first = $false
        $left -= $n
        if ($left -gt 0) { $left -= 1 }
    }
    $name = ($labels -join '.') + $suffix
    if ($name.Length -ne $Length) { throw 'capacity_dns_length' }
    return $name
}

# A display name the worker and server accept: Latin letters (ASCII, Latin-1, Latin
# Extended-A), digits and the permitted separators, at most 64 characters.
function New-CapacityDisplayName([string] $Seed, [int] $Length = 64) {
    $text = [regex]::Unescape($Seed)
    $pad = [regex]::Unescape('\u00e4\u00f6\u00fc\u0151\u0142\u017e')
    $i = 0
    while ($text.Length -lt $Length) { $text += $pad[$i % $pad.Length]; $i++ }
    $text = $text.Substring(0, $Length)
    # The worker trims names; a cut that ends on a space would shorten it.
    if ($text.EndsWith(' ')) { $text = $text.Substring(0, $Length - 1) + $pad[0] }
    return $text
}

function New-CapacityCa([string] $CommonName) {
    $key = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
    $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
        [Security.Cryptography.X509Certificates.X500DistinguishedName]::new('CN=' + $CommonName), $key,
        [Security.Cryptography.HashAlgorithmName]::SHA256)
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
    $ca = $request.CreateSelfSigned($script:CapacityNotBefore.AddDays(-30), $script:CapacityNotAfter.AddYears(5))
    return @{ Certificate = $ca; Key = $key }
}

function New-CapacityLeaf($Ca, [string] $CommonName, [string[]] $DnsNames, [int] $Serial) {
    $key = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
    try {
        $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
            [Security.Cryptography.X509Certificates.X500DistinguishedName]::new('CN=' + $CommonName), $key,
            [Security.Cryptography.HashAlgorithmName]::SHA256)
        if ($DnsNames.Count) {
            $san = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
            foreach ($n in $DnsNames) { $san.AddDnsName($n) }
            $request.CertificateExtensions.Add($san.Build($false))
        }
        $serialBytes = [BitConverter]::GetBytes([int64](1000 + $Serial))
        [Array]::Reverse($serialBytes)
        $public = $request.Create($Ca.Certificate, $script:CapacityNotBefore, $script:CapacityNotAfter, $serialBytes)
        try { return [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::CopyWithPrivateKey($public, $key) }
        finally { $public.Dispose() }
    } finally { $key.Dispose() }
}

# 256 leaves (the inventory's own cap) that each carry a private key, so all are reported.
#   short:     ordinary names (CN web001.example.test, one www alias, issuer "Example Issuing CA 01").
#   localized: the largest permitted details: 64-character Latin-1/Extended-A subject and
#              issuer names, and five 253-character DNS names (four are kept, more_dns_names).
#   budget:    as short, with an issuer name that makes each details object exactly 128 bytes,
#              so all 256 leaves get details and the 32768-byte budget is used to the byte.
function New-CapacityCertificateSet([ValidateSet('short','budget','localized')][string] $Profile, [int] $Count = 256) {
    if ($Profile -ceq 'short') {
        $ca = New-CapacityCa 'Example Issuing CA 01'
    } elseif ($Profile -ceq 'budget') {
        $ca = New-CapacityCa 'Example Issuing CA 01 G2'
    } else {
        $ca = New-CapacityCa (New-CapacityDisplayName '\u00d6sterreichische Zertifizierungsstelle S\u00fcd \u0141\u00f3d\u017a Gesch\u00e4ftsf\u00fchrung ')
    }
    try {
        $leaves = @(for ($i = 1; $i -le $Count; $i++) {
            $tag = 'n{0:d3}' -f $i
            if ($Profile -cne 'localized') {
                $cn = 'web{0:d3}.example.test' -f $i
                New-CapacityLeaf $ca $cn @($cn, ('www.' + $cn)) $i
            } else {
                $cn = New-CapacityDisplayName ('{0:d3} Stadtwerke K\u00f6ln \u00c4rztekammer \u0141\u00f3d\u017a M\u00fcnchen Stra\u00dfe ' -f $i)
                $dns = @(foreach ($k in 1..5) { New-CapacityDnsName 253 ($tag + 's' + $k) })
                New-CapacityLeaf $ca $cn $dns $i
            }
        })
        return ,$leaves
    } finally { $ca.Certificate.Dispose(); $ca.Key.Dispose() }
}

# Discovery providers, filled to the 160-use cap with valid long places, in provider order.
# SNI profiles: rdgw 1, rdp_listener 1, winrm_https 1, sstp 1, ldaps 12, iis 72, http_sys 72.
#   cap:       IIS places of exactly 320 characters (60-character site name + "*:443:" + 253-character host).
#   realistic: "Default Web Site" with 253-character SNI hosts (276-character places).
#   extended:  as cap, with extended discovery, two "Local TLS <253-character FQDN>:<port>" rows
#              in place of two NTDS candidates.
#   Every IIS SNI binding has its HTTP.sys "sni <host>:443" registration, as IIS creates it.
# Exchange profiles (extended discovery): rdgw 1, rdp_listener 1, winrm_https 1, sstp 1,
# ldaps 2 (Local TLS), iis 72, http_sys 1, exchange 72, tomcat 9 (of 64 in the snapshot).
#   The 72 IIS bindings are host-header bindings without SNI on *:443 of Exchange sites, so they
#   share one certificate and one HTTP.sys entry ("ip 0.0.0.0:443"), every IIS row is "shared",
#   and the exchange provider repeats each as "IIS <place>".
#   exchange:           IIS places of 316 characters, so each Exchange copy is exactly 320.
#   exchange-realistic: "Default Web Site" with 253-character hosts (276, copies 280).
#   exchange-boundary:  "Default Web Site Frontend" (285, copies 289) and 70-character Tomcat aliases:
#                       with the budget details this lands the report between 130957 and 131072
#                       bytes, under the report limit, while its journal row (report plus the
#                       116-character result wrapper for 80-character ids) is over the line limit.
#   Tomcat rows are the collector's longest: "Tomcat " + 80-character label + " alias " + 80.
function New-CapacityDiscovery([ValidateSet('cap','realistic','extended','exchange','exchange-realistic','exchange-boundary')][string] $Profile, $Certificates) {
    $hash = { param($i) ,$Certificates[$i % $Certificates.Count].GetCertHash() }
    $exchange = $Profile -like 'exchange*'
    $sites = @(for ($i = 0; $i -lt 72; $i++) {
        $hostName = New-CapacityDnsName 253 ('h{0:d3}' -f $i)
        $name = if ($Profile -like '*realistic') { 'Default Web Site' }
            elseif ($Profile -ceq 'exchange-boundary') { 'Default Web Site Frontend' }
            elseif ($exchange) { 'Contoso Exchange Client Access Production ' + (New-CapacityLabel 14 ('{0:d3}' -f $i)) }
            else { 'Contoso Customer Portal Production Site ' + (New-CapacityLabel 20 ('{0:d3}' -f $i)) }
        if ($exchange) {
            $site = [pscustomobject]@{ Name = $name; Applications = @(@{ Path = '/owa'; ApplicationPoolName = 'MSExchangeOWAAppPool' })
                Bindings = @(@{ Protocol = 'https'; BindingInformation = '*:443:' + $hostName; SslFlags = 0; CertificateStoreName = 'My'; CertificateHash = (& $hash 10) }) }
        } else {
            $site = [pscustomobject]@{ Name = $name; Bindings = @(@{ Protocol = 'https'; BindingInformation = '*:443:' + $hostName; SslFlags = 1; CertificateStoreName = 'My'; CertificateHash = (& $hash (10 + $i)) }) }
        }
        $site
    })
    $httpSys = if ($exchange) { @(@{ Mode = 'ip'; Name = '0.0.0.0'; Port = 443; Store = 'My'; Hash = (& $hash 10) }) }
        else { @(for ($i = 0; $i -lt 72; $i++) { @{ Mode = 'sni'; Name = $sites[$i].Bindings[0].BindingInformation.Substring(6); Port = 443; Store = 'My'; Hash = (& $hash (10 + $i)) } }) }
    $tomcat = $null
    if ($exchange) {
        $alias = if ($Profile -ceq 'exchange-boundary') { 70 } else { 80 }
        $tomcat = @{ coverage = 'read'; uses = @(for ($i = 0; $i -lt 64; $i++) {
            @{ place = 'Tomcat ' + (New-CapacityLabel 80 ('conf server.xml Connector {0:d3} keystore ' -f $i)) + ' alias ' + (New-CapacityLabel $alias ('tomcat-https-{0:d3}-' -f $i))
               fingerprint = Get-WorkerSha256 $Certificates[100 + $i].RawData }
        }) }
    }
    return @{
        Extended = $Profile -cnotin @('cap','realistic')
        Exchange = $exchange
        Tomcat = $tomcat
        Sites = $sites; HttpSys = $httpSys
        GatewayHash = (& $hash 0)
        RdpThumbprint = $Certificates[1].Thumbprint
        WinRM = [pscustomobject]@{ Address = 'IP:2001:db8:ffff:ffff:ffff:ffff:ffff:fffe'; Port = 5986; Transport = 'HTTPS'; CertificateThumbprint = $Certificates[2].Thumbprint.ToLowerInvariant() }
        SstpFingerprint = Get-WorkerSha256 $Certificates[3].RawData
        NtdsCount = $(if ($exchange) { 0 } elseif ($Profile -ceq 'extended') { 10 } else { 12 })
        Ntds = $Certificates[4..15]
        Fqdn = New-CapacityDnsName 253 'dc01'
        DirectoryLeaf = Get-WorkerSha256 $Certificates[5].RawData
    }
}

# Measures what one lease of an explicit inspection writes and sends, through the worker's own
# entry point: Invoke-WorkerLease -> New-WorkerLeaseReport (intent and result rows in a real
# journal file) -> the report body exactly as Invoke-WorkerLeaseUnguarded serializes it. The
# caller mocks Send-WorkerReport to capture that body. The size gate is the worker's own
# Invoke-WorkerRequest, called without a client identity: it refuses an oversized body before
# anything else and otherwise stops at identity_required, before any connection is made.
function Measure-CapacityLease($Context, [string] $Directory, [string] $Id) {
    [void][IO.Directory]::CreateDirectory($Directory)
    $journal = Open-WorkerJournal $Directory
    $script:CapturedBody = $null
    $lease = @{ id = $Id; lease = ('l' * 80); lease_seconds = [long]120; operation = @{ kind = 'inventory' } }
    Invoke-WorkerLease $Context $journal $lease 0
    $body = $script:CapturedBody
    if ($null -eq $body) { throw 'capacity_no_report' }
    $lines = [IO.File]::ReadAllLines($journal.Path, [Text.UTF8Encoding]::new($false))
    $resultLine = $lines[$lines.Count - 1]
    $reopen = 'ok'
    try { $again = Open-WorkerJournal $Directory; if (!$again.Seen.Contains($Id) -or $null -ne $again.Pending) { $reopen = 'inconsistent' } }
    catch { $reopen = [string]$_.Exception.Message }
    $gate = 'passed'
    $probe = @{ Directory = $Directory; Origin = $null; Root = $null; Client = $null; Clock = $Context.Clock }
    try { $null = Invoke-WorkerRequest $probe 'report' -ReportBody $body -BudgetMs 1 }
    catch { if ([string]$_.Exception.Message -ceq 'protocol_request_size') { $gate = 'protocol_request_size' } }
    $report = ConvertFrom-Json $body
    $certificates = @(if ($report.result.PSObject.Properties['certificates']) { $report.result.certificates | Where-Object { $null -ne $_ } })
    $withDetails = @($certificates | Where-Object { $null -ne $_.PSObject.Properties['details'] })
    $detailBytes = 0
    foreach ($c in $withDetails) { $detailBytes += $script:WorkerUtf8.GetByteCount((ConvertTo-Json -InputObject $c.details -Compress -Depth 4)) }
    $uses = @()
    $discoveryBytes = 0
    $coverage = $null
    if ($null -ne $report.result.PSObject.Properties['discovery']) {
        $uses = @($report.result.discovery.uses)
        $coverage = $report.result.discovery.coverage
        $discoveryBytes = $script:WorkerUtf8.GetByteCount((ConvertTo-Json -InputObject $report.result.discovery -Compress -Depth 6))
    }
    return [ordered]@{
        Status = $report.status
        Reason = $(if ($report.status -ceq 'failed' -and $null -ne $report.result.PSObject.Properties['reason']) { $report.result.reason } else { '' })
        Certificates = $certificates.Count
        WithDetails = $withDetails.Count
        DetailBytes = $detailBytes
        CertificateBytes = $script:WorkerUtf8.GetByteCount((ConvertTo-Json -InputObject $certificates -Compress -Depth 6))
        Uses = $uses.Count
        PlaceChars = [int]($uses | ForEach-Object { $_.place.Length } | Measure-Object -Sum).Sum
        MaxPlace = [int]($uses | ForEach-Object { $_.place.Length } | Measure-Object -Maximum).Maximum
        Shared = @($uses | Where-Object { $null -ne $_.PSObject.Properties['shared'] }).Count
        DiscoveryBytes = $discoveryBytes
        Coverage = $coverage
        ReportChars = $body.Length
        ReportBytes = $script:WorkerUtf8.GetByteCount($body)
        UnicodeEscapes = ([regex]::Matches($body, '\\u[0-9a-fA-F]{4}')).Count
        SizeGate = $gate
        JournalRows = $lines.Count
        JournalLineChars = $resultLine.Length
        JournalLineBytes = $script:WorkerUtf8.GetByteCount($resultLine)
        JournalFileBytes = ([IO.FileInfo]::new($journal.Path)).Length
        Reopen = $reopen
    }
}
