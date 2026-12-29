# Worker v1 is deliberately decoded before dispatch by the strict reader in
# Secrets.cs (WireJson): ConvertFrom-Json is not a validator, and secret members
# must never become PowerShell strings.
$script:WorkerUtf8 = [Text.UTF8Encoding]::new($false, $true)
$script:WorkerV1 = @{
    Version = '1'; Agent = '1.1.60'; Lease = 120; Claim = 15; Idle = 30; IdleJitter = 5
    RenewDays = 20; RenewSpacing = 3600; Suspended = 300; AuthFailures = 3
}

function ConvertFrom-WorkerJson([byte[]] $Utf8) {
    # Decoding happens in C#. Secret members come back as Vernimp.Windows.Secret.
    try { return ,[Vernimp.Windows.WireJson]::Parse($Utf8) }
    catch {
        $inner = $_.Exception
        while ($null -ne $inner.InnerException) { $inner = $inner.InnerException }
        throw $inner.Message
    }
}
function Assert-WorkerShape($Value, [string[]] $Required, [string[]] $Optional = @()) {
    if ($Value -isnot [Collections.IDictionary]) { throw 'protocol_object' }
    foreach ($key in $Required) { if (!$Value.Contains($key)) { throw 'protocol_missing' } }
    foreach ($key in $Value.Keys) { if ($key -cnotin $Required -and $key -cnotin $Optional) { throw 'protocol_field' } }
}
function Assert-WorkerPattern($Value, [string] $Pattern) {
    if ($Value -isnot [string] -or $Value -cnotmatch $Pattern) { throw 'protocol_value' }
}
function Assert-WorkerFingerprint($Value, [switch] $Optional) {
    if ($Optional -and $Value -is [string] -and $Value.Length -eq 0) { return }
    Assert-WorkerPattern $Value '\A[a-f0-9]{64}\z'
}
function Assert-WorkerDNS($Value) {
    Assert-WorkerPattern $Value '\A(?=.{1,253}\z)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\z'
}
function Assert-WorkerId($Value) { Assert-WorkerPattern $Value '\A[a-z0-9_]{1,80}\z' }
function Assert-WorkerAgentVersion($Value) {
    Assert-WorkerPattern $Value '\A(?:(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})|0\.0\.0-dev\.[a-f0-9]{12})\z'
}
function Assert-WorkerSecret($Value) {
    # The reader already checked the canonical unpadded Base64URL form of 32 bytes.
    # A secret is never a string: this takes the holder object only.
    if ($Value -isnot [Vernimp.Windows.Secret] -or $Value.IsEmpty) { throw 'protocol_value' }
}
function ConvertTo-WorkerCanonicalIp([string] $Value) {
    $address = $null
    if ($Value.Contains('%') -or ![Net.IPAddress]::TryParse($Value, [ref]$address) -or $address.IsIPv4MappedToIPv6) { throw 'protocol_ip' }
    if ($address.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) { return $address.ToString() }
    # Windows' IPAddress formatting sometimes uses dotted tails for non-mapped
    # IPv6. Format the eight words as RFC 5952 (same spelling as Go netip).
    $bytes = $address.GetAddressBytes()
    $words = @(for ($i = 0; $i -lt 16; $i += 2) { (([int]$bytes[$i] -shl 8) -bor $bytes[$i + 1]).ToString('x') })
    $pos = -1; $length = 1
    for ($i = 0; $i -lt 8; $i++) {
        if ($words[$i] -ne '0') { continue }
        $j = $i
        while ($j -lt 8 -and $words[$j] -eq '0') { $j++ }
        if ($j - $i -gt $length) { $pos = $i; $length = $j - $i }
        $i = $j - 1
    }
    if ($pos -lt 0) { return ($words -join ':') }
    $left = ''; $right = ''
    if ($pos -gt 0) { $left = $words[0..($pos - 1)] -join ':' }
    if ($pos + $length -lt 8) { $right = $words[($pos + $length)..7] -join ':' }
    return $left + '::' + $right
}
function Test-WorkerIpSelector($Value) {
    # An address has a colon, or only digits and dots. Everything else has to be a DNS name.
    return ($Value -is [string] -and $Value -cmatch '\A(?:[0-9.]+|[0-9a-f.]*:[0-9a-f:.]*)\z')
}
function Test-WorkerPolicyName([string] $Name) {
    # A name of a network policy or a connector that can be sent, kept and shown exactly: 1 to 256 characters that a
    # person can see, no space at the ends. The server has the same rule (policyName in windows_services.go).
    if ($Name.Length -lt 1 -or $Name.Length -gt 256 -or [char]::IsWhiteSpace($Name[0]) -or [char]::IsWhiteSpace($Name[$Name.Length - 1])) { return $false }
    for ($i = 0; $i -lt $Name.Length; $i++) {
        # Half of a surrogate pair is a Surrogate here. U+FFFD stands for something that could not be read.
        if ($Name[$i] -eq [char]0xFFFD -or [Globalization.CharUnicodeInfo]::GetUnicodeCategory($Name, $i) -in @('Control','Format','PrivateUse','Surrogate','LineSeparator','ParagraphSeparator')) { return $false }
        if ([char]::IsHighSurrogate($Name[$i])) { $i++ }
    }
    return $true
}
# Services with their own certificate selection (ServiceTargets.ps1).
$script:WorkerServiceTargetKinds = @('adfs','exchange','nps','reporting_services','sql_server','wap','wmsvc')
function Test-WorkerServiceTarget([string] $Kind) { return ($Kind -cin $script:WorkerServiceTargetKinds) }
function Assert-WorkerBinding($Binding) {
    Assert-WorkerShape $Binding @('kind','params')
    Assert-WorkerPattern $Binding.kind '\A(?:rdgw|rdp_listener|iis|ldaps|winrm_https|sstp|rds_role|http_sys_app|adfs|exchange|nps|reporting_services|sql_server|wap|wmsvc)\z'
    $p = $Binding.params
    switch -CaseSensitive ($Binding.kind) {
        'ldaps' {
            Assert-WorkerShape $p @('dc_fqdn')
            Assert-WorkerDNS $p.dc_fqdn
            if (!$p.dc_fqdn.Contains('.')) { throw 'protocol_value' }
            return
        }
        'winrm_https' {
            Assert-WorkerShape $p @('address')
            Assert-WorkerPattern $p.address '\A(?:\*|IP:[a-f0-9:.]{2,45})\z'
            if ($p.address -cne '*') {
                $ip = $p.address.Substring(3)
                if ((ConvertTo-WorkerCanonicalIp $ip) -cne $ip) { throw 'protocol_ip' }
            }
            return
        }
        'sstp' {
            Assert-WorkerShape $p @() @('option.sstp_owner')
            if ($p.Contains('option.sstp_owner')) { Assert-WorkerPattern $p['option.sstp_owner'] '\A(?:SSTP only|IIS wildcard)\z' }
            return
        }
        'rds_role' {
            Assert-WorkerShape $p @('role')
            Assert-WorkerPattern $p.role '\A(?:RDWebAccess|RDRedirector|RDPublishing)\z'
            return
        }
        'sql_server' {
            Assert-WorkerShape $p @('instance')
            Assert-WorkerPattern $p.instance '\A[A-Za-z_#][A-Za-z0-9_#$]{0,15}\z'
            return
        }
        'exchange' {
            # The mail services of this server, all together. The certificate that the first delivery replaces.
            Assert-WorkerShape $p @() @('option.replaces')
            if ($p.Contains('option.replaces')) { Assert-WorkerFingerprint $p['option.replaces'] }
            return
        }
        'nps' {
            # The exact name of the policy. Nothing shortens or compares it in another form.
            Assert-WorkerShape $p @('policy')
            if ($p.policy -isnot [string] -or !(Test-WorkerPolicyName $p.policy)) { throw 'protocol_value' }
            return
        }
        'reporting_services' {
            Assert-WorkerShape $p @('instance')
            Assert-WorkerPattern $p.instance '\A[A-Za-z0-9_]{1,64}\z'
            return
        }
        'adfs' {
            # Every server of the farm, sorted: the change reaches all of them.
            Assert-WorkerShape $p @('nodes')
            Assert-WorkerPattern $p.nodes '\A[a-z0-9.,-]{3,2048}\z'
            $nodes = $p.nodes.Split(',')
            if ($nodes.Count -gt 32) { throw 'protocol_value' }
            for ($i = 0; $i -lt $nodes.Count; $i++) {
                Assert-WorkerDNS $nodes[$i]
                if (!$nodes[$i].Contains('.') -or ($i -gt 0 -and [string]::CompareOrdinal($nodes[$i - 1], $nodes[$i]) -ge 0)) { throw 'protocol_value' }
            }
            return
        }
        'http_sys_app' {
            Assert-WorkerShape $p @('address','port','app_id')
            if (Test-WorkerIpSelector $p.address) { if ((ConvertTo-WorkerCanonicalIp $p.address) -cne $p.address) { throw 'protocol_ip' } }
            else { Assert-WorkerDNS $p.address }
            Assert-WorkerPattern $p.port '\A[1-9][0-9]{0,4}\z'
            if ([int]$p.port -gt 65535) { throw 'protocol_port' }
            Assert-WorkerPattern $p.app_id '\A[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\z'
            return
        }
        'iis' { break }
        default { Assert-WorkerShape $p @(); return }
    }
    Assert-WorkerShape $p @('site','ip','port','hostname') @('option.iis_ssl_mode')
    Assert-WorkerPattern $p.site '\A[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}\z'
    Assert-WorkerPattern $p.port '\A[1-9][0-9]{0,4}\z'
    if ([int]$p.port -gt 65535) { throw 'protocol_port' }
    Assert-WorkerPattern $p.ip '\A(?:\*|[a-f0-9:.]{2,45})\z'
    if ($p.ip -cne '*' -and (ConvertTo-WorkerCanonicalIp $p.ip) -cne $p.ip) { throw 'protocol_ip' }
    if ($p.hostname -isnot [string] -or $p.hostname -cne '') { Assert-WorkerDNS $p.hostname }
    if ($p.Contains('option.iis_ssl_mode')) {
        Assert-WorkerPattern $p['option.iis_ssl_mode'] '\A(?:Auto|IP:port|SNI)\z'
        if ($p['option.iis_ssl_mode'] -ceq 'SNI' -and $p.hostname -ceq '') { throw 'protocol_value' }
    }
}
function Assert-WorkerKeyRequest($Request) {
    Assert-WorkerShape $Request @('job','key','subject','extensions')
    Assert-WorkerId $Request.job
    Assert-WorkerPattern $Request.key '\A(?:rsa-(?:2048|3072|4096)|ecdsa-p(?:256|384))\z'
    if ($Request.extensions -isnot [object[]] -or $Request.extensions.Length -ne 1) { throw 'protocol_value' }
    $ext = $Request.extensions[0]
    Assert-WorkerShape $ext @('id','value') @('critical')
    Assert-WorkerPattern $ext.id '\A2\.5\.29\.17\z'
    if ($ext.Contains('critical') -and $ext.critical -isnot [bool]) { throw 'protocol_value' }
    foreach ($value in @($Request.subject, $ext.value)) {
        Assert-WorkerPattern $value '\A[A-Za-z0-9+/]{1,21846}={0,2}\z'
        $bytes = [Convert]::FromBase64String($value)
        if ($bytes.Length -gt 16384 -or [Convert]::ToBase64String($bytes) -cne $value) { throw 'protocol_value' }
    }
}
function Assert-WorkerLease($Lease) {
    Assert-WorkerShape $Lease @('id','lease','lease_seconds','operation')
    Assert-WorkerId $Lease.id
    Assert-WorkerId $Lease.lease
    if ($Lease.lease_seconds -isnot [long] -or $Lease.lease_seconds -lt 1 -or $Lease.lease_seconds -gt $script:WorkerV1.Lease) { throw 'protocol_lease_time' }
    $op = $Lease.operation
    Assert-WorkerShape $op @('kind') @('fingerprint','bindings','binding','previous','password','artifact_token','replaces','dns','enrollment','initialize','root','request','local_key')
    Assert-WorkerPattern $op.kind '\A(?:inventory|create_request|import_pfx|bind|read_binding|dns_challenge|submit_csr|retrieve_request|adcs_directory|preflight_binding|initialize_binding|trust_root|read_root)\z'
    switch ($op.kind) {
        'inventory' {
            Assert-WorkerShape $op @('kind') @('fingerprint','bindings')
            if ($op.Contains('fingerprint')) { Assert-WorkerFingerprint $op.fingerprint }
            if ($op.Contains('bindings')) {
                if ($op.bindings -isnot [object[]] -or $op.bindings.Length -gt 32) { throw 'protocol_bindings' }
                $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                foreach ($b in $op.bindings) {
                    Assert-WorkerBinding $b
                    $key = Get-WorkerBindingKey $b
                    if (!$seen.Add($key)) { throw 'protocol_duplicate_binding' }
                }
            }
        }
        'create_request' {
            Assert-WorkerShape $op @('kind','request')
            Assert-WorkerKeyRequest $op.request
        }
        'import_pfx' {
            if ($op.Contains('local_key')) {
                Assert-WorkerShape $op @('kind','fingerprint','local_key','artifact_token')
                if ($op.local_key -isnot [bool] -or !$op.local_key) { throw 'protocol_value' }
            } else {
                # replaces: this one is for the mail services of Exchange, and stays out of their sight for now.
                Assert-WorkerShape $op @('kind','fingerprint','password','artifact_token') @('replaces')
                if ($op.Contains('replaces')) { Assert-WorkerFingerprint $op.replaces -Optional }
                Assert-WorkerSecret $op.password
            }
            Assert-WorkerFingerprint $op.fingerprint
            Assert-WorkerSecret $op.artifact_token
        }
        'bind' {
            Assert-WorkerShape $op @('kind','binding','fingerprint','previous')
            Assert-WorkerBinding $op.binding
            Assert-WorkerFingerprint $op.fingerprint -Optional
            Assert-WorkerFingerprint $op.previous -Optional
            if ($op.fingerprint -eq '' -and $op.previous -eq '') { throw 'protocol_no_selection' }
        }
        'submit_csr' { Assert-WorkerEnrollmentOperation $op }
        'retrieve_request' { Assert-WorkerEnrollmentOperation $op }
        'adcs_directory' { Assert-WorkerShape $op @('kind') }
        'read_binding' {
            Assert-WorkerShape $op @('kind','binding') @('fingerprint')
            Assert-WorkerBinding $op.binding
            # Asks whether the other servers of the farm have this certificate.
            if ($op.Contains('fingerprint')) {
                if ($op.binding.kind -cne 'adfs') { throw 'protocol_value' }
                Assert-WorkerFingerprint $op.fingerprint
            }
        }
        'preflight_binding' {
            # The first setup of a binding exists for LDAPS only.
            Assert-WorkerShape $op @('kind','binding') @('fingerprint')
            Assert-WorkerBinding $op.binding
            if ($op.binding.kind -cne 'ldaps') { throw 'protocol_value' }
            if ($op.Contains('fingerprint')) { Assert-WorkerFingerprint $op.fingerprint }
        }
        'initialize_binding' {
            Assert-WorkerShape $op @('kind','binding','fingerprint','previous','initialize')
            Assert-WorkerBinding $op.binding
            if ($op.binding.kind -cne 'ldaps') { throw 'protocol_value' }
            Assert-WorkerFingerprint $op.fingerprint
            Assert-WorkerFingerprint $op.previous -Optional
            Assert-WorkerPattern $op.initialize '\A(?:adopt_served|first_activation)\z'
            # adopt_served pins the served leaf itself; first_activation pins a leaf where none was served.
            if (($op.initialize -ceq 'adopt_served' -and $op.previous -cne $op.fingerprint) -or
                ($op.initialize -ceq 'first_activation' -and $op.previous -cne '')) { throw 'protocol_value' }
        }
        'trust_root' {
            Assert-WorkerShape $op @('kind','root')
            Assert-WorkerShape $op.root @('action','fingerprint') @('certificate')
            Assert-WorkerPattern $op.root.action '\A(?:install|remove)\z'
            Assert-WorkerFingerprint $op.root.fingerprint
            if (($op.root.action -ceq 'install') -ne $op.root.Contains('certificate')) { throw 'protocol_value' }
            if ($op.root.Contains('certificate')) { Assert-WorkerPattern $op.root.certificate '\A[A-Za-z0-9+/]{4,21848}={0,2}\z' }
        }
        'read_root' {
            Assert-WorkerShape $op @('kind','root')
            Assert-WorkerShape $op.root @('fingerprint')
            Assert-WorkerFingerprint $op.root.fingerprint
        }
        'dns_challenge' {
            Assert-WorkerShape $op @('kind','dns')
            Assert-WorkerDnsChallenge $op.dns
        }
    }
}
function ConvertFrom-WorkerUtc($Value) {
    Assert-WorkerPattern $Value '\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z\z'
    return [DateTimeOffset]::Parse($Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime
}
function ConvertTo-WorkerUtc([datetime] $Value) { $Value.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffffff'Z'", [Globalization.CultureInfo]::InvariantCulture) }
function ConvertTo-WorkerOrigin([string] $Value) {
    $origin = $null
    Assert-WorkerPattern $Value '\Ahttps://(?:[a-z0-9.-]+|\[[a-f0-9:]+\])(?::[0-9]{1,5})?/?\z'
    if (![Uri]::TryCreate($Value, [UriKind]::Absolute, [ref]$origin) -or $origin.Port -lt 1 -or $origin.UserInfo.Length -ne 0) { throw 'protocol_origin' }
    return $origin
}
function Get-WorkerSha256([byte[]] $Bytes) {
    $hash = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($hash.ComputeHash($Bytes)).Replace('-', '').ToLowerInvariant() }
    finally { $hash.Dispose() }
}
function Clear-WorkerSecrets($Value, [int] $Depth = 0) {
    # Disposes every secret holder in a decoded lease, wherever the decoder put it, so that a lease
    # refused, already seen or expired does not leave its password or token behind.
    if ($Depth -gt 12) { return }
    if ($Value -is [Vernimp.Windows.Secret]) { $Value.Dispose() }
    elseif ($Value -is [Collections.IDictionary]) { foreach ($item in @($Value.Values)) { Clear-WorkerSecrets $item ($Depth + 1) } }
    elseif ($Value -is [object[]]) { foreach ($item in $Value) { Clear-WorkerSecrets $item ($Depth + 1) } }
}
function New-WorkerSecret { return [Vernimp.Windows.Secret]::Generate() }
function Initialize-WorkerTls {
    if ('Vernimp.Windows.TlsValidation' -as [type]) { return }
    Add-Type -AssemblyName System.Net.Http
    $sources = @('TlsValidation.cs','Secrets.cs','HttpSys.cs','WindowsTargets.cs') | ForEach-Object { Join-Path $PSScriptRoot $_ }
    if ($PSVersionTable.PSEdition -eq 'Desktop') { Add-Type -Path $sources -ReferencedAssemblies 'System.dll','System.Core.dll','System.Net.Http.dll' }
    else { Add-Type -Path $sources }
}
function Read-WorkerRoot([string] $Path, [string] $Fingerprint) {
    Assert-WorkerFingerprint $Fingerprint
    $file = [IO.FileInfo]::new($Path)
    if (!$file.Exists -or $file.Length -gt 32768) { throw 'root_file' }
    $raw = [IO.File]::ReadAllBytes($file.FullName)
    $text = [Text.Encoding]::ASCII.GetString($raw)
    if ($text -cmatch '\A\s*-----BEGIN CERTIFICATE-----\s+([A-Za-z0-9+/=\r\n]+)\s+-----END CERTIFICATE-----\s*\z') { $raw = [Convert]::FromBase64String($Matches[1]) }
    # Reject PFX, alternate formats and trailing bytes before constructing a trusted object.
    if ((Get-WorkerSha256 $raw) -cne $Fingerprint -or [Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($raw) -ne 'Cert') { throw 'root_fingerprint' }
    $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($raw)
    if ((Get-WorkerSha256 $cert.RawData) -cne $Fingerprint -or $cert.Subject -cne $cert.Issuer) { $cert.Dispose(); throw 'root_certificate' }
    return $cert
}
# The server name of a tenant's root. An agent that trusts that root has to ask the server for it.
function Get-WorkerAgentRootName($Root) {
    if ($Root.Subject -cmatch '\ACN=(a[0-9a-f]{32}\.agents\.vernimp\.invalid)\z') { return $Matches[1] }
    return ''
}
# The root of the host's tenant, as the server offers it and identity.json keeps it.
function ConvertTo-WorkerAgentRoot($Value) {
    Assert-WorkerAgentRoot $Value
    $raw = [Convert]::FromBase64String($Value)
    if ([Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($raw) -ne 'Cert') { throw 'agent_root' }
    $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($raw)
    if ([Convert]::ToBase64String($cert.RawData) -cne $Value -or $cert.Subject -cne $cert.Issuer -or !(Get-WorkerAgentRootName $cert)) { $cert.Dispose(); throw 'agent_root' }
    return $cert
}
function Assert-WorkerAgentRoot($Value) {
    if ($Value -isnot [string] -or $Value.Length -gt 2730 -or $Value -cnotmatch '\A(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\z' -or !$Value) { throw 'agent_root' }
}
# Why a request got no answer, for the console and the tray: clock, certificate or connection.
function Get-WorkerRequestFailure($Context, [string] $Message) {
    if ($Message -cnotlike 'tls_certificate_*') { return 'connection' }
    if ($Message -ceq 'tls_certificate_validity' -and $Context['ClockOff'] -lt 0) { return 'clock' }
    return 'certificate'
}
function Test-WorkerVersionHeader([string[]] $Values) {
    # The server lists the versions it speaks: "1" or "2, 1". Each header line may
    # hold several, separated by commas, with optional spaces. Continue only when
    # 1 is among them. Any malformed entry refuses the response.
    $found = $false
    foreach ($line in $Values) {
        foreach ($entry in $line.Split(',')) {
            $version = $entry.Trim(' ', "`t")
            if ($version -cnotmatch '\A[0-9]{1,9}\z') { return $false }
            if ($version -ceq $script:WorkerV1.Version) { $found = $true }
        }
    }
    return $found
}
function Get-WorkerRequestCode([string[]] $Values) {
    # A poll may carry one short-lived request code for this device. A missing,
    # repeated or malformed header means none. The code never reaches a log.
    if ($null -eq $Values -or $Values.Count -ne 1 -or $Values[0] -cnotmatch '\A[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{10}\z') { return '' }
    return $Values[0]
}
function Assert-WorkerRequestTags($Tags, [string] $Route) {
    if ($Route -ceq 'certificate-requests') {
        Assert-WorkerPattern $Tags '\A[0-9a-f]{32}\z'
        return
    }
    if ($Route -cne 'poll') { throw 'protocol_field' }
    Assert-WorkerPattern $Tags '\A[0-9a-f]{32}(?:,[0-9a-f]{32}){0,7}\z'
    $seen = @{}
    foreach ($tag in $Tags.Split(',')) {
        if ($seen.ContainsKey($tag)) { throw 'protocol_field' }
        $seen[$tag] = $true
    }
}
# Checks the shape only. The agent knows the words (internal/requesttrack).
function Get-WorkerRequestDecisions([string[]] $Values, [string] $Tags) {
    if (!$Tags -or $null -eq $Values -or $Values.Count -ne 1 -or !$Values[0] -or $Values[0].Length -gt 335) { return '' }
    $keys = $Tags.Split(',')
    $pairs = $Values[0].Split(',')
    if ($keys.Count -ne $pairs.Count) { return '' }
    for ($i = 0; $i -lt $keys.Count; $i++) {
        if ($pairs[$i] -cnotmatch '\A([0-9a-f]{32})=[a-z]{1,8}\z' -or
            $Matches[1] -cne $keys[$i]) { return '' }
    }
    return $Values[0]
}
function Get-WorkerRequestStatus([string[]] $Values) {
    if ($null -eq $Values -or $Values.Count -ne 1 -or $Values[0] -cnotmatch '\A(none|pending|approved|declined)\z') { return '' }
    return $Values[0]
}
# A choice is a non-binding request hint, never a path, service command or binding.
function Get-WorkerRequestDestinations([string[]] $Values) {
    if ($null -eq $Values -or $Values.Count -ne 1 -or !$Values[0] -or $Values[0].Length -gt 128) { return '' }
    if ($Values[0] -cnotmatch '\Aauto(?:,windows_store)?(?:,windows_ldaps)?(?:,iis)?(?:,rdp_listener)?(?:,rdgw)?(?:,winrm_https)?(?:,sstp)?(?:,rds_role)?\z') { return '' }
    return $Values[0]
}
function Wait-WorkerHttp($Task, $Watch, [int] $BudgetMs) {
    $left = $BudgetMs - $Watch.ElapsedMilliseconds
    if ($left -le 0 -or !$Task.Wait([int]$left)) { throw 'transport_timeout' }
    return ,($Task.GetAwaiter().GetResult())
}
function New-WorkerCertificateRequest($Context, $Body, $RequestTags, $Proposal) {
    $destination = 'auto'
    if ($null -ne $Body) {
        if ($Body -isnot [string] -or !$Body -or $Body.Contains(',') -or
            !(Get-WorkerRequestDestinations @('auto,' + $Body)) -or
            $Body -cnotin ([string]$Context['RequestDestinations']).Split(',')) { throw 'protocol_field' }
        $destination = $Body
    }
    $request = @{ destination = $destination }
    if ($null -ne $Proposal) {
        Assert-WorkerRequestTags $RequestTags 'certificate-requests'
        Assert-WorkerFingerprint $Context['RequestScope']
        Assert-WorkerPattern $Proposal '\A(?:renewal|adoption):[0-9a-f]{64}\z'
        if ($destination -cin @('auto','windows_store')) { throw 'protocol_field' }
        $purpose, $selection = $Proposal.Split(':')
        $request.proposal = @{ purpose = $purpose; selection = $selection }
    }
    return $request
}

function Add-WorkerLocalKeyOffer($Context, $Headers) {
    # The first poll learns the server's rules. A rolled-back server ignores
    # this value even on the first poll after rollback.
    if ($Context['WindowsKeyRules']) { $Headers.Add('Vernimp-Local-Keys', 'windows-1') }
}
function Assert-WorkerLocalKeyRules($Context, $Operation) {
    if (!$Context['WindowsKeyRules'] -and ($Operation.kind -ceq 'create_request' -or
        $Operation.Contains('local_key'))) { throw 'protocol_value' }
}
# For the only request of a new process. On its first TLS connection Windows looks for new public roots on the
# internet before the server is checked. Without internet access that can take longer than one request may.
# Windows remembers the result, so ask again, but only when nothing was sent.
function Invoke-WorkerFirstRequest($Context, [string] $Route, $Body) {
    for ($try = 1; ; $try++) {
        try { return Invoke-WorkerRequest $Context $Route $Body }
        catch { if ($try -ge 3 -or $_.Exception.Message -cne 'transport_timeout' -or !$Context['NotSent']) { throw } }
    }
}
function Invoke-WorkerRequest($Context, [string] $Route, $Body, [string] $ReportBody, [int] $BudgetMs = 10000,
        [switch] $BinaryAgent, [string] $UpdateId, [switch] $RolledBack, [switch] $Committed, [switch] $RollbackRefused, [string] $RequestTags, $Proposal, [string] $AgentRoot) {
    $Context.NotSent = $false
    if ($null -ne $Proposal -and $Route -cne 'certificate-requests') { throw 'protocol_field' }
    $limit = 16384
    $success = switch -CaseSensitive ($Route) {
        'enrol'    { 202 }
        'claim'    { 200; 202 }
        'renew'    { 200 }
        'certificate-requests' {
            # Only the enrolled identity identifies this host. A 202 has no body.
            if ($ReportBody) { throw 'protocol_field' }
            $Body = New-WorkerCertificateRequest $Context $Body $RequestTags $Proposal
            202
        }
        'poll'     { $limit = 32768; 200; 204 }
        'artifact' { $limit = 2097152; 200 }
        'agent'    { $limit = 33554432; 200 }
        'agent_proof' { $limit = 2097152; 200 }
        'report'   { 204 }
        default    { throw 'protocol_route' }
    }
    # A request body with secrets is encoded in C#, straight to bytes. The report carries no secret.
    $bytes = if ($Route -cin @('agent','agent_proof')) { ,([byte[]]::new(0)) } elseif ($Route -eq 'report') { $script:WorkerUtf8.GetBytes($ReportBody) } else { [Vernimp.Windows.WireJson]::Encode($Body) }
    $handler = $null; $client = $null; $request = $null; $response = $null; $buffer = $null; $status = 0
    try {
        $requestLimit = switch ($Route) { 'enrol' { 16384 }; 'report' { 131072 }; default { 1024 } }
        if ($bytes.Length -gt $requestLimit) { throw 'protocol_request_size' }
        $handler = [Net.Http.HttpClientHandler]::new()
        $handler.AllowAutoRedirect = $false
        $handler.UseProxy = $false
        $handler.UseCookies = $false
        $handler.UseDefaultCredentials = $false
        $handler.ClientCertificateOptions = [Net.Http.ClientCertificateOption]::Manual
        $handler.SslProtocols = [Security.Authentication.SslProtocols]::Tls12
        $handler.MaxResponseHeadersLength = 16
        $pin = [Vernimp.Windows.TlsValidation]::new($Context.Root, (& $Context.Clock.Utc))
        $handler.ServerCertificateCustomValidationCallback = $pin.Callback
        if ($Route -cnotin @('enrol','claim')) {
            if ($null -eq $Context.Client) { throw 'identity_required' }
            [void]$handler.ClientCertificates.Add($Context.Client)
        }
        $client = [Net.Http.HttpClient]::new($handler)
        if ($Route -cin @('agent','agent_proof')) {
            Assert-WorkerAgentVersion $Body.version
            Assert-WorkerId $Body.lease
            # The publisher proof is relayed as received; the agent verifies it with its own pins.
            $agentPath = if ($Route -ceq 'agent') { '/worker/v1/agent/' } else { '/worker/v1/agent-proof/' }
            $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get, [Uri]::new($Context.Origin, $agentPath + $Body.version))
            $request.Headers.Add('Vernimp-Agent-Lease', $Body.lease)
        } else {
            $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Post, [Uri]::new($Context.Origin, '/worker/v1/' + $Route))
            $request.Content = [Net.Http.ByteArrayContent]::new($bytes)
            $request.Content.Headers.ContentType = [Net.Http.Headers.MediaTypeHeaderValue]::new('application/json')
        }
        # The name goes into the TLS handshake as well and is the one the certificate has to carry.
        $rootName = Get-WorkerAgentRootName $Context.Root
        if ($rootName) { $request.Headers.Host = $rootName }
        $request.Headers.Add('Vernimp-Worker-Version', $script:WorkerV1.Version)
        $request.Headers.Add('Vernimp-Agent-Time', (& $Context.Clock.Utc).ToString("yyyy-MM-ddTHH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture))
        if ($RequestTags) {
            Assert-WorkerRequestTags $RequestTags $Route
            $request.Headers.Add('Vernimp-Request-Tags', $RequestTags)
        }
        if ($Route -ceq 'poll') {
            $request.Headers.Add('Vernimp-Worker-Payload', $script:WorkerV1.Agent)
            Add-WorkerLocalKeyOffer $Context $request.Headers
            if ($BinaryAgent -and $Context['Directory']) {
                $roleReport = Split-WorkerRoleReport (Get-WorkerRoleReport $Context)
                $request.Headers.Add('Vernimp-Windows-Roles', $roleReport.Roles)
                if ($roleReport.Extra) { $request.Headers.Add('Vernimp-Windows-Extra-Roles', $roleReport.Extra) }
                if ($roleReport.Services) { $request.Headers.Add('Vernimp-Windows-Service-Roles', $roleReport.Services) }
                $request.Headers.Add('Vernimp-Trust-Roots', $(if (Test-WorkerRoleBlock $Context.Directory) { 'blocked' } else { 'on' }))
            }
            $request.Headers.Add('Vernimp-Agent-Enrollment', '1')
            $request.Headers.Add('Vernimp-Agent-Enrollment-Recovery', '1')
            if ($Context['Directory'] -and (Get-Command Get-WorkerEnrollmentPermission -CommandType Function -ErrorAction SilentlyContinue)) {
                $request.Headers.Add('Vernimp-Adcs-Permission', (Get-WorkerEnrollmentPermission $Context.Directory))
            }
            if (Get-Command Invoke-WorkerDnsChallenge -CommandType Function -ErrorAction SilentlyContinue) {
                $request.Headers.Add('Vernimp-Worker-DNS', '1')
            }
        }
        if ($Route -ceq 'poll' -and $BinaryAgent) {
            if ($AgentRoot) {
                Assert-WorkerPattern $AgentRoot '\A(?:ready|connection|certificate|clock|refused)\z'
                $request.Headers.Add('Vernimp-Agent-Root', $AgentRoot)
            }
            $request.Headers.Add('Vernimp-Agent-Update', '1')
            if ($UpdateId) {
                Assert-WorkerPattern $UpdateId '\Awau_[a-z0-9]{1,60}\z'
                $header = if ($RollbackRefused) { 'Vernimp-Agent-Rollback-Refused' } else { 'Vernimp-Agent-Update-ID' }
                $request.Headers.Add($header, $UpdateId)
            }
            if ($RolledBack) { $request.Headers.Add('Vernimp-Agent-Update-Result', 'rolled_back') }
            if ($Committed) { $request.Headers.Add('Vernimp-Agent-Update-Committed', '1') }
        }
        $watch = [Diagnostics.Stopwatch]::StartNew() # I/O timeout, not the operation lease clock
        try { $response = Wait-WorkerHttp ($client.SendAsync($request, [Net.Http.HttpCompletionOption]::ResponseHeadersRead)) $watch $BudgetMs }
        catch {
            # A session that loaded the code of an earlier version lacks Abandon. Then it is not known.
            $Context.NotSent = $null -ne $pin.PSObject.Methods['Abandon'] -and $pin.Abandon()
            if ($pin.Refusal) {
                if ($pin.Refusal -ceq 'tls_certificate_validity') { $Context.ClockOff = [long]$pin.ClockOff.TotalSeconds }
                throw $pin.Refusal
            }
            $failure = $_.Exception
            while ($null -ne $failure) {
                if ($failure -is [Net.Sockets.SocketException] -and $failure.SocketErrorCode -in @('ConnectionRefused','HostNotFound','NoData','NetworkUnreachable','HostUnreachable')) {
                    throw 'transport_not_connected'
                }
                $failure = $failure.InnerException
            }
            throw
        }
        $status = [int]$response.StatusCode
        # Every answer carries the time of the server. Identities allow for a small difference.
        $Context.ClockOff = 0
        if ($null -ne $response.Headers.Date) {
            $off = (& $Context.Clock.Utc) - $response.Headers.Date.UtcDateTime
            if ([Math]::Abs($off.TotalSeconds) -gt 300) { $Context.ClockOff = [long]$off.TotalSeconds }
        }
        if ($Route -ceq 'poll' -and $status -eq 200 -and $response.Headers.Contains('Vernimp-Agent-Enrollment')) {
            $enrollment = @($response.Headers.GetValues('Vernimp-Agent-Enrollment'))
            if ($enrollment.Count -eq 1 -and $enrollment[0] -ceq '1') { $limit = 81920 } # a request of 32 KiB with its allowed names
        }
        if ($status -ge 300 -and $status -lt 400) { throw 'transport_redirect' }
        if (!$response.Headers.Contains('Vernimp-Worker-Versions') -or !(Test-WorkerVersionHeader @($response.Headers.GetValues('Vernimp-Worker-Versions')))) { throw 'protocol_version' }
        $retry = 0
        if ($response.Headers.Contains('Retry-After')) {
            $delay = @($response.Headers.GetValues('Retry-After')) -join ','
            if ($delay -notmatch '\A[0-9]{1,9}\z') { throw 'protocol_retry_after' }
            $retry = [int]$delay
        }
        $sharedBinding = $false; $failureReason = $false; $failureDetail = $false; $bindingDiscovery = $false; $extendedDiscovery = $false
        $certificateDetails = $false; $certificateLabels = $false; $serviceCatalogue = $false; $policyNames = $false; $exchangeMail = $false; $exchangePlan = $false; $bindingInitialization = $false; $ldapsServedNames = $false; $ldapsSelectServed = $false; $legacyKey = $false; $heldBindings = $false
        $keyRules = $false
        if ($Route -ceq 'poll' -and $response.Headers.Contains('Vernimp-Worker-Features')) {
            foreach ($features in $response.Headers.GetValues('Vernimp-Worker-Features')) {
                $names = @($features.Split(',') | ForEach-Object { $_.Trim() })
                if ('windows-local-keys' -cin $names) { $keyRules = $true }
                if ('shared-binding' -cin $names) { $sharedBinding = $true }
                if ('binding-discovery' -cin $names) { $bindingDiscovery = $true }
                if ('extended-discovery' -cin $names) { $extendedDiscovery = $true }
                # Offered only with the lease of an explicit inspection's inventory.
                if ('certificate-details' -cin $names) { $certificateDetails = $true }
                if ('certificate-labels' -cin $names) { $certificateLabels = $true }
                if ('service-catalogue' -cin $names) { $serviceCatalogue = $true }
                if ('service-policy-names' -cin $names) { $policyNames = $true }
                if ('service-exchange' -cin $names) { $exchangeMail = $true }
                if ('exchange-plan' -cin $names) { $exchangePlan = $true }
                # Offered only with the lease of a preflight_binding or initialize_binding.
                if ('binding-initialization' -cin $names) { $bindingInitialization = $true }
                if ('ldaps-served-names' -cin $names) { $ldapsServedNames = $true }
                if ('ldaps-select-served' -cin $names) { $ldapsSelectServed = $true }
                # Offered with an import whose certificate a service with a classic key provider also uses.
                if ('legacy-key' -cin $names) { $legacyKey = $true }
                # Offered with an import for the mail services of Exchange, which would use it before it was checked.
                # Offered with an inventory of bindings: a service that is held does not fail the others.
                if ('held-bindings' -cin $names) { $heldBindings = $true }
                if ('failure-reason' -cin $names) { $failureReason = $true }
                if ('failure-detail' -cin $names) { $failureDetail = $true }
            }
        }
        $answer = @{ Status = $status; RetryAfter = $retry; Value = $null; SharedBinding = $sharedBinding; FailureReason = $failureReason; FailureDetail = $failureDetail
            BindingDiscovery = $bindingDiscovery; ExtendedDiscovery = $extendedDiscovery; CertificateDetails = $certificateDetails; BindingInitialization = $bindingInitialization; Mode = ''; ConsoleUrl = ''; UpdatePolicy = ''; UpdateAck = ''; AgentSha256 = ''; RollbackOverrideSha256 = ''
            CertificateLabels = $certificateLabels; ServiceCatalogue = $serviceCatalogue; PolicyNames = $policyNames; Exchange = $exchangeMail; ExchangePlan = $exchangePlan; LdapsServedNames = $ldapsServedNames; LdapsSelectServed = $ldapsSelectServed; LegacyKey = $legacyKey; HeldBindings = $heldBindings; RequestCode = '' }
        if ($Route -ceq 'poll' -and $status -in @(200,204)) {
            $Context.WindowsKeyRules = $keyRules
            $Context.PollDate = if ($null -ne $response.Headers.Date) { $response.Headers.Date.UtcDateTime }
            if ($RequestTags -and $response.Headers.Contains('Vernimp-Request-Decisions')) {
                $answer.RequestDecisions = Get-WorkerRequestDecisions @($response.Headers.GetValues('Vernimp-Request-Decisions')) $RequestTags
            }
            if ($BinaryAgent -and $response.Headers.Contains('Vernimp-Request-Status')) {
                $answer.RequestStatus = Get-WorkerRequestStatus @($response.Headers.GetValues('Vernimp-Request-Status'))
            }
            if ($BinaryAgent -and $response.Headers.Contains('Vernimp-Windows-Roles')) {
                $roles = @($response.Headers.GetValues('Vernimp-Windows-Roles'))
                if ($roles.Count -ne 1 -or !(Test-WorkerRoleSet $roles[0])) { throw 'protocol_field' }
                $answer.ConsoleRoles = $roles[0]
            }
            if ($response.Headers.Contains('Vernimp-Worker-Mode')) {
                $modes = @($response.Headers.GetValues('Vernimp-Worker-Mode'))
                if ($modes.Count -eq 1 -and $modes[0] -cin @('inspect','deliver')) { $answer.Mode = $modes[0] }
            }
            if ($response.Headers.Contains('Vernimp-Console-URL')) {
                $urls = @($response.Headers.GetValues('Vernimp-Console-URL'))
                if ($urls.Count -eq 1 -and $urls[0].Length -le 512) { $answer.ConsoleUrl = $urls[0] }
            }
            if ($response.Headers.Contains('Vernimp-Request-Code')) {
                $answer.RequestCode = Get-WorkerRequestCode @($response.Headers.GetValues('Vernimp-Request-Code'))
                if ($BinaryAgent -and $answer.RequestCode -and $response.Headers.Contains('Vernimp-Request-Destinations')) {
                    $answer.RequestDestinations = Get-WorkerRequestDestinations @($response.Headers.GetValues('Vernimp-Request-Destinations'))
                    if ($answer.RequestDestinations -and $response.Headers.Contains('Vernimp-Request-Inventory')) {
                        $scope = @($response.Headers.GetValues('Vernimp-Request-Inventory'))
                        if ($scope.Count -eq 1 -and $scope[0] -cmatch '\A[0-9a-f]{64}\z') { $answer.RequestScope = $scope[0] }
                    }
                }
            }
            if ($BinaryAgent -and $AgentRoot -and $response.Headers.Contains('Vernimp-Agent-Root')) {
                $roots = @($response.Headers.GetValues('Vernimp-Agent-Root'))
                if ($roots.Count -eq 1 -and $roots[0].Length -le 4096) { $answer.AgentRoot = $roots[0] }
            }
            if ($BinaryAgent -and $response.Headers.Contains('Vernimp-Agent-Update-Policy')) {
                $policies = @($response.Headers.GetValues('Vernimp-Agent-Update-Policy'))
                if ($policies.Count -eq 1 -and $policies[0] -cin @('off','manual','automatic')) { $answer.UpdatePolicy = $policies[0] }
            }
            if ($BinaryAgent -and $status -eq 200 -and $response.Headers.Contains('Vernimp-Agent-Rollback-Override')) {
                $overrides = @($response.Headers.GetValues('Vernimp-Agent-Rollback-Override'))
                if ($overrides.Count -eq 1 -and $overrides[0] -cmatch '\A[0-9a-f]{64}\z') { $answer.RollbackOverrideSha256 = $overrides[0] }
            }
            if ($BinaryAgent -and $UpdateId -and $response.Headers.Contains('Vernimp-Agent-Update-Ack')) {
                $acks = @($response.Headers.GetValues('Vernimp-Agent-Update-Ack'))
                if ($acks.Count -eq 1 -and $acks[0] -ceq $UpdateId) { $answer.UpdateAck = $acks[0] }
            }
        }
        if ($Route -cne 'certificate-requests' -and $status -ne 204 -and $status -in $success) {
            $type = $response.Content.Headers.ContentType
            $expected = if ($Route -cin @('artifact','agent')) { 'application/octet-stream' } else { 'application/json' }
            if ($null -eq $type -or $type.MediaType -ine $expected -or ($type.CharSet -and $type.CharSet -ine 'utf-8') -or $response.Content.Headers.ContentEncoding.Count -ne 0) { throw 'protocol_content_type' }
            if ($response.Content.Headers.ContentLength -gt $limit) { throw 'protocol_size' }
            $stream = Wait-WorkerHttp ($response.Content.ReadAsStreamAsync()) $watch $BudgetMs
            $buffer = [byte[]]::new($limit + 1)
            $used = 0
            do {
                $n = Wait-WorkerHttp ($stream.ReadAsync($buffer, $used, $buffer.Length - $used)) $watch $BudgetMs
                $used += $n
                if ($used -gt $limit) { throw 'protocol_size' }
            } while ($n -ne 0)
            if ($Route -ceq 'agent') {
                if (!$response.Headers.Contains('Vernimp-Agent-SHA256')) { throw 'protocol_agent_hash' }
                $hashes = @($response.Headers.GetValues('Vernimp-Agent-SHA256'))
                if ($hashes.Count -ne 1) { throw 'protocol_agent_hash' }
                Assert-WorkerFingerprint $hashes[0]
                $answer.AgentSha256 = $hashes[0]
            }
            if ($Route -cin @('artifact','agent','agent_proof')) {
                if ($used -eq 0) { throw 'protocol_size' }
                $answer.Value = [byte[]]::new($used)
                [Array]::Copy($buffer, $answer.Value, $used)
            } else {
                $json = [byte[]]::new($used)
                try { [Array]::Copy($buffer, $json, $used); $answer.Value = ConvertFrom-WorkerJson $json }
                finally { [Array]::Clear($json, 0, $json.Length) }
                if ($Route -ceq 'poll') { Assert-WorkerLocalKeyRules $Context $answer.Value.operation }
            }
        }
        return $answer
    } catch {
        if ($BinaryAgent -and $Route -ceq 'poll' -and $status -eq 200) { throw 'binary_poll_payload_invalid' }
        throw
    } finally {
        if ($null -ne $response) { $response.Dispose() }
        if ($null -ne $request) { $request.Dispose() }
        if ($null -ne $client) { $client.Dispose() } elseif ($null -ne $handler) { $handler.Dispose() }
        if ($null -ne $buffer) { [Array]::Clear($buffer, 0, $buffer.Length) }
        [Array]::Clear($bytes, 0, $bytes.Length)
    }
}
