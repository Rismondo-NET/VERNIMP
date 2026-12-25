# Read-only catalogue of Windows services that use certificates (feature service-catalogue). It
# reports where a certificate is configured and when it expires. It never writes, starts, stops or
# reconfigures anything, never reads a private key or a password, and runs no command, path or
# query that came from the console. A place is a display label only, never an operation selector.
#
# Every service is read on its own: a service that fails cannot hide another one. States:
#   read         the certificate configuration was read completely
#   partial      part of it could not be read or matched to a local certificate
#   present      installed, but this agent has no supported way to read its certificate
#   truncated    more entries than the report may carry
#   unavailable  installed, or not ruled out, and its configuration could not be read
# A service that is not installed is left out. The server accepts exactly these names and states
# (internal/workerchan/service_catalogue.go).
$script:WorkerServiceCatalogue = @(
    'iis_ftp','iis_ccs','wmsvc','wsus','mecm','rd_web','adcs_web','storefront',
    'reporting_services','wap','direct_access','http_sys_app','nps','sql_server','hyperv_replica','smb_quic',
    'ikev2','admin_center','entra_connector','entra_connect','prtg','horizon','veeam','citrix_broker',
    'web_hosting_store','service_stores','exchange'
)
$script:WorkerServiceUses = 24
$script:WorkerServiceBytes = 16384

# HTTP.sys application IDs with a known owner. Everything else is an application of its own. The
# DirectAccess ID (IP-HTTPS) has no Microsoft reference; here it can only keep an entry from being
# offered as an application of its own.
$script:WorkerHttpSysOwners = @{
    '4dc3e181-e14b-4a21-b022-59fc669b0914' = 'iis'
    'afebb9ad-9b97-4a91-9ab5-daf4d59122f6' = 'winrm_https'
    'ba195980-cd49-458b-9e23-c84ee0adcd75' = 'sstp'
    '5d89a20c-beab-4389-9447-324788eb944a' = 'adfs'
    'f955c070-e044-456c-ac00-e9e4275b3f04' = 'wap'
    '5d8e2743-ef20-4d38-8751-7e400f200e65' = 'direct_access'
}

function Get-WorkerRegistryValue([string] $Path, [string] $Name) {
    # HKEY_LOCAL_MACHINE only, 64-bit view, read-only. $null: the key or value does not exist.
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        $key = $base.OpenSubKey($Path, $false)
        if ($null -eq $key) { return $null }
        try { return ,$key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } finally { $key.Dispose() }
    } finally { $base.Dispose() }
}
function Get-WorkerRegistryStamp([string] $Path) {
    # The time of the last write to this key or one of its values, as digits. Subkeys do not count.
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        $key = $base.OpenSubKey($Path, $false)
        if ($null -eq $key) { throw 'operation_failed' }
        try { return [string][Vernimp.Windows.RegistryKeyTime]::Read($key.Handle) } finally { $key.Dispose() }
    } finally { $base.Dispose() }
}
function Get-WorkerRegistryNames([string] $Path, [switch] $Values) {
    # Subkey names, or value names with -Values. $null: the key does not exist.
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        $key = $base.OpenSubKey($Path, $false)
        if ($null -eq $key) { return $null }
        try { $names = if ($Values) { $key.GetValueNames() } else { $key.GetSubKeyNames() }; return $names } finally { $key.Dispose() }
    } finally { $base.Dispose() }
}
function New-WorkerReadBudget([scriptblock] $TimeLeft, [double] $Seconds = 20) {
    # One total for all management queries of a step. $TimeLeft gives the seconds the lease still has.
    $start = [double](& $TimeLeft)
    return @{ TimeLeft = $TimeLeft; Stop = $start - [Math]::Min($Seconds, $start) }
}
function Get-WorkerReadTimeout($Budget) {
    $left = [Math]::Floor([double](& $Budget.TimeLeft) - $Budget.Stop)
    if ($left -lt 1) { throw 'operation_failed' }
    return [int][Math]::Min(8, $left)
}
function Get-WorkerServiceCim([ValidateSet('hyperv_replica','smb_quic')] [string] $Service, $Budget) {
    # Nothing when this Windows edition has no such class.
    $namespace, $class = switch ($Service) {
        'hyperv_replica' { 'root/virtualization/v2'; 'Msvm_ReplicationServiceSettingData' }
        'smb_quic' { 'root/Microsoft/Windows/SMB'; 'MSFT_SmbServerCertificateMapping' }
    }
    try { return (Get-CimInstance -Namespace $namespace -ClassName $class -OperationTimeoutSec (Get-WorkerReadTimeout $Budget) -ErrorAction Stop) }
    catch {
        # 3 invalid namespace, 5 invalid class
        if ($_.Exception.PSObject.Properties['NativeErrorCode'] -and [int]$_.Exception.NativeErrorCode -in @(3, 5)) { return }
        throw
    }
}
function Get-WorkerReportServerConfigs($Budget) {
    # Reporting Services publishes one namespace per instance and version. A list that was cut off would
    # hide a report server on the same port, so it is an error.
    $all = { param([int] $Limit) $names = @($input); if ($names.Count -gt $Limit) { throw 'binding_service_too_many' }; $names }
    $root = 'root/Microsoft/SqlServer/ReportServer'
    $names = { param($Namespace, $Pattern)
        foreach ($row in @(Get-CimInstance -Namespace $Namespace -ClassName __NAMESPACE -OperationTimeoutSec (Get-WorkerReadTimeout $Budget) -ErrorAction Stop)) {
            if ([string]$row.Name -cmatch $Pattern) { [string]$row.Name }
        }
    }
    foreach ($instance in @(& $names $root '\ARS_[A-Za-z0-9_]{1,64}\z' | & $all 8)) {
        foreach ($version in @(& $names "$root/$instance" '\A[vV][0-9]{1,3}\z' | & $all 4)) {
            $namespace = "$root/$instance/$version/Admin"
            foreach ($config in @(Get-CimInstance -Namespace $namespace -ClassName MSReportServer_ConfigurationSetting -OperationTimeoutSec (Get-WorkerReadTimeout $Budget) -ErrorAction Stop)) {
                @{ Instance = $instance.Substring(3); Config = $config }
            }
        }
    }
}
function Invoke-WorkerReportServerMethod($Server, [string] $Method, [hashtable] $Arguments, $Budget) {
    $answer = Invoke-CimMethod -InputObject $Server.Config -MethodName $Method -Arguments ($Arguments + @{ Lcid = [int]1033 }) -OperationTimeoutSec (Get-WorkerReadTimeout $Budget) -ErrorAction Stop
    if ([int]$answer.HRESULT -ne 0) { throw 'operation_failed' }
    return $answer
}
function Get-WorkerReportServerBindings($Budget, $Servers = (Get-WorkerReportServerConfigs $Budget)) {
    foreach ($server in $Servers) {
        $list = Invoke-WorkerReportServerMethod $server 'ListSSLCertificateBindings' @{} $Budget
        for ($i = 0; $i -lt [int]$list.Length; $i++) {
            @{ Instance = $server.Instance; Application = [string]$list.Application[$i]; Hash = [string]$list.CertificateHash[$i]
                Address = [string]$list.IPAddress[$i]; Port = [int]$list.Port[$i] }
        }
    }
}
function Test-WorkerReportServer {
    # Up to 2016 an instance is a registry name. Reporting Services 2017 and later and Power BI
    # Report Server have fixed service names. All of them answer the same management class.
    if (@(Get-WorkerRegistryNames 'SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\RS' -Values | Where-Object { $_ }).Count -gt 0) { return $true }
    return ($null -ne (Get-WorkerLocalService 'SQLServerReportingServices') -or $null -ne (Get-WorkerLocalService 'PowerBIReportServer'))
}
function Get-WorkerManagementServicePort {
    $port = Get-WorkerRegistryValue 'SOFTWARE\Microsoft\WebManagement\Server' 'Port'
    if ($port -isnot [int] -or $port -lt 1 -or $port -gt 65535) { return 8172 }
    return $port
}
function Get-WorkerServicePorts([scriptblock] $TimeLeft) {
    # Ports of installed services that keep their own copy of the HTTP.sys selection.
    if ($null -ne (Get-WorkerLocalService 'WMSvc')) { Get-WorkerManagementServicePort }
    if (Test-WorkerReportServer) { foreach ($row in @(Get-WorkerReportServerBindings (New-WorkerReadBudget $TimeLeft))) { [int]$row.Port } }
}
function Get-WorkerIisFtpSettings($Site) {
    $ssl = $Site.GetChildElement('ftpServer').GetChildElement('security').GetChildElement('ssl')
    return @{ Hash = [string]$ssl.GetAttributeValue('serverCertHash'); Store = [string]$ssl.GetAttributeValue('serverCertStoreName') }
}
function Get-WorkerNpsPolicies {
    # The policy file also holds shared secrets. Read it in place, keep nothing but the EAP
    # configurations and the names of their policies, and never write, copy or report any other part.
    $path = [IO.Path]::Combine([Environment]::SystemDirectory, 'ias\ias.xml')
    if ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint) { throw 'operation_failed' }
    if ([IO.FileInfo]::new($path).Length -gt 16777216) { throw 'operation_failed' }
    return Find-WorkerNpsPolicies (ConvertTo-WorkerNpsConfig ([IO.File]::ReadAllBytes($path)))
}
function ConvertTo-WorkerNpsConfig([byte[]] $Bytes) {
    # Only text that gives the same bytes again: a character that was replaced while it was read would be
    # written back into a part of the configuration that is not ours.
    $encoding = if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) { [Text.UnicodeEncoding]::new($false, $true, $true) }
        elseif ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFE -and $Bytes[1] -eq 0xFF) { [Text.UnicodeEncoding]::new($true, $true, $true) }
        else { [Text.UTF8Encoding]::new(($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF), $true) }
    $skip = $encoding.GetPreamble().Length
    $config = @{ Text = $encoding.GetString($Bytes, $skip, $Bytes.Length - $skip); Encoding = $encoding }
    if ((Get-WorkerSha256 (ConvertFrom-WorkerNpsConfig $config)) -cne (Get-WorkerSha256 $Bytes)) { throw 'operation_failed' }
    return $config
}
function ConvertFrom-WorkerNpsConfig($Config) {
    $mark = $Config.Encoding.GetPreamble(); $body = $Config.Encoding.GetBytes($Config.Text)
    $bytes = [byte[]]::new($mark.Length + $body.Length)
    $mark.CopyTo($bytes, 0); $body.CopyTo($bytes, $mark.Length)
    return ,$bytes
}
# The one form of an EAP configuration that is known to survive a change of its certificate: Protected
# EAP (25), twice the length of the rest, one certificate as a length of 20 and its SHA-1 hash. NPS also
# imports a wrong one without a word, and then rejects every client. The bytes after the hash are the inner
# method, fast reconnect, cryptobinding and more: choices of the administrator, with different values on
# different servers. They are not compared with anything and never changed.
$script:WorkerNpsBlock = '(?i)\A19(?:00){15}(?<size>[0-9a-f]{2})00000002000000\k<size>0000000100000014000000(?<hash>[0-9a-f]{40})(?<rest>(?:[0-9a-f]{2})+)\z'
function Find-WorkerNpsPolicies($Config) {
    # One row for each policy with an EAP configuration, from the text of ias.xml or of an export. The
    # text comes in a table, because the log of a command shows a string but not what a table holds.
    #   place   the name as every server can show it. name: the exact one, which alone selects a policy
    #   found   every hash that can be a certificate. It can also be a trusted root
    #   hash    the server certificate, only if the agent can change it. at: its place in the text
    #   manual  why it cannot: form (of the policy), or name (one that cannot be sent)
    $document = [Xml.XmlDocument]::new(); $document.XmlResolver = $null
    $settings = [Xml.XmlReaderSettings]::new(); $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $reader = [Xml.XmlReader]::Create([IO.StringReader]::new($Config.Text), $settings)
    try { $document.Load($reader) } finally { $reader.Dispose() }
    $nodes = @($document.SelectNodes("//*[local-name()='msEAPConfiguration']"))
    $values = @(Get-WorkerNpsValues $Config)
    # Without the same number of both, a place in the text cannot be told.
    if ($nodes.Count -ne $values.Count) { throw 'operation_failed' }
    $rows = [Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $nodes.Count; $i++) {
        $value = $nodes[$i].InnerText
        if ($value.Trim() -ceq '') { continue }
        $owner = $nodes[$i].SelectSingleNode('ancestor::*[@name][1]')
        $name = if ($null -eq $owner) { 'EAP' } else { $owner.GetAttribute('name') }
        $network = $null -ne $nodes[$i].SelectSingleNode("parent::*[local-name()='Properties']/parent::*[@name]/parent::*[local-name()='Children']/parent::*[local-name()='RadiusProfiles']")
        $row = @{ place = ConvertTo-WorkerServicePlace $(if ($network) { "Network policy $name" } else { "Policy $name" }); network = $network; name = $name
            found = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal); hash = ''; at = 0; manual = 'form' }
        foreach ($match in [regex]::Matches($value, '(?i)(?=14000000([0-9a-f]{40}))')) {
            # Two characters are one byte. Skip a match in the middle of a byte.
            if ($match.Index % 2 -eq 0) { [void]$row.found.Add($match.Groups[1].Value.ToUpperInvariant()) }
        }
        $known = [regex]::Match($value, $script:WorkerNpsBlock)
        if ($network -and $values[$i].plain -and $known.Success -and $value.Length -eq 2 * (20 + [Convert]::ToInt32($known.Groups['size'].Value, 16)) -and $row.found.Count -eq 1 -and !$known.Groups['rest'].Value.Contains('14000000')) {
            # What stands in the text is the value itself, or the place is not known.
            if ([string]::CompareOrdinal($Config.Text, $values[$i].at, $value + '</', 0, $value.Length + 2) -ne 0) { throw 'operation_failed' }
            $row.hash = $known.Groups['hash'].Value.ToUpperInvariant()
            $row.at = $values[$i].at + $known.Groups['hash'].Index
        }
        $rows.Add($row)
    }
    # Two policies with one name: which one is meant cannot be told. Names are the same only character by character.
    $names = [Collections.Generic.Dictionary[string,int]]::new([StringComparer]::Ordinal)
    foreach ($row in $rows) { if ($row.network) { $names[$row.name] = 1 + $(if ($names.ContainsKey($row.name)) { $names[$row.name] } else { 0 }) } }
    foreach ($row in $rows) {
        if ($row.network -and $names[$row.name] -gt 1) { $row.hash = '' }
        if ($row.hash) { $row.manual = '' }
        if ($row.hash -and !(Test-WorkerPolicyName $row.name)) { $row.hash = ''; $row.manual = 'name' }
    }
    return @($rows)
}
function Get-WorkerNpsValues($Config) {
    # Where the value of each EAP configuration begins in the text. plain: it is one piece of text. With a
    # comment, a CDATA section or an entity inside, its characters do not stand there as they are read.
    $starts = [Collections.Generic.List[int]]::new(); $starts.Add(0)
    foreach ($end in [regex]::Matches($Config.Text, '\r\n|\n|\r')) { $starts.Add($end.Index + $end.Length) }
    $reader = [Xml.XmlTextReader]::new([IO.StringReader]::new($Config.Text))
    try {
        $reader.DtdProcessing = [Xml.DtdProcessing]::Prohibit; $reader.XmlResolver = $null; $reader.Normalization = $false
        while ($reader.ReadToFollowing('msEAPConfiguration')) {
            $value = @{ at = 0; plain = $false }
            if (!$reader.IsEmptyElement) {
                $depth = $reader.Depth; $parts = 0
                while ($reader.Read() -and $reader.Depth -gt $depth) {
                    $parts++
                    if ($parts -gt 1) { $value.plain = $false; continue }
                    $value.at = $starts[$reader.LineNumber - 1] + $reader.LinePosition - 1
                    $value.plain = $reader.NodeType -eq [Xml.XmlNodeType]::Text -and
                        [string]::CompareOrdinal($Config.Text, $value.at, $reader.Value + '</', 0, $reader.Value.Length + 2) -eq 0
                }
            }
            $value
        }
    } finally { $reader.Dispose() }
}
function Get-WorkerServiceStorePath([string] $Service) { return "SOFTWARE\Microsoft\Cryptography\Services\$Service\SystemCertificates\My\Certificates" }
function Read-WorkerServiceStoreCertificate([string] $Service, [string] $Thumbprint) {
    # A serialized public store element. It can name a key container; the key is never opened.
    $blob = Get-WorkerRegistryValue ((Get-WorkerServiceStorePath $Service) + '\' + $Thumbprint) 'Blob'
    if ($blob -isnot [byte[]] -or $blob.Length -gt 65536) { throw 'operation_failed' }
    return [Security.Cryptography.X509Certificates.X509Certificate2]::new($blob)
}
function Read-WorkerSmallFile([string] $Path) {
    # No reparse point anywhere on the path, and at most 64 KiB.
    for ($entry = $Path; $entry; $entry = [IO.Path]::GetDirectoryName($entry)) {
        if ([IO.File]::GetAttributes($entry) -band [IO.FileAttributes]::ReparsePoint) { throw 'operation_failed' }
    }
    $buffer = [byte[]]::new(65537); $length = 0
    $stream = [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        while ($length -lt $buffer.Length -and ($count = $stream.Read($buffer, $length, $buffer.Length - $length)) -gt 0) { $length += $count }
    } finally { $stream.Dispose() }
    if ($length -eq 0 -or $length -gt 65536) { throw 'operation_failed' }
    $bytes = [byte[]]::new($length)
    [Array]::Copy($buffer, $bytes, $length)
    return ,$bytes
}
function Read-WorkerPublicCertificateFile([string] $Path) {
    # A certificate only: a file with a private key is not opened as one.
    $bytes = Read-WorkerSmallFile $Path
    if ([Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($bytes) -ne [Security.Cryptography.X509Certificates.X509ContentType]::Cert) { throw 'operation_failed' }
    return [Security.Cryptography.X509Certificates.X509Certificate2]::new($bytes)
}
function Test-WorkerFolder([string] $Path) { return [IO.Directory]::Exists($Path) }
function Get-WorkerConnectorTrust {
    # Which certificate the Entra private network connector uses: its thumbprint, and whether that is
    # the one it renewed itself, in the store of its account (Network Service), or the first one, in
    # the store of the computer. Versions before 1.5.3829.0 used the second folder.
    $base = [IO.Path]::Combine([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData), 'Microsoft')
    $folder = [IO.Path]::Combine($base, 'Microsoft Entra Private Network Connector')
    if (!(Test-WorkerFolder $folder)) { $folder = [IO.Path]::Combine($base, 'Microsoft AAD Application Proxy Connector') }
    $settings = [Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $file = [IO.MemoryStream]::new((Read-WorkerSmallFile ([IO.Path]::Combine($folder, 'Config\TrustSettings.xml'))))
    try {
        $reader = [Xml.XmlReader]::Create($file, $settings)
        try {
            $document = [Xml.XmlDocument]::new()
            $document.XmlResolver = $null
            $document.Load($reader)
        } finally { $reader.Dispose() }
    } finally { $file.Dispose() }
    # Exactly one record, with both fields in it. Halves of two records name nothing.
    $records = $document.SelectNodes("//*[local-name()='CloudProxyTrust']")
    if ($records.Count -ne 1) { throw 'operation_failed' }
    $thumbprint, $user = foreach ($name in @('Thumbprint', 'IsInUserStore')) {
        $nodes = $records[0].SelectNodes("*[local-name()='$name']")
        if ($nodes.Count -ne 1 -or $nodes[0].SelectNodes('*').Count) { throw 'operation_failed' }
        $nodes[0].InnerText.Trim()
    }
    if ($thumbprint -cnotmatch '\A[0-9A-Fa-f]{40}\z' -or $user -inotmatch '\A(?:true|false)\z') { throw 'operation_failed' }
    return @{ Thumbprint = $thumbprint.ToUpperInvariant(); User = $user -ieq 'true' }
}
function Read-WorkerNetworkServiceCertificate([string] $Thumbprint) {
    # The personal store of an account is a folder of serialized public store elements. Such an
    # element can name a key container; the key is never opened.
    $profilePath = [Environment]::ExpandEnvironmentVariables([string](Get-WorkerRegistryValue 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-20' 'ProfileImagePath'))
    if ($profilePath -cnotmatch '\A[A-Za-z]:\\[^"<>|?*]{1,200}\z') { throw 'operation_failed' }
    $bytes = Read-WorkerSmallFile ([IO.Path]::Combine($profilePath, 'AppData\Roaming\Microsoft\SystemCertificates\My\Certificates', $Thumbprint))
    if ([Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($bytes) -ne [Security.Cryptography.X509Certificates.X509ContentType]::SerializedCert) { throw 'operation_failed' }
    $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($bytes)
    if ($cert.Thumbprint -cne $Thumbprint) { $cert.Dispose(); throw 'operation_failed' }
    return $cert
}
function Get-WorkerPrtgCertificate {
    # The public certificate only. prtg.key in the same folder is never opened.
    $image = [string](Get-WorkerRegistryValue 'SYSTEM\CurrentControlSet\Services\PRTGCoreService' 'ImagePath')
    if ($image -cnotmatch '\A"?([A-Za-z]:\\[^"<>|?*]{1,200}\\)[^\\"<>|?*]{1,64}\.exe"?(?:\s|\z)') { throw 'operation_failed' }
    $folder = $Matches[1]
    if ([IO.DriveInfo]::new($folder.Substring(0, 1)).DriveType -ne [IO.DriveType]::Fixed) { throw 'operation_failed' }
    foreach ($candidate in @($folder, [IO.Path]::GetFullPath([IO.Path]::Combine($folder, '..')))) {
        $path = [IO.Path]::GetFullPath([IO.Path]::Combine($candidate, 'cert\prtg.crt'))
        if ([IO.File]::Exists($path)) { return (Read-WorkerPublicCertificateFile $path) }
    }
    throw 'operation_failed'
}

function ConvertTo-WorkerServicePlace([string] $Text) {
    # A site or instance name may hold characters outside the label alphabet. This is only a label.
    $label = ($Text -creplace '[^a-zA-Z0-9 ._:\[\]*()-]', '_').Trim()
    if ($label.Length -gt 200) { $label = $label.Substring(0, 200).Trim() }
    if (!$label) { return 'Unnamed' }
    return $label
}
function Set-WorkerServicePartial($Scan) { if ($Scan.state -ceq 'read') { $Scan.state = 'partial' } }
function Add-WorkerServiceUse($Scan, [string] $Place, $Certificate = $null, [string] $Thumbprint = '', [string] $Store = '', [string] $Note = '', $Policy = $null, [string] $Names = '') {
    if ($Scan.rows.Count -ge $script:WorkerServiceUses) { $Scan.state = 'truncated'; return }
    $row = [ordered]@{ place = ConvertTo-WorkerServicePlace $Place }
    if ($null -eq $Certificate -and $Thumbprint) {
        $key = ($Thumbprint -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
        $found = @(if ($key.Length -eq 40) { Get-WorkerServiceCertificates $Scan $Store | Where-Object Thumbprint -CEQ $key })
        if ($found.Count -eq 1) { $Certificate = $found[0] }
        else {
            # Configured, but no single local certificate has this thumbprint.
            $Note = 'missing'
            Set-WorkerServicePartial $Scan
        }
    }
    if ($null -ne $Certificate) {
        $row.fingerprint = Get-WorkerSha256 $Certificate.RawData
        if ($Certificate.NotAfter.ToUniversalTime().Year -ge 1900) { $row.not_after = ConvertTo-WorkerUtc $Certificate.NotAfter }
    }
    if ($Note) { $row.note = $Note }
    # What the settings of Exchange name, if nobody saw a certificate. Only text to show.
    if ($Names) { $row.names = ($Names -creplace '[\p{C}\p{Zl}\p{Zp}\uFFFD]', '_') -creplace '(?s)\A(.{512}).*', '$1' }
    if ($null -ne $Policy) {
        # Only for a server that asked for it (service-policy-names, service-exchange).
        if (Test-WorkerPolicyName $Policy.name) { $row.policy = $Policy.name }
        if ($Policy['manual']) { $row.manual = $Policy.manual }
        # Stays when the name or the role of a connector changes.
        if ($Policy['connector']) { $row.connector = $Policy.connector }
    }
    $Scan.rows.Add($row)
}
function Get-WorkerServiceCertificates($Scan, [string] $Store) {
    if ($Store -in @('','My')) { return $Scan.certs }
    if ($Store -notin @('WebHosting','Remote Desktop')) { return }
    if (!$Scan.stores.ContainsKey($Store)) {
        $Scan.stores[$Store] = @()
        try { $opened = Open-WorkerStore $Store }
        catch { return }
        try { $Scan.stores[$Store] = @($opened.Certificates) } finally { $opened.Dispose() }
    }
    return $Scan.stores[$Store]
}
function Get-WorkerServiceSites($Scan) {
    # One plain snapshot of the IIS configuration for every IIS-hosted service. Nothing: no IIS.
    if ($Scan.ContainsKey('sites')) {
        if ($null -eq $Scan.sites) { throw 'operation_failed' }
        return $Scan.sites
    }
    $Scan.sites = $null
    try { $manager = Open-WorkerIis }
    catch {
        if ($_.Exception.Message -ceq 'binding_role_missing') { $Scan.sites = @(); return }
        throw
    }
    try {
        $Scan.sites = @(foreach ($site in $manager.Sites) {
            $snapshot = @{ Name = [string]$site.Name; Paths = @(); Https = @(); Ftp = @(); FtpSettings = $null }
            if ($site.PSObject.Properties['Applications']) { $snapshot.Paths = @($site.Applications | ForEach-Object { [string]$_.Path }) }
            foreach ($binding in $site.Bindings) {
                if ($binding.Protocol -ieq 'https') {
                    $snapshot.Https += @{ Selector = [string]$binding.BindingInformation; Flags = [int]$binding.SslFlags
                        Store = [string]$binding.CertificateStoreName
                        Thumbprint = $(if ($binding.CertificateHash) { [BitConverter]::ToString($binding.CertificateHash).Replace('-','') } else { '' }) }
                } elseif ($binding.Protocol -ieq 'ftp') { $snapshot.Ftp += [string]$binding.BindingInformation }
            }
            if ($snapshot.Ftp.Count) { try { $snapshot.FtpSettings = Get-WorkerIisFtpSettings $site } catch { } }
            $snapshot
        })
        return $Scan.sites
    } finally { $manager.Dispose() }
}
function Read-WorkerIisHostedService($Scan, [string] $Pattern) {
    # An application path decides, never a site name or a port. The certificate is the one of the
    # site's HTTPS bindings, so it renews through the IIS binding.
    foreach ($site in @(Get-WorkerServiceSites $Scan)) {
        if ($null -eq $site -or !@($site.Paths | Where-Object { $_ -imatch $Pattern }).Count) { continue }
        $Scan.found = $true
        if (!$site.Https.Count) { Add-WorkerServiceUse $Scan $site.Name -Note 'no_tls'; continue }
        foreach ($binding in $site.Https) {
            $place = $site.Name + ' ' + $binding.Selector
            if ($binding.Flags -band 2) { Add-WorkerServiceUse $Scan $place -Note 'central_store'; Set-WorkerServicePartial $Scan }
            elseif (!$binding.Thumbprint) { Add-WorkerServiceUse $Scan $place -Note 'missing'; Set-WorkerServicePartial $Scan }
            else { Add-WorkerServiceUse $Scan $place -Thumbprint $binding.Thumbprint -Store $binding.Store }
        }
    }
}
function Read-WorkerPresence($Scan, [string[]] $Names) {
    foreach ($name in $Names) {
        if ($null -ne (Get-WorkerLocalService $name)) { $Scan.found = $true; $Scan.state = 'present'; return }
    }
}
function Get-WorkerServiceHttpSys($Scan) {
    if (!$Scan.ContainsKey('entries')) { $Scan.entries = $null; $Scan.entries = @(Get-WorkerHttpSysPortEntries 0) }
    if ($null -eq $Scan.entries) { throw 'operation_failed' }
    return $Scan.entries
}

function Read-WorkerCatalogueService($Scan) {
    switch ($Scan.service) {
        'iis_ftp' {
            foreach ($site in @(Get-WorkerServiceSites $Scan)) {
                if ($null -eq $site -or !$site.Ftp.Count) { continue }
                $Scan.found = $true
                foreach ($selector in $site.Ftp) {
                    $place = $site.Name + ' ' + $selector
                    if ($null -eq $site.FtpSettings) { Add-WorkerServiceUse $Scan $place; Set-WorkerServicePartial $Scan }
                    elseif (!$site.FtpSettings.Hash) { Add-WorkerServiceUse $Scan $place -Note 'no_tls' }
                    else { Add-WorkerServiceUse $Scan $place -Thumbprint $site.FtpSettings.Hash -Store $site.FtpSettings.Store }
                }
            }
        }
        'iis_ccs' {
            # The files live on a share that needs its own account. Read only whether it is on.
            if ((Get-WorkerRegistryValue 'SOFTWARE\Microsoft\IIS\CentralCertProvider' 'Enabled') -eq 1) { $Scan.found = $true; $Scan.state = 'present' }
        }
        'wmsvc' {
            if ($null -eq (Get-WorkerLocalService 'WMSvc')) { return }
            $Scan.found = $true
            $key = 'SOFTWARE\Microsoft\WebManagement\Server'
            $port = Get-WorkerManagementServicePort
            $Scan.claimed[$port] = $true
            $place = 'Port ' + $port
            $hash = Get-WorkerRegistryValue $key 'SslCertificateHash'
            if ($hash -is [byte[]] -and $hash.Length -eq 20) { Add-WorkerServiceUse $Scan $place -Thumbprint ([BitConverter]::ToString($hash)) }
            else { Add-WorkerServiceUse $Scan $place -Note 'automatic' }
        }
        'wsus' { Read-WorkerIisHostedService $Scan '\A/(?:SimpleAuthWebService|ClientWebService|ApiRemoting30)\z' }
        'mecm' { Read-WorkerIisHostedService $Scan '\A/SMS_(?:MP|DP)' }
        'rd_web' { Read-WorkerIisHostedService $Scan '\A/RDWeb(?:/|\z)' }
        'adcs_web' { Read-WorkerIisHostedService $Scan '\A/(?:certsrv(?:/|\z)|ADPolicyProvider_CEP_|[^/]+_CES_)' }
        'storefront' { Read-WorkerIisHostedService $Scan '\A/Citrix/' }
        { $_ -cin @('wap','direct_access') } {
            $installed = $Scan.service -ceq 'wap' -and $null -ne (Get-WorkerLocalService 'appproxysvc')
            foreach ($entry in @(Get-WorkerServiceHttpSys $Scan)) {
                if ($script:WorkerHttpSysOwners[[string]$entry.AppId] -cne $Scan.service) { continue }
                $installed = $true
                Add-WorkerServiceUse $Scan (Format-WorkerListener $entry.Mode $entry.Name $entry.Port) -Thumbprint ([BitConverter]::ToString($entry.Hash)) -Store $entry.Store
            }
            if ($installed) { $Scan.found = $true; if (!$Scan.rows.Count) { Set-WorkerServicePartial $Scan } }
        }
        'http_sys_app' {
            # Self-hosted applications on HTTP.sys: DNS over HTTPS, Work Folders, Citrix Broker,
            # WCF and other services register their own application ID. Ports of a service that
            # keeps its own copy of the selection are listed with that service only.
            foreach ($entry in @(Get-WorkerServiceHttpSys $Scan)) {
                $app = [string]$entry.AppId
                if ($entry.Mode -ceq 'ccs' -or $script:WorkerHttpSysOwners.ContainsKey($app) -or $Scan.claimed.ContainsKey([int]$entry.Port)) { continue }
                $Scan.found = $true
                $place = (Format-WorkerListener $entry.Mode $entry.Name $entry.Port) + ' app ' + $app
                if ($entry.Hash) { Add-WorkerServiceUse $Scan $place -Thumbprint ([BitConverter]::ToString($entry.Hash)) -Store $entry.Store }
                else { Add-WorkerServiceUse $Scan $place -Note 'missing'; Set-WorkerServicePartial $Scan }
            }
        }
        'nps' {
            if ($null -eq (Get-WorkerLocalService 'IAS')) { return }
            $Scan.found = $true
            $labels = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            foreach ($row in @(Get-WorkerNpsPolicies)) {
                # Names that a label cannot hold can end in the same one. The number has to fit into it too.
                $place = $row.place
                for ($i = 2; !$labels.Add($place); $i++) { $place = $row.place.Substring(0, [Math]::Min($row.place.Length, 194)).Trim() + " ($i)" }
                $policy = if ($Scan['PolicyNames']) { $row }
                # An EAP configuration can also name trusted roots. Only a certificate with a key
                # in the personal store can be the server's own.
                $own = @($Scan.certs | Where-Object { $_.HasPrivateKey -and $row.found.Contains($_.Thumbprint) })
                foreach ($certificate in $own) { Add-WorkerServiceUse $Scan $place $certificate -Policy $policy }
                # Says nothing about the other policies, so the service counts as read.
                if (!$own.Count -and $row.found.Count) { Add-WorkerServiceUse $Scan $place -Note 'missing' -Policy $policy }
            }
        }
        'sql_server' {
            $root = 'SOFTWARE\Microsoft\Microsoft SQL Server'
            foreach ($instance in @(Get-WorkerRegistryNames "$root\Instance Names\SQL" -Values)) {
                if (!$instance) { continue }
                $Scan.found = $true
                $place = 'Instance ' + $instance
                $id = [string](Get-WorkerRegistryValue "$root\Instance Names\SQL" $instance)
                if ($id -cnotmatch '\A[A-Za-z0-9_.$#]{1,128}\z') { Add-WorkerServiceUse $Scan $place; Set-WorkerServicePartial $Scan; continue }
                $thumbprint = [string](Get-WorkerRegistryValue "$root\$id\MSSQLServer\SuperSocketNetLib" 'Certificate')
                # Without a selection SQL Server picks a matching certificate or generates one.
                if (!$thumbprint) { Add-WorkerServiceUse $Scan $place -Note 'automatic' }
                else { Add-WorkerServiceUse $Scan $place -Thumbprint $thumbprint }
            }
        }
        'reporting_services' {
            if (!(Test-WorkerReportServer)) { return }
            $Scan.found = $true
            foreach ($row in @(Get-WorkerReportServerBindings $Scan.budget)) {
                $Scan.claimed[[int]$row.Port] = $true
                Add-WorkerServiceUse $Scan ($row.Instance + ' ' + $row.Application + ' ' + (Format-WorkerListener 'ip' $row.Address $row.Port)) -Thumbprint $row.Hash
            }
        }
        'hyperv_replica' {
            if ($null -eq (Get-WorkerLocalService 'vmms')) { return }
            foreach ($row in @(Get-WorkerServiceCim 'hyperv_replica' $Scan.budget)) {
                # 2 and 3 include certificate-based authentication.
                if ($null -eq $row -or !$row.RecoveryServerEnabled -or [int]$row.AllowedAuthenticationType -notin @(2, 3)) { continue }
                $Scan.found = $true
                if ($row.CertificateThumbPrint) { Add-WorkerServiceUse $Scan 'Replica server' -Thumbprint $row.CertificateThumbPrint }
                else { Add-WorkerServiceUse $Scan 'Replica server' -Note 'missing'; Set-WorkerServicePartial $Scan }
            }
        }
        'smb_quic' {
            foreach ($row in @(Get-WorkerServiceCim 'smb_quic' $Scan.budget)) {
                if ($null -eq $row) { continue }
                $Scan.found = $true
                Add-WorkerServiceUse $Scan ([string]$row.Name) -Thumbprint ([string]$row.Thumbprint) -Store ([string]$row.StoreName)
            }
        }
        'ikev2' {
            $service = Get-WorkerLocalService 'RemoteAccess'
            if ($null -ne $service -and $service.Status -eq 'Running') { $Scan.found = $true; $Scan.state = 'present' }
        }
        'admin_center' { Read-WorkerPresence $Scan @('ServerManagementGateway','WindowsAdminCenter') }
        'entra_connector' {
            if ($null -eq (Get-WorkerLocalService 'WAPCSvc')) { return }
            $Scan.found = $true
            # The first certificate stays in the store of the computer after the connector has renewed it
            # for its own account. Only the settings of the connector tell which one is in use.
            $issued = @($Scan.certs | Where-Object { !$_.Archived -and [string]$_.Issuer -ieq 'CN=connectorregistrationca.msappproxy.net' })
            $trust = try { Get-WorkerConnectorTrust } catch { $null }
            if ($null -eq $trust) {
                foreach ($cert in $issued) { Add-WorkerServiceUse $Scan 'Connector identity' $cert }
                Set-WorkerServicePartial $Scan
                return
            }
            if (!$trust.User) { Add-WorkerServiceUse $Scan 'Connector certificate' -Thumbprint $trust.Thumbprint }
            else {
                $cert = try { Read-WorkerNetworkServiceCertificate $trust.Thumbprint } catch { $null }
                if ($null -eq $cert) { Add-WorkerServiceUse $Scan 'Connector certificate' -Note 'missing'; Set-WorkerServicePartial $Scan }
                else { try { Add-WorkerServiceUse $Scan 'Connector certificate' $cert } finally { $cert.Dispose() } }
            }
            foreach ($cert in $issued) { if ($cert.Thumbprint -cne $trust.Thumbprint) { Add-WorkerServiceUse $Scan 'Replaced certificate' $cert } }
        }
        'entra_connect' { Read-WorkerPresence $Scan @('ADSync') }
        'prtg' {
            if ($null -eq (Get-WorkerLocalService 'PRTGCoreService')) { return }
            $Scan.found = $true
            $cert = Get-WorkerPrtgCertificate
            try { Add-WorkerServiceUse $Scan 'Web server certificate file' $cert } finally { $cert.Dispose() }
        }
        'horizon' {
            # Connection Server serves the personal certificate with the friendly name vdm.
            if ($null -eq (Get-WorkerLocalService 'wsbroker')) { return }
            $Scan.found = $true
            foreach ($cert in $Scan.certs) { if (!$cert.Archived -and [string]$cert.FriendlyName -ceq 'vdm') { Add-WorkerServiceUse $Scan 'Friendly name vdm' $cert } }
            if ($Scan.rows.Count -ne 1) { Set-WorkerServicePartial $Scan }
        }
        'veeam' { Read-WorkerPresence $Scan @('VeeamBackupSvc') }
        'citrix_broker' { Read-WorkerPresence $Scan @('CitrixBrokerService') }
        'web_hosting_store' {
            foreach ($cert in @(Get-WorkerServiceCertificates $Scan 'WebHosting')) {
                if ($null -eq $cert -or !$cert.HasPrivateKey) { continue }
                $Scan.found = $true
                Add-WorkerServiceUse $Scan 'Certificate store WebHosting' $cert
            }
        }
        'service_stores' {
            foreach ($name in @(Get-WorkerRegistryNames 'SOFTWARE\Microsoft\Cryptography\Services')) {
                # NTDS is part of the LDAPS report.
                if (!$name -or $name -ieq 'NTDS' -or $name -cnotmatch '\A[A-Za-z0-9_.$ -]{1,64}\z') { continue }
                foreach ($thumbprint in @(Get-WorkerRegistryNames (Get-WorkerServiceStorePath $name))) {
                    if ($thumbprint -cnotmatch '\A[0-9A-Fa-f]{40}\z') { continue }
                    $Scan.found = $true
                    # One damaged entry does not hide the others.
                    try { $cert = Read-WorkerServiceStoreCertificate $name $thumbprint } catch { Set-WorkerServicePartial $Scan; continue }
                    try { Add-WorkerServiceUse $Scan ('Service store ' + $name) $cert } finally { $cert.Dispose() }
                    if ($Scan.state -ceq 'truncated') { return }
                }
            }
        }
        'exchange' {
            if (!(Test-WorkerExchange)) { return }
            $Scan.found = $true
            if ((& $Scan.budget.TimeLeft) -lt $script:WorkerExchangeWait + 5) { throw 'operation_failed' }
            try { $seen = Read-WorkerExchange } catch { throw 'operation_failed' } finally { Close-WorkerExchange }
            # Before each step: one port takes at most 12 seconds.
            $check = { if ((& $Scan.budget.TimeLeft) -lt 12) { throw 'operation_failed' } }
            # A place is a connector and one of its ports. Its row is there also if the port cannot be asked or gives no
            # certificate, so the state says only whether every place is listed.
            $show = {
                param([string] $Place, [scriptblock] $Find, $User)
                if ($Scan.rows.Count -ge $script:WorkerServiceUses) { $Scan.state = 'truncated'; return }
                $use = @{ Place = $Place; Policy = $(if ($User) { @{ name = $User.label; connector = $User.id } }) }
                try {
                    if ($null -eq ($at = & $Find)) { if ($User.name) { $use.Names = $User.name } else { $use.Note = 'automatic' } }
                    else {
                        & $check
                        if ($null -eq ($use.Certificate = Read-WorkerMailPort $at)) { $use.Note = 'no_tls' }
                    }
                } catch { }
                try { Add-WorkerServiceUse $Scan @use } finally { if ($use['Certificate']) { $use.Certificate.Dispose() } }
            }
            # A connector without TLS takes calls too, so it counts for its port.
            $ports = @{}
            $connectors = @(foreach ($user in $seen.receive) {
                & $check
                $at = @{}
                foreach ($binding in $user.bindings) { & $check; $one = Get-WorkerExchangeListener $binding; if (!$at[$one.Port]) { $at[$one.Port] = [Collections.Generic.List[object]]::new() }; $at[$one.Port].Add($one) }
                foreach ($port in $at.Keys) {
                    $ports[$port]++
                    [pscustomobject]@{ User = $user; At = $at[$port]; Port = $port; Order = $(if (!$user.front) { 3 } else { [Array]::IndexOf(@(25, 587, $port), $port) }) }
                }
            })
            $listed = @($connectors | Where-Object { $_.User.tls })
            # With more than the list holds, comparing them all could take the whole time. Then a port is asked only if one connector uses it.
            $cut = $listed.Count -gt $script:WorkerServiceUses
            # The server reads these labels (mailConnector in internal/workerchan/service_catalogue.go).
            foreach ($row in @($listed | Sort-Object Order, Port, { $_.User.label } | Select-Object -First ($script:WorkerServiceUses + 1))) {
                & $show ('Receive connector ' + $(if (!$row.User.front) { 'between servers ' }) + 'on port ' + $row.Port + ': ' + $row.User.label) {
                    if (!$cut) { Find-WorkerExchangeListener $connectors $row $check } elseif ($ports[$row.Port] -eq 1) { Find-WorkerExchangeListener @($row) $row $check }
                } $row.User
            }
            foreach ($user in $seen.send) { & $show ('Send connector: ' + $user.label) { } $user }
            foreach ($mail in @(@('IMAP','MSExchangeIMAP4',$seen.imap), @('POP','MSExchangePOP3',$seen.pop))) {
                $service = Get-WorkerLocalService $mail[1]
                if ($null -eq $service -or $service.Status -eq 'Stopped') { continue }
                & $show $mail[0] { Get-WorkerExchangeListener @($mail[2].bindings)[0] }
            }
            # What the settings mean, apart from what the ports said. Without it the server lets nobody choose Exchange.
            if ($Scan['Plan']) { try { $Scan.report = @(Get-WorkerExchangeReport $seen $Scan.clock $check) } catch { } }
        }
        default { throw 'operation_failed' }
    }
}

function Read-WorkerServiceCatalogue($Certificates, $Clock, [double] $Deadline, [switch] $PolicyNames, [switch] $Exchange, [switch] $ExchangePlan) {
    $timeLeft = { $Deadline - (& $Clock.Elapsed) - 20 }.GetNewClosure()
    $shared = @{ certs = $Certificates; stores = @{}; claimed = @{}; budget = New-WorkerReadBudget $timeLeft; PolicyNames = [bool]$PolicyNames; Plan = [bool]$ExchangePlan; clock = $Clock }
    $out = [Collections.Generic.List[object]]::new()
    try {
        foreach ($service in $script:WorkerServiceCatalogue) {
            # A server that does not ask for Exchange (service-exchange) refuses the whole report with it.
            if ($service -ceq 'exchange' -and !$Exchange) { continue }
            $shared.service = $service
            $shared.rows = [Collections.Generic.List[object]]::new()
            $shared.state = 'read'
            $shared.found = $false
            try {
                Assert-WorkerLeaseTime $Clock $Deadline 25
                Read-WorkerCatalogueService $shared
            } catch {
                $shared.found = $true
                $shared.state = if ($shared.rows.Count) { 'partial' } else { 'unavailable' }
            }
            if ($shared.found) {
                $out.Add([ordered]@{ service = $service; state = $shared.state; uses = $shared.rows.ToArray() })
                if ($service -ceq 'exchange' -and $shared['report']) { $out[$out.Count - 1].plan = $shared.report }
            }
            # The server ends what it knows of Exchange only if the agent says that it looked.
            elseif ($service -ceq 'exchange') { $out.Add([ordered]@{ service = $service; state = 'absent'; uses = @() }) }
        }
    } finally {
        foreach ($certs in $shared.stores.Values) { foreach ($cert in $certs) { $cert.Dispose() } }
    }
    return ,$out.ToArray()
}

# The catalogue is an addition to a report whose other parts are never shortened for it. It takes
# at most WorkerServiceBytes and only what both report limits leave free. Rows go first, from the
# service with the most of them; a service itself is only dropped with the whole catalogue. The plan of
# Exchange comes last, into space of the same size that is still free: complete or not at all.
function Add-WorkerInventoryServices($Lease, $Result, $Services) {
    $free = Get-WorkerReportSize $Lease $Result; $plan = $null
    foreach ($entry in $Services) { if ($entry['plan']) { $owner = $entry; $plan = $entry.plan; $entry.Remove('plan') } }
    while ($true) {
        $text = ',"services":' + (ConvertTo-Json -InputObject @($Services) -Compress -Depth 6)
        $size = $script:WorkerUtf8.GetByteCount($text)
        # The journal row holds the same text, with room for a serializer that escapes more.
        if ($size -le $script:WorkerServiceBytes -and $size + 256 -le $free.Bytes -and $text.Length + 256 -le $free.Chars) {
            if ($plan) {
                $more = ',"plan":' + (ConvertTo-Json -InputObject @($plan) -Compress -Depth 6)
                $bytes = $script:WorkerUtf8.GetByteCount($more)
                if ($bytes -le $script:WorkerServiceBytes -and $size + $bytes + 256 -le $free.Bytes -and $text.Length + $more.Length + 256 -le $free.Chars) { $owner.plan = @($plan) }
            }
            $Result.discovery.services = @($Services)
            return
        }
        $largest = $null
        foreach ($entry in $Services) { if ($entry.uses.Count -and ($null -eq $largest -or $entry.uses.Count -gt $largest.uses.Count)) { $largest = $entry } }
        if ($null -eq $largest) { return }
        $largest.state = 'truncated'
        $largest.uses = @($largest.uses | Select-Object -First ([int][Math]::Floor($largest.uses.Count / 2)))
    }
}
