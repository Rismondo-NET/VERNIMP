BeforeAll {
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Clock.ps1"
    . "$base/Wire.ps1"
    . "$base/Windows.ps1"
    . "$base/Agent.ps1"
    . "$base/State.ps1"
    Initialize-WorkerTls
    # Certificates exist in memory only. No test opens a store, a service or the registry.
    function New-TestLeaf([string] $Name, [string] $Issuer = '') {
        $rsa = [Security.Cryptography.RSA]::Create(2048)
        $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=$Name", $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $from = [DateTimeOffset]::new(2026, 1, 1, 0, 0, 0, [TimeSpan]::Zero); $to = $from.AddYears(2)
        if (!$Issuer) { return $request.CreateSelfSigned($from, $to) }
        $generator = [Security.Cryptography.X509Certificates.X509SignatureGenerator]::CreateForRSA($rsa, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        return $request.Create([Security.Cryptography.X509Certificates.X500DistinguishedName]::new("CN=$Issuer"), $generator, $from, $to, [byte[]](1,2,3))
    }
    function Get-TestCatalogue($Clock = (New-WorkerClock), $Deadline = 120) {
        Set-StrictMode -Version 3
        $list = Read-WorkerServiceCatalogue $script:certs $Clock $Deadline
        $script:catalogue = $list
        $index = @{}
        foreach ($entry in $list) { $index[$entry.service] = $entry }
        return $index
    }
    function New-TestSite([string] $Name, [string[]] $Paths, $Bindings) {
        return [pscustomobject]@{ Name = $Name; Applications = @($Paths | ForEach-Object { [pscustomobject]@{ Path = $_; ApplicationPoolName = 'x' } }); Bindings = @($Bindings) }
    }
}

Describe 'Windows service catalogue' {
    BeforeAll {
        $script:web = New-TestLeaf 'web.example.test'
        $script:sql = New-TestLeaf 'sql.example.test'
        $script:connector = New-TestLeaf 'connector' 'connectorregistrationca.msappproxy.net'
        $script:hosted = New-TestLeaf 'hosted.example.test'
        $script:renewed = New-TestLeaf 'connector' 'connectorregistrationca.msappproxy.net'
        function Get-TestTrust([string] $Thumbprint, [string] $User) {
            return '<?xml version="1.0"?><ConnectorTrustSettingsFile xmlns:xsd="http://www.w3.org/2001/XMLSchema"><CloudProxyTrust><Thumbprint>' + $Thumbprint + '</Thumbprint><IsInUserStore>' + $User + '</IsInUserStore></CloudProxyTrust></ConnectorTrustSettingsFile>'
        }
    }
    BeforeEach {
        $script:certs = @($script:web, $script:sql, $script:connector)
        $script:installed = @{}
        $script:registry = @{}
        $script:sites = $null
        $script:entries = @()
        $script:cim = @{}
        Mock Get-WorkerLocalService { if ($script:installed.ContainsKey($Name)) { [pscustomobject]@{ Name = $Name; Status = 'Running' } } }
        Mock Get-WorkerRegistryValue { $key = "$Path|$Name"; if ($script:registry.ContainsKey($key)) { return ,$script:registry[$key] } }
        Mock Get-WorkerRegistryNames { $key = "names:$Path"; if ($script:registry.ContainsKey($key)) { return $script:registry[$key] } }
        Mock Get-WorkerServiceCim { if ($script:cim.ContainsKey($Service)) { return $script:cim[$Service] } }
        Mock Get-WorkerReportServerBindings { }
        Mock Get-WorkerHttpSysPortEntries { return $script:entries }
        Mock Open-WorkerStore { throw 'no such store' }
        Mock Open-WorkerIis {
            if ($null -eq $script:sites) { throw 'binding_role_missing' }
            $manager = [pscustomobject]@{ Sites = $script:sites }
            $manager | Add-Member ScriptMethod Dispose {} -PassThru
        }
    }
    It 'reports nothing for a host without any of the services' {
        (Get-TestCatalogue).Count | Should -Be 0
        ,$script:catalogue | Should -BeOfType [array]
    }
    It 'reads the configured SQL Server certificate with its expiry, an automatic choice and a missing certificate' {
        $root = 'SOFTWARE\Microsoft\Microsoft SQL Server'
        $script:registry["names:$root\Instance Names\SQL"] = @('MSSQLSERVER','REPORTS','OLD')
        $script:registry["$root\Instance Names\SQL|MSSQLSERVER"] = 'MSSQL16.MSSQLSERVER'
        $script:registry["$root\Instance Names\SQL|REPORTS"] = 'MSSQL16.REPORTS'
        $script:registry["$root\Instance Names\SQL|OLD"] = 'MSSQL16.OLD'
        $script:registry["$root\MSSQL16.MSSQLSERVER\MSSQLServer\SuperSocketNetLib|Certificate"] = $script:sql.Thumbprint.ToLowerInvariant()
        $script:registry["$root\MSSQL16.OLD\MSSQLServer\SuperSocketNetLib|Certificate"] = '0' * 40
        $found = (Get-TestCatalogue).sql_server
        $found.state | Should -BeExactly 'partial'
        $found.uses[0].place | Should -BeExactly 'Instance MSSQLSERVER'
        $found.uses[0].fingerprint | Should -BeExactly (Get-WorkerSha256 $script:sql.RawData)
        $found.uses[0].not_after | Should -BeExactly '2028-01-01T00:00:00.0000000Z'
        $found.uses[1].note | Should -BeExactly 'automatic'
        $found.uses[1].Contains('fingerprint') | Should -BeFalse
        $found.uses[2].note | Should -BeExactly 'missing'
    }
    It 'never follows an instance ID that is not a plain registry name' {
        $root = 'SOFTWARE\Microsoft\Microsoft SQL Server'
        $script:registry["names:$root\Instance Names\SQL"] = @('MSSQLSERVER')
        $script:registry["$root\Instance Names\SQL|MSSQLSERVER"] = '..\..\Other'
        (Get-TestCatalogue).sql_server.state | Should -BeExactly 'partial'
        Should -Invoke Get-WorkerRegistryValue -Times 0 -Exactly -ParameterFilter { $Path -like '*Other*' }
    }
    It 'names IIS-hosted roles by application path only and reports central store and plain FTP bindings' {
        $script:sites = @(
            (New-TestSite 'WSUS Administration' @('/','/ClientWebService') @(@{Protocol='https';BindingInformation='*:8531:';SslFlags=0;CertificateStoreName='My';CertificateHash=$script:web.GetCertHash()})),
            (New-TestSite 'RDWeb' @('/') @(@{Protocol='https';BindingInformation='*:444:';SslFlags=0;CertificateStoreName='My';CertificateHash=$script:web.GetCertHash()})),
            (New-TestSite 'Default Web Site' @('/','/RDWeb','/RDWeb/Pages','/SMS_MP','/certsrv','/Citrix/Store') @(@{Protocol='https';BindingInformation='*:443:';SslFlags=3;CertificateStoreName='My';CertificateHash=$null}, @{Protocol='http';BindingInformation='*:80:'})),
            (New-TestSite 'Files' @('/') @(@{Protocol='ftp';BindingInformation='*:21:'}))
        )
        Mock Get-WorkerIisFtpSettings { @{ Hash = ''; Store = 'My' } }
        $found = Get-TestCatalogue
        $found.wsus.uses.Count | Should -Be 1
        $found.wsus.uses[0].place | Should -BeExactly 'WSUS Administration *:8531:'
        $found.wsus.state | Should -BeExactly 'read'
        @($found.rd_web.uses).Count | Should -Be 1
        $found.rd_web.uses[0].note | Should -BeExactly 'central_store'
        foreach ($name in @('mecm','adcs_web','storefront')) { $found[$name].state | Should -BeExactly 'partial' }
        $found.iis_ftp.uses[0].note | Should -BeExactly 'no_tls'
        Should -Invoke Open-WorkerIis -Times 1 -Exactly
    }
    It 'reads the FTP certificate of a site' {
        $script:sites = @((New-TestSite 'Files' @('/') @(@{Protocol='ftp';BindingInformation='*:21:'})))
        Mock Get-WorkerIisFtpSettings { @{ Hash = $script:web.Thumbprint; Store = 'MY' } }
        (Get-TestCatalogue).iis_ftp.uses[0].fingerprint | Should -BeExactly (Get-WorkerSha256 $script:web.RawData)
    }
    It 'separates known HTTP.sys owners from applications of their own' {
        $hash = $script:web.GetCertHash()
        $script:installed.WMSvc = $true
        $script:registry['SOFTWARE\Microsoft\WebManagement\Server|Port'] = 8172
        $script:registry['SOFTWARE\Microsoft\WebManagement\Server|SslCertificateHash'] = $hash
        $script:entries = @(
            @{Mode='ip';Name='0.0.0.0';Port=443;AppId='4dc3e181-e14b-4a21-b022-59fc669b0914';Hash=$hash;Store='My'}
            @{Mode='sni';Name='portal.example.test';Port=443;AppId='f955c070-e044-456c-ac00-e9e4275b3f04';Hash=$hash;Store='My'}
            @{Mode='ip';Name='192.0.2.10';Port=443;AppId='5d8e2743-ef20-4d38-8751-7e400f200e65';Hash=$hash;Store='My'}
            @{Mode='ip';Name='0.0.0.0';Port=8172;AppId='11111111-2222-3333-4444-555555555555';Hash=$hash;Store='My'}
            @{Mode='ip';Name='0.0.0.0';Port=8443;AppId='11111111-2222-3333-4444-666666666666';Hash=$hash;Store='My'}
        )
        $found = Get-TestCatalogue
        $found.wap.uses[0].place | Should -BeExactly 'sni portal.example.test:443'
        $found.direct_access.uses.Count | Should -Be 1
        $found.wmsvc.uses[0].place | Should -BeExactly 'Port 8172'
        $found.wmsvc.uses[0].fingerprint | Should -BeExactly (Get-WorkerSha256 $script:web.RawData)
        $found.http_sys_app.uses.Count | Should -Be 1
        $found.http_sys_app.uses[0].place | Should -BeExactly 'ip 0.0.0.0:8443 app 11111111-2222-3333-4444-666666666666'
    }
    It 'takes only the EAP certificate and the policy name from the policy file' {
        $script:installed.IAS = $true
        $root = 'AB' * 20
        $eap = { '<Properties><msEAPConfiguration xmlns:dt="x" dt:dt="bin.hex">' + (-join $args) + '</msEAPConfiguration></Properties>' }
        $own = '0d00000014000000' + $script:web.Thumbprint.ToLowerInvariant() + '0000'
        $text = '<Root><Client name="ap" Shared_Secret="do-not-read"/><x>14000000' + ('CD' * 20) + '</x>' +
            '<Wi-Fi name="Wi-Fi &amp; LAN">' + (& $eap $own '14000000' $root) + '</Wi-Fi><VPN name="VPN">' + (& $eap '14000000' $root) + '</VPN>' +
            '<Plain name="Plain">' + (& $eap '1a000000') + '</Plain></Root>'
        $script:policies = Find-WorkerNpsPolicies @{ Text = $text }
        @($script:policies | ForEach-Object { $_.name }) | Should -Be @('Wi-Fi & LAN', 'VPN', 'Plain')
        Mock Get-WorkerNpsPolicies { return $script:policies }
        $found = (Get-TestCatalogue).nps
        $found.uses.Count | Should -Be 2
        $found.uses[0].place | Should -BeExactly 'Policy Wi-Fi _ LAN'
        $found.uses[0].fingerprint | Should -BeExactly (Get-WorkerSha256 $script:web.RawData)
        $found.uses[1].place | Should -BeExactly 'Policy VPN'
        $found.uses[1].note | Should -BeExactly 'missing'
        $found.uses[1].Contains('fingerprint') | Should -BeFalse
        $found.state | Should -BeExactly 'read'
        ConvertTo-Json $script:catalogue -Depth 6 | Should -Not -Match ('do-not-read|' + $root + '|' + ('CD' * 20))
    }
    It 'reads Hyper-V Replica, SMB over QUIC, Reporting Services and the connector identity' {
        $script:installed.vmms = $true; $script:installed.WAPCSvc = $true
        $script:files = @{}
        Mock Test-WorkerFolder { return ($Path -ceq 'C:\ProgramData\Microsoft\Microsoft Entra Private Network Connector') }
        Mock Read-WorkerSmallFile { if ($script:files.ContainsKey($Path)) { return ,[byte[]]$script:files[$Path] }; throw 'no such file' }
        $script:files['C:\ProgramData\Microsoft\Microsoft Entra Private Network Connector\Config\TrustSettings.xml'] = [Text.Encoding]::UTF8.GetBytes((Get-TestTrust $script:connector.Thumbprint 'false'))
        $script:cim.hyperv_replica = [pscustomobject]@{ RecoveryServerEnabled = $true; AllowedAuthenticationType = 2; CertificateThumbPrint = $script:web.Thumbprint }
        $script:cim.smb_quic = [pscustomobject]@{ Name = 'files.example.test'; Thumbprint = $script:sql.Thumbprint; StoreName = 'My' }
        $script:registry['names:SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\RS'] = @('SSRS')
        Mock Get-WorkerReportServerBindings { @{ Instance='SSRS'; Application='ReportServerWebService'; Hash=$script:sql.Thumbprint; Address='0.0.0.0'; Port=443 } }
        $found = Get-TestCatalogue
        $found.hyperv_replica.uses[0].fingerprint | Should -BeExactly (Get-WorkerSha256 $script:web.RawData)
        $found.smb_quic.uses[0].place | Should -BeExactly 'files.example.test'
        $found.reporting_services.uses[0].place | Should -BeExactly 'SSRS ReportServerWebService ip 0.0.0.0:443'
        $found.entra_connector.uses[0].fingerprint | Should -BeExactly (Get-WorkerSha256 $script:connector.RawData)
        foreach ($name in @('hyperv_replica','smb_quic','reporting_services','entra_connector')) { $found[$name].state | Should -BeExactly 'read' }
    }
    Context 'the certificate the Entra private network connector uses' {
        BeforeEach {
            $script:installed.WAPCSvc = $true
            $script:files = @{}
            Mock Test-WorkerFolder { return ($Path -ceq 'C:\ProgramData\Microsoft\Microsoft Entra Private Network Connector') }
            Mock Read-WorkerSmallFile { if ($script:files.ContainsKey($Path)) { return ,[byte[]]$script:files[$Path] }; throw 'no such file' }
            $script:trust = 'C:\ProgramData\Microsoft\Microsoft Entra Private Network Connector\Config\TrustSettings.xml'
            $script:registry['SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-20|ProfileImagePath'] = 'C:\Profiles\NetworkService'
            $script:own = 'C:\Profiles\NetworkService\AppData\Roaming\Microsoft\SystemCertificates\My\Certificates\' + $script:renewed.Thumbprint
            $script:serialized = $script:renewed.Export([Security.Cryptography.X509Certificates.X509ContentType]::SerializedCert)
        }
        It 'is the renewed one of the Network Service account, and the first one is left over' {
            $script:files[$script:trust] = [Text.Encoding]::UTF8.GetBytes([char]0xFEFF + (Get-TestTrust $script:renewed.Thumbprint.ToLowerInvariant() 'true'))
            $script:files[$script:own] = $script:serialized
            $found = (Get-TestCatalogue).entra_connector
            $found.state | Should -BeExactly 'read'
            @($found.uses.place) | Should -Be @('Connector certificate', 'Replaced certificate')
            $found.uses[0].fingerprint | Should -BeExactly (Get-WorkerSha256 $script:renewed.RawData)
            $found.uses[1].fingerprint | Should -BeExactly (Get-WorkerSha256 $script:connector.RawData)
        }
        It 'is the first one while the computer store is named' {
            $script:files[$script:trust] = [Text.Encoding]::UTF8.GetBytes((Get-TestTrust $script:connector.Thumbprint 'false'))
            $found = (Get-TestCatalogue).entra_connector
            $found.state | Should -BeExactly 'read'
            @($found.uses.place) | Should -Be @('Connector certificate')
            $found.uses[0].fingerprint | Should -BeExactly (Get-WorkerSha256 $script:connector.RawData)
        }
        It 'says nothing about a certificate of an issuer whose name only looks alike: <issuer>' -ForEach @(
            @{ issuer = 'connectorregistrationca.msappproxy.net.example.test' }, @{ issuer = 'x.connectorregistrationca.msappproxy.net' }, @{ issuer = 'connectorregistrationca.msappproxy.net,O=Example' }
        ) {
            $script:certs = @($script:web, (New-TestLeaf 'other.example.test' $issuer))
            $script:files[$script:trust] = [Text.Encoding]::UTF8.GetBytes((Get-TestTrust $script:web.Thumbprint 'false'))
            @((Get-TestCatalogue).entra_connector.uses.place) | Should -Be @('Connector certificate')
        }
        It 'is read from the folder of versions with the earlier name only when the new one is not there' {
            Mock Test-WorkerFolder { $false }
            $script:files[$script:trust.Replace('Entra Private Network', 'AAD Application Proxy')] = [Text.Encoding]::UTF8.GetBytes((Get-TestTrust $script:connector.Thumbprint 'false'))
            @((Get-TestCatalogue).entra_connector.uses.place) | Should -Be @('Connector certificate')
        }
        It 'is named as missing when the store does not give it: <why>' -ForEach @(
            @{ why = 'no file'; user = 'true' }, @{ why = 'another certificate'; user = 'true' }, @{ why = 'not a certificate'; user = 'true' }, @{ why = 'not in the computer store'; user = 'false' }
        ) {
            $script:files[$script:trust] = [Text.Encoding]::UTF8.GetBytes((Get-TestTrust $script:renewed.Thumbprint $user))
            if ($why -ceq 'another certificate') { $script:files[$script:own] = $script:web.Export([Security.Cryptography.X509Certificates.X509ContentType]::SerializedCert) }
            if ($why -ceq 'not a certificate') { $script:files[$script:own] = [byte[]](1, 2, 3) }
            $found = (Get-TestCatalogue).entra_connector
            $found.state | Should -BeExactly 'partial'
            @($found.uses.place) | Should -Be @('Connector certificate', 'Replaced certificate')
            $found.uses[0].note | Should -BeExactly 'missing'
            $found.uses[0].Contains('fingerprint') | Should -BeFalse
        }
        It 'stays open when the settings do not say it: <why>' -ForEach @(
            @{ why = 'no file' }, @{ why = 'no thumbprint' }, @{ why = 'two thumbprints' }, @{ why = 'no store' }, @{ why = 'two halves of a record' }, @{ why = 'a second record' }, @{ why = 'a field with parts' }, @{ why = 'a DTD' }, @{ why = 'no XML' }
        ) {
            $text = switch ($why) {
                'no thumbprint' { Get-TestTrust '' 'true' }
                'two thumbprints' { (Get-TestTrust $script:renewed.Thumbprint 'true').Replace('<IsInUserStore>', '<Thumbprint>' + $script:connector.Thumbprint + '</Thumbprint><IsInUserStore>') }
                'no store' { Get-TestTrust $script:renewed.Thumbprint 'maybe' }
                'two halves of a record' { (Get-TestTrust $script:renewed.Thumbprint 'true').Replace('<IsInUserStore>', '</CloudProxyTrust><CloudProxyTrust><IsInUserStore>') }
                'a second record' { (Get-TestTrust $script:renewed.Thumbprint 'true').Replace('</CloudProxyTrust>', '</CloudProxyTrust><CloudProxyTrust/>') }
                'a field with parts' { (Get-TestTrust $script:renewed.Thumbprint 'true').Replace('>true<', '><b>true</b><') }
                'a DTD' { (Get-TestTrust $script:renewed.Thumbprint 'true').Replace('?><Conn', '?><!DOCTYPE x [<!ENTITY a "b">]><Conn') }
                'no XML' { $script:renewed.Thumbprint }
            }
            if ($text) { $script:files[$script:trust] = [Text.Encoding]::UTF8.GetBytes($text) }
            $found = (Get-TestCatalogue).entra_connector
            $found.state | Should -BeExactly 'partial'
            @($found.uses.place) | Should -Be @('Connector identity')
        }
    }
    It 'does not report a replica server that uses Kerberos only' {
        $script:installed.vmms = $true
        $script:cim.hyperv_replica = [pscustomobject]@{ RecoveryServerEnabled = $true; AllowedAuthenticationType = 1; CertificateThumbPrint = '' }
        (Get-TestCatalogue).ContainsKey('hyperv_replica') | Should -BeFalse
    }
    It 'reports a service it cannot read a certificate from as present only' {
        foreach ($name in @('ADSync','VeeamBackupSvc','CitrixBrokerService','ServerManagementGateway','RemoteAccess')) { $script:installed[$name] = $true }
        $script:registry['SOFTWARE\Microsoft\IIS\CentralCertProvider|Enabled'] = 1
        $found = Get-TestCatalogue
        foreach ($name in @('entra_connect','veeam','citrix_broker','admin_center','ikev2','iis_ccs')) {
            $found[$name].state | Should -BeExactly 'present'
            $found[$name].uses.Count | Should -Be 0
        }
    }
    It 'lists keyed certificates of the WebHosting store and of service stores' {
        Mock Open-WorkerStore { [pscustomobject]@{ Certificates = @($script:hosted) } | Add-Member ScriptMethod Dispose {} -PassThru } -ParameterFilter { $Name -ceq 'WebHosting' }
        Mock Get-WorkerRegistryNames { if ($Path -ceq 'SOFTWARE\Microsoft\Cryptography\Services') { 'NTDS','ADAM_Example' } elseif ($Path -like '*ADAM_Example*') { $script:sql.Thumbprint } }
        # The registry holds the serialized store element Windows itself writes.
        Mock Get-WorkerRegistryValue { return ,$script:sql.Export([Security.Cryptography.X509Certificates.X509ContentType]::SerializedCert) } -ParameterFilter { $Name -ceq 'Blob' }
        $expected = Get-WorkerSha256 $script:hosted.RawData
        $script:hosted = [pscustomobject]@{ RawData = $script:hosted.RawData; NotAfter = $script:hosted.NotAfter; HasPrivateKey = $true; Thumbprint = $script:hosted.Thumbprint } | Add-Member ScriptMethod Dispose {} -PassThru
        $found = Get-TestCatalogue
        $found.web_hosting_store.uses[0].fingerprint | Should -BeExactly $expected
        $found.service_stores.uses.Count | Should -Be 1
        $found.service_stores.uses[0].place | Should -BeExactly 'Service store ADAM_Example'
        $found.service_stores.uses[0].fingerprint | Should -BeExactly (Get-WorkerSha256 $script:sql.RawData)
    }
    It 'reports the readable certificates of a service store beside a damaged one' {
        $damaged = '0' * 40
        Mock Get-WorkerRegistryNames { if ($Path -ceq 'SOFTWARE\Microsoft\Cryptography\Services') { 'ADAM_Example' } elseif ($Path -like '*ADAM_Example*') { $damaged; $script:sql.Thumbprint } }
        Mock Get-WorkerRegistryValue { return ,[byte[]]@(1, 2, 3) } -ParameterFilter { $Name -ceq 'Blob' }
        Mock Get-WorkerRegistryValue { return ,$script:sql.Export([Security.Cryptography.X509Certificates.X509ContentType]::SerializedCert) } -ParameterFilter { $Name -ceq 'Blob' -and $Path -notlike "*$damaged" }
        $found = (Get-TestCatalogue).service_stores
        $found.state | Should -BeExactly 'partial'
        $found.uses.Count | Should -Be 1
        $found.uses[0].fingerprint | Should -BeExactly (Get-WorkerSha256 $script:sql.RawData)
    }
    It 'reads no more of a service store than it reports' {
        Mock Get-WorkerRegistryNames { if ($Path -ceq 'SOFTWARE\Microsoft\Cryptography\Services') { 'ADAM_Example' } elseif ($Path -like '*ADAM_Example*') { 1..60 | ForEach-Object { '{0:X40}' -f $_ } } }
        $blob = $script:sql.Export([Security.Cryptography.X509Certificates.X509ContentType]::SerializedCert)
        Mock Read-WorkerServiceStoreCertificate { [Security.Cryptography.X509Certificates.X509Certificate2]::new($blob) }
        $found = (Get-TestCatalogue).service_stores
        $found.state | Should -BeExactly 'truncated'
        $found.uses.Count | Should -Be 24
        Should -Invoke Read-WorkerServiceStoreCertificate -Times 25 -Exactly
    }
    It 'finds a certificate store whatever the case of its name' {
        $scan = @{ certs = @(); stores = @{} }
        Mock Open-WorkerStore { [pscustomobject]@{ Certificates = @($script:hosted) } | Add-Member ScriptMethod Dispose {} -PassThru }
        @(Get-WorkerServiceCertificates $scan 'webhosting').Count | Should -Be 1
        @(Get-WorkerServiceCertificates $scan 'WebHosting').Count | Should -Be 1
        Should -Invoke Open-WorkerStore -Times 1 -Exactly
    }
    It 'recognises <name> without a registry instance name' -ForEach @(@{ name = 'SQLServerReportingServices' }, @{ name = 'PowerBIReportServer' }) {
        Test-WorkerReportServer | Should -BeFalse
        $script:installed[$name] = $true
        Mock Get-WorkerReportServerBindings { @{ Instance='SSRS'; Application='ReportServerWebService'; Hash=$script:sql.Thumbprint; Address='0.0.0.0'; Port=443 } }
        (Get-TestCatalogue).reporting_services.uses[0].fingerprint | Should -BeExactly (Get-WorkerSha256 $script:sql.RawData)
        Mock Get-WorkerLocalService { throw 'access denied' }
        { Test-WorkerReportServer } | Should -Throw
    }
    It 'reads the PRTG certificate file, and refuses <what>' -ForEach @(
        @{ what = 'nothing'; state = 'read'; change = {} }
        @{ what = 'a file with a private key'; state = 'unavailable'; change = { [IO.File]::WriteAllBytes($file, $script:web.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx)) } }
        @{ what = 'a file that is too large'; state = 'unavailable'; change = { [IO.File]::WriteAllBytes($file, [byte[]]::new(65537)) } }
        @{ what = 'an empty file'; state = 'unavailable'; change = { [IO.File]::WriteAllBytes($file, [byte[]]::new(0)) } }
        @{ what = 'a program folder behind a junction'; state = 'unavailable'; change = {
            $link = Join-Path $TestDrive ([IO.Path]::GetRandomFileName())
            $null = New-Item -ItemType Junction -Path $link -Target (Split-Path $folder)
            $script:registry['SYSTEM\CurrentControlSet\Services\PRTGCoreService|ImagePath'] = '"' + (Join-Path $link 'program\PRTG Server.exe') + '"' } }
    ) {
        $folder = Join-Path (Join-Path $TestDrive ([IO.Path]::GetRandomFileName())) 'program'
        $file = Join-Path $folder 'cert\prtg.crt'
        [void][IO.Directory]::CreateDirectory((Split-Path $file))
        [IO.File]::WriteAllText($file, "-----BEGIN CERTIFICATE-----`n" + [Convert]::ToBase64String($script:web.RawData, 'InsertLineBreaks') + "`n-----END CERTIFICATE-----`n")
        $script:installed.PRTGCoreService = $true
        $script:registry['SYSTEM\CurrentControlSet\Services\PRTGCoreService|ImagePath'] = '"' + (Join-Path $folder 'PRTG Server.exe') + '"'
        . $change
        $found = (Get-TestCatalogue).prtg
        $found.state | Should -BeExactly $state
        if ($state -ceq 'read') { $found.uses[0].fingerprint | Should -BeExactly (Get-WorkerSha256 $script:web.RawData) }
    }
    It 'keeps one unreadable service from hiding the others and never reports the failure text' {
        $script:installed.IAS = $true; $script:installed.ADSync = $true; $script:installed.PRTGCoreService = $true
        Mock Get-WorkerNpsPolicies { throw 'C:\private\path secret text' }
        Mock Get-WorkerHttpSysPortEntries { throw 'secret text' }
        $found = Get-TestCatalogue
        $found.nps.state | Should -BeExactly 'unavailable'
        $found.prtg.state | Should -BeExactly 'unavailable'
        $found.http_sys_app.state | Should -BeExactly 'unavailable'
        $found.entra_connect.state | Should -BeExactly 'present'
        ConvertTo-Json $script:catalogue -Depth 6 | Should -Not -Match 'secret|private'
        Should -Invoke Get-WorkerHttpSysPortEntries -Times 1 -Exactly
    }
    It 'refuses a PRTG program path on a share' {
        $script:installed.PRTGCoreService = $true
        $script:registry['SYSTEM\CurrentControlSet\Services\PRTGCoreService|ImagePath'] = '"\\files.example.test\prtg\PRTG Server.exe"'
        (Get-TestCatalogue).prtg.state | Should -BeExactly 'unavailable'
    }
    It 'stops reading services when the lease runs out' {
        $clock = New-WorkerClock
        $clock.Elapsed = { 100.0 }
        $found = Get-TestCatalogue $clock 120
        @($found.Values | Where-Object { $_.state -cne 'unavailable' }).Count | Should -Be 0
        Should -Invoke Get-WorkerLocalService -Times 0 -Exactly
    }
    It 'gives all management queries one total, within the lease' {
        $script:left = 100.0
        $budget = New-WorkerReadBudget { $script:left } 20
        Get-WorkerReadTimeout $budget | Should -Be 8
        $script:left = 86.5
        Get-WorkerReadTimeout $budget | Should -Be 6
        $script:left = 80.5
        { Get-WorkerReadTimeout $budget } | Should -Throw 'operation_failed'
        $script:left = 5.0
        Get-WorkerReadTimeout (New-WorkerReadBudget { $script:left } 20) | Should -Be 5
        $script:left = -3.0
        { Get-WorkerReadTimeout (New-WorkerReadBudget { $script:left } 20) } | Should -Throw 'operation_failed'
    }
    It 'limits the rows of one service and makes any name a safe label' {
        $root = 'SOFTWARE\Microsoft\Microsoft SQL Server'
        $script:registry["names:$root\Instance Names\SQL"] = @('B<x>"' ) + @(1..40 | ForEach-Object { "I$_" })
        foreach ($name in $script:registry["names:$root\Instance Names\SQL"]) { $script:registry["$root\Instance Names\SQL|$name"] = 'MSSQL16.X' }
        $found = (Get-TestCatalogue).sql_server
        $found.state | Should -BeExactly 'truncated'
        $found.uses.Count | Should -Be 24
        $found.uses[0].place | Should -BeExactly 'Instance B_x__'
    }
    It 'shortens the catalogue before it would displace any other part of the report' {
        $lease = @{ id = 'a' * 32; lease = 'b' * 64 }
        $row = { param($n) [ordered]@{ place = 'Instance ' + ('x' * 180) + $n; fingerprint = 'c' * 64; not_after = '2028-01-01T00:00:00.0000000Z' } }
        $services = @(foreach ($name in 'sql_server','smb_quic','nps') { [ordered]@{ service = $name; state = 'read'; uses = @(1..24 | ForEach-Object { & $row $_ }) } })
        $result = @{ certificates = @(); bindings = @(); discovery = @{ coverage = @{}; uses = @() } }
        Add-WorkerInventoryServices $lease $result $services
        [Text.Encoding]::UTF8.GetByteCount((ConvertTo-Json -InputObject $result.discovery.services -Compress -Depth 6)) | Should -BeLessOrEqual 16384
        $result.discovery.services.Count | Should -Be 3
        @($result.discovery.services | Where-Object { $_.state -ceq 'truncated' }).Count | Should -BeGreaterThan 0
        $full = @{ certificates = @('x' * 130900); bindings = @(); discovery = @{ coverage = @{}; uses = @() } }
        Add-WorkerInventoryServices $lease $full $services
        $full.discovery.Contains('services') | Should -BeFalse
    }
}

Describe 'Service catalogue offer' {
    BeforeEach {
        Mock Get-WorkerCertificates { ,@() }
        Mock Read-WorkerBindingDiscovery { @{ coverage = @{ personal_store = 'read' }; uses = @() } }
        Mock Read-WorkerServiceCatalogue { ,@([ordered]@{ service = 'veeam'; state = 'present'; uses = @() }) }
    }
    It 'adds the catalogue only when the server offered <offered>' -TestCases @(
        @{ offered = 'both'; details = $true; services = $true; expected = $true }
        @{ offered = 'names only'; details = $true; services = $false; expected = $false }
        @{ offered = 'no names'; details = $false; services = $true; expected = $false }
    ) {
        param($details, $services, $expected)
        Set-StrictMode -Version 3
        $context = New-WorkerContext $TestDrive $null $null (New-WorkerClock)
        $context.BindingDiscovery = $true; $context.CertificateDetails = $details; $context.ServiceCatalogue = $services
        $result = Invoke-WorkerOperation $context @{ id = ''; lease = ''; operation = @{ kind = 'inventory' } } 120 @{} @{}
        $result.discovery.Contains('services') | Should -Be $expected
    }
}
