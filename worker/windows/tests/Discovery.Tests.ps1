BeforeAll {
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Clock.ps1"
    . "$base/Wire.ps1"
    . "$base/Windows.ps1"
    . "$base/Agent.ps1"
    . "$base/State.ps1"
    . "$base/Export-RoleInventory.ps1"
    Initialize-WorkerTls
    function Invoke-TestInspection([switch] $Extended, $Clock = (New-WorkerClock)) {
        Set-StrictMode -Version 3
        $context = New-WorkerContext $TestDrive $null $null $Clock
        $context.BindingDiscovery = $true
        $context.ExtendedDiscovery = [bool]$Extended
        $inventory = Invoke-WorkerOperation $context @{operation=@{kind='inventory'}} 120 @{} @{}
        # Both service and scheduled-task reports serialize through ConvertTo-Json.
        $body = ConvertTo-Json -InputObject @{result=$inventory} -Compress -Depth 12
        $bytes = [Text.Encoding]::UTF8.GetBytes($body)
        $bytes.Length | Should -BeLessThan 130000
        return (ConvertFrom-WorkerJson $bytes).result
    }
}

Describe 'Unpaired Windows certificate usage' {
    BeforeEach {
        # Pester shares TestDrive within this Describe block.
        [IO.File]::Delete((Join-Path $TestDrive 'tomcat-inventory.json'))
        [IO.File]::Delete((Join-Path $TestDrive 'exchange-inventory.json'))
        [IO.File]::Delete((Join-Path $TestDrive 'rds-inventory.json'))
        $script:hash = [byte[]](1..20)
        $script:leaf = [pscustomobject]@{
            Thumbprint = [BitConverter]::ToString($script:hash).Replace('-','')
            RawData = [byte[]](21..40); HasPrivateKey = $true; Archived = $false
            NotAfter = [datetime]::new(2040, 5, 1, 0, 0, 0, [DateTimeKind]::Utc)
        }
        $script:leaf | Add-Member ScriptMethod Dispose {}
        $script:fp = Get-WorkerSha256 $script:leaf.RawData
        Mock Get-WorkerCertificates { ,@($script:leaf) }
        Mock Get-WorkerGatewayState { @{ Present = $true; Configured = $true; Hash = $script:hash } }
        Mock Get-WorkerGatewayPorts { @{Http=443;Rpc=443} }
        Mock Get-WorkerTerminalSetting { @{ SSLCertificateSHA1HashType = 1 } }
        Mock Get-WorkerLocalHttpsListeners { [pscustomobject]@{Address='*';Port=5986;CertificateThumbprint=$script:leaf.Thumbprint} }
        Mock Get-WorkerSstpConfiguredFingerprint { throw 'sensitive failure text' }
        Mock Get-Service { throw 'no NTDS' }
        Mock Get-WorkerAdfsIdentities { throw 'not installed' }
        Mock Get-WorkerAdfsSslBindings { throw 'not installed' }
        Mock Assert-WorkerAdmin {}
        Mock Protect-RoleInventoryFile {}
        Mock Get-WorkerDirectory { $TestDrive }
        Mock Get-WorkerLocalFqdn { 'mail.example.test' }
        Mock Get-WorkerDirectoryLeaf { throw 'unavailable' }
        Mock Open-WorkerNtdsStore { throw 'unavailable' }
        Mock Assert-WorkerAcl {}
        Mock Open-WorkerIis {
            $manager = [pscustomobject]@{ Sites = @(@{Name='Example'; Bindings=@(
                @{Protocol='https'; BindingInformation='*:443:'; SslFlags=0; CertificateStoreName='My'; CertificateHash=$script:hash},
                @{Protocol='https'; BindingInformation='*:443:a.example.test'; SslFlags=1; CertificateStoreName='My'; CertificateHash=$script:hash},
                @{Protocol='http'; BindingInformation='*:80:'}
            )}) }
            $manager | Add-Member ScriptMethod Dispose {}
            $manager
        }
        Mock Get-WorkerHttpSysPortEntries {
            @{Mode='ip';Name='0.0.0.0';Port=443;Hash=$script:hash;Store='My'}
            @{Mode='sni';Name='a.example.test';Port=443;Hash=$script:hash;Store='My'}
            @{Mode='ip';Name='::';Port=9443;Hash=$script:hash;Store='My'}
        }
        Mock Set-WorkerBindingHash { throw 'must never write' }
    }
    It 'offers the same bounded local diagnostics without contacting the server or performing a write' {
        Mock Invoke-WorkerRequest { throw 'must not make a request' }
        Mock Get-WorkerCertificateDetails { [ordered]@{ name = 'gateway.example.test' } }
        Mock Add-WorkerCertificateLabels { $out.friendly_name = 'Test gateway' }
        $inventory = Get-WorkerLocalDiagnostics $TestDrive (New-WorkerClock) ''
        $inventory.certificates.Count | Should -Be 1
        $inventory.certificates[0].details.friendly_name | Should -BeExactly 'Test gateway'
        $inventory.discovery.coverage.sstp | Should -BeExactly 'unavailable'
        $inventory.discovery.coverage.rdgw | Should -BeExactly 'read'
        @($inventory.discovery.uses | Where-Object { $_.provider -ceq 'rdgw' -and $_.fingerprint -ceq $script:fp }).Count | Should -Be 1
        (ConvertTo-Json -InputObject $inventory -Depth 12) | Should -Not -Match 'sensitive failure text|RawData|receipt|password|token'
        Should -Invoke Invoke-WorkerRequest -Times 0 -Exactly
        Should -Invoke Set-WorkerBindingHash -Times 0 -Exactly
    }

    It 'keeps discovery outside managed selections and correlates shared registrations without a paired selector' {
        $inventory = Invoke-TestInspection
        $inventory.certificates.Count | Should -Be 1
        $inventory.bindings.Count | Should -Be 0
        $report = $inventory.discovery
        $report.coverage.iis | Should -BeExactly 'read'
        $report.coverage.winrm_https | Should -BeExactly 'read'
        $report.coverage.rdgw | Should -BeExactly 'read'
        $report.coverage.sstp | Should -BeExactly 'unavailable'
        $report.coverage.rds_role | Should -BeExactly 'unsupported'
        $report.coverage.Contains('adfs') | Should -BeFalse
        $report.uses.Count | Should -Be 8
        @($report.uses | Where-Object { $_.shared }).Count | Should -Be 3
        ($report.uses | Where-Object { $_.place -eq 'Example *:443:a.example.test' }).fingerprint | Should -BeExactly $script:fp
        ($report.uses | Where-Object { $_.place -eq 'ip [::]:9443' }).fingerprint | Should -BeExactly $script:fp
        Should -Invoke Get-WorkerHttpSysPortEntries -Times 1 -Exactly -ParameterFilter { $Port -eq 0 }
        Should -Invoke Set-WorkerBindingHash -Times 0
    }
    It 'resolves a repeated personal-store thumbprint once per scan and reads it again on the next scan' {
        $script:lookup = ${function:Find-WorkerThumbprint}
        Mock Find-WorkerThumbprint { & $script:lookup $Certificates $Hash }
        Mock Get-WorkerHttpSysPortEntries {
            foreach ($port in 1001..1072) { @{Mode='ip';Name='0.0.0.0';Port=$port;Store='';Hash=$script:hash} }
        }
        $first = (Invoke-TestInspection).discovery
        @($first.uses | Where-Object { $_.provider -eq 'http_sys' -and $_.fingerprint -ceq $script:fp }).Count | Should -Be 72
        Should -Invoke Find-WorkerThumbprint -Times 1 -Exactly
        $script:leaf.RawData = [byte[]](41..60)
        $second = (Invoke-TestInspection).discovery
        ($second.uses | Where-Object { $_.provider -eq 'rdgw' }).fingerprint | Should -BeExactly (Get-WorkerSha256 $script:leaf.RawData)
        Should -Invoke Find-WorkerThumbprint -Times 2 -Exactly
        Should -Invoke Set-WorkerBindingHash -Times 0
    }
    It 'leaves an ambiguous thumbprint unresolved for every provider in the scan' {
        Mock Get-WorkerCertificates { ,@($script:leaf,$script:leaf.PSObject.Copy()) }
        $report = (Invoke-TestInspection).discovery
        foreach ($provider in @('rdgw','iis','http_sys')) {
            $report.coverage[$provider] | Should -BeExactly 'partial'
        }
        @($report.uses | Where-Object { $_.fingerprint }).Count | Should -Be 0
        Should -Invoke Set-WorkerBindingHash -Times 0
    }
    It 'keeps identical thumbprints separate by store and marks central and unknown stores unresolved' {
        $script:webLeaf = [pscustomobject]@{ Thumbprint=$script:leaf.Thumbprint; RawData=[byte[]](61..80); Disposed=$false }
        $script:webLeaf | Add-Member ScriptMethod Dispose { $this.Disposed = $true }
        Mock Open-WorkerStore {
            $store = [pscustomobject]@{Certificates=@($script:webLeaf)}
            $store | Add-Member ScriptMethod Dispose {}
            $store
        }
        Mock Get-WorkerHttpSysPortEntries {
            @{Mode='ip';Name='0.0.0.0';Port=443;Store='WebHosting';Hash=$script:hash}
            @{Mode='sni';Name='b.example.test';Port=443;Store='WebHosting';Hash=$script:hash}
            @{Mode='ip';Name='0.0.0.0';Port=444;Store='Other';Hash=$script:hash}
            @{Mode='ccs';Name='';Port=443;Store='';Hash=@()}
        }
        $report = (Invoke-TestInspection).discovery
        $report.coverage.http_sys | Should -BeExactly 'partial'
        ($report.uses | Where-Object { $_.provider -eq 'rdgw' }).fingerprint | Should -BeExactly $script:fp
        ($report.uses | Where-Object { $_.place -eq 'sni b.example.test:443' }).fingerprint | Should -BeExactly (Get-WorkerSha256 $script:webLeaf.RawData)
        ($report.uses | Where-Object { $_.place -eq 'ip 0.0.0.0:444' }).fingerprint | Should -BeExactly ''
        $script:webLeaf.Disposed | Should -BeTrue
        Should -Invoke Open-WorkerStore -Times 1 -Exactly
        Should -Invoke Open-WorkerStore -Times 1 -Exactly -ParameterFilter { $Name -eq 'WebHosting' -and !$Write }
    }
    It 'distinguishes unresolved leaf, absent gateway, denied IIS and unsupported roles without reporting raw errors' {
        Mock Open-WorkerIis { throw 'access denied in a private path' }
        Mock Get-WorkerGatewayState { @{Present=$false} }
        Mock Get-WorkerHttpSysPortEntries { @{Mode='ip';Name='0.0.0.0';Port=443;Store='My';Hash=[byte[]](5..24)} }
        $report = (Invoke-TestInspection).discovery
        $report.coverage.iis | Should -BeExactly 'unavailable'
        $report.coverage.http_sys | Should -BeExactly 'partial'
        $report.coverage.rdgw | Should -BeExactly 'absent'
        ($report.uses | Where-Object { $_.provider -eq 'http_sys' }).fingerprint | Should -BeExactly ''
        ($report | ConvertTo-Json -Depth 6) | Should -Not -Match 'private path|sensitive failure'
    }
    It 'bounds individual providers so other role observations remain available' {
        Mock Get-WorkerHttpSysPortEntries {
            foreach ($port in 1001..1091) { @{Mode='ip';Name='0.0.0.0';Port=$port;Store='My';Hash=$script:hash} }
        }
        $report = (Invoke-TestInspection).discovery
        $report.coverage.http_sys | Should -BeExactly 'truncated'
        @($report.uses | Where-Object { $_.provider -eq 'http_sys' }).Count | Should -Be 72
        $report.coverage.rdgw | Should -BeExactly 'read'
    }
    It 'reports truncated personal inventory and still reads services when there are over 256 leaves' {
        Mock Get-WorkerCertificates {
            $all = @(foreach ($n in 0..256) {
                $cert = [pscustomobject]@{
                    Thumbprint = ('{0:X40}' -f $n); HasPrivateKey = $true; Archived = $false
                    RawData = [BitConverter]::GetBytes([int]$n); NotAfter = $script:leaf.NotAfter
                }
                $cert | Add-Member ScriptMethod Dispose {}
                $cert
            })
            return ,$all
        }
        $inventory = Invoke-TestInspection
        $inventory.certificates.Count | Should -Be 256
        $inventory.discovery.coverage.personal_store | Should -BeExactly 'truncated'
        $inventory.discovery.coverage.iis | Should -BeExactly 'partial'
        Should -Invoke Get-WorkerGatewayState -Times 1
    }
    It 'never runs providers on an old server or a fingerprint-specific delivery operation' {
        $ctx = New-WorkerContext $TestDrive $null $null (New-WorkerClock)
        $legacy = Invoke-WorkerOperation $ctx @{operation=@{kind='inventory'}} 120 @{} @{}
        $legacy.ContainsKey('discovery') | Should -BeFalse
        $ctx.BindingDiscovery = $true
        $delivery = Invoke-WorkerOperation $ctx @{operation=@{kind='inventory';fingerprint=('a' * 64)}} 120 @{} @{}
        $delivery.ContainsKey('discovery') | Should -BeFalse
        Should -Invoke Get-WorkerGatewayState -Times 0
        Should -Invoke Open-WorkerIis -Times 0
        Should -Invoke Get-WorkerHttpSysPortEntries -Times 0
    }
    It 'uses the current poll feature and drops it immediately when an older server takes over' {
        $ctx = New-WorkerContext $TestDrive $null $null (New-WorkerClock)
        $ctx.Client = @{NotAfter = (& $ctx.Clock.Utc).AddDays(30)}
        $script:offer = @{Status=204;RetryAfter=0;BindingDiscovery=$true}
        Mock Invoke-WorkerRequest { $script:offer }
        $null = Invoke-WorkerCycle $ctx @{} @{}
        $ctx.BindingDiscovery | Should -BeTrue
        $script:offer.Remove('BindingDiscovery')
        $null = Invoke-WorkerCycle $ctx @{} @{}
        $ctx.BindingDiscovery | Should -BeFalse
    }
    It 'lists NTDS candidates without role activation, broker calls or LDAPS sessions' {
        Mock Get-Service { @{Status='Running'} } -ParameterFilter { $Name -eq 'NTDS' }
        Mock Open-WorkerNtdsStore {
            $store = [pscustomobject]@{Certificates=@($script:leaf)}
            $store | Add-Member ScriptMethod Dispose {}
            $store
        }
        Mock Read-WorkerLocalLdaps { throw 'must never contact a server' }
        Mock Read-WorkerRdsCertificate { throw 'must never contact a broker' }
        $report = (Invoke-TestInspection).discovery
        $report.coverage.ldaps | Should -BeExactly 'partial'
        ($report.uses | Where-Object { $_.provider -eq 'ldaps' }).fingerprint | Should -BeExactly $script:fp
        Should -Invoke Open-WorkerNtdsStore -Times 1 -Exactly -ParameterFilter { !$Write }
        Should -Invoke Read-WorkerLocalLdaps -Times 0
        Should -Invoke Read-WorkerRdsCertificate -Times 0
    }
    It 'reports TLS on a DC separately from NTDS candidates and keeps a failed global catalog read partial' {
        Mock Get-Service { @{Status='Running'} } -ParameterFilter { $Name -eq 'NTDS' }
        Mock Get-WorkerLocalFqdn { 'dc.example.test' }
        Mock Get-WorkerDirectoryLeaf { if ($Port -ne 636) { throw 'no GC' }; 'f' * 64 }
        Mock Open-WorkerNtdsStore {
            $store = [pscustomobject]@{Certificates=@($script:leaf)}
            $store | Add-Member ScriptMethod Dispose {}
            $store
        }
        $report = (Invoke-TestInspection -Extended).discovery
        $report.coverage.ldaps | Should -BeExactly 'partial'
        ($report.uses | Where-Object { $_.place -eq 'NTDS candidate' }).fingerprint | Should -BeExactly $script:fp
        ($report.uses | Where-Object { $_.place -eq 'Local TLS dc.example.test:636' }).fingerprint | Should -BeExactly ('f' * 64)
        Should -Invoke Get-WorkerDirectoryLeaf -Times 2 -Exactly -ParameterFilter { $Name -eq 'dc.example.test' -and $Port -in @(636,3269) }
        { [Vernimp.Windows.DirectoryCertificate]::ReadTrustedDirectoryLeaf('example.test',443) } | Should -Throw
    }
    It 'recognizes Exchange application pools and AD FS TLS bindings without claiming complete service coverage' {
        Mock Get-Service { @{Status='Running'} } -ParameterFilter { $Name -in @('adfssrv','MSExchangeServiceHost') }
        Mock Get-WorkerAdfsSslBindings { @{HostName='sts.example.test';PortNumber=49443;CertificateHash=$script:leaf.Thumbprint} }
        Mock Open-WorkerIis {
            $binding = @{ Protocol='https'; BindingInformation='*:443:'; SslFlags=0; CertificateStoreName='My'; CertificateHash=$script:hash }
            $manager = [pscustomobject]@{Sites=@(
                [pscustomobject]@{Name='Custom';Applications=@(@{Path='/owa';ApplicationPoolName='MSExchangeOWAAppPool'}); Bindings=@($binding)},
                [pscustomobject]@{Name='Default Web Site';Applications=@(@{Path='/owa';ApplicationPoolName='Custom'}); Bindings=@($binding)}
            )}
            $manager | Add-Member ScriptMethod Dispose {}
            $manager
        }
        $report = (Invoke-TestInspection -Extended).discovery
        $report.coverage.adfs | Should -BeExactly 'partial'
        $report.coverage.exchange | Should -BeExactly 'partial'
        ($report.uses | Where-Object { $_.provider -eq 'adfs' }).fingerprint | Should -BeExactly $script:fp
        ($report.uses | Where-Object { $_.provider -eq 'exchange' }).place | Should -BeExactly 'IIS Custom *:443:'
        $report.coverage.tomcat | Should -BeExactly 'unsupported'
    }
    It 'keeps NTDS candidates if the machine name cannot be read and never probes a fallback name' {
        Mock Get-Service { @{Status='Running'} } -ParameterFilter { $Name -eq 'NTDS' }
        Mock Get-WorkerLocalFqdn { throw 'private network details' }
        Mock Open-WorkerNtdsStore {
            $store = [pscustomobject]@{Certificates=@($script:leaf)}
            $store | Add-Member ScriptMethod Dispose {}
            $store
        }
        $report = (Invoke-TestInspection -Extended).discovery
        $report.coverage.ldaps | Should -BeExactly 'partial'
        ($report.uses | Where-Object { $_.place -eq 'NTDS candidate' }).fingerprint | Should -BeExactly $script:fp
        Should -Invoke Get-WorkerDirectoryLeaf -Times 0
        Should -Invoke Open-WorkerNtdsStore -Times 1 -Exactly -ParameterFilter { !$Write }
        Should -Invoke Set-WorkerBindingHash -Times 0
    }
    It 'distinguishes no LDAPS evidence from a trusted local handshake without NTDS access' {
        Mock Get-Service { @{Status='Running'} } -ParameterFilter { $Name -eq 'NTDS' }
        Mock Open-WorkerNtdsStore {
            $store = [pscustomobject]@{Certificates=@()}
            $store | Add-Member ScriptMethod Dispose {}
            $store
        }
        $report = (Invoke-TestInspection -Extended).discovery
        $report.coverage.ldaps | Should -BeExactly 'unavailable'
        @($report.uses | Where-Object { $_.provider -eq 'ldaps' }).Count | Should -Be 0
        Mock Open-WorkerNtdsStore { throw 'access denied' }
        Mock Get-WorkerDirectoryLeaf { 'f' * 64 } -ParameterFilter { $Port -eq 3269 }
        $report = (Invoke-TestInspection -Extended).discovery
        $report.coverage.ldaps | Should -BeExactly 'partial'
        ($report.uses | Where-Object { $_.provider -eq 'ldaps' }).place | Should -BeExactly 'Local TLS mail.example.test:3269'
        Should -Invoke Get-WorkerDirectoryLeaf -Times 4 -Exactly -ParameterFilter { $Port -in @(636,3269) }
    }
    It 'keeps independent Exchange IIS evidence when an expired snapshot and denied service lookup coincide' {
        $report = @{ computer=[Environment]::MachineName; captured=ConvertTo-WorkerUtc ((& (New-WorkerClock).Utc).AddDays(-2))
            coverage='read';uses=@(@{place='Exchange SMTP assigned';fingerprint=('f' * 64)}) }
        [IO.File]::WriteAllText((Join-Path $TestDrive 'exchange-inventory.json'), (ConvertTo-Json -InputObject $report -Depth 6 -Compress))
        Mock Open-WorkerIis {
            $binding = @{ Protocol='https'; BindingInformation='*:443:'; SslFlags=0; CertificateStoreName='My'; CertificateHash=$script:hash }
            $site = [pscustomobject]@{ Name='Exchange';Applications=@(@{Path='/owa';ApplicationPoolName='MSExchangeOWAAppPool'}); Bindings=@($binding) }
            $manager = [pscustomobject]@{Sites=@($site)}
            $manager | Add-Member ScriptMethod Dispose {}
            $manager
        }
        Mock Get-Service { throw 'private failure' }
        $report = (Invoke-TestInspection -Extended).discovery
        $report.coverage.exchange | Should -BeExactly 'partial'
        $rows = @($report.uses | Where-Object { $_.provider -eq 'exchange' })
        $rows.Count | Should -Be 1
        $rows[0].place | Should -BeExactly 'IIS Exchange *:443:'
        $rows[0].fingerprint | Should -BeExactly $script:fp
        ($report | ConvertTo-Json -Depth 6) | Should -Not -Match 'private failure|SMTP assigned'
    }
    It 'reports an invalid Exchange snapshot without fabricating a usage row' {
        Mock Get-Service { @{Status='Running'} } -ParameterFilter { $Name -eq 'MSExchangeServiceHost' }
        [IO.File]::WriteAllText((Join-Path $TestDrive 'exchange-inventory.json'), '{"coverage":"read","uses":[]}')
        $report = (Invoke-TestInspection -Extended).discovery
        $report.coverage.exchange | Should -BeExactly 'unavailable'
        @($report.uses | Where-Object { $_.provider -eq 'exchange' }).Count | Should -Be 0
        $report.coverage.iis | Should -BeExactly 'read'
    }
    It 'does not claim full Exchange coverage with no certificate results' {
        Mock Get-RoleInventoryExchangeRows {}
        $summary = Export-WorkerRoleInventory Exchange
        $summary.Coverage | Should -BeExactly 'partial'
        $summary.Observations | Should -Be 0
    }
    It 'retains a service assignment but never attributes an unscoped send connector to this host' {
        Mock Get-RoleInventoryExchangeRows {
            if ($Read -eq 'Get-ExchangeCertificate') {
                @{Thumbprint=$script:leaf.Thumbprint;Issuer='CN=Test CA';Subject='CN=Mail';Services='SMTP'}
            }
            if ($Read -eq 'Get-SendConnector') { @{Name='Unknown';SourceTransportServers=@();TlsCertificateName=$null} }
        }
        $summary = Export-WorkerRoleInventory Exchange
        $summary.Coverage | Should -BeExactly 'partial'
        $summary.Observations | Should -Be 1
        $raw = [IO.File]::ReadAllText((Join-Path $TestDrive 'exchange-inventory.json'))
        $raw | Should -Match 'Exchange SMTP assigned'
        $raw | Should -Not -Match 'Unknown|CN=|Thumbprint|RawData'
    }
    It 'uses Exchange row 257 only to signal truncation' {
        Mock Get-RoleInventoryExchangeRows {
            if ($Read -eq 'Get-ExchangeCertificate') {
                foreach ($i in 1..256) {
                    @{Thumbprint=$script:leaf.Thumbprint;Issuer='CN=Test CA';Subject='CN=Mail';Services='None'}
                }
                @{Thumbprint=$script:leaf.Thumbprint;Issuer='CN=Test CA';Subject='CN=Mail';Services='IMAP'}
            }
        }
        Mock Get-RoleInventoryFingerprint { $script:fp }
        $summary = Export-WorkerRoleInventory Exchange
        $summary.Coverage | Should -BeExactly 'truncated'
        $summary.Observations | Should -Be 0
        Should -Invoke Get-RoleInventoryFingerprint -Times 256 -Exactly
    }
    It 'keeps both AD FS primary claims visible without treating them as a complete read' {
        Mock Get-Service { @{Status='Running'} } -ParameterFilter { $Name -eq 'adfssrv' }
        Mock Get-WorkerAdfsSslBindings { @{HostName='sts.example.test';PortNumber=443;CertificateHash=$script:leaf.Thumbprint} }
        Mock Get-WorkerAdfsIdentities {
            foreach ($kind in @('Token-Signing','Token-Decrypting','Service-Communications')) {
                @{CertificateType=$kind; IsPrimary=$true; Certificate=$script:leaf}
            }
            @{CertificateType='TokenSigning'; IsPrimary=$true; Certificate=@{RawData=[byte[]](61..80)}}
        }
        $report = (Invoke-TestInspection -Extended).discovery
        $report.coverage.adfs | Should -BeExactly 'partial'
        $signing = @($report.uses | Where-Object { $_.place -eq 'Token-Signing primary' })
        $signing.Count | Should -Be 2
        $signing[0].fingerprint | Should -Not -BeExactly $signing[1].fingerprint
    }
    It 'retains later AD FS bindings when one row is invalid and requires usable TLS evidence as well as identities' {
        Mock Get-Service { @{Status='Running'} } -ParameterFilter { $Name -eq 'adfssrv' }
        Mock Get-WorkerAdfsIdentities {
            foreach ($kind in @('Token-Signing','Token-Decrypting','Service-Communications')) {
                @{CertificateType=$kind; IsPrimary=$true; Certificate=$script:leaf}
            }
        }
        Mock Get-WorkerAdfsSslBindings {}
        (Invoke-TestInspection -Extended).discovery.coverage.adfs | Should -BeExactly 'partial'
        Mock Get-WorkerAdfsSslBindings {
            @{HostName='bad.example.test';PortNumber=443;CertificateHash='invalid'}
            @{HostName='sts.example.test';PortNumber=443;CertificateHash=$script:leaf.Thumbprint}
        }
        $report = (Invoke-TestInspection -Extended).discovery
        $report.coverage.adfs | Should -BeExactly 'partial'
        ($report.uses | Where-Object { $_.place -eq 'TLS sts.example.test:443' }).fingerprint | Should -BeExactly $script:fp
        Mock Get-WorkerAdfsSslBindings { @{HostName='sts.example.test';PortNumber=443;CertificateHash=$script:leaf.Thumbprint} }
        (Invoke-TestInspection -Extended).discovery.coverage.adfs | Should -BeExactly 'read'
    }
    It 'keeps an unresolved Tomcat row partial even if the snapshot claims a complete read' {
        $path = Join-Path $TestDrive 'tomcat-inventory.json'
        [IO.File]::WriteAllText($path,'{"coverage":"read","uses":[{"place":"Tomcat 8443","fingerprint":""}]}')
        $report = (Invoke-TestInspection -Extended).discovery
        $report.coverage.tomcat | Should -BeExactly 'partial'
        ($report.uses | Where-Object { $_.provider -eq 'tomcat' }).fingerprint | Should -BeExactly ''
    }
    It 'rejects future and exactly day-old Tomcat files and role capture times independently' {
        $script:now = [datetime]::new(2026, 12, 12, 10, 0, 0, [DateTimeKind]::Utc)
        $clock = @{ Utc={ $script:now }; Elapsed={ 0.0 } }
        foreach ($time in @($script:now.AddSeconds(1), $script:now.AddDays(-1))) {
            $path = Join-Path $TestDrive 'tomcat-inventory.json'
            [IO.File]::WriteAllText($path,'{"coverage":"read","uses":[]}')
            [IO.File]::SetLastWriteTimeUtc($path, $time)
            $path = Join-Path $TestDrive 'rds-inventory.json'
            $data = @{ computer=[Environment]::MachineName; captured=ConvertTo-WorkerUtc $time
                coverage='read';uses=@(@{place='RDS RDPublishing deployment';fingerprint=$script:fp}) }
            [IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject $data -Depth 6 -Compress))
            [IO.File]::SetLastWriteTimeUtc($path, $script:now)
            $report = (Invoke-TestInspection -Extended -Clock $clock).discovery
            $report.coverage.tomcat | Should -BeExactly 'unavailable'
            $report.coverage.rds_role | Should -BeExactly 'unavailable'
            @($report.uses | Where-Object { $_.provider -in @('tomcat','rds_role') }).Count | Should -Be 0
        }
    }
    It 'reads only a current bounded Tomcat report from the protected state directory' {
        $path = Join-Path $TestDrive 'tomcat-inventory.json'
        $json = '{"coverage":"partial","uses":[{"place":"Tomcat 8443 host example.test alias server","fingerprint":"' + $script:fp + '"}]}'
        [IO.File]::WriteAllText($path,$json)
        $report = (Invoke-TestInspection -Extended).discovery
        $report.coverage.tomcat | Should -BeExactly 'partial'
        ($report.uses | Where-Object { $_.provider -eq 'tomcat' }).fingerprint | Should -BeExactly $script:fp
        Should -Invoke Assert-WorkerAcl -Times 1 -Exactly -ParameterFilter { $Path -like '*tomcat-inventory.json' }
        [IO.File]::SetLastWriteTimeUtc($path, (& (New-WorkerClock).Utc).AddDays(-1))
        (Invoke-TestInspection -Extended).discovery.coverage.tomcat | Should -BeExactly 'unavailable'
        [IO.File]::WriteAllText($path, ('x' * 65537))
        (Invoke-TestInspection -Extended).discovery.coverage.tomcat | Should -BeExactly 'unavailable'
    }
    It 'rejects malformed or mixed-trust collector rows atomically' {
        $path = Join-Path $TestDrive 'tomcat-inventory.json'
        $row = '{"place":"Tomcat 8443","fingerprint":""}'
        foreach ($candidate in @(
            ('{"coverage":"read","uses":[' + $row + ',{"place":"Tomcat ../","fingerprint":""}]}'),
            ('{"coverage":"read","uses":[' + ((@($row)*65) -join ',') + ']}'),
            '{"coverage":"read","uses":[],"path":"external"}',
            '{"coverage":"read","uses":[{"place":"Tomcat 8443","fingerprint":"bad"}]}',
            '{"coverage":"read","coverage":"read","uses":[]}'
        )) {
            [IO.File]::WriteAllText($path,$candidate)
            $report = (Invoke-TestInspection -Extended).discovery
            $report.coverage.tomcat | Should -BeExactly 'unavailable'
            @($report.uses | Where-Object { $_.provider -eq 'tomcat' }).Count | Should -Be 0
        }
    }
    It 'isolates a provider refusal <reason> from other observations' -TestCases @(
        @{ reason = 'state_acl' }, @{ reason = 'state_reparse_point' }, @{ reason = 'unavailable' }
    ) {
        param($reason)
        $script:refusal = $reason
        Mock Read-WorkerTomcatUses { throw $script:refusal }
        $report = (Invoke-TestInspection -Extended).discovery
        $report.coverage.tomcat | Should -BeExactly 'unavailable'
        $report.coverage.iis | Should -BeExactly 'read'
        @($report.uses | Where-Object { $_.provider -eq 'iis' -and $_.fingerprint -eq $script:fp }).Count | Should -BeGreaterThan 0
    }
    It 'refuses a second link to a collector file and a state directory with an unsafe ACL' {
        $source = Join-Path $TestDrive 'other.json'
        [IO.File]::WriteAllText($source, '{"coverage":"read","uses":[]}')
        $path = Join-Path $TestDrive 'tomcat-inventory.json'
        $null = New-Item -ItemType HardLink -Path $path -Value $source -ErrorAction Stop
        (Invoke-TestInspection -Extended).discovery.coverage.tomcat | Should -BeExactly 'unavailable'
        [IO.File]::Delete($source)
        (Invoke-TestInspection -Extended).discovery.coverage.tomcat | Should -BeExactly 'read'
        Mock Assert-WorkerAcl { throw 'state_acl' } -ParameterFilter { $Root }
        (Invoke-TestInspection -Extended).discovery.coverage.tomcat | Should -BeExactly 'unavailable'
    }
    It 'recognizes AD FS signing and decrypting rollovers without accessing private keys, even when TLS enumeration fails' {
        Mock Get-Service { @{Status='Running'} } -ParameterFilter { $Name -eq 'adfssrv' }
        Mock Get-WorkerAdfsIdentities {
            $public = [pscustomobject]@{ RawData=$script:leaf.RawData }
            $public | Add-Member ScriptProperty PrivateKey { throw 'must never read the key' }
            @{CertificateType='Token-Signing'; IsPrimary=$true; Certificate=$public}
            @{CertificateType='TokenSigning'; IsPrimary=$false; Certificate=$public}
            @{CertificateType='Token-Decrypting'; IsPrimary=$true; Certificate=$public}
            @{CertificateType='Service-Communications'; IsPrimary=$true; Certificate=$public}
        }
        $report = (Invoke-TestInspection -Extended).discovery
        $report.coverage.adfs | Should -BeExactly 'partial'
        $adfs = @($report.uses | Where-Object { $_.provider -eq 'adfs' })
        $adfs.Count | Should -Be 4
        @($adfs | Where-Object { $_.place -eq 'Token-Signing secondary' }).Count | Should -Be 1
        ($adfs | Where-Object { $_.place -eq 'Token-Decrypting primary' }).fingerprint | Should -BeExactly $script:fp
    }
    It 'reports Exchange service assignments, both leaf candidates on renewal and local send connectors only' {
        Mock Get-Service { @{Status='Running'} } -ParameterFilter { $Name -eq 'MSExchangeServiceHost' }
        $script:other = [pscustomobject]@{Thumbprint=('B' * 40);RawData=[byte[]](9..15);HasPrivateKey=$true;Archived=$false;NotAfter=$script:leaf.NotAfter}
        $script:other | Add-Member ScriptMethod Dispose {}
        Mock Get-WorkerCertificates { ,@($script:leaf,$script:other) }
        Mock Get-RoleInventoryExchangeRows {
            switch ($Read) {
                'Get-ExchangeCertificate' {
                    @{Thumbprint=$script:leaf.Thumbprint;Issuer='CN=Test CA';Subject='CN=Mail';Services='IIS, SMTP, IMAP, POP'}
                    @{Thumbprint=$script:other.Thumbprint;Issuer='CN=Test CA';Subject='CN=Mail';Services='SMTP'}
                }
                'Get-ReceiveConnector' { @{Name='Frontend';TlsCertificateName='<I>CN=Test CA<S>CN=Mail'} }
                'Get-SendConnector' {
                    @{Name='Local relay';SourceTransportServers=@([Environment]::MachineName);TlsCertificateName=$null}
                    @{Name='Foreign relay';SourceTransportServers=@('other.example.test');TlsCertificateName=$null}
                }
            }
        }
        $summary = Export-WorkerRoleInventory Exchange
        Should -Invoke Protect-RoleInventoryFile -Times 1 -Exactly
        $summary.Coverage | Should -BeExactly 'partial'
        $report = (Invoke-TestInspection -Extended).discovery
        $report.coverage.exchange | Should -BeExactly 'partial'
        $rows = @($report.uses | Where-Object { $_.provider -eq 'exchange' })
        ($rows | Where-Object { $_.place -eq 'Exchange IMAP assigned' }).fingerprint | Should -BeExactly $script:fp
        @($rows | Where-Object { $_.place -eq 'Exchange SMTP Receive Frontend candidate' }).Count | Should -Be 2
        @($rows | Where-Object { $_.place -eq 'Exchange SMTP Send Local relay automatic' }).Count | Should -Be 1
        $raw = [IO.File]::ReadAllText((Join-Path $TestDrive 'exchange-inventory.json'))
        $raw | Should -Not -Match 'Foreign relay|CN=|Thumbprint|RawData|HasPrivateKey'
        Should -Invoke Get-RoleInventoryExchangeRows -Times 3 -Exactly
    }
    It 'reports all four RDS roles from a local broker, marks unavailable roles and rejects a different computer' {
        Mock Get-Service { @{Status='Running'} } -ParameterFilter { $Name -eq 'Tssdis' }
        Mock Import-WorkerRemoteDesktop {}
        Mock Read-WorkerRdsCertificate {
            if ($Role -eq 'RDRedirector') { throw 'redacted broker failure' }
            @{Role=$Role;Thumbprint=$script:leaf.Thumbprint}
        }
        $summary = Export-WorkerRoleInventory RDS
        $summary.Observations | Should -Be 4
        $report = (Invoke-TestInspection -Extended).discovery
        $report.coverage.rds_role | Should -BeExactly 'partial'
        ($report.uses | Where-Object { $_.place -eq 'RDS RDPublishing deployment' }).fingerprint | Should -BeExactly $script:fp
        ($report.uses | Where-Object { $_.place -eq 'RDS RDRedirector unavailable' }).fingerprint | Should -BeExactly ''
        Should -Invoke Read-WorkerRdsCertificate -Times 4 -Exactly -ParameterFilter { $Broker -eq 'mail.example.test' }
        $path = Join-Path $TestDrive 'rds-inventory.json'
        $raw = [IO.File]::ReadAllText($path)
        $raw | Should -Not -Match 'redacted broker failure'
        [IO.File]::WriteAllText($path,$raw.Replace([Environment]::MachineName,'different-machine'))
        (Invoke-TestInspection -Extended).discovery.coverage.rds_role | Should -BeExactly 'unavailable'
        Should -Invoke Read-WorkerRdsCertificate -Times 4 -Exactly
    }
    It 'keeps TLS when AD FS identity reads fail and refuses an old report with a fresh file timestamp' {
        Mock Get-Service { @{Status='Running'} } -ParameterFilter { $Name -eq 'adfssrv' }
        Mock Get-WorkerAdfsSslBindings { @{HostName='sts.example.test';PortNumber=443;CertificateHash=$script:leaf.Thumbprint} }
        $old = @{ computer=[Environment]::MachineName; captured=ConvertTo-WorkerUtc ((& (New-WorkerClock).Utc).AddDays(-2))
            coverage='read';uses=@(@{place='RDS RDPublishing deployment';fingerprint=$script:fp}) }
        [IO.File]::WriteAllText((Join-Path $TestDrive 'rds-inventory.json'), (ConvertTo-Json -InputObject $old -Depth 6 -Compress))
        $report = (Invoke-TestInspection -Extended).discovery
        $report.coverage.adfs | Should -BeExactly 'partial'
        ($report.uses | Where-Object { $_.provider -eq 'adfs' }).fingerprint | Should -BeExactly $script:fp
        $report.coverage.rds_role | Should -BeExactly 'unavailable'
        @($report.uses | Where-Object { $_.provider -eq 'rds_role' }).Count | Should -Be 0
    }
}
