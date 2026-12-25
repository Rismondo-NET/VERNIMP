BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Clock.ps1"
    . "$base/Wire.ps1"
    . "$base/State.ps1"
    . "$base/Windows.ps1"
    . "$base/Agent.ps1"
    Initialize-WorkerTls
    function New-FakeIis($Sites) {
        $mgr = [pscustomobject]@{ Sites=$Sites; Commits=0 }
        $mgr | Add-Member ScriptMethod CommitChanges {}
        $mgr | Add-Member ScriptMethod Dispose {}
        $mgr
    }
    function New-FakeIisBinding([string]$Where, [int]$Flags, [byte[]]$Hash) {
        [pscustomobject]@{ Protocol='https'; BindingInformation=$Where; SslFlags=$Flags; CertificateHash=$Hash; CertificateStoreName='My' }
    }
    function Set-FakeRegistration($Manager, $Endpoint, [byte[]] $NewHash) {
        $Manager.Commits++
        foreach ($site in $Manager.Sites) {
            foreach ($binding in $site.Bindings) {
                if ($binding.Protocol -cne 'https' -or ([bool]([int]$binding.SslFlags -band 1)) -ne $Endpoint.Sni -or
                    $binding.BindingInformation -cnotmatch '\A(.+):([0-9]+):([^:]*)\z') { continue }
                if ([int]$Matches[2] -ne $Endpoint.Port) { continue }
                $name = if ($Endpoint.Sni) { $Matches[3] } elseif ($Matches[1] -eq '*') { '0.0.0.0' } else { $Matches[1].Trim('[', ']') }
                if ($name -ieq $Endpoint.Name) {
                    $binding.CertificateHash = $NewHash
                    $binding.CertificateStoreName = 'My'
                }
            }
        }
    }
    function New-DesiredCertificate([byte[]] $Hash) {
        $desired = [pscustomobject]@{ Hash = $Hash }
        $desired | Add-Member ScriptMethod GetCertHash { return ,$this.Hash }
        return $desired
    }
    function New-GatewayRow([byte[]] $Hash) {
        return (New-CimInstance -ClientOnly -ClassName Win32_TSGatewayServerSettingTest -Property @{ IsConfigured = $true; CertHash = $Hash })
    }
    function New-SelfSigned {
        $rsa = [Security.Cryptography.RSA]::Create(2048)
        try {
            $csr = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=prior', $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $utc = & (New-WorkerClock).Utc
            return $csr.CreateSelfSigned($utc.AddDays(-1), $utc.AddDays(1))
        } finally { $rsa.Dispose() }
    }
    $mine = [byte[]]@(1..20)
    $theirs = [byte[]]@(21..40)
    $wanted = New-DesiredCertificate ([byte[]]@(41..60))
    Mock Set-WorkerIisHttpSysEntry { throw 'native IIS writes require a test double' }
    Mock Read-WorkerHttpSysExtended { 'ext' }
}
Describe 'A non-SNI IIS write needs an HTTP.sys entry that IIS owns' {
    BeforeEach {
        $script:entries = @{}
        $script:sni = @{}
        Mock Read-WorkerHttpSysSniEntry {
            $key = $HostName + ':' + $Port
            if ($script:sni.ContainsKey($key)) { $script:sni[$key] } else { @{ Found = $false; Hash = [byte[]]@(); AppId = '' } }
        }
        $script:asked = [Collections.Generic.List[string]]::new()
        $script:gateway = @{ Present = $false; Configured = $false; Hash = [byte[]]@(); Ports = @() }
        $script:ports = @{ Http = 443; Rpc = 443 }
        $script:iisApp = '4dc3e181-e14b-4a21-b022-59fc669b0914'   # as shown for an IIS site by Microsoft Learn
        $script:otherApp = 'd2a0b0c1-1111-4222-8333-444455556666' # SSTP or ADFS-like: any other application ID
        $binding = @{ kind='iis'; params=@{site='A';ip='*';port='443';hostname=''} }
        $target = New-FakeIisBinding '*:443:' 0 $mine
        $script:iis = New-FakeIis @(@{Name='A';Bindings=@($target)})
        Mock Open-WorkerIis { $script:iis }
        Mock Assert-WorkerPriorHash {} -ParameterFilter { $null -ne $Hash -and $Hash.Length -gt 0 }
        Mock Set-WorkerIisHttpSysEntry {
            Set-FakeRegistration $script:iis $Target $Hash
            $table = if ($Target.Sni) { $script:sni } else { $script:entries }
            $table[$Target.Name + ':' + $Target.Port] = @{ Found = $true; Hash = $Hash; AppId = $script:iisApp; Store = 'My'; Policy = $Target.Before['Policy'] }
        }
        function Set-FakePair([string] $Ip, [string] $Other) {
            # One site on two addresses of port 443, each with its own HTTP.sys entry.
            $names = @(foreach ($a in $Ip, $Other.Trim('[', ']')) { if ($a -eq '*') { '0.0.0.0' } else { $a } })
            $script:targetEntry = $names[0] + ':443'; $script:otherEntry = $names[1] + ':443'
            $binding.params.ip = $Ip
            $target.BindingInformation = $(if ($Ip.Contains(':')) { "[$Ip]" } else { $Ip }) + ':443:'
            $target.CertificateHash = $mine
            $script:neighbor = New-FakeIisBinding ($Other + ':443:') 0 $theirs
            $script:iis = New-FakeIis @(@{Name='A';Bindings=@($target, $script:neighbor)})
            $script:entries.Clear()
            $script:entries[$otherEntry] = @{ Found = $true; Hash = $theirs; AppId = $script:iisApp; Store = 'My' }
            $script:entries[$targetEntry] = @{ Found = $true; Hash = $mine; AppId = $script:iisApp; Store = 'My' }
        }
        Mock Get-WorkerGatewayState { $script:gateway }
        Mock Get-WorkerGatewayPorts { $script:ports }
        Mock Read-WorkerHttpSysEntry {
            $script:asked.Add($Ip + ':' + $Port)
            $key = $Ip + ':' + $Port
            if ($script:entries.ContainsKey($key)) { $script:entries[$key] } else { @{ Found = $false; Hash = [byte[]]@(); AppId = '' } }
        }
    }
    It 'writes when the entry is owned by IIS, and ignores an absent IPv6 wildcard' {
        $script:entries['0.0.0.0:443'] = @{ Found = $true; Hash = $mine; AppId = $script:iisApp }
        Set-WorkerBindingHash $binding $wanted {} @() ''
        $script:iis.Commits | Should -Be 1
        @($script:asked) | Should -Be @('0.0.0.0:443', ':::443', ':::443', '0.0.0.0:443')
    }
    It 'writes a wildcard binding that has no HTTP.sys entry yet: <ip>' -TestCases @(@{ ip = '*' }, @{ ip = '0.0.0.0' }) {
        $binding.params.ip = $ip; $target.BindingInformation = $ip + ':443:'
        Set-WorkerBindingHash $binding $wanted {} @() ''
        $script:iis.Commits | Should -Be 1
        @($script:asked) | Should -Be @('0.0.0.0:443', ':::443', ':::443', '0.0.0.0:443')
    }
    It 'refuses to create an HTTP.sys entry for <ip>, which would take precedence over other users of the port' -TestCases @(
        @{ ip = '10.0.0.5'; where = '10.0.0.5:443:' }, @{ ip = '::'; where = '[::]:443:' }, @{ ip = '2001:db8::1'; where = '[2001:db8::1]:443:' }
    ) {
        # SSTP-like owner on the IPv4 wildcard: the new exact entry would be preferred over it.
        $script:entries['0.0.0.0:443'] = @{ Found = $true; Hash = $theirs; AppId = $script:otherApp }
        $binding.params.ip = $ip; $target.BindingInformation = $where
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_http_sys_absent_specific_ip'
        $script:iis.Commits | Should -Be 0
        $target.CertificateHash[0] | Should -Be 1
        (Get-WorkerEventText 'binding_http_sys_absent_specific_ip') | Should -Match 'take precedence'
    }
    It 'refuses an entry owned by another application, even when its hash is the IIS hash' {
        # IIS reads its hash from this very entry, so the hashes always agree. Only the owner tells.
        $script:entries['0.0.0.0:443'] = @{ Found = $true; Hash = $mine; AppId = $script:otherApp }
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_http_sys_foreign_owner'
        $script:iis.Commits | Should -Be 0
        $target.CertificateHash[0] | Should -Be 1
        (Get-WorkerEventText 'binding_http_sys_foreign_owner') | Should -Match 'another application'
    }
    It 'refuses an entry with no application ID, and a foreign IPv6 wildcard beside an IIS-owned IPv4 one' {
        $script:entries['0.0.0.0:443'] = @{ Found = $true; Hash = $mine; AppId = '00000000-0000-0000-0000-000000000000' }
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_http_sys_foreign_owner'
        $script:entries['0.0.0.0:443'] = @{ Found = $true; Hash = $mine; AppId = $script:iisApp }
        $script:entries[':::443'] = @{ Found = $true; Hash = $mine; AppId = $script:otherApp }
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_http_sys_foreign_owner'
        $script:iis.Commits | Should -Be 0
    }
    It 'checks a specific address by itself' {
        $binding.params.ip = '10.0.0.5'
        $target.BindingInformation = '10.0.0.5:443:'
        $script:entries['10.0.0.5:443'] = @{ Found = $true; Hash = $mine; AppId = $script:iisApp }
        Set-WorkerBindingHash $binding $wanted {} @() ''
        @($script:asked) | Should -Be @('10.0.0.5:443', '10.0.0.5:443')
        $script:entries['10.0.0.5:443'].AppId = $script:otherApp
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_http_sys_foreign_owner'
    }
    It 'changes <ip>:443 of a site and leaves <other> with its own entry as it is' -TestCases @(
        @{ ip = '*'; other = '127.0.0.1' }, @{ ip = '127.0.0.1'; other = '*' }, @{ ip = '0.0.0.0'; other = '127.0.0.1' }, @{ ip = '*'; other = '[::1]' }
        @{ ip = '::1'; other = '*' }, @{ ip = '::'; other = '127.0.0.1' }, @{ ip = '127.0.0.1'; other = '[::]' }
    ) {
        # As on every Exchange server, where both bindings belong to one site.
        Set-FakePair $ip $other
        Set-WorkerBindingHash $binding $wanted {} @() ''
        $script:iis.Commits | Should -Be 1
        $target.CertificateHash[0] | Should -Be 41
        $neighbor.CertificateHash[0] | Should -Be 21
        $script:entries[$otherEntry].Hash[0] | Should -Be 21
        # Then the other one, which finds the first already changed.
        $binding.params.ip = $other.Trim('[', ']')
        Set-WorkerBindingHash $binding $wanted {} @() ''
        $neighbor.CertificateHash[0] | Should -Be 41
        $script:iis.Commits | Should -Be 2
    }
    It 'refuses <ip>:443 beside <other> with <case>' -TestCases @(
        @{ ip = '*'; other = '127.0.0.1'; case = 'no entry of its own'; lose = 'other'; reason = 'binding_shared_iis_endpoint' }
        @{ ip = '*'; other = '127.0.0.1'; case = 'an entry without a certificate'; lose = 'hash'; reason = 'binding_shared_iis_endpoint' }
        @{ ip = '::'; other = '127.0.0.1'; case = 'no entry of its own for the other'; lose = 'other'; reason = 'binding_shared_iis_endpoint' }
        @{ ip = '127.0.0.1'; other = '*'; case = 'no entry of its own for the target'; lose = 'target'; reason = 'binding_http_sys_absent_specific_ip' }
        @{ ip = '*'; other = '[::]'; case = 'both for all addresses'; reason = 'binding_shared_iis_endpoint' }
        @{ ip = '::'; other = '*'; case = 'both for all addresses, the other way'; reason = 'binding_shared_iis_endpoint' }
        @{ ip = '*'; other = '10.0.0.5'; case = 'an address that others reach'; reason = 'binding_shared_iis_endpoint' }
        @{ ip = '2001:db8::1'; other = '*'; case = 'an address that others reach, the other way'; reason = 'binding_shared_iis_endpoint' }
        @{ ip = '*'; other = '0.0.0.0'; case = 'the same entry'; reason = 'binding_shared_iis_endpoint' }
        @{ ip = '*'; other = '127.0.0.1'; case = 'the other in the central store'; flags = 2; reason = 'binding_shared_iis_endpoint' }
        @{ ip = '127.0.0.1'; other = '*'; case = 'the other in the central store, the other way'; flags = 2; reason = 'binding_shared_iis_endpoint' }
    ) {
        param($ip, $other, $lose, $flags, $reason)
        Set-FakePair $ip $other
        if ($lose -ceq 'other') { $script:entries.Remove($otherEntry) }
        if ($lose -ceq 'hash') { $script:entries[$otherEntry].Hash = [byte[]]@() }
        if ($lose -ceq 'target') { $script:entries.Remove($targetEntry) }
        $neighbor.SslFlags = [int]$flags
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage $reason
        $script:iis.Commits | Should -Be 0
    }
    It 'reports the write as failed if the other address changed with it, in IIS or only in HTTP.sys' {
        foreach ($place in 'iis', 'http_sys') {
            Set-FakePair '*' '127.0.0.1'
            Mock Set-WorkerIisHttpSysEntry {
                Set-FakeRegistration $script:iis $Target $Hash
                $script:entries['0.0.0.0:443'].Hash = $Hash
                if ($place -ceq 'iis') { $neighbor.CertificateHash = $Hash } else { $script:entries[$otherEntry].Hash = $Hash }
            }
            { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_iis_other_changed'
        }
    }
    It 'refuses a wildcard write on the gateway port of a gateway host and points to the rdgw role' {
        $script:entries['0.0.0.0:443'] = @{ Found = $true; Hash = $mine; AppId = $script:iisApp }
        $script:gateway = @{ Present = $true; Configured = $true; Hash = $mine; Ports = @() }
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_http_sys_rdgw'
        $script:iis.Commits | Should -Be 0
        (Get-WorkerEventText 'binding_http_sys_rdgw') | Should -Match 'rdgw role'
    }
    It 'refuses a specific-IP write on the gateway port, whatever the IP' {
        $script:gateway = @{ Present = $true; Configured = $true; Hash = $mine; Ports = @() }
        $binding.params.ip = '10.0.0.5'
        $target.BindingInformation = '10.0.0.5:443:'
        $script:entries['10.0.0.5:443'] = @{ Found = $true; Hash = $mine; AppId = $script:iisApp }
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_http_sys_rdgw'
        # No entry yet: the write would create one that gateway clients of this address would get.
        $script:entries.Clear()
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_http_sys_rdgw'
        $script:iis.Commits | Should -Be 0
        $script:asked.Count | Should -Be 0
    }
    It 'reads the gateway port from its configuration: a gateway on 8443 protects 8443, not 443' {
        $script:gateway = @{ Present = $true; Configured = $true; Hash = $mine; Ports = @() }
        $script:ports = @{ Http = 8443; Rpc = 8443 }
        $binding.params.port = '8443'; $target.BindingInformation = '*:8443:'
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_http_sys_rdgw'
        $binding.params.port = '443'; $target.BindingInformation = '*:443:'
        $script:entries['0.0.0.0:443'] = @{ Found = $true; Hash = $mine; AppId = $script:iisApp }
        Set-WorkerBindingHash $binding $wanted {} @() ''
        $script:iis.Commits | Should -Be 1
    }
    It 'refuses on the RPC-over-HTTP port of the gateway too' {
        $script:gateway = @{ Present = $true; Configured = $true; Hash = $mine; Ports = @() }
        $script:ports = @{ Http = 443; Rpc = 4443 }
        $binding.params.port = '4443'; $target.BindingInformation = '*:4443:'
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_http_sys_rdgw'
    }
    It 'lets a gateway host change an IIS endpoint on another port' {
        $script:gateway = @{ Present = $true; Configured = $true; Hash = $mine; Ports = @() }
        $binding.params.port = '9443'
        $target.BindingInformation = '*:9443:'
        $script:entries['0.0.0.0:9443'] = @{ Found = $true; Hash = $mine; AppId = $script:iisApp }
        Set-WorkerBindingHash $binding $wanted {} @() ''
        $script:iis.Commits | Should -Be 1
    }
    It 'allows the first certificate on *:9443 with RD Gateway on 443' {
        $script:gateway = @{ Present = $true; Configured = $true; Hash = $mine; Ports = @() }
        $binding.params.site = 'Default Web Site'
        $binding.params.port = '9443'
        $target = New-FakeIisBinding '*:9443:' 0 $null
        $target.CertificateStoreName = $null
        $https443 = New-FakeIisBinding '*:443:' 0 $mine
        $http80 = [pscustomobject]@{ Protocol = 'http'; BindingInformation = '*:80:' }
        $script:iis = New-FakeIis @(@{ Name = 'Default Web Site'; Bindings = @($http80, $https443, $target) })
        $script:entries['0.0.0.0:443'] = @{ Found = $true; Hash = $mine; AppId = $script:iisApp }
        $script:entries['0.0.0.0:5986'] = @{ Found = $true; Hash = $theirs; AppId = $script:otherApp }
        $recorded = [Collections.Generic.List[hashtable]]::new()
        Get-WorkerBindingHash $binding | Should -BeNullOrEmpty
        Set-WorkerBindingHash $binding $wanted {} @() '' $false { param($effect) $recorded.Add($effect.http_sys) }
        $script:iis.Commits | Should -Be 1
        $target.CertificateHash | Should -Be $wanted.Hash
        $https443.CertificateHash | Should -Be $mine
        @($script:asked) | Should -Be @('0.0.0.0:9443', ':::9443', ':::9443', '0.0.0.0:9443')
        $recorded[-1].before | Should -BeExactly 'none'
        $recorded[-1].after | Should -BeExactly (ConvertTo-WorkerHex $wanted.Hash)
    }
    It 'protects 443 and the configured ports of a gateway that does not report itself configured: <name>' -TestCases @(
        @{ name = 'IsConfigured false'; configured = $false }
        @{ name = 'IsConfigured missing'; configured = $null }
    ) {
        $script:gateway = @{ Present = $true; Configured = $configured; Hash = [byte[]]@(); Ports = @() }
        $script:ports = @{ Http = 8443; Rpc = 4443 }
        foreach ($port in @('443', '8443', '4443')) {
            $binding.params.port = $port; $target.BindingInformation = '*:' + $port + ':'
            $script:entries[('0.0.0.0:' + $port)] = @{ Found = $true; Hash = $mine; AppId = $script:iisApp }
            { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_http_sys_rdgw_unconfigured' -Because $port
        }
        $script:iis.Commits | Should -Be 0
        $binding.params.port = '9443'; $target.BindingInformation = '*:9443:'
        $script:entries['0.0.0.0:9443'] = @{ Found = $true; Hash = $mine; AppId = $script:iisApp }
        Set-WorkerBindingHash $binding $wanted {} @() ''
        $script:iis.Commits | Should -Be 1
        # Ports that cannot be read are unknown: refused, as for a configured gateway.
        Mock Get-WorkerGatewayPorts { throw 'binding_role_state_unknown' }
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_http_sys_unreadable'
        $script:iis.Commits | Should -Be 1
        Get-WorkerEventText 'binding_http_sys_rdgw_unconfigured' | Should -Match 'does not report itself configured'
        # The code for a failed read says only that.
        Get-WorkerEventText 'binding_http_sys_unreadable' | Should -Match 'could not be read\.$'
        Get-WorkerEventText 'binding_http_sys_unreadable' | Should -Not -Match 'configured\.'
    }
    It 'refuses an SNI write on a configured gateway port too, HTTP and RPC' {
        $script:gateway = @{ Present = $true; Configured = $true; Hash = $mine; Ports = @() }
        $script:ports = @{ Http = 443; Rpc = 4443 }
        $binding.params.hostname = 'gateway.example.test'
        $target.SslFlags = 1
        foreach ($port in @('443', '4443')) {
            $binding.params.port = $port; $target.BindingInformation = '*:' + $port + ':gateway.example.test'
            { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_http_sys_rdgw' -Because $port
        }
        $script:iis.Commits | Should -Be 0
        $target.CertificateHash[0] | Should -Be 1
        $script:asked.Count | Should -Be 0
        # Another port is not affected.
        $binding.params.port = '9443'; $target.BindingInformation = '*:9443:gateway.example.test'
        $script:sni['gateway.example.test:9443'] = @{ Found = $true; Hash = $mine; AppId = $script:iisApp }
        Set-WorkerBindingHash $binding $wanted {} @() ''
        $script:iis.Commits | Should -Be 1
    }
    It 'refuses an SNI write when the gateway state or its port cannot be read' {
        $binding.params.hostname = 'a.example.test'
        $target.BindingInformation = '*:443:a.example.test'
        $target.SslFlags = 1
        Mock Get-WorkerGatewayState { throw 'binding_role_state_unknown' }
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_http_sys_unreadable'
        Mock Get-WorkerGatewayState { @{ Present = $true; Configured = $true; Hash = $mine; Ports = @() } }
        Mock Get-WorkerGatewayPorts { throw 'binding_role_state_unknown' }
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_http_sys_unreadable'
        $script:iis.Commits | Should -Be 0
    }
    It 'refuses when HTTP.sys, the gateway state or the gateway port cannot be read' {
        Mock Read-WorkerHttpSysEntry { throw 'binding_http_sys_unreadable' }
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_http_sys_unreadable'
        Mock Get-WorkerGatewayState { throw 'binding_role_state_unknown' }
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_http_sys_unreadable'
        Mock Get-WorkerGatewayState { @{ Present = $true; Configured = $true; Hash = $mine; Ports = @() } }
        Mock Get-WorkerGatewayPorts { throw 'binding_role_state_unknown' }
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_http_sys_unreadable'
        $script:iis.Commits | Should -Be 0
    }
    It 'decides from injected readings alone' {
        $iisApp = '4dc3e181-e14b-4a21-b022-59fc669b0914'
        $p = @{ ip = '*'; port = '443' }
        $none = @{ Present = $false; Configured = $false; Ports = @() }
        $owned = @(@{ Found = $true; Hash = $mine; AppId = $iisApp })
        $foreign = @(@{ Found = $true; Hash = $mine; AppId = 'd2a0b0c1-1111-4222-8333-444455556666' })
        $absent = @(@{ Found = $false; Hash = [byte[]]@(); AppId = '' })
        (Get-WorkerHttpSysRefusal $p $owned $none) | Should -BeExactly ''
        (Get-WorkerHttpSysRefusal $p $absent $none) | Should -BeExactly ''
        (Get-WorkerHttpSysRefusal @{ ip = '0.0.0.0'; port = '443' } $absent $none) | Should -BeExactly ''
        (Get-WorkerHttpSysRefusal @{ ip = '10.0.0.5'; port = '443' } $absent $none) | Should -BeExactly 'binding_http_sys_absent_specific_ip'
        (Get-WorkerHttpSysRefusal @{ ip = '::'; port = '443' } $absent $none) | Should -BeExactly 'binding_http_sys_absent_specific_ip'
        (Get-WorkerHttpSysRefusal @{ ip = '10.0.0.5'; port = '443' } $owned $none) | Should -BeExactly ''
        (Get-WorkerHttpSysRefusal $p @() $none) | Should -BeExactly ''
        (Get-WorkerHttpSysRefusal $p $foreign $none) | Should -BeExactly 'binding_http_sys_foreign_owner'
        $gw = @{ Present = $true; Configured = $true; Ports = @(8443, 443) }
        (Get-WorkerHttpSysRefusal $p $owned $gw) | Should -BeExactly 'binding_http_sys_rdgw'
        (Get-WorkerHttpSysRefusal @{ ip = '10.0.0.5'; port = '8443' } $owned $gw) | Should -BeExactly 'binding_http_sys_rdgw'
        (Get-WorkerHttpSysRefusal @{ ip = '10.0.0.5'; port = '9443' } $owned $gw) | Should -BeExactly ''
        (Get-WorkerHttpSysRefusal $p $owned @{ Present = $true; Configured = $false; Ports = @() }) | Should -BeExactly 'binding_http_sys_rdgw_unconfigured'
        (Get-WorkerHttpSysRefusal @{ ip = '*'; port = '9443' } $owned @{ Present = $true; Configured = $false; Ports = @(443) }) | Should -BeExactly ''
        # SNI: the named entry, then the wildcards.
        $named = $owned[0]; $none = $absent[0]; $other = $foreign[0]
        (Get-WorkerHttpSysSniRefusal $named @($named, $none)) | Should -BeExactly ''
        (Get-WorkerHttpSysSniRefusal $named @($none, $none)) | Should -BeExactly ''
        (Get-WorkerHttpSysSniRefusal $other @($none, $none)) | Should -BeExactly 'binding_http_sys_foreign_owner'
        (Get-WorkerHttpSysSniRefusal $named @($other, $none)) | Should -BeExactly 'binding_http_sys_sni_shadows'
        (Get-WorkerHttpSysSniRefusal $named @($none, $other)) | Should -BeExactly 'binding_http_sys_sni_shadows'
        (Get-WorkerHttpSysSniRefusal $none @($other, $none)) | Should -BeExactly 'binding_http_sys_sni_shadows'
        (Get-WorkerHttpSysSniRefusal $none @($named, $none)) | Should -BeExactly 'binding_http_sys_absent_sni'
    }
}
Describe 'An SNI IIS write needs a hostname:port entry that IIS owns' {
    BeforeEach {
        $script:entries = @{}
        $script:sni = @{}
        $script:asked = [Collections.Generic.List[string]]::new()
        $script:iisApp = '4dc3e181-e14b-4a21-b022-59fc669b0914'
        $script:otherApp = 'd2a0b0c1-1111-4222-8333-444455556666'
        $binding = @{ kind='iis'; params=@{site='A';ip='*';port='443';hostname='sts.example.test'} }
        $target = New-FakeIisBinding '*:443:sts.example.test' 1 $mine
        $script:iis = New-FakeIis @(@{Name='A';Bindings=@($target)})
        Mock Open-WorkerIis { $script:iis }
        Mock Assert-WorkerPriorHash {}
        Mock Set-WorkerIisHttpSysEntry {
            Set-FakeRegistration $script:iis $Target $Hash
            $script:sni[$Target.Name + ':' + $Target.Port] = @{ Found = $true; Hash = $Hash; AppId = $script:iisApp; Store = 'My' }
        }
        Mock Get-WorkerGatewayState { @{ Present = $false; Configured = $false; Hash = [byte[]]@(); Ports = @() } }
        Mock Read-WorkerHttpSysEntry {
            $key = $Ip + ':' + $Port
            $script:asked.Add($key)
            if ($script:entries.ContainsKey($key)) { $script:entries[$key] } else { @{ Found = $false; Hash = [byte[]]@(); AppId = '' } }
        }
        Mock Read-WorkerHttpSysSniEntry {
            $key = $HostName + ':' + $Port
            $script:asked.Add($key)
            if ($script:sni.ContainsKey($key)) { $script:sni[$key] } else { @{ Found = $false; Hash = [byte[]]@(); AppId = '' } }
        }
    }
    It 'writes when IIS owns the hostname:port entry, on any binding IP' {
        $script:sni['sts.example.test:443'] = @{ Found = $true; Hash = $mine; AppId = $script:iisApp }
        $binding.params.ip = '10.0.0.5'; $target.BindingInformation = '10.0.0.5:443:sts.example.test'
        # A foreign entry on that exact address cannot lose clients to a hostname:port entry.
        $script:entries['10.0.0.5:443'] = @{ Found = $true; Hash = $theirs; AppId = $script:otherApp }
        Set-WorkerBindingHash $binding $wanted {} @() ''
        $script:iis.Commits | Should -Be 1
        @($script:asked) | Should -Be @('sts.example.test:443', '0.0.0.0:443', ':::443', '0.0.0.0:443', ':::443', 'sts.example.test:443')
    }
    It 'refuses an entry owned by another application, such as AD FS' {
        $script:sni['sts.example.test:443'] = @{ Found = $true; Hash = $mine; AppId = $script:otherApp }
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_http_sys_foreign_owner:sts.example.test:443'
        $script:sni['sts.example.test:443'].AppId = '00000000-0000-0000-0000-000000000000'
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_http_sys_foreign_owner:sts.example.test:443'
        $script:iis.Commits | Should -Be 0
        $target.CertificateHash[0] | Should -Be 1
    }
    It 'refuses to create the entry, and names the host and port' {
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_http_sys_absent_sni:sts.example.test:443'
        $script:iis.Commits | Should -Be 0
        Get-WorkerEventText 'binding_http_sys_absent_sni:sts.example.test:443' | Should -Match 'by hand.*Host name and port: sts\.example\.test:443\.$'
    }
    It 'refuses when another application owns the <wildcard> entry that clients sending the name would lose' -TestCases @(
        @{ wildcard = '0.0.0.0:443' }, @{ wildcard = ':::443' }
    ) {
        $script:entries[$wildcard] = @{ Found = $true; Hash = $theirs; AppId = $script:otherApp }
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_http_sys_sni_shadows:sts.example.test:443'
        # Also with an entry of IIS's own already there.
        $script:sni['sts.example.test:443'] = @{ Found = $true; Hash = $mine; AppId = $script:iisApp }
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_http_sys_sni_shadows:sts.example.test:443'
        $script:iis.Commits | Should -Be 0
        $target.CertificateHash[0] | Should -Be 1
        # A wildcard entry of IIS's own is no obstacle.
        $script:entries[$wildcard].AppId = $script:iisApp
        Set-WorkerBindingHash $binding $wanted {} @() ''
        $script:iis.Commits | Should -Be 1
    }
    It 'refuses when the <which> entry cannot be read' -TestCases @(@{ which = 'hostname:port' }, @{ which = 'wildcard' }) {
        $script:sni['sts.example.test:443'] = @{ Found = $true; Hash = $mine; AppId = $script:iisApp }
        if ($which -eq 'wildcard') { Mock Read-WorkerHttpSysEntry { throw 'binding_http_sys_unreadable' } }
        else { Mock Read-WorkerHttpSysSniEntry { throw 'binding_http_sys_unreadable' } }
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_http_sys_unreadable'
        $script:iis.Commits | Should -Be 0
    }
    It 'logs the code with the host and port' {
        Mock Get-WorkerCertificates { ,@() }
        Mock Invoke-WorkerRequest { @{Status=204; RetryAfter=0} }
        Mock Invoke-WorkerOperation { throw 'binding_http_sys_sni_shadows:sts.example.test:443' }
        $directory = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        $null = [IO.Directory]::CreateDirectory($directory)
        $ctx = New-WorkerContext $directory $null $null (New-WorkerClock)
        $journal = Open-WorkerJournal $directory
        $json = ConvertTo-Json -Depth 8 -Compress -InputObject @{ id='op_sni'; lease='l'; lease_seconds=120; operation=@{ kind='read_binding'; binding=@{kind='iis';params=$binding.params} } }
        Invoke-WorkerLease $ctx $journal (ConvertFrom-WorkerJson ([Text.Encoding]::UTF8.GetBytes($json))) (& $ctx.Clock.Elapsed)
        $word = ([IO.File]::ReadAllText((Join-Path $directory 'worker.log')).Trim() -split ' ')[-1]
        $word | Should -BeExactly 'binding_http_sys_sni_shadows:sts.example.test:443'
        Get-WorkerEventText $word | Should -Match 'clients that send this host name'
    }
}
Describe 'The HTTP.sys reader asks for a hostname:port entry as the Windows API defines it' {
    It 'lays out the SNI structures as http.h does on 64-bit Windows' {
        $reader = [Vernimp.Windows.HttpSys]
        $marshal = [Runtime.InteropServices.Marshal]
        $sizes = foreach ($name in @('SockAddrStorage','SniKey','SniQuery','SniSet')) { $marshal::SizeOf([type]$reader.GetNestedType($name, 'NonPublic')) }
        $sizes | Should -Be @(128, 136, 152, 216)
        [int]$marshal::OffsetOf($reader.GetNestedType('SniQuery', 'NonPublic'), 'Key') | Should -Be 8
        [int]$marshal::OffsetOf($reader.GetNestedType('SniSet', 'NonPublic'), 'Param') | Should -Be 136
    }
    It 'decodes an entry laid out at the offsets of HTTP_SERVICE_CONFIG_SSL_SNI_SET' {
        # No hostname:port entry may be written here, so the buffer is built by hand: key (128 bytes of
        # address, host pointer), then hash length, hash pointer, application ID and store name.
        $marshal = [Runtime.InteropServices.Marshal]
        $app = [Guid]'4dc3e181-e14b-4a21-b022-59fc669b0914'
        $buffer = $marshal::AllocHGlobal(216); $hash = $marshal::AllocHGlobal(20); $store = $marshal::StringToHGlobalUni('My')
        try {
            $marshal::Copy([byte[]]::new(216), 0, $buffer, 216)
            $marshal::Copy([byte[]]@(1..20), 0, $hash, 20)
            $marshal::WriteInt32($buffer, 136, 20)
            $marshal::WriteIntPtr($buffer, 144, $hash)
            $marshal::Copy($app.ToByteArray(), 0, [IntPtr]::Add($buffer, 152), 16)
            $marshal::WriteIntPtr($buffer, 168, $store)
            # 5 is HttpServiceConfigSslSniCertInfo, the ID the query passes.
            $decode = [Vernimp.Windows.HttpSys].GetMethod('Decode', [Reflection.BindingFlags]'NonPublic,Static')
            $entry = $decode.Invoke($null, [object[]]@(5, $buffer, 216))
            $entry.Found | Should -BeTrue
            @($entry.Hash) | Should -Be @(1..20)
            $entry.AppId | Should -BeExactly $app.ToString('D')
            $entry.Store | Should -BeExactly 'My'
        } finally { foreach ($memory in @($buffer, $hash, $store)) { $marshal::FreeHGlobal($memory) } }
    }
    It 'asks with an IPv4 wildcard key, the port in network byte order and the host pointer: <port>' -TestCases @(
        @{ port = 443; high = 0x01; low = 0xBB }, @{ port = 8443; high = 0x20; low = 0xFB }
    ) {
        $marshal = [Runtime.InteropServices.Marshal]
        $make = [Vernimp.Windows.HttpSys].GetMethod('SniInput', [Reflection.BindingFlags]'NonPublic,Static')
        # Only copied into the structure, never followed.
        $hostPointer = [IntPtr]0x01020304
        $arguments = [object[]]@($hostPointer, $port, $null)
        $memory = $make.Invoke($null, $arguments)
        try {
            $arguments[2] | Should -Be 152
            $bytes = [byte[]]::new(152)
            $marshal::Copy($memory, $bytes, 0, 152)
            $marshal::ReadInt32($memory, 0) | Should -Be 0 -Because 'HttpServiceConfigQueryExact'
            # The key starts at offset 8: sin_family AF_INET, then sin_port big-endian.
            @($bytes[8..11]) | Should -Be @(2, 0, $high, $low)
            # sin_addr and the rest of the 128-byte SOCKADDR_STORAGE are zero.
            @($bytes[12..135] | Where-Object { $_ -ne 0 }).Count | Should -Be 0
            $marshal::ReadIntPtr($memory, 8 + 128) | Should -Be $hostPointer
            $marshal::ReadInt32($memory, 144) | Should -Be 0 -Because 'the token'
        } finally { $marshal::FreeHGlobal($memory) }
    }
    It 'carries the existing standard SSL policy into the native update parameters' {
        $current = [Vernimp.Windows.HttpSysEntry]::new()
        $current.Found = $true
        $fields = @{ CertCheckMode = 5; FreshnessTime = [uint32]::MaxValue; RetrievalTimeout = 8000; Flags = 3 }
        $entryType = [Vernimp.Windows.HttpSysEntry]
        $original = $current.Policy
        foreach ($name in $fields.Keys) {
            $entryType.GetField($name, [Reflection.BindingFlags]'Instance,NonPublic').SetValue($current, [uint32]$fields[$name])
        }
        $original | Should -Not -BeExactly $current.Policy
        $make = [Vernimp.Windows.HttpSys].GetMethod('CertificateParameters', [Reflection.BindingFlags]'NonPublic,Static')
        $packed = $make.Invoke($null, [object[]]@([Guid]::Empty, $current, 20, [IntPtr]1, [IntPtr]2, [IntPtr]3, [IntPtr]4))
        $packed.HashLength | Should -Be 20
        $packed.Hash | Should -Be ([IntPtr]1)
        $packed.StoreName | Should -Be ([IntPtr]2)
        $packed.DefaultCtlIdentifier | Should -Be ([IntPtr]3)
        $packed.DefaultCtlStoreName | Should -Be ([IntPtr]4)
        $packed.DefaultCertCheckMode | Should -Be 5
        $packed.DefaultRevocationFreshnessTime | Should -Be ([uint32]::MaxValue)
        $packed.DefaultRevocationUrlRetrievalTimeout | Should -Be 8000
        $packed.DefaultFlags | Should -Be 3
    }
    It 'reads this machine, reports no entry for a name that has none, and refuses a bad key' {
        # A read-only query of the real HTTP.sys; nothing is written.
        $name = 'vernimp-test-' + [Guid]::NewGuid().ToString('N') + '.invalid'
        $entry = Read-WorkerHttpSysSniEntry $name 443
        $entry.Found | Should -BeFalse
        $entry.Hash.Length | Should -Be 0
        $entry.AppId | Should -BeExactly ''
        foreach ($bad in @(@('', 443), @($name, 0), @($name, 65536))) {
            { Read-WorkerHttpSysSniEntry $bad[0] $bad[1] } | Should -Throw -ExpectedMessage 'binding_http_sys_unreadable'
        }
    }
}
Describe 'RD Gateway write records the HTTP.sys entry before and after' {
    BeforeEach {
        $script:calls = @()
        $script:httpReads = 0
        $script:readPorts = @()
        $row = New-GatewayRow ([byte[]]@(1..20))
        Mock Get-WorkerTerminalSetting { $row }
        Mock Assert-WorkerPriorHash {}
        Mock Get-WorkerGatewayPorts { @{ Http = 8443; Rpc = 8443 } }
        Mock Invoke-CimMethod { $script:calls += 'set'; @{ ReturnValue = 0 } }
        Mock Read-WorkerHttpSysEntry {
            $script:httpReads++
            $script:calls += 'read'
            $script:readPorts += $Port
            if ($script:httpReads -eq 1) { @{ Found = $true; Hash = [byte[]]@(1..20); AppId = '' } }
            else { @{ Found = $true; Hash = [byte[]]@(41..60); AppId = '' } }
        }
    }
    It 'reads the entry of the configured port before the write and again after, and journals both' {
        $script:extra = $null
        $record = { param($Extra) $script:calls += ('written:' + $Extra.http_sys.after); $script:extra = $Extra }
        Set-WorkerBindingHash @{kind='rdgw';params=@{}} $wanted {} @() '' $false $record
        @($script:calls) | Should -Be @('read', 'set', 'written:unreadable', 'read', 'written:292a2b2c2d2e2f303132333435363738393a3b3c')
        @($script:readPorts) | Should -Be @(8443, 8443)
        $script:extra.http_sys.before | Should -BeExactly '0102030405060708090a0b0c0d0e0f1011121314'
    }
    It 'journals the effect right after SetCertificate returns, before the post-write read runs' {
        $script:seenAtRead = $null
        Mock Read-WorkerHttpSysEntry {
            if (++$script:httpReads -eq 1) { return @{ Found = $true; Hash = [byte[]]@(1..20); AppId = '' } }
            $script:seenAtRead = @($script:calls)
            throw 'binding_http_sys_unreadable'
        }
        Set-WorkerBindingHash @{kind='rdgw';params=@{}} $wanted {} @() '' $false { param($Extra) $script:calls += ('written:' + $Extra.http_sys.after) }
        @($script:seenAtRead) | Should -Be @('set', 'written:unreadable')
    }
    It 'writes nothing when the entry cannot be read first, or the gateway port is unknown' {
        Mock Read-WorkerHttpSysEntry { throw 'binding_http_sys_unreadable' }
        { Set-WorkerBindingHash @{kind='rdgw';params=@{}} $wanted {} @() '' $false {} } | Should -Throw -ExpectedMessage 'binding_http_sys_unreadable'
        Mock Get-WorkerGatewayPorts { throw 'binding_role_state_unknown' }
        { Set-WorkerBindingHash @{kind='rdgw';params=@{}} $wanted {} @() '' $false {} } | Should -Throw -ExpectedMessage 'binding_http_sys_unreadable'
        Should -Invoke Invoke-CimMethod -Times 0 -Exactly
    }
    It 'still records the effect when the entry cannot be read afterwards' {
        $script:httpReads = 0
        Mock Read-WorkerHttpSysEntry {
            if (++$script:httpReads -eq 1) { @{ Found = $false; Hash = [byte[]]@(); AppId = '' } } else { throw 'binding_http_sys_unreadable' }
        }
        $script:extra = $null
        $script:rows = 0
        Set-WorkerBindingHash @{kind='rdgw';params=@{}} $wanted {} @() '' $false { param($Extra) $script:rows++; $script:extra = $Extra }
        $script:rows | Should -Be 1
        $script:extra.http_sys.before | Should -BeExactly 'none'
        $script:extra.http_sys.after | Should -BeExactly 'unreadable'
    }
    It 'calls the effect callback after the platform write for IIS and the RDP listener too' {
        Mock Get-WorkerGatewayState { @{ Present = $false; Configured = $false; Hash = [byte[]]@(); Ports = @() } }
        Mock Read-WorkerHttpSysEntry { @{ Found = $false; Hash = [byte[]]@(); AppId = '' } }
        Mock Read-WorkerHttpSysSniEntry { @{ Found = $true; Hash = $iisTarget.CertificateHash; AppId = '4dc3e181-e14b-4a21-b022-59fc669b0914'; Store = 'My' } }
        $script:order = @()
        $iisTarget = New-FakeIisBinding '*:443:a.example.test' 1 $mine
        $iis = New-FakeIis @(@{Name='A';Bindings=@($iisTarget)})
        Mock Open-WorkerIis { $iis }
        Mock Set-WorkerIisHttpSysEntry { $script:order += 'set-ssl'; Set-FakeRegistration $iis $Target $Hash }
        Set-WorkerBindingHash @{kind='iis';params=@{site='A';ip='*';port='443';hostname='a.example.test'}} $wanted {} @() '' $false { param($Extra) $script:order += 'written' }
        @($script:order) | Should -Be @('set-ssl', 'written', 'written')
        $script:order = @()
        $rdp = New-CimInstance -ClientOnly -ClassName Win32_TSGeneralSetting -Property @{SSLCertificateSHA1HashType=1}
        Mock Get-WorkerTerminalSetting { $rdp }
        Mock Set-CimInstance { $script:order += 'set' }
        $wanted | Add-Member -Force NoteProperty Thumbprint ('b' * 40)
        Set-WorkerBindingHash @{kind='rdp_listener';params=@{}} $wanted {} @() '' $false { param($Extra) $script:order += 'written' }
        @($script:order) | Should -Be @('set', 'written')
    }
}
Describe 'SNI bindings that share a host name and port share one HTTP.sys entry' {
    BeforeEach {
        $binding = @{ kind='iis'; params=@{site='A';ip='*';port='443';hostname='a.example.test'} }
        $target = New-FakeIisBinding '*:443:a.example.test' 1 $mine
        $script:neighbor = New-FakeIisBinding '10.0.0.1:443:a.example.test' 1 $theirs
        $script:iis = New-FakeIis @(@{Name='A';Bindings=@($target)}, @{Name='B';Bindings=@($script:neighbor)})
        Mock Open-WorkerIis { $script:iis }
        Mock Assert-WorkerPriorHash {}
        Mock Get-WorkerGatewayState { @{ Present = $false; Configured = $false; Hash = [byte[]]@(); Ports = @() } }
        Mock Read-WorkerHttpSysEntry { @{ Found = $false; Hash = [byte[]]@(); AppId = '' } }
        Mock Read-WorkerHttpSysSniEntry { @{ Found = $true; Hash = $script:iis.Sites[0].Bindings[0].CertificateHash; AppId = '4dc3e181-e14b-4a21-b022-59fc669b0914'; Store = 'My' } }
        Mock Set-WorkerIisHttpSysEntry { Set-FakeRegistration $script:iis $Target $Hash }
    }
    It 'refuses the same host name and port on another IP' {
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_shared_iis_endpoint'
        $script:iis.Commits | Should -Be 0
        $script:neighbor.CertificateHash[0] | Should -Be 21
    }
    It 'matches the host name without regard to case' {
        $script:neighbor.BindingInformation = '10.0.0.1:443:A.Example.Test'
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_shared_iis_endpoint'
    }
    It 'allows a different host name, a different port, or a neighbor that is not SNI' {
        foreach ($change in @({ $script:neighbor.BindingInformation = '10.0.0.1:443:b.example.test' }, { $script:neighbor.BindingInformation = '10.0.0.1:8443:a.example.test' }, { $script:neighbor.BindingInformation = '10.0.0.1:443:a.example.test'; $script:neighbor.SslFlags = 0 })) {
            $script:neighbor.BindingInformation = '10.0.0.1:443:a.example.test'; $script:neighbor.SslFlags = 1
            & $change
            $script:iis.Commits = 0
            { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Not -Throw
            $script:iis.Commits | Should -Be 1
            $target.CertificateHash = $mine
        }
    }
}
Describe 'RD Gateway listener ports come from GetIPAndPort, or the write is refused' {
    BeforeEach {
        $script:gatewayRow = New-GatewayRow ([byte[]]@(1..20))
        $script:transports = @()
        # Transport type 1 is HTTP, 0 is RPC over HTTP.
        $script:answers = @{ 1 = @{ ReturnValue = 0; Port = 443 }; 0 = @{ ReturnValue = 0; Port = 8443 } }
        Mock Get-WorkerTerminalSetting { $script:gatewayRow }
        Mock Invoke-CimMethod {
            $script:transports += ('{0} {1} {2}' -f $MethodName, $Arguments.TransportType.GetType().Name, $Arguments.TransportType)
            $script:answers[[int]$Arguments.TransportType]
        }
    }
    It 'asks for the HTTP and the RPC transport and returns each port under its own name' {
        $ports = Get-WorkerGatewayPorts
        $ports.Http | Should -Be 443
        $ports.Rpc | Should -Be 8443
        @($script:transports) | Should -Be @('GetIPAndPort UInt16 1', 'GetIPAndPort UInt16 0')
    }
    It 'accepts the lowest and the highest port' {
        $script:answers = @{ 1 = @{ ReturnValue = 0; Port = 1 }; 0 = @{ ReturnValue = 0; Port = 65535 } }
        $ports = Get-WorkerGatewayPorts
        $ports.Http | Should -Be 1
        $ports.Rpc | Should -Be 65535
    }
    It 'refuses <name>, on either transport' -TestCases @(
        @{ name = 'a nonzero ReturnValue'; bad = @{ ReturnValue = 2147749889; Port = 443 } }
        @{ name = 'a missing ReturnValue'; bad = @{ Port = 443 } }
        @{ name = 'port 0'; bad = @{ ReturnValue = 0; Port = 0 } }
        @{ name = 'a port over 65535'; bad = @{ ReturnValue = 0; Port = 65536 } }
        @{ name = 'a missing port'; bad = @{ ReturnValue = 0 } }
    ) {
        foreach ($transport in @(1, 0)) {
            $script:answers = @{ 1 = @{ ReturnValue = 0; Port = 443 }; 0 = @{ ReturnValue = 0; Port = 443 } }
            $script:answers[$transport] = $bad
            { Get-WorkerGatewayPorts } | Should -Throw -ExpectedMessage 'binding_role_state_unknown' -Because "transport $transport"
        }
    }
    It 'gives no default port when the gateway class or its method is missing' {
        Mock Invoke-CimMethod { throw 'Invalid method' }
        { Get-WorkerGatewayPorts } | Should -Throw -ExpectedMessage 'Invalid method'
        Mock Get-WorkerTerminalSetting { throw 'Invalid class' }
        { Get-WorkerGatewayPorts } | Should -Throw -ExpectedMessage 'Invalid class'
    }
    It 'turns a refused answer into a refused IIS write' {
        $script:answers = @{ 1 = @{ ReturnValue = 0; Port = 0 }; 0 = @{ ReturnValue = 0; Port = 443 } }
        Mock Get-WorkerGatewayState { @{ Present = $true; Configured = $true; Hash = $mine; Ports = @() } }
        Mock Read-WorkerHttpSysEntry { @{ Found = $false; Hash = [byte[]]@(); AppId = '' } }
        $iis = New-FakeIis @(@{Name='A';Bindings=@((New-FakeIisBinding '*:443:' 0 $mine))})
        Mock Open-WorkerIis { $iis }
        Mock Assert-WorkerPriorHash {}
        { Set-WorkerBindingHash @{kind='iis';params=@{site='A';ip='*';port='443';hostname=''}} $wanted {} @() '' } | Should -Throw -ExpectedMessage 'binding_http_sys_unreadable'
        $iis.Commits | Should -Be 0
    }
}
Describe 'An installed gateway is configured only when it says so' {
    It 'reads <name> as configured = <expected>, under the strict mode the worker runs with' -TestCases @(
        @{ name = 'true'; row = @{ IsConfigured = $true; CertHash = $null }; expected = $true }
        @{ name = 'false'; row = @{ IsConfigured = $false; CertHash = $null }; expected = $false }
        @{ name = 'null'; row = @{ IsConfigured = $null; CertHash = $null }; expected = $false }
        @{ name = 'a missing property'; row = @{ CertHash = $null }; expected = $false }
    ) {
        $script:row = [pscustomobject]$row
        Mock Get-CimInstance { $script:row }
        $state = Get-WorkerGatewayState
        $state.Present | Should -BeTrue
        $state.Configured | Should -Be $expected
    }
}
Describe 'IIS TLS flags are accepted, and a creation that would lose them says which' {
    BeforeAll {
        $params = @{ site='A'; ip='*'; port='443'; hostname='a.example.test' }
        function New-OneBinding([int] $Flags) { return New-FakeIis @(@{Name='A';Bindings=@((New-FakeIisBinding '*:443:a.example.test' $Flags ([byte[]]@(1..20))))}) }
    }
    It 'finds the binding with flags <flags> and names them when an entry would be created' -TestCases @(
        @{ flags = 4; named = 'disable_http2' }, @{ flags = 8; named = 'disable_ocsp_stapling' }, @{ flags = 16; named = 'disable_quic' }
        @{ flags = 32; named = 'disable_tls13_over_tcp' }, @{ flags = 64; named = 'disable_legacy_tls' }
        @{ flags = 65; named = 'disable_legacy_tls' }, @{ flags = 100; named = 'disable_http2+disable_tls13_over_tcp+disable_legacy_tls' }
    ) {
        (Find-WorkerIisBinding (New-OneBinding $flags) $params).SslFlags | Should -Be $flags
        Get-WorkerIisCreationRefusal $flags | Should -BeExactly ('binding_iis_tls_flags_unsupported:' + $named)
    }
    It 'refuses the central store, unknown bits and SNI without a host name' {
        Get-WorkerIisSslRefusal 0 '' | Should -BeExactly ''
        Get-WorkerIisSslRefusal 0 'a.example.test' | Should -BeExactly ''
        Get-WorkerIisSslRefusal 1 'a.example.test' | Should -BeExactly ''
        Get-WorkerIisSslRefusal 125 'a.example.test' | Should -BeExactly ''
        Get-WorkerIisSslRefusal 124 '' | Should -BeExactly ''
        Get-WorkerIisCreationRefusal 0 | Should -BeExactly ''
        Get-WorkerIisCreationRefusal 1 | Should -BeExactly ''
        foreach ($flags in @(2, 3, 66, 128, 129)) { Get-WorkerIisSslRefusal $flags 'a.example.test' | Should -BeExactly 'binding_ssl_flags' -Because $flags }
        foreach ($flags in @(1, 5, 65)) { Get-WorkerIisSslRefusal $flags '' | Should -BeExactly 'binding_ssl_flags' -Because $flags }
    }
    It 'logs the code with the flag, and Status can say it in words' {
        Mock Find-WorkerIisBinding { throw (Get-WorkerIisCreationRefusal 68) }
        Mock Open-WorkerIis { New-OneBinding 68 }
        Mock Get-WorkerCertificates { ,@() }
        Mock Invoke-WorkerRequest { @{Status=204; RetryAfter=0} }
        $directory = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        $null = [IO.Directory]::CreateDirectory($directory)
        $ctx = New-WorkerContext $directory $null $null (New-WorkerClock)
        $journal = Open-WorkerJournal $directory
        $json = ConvertTo-Json -Depth 8 -Compress -InputObject @{ id='op_flags'; lease='l'; lease_seconds=120; operation=@{ kind='read_binding'; binding=@{kind='iis';params=$params} } }
        Invoke-WorkerLease $ctx $journal (ConvertFrom-WorkerJson ([Text.Encoding]::UTF8.GetBytes($json))) (& $ctx.Clock.Elapsed)
        $word = ([IO.File]::ReadAllText((Join-Path $directory 'worker.log')).Trim() -split ' ')[-1]
        $word | Should -BeExactly 'binding_iis_tls_flags_unsupported:disable_http2+disable_legacy_tls'
        $text = Get-WorkerEventText $word
        $text | Should -Match 'Assign the first certificate by hand'
        $text | Should -Match 'Set on this binding: Disable HTTP/2, Disable Legacy TLS\.'
    }
}
Describe 'The previous-selection check runs before a role write' {
    BeforeEach {
        Mock Get-WorkerGatewayState { @{ Present = $false; Configured = $false; Hash = [byte[]]@(); Ports = @() } }
        Mock Read-WorkerHttpSysEntry { @{ Found = $false; Hash = [byte[]]@(); AppId = '' } }
        Mock Read-WorkerHttpSysSniEntry { @{ Found = $true; Hash = [byte[]]@(1..20); AppId = '4dc3e181-e14b-4a21-b022-59fc669b0914' } }
    }
    It 'refuses an IIS write when the current selection is not the expected previous certificate' {
        $prior = New-SelfSigned
        try {
            $priorHash = [byte[]]$prior.GetCertHash()
            $target = New-FakeIisBinding '*:443:a.example.test' 1 $priorHash
            $iis = New-FakeIis @(@{Name='A';Bindings=@($target)})
            Mock Open-WorkerIis { $iis }
            Mock Read-WorkerHttpSysSniEntry { @{ Found = $true; Hash = $iis.Sites[0].Bindings[0].CertificateHash; AppId = $script:WorkerIisAppId; Store = 'My' } }
            Mock Set-WorkerIisHttpSysEntry { Set-FakeRegistration $iis $Target $Hash }
            $binding = @{ kind='iis'; params=@{site='A';ip='*';port='443';hostname='a.example.test'} }
            { Set-WorkerBindingHash $binding $wanted {} @($prior) ('f' * 64) } | Should -Throw -ExpectedMessage 'binding_previous_mismatch'
            $iis.Commits | Should -Be 0
            $target.CertificateHash[0] | Should -Be $priorHash[0]
            Set-WorkerBindingHash $binding $wanted {} @($prior) (Get-WorkerSha256 $prior.RawData)
            $iis.Commits | Should -Be 1
        } finally { $prior.Dispose() }
    }
    It 'refuses an RD Gateway write when its current selection is not the expected previous certificate' {
        $prior = New-SelfSigned
        try {
            $priorRow = New-GatewayRow ([byte[]]$prior.GetCertHash())
            Mock Get-WorkerTerminalSetting { $priorRow }
            Mock Invoke-CimMethod { @{ ReturnValue = 0 } }
            Mock Get-WorkerGatewayPorts { @{ Http = 443; Rpc = 443 } }
            Mock Read-WorkerHttpSysEntry { @{ Found = $false; Hash = [byte[]]@(); AppId = '' } }
            { Set-WorkerBindingHash @{kind='rdgw';params=@{}} $wanted {} @($prior) ('f' * 64) } | Should -Throw -ExpectedMessage 'binding_previous_mismatch'
            Should -Invoke Invoke-CimMethod -Times 0 -Exactly
        } finally { $prior.Dispose() }
    }
}
Describe 'After an IIS write only the target HTTP.sys entry may differ' {
    BeforeEach {
        $script:iisApp = '4dc3e181-e14b-4a21-b022-59fc669b0914'
        $script:before = @{}
        $script:after = @{}
        $script:broken = @()
        $script:asked = [Collections.Generic.List[string]]::new()
        $script:effects = [Collections.Generic.List[object]]::new()
        $record = { param($Extra) $script:effects.Add($Extra) }
        function New-Entry([byte[]] $Hash, [string] $App = $script:iisApp, [string] $Store = 'My') { @{ Found = $true; Hash = $Hash; AppId = $App; Store = $Store } }
        function Read-Fake([string] $Key) {
            $written = $script:iis.Commits -gt 0
            if ($written) { $script:asked.Add($Key) }
            if ($written -and $Key -cin $script:broken) { throw 'binding_http_sys_unreadable' }
            $table = if ($written -and $script:after.ContainsKey($Key)) { $script:after } else { $script:before }
            if ($table.ContainsKey($Key) -and $null -ne $table[$Key]) { return $table[$Key] }
            return @{ Found = $false; Hash = [byte[]]@(); AppId = ''; Store = '' }
        }
        $binding = @{ kind='iis'; params=@{site='A';ip='*';port='443';hostname='sts.example.test'} }
        $target = New-FakeIisBinding '*:443:sts.example.test' 1 $mine
        $script:iis = New-FakeIis @(@{Name='A';Bindings=@($target)})
        Mock Open-WorkerIis { $script:iis }
        Mock Assert-WorkerPriorHash {}
        Mock Set-WorkerIisHttpSysEntry { Set-FakeRegistration $script:iis $Target $Hash }
        Mock Get-WorkerGatewayState { @{ Present = $false; Configured = $false; Hash = [byte[]]@(); Ports = @() } }
        Mock Read-WorkerHttpSysSniEntry { Read-Fake ($HostName + ':' + $Port) }
        Mock Read-WorkerHttpSysEntry { Read-Fake ($Ip + ':' + $Port) }
        $script:before['sts.example.test:443'] = New-Entry $mine
        $script:after['sts.example.test:443'] = New-Entry ([byte[]]@(41..60))
        $oldHex = '0102030405060708090a0b0c0d0e0f1011121314'
        $newHex = '292a2b2c2d2e2f303132333435363738393a3b3c'
    }
    It 'succeeds when only the target changed, and records its hash before and after' {
        $script:before['0.0.0.0:443'] = New-Entry $theirs
        Set-WorkerBindingHash $binding $wanted {} @() '' $false $record
        @($script:asked) | Should -Be @('0.0.0.0:443', ':::443', 'sts.example.test:443')
        $script:effects.Count | Should -Be 2
        $script:effects[0].http_sys.before | Should -BeExactly $oldHex
        $script:effects[0].http_sys.after | Should -BeExactly 'unreadable' -Because 'journalled before the first read'
        $script:effects[1].http_sys.after | Should -BeExactly $newHex
        $script:effects[1].ContainsKey('http_sys_others') | Should -BeFalse
    }
    It 'fails and records the entry when a wildcard is <name>, without undoing anything' -TestCases @(
        @{ name = 'given another hash'; key = '0.0.0.0:443'; label = '0.0.0.0:443'; had = 'iis'; now = 'hash' }
        @{ name = 'created'; key = ':::443'; label = '[::]:443'; had = 'none'; now = 'hash' }
        @{ name = 'removed'; key = '0.0.0.0:443'; label = '0.0.0.0:443'; had = 'iis'; now = 'none' }
        @{ name = 'given another owner'; key = '0.0.0.0:443'; label = '0.0.0.0:443'; had = 'iis'; now = 'owner' }
        @{ name = 'moved to another store'; key = ':::443'; label = '[::]:443'; had = 'iis'; now = 'store' }
    ) {
        if ($had -eq 'iis') { $script:before[$key] = New-Entry $theirs }
        $script:after[$key] = switch ($now) {
            'hash' { New-Entry ([byte[]]@(41..60)) }
            'none' { $null }
            'owner' { New-Entry $theirs 'd2a0b0c1-1111-4222-8333-444455556666' }
            'store' { New-Entry $theirs $script:iisApp 'WebHosting' }
        }
        if ($now -eq 'none') { $script:after[$key] = @{ Found = $false; Hash = [byte[]]@(); AppId = ''; Store = '' } }
        { Set-WorkerBindingHash $binding $wanted {} @() '' $false $record } | Should -Throw -ExpectedMessage ([WildcardPattern]::Escape('binding_http_sys_other_changed:' + $label))
        $script:iis.Commits | Should -Be 1 -Because 'nothing is undone'
        $target.CertificateHash[0] | Should -Be 41
        $script:effects.Count | Should -Be 2
        $others = @($script:effects[1].http_sys_others)
        $others.Count | Should -Be 1
        $others[0].entry | Should -BeExactly $label
        $theirHex = '15161718191a1b1c1d1e1f202122232425262728'
        $others[0].before | Should -BeExactly $(if ($had -eq 'iis') { $theirHex } else { 'none' })
        $others[0].after | Should -BeExactly $(switch ($now) { 'hash' { $newHex } 'none' { 'none' } default { $theirHex } })
        $script:effects[1].http_sys.after | Should -BeExactly $newHex
    }
    It 'names both wildcards when both changed, also with no effect callback' {
        $script:after['0.0.0.0:443'] = New-Entry $theirs
        $script:after[':::443'] = New-Entry $theirs
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage ([WildcardPattern]::Escape('binding_http_sys_other_changed:0.0.0.0:443+[::]:443'))
        $script:iis.Commits | Should -Be 1
    }
    It 'fails as unverified when a wildcard cannot be read back: whether it changed is unknown' {
        $script:broken = @('0.0.0.0:443')
        { Set-WorkerBindingHash $binding $wanted {} @() '' $false $record } | Should -Throw -ExpectedMessage 'binding_http_sys_other_unverified:0.0.0.0:443'
        $script:iis.Commits | Should -Be 1
        $others = @($script:effects[1].http_sys_others)
        $others[0].before | Should -BeExactly 'none'
        $others[0].after | Should -BeExactly 'unreadable'
        # A change that was seen outranks a read that failed.
        $script:iis.Commits = 0; $target.CertificateHash = $mine
        $script:after[':::443'] = New-Entry $theirs
        { Set-WorkerBindingHash $binding $wanted {} @() '' } | Should -Throw -ExpectedMessage ([WildcardPattern]::Escape('binding_http_sys_other_changed:[::]:443'))
    }
    It 'refuses a success report when the target registration cannot be read back' {
        $script:broken = @('sts.example.test:443')
        { Set-WorkerBindingHash $binding $wanted {} @() '' $false $record } | Should -Throw -ExpectedMessage 'binding_iis_not_applied'
        $script:effects.Count | Should -Be 2
        $script:effects[1].http_sys.after | Should -BeExactly 'unreadable'
    }
    It 'updates both existing wildcard entries without SNI' {
        $binding.params.hostname = ''; $target.BindingInformation = '*:443:'; $target.SslFlags = 0
        $script:before['0.0.0.0:443'] = New-Entry $mine
        $script:before[':::443'] = New-Entry $mine
        $script:after['0.0.0.0:443'] = New-Entry ([byte[]]@(41..60))
        $script:after[':::443'] = New-Entry ([byte[]]@(41..60))
        Set-WorkerBindingHash $binding $wanted {} @() '' $false $record
        @($script:asked) | Should -Be @('0.0.0.0:443', ':::443')
        $script:iis.Commits | Should -Be 2
        $script:effects[1].http_sys.after | Should -BeExactly $newHex
    }
    It 'logs <word> from the operation, and Status can say it in words' -TestCases @(
        @{ word = 'binding_http_sys_rdgw_unconfigured'; says = 'does not report itself configured' }
        @{ word = 'binding_http_sys_other_changed:0.0.0.0:443+[::]:443'; says = 'changed too.*Entries: 0\.0\.0\.0:443, \[::\]:443\.$' }
        @{ word = 'binding_http_sys_other_unverified:[::]:8443'; says = 'unknown.*Entries: \[::\]:8443\.$' }
    ) {
        $script:word = $word
        Mock Get-WorkerCertificates { ,@() }
        Mock Invoke-WorkerRequest { @{Status=204; RetryAfter=0} }
        Mock Invoke-WorkerOperation { throw $script:word }
        $directory = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        $null = [IO.Directory]::CreateDirectory($directory)
        $ctx = New-WorkerContext $directory $null $null (New-WorkerClock)
        $journal = Open-WorkerJournal $directory
        $json = ConvertTo-Json -Depth 8 -Compress -InputObject @{ id='op_word'; lease='l'; lease_seconds=120; operation=@{ kind='read_binding'; binding=@{kind='iis';params=$binding.params} } }
        Invoke-WorkerLease $ctx $journal (ConvertFrom-WorkerJson ([Text.Encoding]::UTF8.GetBytes($json))) (& $ctx.Clock.Elapsed)
        $logged = ([IO.File]::ReadAllText((Join-Path $directory 'worker.log')).Trim() -split ' ')[-1]
        $logged | Should -BeExactly $word
        Get-WorkerEventText $logged | Should -Match $says
    }
}
