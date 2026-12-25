BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Clock.ps1"
    . "$base/Wire.ps1"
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
    function New-ServingLeaf($Rsa, [datetime]$Utc, [datetime]$Expiry, [string]$Usage, [bool]$Ca) {
        $csr = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=localhost', $Rsa, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $null = $csr.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($Ca,$false,0,$true))
        if ($Usage) {
            $oids = [Security.Cryptography.OidCollection]::new()
            [void]$oids.Add([Security.Cryptography.Oid]::new($Usage))
            $null = $csr.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids,$false))
        }
        $csr.CreateSelfSigned($Utc.AddDays(-2),$Expiry)
    }
}
Describe 'Windows binding guards before role writes' {
    BeforeEach {
        Mock Read-WorkerHttpSysExtended { 'ext' }
        Mock Open-WorkerIis { $script:readCount++; if ($script:readCount -eq 1) { $script:before } else { $script:after } }
        $script:readCount = 0
        $myHash = [byte[]]@(1..20)
        $otherHash = [byte[]]@(21..40)
        $desiredHash = [byte[]]@(41..60)
        $desired = [pscustomobject]@{ Hash=$desiredHash }
        $desired | Add-Member ScriptMethod GetCertHash { return ,$this.Hash }
        $binding = @{ kind='iis'; params=@{site='A';ip='*';port='443';hostname=''} }
        $target = New-FakeIisBinding '*:443:' 0 $myHash
        $neighbor = New-FakeIisBinding '127.0.0.1:443:b.example.test' 0 $otherHash
        Mock Assert-WorkerPriorHash {}
        # HTTP.sys agrees with IIS and no gateway is configured; tests that need otherwise live in Roles.Tests.ps1.
        Mock Get-WorkerGatewayState { @{ Present = $false; Configured = $false; Hash = [byte[]]@() } }
        Mock Read-WorkerHttpSysEntry { @{ Found = $true; Hash = [byte[]]@(1..20); AppId = $script:WorkerIisAppId } }
        Mock Read-WorkerHttpSysSniEntry { @{ Found = $true; Hash = $script:before.Sites[0].Bindings[0].CertificateHash; AppId = $script:WorkerIisAppId; Store = 'My' } }
        Mock Set-WorkerIisHttpSysEntry {
            $script:before.Commits++
            $script:before.Sites[0].Bindings[0].CertificateHash = $Hash
        }
        $script:before = New-FakeIis @(@{Name='A';Bindings=@($target)},@{Name='B';Bindings=@($neighbor)})
        $script:after = $script:before
    }
    It 'refuses a shared non-SNI IIS endpoint across sites before setting either certificate' {
        # The address of the other site has no entry of its own: it uses the one for all addresses.
        Mock Read-WorkerHttpSysEntry { @{ Found = $false; Hash = [byte[]]@(); AppId = '' } } -ParameterFilter { $Ip -ceq '127.0.0.1' }
        { Set-WorkerBindingHash $binding $desired {} @() '' } | Should -Throw -ExpectedMessage 'binding_shared_iis_endpoint'
        $binding.params.hostname = 'a.example.test'
        $target.BindingInformation = '*:443:a.example.test' # host header, SNI remains off
        { Set-WorkerBindingHash $binding $desired {} @() '' } | Should -Throw -ExpectedMessage 'binding_shared_iis_endpoint'
        $script:before.Commits | Should -Be 0
        $target.CertificateHash[0] | Should -Be 1
        $neighbor.CertificateHash[0] | Should -Be 21
    }
    It 'reads back the SNI write against every other HTTPS binding and fails on a side effect' {
        $binding.params.hostname = 'a.example.test'
        $target.BindingInformation = '*:443:a.example.test'
        $target.SslFlags = 1
        Set-WorkerBindingHash $binding $desired {} @() ''
        $script:before.Commits | Should -Be 1
        $target.CertificateHash[0] | Should -Be 41
        $neighbor.CertificateHash[0] | Should -Be 21
        $script:readCount = 0
        $changed = New-FakeIisBinding $neighbor.BindingInformation 0 $desiredHash
        $script:after = New-FakeIis @(@{Name='A';Bindings=@($target)},@{Name='B';Bindings=@($changed)})
        { Set-WorkerBindingHash $binding $desired {} @() '' } | Should -Throw -ExpectedMessage 'binding_iis_other_changed'
    }
    It 'adds shared only to IIS read and inventory selections when the latest poll advertises it' {
        $ctx = New-WorkerContext $TestDrive $null $null (New-WorkerClock)
        $ctx.Client = @{NotAfter = (& $ctx.Clock.Utc).AddDays(30)}
        $target.CertificateHash = $null
        $neighbor.BindingInformation = '*:443:b.example.test'
        Mock Get-WorkerCertificates { ,@() }
        Mock Get-WorkerTerminalSetting { @{CertHash=[byte[]]@()} } -ParameterFilter { $Gateway }
        $script:offer = @{Status=204;RetryAfter=0;SharedBinding=$true}
        Mock Invoke-WorkerRequest { $script:offer }
        $null = Invoke-WorkerCycle $ctx @{} @{}
        foreach ($op in @(@{kind='read_binding';binding=$binding},@{kind='inventory';bindings=@($binding)})) {
            $result = Invoke-WorkerOperation $ctx @{operation=$op} 60 @{} @{}
            if ($op.kind -eq 'inventory') { $result = $result.bindings[0] }
            $result.shared | Should -BeTrue
        }
        (Read-WorkerBindingResult $ctx @{kind='rdgw';params=@{}} @{}).ContainsKey('shared') | Should -BeFalse
        $script:offer.Remove('SharedBinding')
        $null = Invoke-WorkerCycle $ctx @{} @{}
        (Read-WorkerBindingResult $ctx $binding @{}).ContainsKey('shared') | Should -BeFalse
        $script:before.Commits | Should -Be 0
    }
    It 'writes only the RDP CIM instance read after the access check' {
        $script:first = New-CimInstance -ClientOnly -ClassName Win32_TSGeneralSetting -Property @{SSLCertificateSHA1HashType=1;Generation=1}
        $script:last = New-CimInstance -ClientOnly -ClassName Win32_TSGeneralSetting -Property @{SSLCertificateSHA1HashType=1;Generation=2}
        $script:granted = $false
        Mock Get-WorkerTerminalSetting { if ($script:granted) { $script:last } else { $script:first } }
        Mock Grant-WorkerRdpKeyRead { $script:granted = $true }
        Mock Set-CimInstance {}
        $desired | Add-Member NoteProperty Thumbprint ('b' * 40)
        Set-WorkerBindingHash @{kind='rdp_listener';params=@{}} $desired {} @() '' $true
        Should -Invoke Set-CimInstance -Times 1 -Exactly -ParameterFilter { $InputObject.CimInstanceProperties['Generation'].Value -eq 2 }
        Should -Invoke Grant-WorkerRdpKeyRead -Times 1 -Exactly
    }
    It 'requires valid non-CA server-auth certificates for managed binds, but no EKU is acceptable' {
        $rsa = [Security.Cryptography.RSA]::Create()
        $now = & (New-WorkerClock).Utc
        try {
            foreach ($case in @(@('', $false, 1, ''), @('1.3.6.1.5.5.7.3.1', $false, 1, ''), @('1.3.6.1.5.5.7.3.2', $false, 1, 'usage'), @('', $true, 1, 'usage'), @('', $false, -1, 'validity'))) {
                $leaf = New-ServingLeaf $rsa $now $now.AddDays($case[2]) $case[0] $case[1]
                try {
                    if ($case[3]) { { Assert-WorkerServingCertificate $leaf $now } | Should -Throw -ExpectedMessage ('binding_certificate_' + $case[3]) }
                    else { { Assert-WorkerServingCertificate $leaf $now } | Should -Not -Throw }
                } finally { $leaf.Dispose() }
            }
        } finally { $rsa.Dispose() }
    }
}
