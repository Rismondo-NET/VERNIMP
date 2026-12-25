# Exercise the pure name selection without running the installer or reading machine identity.
BeforeAll { Set-StrictMode -Version 3 }
Describe 'Windows agent package' {
    BeforeAll {
        . "$PSScriptRoot/../Wire.ps1"
        . "$PSScriptRoot/../RolesDirectory.ps1"
        $path = Join-Path $PSScriptRoot '..\Setup-Agent.ps1'
        $tokens = $null
        $errors = $null
        $tree = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
        if ($errors.Count) { throw 'Malformed setup script' }
        $selector = $tree.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Resolve-EnrolmentName'}, $false)
        . ([scriptblock]::Create($selector.Extent.Text))
    }
    It 'chooses the reported name with suffix only on request' {
        $network = [pscustomobject]@{HostName='WEB01'; DomainName='AD.Example.Test'}
        Resolve-EnrolmentName -Network $network | Should -BeExactly 'web01.ad.example.test'
        Resolve-EnrolmentName -Network $network -ExplicitName 'Custom.example.test' | Should -BeExactly 'custom.example.test'
    }
    It 'requires explicit input when the suffix is unavailable' {
        { Resolve-EnrolmentName -Network ([pscustomobject]@{HostName='WEB01'; DomainName=''}) } | Should -Throw '*-HostName*'
        Resolve-EnrolmentName -ExplicitName 'web01.example.test' | Should -BeExactly 'web01.example.test'
    }
    It 'uses the same qualified Windows name for setup and local role checks without adding the suffix twice' {
        $network = [pscustomobject]@{HostName='WEB01.AD.Example.Test'; DomainName='ad.EXAMPLE.test'}
        Resolve-EnrolmentName -Network $network | Should -BeExactly 'web01.ad.example.test'
        Get-WorkerLocalFqdn $network | Should -BeExactly 'web01.ad.example.test'
    }
    It 'does not guess between conflicting Windows names or accept an invalid suffix' {
        foreach ($network in @(
            @{HostName='web01.other.test'; DomainName='ad.example.test'},
            @{HostName='web01'; DomainName='ad..example.test'},
            @{HostName='web_01'; DomainName='example.test'},
            @{HostName='web01'; DomainName='example.test.'}
        )) {
            { Resolve-EnrolmentName -Network $network } | Should -Throw '*-HostName*'
            Get-WorkerLocalFqdn $network | Should -BeExactly ''
            Resolve-EnrolmentName -Network $network -ExplicitName 'approved.example.test' | Should -BeExactly 'approved.example.test'
        }
    }
    It 'rejects malformed explicit names before displaying them and never substitutes the machine name' {
        $network = @{HostName='web01'; DomainName='example.test'}
        foreach ($bad in @("bad`nname", ' bad.test', 'bad-.test', '*.test', ('a' * 64), (('a.' * 127) + 'z'))) {
            { Resolve-EnrolmentName -ExplicitName $bad -Network $network } | Should -Throw '*-HostName*'
        }
    }
    It 'uses inspect mode and accepts no enrolment code argument' {
        $tree.ParamBlock.Parameters.Name.VariablePath.UserPath | Should -Not -Contain 'Code'
        $tree.Extent.Text | Should -Match 'Install-Worker\.ps1".*-ReadOnly -FreshInstallOnly'
        $tree.Extent.Text | Should -Match 'Test-Path -LiteralPath \$rootFile -PathType Leaf'
        $tree.Extent.Text | Should -Match 'if \(\$LASTEXITCODE -ne 0\) \{ exit \$LASTEXITCODE \}'
    }
}
