#Requires -Version 5.1
# Detection of CAs and templates. Active Directory is replaced: no test connects to a domain.
BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path $PSScriptRoot -Parent
    . "$base/Wire.ps1"
    . "$base/State.ps1"
    . "$base/Windows.ps1"
    . "$base/Agent.ps1"
    Initialize-WorkerTls
    $script:utc = [datetimeoffset]'2026-05-20T01:00:00Z'
    function New-DirectoryCA([string] $Name, $Parent = $null) {
        $key = [Security.Cryptography.RSACng]::new(2048)
        $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=$Name", $key, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
        if ($null -eq $Parent) { return $request.CreateSelfSigned($script:utc.AddDays(-1), $script:utc.AddDays(9)) }
        return $request.Create($Parent, $script:utc.AddDays(-1), $script:utc.AddDays(8), [byte[]]@(1, 2, 3))
    }
    function Text([string[]] $Values) { return ,([object[]]@($Values | ForEach-Object { ,[Text.Encoding]::UTF8.GetBytes($_) })) }
    function Period([long] $Days) { return ,([object[]]@(, [BitConverter]::GetBytes(-$Days * 864000000000))) }
    function Acl([string] $Sddl) {
        $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($Sddl)
        $bytes = [byte[]]::new($descriptor.BinaryLength)
        $descriptor.GetBinaryForm($bytes, 0)
        return ,([object[]]@(, $bytes))
    }
    $script:computer = 'S-1-5-21-1-2-3-1105'
    $script:group = 'S-1-5-21-1-2-3-2201'
    $script:enroll = '0e10c968-78fb-11d2-90d4-00c04f79dc55'
    function New-Template([string] $Name, [hashtable] $Change = @{}) {
        $entry = @{
            cn = Text $Name; displayName = Text "$Name display"; flags = Text '131649'
            pKIKeyUsage = [object[]]@(, [byte[]]@(0xa0, 0)); pKIExtendedKeyUsage = Text '1.3.6.1.5.5.7.3.1'
            pKIExpirationPeriod = Period 730; pKIOverlapPeriod = Period 42
            'msPKI-Certificate-Name-Flag' = Text '1'; 'msPKI-Enrollment-Flag' = Text '0'; 'msPKI-Private-Key-Flag' = Text '16842752'
            'msPKI-RA-Signature' = Text '0'; 'msPKI-Minimal-Key-Size' = Text '2048'; 'msPKI-Template-Schema-Version' = Text '4'
            nTSecurityDescriptor = Acl "O:BAG:BAD:(OA;;CR;$script:enroll;;$script:group)"
        }
        foreach ($key in $Change.Keys) { if ($null -eq $Change[$key]) { $entry.Remove($key) } else { $entry[$key] = $Change[$key] } }
        return $entry
    }
    $script:root = New-DirectoryCA 'Example Root'
    $script:issuing = New-DirectoryCA 'Lab CA' $script:root
    $script:clock = @{ Elapsed = { 0.0 }; Utc = { $script:utc.UtcDateTime } }
    $script:lease = @{ id = 'op_1'; lease = 'lease_1'; operation = @{ kind = 'adcs_directory' } }
}
Describe 'AD CS directory read' {
    BeforeEach {
        $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = [IO.Directory]::CreateDirectory($dir)
        $context = @{ Directory = $dir; ReadOnly = $true; Clock = $script:clock }
        $script:services = @(@{ cn = Text 'Lab CA'; dNSHostName = Text 'ca.example.test'; cACertificate = [object[]]@(, $script:issuing.RawData); certificateTemplates = Text @('Web') })
        $script:templates = @(New-Template 'Web')
        $script:roots = @(@{ cACertificate = [object[]]@(, $script:root.RawData) })
        $script:groups = [object[]]@(, $(
            $sid = [Security.Principal.SecurityIdentifier]::new($script:group); $bytes = [byte[]]::new($sid.BinaryLength); $sid.GetBinaryForm($bytes, 0); $bytes))
        $script:closed = 0
        $script:searches = [Collections.Generic.List[string]]::new()
        Mock Open-WorkerDirectory {
            $connection = [pscustomobject]@{}
            Add-Member -InputObject $connection -MemberType ScriptMethod -Name Dispose -Value { $script:closed++ }
            @{ Connection = $connection; Domain = 'example.test' }
        }
        Mock Get-WorkerComputerSid { [Security.Principal.SecurityIdentifier]::new($script:computer) }
        Mock Search-WorkerDirectory {
            $script:searches.Add($Base)
            $entries = switch -Wildcard ($Base) {
                '' { @{ configurationNamingContext = Text 'CN=Configuration,DC=example,DC=test' } }
                '<SID=*' { @{ tokenGroups = $script:groups } }
                'CN=Enrollment Services,*' { $script:services }
                'CN=Certificate Templates,*' { $script:templates }
                'CN=Certification Authorities,*' { $script:roots }
                default { }
            }
            $all = @($entries)
            return @{ More = $all.Count -gt $Limit; Entries = [object[]]@($all | Select-Object -First $Limit) }
        }
        function Read-Directory { return Read-WorkerEnrollmentDirectory $context $script:lease $script:clock 120 }
    }
    It 'reports the CA, its certificates and the template without any permission on this computer' {
        $result = Invoke-WorkerOperation $context $script:lease 120 @{} @{}
        $result.truncated | Should -BeFalse
        $result.Contains('local_pairs') | Should -BeFalse
        $result.authorities.Count | Should -Be 1
        $ca = $result.authorities[0]
        $ca.config | Should -BeExactly 'ca.example.test\Lab CA'
        $ca.name | Should -BeExactly 'Lab CA'
        ($ca.templates -join ',') | Should -BeExactly 'Web'
        $result.certificates[$ca.certificates[0]] | Should -BeExactly ([Convert]::ToBase64String($script:issuing.RawData))
        $result.certificates | Should -Contain ([Convert]::ToBase64String($script:root.RawData))
        $t = $result.templates[0]
        $t.name | Should -BeExactly 'Web'
        $t.display_name | Should -BeExactly 'Web display'
        $t.name_flags | Should -Be 1
        $t.private_key_flags | Should -Be 16842752
        $t.min_key_size | Should -Be 2048
        $t.key_usage | Should -Be 0xa0
        ($t.usages -join ',') | Should -BeExactly '1.3.6.1.5.5.7.3.1'
        $t.validity_seconds | Should -Be (730 * 86400)
        $t.renewal_seconds | Should -Be (42 * 86400)
        $t.enroll | Should -BeExactly 'yes'
        $t.Contains('key_algorithm') | Should -BeFalse
        $script:closed | Should -Be 1
        # The lists stay lists in the report, also with one entry.
        $json = ConvertTo-Json -InputObject $result -Compress -Depth 12
        $json | Should -Match '"templates":\["Web"\]'
        $json | Should -Match '"usages":\["1\.3\.6\.1\.5\.5\.7\.3\.1"\]'
        $json | Should -Match '"certificates":\[0\]'
    }
    It 'keeps empty lists as lists' {
        $script:services = @()
        ConvertTo-Json -InputObject (Read-Directory) -Compress -Depth 12 | Should -Match '"templates":\[\]'
        $script:services = @(@{ cn = Text 'Lab CA'; dNSHostName = Text 'ca.example.test' })
        $json = ConvertTo-Json -InputObject (Read-Directory) -Compress -Depth 12
        $json | Should -Match '"authorities":\[\{'
        $json | Should -Not -Match 'null'
        $script:services = @(@{ cn = Text 'Lab CA'; dNSHostName = Text 'ca.example.test'; certificateTemplates = Text 'Web' })
        $script:templates = @(New-Template 'Web' @{ pKIExtendedKeyUsage = $null; displayName = $null })
        $result = Read-Directory
        ConvertTo-Json -InputObject $result -Compress -Depth 12 | Should -Match '"usages":\[\]'
        $result.templates[0].display_name | Should -BeExactly 'Web'
    }
    It 'reports the pairs of the local file' {
        Write-WorkerText (Join-Path $dir 'adcs-operations.json') '{"enrollment":[{"ca_config":"ca.example.test\\Lab CA","template":"Web","allowed_suffixes":["example.test"]}]}'
        $result = Read-Directory
        $result.local_pairs.Count | Should -Be 1
        $result.local_pairs[0].Count | Should -Be 2
        $result.local_pairs[0].template | Should -BeExactly 'Web'
        Write-WorkerText (Join-Path $dir 'adcs-operations.json') '{"enrollment":[{"ca_config":"ca.example.test\\Lab CA","template":"Web","devices":{"dns_suffixes":["example.test"]}}]}'
        (Read-Directory).local_pairs[0].devices | Should -BeTrue
        Write-WorkerText (Join-Path $dir 'adcs-operations.json') 'broken'
        (Read-Directory).Contains('local_pairs') | Should -BeFalse
    }
    It 'reads the Enroll right: <case>' -TestCases @(
        @{ case = 'a group of the computer'; sddl = '(OA;;CR;{0};;{2})'; expected = 'yes' }
        @{ case = 'the computer itself'; sddl = '(OA;;CR;{0};;{1})'; expected = 'yes' }
        @{ case = 'Authenticated Users with all extended rights'; sddl = '(A;;CR;;;AU)'; expected = 'yes' }
        @{ case = 'full control'; sddl = '(A;;GAFACR;;;WD)'; expected = 'yes' }
        @{ case = 'another group'; sddl = '(OA;;CR;{0};;S-1-5-21-1-2-3-999)'; expected = 'no' }
        @{ case = 'another extended right'; sddl = '(OA;;CR;a05b8cc2-17bc-4802-a710-e7c15ab866a2;;{2})'; expected = 'no' }
        @{ case = 'read only'; sddl = '(A;;RPLCRC;;;AU)'; expected = 'no' }
        @{ case = 'a denial before the permission'; sddl = '(OD;;CR;{0};;{1})(OA;;CR;{0};;{2})'; expected = 'no' }
        @{ case = 'an entry for child objects only'; sddl = '(OA;CIIO;CR;{0};;{2})'; expected = 'no' }
        @{ case = 'an empty list'; sddl = ''; expected = 'no' }
    ) {
        param($sddl, $expected)
        $script:templates = @(New-Template 'Web' @{ nTSecurityDescriptor = Acl ('O:BAG:BAD:' + ($sddl -f $script:enroll, $script:computer, $script:group)) })
        (Read-Directory).templates[0].enroll | Should -BeExactly $expected
    }
    It 'says unknown when the right cannot be decided' {
        $script:templates = @(New-Template 'Web' @{ nTSecurityDescriptor = $null })
        (Read-Directory).templates[0].enroll | Should -BeExactly 'unknown'
        $script:templates = @(New-Template 'Web' @{ nTSecurityDescriptor = [object[]]@(, [byte[]]@(1, 2, 3)) })
        (Read-Directory).templates[0].enroll | Should -BeExactly 'unknown'
        $script:templates = @(New-Template 'Web' @{ nTSecurityDescriptor = Acl 'O:BAG:BA' })
        (Read-Directory).templates[0].enroll | Should -BeExactly 'unknown'
        $script:templates = @(New-Template 'Web')
        $script:groups = [object[]]@()
        (Read-Directory).templates[0].enroll | Should -BeExactly 'unknown'
        Mock Get-WorkerComputerSid { throw 'no trust' }
        (Read-Directory).templates[0].enroll | Should -BeExactly 'unknown'
    }
    It 'reads the key algorithm of a template with a key storage provider' {
        $script:templates = @(New-Template 'Web' @{ 'msPKI-RA-Application-Policies' = Text 'msPKI-Asymmetric-Algorithm`PZPWSTR`ECDSA_P256`msPKI-Hash-Algorithm`PZPWSTR`SHA256`' })
        (Read-Directory).templates[0].key_algorithm | Should -BeExactly 'ECDSA_P256'
        $script:templates = @(New-Template 'Web' @{ 'msPKI-RA-Application-Policies' = Text 'msPKI-Asymmetric-Algorithm`PZPWSTR`<b>`' })
        (Read-Directory).templates[0].Contains('key_algorithm') | Should -BeFalse
    }
    It 'turns names from the directory into plain text' {
        $hostile = 'Web ' + [char]0x202e + 'evil' + [char]0 + "`r`n" + '<script>' + [char]0xd83d + [char]0xde00
        $script:templates = @((New-Template 'Web' @{ displayName = Text $hostile }), (New-Template ('Bad' + [char]0x202e)), (New-Template 'Long' @{ displayName = Text ([string][char]0x4e2d * 600) }))
        $script:services[0].certificateTemplates = Text @('Web', ('Bad' + [char]0x202e), 'Long')
        $result = Read-Directory
        $result.truncated | Should -BeTrue
        $result.templates.Count | Should -Be 2
        $result.templates[0].display_name | Should -BeExactly 'Web ?evil???<script>??'
        [Text.Encoding]::UTF8.GetByteCount($result.templates[1].display_name) | Should -BeLessOrEqual 256
        ($result.authorities[0].templates -join ',') | Should -BeExactly 'Web,Long'
    }
    It 'leaves out a CA with an unusable name and keeps the others' {
        $good = $script:services[0]
        $script:services = @(
            @{ cn = Text 'No host' },
            @{ cn = Text 'Bad host'; dNSHostName = Text 'ca.example.test/x' },
            @{ cn = Text ('Lab' + [char]0x200b + 'CA'); dNSHostName = Text 'ca.example.test' },
            $good,
            @{ cn = Text 'LAB CA'; dNSHostName = Text 'CA.example.test' })
        $result = Read-Directory
        $result.authorities.Count | Should -Be 1
        $result.authorities[0].config | Should -BeExactly 'ca.example.test\Lab CA'
        $result.truncated | Should -BeTrue
    }
    It 'restores the special characters of a CA name and takes a shortened name from its certificate' {
        Get-WorkerDirectoryCAName 'Lab!0020!0028A!0029' @() | Should -BeExactly 'Lab (A)'
        $long = 'Example Issuing Certification Authority Number Twelve North'
        Get-WorkerDirectoryCAName 'Example Issuing Certification Authority Numbe-01234' @(@{ Name = $long }) | Should -BeExactly $long
        Get-WorkerDirectoryCAName 'Lab CA' @(@{ Name = 'Something else' }) | Should -BeExactly 'Lab CA'
    }
    It 'survives malformed numbers, periods, uses and certificates' {
        $script:services[0].cACertificate = [object[]]@([byte[]]@(1, 2, 3), [byte[]]::new(5000), $script:issuing.RawData)
        $script:services[0].certificateTemplates = Text @('Web', 'BadUse')
        $script:templates = @(
            (New-Template 'Web' @{
                flags = Text 'x'; 'msPKI-RA-Signature' = Text '-1'; 'msPKI-Minimal-Key-Size' = Text '99999999999999999999'
                pKIExpirationPeriod = [object[]]@(, [BitConverter]::GetBytes([long]::MinValue)); pKIOverlapPeriod = [object[]]@(, [byte[]]@(1, 2))
                pKIKeyUsage = [object[]]@(, [byte[]]@()); pKIExtendedKeyUsage = Text @(1..40 | ForEach-Object { "1.3.6.1.4.1.$_" }) }),
            (New-Template 'BadUse' @{ pKIExtendedKeyUsage = Text '1.3.6;DROP' }))
        $result = Read-Directory
        $result.templates.Count | Should -Be 1
        $t = $result.templates[0]
        $t.flags | Should -Be 0
        $t.signatures | Should -Be ([int]::MaxValue) -Because 'an invalid number must not look like no signature'
        $t.min_key_size | Should -Be 0
        $t.validity_seconds | Should -Be 922337203685
        $t.renewal_seconds | Should -Be 0
        $t.key_usage | Should -Be 0
        $t.usages.Count | Should -Be 32
        $result.authorities[0].certificates.Count | Should -Be 1
    }
    It 'stays within the report and journal limits with a very large directory' {
        $wide = [string][char]0x4e2d * 85
        $names = @(1..300 | ForEach-Object { 'Template' + $_ })
        $script:services = @(1..20 | ForEach-Object { @{ cn = Text "Lab CA $_"; dNSHostName = Text 'ca.example.test'; cACertificate = [object[]]@(, $script:issuing.RawData); certificateTemplates = Text $names } })
        $uses = Text @(1..32 | ForEach-Object { "1.3.6.1.4.1.311.21.8.1234567.7654321.1234567.$_" })
        $script:templates = @($names | ForEach-Object { New-Template $_ @{ displayName = Text $wide; pKIExtendedKeyUsage = $uses } })
        $result = Read-Directory
        $result.truncated | Should -BeTrue
        $result.authorities.Count | Should -BeLessOrEqual 16
        $result.templates.Count | Should -BeGreaterThan 10
        $result.templates.Count | Should -BeLessOrEqual 200
        $free = Get-WorkerReportSize $script:lease $result
        $free.Bytes | Should -BeGreaterOrEqual 0
        $free.Chars | Should -BeGreaterOrEqual 0
    }
    It 'reports one code and no text when Active Directory cannot be read' {
        Mock Open-WorkerDirectory { throw 'The LDAP server dc01.example.test is unavailable' }
        { Read-Directory } | Should -Throw 'adcs_directory_unavailable'
        Mock Open-WorkerDirectory { @{ Connection = [IO.MemoryStream]::new(); Domain = 'example.test' } }
        Mock Search-WorkerDirectory { @{ More = $false; Entries = [object[]]@() } }
        { Read-Directory } | Should -Throw 'adcs_directory_unavailable'
        (ConvertTo-WorkerFailure 'adcs_directory_unavailable' 'adcs_directory').Code | Should -BeExactly 'adcs_directory_unavailable'
    }
    It 'stops before its lease ends' {
        { Read-WorkerEnrollmentDirectory $context $script:lease $script:clock 20 } | Should -Throw 'lease_expired'
        $script:closed | Should -Be 1
    }
    It 'accepts the operation only without other fields' {
        $lease = @{ id = 'op_1'; lease = 'lease_1'; lease_seconds = [long]60; operation = @{ kind = 'adcs_directory' } }
        { Assert-WorkerLease $lease } | Should -Not -Throw
        $lease.operation.fingerprint = 'a' * 64
        { Assert-WorkerLease $lease } | Should -Throw 'protocol_field'
    }
}
Describe 'AD CS directory connection' {
    It 'signs, seals and uses the account of the computer' {
        $body = ${function:Open-WorkerDirectory}.ToString()
        foreach ($line in @('Signing = $true', 'Sealing = $true', 'AuthType]::Kerberos', 'ReferralChasingOptions]::None')) { $body | Should -Match ([regex]::Escape($line)) }
        $body | Should -Not -Match 'Credential\b.*='
    }
    It 'pages, limits and copies values from the search response' {
        Add-Type -AssemblyName System.DirectoryServices.Protocols
        $script:sent = [Collections.Generic.List[object]]::new()
        $entry = { param($name)
            $attribute = [pscustomobject]@{ Text = $name }
            Add-Member -InputObject $attribute -MemberType ScriptMethod -Name GetValues -Value { param($type) return ,([object[]]@(, [Text.Encoding]::UTF8.GetBytes($this.Text))) }
            [pscustomobject]@{ Attributes = @{ cn = $attribute } }
        }
        $connection = [pscustomobject]@{}
        Add-Member -InputObject $connection -MemberType ScriptMethod -Name SendRequest -Value {
            param($request)
            $script:sent.Add($request)
            [pscustomobject]@{ Entries = @((& $script:make 'one'), (& $script:make 'two')); Controls = @() }
        }
        $script:make = $entry
        $session = @{ Connection = $connection }
        $all = Search-WorkerDirectory $session 'CN=x' '(objectClass=*)' @('cn','nTSecurityDescriptor') 5
        $all.More | Should -BeFalse
        $all.Entries.Count | Should -Be 2
        Get-WorkerDirectoryText $all.Entries[1] 'cn' | Should -BeExactly 'two'
        (Get-WorkerDirectoryValues $all.Entries[0] 'nTSecurityDescriptor').Count | Should -Be 0
        $script:sent[0].Scope | Should -Be 'OneLevel'
        $script:sent[0].Controls.Count | Should -Be 2
        (Search-WorkerDirectory $session 'CN=x' '(objectClass=*)' @('cn') 1).More | Should -BeTrue
        $null = Search-WorkerDirectory $session '' '(objectClass=*)' @('cn') 1 'Base'
        $script:sent[2].Controls.Count | Should -Be 0
    }
    It 'stops between two pages of a slow controller before its lease ends' {
        Add-Type -AssemblyName System.DirectoryServices.Protocols
        $script:elapsed = 0; $script:pages = 0
        $connection = [pscustomobject]@{}
        Add-Member -InputObject $connection -MemberType ScriptMethod -Name Dispose -Value { }
        Add-Member -InputObject $connection -MemberType ScriptMethod -Name SendRequest -Value {
            param($request)
            if ($script:pages -ge 40) { throw 'the search never ends' }
            $script:pages++; $script:elapsed += 9
            $more = [Runtime.Serialization.FormatterServices]::GetUninitializedObject([DirectoryServices.Protocols.PageResultResponseControl])
            [DirectoryServices.Protocols.PageResultResponseControl].GetFields([Reflection.BindingFlags]'Instance,NonPublic') |
                Where-Object { $_.FieldType -eq [byte[]] -and $_.Name -match 'cookie' } | ForEach-Object { $_.SetValue($more, [byte[]](1, 2)) }
            [pscustomobject]@{ Entries = @(); Controls = @($more) }
        }
        $clock = @{ Elapsed = { $script:elapsed } }
        { Search-WorkerDirectory @{ Connection = $connection; Clock = $clock; Deadline = 120 } 'CN=x' '(objectClass=*)' @('cn') 1000 } | Should -Throw 'lease_expired'
        $script:pages | Should -Be 10 -Because 'ten pages of nine seconds leave less than the reserve'
        # The read hands its lease to every search.
        $script:elapsed = 91; $script:pages = 0
        Mock Open-WorkerDirectory { @{ Connection = $connection; Domain = 'example.test' } }
        { Read-WorkerEnrollmentDirectory @{ Directory = "$TestDrive" } @{} $clock 120 } | Should -Throw 'lease_expired'
        $script:pages | Should -Be 0
    }
}
