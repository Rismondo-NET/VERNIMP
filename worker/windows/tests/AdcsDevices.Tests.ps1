BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path $PSScriptRoot -Parent
    . "$base/Wire.ps1"
    . "$base/State.ps1"
    . "$base/Windows.ps1"
    . "$base/Agent.ps1"
    Initialize-WorkerTls
    $script:devices = @{
        usages = @('client_auth'); common_names = @('Alex *'); dns_names = @('fixed.example.test','*.svc.example.test'); dns_suffixes = @('lab.example.test'); ip_ranges = @('192.0.2.0/25','2001:db8::/64')
        email_domains = @('example.test'); upn_suffixes = @('example.test'); uri_prefixes = @('https://example.test/devices','IntuneDeviceId://')
        subject = @('O=Example','EMAILADDRESS=*@example.test','UID=*')
    }
    function New-Der([byte] $Tag, [byte[]] $Body) {
        $length = if ($Body.Length -lt 128) { @($Body.Length) } else { @(0x82, ($Body.Length -shr 8), ($Body.Length -band 255)) }
        return ,([byte[]](@($Tag) + $length + $Body))
    }
    function New-Field([string] $Hex, [byte[]] $Value, [byte] $Tag = 12) {
        $id = [byte[]]@(for ($i = 0; $i -lt $Hex.Length; $i += 2) { [Convert]::ToByte($Hex.Substring($i, 2), 16) })
        return ,(New-Der 0x31 (New-Der 0x30 ([byte[]]((New-Der 6 $id) + (New-Der $Tag $Value)))))
    }
    function New-Set([string] $First, [string] $One, [string] $Second, [string] $Two) {
        # The content of a set starts behind its first two bytes.
        $parts = foreach ($field in @((New-Field $First ([Text.Encoding]::UTF8.GetBytes($One))), (New-Field $Second ([Text.Encoding]::UTF8.GetBytes($Two))))) { $field[2..($field.Length - 1)] }
        return ,(New-Der 0x31 ([byte[]]$parts))
    }
    function New-DeviceCSR($Subject, [scriptblock] $Names, [object[]] $Extensions = @()) {
        $key = [Security.Cryptography.RSACng]::new(2048)
        try {
            $csr = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
                $(if ($Subject -is [string]) { [Security.Cryptography.X509Certificates.X500DistinguishedName]::new($Subject) } else { $Subject }), $key,
                [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
            if ($null -ne $Names) {
                $san = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
                & $Names $san
                $csr.CertificateExtensions.Add($san.Build())
            }
            foreach ($extension in $Extensions) { $csr.CertificateExtensions.Add($extension) }
            return [Convert]::ToBase64String($csr.CreateSigningRequest())
        } finally { $key.Dispose() }
    }
    function New-DeviceExtension([string] $Id, [string] $Hex) {
        $bytes = [byte[]]@(for ($i = 0; $i -lt $Hex.Length; $i += 2) { [Convert]::ToByte($Hex.Substring($i, 2), 16) })
        return [Security.Cryptography.X509Certificates.X509Extension]::new($Id, $bytes, $false)
    }
    # Adds an attribute that .NET Framework cannot write to a request without a signature.
    function New-DeviceAttributeCSR([string[]] $Ids, [string[]] $Encoded = 'DAR0ZXN0', [object[]] $Extensions = @(), [string] $Identifier = '') { # UTF8String "test"
        $key = [Security.Cryptography.RSACng]::new(2048)
        try { $pub = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Alex Example', $key,
            [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1).PublicKey
        } finally { $key.Dispose() }
        $public = New-Object -ComObject 'X509Enrollment.CX509PublicKey'
        $algorithm = New-Object -ComObject 'X509Enrollment.CObjectId'
        $algorithm.InitializeFromValue('1.2.840.113549.1.1.1')
        $public.Initialize($algorithm, [Convert]::ToBase64String($pub.EncodedKeyValue.RawData), [Convert]::ToBase64String($pub.EncodedParameters.RawData), 1)
        $request = New-Object -ComObject 'X509Enrollment.CX509CertificateRequestPkcs10'
        $request.InitializeFromPublicKey(1, $public, '')
        $name = New-Object -ComObject 'X509Enrollment.CX500DistinguishedName'
        $name.Encode('CN=Alex Example', 0)
        $request.Subject = $name
        foreach ($value in $Ids) {
            $id = New-Object -ComObject 'X509Enrollment.CObjectId'
            $id.InitializeFromValue($value)
            $values = New-Object -ComObject 'X509Enrollment.CX509Attributes'
            foreach ($one in $Encoded) {
                $attribute = New-Object -ComObject 'X509Enrollment.CX509Attribute'
                $attribute.Initialize($id, 1, $one)
                $values.Add($attribute)
            }
            $crypt = New-Object -ComObject 'X509Enrollment.CCryptAttribute'
            $crypt.InitializeFromValues($values)
            $request.CryptAttributes.Add($crypt)
        }
        foreach ($extension in $Extensions) {
            $id = New-Object -ComObject 'X509Enrollment.CObjectId'
            $id.InitializeFromValue($extension.Oid.Value)
            $part = New-Object -ComObject 'X509Enrollment.CX509Extension'
            $part.Initialize($id, 1, [Convert]::ToBase64String($extension.RawData))
            $part.Critical = $extension.Critical
            $request.X509Extensions.Add($part)
        }
        # A key identifier from the bits of the key, or from what the test gives.
        if ($Identifier) {
            $bits = $pub.EncodedKeyValue.RawData
            $algorithmOf = @{ SHA1 = [Security.Cryptography.SHA1]::Create(); SHA256 = [Security.Cryptography.SHA256]::Create() }
            $hash = if ($algorithmOf.Contains($Identifier)) { $algorithmOf[$Identifier].ComputeHash($bits) } elseif ($Identifier -eq 'cut') { $algorithmOf.SHA256.ComputeHash($bits)[0..19] } elseif ($Identifier -eq 'long') { 1..21 } else { 1..20 }
            $id = New-Object -ComObject 'X509Enrollment.CObjectId'
            $id.InitializeFromValue('2.5.29.14')
            $part = New-Object -ComObject 'X509Enrollment.CX509Extension'
            $part.Initialize($id, 1, [Convert]::ToBase64String([byte[]](@(4, $hash.Count) + $hash)))
            $request.X509Extensions.Add($part)
        }
        $request.Encode()
        return $request.RawData(1) -replace '\s', ''
    }
    $script:clientAuth = New-DeviceExtension '2.5.29.37' '300a06082b06010505070302'
    $script:account = New-DeviceExtension '1.3.6.1.4.1.311.25.2' '3000'
}
Describe 'Limits for SCEP and EST devices' {
    It 'allows <what>' -TestCases @(
        @{ what = 'a server name'; subject = 'CN=pc.lab.example.test'; names = { $args[0].AddDnsName('pc.lab.example.test') } },
        @{ what = 'a name in capitals'; subject = 'CN=PC.lab.example.test'; names = { $args[0].AddDnsName('PC.LAB.example.test') } },
        @{ what = 'a listed name'; subject = 'CN=fixed.example.test'; names = { $args[0].AddDnsName('fixed.example.test') } },
        @{ what = 'a listed wildcard'; subject = 'CN=*.svc.example.test'; names = { $args[0].AddDnsName('*.svc.example.test') } },
        @{ what = 'a user'; subject = 'CN=Alex Example, O=Example'; names = { $args[0].AddUserPrincipalName('alex@example.test'); $args[0].AddEmailAddress('alex@example.test') } },
        @{ what = 'a common name in quotes'; subject = 'CN="Alex ""Al"" Example, Sales"'; names = $null },
        @{ what = 'mail and UID in the subject'; subject = 'CN=Alex Example, E=alex@example.test, OID.0.9.2342.19200300.100.1.1=u7'; names = $null },
        @{ what = 'addresses'; subject = ''; names = { $args[0].AddIpAddress([Net.IPAddress]'192.0.2.127'); $args[0].AddIpAddress([Net.IPAddress]'2001:db8::7') } },
        @{ what = 'URIs'; subject = ''; names = { $args[0].AddUri([Uri]'https://example.test/devices/7'); $args[0].AddUri([Uri]'IntuneDeviceId://11111111-2222-3333-4444-555555555555') } }
    ) {
        param($subject, $names)
        Test-WorkerDeviceRequest (New-DeviceCSR $subject $names) $script:devices | Should -BeTrue
    }
    It 'refuses <what>' -TestCases @(
        @{ what = 'a foreign server name'; subject = ''; names = { $args[0].AddDnsName('pc.lab.example.test'); $args[0].AddDnsName('pc.example.test') } },
        @{ what = 'a name that only ends like the suffix'; subject = ''; names = { $args[0].AddDnsName('pc.evillab.example.test') } },
        @{ what = 'a wildcard'; subject = ''; names = { $args[0].AddDnsName('*.lab.example.test') } },
        @{ what = 'a name below a listed wildcard'; subject = ''; names = { $args[0].AddDnsName('pc.svc.example.test') } },
        @{ what = 'a domain with a character that nobody sees'; subject = 'CN=Alex Example'; names = { $args[0].AddUserPrincipalName("alex@example.t$([char]0xAD)est") } },
        @{ what = 'a common name with a character that nobody sees'; subject = "CN=pc$([char]0x200B).lab.example.test"; names = { $args[0].AddDnsName('pc.lab.example.test') } },
        @{ what = 'a foreign address'; subject = ''; names = { $args[0].AddIpAddress([Net.IPAddress]'192.0.2.128') } },
        @{ what = 'a foreign IPv6 address'; subject = ''; names = { $args[0].AddIpAddress([Net.IPAddress]'2001:db8:0:1::7') } },
        @{ what = 'a foreign user'; subject = 'CN=Alex Example'; names = { $args[0].AddUserPrincipalName('administrator@example.org') } },
        @{ what = 'a user with two at signs'; subject = 'CN=Alex Example'; names = { $args[0].AddUserPrincipalName('administrator@example.org@example.test') } },
        @{ what = 'a foreign mail address'; subject = 'CN=Alex Example'; names = { $args[0].AddEmailAddress('alex@sub.example.test') } },
        @{ what = 'a foreign common name'; subject = 'CN=Administrator'; names = { $args[0].AddDnsName('pc.lab.example.test') } },
        @{ what = 'a second common name'; subject = 'CN=Alex Example, CN=Administrator'; names = $null },
        @{ what = 'a field with two values'; subject = 'O=Example + CN=Administrator'; names = { $args[0].AddDnsName('pc.lab.example.test') } },
        @{ what = 'a field in capitals of another kind'; subject = 'CN=Alex Example, OU=Example'; names = $null },
        @{ what = 'a foreign organization'; subject = 'CN=Alex Example, O=Other'; names = $null },
        @{ what = 'a foreign mail address in the subject'; subject = 'CN=Alex Example, E=alex@example.org'; names = $null },
        @{ what = 'a field that has no limits'; subject = 'CN=Alex Example, T=Boss'; names = $null },
        @{ what = 'a line break in a value'; subject = "CN=`"Alex`r`nO=Example`""; names = $null },
        @{ what = 'no name at all'; subject = 'O=Example'; names = $null },
        @{ what = 'a longer path'; subject = ''; names = { $args[0].AddUri([Uri]'https://example.test/devices-2/7') } },
        @{ what = 'a path upwards'; subject = ''; names = { $args[0].AddUri([Uri]::new('https://example.test/devices/%2e%2e/admin')) } },
        @{ what = 'a foreign host'; subject = ''; names = { $args[0].AddUri([Uri]'https://example.test.example.org/devices/7') } },
        @{ what = 'an account in a URI'; subject = ''; names = { $args[0].AddUri([Uri]'tag:microsoft.com,2022-09-14:sid:S-1-5-21-1-2-3-500') } }
    ) {
        param($subject, $names)
        Test-WorkerDeviceRequest (New-DeviceCSR $subject $names) $script:devices | Should -BeFalse
    }
    It '<verb> <what>, read from the request itself' -TestCases @(
        @{ verb = 'allows'; what = 'a common name in UTF-16'; ok = $true; subject = { New-Field '550403' ([Text.Encoding]::BigEndianUnicode.GetBytes("Alex M$([char]0xFC)ller")) 30 } }
        @{ verb = 'allows'; what = 'printable text'; ok = $true; subject = { (New-Field '550403' ([Text.Encoding]::ASCII.GetBytes('Alex Example')) 19) + (New-Field '55040a' ([Text.Encoding]::ASCII.GetBytes('Example')) 19) } }
        @{ verb = 'allows'; what = 'two fields in one set, as Cisco IOS sends them'; ok = $true; subject = { (New-Field '550403' ([Text.Encoding]::UTF8.GetBytes('Alex Example'))) + (New-Set '55040a' 'Example' '0992268993f22c640101' 'u7') } }
        @{ verb = 'refuses'; what = 'a foreign field behind an allowed one in the same set'; ok = $false; subject = { (New-Field '550403' ([Text.Encoding]::UTF8.GetBytes('Alex Example'))) + (New-Set '55040a' 'Example' '55040b' 'Administrators') } }
        @{ verb = 'refuses'; what = 'an empty set'; ok = $false; subject = { (New-Field '550403' ([Text.Encoding]::UTF8.GetBytes('Alex Example'))) + (New-Der 0x31 ([byte[]]@())) } }
        @{ verb = 'refuses'; what = 'a foreign common name beside a NUL'; ok = $false; subject = { (New-Field '550403' ([Text.Encoding]::UTF8.GetBytes('Administrator'))) + (New-Field '55040a' ([Text.Encoding]::UTF8.GetBytes("a$([char]0)b"))) } }
        @{ verb = 'refuses'; what = 'a foreign common name beside a NUL in UTF-16'; ok = $false; subject = { (New-Field '550403' ([Text.Encoding]::UTF8.GetBytes('Administrator'))) + (New-Field '55040a' ([byte[]](0, 97, 0, 0, 0, 98)) 30) } }
        @{ verb = 'refuses'; what = 'an allowed name with a NUL behind it'; ok = $false; subject = { New-Field '550403' ([Text.Encoding]::UTF8.GetBytes("Alex Example$([char]0)")) } }
        @{ verb = 'refuses'; what = 'an allowed field with a NUL beside an allowed name'; ok = $false; subject = { (New-Field '550403' ([Text.Encoding]::UTF8.GetBytes('Alex Example'))) + (New-Field '0992268993f22c640101' ([Text.Encoding]::UTF8.GetBytes("a$([char]0)b"))) } }
        @{ verb = 'refuses'; what = 'text that is no UTF-8'; ok = $false; subject = { New-Field '550403' ([byte[]](65, 108, 101, 120, 32, 0xFF)) } }
        @{ verb = 'refuses'; what = 'half a character of UTF-16'; ok = $false; subject = { New-Field '550403' ([byte[]](0, 65, 0, 108, 0, 101, 0, 120, 0, 32, 7)) 30 } }
        @{ verb = 'refuses'; what = 'old text with a letter of an unknown alphabet'; ok = $false; subject = { New-Field '550403' ([byte[]](65, 108, 101, 120, 32, 0xE4)) 20 } }
        @{ verb = 'refuses'; what = 'an empty field'; ok = $false; subject = { (New-Field '550403' ([Text.Encoding]::UTF8.GetBytes('Alex Example'))) + (New-Field '0992268993f22c640101' ([byte[]]@())) } }
        @{ verb = 'refuses'; what = 'a field that is a number'; ok = $false; subject = { (New-Field '550403' ([Text.Encoding]::UTF8.GetBytes('Alex Example'))) + (New-Field '0992268993f22c640101' ([byte[]]@(7)) 2) } }
    ) {
        param($subject, $ok)
        $name = [Security.Cryptography.X509Certificates.X500DistinguishedName]::new((New-Der 0x30 ([byte[]](& $subject))))
        Test-WorkerDeviceRequest (New-DeviceCSR $name { $args[0].AddDnsName('pc.lab.example.test') }) $script:devices | Should -Be $ok
    }
    It 'refuses every kind of name without a limit of its own' {
        $only = @{ dns_suffixes = @('lab.example.test') }
        foreach ($names in @(
            { $args[0].AddDnsName('pc.lab.example.test'); $args[0].AddEmailAddress('alex@example.test') },
            { $args[0].AddDnsName('pc.lab.example.test'); $args[0].AddUserPrincipalName('alex@example.test') },
            { $args[0].AddDnsName('pc.lab.example.test'); $args[0].AddUri([Uri]'https://example.test/devices/7') },
            { $args[0].AddDnsName('pc.lab.example.test'); $args[0].AddIpAddress([Net.IPAddress]'192.0.2.7') })) {
            Test-WorkerDeviceRequest (New-DeviceCSR '' $names) $only | Should -BeFalse
        }
        $dns = { $args[0].AddDnsName('pc.lab.example.test') }
        Test-WorkerDeviceRequest (New-DeviceCSR 'CN=Alex Example' $dns) $only | Should -BeFalse
        Test-WorkerDeviceRequest (New-DeviceCSR 'O=Example' $dns) $only | Should -BeFalse
        Test-WorkerDeviceRequest (New-DeviceCSR '' $dns @($script:clientAuth)) $only | Should -BeFalse
        Test-WorkerDeviceRequest (New-DeviceCSR '' $dns) @{ upn_suffixes = @('example.test') } | Should -BeFalse
        Test-WorkerDeviceRequest (New-DeviceCSR '' $dns) $only | Should -BeTrue
    }
    It 'allows an account in a URI only with a prefix for accounts' {
        $csr = New-DeviceCSR '' { $args[0].AddUri([Uri]'tag:microsoft.com,2022-09-14:sid:S-1-5-21-1-2-3-500') }
        Test-WorkerDeviceRequest $csr @{ uri_prefixes = @('tag:microsoft.com,2022-09-14:') } | Should -BeFalse
        Test-WorkerDeviceRequest $csr @{ uri_prefixes = @('tag:microsoft.com,2022-09-14:sid:') } | Should -BeTrue
    }
    It '<verb> <what>' -TestCases @(
        @{ verb = 'allows'; what = 'client authentication'; id = '2.5.29.37'; hex = '300a06082b06010505070302'; ok = $true },
        @{ verb = 'refuses'; what = 'server authentication'; id = '2.5.29.37'; hex = '300a06082b06010505070301'; ok = $false },
        @{ verb = 'refuses'; what = 'smart card sign-in'; id = '2.5.29.37'; hex = '300c060a2b060104018237140202'; ok = $false },
        @{ verb = 'allows'; what = 'a policy for client authentication'; id = '1.3.6.1.4.1.311.21.10'; hex = '300c300a06082b06010505070302'; ok = $true },
        @{ verb = 'refuses'; what = 'a policy for enrollment agents'; id = '1.3.6.1.4.1.311.21.10'; hex = '300e300c060a2b060104018237140201'; ok = $false },
        @{ verb = 'allows'; what = 'digital signature and key encipherment'; id = '2.5.29.15'; hex = '030205a0'; ok = $true },
        @{ verb = 'refuses'; what = 'certificate signing'; id = '2.5.29.15'; hex = '03020204'; ok = $false },
        @{ verb = 'allows'; what = 'a certificate that is no CA'; id = '2.5.29.19'; hex = '3000'; ok = $true },
        @{ verb = 'refuses'; what = 'a CA certificate'; id = '2.5.29.19'; hex = '30030101ff'; ok = $false },
        @{ verb = 'refuses'; what = 'the SID extension'; id = '1.3.6.1.4.1.311.25.2'; hex = '3000'; ok = $false },
        @{ verb = 'refuses'; what = 'a template name'; id = '1.3.6.1.4.1.311.20.2'; hex = '1e080055007300650072'; ok = $false },
        @{ verb = 'refuses'; what = 'certificate policies'; id = '2.5.29.32'; hex = '300830060604551d2000'; ok = $false },
        @{ verb = 'refuses'; what = 'a template identifier'; id = '1.3.6.1.4.1.311.21.7'; hex = '3005060355040a'; ok = $false },
        @{ verb = 'refuses'; what = 'a version of the CA'; id = '1.3.6.1.4.1.311.21.1'; hex = '020100'; ok = $false },
        @{ verb = 'refuses'; what = 'a previous CA certificate'; id = '1.3.6.1.4.1.311.21.2'; hex = '0400'; ok = $false },
        @{ verb = 'refuses'; what = 'application policy mappings'; id = '1.3.6.1.4.1.311.21.11'; hex = '3000'; ok = $false },
        @{ verb = 'refuses'; what = 'application policy constraints'; id = '1.3.6.1.4.1.311.21.12'; hex = '3000'; ok = $false },
        @{ verb = 'refuses'; what = 'cross-certificate distribution points'; id = '1.3.6.1.4.1.311.10.9.1'; hex = '3000'; ok = $false },
        @{ verb = 'allows'; what = 'an unknown extension'; id = '1.3.6.1.4.1.99999.2'; hex = '3000'; ok = $true }
    ) {
        param($id, $hex, $ok)
        Test-WorkerDeviceRequest (New-DeviceCSR 'CN=Alex Example' $null @(New-DeviceExtension $id $hex)) $script:devices | Should -Be $ok
    }
    It 'refuses attributes that ask for something' {
        # The last two are the hash of the temporary SCEP certificate, from newer builds of Windows, and an unknown one.
        foreach ($id in @('1.3.6.1.4.1.311.13.2.3', '1.3.6.1.4.1.311.21.42', '1.3.6.1.4.1.99999.1')) {
            Test-WorkerDeviceRequest (New-DeviceAttributeCSR @($id)) $script:devices | Should -BeTrue
        }
        Test-WorkerDeviceRequest (New-DeviceAttributeCSR @('1.3.6.1.4.1.311.13.2.3', '1.3.6.1.4.1.311.21.42', '1.3.6.1.4.1.99999.1')) $script:devices | Should -BeTrue
        Test-WorkerDeviceRequest (New-DeviceAttributeCSR @('1.3.6.1.4.1.311.21.42', '1.3.6.1.4.1.311.2.1.14')) $script:devices | Should -BeFalse
        foreach ($id in @('1.3.6.1.4.1.311.13.2.1', '1.3.6.1.4.1.311.2.1.14', '1.3.6.1.4.1.311.13.1')) {
            Test-WorkerDeviceRequest (New-DeviceAttributeCSR @($id)) $script:devices | Should -BeFalse
        }
    }
    It '<verb> <what> in the attribute that Windows sends for Intune' -TestCases @(
        @{ verb = 'allows'; what = 'two years'; ok = $true; pairs = @('ValidityPeriod','Years'), @('ValidityPeriodUnits','2') }
        @{ verb = 'allows'; what = '365 days in the other order'; ok = $true; pairs = @('ValidityPeriodUnits','365'), @('ValidityPeriod','Days') }
        @{ verb = 'refuses'; what = 'another name'; ok = $false; pairs = @('ValidityPeriod','Years'), @('SAN','upn=admin@example.test') }
        @{ verb = 'refuses'; what = 'one more name'; ok = $false; pairs = @('ValidityPeriod','Years'), @('ValidityPeriodUnits','2'), @('CertificateTemplate','User') }
        @{ verb = 'refuses'; what = 'a period alone'; ok = $false; pairs = , @('ValidityPeriod','Years') }
        @{ verb = 'refuses'; what = 'the same name twice'; ok = $false; pairs = @('ValidityPeriodUnits','2'), @('ValidityPeriodUnits','3') }
        @{ verb = 'refuses'; what = 'a second line in the period'; ok = $false; pairs = @('ValidityPeriod',"Years`nSAN:upn=admin"), @('ValidityPeriodUnits','2') }
        @{ verb = 'refuses'; what = 'a second line in the units'; ok = $false; pairs = @('ValidityPeriod','Years'), @('ValidityPeriodUnits',"2`n") }
        @{ verb = 'refuses'; what = 'a NUL behind the units'; ok = $false; pairs = @('ValidityPeriod','Years'), @('ValidityPeriodUnits',"2$([char]0)") }
        @{ verb = 'refuses'; what = 'a NUL behind the period'; ok = $false; pairs = @('ValidityPeriod',"Years$([char]0)"), @('ValidityPeriodUnits','2') }
        @{ verb = 'refuses'; what = 'a name in lower case'; ok = $false; pairs = @('validityperiod','Years'), @('ValidityPeriodUnits','2') }
        @{ verb = 'refuses'; what = 'a period in lower case'; ok = $false; pairs = @('ValidityPeriod','years'), @('ValidityPeriodUnits','2') }
        @{ verb = 'refuses'; what = 'a third part'; ok = $false; pairs = @('ValidityPeriod','Years'), @('ValidityPeriodUnits','2','SAN') }
        @{ verb = 'refuses'; what = 'another kind of text'; ok = $false; tag = 12; pairs = @('ValidityPeriod','Years'), @('ValidityPeriodUnits','2') }
    ) {
        param($pairs, $ok, $tag = 30)
        $encoded = foreach ($pair in $pairs) {
            $parts = [byte[]]@()
            foreach ($part in $pair) { $parts += New-Der $tag ([Text.Encoding]::BigEndianUnicode.GetBytes($part)) }
            [Convert]::ToBase64String((New-Der 0x30 $parts))
        }
        Test-WorkerDeviceRequest (New-DeviceAttributeCSR @('1.3.6.1.4.1.311.13.2.1') $encoded) $script:devices | Should -Be $ok
    }
    It 'allows the request of <client>' -TestCases @(
        @{ client = 'certmonger'; id = '1.2.840.113549.1.9.20'; value = 'HgQAcABj' }, # friendly name, BMPString "pc"
        @{ client = 'Cisco IOS'; id = '1.2.840.113549.1.9.8'; value = 'EwkxOTIuMC4yLjc=' } # unstructured address, PrintableString "192.0.2.7"
    ) {
        param($id, $value)
        $san = New-DeviceExtension '2.5.29.17' '30148212682e6c61622e6578616d706c652e74657374'
        $constraints = [Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true)
        $csr = New-DeviceAttributeCSR @($id) $value @($san, $constraints) 'SHA1'
        Test-WorkerDeviceRequest $csr $script:devices | Should -BeTrue
        $authority = [Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true)
        Test-WorkerDeviceRequest (New-DeviceAttributeCSR @($id) $value @($authority)) $script:devices | Should -BeFalse
    }
    It 'allows every key identifier that looks like one, also the wrong one of certmonger: <identifier>' -TestCases @(
        @{ identifier = 'SHA1'; ok = $true }, @{ identifier = 'SHA256'; ok = $true }, @{ identifier = 'cut'; ok = $true }, @{ identifier = 'foreign'; ok = $true }, @{ identifier = 'long'; ok = $false }
    ) {
        param($identifier, $ok)
        Test-WorkerDeviceRequest (New-DeviceAttributeCSR @() -Identifier $identifier) $script:devices | Should -Be $ok
    }
    It 'refuses limits that it cannot read: <json>' -TestCases @(
        @{ json = '{"dns_suffixes":[]}' }, @{ json = '{"dns_suffixes":"example.test"}' }, @{ json = '{"dns_suffixes":["*.example.test"]}' },
        @{ json = '{"dns":["example.test"]}' }, @{ json = '{"ip_ranges":["192.0.2.0/33"]}' }, @{ json = '{"ip_ranges":["1"]}' },
        @{ json = '{"usages":["any"]}' }, @{ json = '{"uri_prefixes":["example.test"]}' }, @{ json = '{"subject":["CN=*"]}' }, @{ json = '{"common_names":[7]}' },
        @{ json = '{"dns_names":["*.*.example.test"]}' }
    ) {
        param($json)
        { Assert-WorkerDeviceLimits (ConvertFrom-WorkerJson ([Text.Encoding]::UTF8.GetBytes($json))) } | Should -Throw
    }
}
Describe 'AD CS requests of SCEP and EST devices' {
    BeforeEach {
        $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = [IO.Directory]::CreateDirectory($dir)
        $context = @{ Directory = $dir; ReadOnly = $false }
        $script:submitted = 0
        $script:client = [pscustomobject]@{}
        Add-Member -InputObject $script:client -MemberType ScriptMethod -Name Submit -Value { $script:submitted++; return 5 }
        Add-Member -InputObject $script:client -MemberType ScriptMethod -Name GetRequestId -Value { return 73 }
        Mock Get-WorkerLoggingPolicy { @{} }
        Mock Get-WorkerLoggingRefusal { '' }
        Mock New-WorkerEnrollmentClient { $script:client }
        function Set-Pair([string] $More) {
            Write-WorkerText (Join-Path $dir 'adcs-operations.json') ('{"enrollment":[{"ca_config":"ca.example.test\\Lab CA","template":"DeviceTLS"' + $More + '}]}')
        }
        # The server sends the entries of the profile that the request needs.
        $script:sent = @{ usages = @('client_auth'); dns_suffixes = @('example.test') }
        function New-Submit([string] $Csr, [switch] $Device, $Limits = $script:sent) {
            $e = @{ ca_config = 'ca.example.test\Lab CA'; template = 'DeviceTLS'; intent = 'job_' + [guid]::NewGuid().ToString('N'); csr = $Csr }
            if ($Device) { $e.devices = $Limits }
            return @{ kind = 'submit_csr'; enrollment = $e }
        }
        $own = New-DeviceCSR 'CN=pc.lab.example.test' { $args[0].AddDnsName('pc.lab.example.test') }
        $foreign = New-DeviceCSR 'CN=pc.example.test' { $args[0].AddDnsName('pc.example.test') }
    }
    It 'needs limits for devices' {
        foreach ($more in @('', ',"allowed_suffixes":["lab.example.test"]')) {
            Set-Pair $more
            $result = Invoke-WorkerEnrollment $context (New-Submit $own -Device) {}
            $result.state | Should -Be 'refused'
            $result.disposition | Should -Be 'adcs_agent_device_limits'
        }
        $script:submitted | Should -Be 0
    }
    It 'submits what the limits allow and nothing else' {
        Set-Pair ',"devices":{"dns_suffixes":["lab.example.test"]}'
        $refused = Invoke-WorkerEnrollment $context (New-Submit $foreign -Device) {}
        $refused.state | Should -Be 'refused'
        $refused.disposition | Should -Be 'adcs_agent_name_policy'
        (Invoke-WorkerEnrollment $context (New-Submit 'AQID' -Device) {}).disposition | Should -Be 'adcs_agent_name_policy'
        $sid = New-DeviceCSR 'CN=pc.lab.example.test' { $args[0].AddDnsName('pc.lab.example.test') } @($script:account)
        (Invoke-WorkerEnrollment $context (New-Submit $sid -Device) {}).disposition | Should -Be 'adcs_agent_name_policy'
        $script:submitted | Should -Be 0
        $op = New-Submit $own -Device
        (Invoke-WorkerEnrollment $context $op {}).state | Should -Be 'pending'
        (Invoke-WorkerEnrollment $context $op {}).state | Should -Be 'unknown'
        $script:submitted | Should -Be 1
    }
    It 'holds other requests to the limits of the pair too' {
        Set-Pair ',"devices":{"dns_suffixes":["lab.example.test"]}'
        (Invoke-WorkerEnrollment $context (New-Submit $foreign) {}).disposition | Should -Be 'adcs_agent_name_policy'
        (Invoke-WorkerEnrollment $context (New-Submit $own) {}).state | Should -Be 'pending'
        Set-Pair ',"allowed_suffixes":["example.test"],"devices":{"dns_suffixes":["lab.example.test"]}'
        (Invoke-WorkerEnrollment $context (New-Submit $foreign) {}).state | Should -Be 'pending'
        (Invoke-WorkerEnrollment $context (New-Submit $foreign -Device) {}).disposition | Should -Be 'adcs_agent_name_policy'
    }
    It 'refuses the SID extension for a server name as well' {
        Set-Pair ',"allowed_suffixes":["lab.example.test"]'
        $sid = New-DeviceCSR 'CN=pc.lab.example.test' { $args[0].AddDnsName('pc.lab.example.test') } @($script:account)
        (Invoke-WorkerEnrollment $context (New-Submit $sid) {}).disposition | Should -Be 'adcs_agent_name_policy'
        $script:submitted | Should -Be 0
    }
    It 'reads a request back without the CSR' {
        Set-Pair ',"devices":{"dns_suffixes":["lab.example.test"]}'
        Add-Member -InputObject $script:client -MemberType ScriptMethod -Name RetrievePending -Value { return 5 }
        $op = New-Submit $own -Device
        $null = Invoke-WorkerEnrollment $context $op {}
        $read = @{ kind = 'retrieve_request'; enrollment = @{ ca_config = $op.enrollment.ca_config; template = 'DeviceTLS'; intent = $op.enrollment.intent; poll = [long]1 } }
        (Invoke-WorkerEnrollment $context $read {}).state | Should -Be 'pending'
        $script:submitted | Should -Be 1
    }
    It 'holds a request to the limits of the server as well' {
        Set-Pair ',"devices":{"dns_suffixes":["example.test"]}'
        $narrow = @{ usages = @('client_auth'); dns_suffixes = @('lab.example.test') }
        (Invoke-WorkerEnrollment $context (New-Submit $foreign -Device -Limits $narrow) {}).disposition | Should -Be 'adcs_agent_name_policy'
        $script:submitted | Should -Be 0
        (Invoke-WorkerEnrollment $context (New-Submit $own -Device -Limits $narrow) {}).state | Should -Be 'pending'
    }
    It 'refuses limits of the server that it does not know' {
        Set-Pair ',"devices":{"dns_suffixes":["lab.example.test"]}'
        foreach ($limits in @(@{ dns_suffixes = @('lab.example.test'); numbers = @('1') }, @{ dns_suffixes = @('*.lab.example.test') }, @{ dns_suffixes = @() })) {
            $result = Invoke-WorkerEnrollment $context (New-Submit $own -Device -Limits $limits) {}
            $result.state | Should -Be 'refused'
            $result.disposition | Should -Be 'adcs_agent_device_limits'
        }
        $script:submitted | Should -Be 0
    }
    It 'needs the consent of an administrator without a local file' {
        (Invoke-WorkerEnrollment $context (New-Submit $own -Device) {}).disposition | Should -Be 'adcs_permission_off'
        $script:submitted | Should -Be 0
        Save-WorkerEnrollmentConsent $dir
        (Invoke-WorkerEnrollment $context (New-Submit $foreign -Device -Limits @{ dns_suffixes = @('lab.example.test') }) {}).disposition | Should -Be 'adcs_agent_name_policy'
        $script:submitted | Should -Be 0
        (Invoke-WorkerEnrollment $context (New-Submit $own -Device) {}).state | Should -Be 'pending'
        $script:submitted | Should -Be 1
    }
    It 'needs the local file for <what>' -TestCases @(
        @{ what = 'a user name'; limits = @{ common_names = @('Alex *'); upn_suffixes = @('example.test') }; names = { $args[0].AddUserPrincipalName('alex@example.test') } },
        @{ what = 'an email address'; limits = @{ common_names = @('Alex *'); email_domains = @('example.test') }; names = { $args[0].AddEmailAddress('alex@example.test') } },
        @{ what = 'an email address in the subject'; subject = 'CN=Alex Example, E=alex@example.test'; limits = @{ common_names = @('Alex *'); subject = @('EMAILADDRESS=*@example.test') }; names = $null },
        @{ what = 'an account identifier'; limits = @{ common_names = @('Alex *'); uri_prefixes = @('TAG:microsoft.com,2022-09-14:sid:') }; names = { $args[0].AddUri([Uri]'tag:microsoft.com,2022-09-14:sid:S-1-5-21-1-2-3-500') } }
    ) {
        param($limits, $names, $subject = 'CN=Alex Example')
        Save-WorkerEnrollmentConsent $dir
        $csr = New-DeviceCSR $subject $names
        (Invoke-WorkerEnrollment $context (New-Submit $csr -Device -Limits $limits) {}).disposition | Should -Be 'adcs_agent_device_limits'
        $script:submitted | Should -Be 0
        Set-Pair ',"devices":{"common_names":["Alex *"],"subject":["EMAILADDRESS=*@example.test"],"upn_suffixes":["example.test"],"email_domains":["example.test"],"uri_prefixes":["tag:microsoft.com,2022-09-14:sid:"]}'
        (Invoke-WorkerEnrollment $context (New-Submit $csr -Device -Limits $limits) {}).state | Should -Be 'pending'
    }
    It 'takes a file that cannot be used for a refusal' {
        Save-WorkerEnrollmentConsent $dir
        Set-Pair ',"devices":{"dns":["lab.example.test"]}'
        (Invoke-WorkerEnrollment $context (New-Submit $own -Device) {}).state | Should -Be 'refused'
        Get-WorkerEnrollmentPermission $dir | Should -Be 'invalid'
        $script:submitted | Should -Be 0
    }
    It 'never takes a second submission or other limits for a device' {
        Set-Pair ',"devices":{"dns_suffixes":["lab.example.test"]}'
        $op = New-Submit $own -Device
        $op.enrollment.allowed_suffixes = @('lab.example.test')
        { Invoke-WorkerEnrollment $context $op {} } | Should -Throw 'protocol_adcs_devices'
        $op = New-Submit $own -Device
        $op.enrollment.poll = [long]2
        $op.enrollment.resubmit = $true
        { Invoke-WorkerEnrollment $context $op {} } | Should -Throw 'protocol_adcs_devices'
        $script:submitted | Should -Be 0
    }
}
