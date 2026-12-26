BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path $PSScriptRoot -Parent
    . "$base/Wire.ps1"
    . "$base/State.ps1"
    . "$base/Windows.ps1"
    . "$base/Agent.ps1"
    Initialize-WorkerTls
    function New-AdcsTestOperation([string] $Kind) {
        $op = @{ kind = $Kind; enrollment = @{ ca_config = 'ca.example.test\Lab CA'; template = 'ServerTLS'; intent = 'job_test' } }
        if ($Kind -ceq 'submit_csr') { $op.enrollment.csr = 'AQID' }
        else { $op.enrollment.poll = [long]1 }
        return $op
    }
    function New-AdcsTestCSR([string] $CommonName, [string[]] $Names, [switch] $WithEmail) {
        $key = [Security.Cryptography.RSACng]::new(2048)
        try {
            $csr = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
                ('CN=' + $CommonName), $key, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $san = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
            foreach ($name in $Names) { $san.AddDnsName($name) }
            if ($WithEmail) { $san.AddEmailAddress('tls@example.test') }
            $csr.CertificateExtensions.Add($san.Build())
            return [Convert]::ToBase64String($csr.CreateSigningRequest())
        } finally { $key.Dispose() }
    }
}
Describe 'AD CS enrollment' {
    BeforeEach {
        $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = [IO.Directory]::CreateDirectory($dir)
        $context = @{ Directory = $dir; ReadOnly = $false }
        $script:calls = [Collections.Generic.List[string]]::new()
        $script:client = [pscustomobject]@{}
        Add-Member -InputObject $script:client -MemberType ScriptMethod -Name Submit -Value {
            param($flags, $csr, $attributes, $authority)
            $script:calls.Add("$flags/$csr/$attributes/$authority")
            return 5
        }
        Add-Member -InputObject $script:client -MemberType ScriptMethod -Name GetRequestId -Value { return 73 }
        Add-Member -InputObject $script:client -MemberType ScriptMethod -Name RetrievePending -Value {
            param($id, $authority)
            $script:calls.Add("retrieve/$id/$authority")
            return 2
        }
        Add-Member -InputObject $script:client -MemberType ScriptMethod -Name GetDispositionMessage -Value { return "Template denied`r`nby policy" }
        Mock Get-WorkerLoggingPolicy { @{} }
        Mock Get-WorkerLoggingRefusal { '' }
        Mock New-WorkerEnrollmentClient { $script:client }
    }
    It 'refuses a CA and template pair without opening COM' {
        $result = Invoke-WorkerEnrollment $context (New-AdcsTestOperation 'submit_csr') {}
        $result.state | Should -Be 'refused'
        $result.disposition | Should -Be 'adcs_pair_not_allowed'
        Should -Invoke New-WorkerEnrollmentClient -Times 0
    }
    It 'refuses <changed> even when a valid allowlist exists' -TestCases @(
        @{ changed = 'ca_config'; value = 'other.example.test\Lab CA' },
        @{ changed = 'template'; value = 'OtherTLS' }
    ) {
        param($changed, $value)
        Write-WorkerText (Join-Path $dir 'adcs-operations.json') '{"enrollment":[{"ca_config":"ca.example.test\\Lab CA","template":"ServerTLS"}]}'
        $op = New-AdcsTestOperation 'submit_csr'
        $op.enrollment[$changed] = $value
        $result = Invoke-WorkerEnrollment $context $op {}
        $result.state | Should -Be 'refused'
        $result.disposition | Should -Be 'adcs_pair_not_allowed'
        Should -Invoke New-WorkerEnrollmentClient -Times 0
    }
    It 'checks all SANs and the subject with the local Windows CSR decoder' {
        Write-WorkerText (Join-Path $dir 'adcs-operations.json') '{"enrollment":[{"ca_config":"ca.example.test\\Lab CA","template":"ServerTLS","allowed_suffixes":["svc.example.test"]}]}'
        $op = New-AdcsTestOperation 'submit_csr'
        $op.enrollment.csr = New-AdcsTestCSR 'api.svc.example.test' @('api.svc.example.test', 'other.evil.test')
        (Invoke-WorkerEnrollment $context $op {}).disposition | Should -Be 'adcs_agent_name_policy'
        $op.enrollment.csr = New-AdcsTestCSR 'api.svc.example.test' @('api.svc.example.test', 'notsvc.example.test')
        (Invoke-WorkerEnrollment $context $op {}).disposition | Should -Be 'adcs_agent_name_policy'
        $op.enrollment.csr = New-AdcsTestCSR 'foreign.example.test' @('api.svc.example.test')
        (Invoke-WorkerEnrollment $context $op {}).disposition | Should -Be 'adcs_agent_name_policy'
        $op.enrollment.csr = New-AdcsTestCSR 'api.svc.example.test' @('api.svc.example.test') -WithEmail
        (Invoke-WorkerEnrollment $context $op {}).disposition | Should -Be 'adcs_agent_name_policy'
        $op.enrollment.csr = New-AdcsTestCSR 'api.svc.example.test' @('api.svc.example.test', 'b.svc.example.test')
        (Invoke-WorkerEnrollment $context $op {}).state | Should -Be 'pending'
        Should -Invoke New-WorkerEnrollmentClient -Times 1 -Exactly
    }
    It 'checks the lease before writing the receipt or calling Submit' {
        Write-WorkerText (Join-Path $dir 'adcs-operations.json') '{"enrollment":[{"ca_config":"ca.example.test\\Lab CA","template":"ServerTLS"}]}'
        $op = New-AdcsTestOperation 'submit_csr'
        $result = Invoke-WorkerEnrollment $context $op { throw 'lease_expired' }
        $result.state | Should -Be 'not_submitted'
        $result.disposition | Should -Be 'adcs_lease_not_used'
        (Test-Path -LiteralPath (Join-Path $dir 'adcs-job_test.json')) | Should -BeFalse
        $script:calls.Count | Should -Be 0
        (Invoke-WorkerEnrollment $context $op {}).state | Should -Be 'pending'
    }
    It 'refuses a wildcard when the pair has a suffix allowlist' {
        Write-WorkerText (Join-Path $dir 'adcs-operations.json') '{"enrollment":[{"ca_config":"ca.example.test\\Lab CA","template":"ServerTLS","allowed_suffixes":["svc.example.test"]}]}'
        $op = New-AdcsTestOperation 'submit_csr'
        $op.enrollment.csr = New-AdcsTestCSR '*.node.svc.example.test' @('*.node.svc.example.test')
        $refusal = Invoke-WorkerEnrollment $context $op {}
        $refusal.state | Should -Be 'refused'
        $refusal.disposition | Should -Be 'adcs_agent_name_policy'
        Should -Invoke New-WorkerEnrollmentClient -Times 0
    }
    It 'uses the HRESULT to distinguish a call that never executed from a lost reply' {
        Write-WorkerText (Join-Path $dir 'adcs-operations.json') '{"enrollment":[{"ca_config":"ca.example.test\\Lab CA","template":"ServerTLS"}]}'
        Add-Member -InputObject $script:client -MemberType ScriptMethod -Name GetRequestId -Force -Value { return 0 }
        Add-Member -InputObject $script:client -MemberType ScriptMethod -Name Submit -Force -Value {
            throw [Runtime.InteropServices.COMException]::new('Do not report diagnostic text', 0x800706bf)
        }
        $op = New-AdcsTestOperation 'submit_csr'
        $result = Invoke-WorkerEnrollment $context $op {}
        $result.state | Should -Be 'not_submitted'
        $result.disposition | Should -Be 'adcs_rpc_not_dispatched'
        Add-Member -InputObject $script:client -MemberType ScriptMethod -Name Submit -Force -Value {
            throw [Runtime.InteropServices.COMException]::new('Do not report diagnostic text', 0x800706be)
        }
        $result = Invoke-WorkerEnrollment $context $op {}
        $result.state | Should -Be 'unknown'
        $result.disposition | Should -Be 'adcs_submit_reply_missing'
        (Test-Path -LiteralPath (Join-Path $dir 'adcs-job_test.json')) | Should -BeTrue
    }
    It 'uses a new authorized poll once after an ambiguous submit' {
        Write-WorkerText (Join-Path $dir 'adcs-operations.json') '{"enrollment":[{"ca_config":"ca.example.test\\Lab CA","template":"ServerTLS"}]}'
        Add-Member -InputObject $script:client -MemberType ScriptMethod -Name GetRequestId -Force -Value { return 0 }
        Add-Member -InputObject $script:client -MemberType ScriptMethod -Name Submit -Force -Value {
            $script:calls.Add('submit')
            throw 'no reply'
        }
        $op = New-AdcsTestOperation 'submit_csr'
        (Invoke-WorkerEnrollment $context $op {}).state | Should -Be 'unknown'
        $op.enrollment.poll = [long]2
        (Invoke-WorkerEnrollment $context $op {}).state | Should -Be 'unknown'
        $script:calls.Count | Should -Be 1
        $op.enrollment.resubmit = $true
        (Invoke-WorkerEnrollment $context $op {}).state | Should -Be 'unknown'
        (Invoke-WorkerEnrollment $context $op {}).state | Should -Be 'unknown'
        $script:calls.Count | Should -Be 2
    }
    It 'reads back the saved request ID even when resubmission is authorized' {
        Write-WorkerText (Join-Path $dir 'adcs-operations.json') '{"enrollment":[{"ca_config":"ca.example.test\\Lab CA","template":"ServerTLS"}]}'
        $op = New-AdcsTestOperation 'submit_csr'
        (Invoke-WorkerEnrollment $context $op {}).request_id | Should -Be 73
        $op.enrollment.poll = [long]2
        $op.enrollment.resubmit = $true
        $result = Invoke-WorkerEnrollment $context $op {}
        $result.state | Should -Be 'denied'
        $result.request_id | Should -Be 73
        $script:calls | Should -Be @('257/AQID/CertificateTemplate:ServerTLS/ca.example.test\Lab CA', 'retrieve/73/ca.example.test\Lab CA')
    }
    It 'parks disposition <value> with <reason>' -TestCases @(
        @{ value = 1; reason = 'adcs_ca_error' },
        @{ value = 4; reason = 'adcs_issued_out_of_band' },
        @{ value = 6; reason = 'adcs_request_revoked' }
    ) {
        param($value, $reason)
        Write-WorkerText (Join-Path $dir 'adcs-operations.json') '{"enrollment":[{"ca_config":"ca.example.test\\Lab CA","template":"ServerTLS"}]}'
        $script:disposition = $value
        Add-Member -InputObject $script:client -MemberType ScriptMethod -Name Submit -Force -Value { return $script:disposition }
        $result = Invoke-WorkerEnrollment $context (New-AdcsTestOperation 'submit_csr') {}
        $result.state | Should -Be 'parked'
        $result.disposition | Should -Be $reason
        $result.request_id | Should -Be 73
    }
    It 'retains a pending receipt and cleans up an acknowledged terminal receipt' {
        Write-WorkerText (Join-Path $dir 'adcs-operations.json') '{"enrollment":[{"ca_config":"ca.example.test\\Lab CA","template":"ServerTLS"}]}'
        $op = New-AdcsTestOperation 'submit_csr'
        $path = Join-Path $dir 'adcs-job_test.json'
        $pending = Invoke-WorkerEnrollment $context $op {}
        Remove-WorkerEnrollmentReceipt $context @{ operation = $op } @{ status = 'ok'; result = $pending }
        (Test-Path -LiteralPath $path) | Should -BeTrue
        $read = New-AdcsTestOperation 'retrieve_request'
        $denied = Invoke-WorkerEnrollment $context $read {}
        (Test-Path -LiteralPath $path) | Should -BeTrue
        Remove-WorkerEnrollmentReceipt $context @{ operation = $read } @{ status = 'ok'; result = $denied }
        (Test-Path -LiteralPath $path) | Should -BeFalse
    }
    It 'cleans up an acknowledged <state> outcome' -TestCases @(
        @{ state = 'parked' }, @{ state = 'refused' }
    ) {
        param($state)
        Write-WorkerText (Join-Path $dir 'adcs-operations.json') '{"enrollment":[{"ca_config":"ca.example.test\\Lab CA","template":"ServerTLS"}]}'
        $submit = New-AdcsTestOperation 'submit_csr'
        (Invoke-WorkerEnrollment $context $submit {}).request_id | Should -Be 73
        $path = Join-Path $dir 'adcs-job_test.json'
        $read = New-AdcsTestOperation 'retrieve_request'
        if ($state -ceq 'parked') {
            Add-Member -InputObject $script:client -MemberType ScriptMethod -Name RetrievePending -Force -Value { return 4 }
        } else {
            # Refusal during an unresolved read-back still reports the saved ID.
            $context.ReadOnly = $true
        }
        $result = Invoke-WorkerEnrollment $context $read {}
        $result.state | Should -BeExactly $state
        $result.request_id | Should -Be 73
        Remove-WorkerEnrollmentReceipt $context @{ operation = $read } @{ status = 'unknown'; result = $result }
        (Test-Path -LiteralPath $path) | Should -BeTrue
        Remove-WorkerEnrollmentReceipt $context @{ operation = $read } @{ status = 'ok'; result = $result }
        (Test-Path -LiteralPath $path) | Should -BeFalse
    }
    It 'records a pending ID and reads it back after a lost report' {
        Write-WorkerText (Join-Path $dir 'adcs-operations.json') '{"enrollment":[{"ca_config":"ca.example.test\\Lab CA","template":"ServerTLS"}]}'
        $submit = New-AdcsTestOperation 'submit_csr'
        (Invoke-WorkerEnrollment $context $submit {}).request_id | Should -Be 73
        (Invoke-WorkerEnrollment $context $submit {}).state | Should -Be 'unknown'
        $denied = Invoke-WorkerEnrollment $context (New-AdcsTestOperation 'retrieve_request') {}
        $denied.state | Should -Be 'denied'
        $denied.disposition | Should -Be 'Template denied by policy'
        $script:calls | Should -Be @('257/AQID/CertificateTemplate:ServerTLS/ca.example.test\Lab CA', 'retrieve/73/ca.example.test\Lab CA')
    }
    It 'parks an unreadable outcome without making a second submission' {
        Write-WorkerText (Join-Path $dir 'adcs-operations.json') '{"enrollment":[{"ca_config":"ca.example.test\\Lab CA","template":"ServerTLS"}]}'
        Add-Member -InputObject $script:client -MemberType ScriptMethod -Name Submit -Force -Value { throw 'RPC interrupted' }
        Add-Member -InputObject $script:client -MemberType ScriptMethod -Name GetRequestId -Force -Value { throw 'No request id' }
        (Invoke-WorkerEnrollment $context (New-AdcsTestOperation 'submit_csr') {}).state | Should -Be 'unknown'
        (Invoke-WorkerEnrollment $context (New-AdcsTestOperation 'retrieve_request') {}).state | Should -Be 'unknown'
        Should -Invoke New-WorkerEnrollmentClient -Times 1
    }
    It 'needs the local consent when there is no file, whatever the server sends' {
        $op = New-AdcsTestOperation 'submit_csr'
        $op.enrollment.csr = New-AdcsTestCSR 'api.svc.example.test' @('api.svc.example.test')
        $op.enrollment.allowed_suffixes = @('svc.example.test')
        $refused = Invoke-WorkerEnrollment $context $op {}
        $refused.state | Should -BeExactly 'refused'
        $refused.disposition | Should -BeExactly 'adcs_permission_off'
        foreach ($bad in @('', '{}', '{"version":"1.1.41","kinds":["ldaps"]}', '{"version":"1.1.41","kinds":"adcs"}', '{"version":"x","kinds":["adcs"]}')) {
            Write-WorkerText (Join-Path $dir 'enrollment-consent.json') $bad
            (Invoke-WorkerEnrollment $context $op {}).disposition | Should -BeExactly 'adcs_permission_off'
        }
        # The consent to deliver certificates to Windows roles is another one.
        [IO.File]::Delete((Join-Path $dir 'enrollment-consent.json'))
        Save-WorkerRoleConsent $dir
        (Invoke-WorkerEnrollment $context $op {}).disposition | Should -BeExactly 'adcs_permission_off'
        Should -Invoke New-WorkerEnrollmentClient -Times 0
        @(Get-ChildItem -LiteralPath $dir -Filter 'adcs-*').Count | Should -Be 0
        Save-WorkerEnrollmentConsent $dir
        (Invoke-WorkerEnrollment $context $op {}).state | Should -BeExactly 'pending'
        $script:calls.Count | Should -Be 1
    }
    It 'refuses a request without names from an older server when only the consent exists' {
        Save-WorkerEnrollmentConsent $dir
        $result = Invoke-WorkerEnrollment $context (New-AdcsTestOperation 'submit_csr') {}
        $result.state | Should -BeExactly 'refused'
        $result.disposition | Should -BeExactly 'adcs_pair_not_allowed' -Because 'an older server knows no other word'
        Should -Invoke New-WorkerEnrollmentClient -Times 0
    }
    It 'checks <case> against the names of the server' -TestCases @(
        @{ case = 'a listed name'; names = @('api.svc.example.test'); allow = @{ allowed_names = @('api.svc.example.test') }; state = 'pending' }
        @{ case = 'a listed wildcard'; names = @('*.svc.example.test'); allow = @{ allowed_names = @('*.svc.example.test') }; state = 'pending' }
        @{ case = 'a wildcard under a suffix'; names = @('*.svc.example.test'); allow = @{ allowed_suffixes = @('example.test') }; state = 'refused' }
        @{ case = 'the suffix itself'; names = @('svc.example.test'); allow = @{ allowed_suffixes = @('svc.example.test') }; state = 'refused' }
        @{ case = 'one foreign name'; names = @('api.svc.example.test', 'evil.test'); allow = @{ allowed_names = @('api.svc.example.test'); allowed_suffixes = @('svc.example.test') }; state = 'refused' }
        @{ case = 'a name of more than 64 characters'; names = @(('a' * 60) + '.svc.example.test'); allow = @{ allowed_suffixes = @('svc.example.test') }; state = 'pending' }
    ) {
        param($names, $allow, $state)
        Save-WorkerEnrollmentConsent $dir
        $op = New-AdcsTestOperation 'submit_csr'
        $op.enrollment.csr = New-AdcsTestCSR $names[0] $names
        foreach ($key in $allow.Keys) { $op.enrollment[$key] = $allow[$key] }
        $result = Invoke-WorkerEnrollment $context $op {}
        $result.state | Should -BeExactly $state
        if ($state -ceq 'refused') { $result.disposition | Should -BeExactly 'adcs_agent_name_policy' }
    }
    It 'keeps the file as a limit on top of the consent and the names' {
        Save-WorkerEnrollmentConsent $dir
        $op = New-AdcsTestOperation 'submit_csr'
        $op.enrollment.csr = New-AdcsTestCSR 'api.svc.example.test' @('api.svc.example.test')
        $op.enrollment.allowed_suffixes = @('svc.example.test')
        $path = Join-Path $dir 'adcs-operations.json'
        foreach ($text in @('{"enrollment":[]}', '{"enrollment":[{"ca_config":"ca.example.test\\Lab CA","template":"OtherTLS"}]}', '{"enrollment":', '', '{"enrollment":[],"more":1}')) {
            Write-WorkerText $path $text
            (Invoke-WorkerEnrollment $context $op {}).disposition | Should -BeExactly 'adcs_pair_not_allowed' -Because $text
        }
        Write-WorkerText $path '{"enrollment":[{"ca_config":"ca.example.test\\Lab CA","template":"ServerTLS","allowed_suffixes":["other.example.test"]}]}'
        (Invoke-WorkerEnrollment $context $op {}).disposition | Should -BeExactly 'adcs_agent_name_policy'
        Should -Invoke New-WorkerEnrollmentClient -Times 0
        # With the pair in the file the names of the server still count, and the consent is not needed.
        Remove-WorkerEnrollmentConsent $dir
        Write-WorkerText $path '{"enrollment":[{"ca_config":"ca.example.test\\Lab CA","template":"ServerTLS"}]}'
        $op.enrollment.allowed_suffixes = @('other.example.test')
        (Invoke-WorkerEnrollment $context $op {}).disposition | Should -BeExactly 'adcs_agent_name_policy'
        $op.enrollment.allowed_suffixes = @('svc.example.test')
        (Invoke-WorkerEnrollment $context $op {}).state | Should -BeExactly 'pending'
    }
    It 'never takes a file it cannot look at for no file' {
        Save-WorkerEnrollmentConsent $dir
        Mock Test-WorkerNotThere { $false }
        Get-WorkerEnrollmentPermission $dir | Should -BeExactly 'invalid'
        $op = New-AdcsTestOperation 'submit_csr'
        $op.enrollment.allowed_suffixes = @('svc.example.test')
        (Invoke-WorkerEnrollment $context $op {}).state | Should -BeExactly 'refused'
        Should -Invoke New-WorkerEnrollmentClient -Times 0
    }
    It 'reads a request back with the consent and not after it was withdrawn' {
        Save-WorkerEnrollmentConsent $dir
        $op = New-AdcsTestOperation 'submit_csr'
        $op.enrollment.csr = New-AdcsTestCSR 'api.svc.example.test' @('api.svc.example.test')
        $op.enrollment.allowed_names = @('api.svc.example.test')
        (Invoke-WorkerEnrollment $context $op {}).state | Should -BeExactly 'pending'
        (Invoke-WorkerEnrollment $context (New-AdcsTestOperation 'retrieve_request') {}).state | Should -BeExactly 'denied'
        Remove-WorkerEnrollmentConsent $dir
        $result = Invoke-WorkerEnrollment $context (New-AdcsTestOperation 'retrieve_request') {}
        $result.state | Should -BeExactly 'refused'
        $result.disposition | Should -BeExactly 'adcs_permission_off'
        $result.request_id | Should -Be 73 -Because 'the server keeps the number of the open request'
        # A repeated submission still finds the receipt first and is not sent again.
        (Invoke-WorkerEnrollment $context $op {}).state | Should -BeExactly 'unknown'
        @($script:calls | Where-Object { $_ -like '257/*' }).Count | Should -Be 1
    }
    It 'reports the permission of this computer' {
        Get-WorkerEnrollmentPermission $dir | Should -BeExactly 'off'
        Save-WorkerEnrollmentConsent $dir
        Get-WorkerEnrollmentPermission $dir | Should -BeExactly 'on'
        Write-WorkerText (Join-Path $dir 'adcs-operations.json') '{"enrollment":[]}'
        Get-WorkerEnrollmentPermission $dir | Should -BeExactly 'file'
        Write-WorkerText (Join-Path $dir 'adcs-operations.json') 'no'
        Get-WorkerEnrollmentPermission $dir | Should -BeExactly 'invalid'
    }
    It 'refuses <case> in an operation' -TestCases @(
        @{ case = 'an empty list'; change = { param($e) $e.allowed_names = @() } }
        @{ case = 'more than 256 names'; change = { param($e) $e.allowed_names = @(1..257 | ForEach-Object { "n$_.example.test" }) } }
        @{ case = 'a name that is no DNS name'; change = { param($e) $e.allowed_names = @('a b') } }
        @{ case = 'a wildcard as a suffix'; change = { param($e) $e.allowed_suffixes = @('*.example.test') } }
        @{ case = 'a receipt named like the local file'; change = { param($e) $e.intent = 'operations' } }
    ) {
        param($change)
        $op = New-AdcsTestOperation 'submit_csr'
        & $change $op.enrollment
        { Invoke-WorkerEnrollment $context $op {} } | Should -Throw 'protocol_*'
        Should -Invoke New-WorkerEnrollmentClient -Times 0
    }
    It 'withholds a certificate with the key identifier of another key: <identifier>' -TestCases @(
        @{ identifier = 'own'; state = 'issued' }, @{ identifier = 'none'; state = 'issued' }, @{ identifier = 'foreign'; state = 'parked' }, @{ identifier = 'broken'; state = 'parked' }
    ) {
        param($identifier, $state)
        Write-WorkerText (Join-Path $dir 'adcs-operations.json') '{"enrollment":[{"ca_config":"ca.example.test\\Lab CA","template":"ServerTLS"}]}'
        $key = [Security.Cryptography.RSACng]::new(2048)
        $leaf = $null
        try {
            $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
                'CN=Test leaf', $key, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $extension = switch ($identifier) {
                'own' { [Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]::new($request.PublicKey, $false) }
                'foreign' { [Security.Cryptography.X509Certificates.X509Extension]::new('2.5.29.14', [byte[]](@(4, 20) + (1..20)), $false) }
                'broken' { [Security.Cryptography.X509Certificates.X509Extension]::new('2.5.29.14', [byte[]](1, 2, 3), $false) }
            }
            if ($null -ne $extension) { $request.CertificateExtensions.Add($extension) }
            $utc = [datetimeoffset]'2026-05-20T01:00:00Z'
            $leaf = $request.CreateSelfSigned($utc.AddDays(-1), $utc.AddDays(1))
            $collection = [Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
            [void]$collection.Add($leaf)
            $script:leafBytes = [Convert]::ToBase64String($leaf.RawData)
            $script:chainBytes = [Convert]::ToBase64String($collection.Export('Pkcs7'))
            Add-Member -InputObject $script:client -MemberType ScriptMethod -Name Submit -Force -Value { return 3 }
            Add-Member -InputObject $script:client -MemberType ScriptMethod -Name GetCertificate -Value {
                param($flags)
                if ($flags -eq 1) { $script:leafBytes } else { $script:chainBytes }
            }
            $result = Invoke-WorkerEnrollment $context (New-AdcsTestOperation 'submit_csr') {}
            $result.state | Should -Be $state
            $result.request_id | Should -Be 73
            $result.Contains('leaf') | Should -Be ($state -eq 'issued')
            if ($state -eq 'parked') { $result.disposition | Should -Be 'adcs_invalid_certificate' }
        } finally {
            if ($null -ne $leaf) { $leaf.Dispose() }
            $key.Dispose()
        }
    }
    It 'returns the leaf separately from the public certificate chain' {
        Write-WorkerText (Join-Path $dir 'adcs-operations.json') '{"enrollment":[{"ca_config":"ca.example.test\\Lab CA","template":"ServerTLS"}]}'
        $key = [Security.Cryptography.RSACng]::new(2048)
        $parent = $null; $leaf = $null
        $utc = [datetimeoffset]'2026-05-20T01:00:00Z'
        try {
            $parentRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
                'CN=Test root', $key, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $leafRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
                'CN=Test leaf', $key, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $parent = $parentRequest.CreateSelfSigned($utc.AddDays(-1), $utc.AddDays(1))
            $leaf = $leafRequest.CreateSelfSigned($utc.AddDays(-1), $utc.AddDays(1))
            $collection = [Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
            [void]$collection.Add($parent)
            [void]$collection.Add($leaf)
            $script:leafBytes = [Convert]::ToBase64String($leaf.RawData)
            $script:chainBytes = [Convert]::ToBase64String($collection.Export('Pkcs7'))
            Add-Member -InputObject $script:client -MemberType ScriptMethod -Name Submit -Force -Value { return 3 }
            Add-Member -InputObject $script:client -MemberType ScriptMethod -Name GetCertificate -Value {
                param($flags)
                switch ($flags) { 1 { return $script:leafBytes }; 257 { return $script:chainBytes }; default { throw 'Unexpected flags' } }
            }
            $issued = Invoke-WorkerEnrollment $context (New-AdcsTestOperation 'submit_csr') {}
            $issued.state | Should -Be 'issued'
            $issued.request_id | Should -Be 73
            $issued.leaf | Should -Be $script:leafBytes
            $issued.chain.Count | Should -Be 1
            $issued.chain[0] | Should -Be ([Convert]::ToBase64String($parent.RawData))
        } finally {
            if ($null -ne $leaf) { $leaf.Dispose() }
            if ($null -ne $parent) { $parent.Dispose() }
            $key.Dispose()
        }
    }
}
