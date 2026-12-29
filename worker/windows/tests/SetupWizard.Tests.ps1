# No real enrolment, task, registry, service, network or visible window.
BeforeAll { Set-StrictMode -Version 3 }
Describe 'Windows setup wizard' {
    BeforeAll {
        $worker = [IO.Path]::GetFullPath("$PSScriptRoot/..")
        $setup = Join-Path $worker 'setup'
        . "$worker/Wire.ps1"
        . "$worker/Clock.ps1"
        $tokens = $null; $errors = $null
        $steps = [Management.Automation.Language.Parser]::ParseFile("$setup/Steps.ps1", [ref]$tokens, [ref]$errors)
        if ($errors) { throw 'Malformed wizard steps' }
        foreach ($fn in $steps.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst]}, $false)) {
            . ([scriptblock]::Create($fn.Extent.Text))
        }
        $gui = [IO.File]::ReadAllText("$setup/Wizard.ps1")
        [void][Management.Automation.Language.Parser]::ParseInput($gui, [ref]$tokens, [ref]$errors)
        if ($errors) { throw 'Malformed wizard' }
    }

    It 'reads the server from the name of the setup, with what browsers and Explorer add' {
        $root = '0123456789abcdef'
        # The same names as in TestSetupNamesItsServer (internal/httpapi).
        foreach ($case in @(@('agents.example.test', 'https://agents.example.test:9443/'), @('192.0.2.10', 'https://192.0.2.10:9443/'), @('fd00--1.ipv6-literal.net', 'https://[fd00::1]:9443/'))) {
            foreach ($added in @('', ' (1)', '(2)', ' - Copy', ' - Copy (3)', ' (1) - Copy', (' - c' + [char]0x00F3 + 'pia de'))) {
                $named = Read-SetupName "C:\Users\a b\VERNIMP-Setup_$($case[0])_9443_$root$added.exe"
                $named.ServerUrl | Should -BeExactly ([Uri]$case[1]).AbsoluteUri -Because $added
                $named.Fingerprint | Should -BeExactly $root
            }
        }
        (Read-SetupName "vernimp-setup_agents.example.test_443_$($root.ToUpperInvariant()).EXE").ServerUrl | Should -BeExactly 'https://agents.example.test/'
        foreach ($other in @('VERNIMP-Setup.exe', 'VERNIMP-Setup-Manual.exe', 'setup.exe', 'VERNIMP-Setup (1).exe', "VERNIMP-Setup_agents.example.test_$root.exe", "VERNIMP-Setup_agents.example.test_0_$root.exe",
            "VERNIMP-Setup_agents.example.test_99999_$root.exe", 'VERNIMP-Setup_agents.example.test_9443_0123456789abcde.exe', "VERNIMP-Setup_agents.example.test_9443_${root}0.exe",
            "VERNIMP-Setup_agents.example.test_9443_$root.exe.exe", "VERNIMP-Setup_agents.example.test_9443_$root - 1.exe", "xVERNIMP-Setup_agents.example.test_9443_$root.exe",
            "VERNIMP-Setup_user@agents.example.test_9443_$root.exe", "VERNIMP-Setup_a_b.example.test_9443_$root.exe", "VERNIMP-Setup__9443_$root.exe", "VERNIMP-Setup_fd00--g.ipv6-literal.net_9443_$root.exe", '')) {
            Read-SetupName $other | Should -BeNullOrEmpty -Because $other
        }
    }

    It 'takes the two values that a person typed, and says what is wrong with them' {
        $fields = @{ Address = ' https://worker.example.test:8444'; Fingerprint = 'AA:' * 31 + 'AA' }
        foreach ($case in @(@($fields.Address, $fields.Fingerprint), @('Worker.example.test:8444', ('a' * 64)), @('https://worker.example.test:8444/', (('AA ' * 32) + ' ')), @('worker.example.test:8444', ('aa-' * 31 + 'AA')))) {
            $result = Read-SetupInput @{ Address = $case[0]; Fingerprint = $case[1] }
            $result.ServerUrl | Should -BeExactly 'https://worker.example.test:8444/'
            $result.Fingerprint | Should -BeExactly ('a' * 64)
            $result.Typed | Should -BeTrue
        }
        foreach ($bad in @('http://worker.example.test', 'https://worker.example.test/?a', 'https://user@worker.example.test', '')) {
            { Read-SetupInput @{ Address = $bad; Fingerprint = $fields.Fingerprint } } | Should -Throw 'Enter the address that VERNIMP shows for this setup*'
        }
        foreach ($bad in @(('0' * 63), ('0' * 63 + 'g'), ('0' * 16), '')) {
            { Read-SetupInput @{ Address = $fields.Address; Fingerprint = $bad } } | Should -Throw 'Enter the SHA-256 of the root certificate*64 digits*'
        }
    }

    It 'loads the settings of a new computer, and lets only typed values be corrected' {
        function Get-SetupSettings([string] $ServerUrl, [string] $Root, [string] $Folder) { if ($script:answer) { throw $script:answer }; return @{ ServerUrl = $ServerUrl; Fingerprint = $Root + ('0' * (64 - $Root.Length)) } }
        $named = @{ ServerUrl = 'https://worker.example.test:8444/'; Fingerprint = 'a' * 16 }
        $typed = @{ ServerUrl = $named.ServerUrl; Fingerprint = 'a' * 64; Typed = $true }
        $script:answer = ''
        foreach ($server in @($named, $typed)) {
            $result = Get-SetupConnect $server 'worker.example.test'
            $result.Step | Should -BeExactly 'Connect'
            $result.Name | Should -BeExactly 'worker.example.test'
            # From here on the setup knows the whole root.
            $result.Server.Fingerprint.Length | Should -Be 64
        }
        foreach ($case in @(@('setup_unreachable', "*can't reach the VERNIMP server at https://worker.example.test:8444/*Nothing was changed*"), @('setup_unknown', '*answers, but not with the root certificate*Nothing was changed*'))) {
            $script:answer = $case[0]
            $result = Get-SetupConnect $named 'worker.example.test'
            $result.Step | Should -BeExactly 'Unreachable'
            $result.Message | Should -BeLike $case[1]
            $result = Get-SetupConnect $typed 'worker.example.test'
            $result.Step | Should -BeExactly 'Ask'
            $result.Message | Should -BeLike $case[1]
        }
    }

    It 'says when Windows blocks the agent, and nothing else is taken for that' {
        $folder = Join-Path $TestDrive 'blocked'; [void](New-Item -ItemType Directory $folder)
        $install = @($steps.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -cin 'Invoke-SetupAgent', 'Install-SetupService'}, $false) | ForEach-Object { $_.Extent.Text }) -join [Environment]::NewLine
        [IO.File]::WriteAllText("$folder/run.ps1", $install + [Environment]::NewLine + 'Install-SetupService')
        $exe = "$folder/vernimp-agent.exe"
        foreach ($case in @(@(0, ''), @(5, 'service_blocked'), @(1, 'service_setup_failed'))) {
            [IO.File]::Delete($exe)
            & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "Add-Type -TypeDefinition 'class P { static int Main() { return $($case[0]); } }' -OutputAssembly '$exe' -OutputType ConsoleApplication"
            if ($case[1]) { { & "$folder/run.ps1" } | Should -Throw $case[1] } else { & "$folder/run.ps1" }
        }
        # Windows answers the same way when a rule of Defender refuses the start.
        $acl = Get-Acl -LiteralPath $exe
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.WindowsIdentity]::GetCurrent().User, 'ExecuteFile', 'Deny'))
        Set-Acl -LiteralPath $exe -AclObject $acl
        { & "$folder/run.ps1" } | Should -Throw 'service_blocked'
        [IO.File]::Delete($exe)
        $other = try { & "$folder/run.ps1"; 'started' } catch { $_.Exception.Message }
        $other | Should -Not -BeIn @('started', 'service_blocked')
    }

    It 'accepts only an exact, bounded package file and confirms its root through Read-WorkerRoot' {
        $key = [Security.Cryptography.RSA]::Create(2048)
        $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=VERNIMP test root', $key,
            [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $now = [DateTimeOffset]::new(2026, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
        $cert = $request.CreateSelfSigned($now, $now.AddYears(1))
        $pem = "-----BEGIN CERTIFICATE-----`n" + [Convert]::ToBase64String($cert.RawData, 'InsertLineBreaks').Replace("`r`n", "`n") + "`n-----END CERTIFICATE-----`n"
        $sha = Get-WorkerSha256 $cert.RawData
        $cert.Dispose(); $key.Dispose()
        $good = [ordered]@{ version = 1; serverUrl = 'https://worker.example.test:8444'; rootPem = $pem; rootSha256 = $sha }
        $script:case = 0
        function Test-Package($Content, [string] $Name = 'vernimp-setup.json') {
            $script:case++
            $source = Join-Path $TestDrive "in$script:case"; $folder = Join-Path $TestDrive "out$script:case"
            [void](New-Item -ItemType Directory $source, $folder)
            $path = Join-Path $source $Name
            $bytes = if ($Content -is [byte[]]) { $Content } else { [Text.UTF8Encoding]::new($false).GetBytes([string]$Content) }
            [IO.File]::WriteAllBytes($path, $bytes)
            return @{ Path = $path; Folder = $folder; Bytes = $bytes }
        }
        function Get-Json($Values) { return ($Values | ConvertTo-Json -Compress) }

        $run = Test-Package (Get-Json $good)
        $result = Read-SetupConfiguration $run.Path $run.Folder
        $result.ServerUrl | Should -BeExactly 'https://worker.example.test:8444/'
        $result.Fingerprint | Should -BeExactly $sha
        [IO.File]::ReadAllText((Join-Path $run.Folder 'vernimp-root.pem')) | Should -BeExactly $pem
        [IO.File]::ReadAllBytes($run.Path) | Should -Be $run.Bytes
        @(Get-ChildItem -LiteralPath (Split-Path $run.Path)).Count | Should -Be 1
        # A second read never overwrites the root already written.
        { Read-SetupConfiguration $run.Path $run.Folder } | Should -Throw

        $bad = [Collections.Generic.List[string]]::new()
        foreach ($change in @(
            @{ extra = 'x' }, @{ version = '1' }, @{ version = 2 }, @{ version = 1.5 }, @{ version = $true },
            @{ serverUrl = 'http://worker.example.test:8444' }, @{ serverUrl = 'https://worker.example.test:8444/path' },
            @{ serverUrl = 'https://WORKER.example.test:8444' }, @{ serverUrl = 'https://user@worker.example.test' },
            @{ rootSha256 = $sha.ToUpperInvariant() }, @{ rootSha256 = 'a' * 64 }, @{ rootSha256 = $sha + ' ' },
            @{ rootPem = $pem + 'trailing' }, @{ rootPem = $pem.Replace('CERTIFICATE', 'PRIVATE KEY') }, @{ rootPem = @($pem) },
            @{ serverUrl = $null })) {
            $values = [ordered]@{}
            foreach ($k in $good.Keys) { $values[$k] = $good[$k] }
            foreach ($k in $change.Keys) { $values[$k] = $change[$k] }
            $bad.Add((Get-Json $values))
        }
        $bad.Add((Get-Json $good).Replace('"version"', '"Version"'))
        $bad.Add((Get-Json ([ordered]@{ version = 1; serverUrl = $good.serverUrl; rootPem = $pem })))
        $bad.Add('[' + (Get-Json $good) + ']')
        $bad.Add((Get-Json $good) + ' {')
        $bad.Add((Get-Json $good).TrimEnd('}') + ',"serverUrl":"https://other.example.test"}')
        $bad.Add((Get-Json $good).TrimEnd('}') + ',"pad":"' + ('a' * 33000) + '"}')
        $bad.Add((Get-Json $good).TrimEnd('}') + ',"\u0076ersion":1}')
        foreach ($content in $bad) {
            $run = Test-Package $content
            { Read-SetupConfiguration $run.Path $run.Folder } | Should -Throw
            Test-Path -LiteralPath (Join-Path $run.Folder 'vernimp-root.pem') | Should -BeFalse
            [IO.File]::ReadAllBytes($run.Path) | Should -Be $run.Bytes
        }
        $run = Test-Package ([byte[]](0x7B, 0x22, 0xC3, 0x28, 0x22, 0x7D))
        { Read-SetupConfiguration $run.Path $run.Folder } | Should -Throw
        $run = Test-Package (Get-Json $good) 'other.json'
        { Read-SetupConfiguration $run.Path $run.Folder } | Should -Throw
        { Read-SetupConfiguration '\\server\share\vernimp-setup.json' $run.Folder } | Should -Throw
        { Read-SetupConfiguration 'vernimp-setup.json' $run.Folder } | Should -Throw
        { Read-SetupConfiguration (Join-Path $TestDrive 'absent\vernimp-setup.json') $run.Folder } | Should -Throw
        Test-Path -LiteralPath (Join-Path $run.Folder 'vernimp-root.pem') | Should -BeFalse
    }

    It 'reports a request only after acceptance or a saved server ID, also when reopened' {
        function Assert-WorkerStateTree {}
        function Get-WorkerModeName { 'read-only' }
        function Get-OwnedWorkerTask { $true }
        function Assert-WorkerFingerprint {}
        function Read-WorkerIdentityState {
            $receipt = [IO.MemoryStream]::new()
            Add-Member -InputObject $receipt -NotePropertyName IsEmpty -NotePropertyValue $false
            return @{ id = $savedId; client = ''; receipt = $receipt; public_key = 'a' * 64; hostname = 'server.example.test'; origin = 'https://worker.example.test:8444/' }
        }
        foreach ($case in @(@('accepted','',$true), @('unknown','',$false), @('unknown','host_1',$true), @('','host_1',$true), @('','',$false))) {
            $savedId = $case[1]
            (Get-SetupIdentity $TestDrive $case[0]).Sent | Should -Be $case[2]
            if (!$case[0]) { (Get-SetupServiceIdentity $TestDrive).Sent | Should -Be $case[2] }
        }
    }

    It 'requires the reviewed wizard identity and waits for the claimed certificate' {
        $identity = @{ Key = 'a' * 64; Ready = $false }
        Test-SetupTransition $identity $identity.Key $identity.Key | Should -BeFalse
        $identity.Ready = $true
        Test-SetupTransition $identity $identity.Key $identity.Key | Should -BeTrue
        { Test-SetupTransition $identity '' $identity.Key } | Should -Throw
        { Test-SetupTransition $identity ('b' * 64) $identity.Key } | Should -Throw
        { Test-SetupTransition $identity $identity.Key ('b' * 64) } | Should -Throw
    }

    It 'keeps one-use input in secure controls and only forwards the expected prompt' {
        $gui | Should -Match '\$controls.Code.SecurePassword'
        $gui | Should -Not -Match '\$controls.Code.Password'
        $steps.Extent.Text | Should -Match '-ReadOnly -FreshInstallOnly'
        $prompt = $steps.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Read-Host'}, $true)
        . ([scriptblock]::Create($prompt.Extent.Text))
        $fields = @{ Code = [Security.SecureString]::new() }
        { Read-Host 'Unexpected' -AsSecureString } | Should -Throw
        { Read-Host 'One-use enrollment code' -AsSecureString } | Should -Throw
        { Read-Host 'Enrollment code (leave blank to request adoption)' } | Should -Throw
        $value = Read-Host 'Enrollment code (leave blank to request adoption)' -AsSecureString
        try { $value | Should -BeOfType ([Security.SecureString]) } finally { $value.Dispose() }
        { Read-Host 'Enrollment code (leave blank to request adoption)' -AsSecureString } | Should -Throw
        # The installer asks with exactly the text the override accepts.
        [IO.File]::ReadAllText("$worker/Install-Worker.ps1").Contains("Read-Host 'Enrollment code (leave blank to request adoption)' -AsSecureString") | Should -BeTrue
    }

    It 'passes a single secure input to the nested script and propagates installation failure' {
        $submit = $steps.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Submit-SetupEnrolment'}, $false)
        $body = @'
param([string] $ServerUrl, [switch] $ReadOnly, [switch] $FreshInstallOnly, [switch] $RequestAdoption, [hashtable] $SetupProgress)
if (!$ReadOnly -or !$FreshInstallOnly -or $args.Count -ne 0) { throw 'unexpected_arguments' }
if ($RequestAdoption) {
    if ($ServerUrl -ceq 'source') {
        $SetupProgress.Outcome = 'refused'
        $SetupProgress.Status = 403
        $SetupProgress.Cleaned = $true
        exit 21
    }
    if ($ServerUrl -cne 'adopt') { throw 'unexpected_adoption' }
    exit 0
}
$secure = Read-Host 'Enrollment code (leave blank to request adoption)' -AsSecureString
if ($secure -isnot [Security.SecureString] -or $secure.Length -eq 0) { throw 'missing_secret' }
$secure.Dispose()
# A typed code is never sent as an adoption request.
if ($ServerUrl -ceq 'fail' -or $ServerUrl -ceq 'adopt') { exit 1 }
exit 0
'@
        [IO.File]::WriteAllText("$TestDrive/Install-Worker.ps1", $body)
        [IO.File]::WriteAllText("$TestDrive/Submit.ps1", $submit.Extent.Text)
        . "$TestDrive/Submit.ps1"
        function New-Code {
            $secure = [Security.SecureString]::new()
            foreach ($c in ('A' * 43).ToCharArray()) { $secure.AppendChar($c) }
            return $secure
        }
        $payload = @{ Code = New-Code }
        Submit-SetupEnrolment $payload @{ ServerUrl = 'good' }
        $payload.Code | Should -BeNullOrEmpty
        $payload = @{ Code = New-Code }
        { Submit-SetupEnrolment $payload @{ ServerUrl = 'fail' } } | Should -Throw '*enrolment_incomplete*'
        $payload.Code | Should -BeNullOrEmpty
        # A blank code is an adoption request: no prompt, and the empty holder is disposed.
        $payload = @{ Code = [Security.SecureString]::new() }
        Submit-SetupEnrolment $payload @{ ServerUrl = 'adopt' }
        $payload.Code | Should -BeNullOrEmpty
        $progress = @{}
        $payload = @{ Code = [Security.SecureString]::new() }
        { Submit-SetupEnrolment $payload @{ ServerUrl = 'source' } $progress } | Should -Throw '*enrolment_incomplete*'
        $message = Get-SetupEnrollmentFailure $progress $true
        $message | Should -Match 'request to join .*HTTP 403.*source IP.*device network.*run setup again'
        $message | Should -Not -Match 'code'
        $payload = @{ Code = New-Code }
        { Submit-SetupEnrolment $payload @{ ServerUrl = 'adopt' } } | Should -Throw '*enrolment_incomplete*'
    }

    It 'explains enrollment failures without returning untrusted details or claiming a retry is safe' {
        $result = @{ Outcome = 'refused'; Status = 403; Detail = 'untrusted-response' }
        Get-SetupEnrollmentFailure $result $false | Should -Match 'HTTP 403.*address or environment.*Cleanup did not finish'
        $result.Status = 401
        Get-SetupEnrollmentFailure $result $true | Should -Match 'may ask to join'
        Get-SetupEnrollmentFailure $result $false | Should -Match 'code, its expiration'
        foreach ($status in 400,401,403,409,421,429,500,503) {
            $result.Status = $status
            $text = Get-SetupEnrollmentFailure $result $true
            $text | Should -Match "HTTP $status"
            $text | Should -Not -Match 'untrusted-response|run setup again|code'
        }
        foreach ($state in 'connection','tls','clock') {
            Get-SetupEnrollmentFailure @{ Outcome = $state; Cleaned = $true } $true | Should -Match 'No request was sent.*run setup again'
        }
        Get-SetupEnrollmentFailure @{ Outcome = 'clock'; Cleaned = $true } $false | Should -Match 'clock of this computer is behind.*Correct the time'
        Get-SetupEnrollmentFailure @{ Outcome = 'accepted' } $true | Should -Match 'accepted.*Do not enroll again'
        Get-SetupEnrollmentFailure @{ Outcome = 'unknown' } $true | Should -Match 'request to join.*Do not send a second'
        Get-SetupEnrollmentFailure @{} $false | Should -Match 'Do not reuse the code'
        Get-SetupEnrollmentFailure @{ Outcome = 'local' } $true | Should -Match 'before sending'
        Get-SetupEnrollmentFailure @{ Outcome = 'local' } $true | Should -Not -Match 'Cleanup'
        Get-SetupEnrollmentFailure @{ Outcome = 'local'; Cleaned = $false } $true | Should -Match 'Cleanup did not finish'
        Get-SetupEnrollmentFailure @{ Outcome = 'refused'; Status = 503; Cleaned = $true } $true | Should -Match 'Check Agents.*duplicate'
    }

    It 'carries an address refusal from the real installer to the wizard and removes new test state' {
        Initialize-WorkerTls
        $fixture = Join-Path $TestDrive 'refused'
        $null = [IO.Directory]::CreateDirectory($fixture)
        foreach ($name in 'Install-Worker.ps1','Wire.ps1') { Copy-Item -LiteralPath "$worker/$name" -Destination $fixture }
        foreach ($name in 'Windows.ps1','State.ps1','Clock.ps1') { [IO.File]::WriteAllText("$fixture/$name", '') }
        [IO.File]::WriteAllText("$fixture/Bootstrap-Worker.ps1", 'exit 0')
        # No local machine access. Only the test directory and the in-memory response exist.
        [IO.File]::WriteAllText("$fixture/Agent.ps1", @'
$script:WorkerCodeFiles = @()
function Assert-WorkerInstallationPolicy {}
function Assert-WorkerRuntime {}
function Assert-WorkerAdmin {}
function Get-WorkerDirectory { Join-Path $PSScriptRoot 'temporary-state' }
function Get-WorkerLocalService {}
function Get-OwnedWorkerTask {}
function Get-WorkerInstallerLoggingPolicy { @{ Desktop = @{}; Core = $null } }
function Format-WorkerLoggingPolicy {}
function Resolve-WorkerInstallMode { 'read-only' }
function Read-WorkerRoot {
    $cert = [IO.MemoryStream]::new()
    Add-Member -InputObject $cert -NotePropertyName RawData -NotePropertyValue ([byte[]]@(1,2))
    return $cert
}
function New-WorkerClock {}
function New-WorkerContext { @{} }
function Initialize-WorkerDirectory($Path) { [void][IO.Directory]::CreateDirectory($Path) }
function Open-WorkerLock { [IO.MemoryStream]::new() }
function Set-WorkerMode {}
function Get-WorkerModeName { 'read-only' }
function Save-WorkerIdentityState {}
function New-WorkerKey {
    $k = [IO.MemoryStream]::new()
    Add-Member -InputObject $k -MemberType ScriptMethod -Name Delete -Value {}
    return $k
}
function New-WorkerCsr { @{ Fingerprint = 'a' * 64; Der = [byte[]]@(1) } }
function Assert-WorkerStateTree {}
function Invoke-WorkerRequest($Context, $Route, $Body) {
    if ($Route -cne 'enrol' -or !$Body.adoption -or $Body.ContainsKey('code')) { throw 'unexpected_request' }
    return @{ Status = 403; Value = 'untrusted-response' }
}
'@)
        $submit = $steps.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Submit-SetupEnrolment'}, $false)
        [IO.File]::WriteAllText("$fixture/Submit.ps1", $submit.Extent.Text)
        . "$fixture/Submit.ps1"
        $progress = @{}
        $payload = @{ Code = [Security.SecureString]::new() }
        $options = @{ ServerUrl = 'https://worker.example.test:8444/'; HostName = 'web.example.test'; RootFile = 'fixture'; RootFingerprint = 'a' * 64 }
        { Submit-SetupEnrolment $payload $options $progress } | Should -Throw '*enrolment_incomplete*'
        $progress.Outcome | Should -BeExactly 'refused'
        $progress.Status | Should -Be 403
        $progress.Cleaned | Should -BeTrue
        $progress.Count | Should -Be 3
        Test-Path -LiteralPath "$fixture/temporary-state" | Should -BeFalse
        Get-SetupEnrollmentFailure $progress $true | Should -Match 'request to join .*HTTP 403.*source IP'
        # A clock that is behind is named, not the certificate of the server. One that has ended is not the clock.
        $agent = [IO.File]::ReadAllText("$fixture/Agent.ps1")
        foreach ($case in @(@(-7200, 'clock'), @(0, 'tls'))) {
            [IO.File]::WriteAllText("$fixture/Agent.ps1", $agent.Replace("return @{ Status = 403; Value = 'untrusted-response' }",
                '$Context.ClockOff = ' + $case[0] + "; throw 'tls_certificate_validity'"))
            $progress = @{}
            { Submit-SetupEnrolment @{ Code = [Security.SecureString]::new() } $options $progress } | Should -Throw '*enrolment_incomplete*'
            $progress.Outcome | Should -BeExactly $case[1]
            $progress.Cleaned | Should -BeTrue
        }
        # Without internet access the first connection of a new process can end before the server is checked.
        # Nothing was sent then: ask again, and say so if that does not help. Never ask twice after sending.
        foreach ($case in @(
            @{ until = 3; unsent = '$true'; asked = 3; outcome = 'refused'; cleaned = $true }
            @{ until = 9; unsent = '$true'; asked = 3; outcome = 'connection'; cleaned = $true }
            @{ until = 9; unsent = '$false'; asked = 1; outcome = 'unknown'; cleaned = $false }
            @{ until = 9; unsent = '[IO.File]::ReadAllText("$PSScriptRoot/asked").Length -lt 2'; asked = 2; outcome = 'unknown'; cleaned = $false }
        )) {
            [IO.File]::WriteAllText("$fixture/asked", '')
            [IO.File]::WriteAllText("$fixture/Agent.ps1", $agent.Replace("return @{ Status = 403; Value = 'untrusted-response' }",
                "[IO.File]::AppendAllText(`"`$PSScriptRoot/asked`", '1'); if ([IO.File]::ReadAllText(`"`$PSScriptRoot/asked`").Length -lt $($case.until)) { `$Context.NotSent = $($case.unsent); throw 'transport_timeout' }; return @{ Status = 403; Value = 'untrusted-response' }"))
            $progress = @{}
            { Submit-SetupEnrolment @{ Code = [Security.SecureString]::new() } $options $progress } | Should -Throw
            [IO.File]::ReadAllText("$fixture/asked").Length | Should -Be $case.asked
            $progress.Outcome | Should -BeExactly $case.outcome
            [bool]$progress['Cleaned'] | Should -Be $case.cleaned
            Remove-Item -LiteralPath "$fixture/temporary-state" -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'drives the real off-screen WPF form through an isolated runspace without installing' {
        Copy-Item -LiteralPath "$setup/Wizard.xaml" -Destination $TestDrive
        Copy-Item -LiteralPath "$worker/../../web/brand/icon-192.png" -Destination $TestDrive
        $fake = @'
param($Phase)
switch ($Phase) {
    'Check' { return @{ Step = 'Connect'; Name = 'server.example.test'; Server = @{ ServerUrl = 'https://worker.example.test:8444/'; Fingerprint = ('b' * 64) } } }
    'Enrol' {
        if ($WizardData.Code -isnot [Security.SecureString]) { throw 'expected_secure' }
        return @{ Step = 'Review'; Key = ('a' * 64); Name = $WizardData.Name; Address = $WizardData.Server.ServerUrl }
    }
    'Install' {
        if ($WizardData.Key -cne ('a' * 64)) { throw 'missing_key' }
        return @{ Step = 'Done' }
    }
}
'@
        [IO.File]::WriteAllText("$TestDrive/Steps.ps1", $fake)
        $exercises = @'
Add-Type -Namespace Vernimp.Test -Name SetupTaskbar -MemberDefinition @"
[System.Runtime.InteropServices.DllImport("shell32.dll", ExactSpelling = true)]
public static extern int GetCurrentProcessExplicitAppUserModelID(out System.IntPtr id);
"@
$id = [IntPtr]::Zero
[Runtime.InteropServices.Marshal]::ThrowExceptionForHR([Vernimp.Test.SetupTaskbar]::GetCurrentProcessExplicitAppUserModelID([ref]$id))
try {
    if ([Runtime.InteropServices.Marshal]::PtrToStringUni($id) -cne 'Rismondo.VERNIMP.Agent.Setup' -or !$window.Icon) { throw 'wizard taskbar identity' }
} finally { [Runtime.InteropServices.Marshal]::FreeCoTaskMem($id) }
function Invoke-Stage($phase) {
    Start-SetupStep $phase
    if (!$state.Handle.AsyncWaitHandle.WaitOne(120000)) { throw 'runspace timeout' }
    Complete-SetupStep
}
try {
    Invoke-Stage 'Check'
    if ($controls.ServerName.Text -cne 'server.example.test') { throw 'incorrect prefill' }
    if ($controls.Connect.Visibility -ne 'Visible' -or $controls.Ask.Visibility -ne 'Collapsed') { throw 'connect page' }
    Invoke-Stage 'Enrol'
    if ($controls.Action.IsEnabled -or $controls.Review.Visibility -ne 'Visible') { throw 'review gate' }
    $controls.Checked.IsChecked = $true
    if (!$controls.Action.IsEnabled) { throw 'service action unavailable' }
    Invoke-Stage 'Install'
    if ($state.ExitCode -ne 0) { throw 'setup failure' }
    'success'
} finally { $window.Close() }
'@
        $start = $gui.IndexOf('$ErrorActionPreference')
        $end = $gui.IndexOf('[void]$window.ShowDialog()')
        [IO.File]::WriteAllText("$TestDrive/UI.ps1", '$Program = $null; $SetupFile = $null' + [Environment]::NewLine + $gui.Substring($start, $end - $start) + $exercises)
        $rs = [RunspaceFactory]::CreateRunspace()
        $ps = [PowerShell]::Create()
        try {
            $rs.ApartmentState = 'STA'
            $rs.Open()
            $ps.Runspace = $rs
            [void]$ps.AddCommand("$TestDrive/UI.ps1")
            $ps.Invoke() | Should -BeExactly 'success'
            $ps.HadErrors | Should -BeFalse
        } finally { $ps.Dispose(); $rs.Dispose() }
    }

    It 'shows the server read-only and requires root confirmation before enrolling' {
        $folder = Join-Path $TestDrive 'configured'
        [void](New-Item -ItemType Directory $folder)
        Copy-Item -LiteralPath "$setup/Wizard.xaml" -Destination $folder
        Copy-Item -LiteralPath "$worker/../../web/brand/icon-192.png" -Destination $folder
        $fake = @'
param($Phase)
switch ($Phase) {
    'Server' {
        if ($WizardData.SetupFile -cne 'C:\Setup\vernimp-setup.json' -or $WizardData.Program -cne 'C:\Setup\VERNIMP-Setup.exe' -or $WizardData.ContainsKey('Address')) { throw 'server_fields' }
        return @{ Step = 'Server'; Server = @{ ServerUrl = 'https://worker.example.test:8444/'; Fingerprint = ('b' * 16) } }
    }
    'Check' {
        if ($WizardData.Server.Fingerprint -cne ('b' * 16)) { throw 'check_server' }
        return @{ Step = 'Connect'; Name = 'server.example.test'; Server = @{ ServerUrl = 'https://worker.example.test:8444/'; Fingerprint = ('b' * 64) } }
    }
    'Enrol' {
        if ($WizardData.RootConfirmed -ne $true -or $WizardData.ContainsKey('Address')) { throw 'confirmed_fields' }
        if ($WizardData.Server.ServerUrl -cne 'https://worker.example.test:8444/' -or $WizardData.Server.Fingerprint -cne ('b' * 64)) { throw 'configured_values' }
        if ($WizardData.Code -isnot [Security.SecureString]) { throw 'expected_secure' }
        return @{ Step = 'Review'; Key = ('a' * 64); Name = $WizardData.Name; Address = $WizardData.Server.ServerUrl }
    }
}
'@
        [IO.File]::WriteAllText("$folder/Steps.ps1", $fake)
        $exercises = @'
function Invoke-Stage($phase) {
    Start-SetupStep $phase
    Wait-Stage
}
function Wait-Stage {
    if (!$state.Handle.AsyncWaitHandle.WaitOne(120000)) { throw 'runspace timeout' }
    Complete-SetupStep
}
try {
    Invoke-Stage 'Server'
    Wait-Stage
    if ($controls.Connect.Visibility -ne 'Visible' -or $controls.Ask.Visibility -ne 'Collapsed') { throw 'configured layout' }
    if (!$controls.ConfiguredUrl.IsReadOnly -or !$controls.ConfiguredRoot.IsReadOnly) { throw 'editable configuration' }
    if ($controls.ConfiguredUrl.Text -cne 'https://worker.example.test:8444' -or ($controls.ConfiguredRoot.Text -replace '\s') -cne ('b' * 64)) { throw 'configured values' }
    # The comparison is never made in advance, and the reason stands beside the button that waits for it.
    if ($controls.RootConfirmed.IsChecked -or $controls.Action.IsEnabled -or $controls.Reason.Text -cne 'Compare the two values first.' -or $controls.Reason.Visibility -ne 'Visible') { throw 'enroll before confirmation' }
    $controls.RootConfirmed.IsChecked = $true
    if (!$controls.Action.IsEnabled -or $controls.Reason.Text -or $controls.Reason.Visibility -ne 'Collapsed') { throw 'confirmation ignored' }
    $controls.ServerName.Text = ' '
    if ($controls.Action.IsEnabled -or $controls.Reason.Text -cne 'Enter the DNS name of this computer first.') { throw 'enroll without a name' }
    $controls.ServerName.Text = 'server.example.test'
    $controls.RootConfirmed.IsChecked = $false
    if ($controls.Action.IsEnabled -or !$controls.Reason.Text) { throw 'unconfirmed enroll' }
    $controls.RootConfirmed.IsChecked = $true
    $controls.Address.Text = 'https://attacker.example.test'
    Invoke-Stage 'Enrol'
    # After a code the whole fingerprint is compared, so it is open.
    if ($controls.Review.Visibility -ne 'Visible' -or $controls.Action.IsEnabled -or !$controls.FullKey.IsExpanded -or $controls.Reason.Text -cne 'Compare the fingerprint first.') { throw 'host review gate' }
    'success'
} finally { $window.Close() }
'@
        $start = $gui.IndexOf('$ErrorActionPreference')
        $end = $gui.IndexOf('[void]$window.ShowDialog()')
        $prefix = '$Program = ''C:\Setup\VERNIMP-Setup.exe''; $SetupFile = ''C:\Setup\vernimp-setup.json''' + [Environment]::NewLine
        [IO.File]::WriteAllText("$folder/UI.ps1", $prefix + $gui.Substring($start, $end - $start) + $exercises)
        $rs = [RunspaceFactory]::CreateRunspace()
        $ps = [PowerShell]::Create()
        try {
            $rs.ApartmentState = 'STA'
            $rs.Open()
            $ps.Runspace = $rs
            [void]$ps.AddCommand("$folder/UI.ps1")
            $ps.Invoke() | Should -BeExactly 'success'
            $ps.HadErrors | Should -BeFalse
        } finally { $ps.Dispose(); $rs.Dispose() }
    }

    It 'names the action after the code field, sends a blank field as adoption and lets setup close at once' {
        $folder = Join-Path $TestDrive 'adoption'
        [void](New-Item -ItemType Directory $folder)
        Copy-Item -LiteralPath "$setup/Wizard.xaml" -Destination $folder
        Copy-Item -LiteralPath "$worker/../../web/brand/icon-192.png" -Destination $folder
        $fake = @'
param($Phase)
switch ($Phase) {
    'Check' { return @{ Step = 'Connect'; Name = 'server.example.test'; Server = @{ ServerUrl = 'https://worker.example.test:8444/'; Fingerprint = ('b' * 64) } } }
    'Enrol' {
        if ($WizardData.Code -isnot [Security.SecureString] -or $WizardData.Code.Length -ne 0) { throw 'expected_blank' }
        return @{ Step = 'Submitted'; Key = ('a' * 64); Name = $WizardData.Name; Address = $WizardData.Server.ServerUrl; Adoption = $true; Sent = $true }
    }
}
'@
        [IO.File]::WriteAllText("$folder/Steps.ps1", $fake)
        $exercises = @'
function Invoke-Stage($phase) {
    Start-SetupStep $phase
    if (!$state.Handle.AsyncWaitHandle.WaitOne(120000)) { throw 'runspace timeout' }
    Complete-SetupStep
}
try {
    Invoke-Stage 'Check'
    if ($controls.Action.Content -cne 'Ask to join') { throw 'blank label' }
    $controls.Code.Password = 'x'
    if ($controls.Action.Content -cne 'Connect with code') { throw 'code label' }
    $controls.Code.Clear()
    if ($controls.Action.Content -cne 'Ask to join') { throw 'cleared label' }
    Invoke-Stage 'Enrol'
    # Submitted: the service is installed and claims in the background. Nothing waits in setup.
    if ($controls.Heading.Text -cne 'Confirm this computer in VERNIMP' -or $controls.State.Text -cne 'Waiting for approval' -or $controls.StateShape.Tag -cne 'Wait' -or ($controls.Key.Text -replace '\s') -cne ('a' * 64)) { throw 'adoption submitted' }
    if ($controls.MatchCode.Text -cne 'AAAA AAAA AAAA AAAA' -or !$controls.MatchCode.IsReadOnly) { throw 'match code' }
    if ($controls.Action.Visibility -ne 'Collapsed' -or $controls.ServiceStep.Visibility -ne 'Collapsed') { throw 'nothing left to do' }
    if ($state.ExitCode -ne 0 -or !$controls.CloseSetup.IsEnabled -or $controls.CloseSetup.Content -cne 'Close' -or $state.Busy) { throw 'close at once' }
    if ($controls.Access.Text -notlike 'Reads certificates only, *' -or $controls.AccessRow.Visibility -ne 'Visible') { throw 'mode' }
    'success'
} finally { $window.Close() }
'@
        $start = $gui.IndexOf('$ErrorActionPreference')
        $end = $gui.IndexOf('[void]$window.ShowDialog()')
        [IO.File]::WriteAllText("$folder/UI.ps1", '$Program = $null; $SetupFile = $null' + [Environment]::NewLine + $gui.Substring($start, $end - $start) + $exercises)
        $rs = [RunspaceFactory]::CreateRunspace()
        $ps = [PowerShell]::Create()
        try {
            $rs.ApartmentState = 'STA'
            $rs.Open()
            $ps.Runspace = $rs
            [void]$ps.AddCommand("$folder/UI.ps1")
            $ps.Invoke() | Should -BeExactly 'success'
            $ps.HadErrors | Should -BeFalse
        } finally { $ps.Dispose(); $rs.Dispose() }
    }

    It 'says an unknown adoption outcome plainly and offers only a retry of the service after a failed install' {
        $folder = Join-Path $TestDrive 'adoption-outcomes'
        [void](New-Item -ItemType Directory $folder)
        Copy-Item -LiteralPath "$setup/Wizard.xaml" -Destination $folder
        Copy-Item -LiteralPath "$worker/../../web/brand/icon-192.png" -Destination $folder
        [IO.File]::WriteAllText("$folder/Steps.ps1", @'
param($Phase)
switch ($Phase) {
    'Check' { return @{ Step = 'Connect'; Name = 'server.example.test'; Server = @{ ServerUrl = 'https://worker.example.test:8444/'; Fingerprint = ('b' * 64) } } }
    'Enrol' {
        if ($WizardData.Name -ceq 'unknown.example.test') { return @{ Step = 'Submitted'; Key = ('c' * 64); Name = $WizardData.Name; Address = 'https://worker.example.test:8444/'; Adoption = $true; Sent = $false } }
        return @{ Step = 'Review'; Sent = $true; Key = ('d' * 64); Name = $WizardData.Name; Address = 'https://worker.example.test:8444/'; Adoption = $true; ServiceFailed = 'The Windows service could not be installed. Do not send a second request.' }
    }
    'Install' {
        if ($WizardData.Key -cne ('d' * 64)) { throw 'reviewed_key' }
        return @{ Step = 'Submitted'; Key = ('d' * 64); Name = 'retry.example.test'; Address = 'https://worker.example.test:8444/'; Adoption = $true; Sent = $true }
    }
}
'@)
        $exercises = @'
function Read-Block($Block) { return [Windows.Documents.TextRange]::new($Block.ContentStart, $Block.ContentEnd).Text }
function Invoke-Stage($phase) {
    Start-SetupStep $phase
    if (!$state.Handle.AsyncWaitHandle.WaitOne(120000)) { throw 'runspace timeout' }
    Complete-SetupStep
}
try {
    Invoke-Stage 'Check'
    $controls.ServerName.Text = 'unknown.example.test'
    Invoke-Stage 'Enrol'
    if ($controls.Heading.Text -cne 'The request may have been sent' -or (Read-Block $controls.Intro) -notmatch 'Systems, Agents.*Connect again.*does not send another one') { throw 'unknown outcome' }
    if ($controls.Action.Visibility -ne 'Collapsed' -or $state.ExitCode -ne 0) { throw 'unknown outcome actions' }
    foreach ($step in 'Review','Waiting') {
        $page = @{ Step = $step; Key = ('c' * 64); Name = 'unknown.example.test'; Address = 'https://worker.example.test:8444/'; Adoption = $true; Sent = $false }
        Set-SetupResult $page
        if ($controls.Heading.Text -cne 'The request may have been sent' -or $controls.State.Text -cne 'No answer from the server') { throw "unknown $step heading" }
        $text = Read-Block $controls.Intro
        if ($text -match 'reached the server' -or $text -notlike '*whether the server has the request*Systems, Agents*compare and confirm*missing*reopen setup*Connect again*does not send another one*') { throw "unknown $step guidance" }
        if ($step -eq 'Review' -and ($state.Next -cne 'Install' -or $controls.Action.Content -cne 'Install service')) { throw 'retry service only' }
    }
    'success'
} finally { $window.Close() }
'@
        $retry = @'
function Read-Block($Block) { return [Windows.Documents.TextRange]::new($Block.ContentStart, $Block.ContentEnd).Text }
function Invoke-Stage($phase) {
    Start-SetupStep $phase
    if (!$state.Handle.AsyncWaitHandle.WaitOne(120000)) { throw 'runspace timeout' }
    Complete-SetupStep
}
try {
    Invoke-Stage 'Check'
    $controls.ServerName.Text = 'retry.example.test'
    Invoke-Stage 'Enrol'
    if ($controls.Heading.Text -cne 'Request sent' -or (Read-Block $controls.Intro) -notlike 'The request reached the server.*' -or $controls.Status.Text -notmatch 'could not be installed.*Do not send a second request') { throw 'service failure' }
    if ($controls.Action.Content -cne 'Install service' -or !$controls.Action.IsEnabled -or $controls.Checked.Visibility -ne 'Collapsed') { throw 'retry offered' }
    if ($state.Next -cne 'Install' -or $controls.MatchCode.Text -cne 'DDDD DDDD DDDD DDDD') { throw 'retry state' }
    Invoke-Stage 'Install'
    if ($controls.Heading.Text -cne 'Confirm this computer in VERNIMP' -or $controls.Action.Visibility -ne 'Collapsed' -or $state.ExitCode -ne 0) { throw 'retry submitted' }
    'success'
} finally { $window.Close() }
'@
        $start = $gui.IndexOf('$ErrorActionPreference')
        $end = $gui.IndexOf('[void]$window.ShowDialog()')
        foreach ($script in @($exercises, $retry)) {
            [IO.File]::WriteAllText("$folder/UI.ps1", '$Program = $null; $SetupFile = $null' + [Environment]::NewLine + $gui.Substring($start, $end - $start) + $script)
            $rs = [RunspaceFactory]::CreateRunspace()
            $ps = [PowerShell]::Create()
            try {
                $rs.ApartmentState = 'STA'
                $rs.Open()
                $ps.Runspace = $rs
                [void]$ps.AddCommand("$folder/UI.ps1")
                $ps.Invoke() | Should -BeExactly 'success'
                $ps.HadErrors | Should -BeFalse
            } finally { $ps.Dispose(); $rs.Dispose() }
        }
    }

    It 'installs the service right after an adoption request and keeps the marker until it is installed' {
        $text = $steps.Extent.Text
        $enrol = $text.Substring($text.IndexOf('Set-SetupMarker $identity.Key $adoption'))
        $enrol = $enrol.Substring(0, $enrol.IndexOf('} else {'))
        # Marker first, then the service, then the marker is cleared. A failed install keeps the marker.
        $marker = $enrol.IndexOf('Set-SetupMarker'); $service = $enrol.IndexOf('Install-SetupService'); $clear = $enrol.IndexOf('Clear-SetupMarker')
        ($marker -lt $service -and $service -lt $clear) | Should -BeTrue
        $enrol | Should -Match ([regex]::Escape("`$identity.ServiceFailed = if (`$_.Exception.Message -ceq 'service_blocked')"))
        $enrol | Should -Match ([regex]::Escape("`$identity.Step = 'Submitted'"))
        # The install step never sends a request; an adoption may install while still pending.
        $text | Should -Match ([regex]::Escape('if (!$ready -and !$identity.Adoption) { return @{ Step = ''Pending'' } }'))
        $install = $text.Substring($text.IndexOf("if (`$Phase -eq 'Install') {"))
        $install | Should -Not -Match 'Submit-SetupEnrolment|Install-Worker'
        $text | Should -Match ([regex]::Escape('Test-SetupTransition $identity $pending $reviewed'))
    }

    It 'shows a service waiting for approval read-only, with its fingerprint and mode' {
        $folder = Join-Path $TestDrive 'waiting'
        [void](New-Item -ItemType Directory $folder)
        Copy-Item -LiteralPath "$setup/Wizard.xaml" -Destination $folder
        Copy-Item -LiteralPath "$worker/../../web/brand/icon-192.png" -Destination $folder
        [IO.File]::WriteAllText("$folder/Steps.ps1", @'
param($Phase)
if ($Phase -ne 'Check') { throw 'unexpected_phase' }
return @{ Step = 'Waiting'; Sent = $true; Key = ('b' * 64); Name = 'server.example.test'; Address = 'https://worker.example.test:8444/'; Adoption = $true }
'@)
        $exercises = @'
function Read-Block($Block) { return [Windows.Documents.TextRange]::new($Block.ContentStart, $Block.ContentEnd).Text }
try {
    Start-SetupStep 'Check'
    if (!$state.Handle.AsyncWaitHandle.WaitOne(120000)) { throw 'runspace timeout' }
    Complete-SetupStep
    if ($controls.Heading.Text -cne 'Confirm this computer in VERNIMP' -or $controls.State.Text -cne 'Waiting for approval' -or ($controls.Key.Text -replace '\s') -cne ('b' * 64)) { throw 'waiting view' }
    if ((Read-Block $controls.Intro) -cnotlike '*open Systems, Agents and choose Compare and confirm*You can close this window, the installed service keeps waiting.') { throw 'waiting text' }
    if ($controls.MatchCode.Text -cne 'BBBB BBBB BBBB BBBB') { throw 'waiting match code' }
    if ($controls.Action.Visibility -ne 'Collapsed' -or $controls.ServiceStep.Visibility -ne 'Collapsed' -or $controls.Connect.Visibility -ne 'Collapsed') { throw 'waiting actions' }
    if ($controls.Review.Visibility -ne 'Visible' -or $controls.Access.Text -notlike 'Reads certificates only, *' -or $controls.FullKey.IsExpanded -or !$controls.Key.IsReadOnly) { throw 'waiting details' }
    if ($state.ExitCode -ne 0 -or $controls.CloseSetup.Content -cne 'Close') { throw 'waiting close' }
    'success'
} finally { $window.Close() }
'@
        $start = $gui.IndexOf('$ErrorActionPreference')
        $end = $gui.IndexOf('[void]$window.ShowDialog()')
        [IO.File]::WriteAllText("$folder/UI.ps1", '$Program = $null; $SetupFile = $null' + [Environment]::NewLine + $gui.Substring($start, $end - $start) + $exercises)
        $rs = [RunspaceFactory]::CreateRunspace()
        $ps = [PowerShell]::Create()
        try {
            $rs.ApartmentState = 'STA'
            $rs.Open()
            $ps.Runspace = $rs
            [void]$ps.AddCommand("$folder/UI.ps1")
            $ps.Invoke() | Should -BeExactly 'success'
            $ps.HadErrors | Should -BeFalse
        } finally { $ps.Dispose(); $rs.Dispose() }
    }

    It 'offers the update only when this setup has the newer agent' {
        # Two files of Windows with different version resources stand in for the agent.
        $files = @("$env:SystemRoot/System32/kernel32.dll", ([Reflection.Assembly]::LoadWithPartialName('System.Windows.Forms')).Location, "$env:SystemRoot/System32/cmd.exe") |
            Where-Object { [IO.File]::Exists($_) } |
            Sort-Object { $i = [Diagnostics.FileVersionInfo]::GetVersionInfo($_); [Version]::new($i.FileMajorPart, $i.FileMinorPart, $i.FileBuildPart) }
        $old = $files[0]; $new = $files[-1]
        $update = Get-SetupUpdate $new $old
        $update.Step | Should -BeExactly 'Update'
        $update.From | Should -BeExactly ([Diagnostics.FileVersionInfo]::GetVersionInfo($old).ProductVersion)
        $update.To | Should -BeExactly ([Diagnostics.FileVersionInfo]::GetVersionInfo($new).ProductVersion)
        Get-SetupUpdate $old $new | Should -BeNullOrEmpty
        Get-SetupUpdate $new $new | Should -BeNullOrEmpty
        Get-SetupUpdate $new (Join-Path $TestDrive 'missing.exe') | Should -BeNullOrEmpty
        # Only a chosen update changes the service.
        $text = $steps.Extent.Text
        $part = $text.Substring($text.IndexOf("`$updated = ''"))
        $check = $part.IndexOf("return `$update")
        ($check -gt 0 -and $check -lt $part.IndexOf('Install-SetupService')) | Should -BeTrue
    }

    It 'names both versions, updates on request and then shows the state of the agent' {
        $folder = Join-Path $TestDrive 'update'
        [void](New-Item -ItemType Directory $folder)
        Copy-Item -LiteralPath "$setup/Wizard.xaml" -Destination $folder
        Copy-Item -LiteralPath "$worker/../../web/brand/icon-192.png" -Destination $folder
        [IO.File]::WriteAllText("$folder/Steps.ps1", @'
param($Phase)
if ($Phase -eq 'Check') { return @{ Step = 'Update'; From = '1.1.42'; To = '1.1.43' } }
if ($Phase -ne 'Update') { throw 'unexpected_phase' }
return @{ Step = 'Adcs'; Name = 'server.example.test'; Address = 'https://worker.example.test:8444/'; Allowed = $false; LocalFile = $false; Warning = 'w'; Updated = '1.1.43' }
'@)
        $exercises = @'
function Read-Block($Block) { return [Windows.Documents.TextRange]::new($Block.ContentStart, $Block.ContentEnd).Text }
try {
    Start-SetupStep 'Check'
    if (!$state.Handle.AsyncWaitHandle.WaitOne(120000)) { throw 'runspace timeout' }
    Complete-SetupStep
    if ($controls.Heading.Text -cne 'Update the agent on this computer' -or (Read-Block $controls.Intro) -notlike '*1.1.42*1.1.43*') { throw 'update view' }
    if ($controls.Action.Content -cne 'Update agent' -or !$controls.Action.IsEnabled -or $controls.Action.Visibility -ne 'Visible') { throw 'update action' }
    if ($controls.Connect.Visibility -ne 'Collapsed' -or $state.ExitCode -eq 0) { throw 'update not done yet' }
    Set-SetupResult @{ Step = 'Update'; From = ''; To = '1.1.43' }
    if ((Read-Block $controls.Intro) -notlike 'An older version of the VERNIMP Agent is installed.*1.1.43*') { throw 'update without a version' }
    Start-SetupStep $state.Next
    if (!$state.Handle.AsyncWaitHandle.WaitOne(120000)) { throw 'runspace timeout' }
    Complete-SetupStep
    if ($controls.Adcs.Visibility -ne 'Visible' -or $controls.Status.Text -cne 'The agent was updated to version 1.1.43.') { throw 'updated view' }
    if ($state.Permission -cne 'AllowAdcs' -or $state.ExitCode -ne 0) { throw 'updated state' }
    # F25: a computer that still waits shows its comparison, and the update only beside it.
    Set-SetupResult @{ Step = 'Waiting'; Sent = $true; Key = ('b' * 64); Name = 'server.example.test'; Address = 'https://worker.example.test:8444/'; Update = @{ Step = 'Update'; From = '1.1.42'; To = '1.1.43' } }
    if ($controls.Heading.Text -cne 'Confirm this computer in VERNIMP' -or ($controls.Key.Text -replace '\s') -cne ('b' * 64) -or (Read-Block $controls.Intro) -notlike '*Compare and confirm*1.1.43*1.1.42*keeps its request*') { throw 'waiting with update view' }
    if ($controls.Action.Content -cne 'Update agent' -or !$controls.Action.IsEnabled -or $controls.Action.Visibility -ne 'Visible' -or $state.Next -cne 'Update' -or $state.ExitCode -ne 0) { throw 'waiting with update action' }
    Set-SetupResult @{ Step = 'Waiting'; Sent = $true; Key = ('b' * 64); Name = 'server.example.test'; Address = 'https://worker.example.test:8444/' }
    if ($controls.Action.Visibility -ne 'Collapsed' -or $state.Next) { throw 'waiting without update' }
    'success'
} finally { $window.Close() }
'@
        $start = $gui.IndexOf('$ErrorActionPreference')
        $end = $gui.IndexOf('[void]$window.ShowDialog()')
        [IO.File]::WriteAllText("$folder/UI.ps1", '$Program = $null; $SetupFile = $null' + [Environment]::NewLine + $gui.Substring($start, $end - $start) + $exercises)
        $rs = [RunspaceFactory]::CreateRunspace()
        $ps = [PowerShell]::Create()
        try {
            $rs.ApartmentState = 'STA'
            $rs.Open()
            $ps.Runspace = $rs
            [void]$ps.AddCommand("$folder/UI.ps1")
            $ps.Invoke() | Should -BeExactly 'success'
            $ps.HadErrors | Should -BeFalse
        } finally { $ps.Dispose(); $rs.Dispose() }
    }

    It 'knows another root by its first digits, at every address' {
        $kept = @{ Address = 'https://old.example.test:8444/'; Roots = @(('a' * 64), ('b' * 64)) }
        Test-SetupOtherRoot $kept ('b' * 16) | Should -BeFalse
        # Neither the root that this agent had before nor one of another customer is its own.
        Test-SetupOtherRoot $kept ('a' * 16) | Should -BeTrue
        Test-SetupOtherRoot $kept ('b' * 15 + 'c') | Should -BeTrue
        Test-SetupOtherRoot $null ('c' * 16) | Should -BeFalse
    }

    It 'takes only a clear refusal of the server for a computer that has to start again' {
        function Initialize-WorkerTls {}
        function Read-WorkerIdentityState { return @{ origin = 'https://old.example.test:8444/'; client = $script:client; receipt = [IO.MemoryStream]::new() } }
        function Read-WorkerPinnedRoot { return [IO.MemoryStream]::new() }
        function Get-WorkerCertificates { return @() }
        function Find-WorkerCertificate { return [IO.MemoryStream]::new() }
        function Invoke-WorkerRequest($Context, $Route, $Body) {
            $script:asked = $Route + ':' + (@($Body.Keys) -join ',')
            if ($script:answer -eq 0) { throw 'transport_not_connected' }
            return @{ Status = $script:answer; Value = $null }
        }
        foreach ($client in @(('c' * 64), '')) {
            $script:client = $client
            foreach ($status in @(0, 200, 202, 400, 403, 409, 429, 503)) {
                $script:answer = $status
                Test-SetupKeyRefused 'none' | Should -BeFalse
                # Known is only the server's own answer about a confirmed agent: it has read the key and refuses just the body.
                Get-SetupKeyAnswer 'none' | Should -BeExactly $(if ($status -eq 400 -and $client) { 'Known' } else { '' })
            }
            $script:answer = 401
            Test-SetupKeyRefused 'none' | Should -BeTrue
            # Asking renews nothing: the server refuses this body after it has checked the key.
            $script:asked | Should -BeExactly $(if ($client) { 'renew:check' } else { 'claim:receipt' })
        }
    }

    Context 'which server, and whose agent' {
        BeforeAll {
            $folder = Join-Path $TestDrive 'flow'
            [void](New-Item -ItemType Directory $folder)
            $text = [IO.File]::ReadAllText("$setup/Steps.ps1")
            $define = "if (`$Phase -eq 'Define') { return }"
            $text.Contains($define) | Should -BeTrue
            # Everything that touches this computer is replaced and notes its name. The decisions are the real ones.
            [IO.File]::WriteAllText("$folder/Steps.ps1", $text.Replace($define, @'
function Note([string] $What) { [IO.File]::AppendAllText((Join-Path $PSScriptRoot 'calls.txt'), $What + ';') }
function Test-Flag([string] $Name) { return [IO.File]::Exists((Join-Path $PSScriptRoot $Name)) }
function Assert-WorkerAdmin {}
function Assert-WorkerRuntime {}
function Assert-WorkerInstallationPolicy {}
function Assert-WorkerDNS {}
function ConvertTo-WorkerOrigin([string] $Address) { $uri = [Uri]$Address; if ($uri.Scheme -cne 'https' -or $uri.PathAndQuery -cne '/') { throw 'origin' }; return $uri }
function Read-WorkerRoot([string] $File, [string] $Fingerprint) { if ($File -cne (Join-Path $PSScriptRoot 'vernimp-root.pem') -or $Fingerprint -cne ('b' * 64)) { throw 'untrusted' }; return [IO.MemoryStream]::new() }
function Get-WorkerDirectory { return (Join-Path $PSScriptRoot 'state') }
function Get-WorkerLocalService { if (Test-Flag 'service') { return @{ StartType = $(if (Test-Flag 'disabled') { 'Disabled' } else { 'Automatic' }); Status = 'Running' } } }
function Assert-WorkerStateTree {}
function Get-OwnedWorkerTask { if (Test-Flag 'task') { return @{} } }
function Get-WorkerSystemFolder { return $PSScriptRoot }
function Get-WorkerLocalFqdn { return 'server.example.test' }
function Initialize-WorkerTls {}
function Get-SetupKept { if (Test-Flag 'state\identity.json') { return @{ Name = 'server.example.test'; Address = 'https://old.example.test:8444/'; Key = $(if (Test-Flag 'rejoined') { 'another-key-of-the-agent' } else { 'reviewed-key-of-the-agent' }); Confirmed = !(Test-Flag 'inconsistent'); Roots = @(('c' * 64), [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'state\identity.json'))) } } }
function Read-SetupConfiguration([string] $Path) { if (Test-Flag 'broken') { throw 'setup_file' }; if ($Path -cne 'C:\Setup\vernimp-setup.json') { throw 'path' }; return @{ ServerUrl = 'https://new.example.test:8444/'; Fingerprint = ('b' * 64) } }
function Get-SetupSettings([string] $ServerUrl, [string] $Root) { Note "load $ServerUrl"; if (Test-Flag 'load') { throw [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'load')) }
    # While the settings load, the computer can get another agent.
    if (Test-Flag 'swap-key') { [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'rejoined'), '') }
    if (Test-Flag 'swap-root') { [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'state\identity.json'), 'a' * 64) }
    if (Test-Flag 'swap-gone') { [IO.File]::Delete((Join-Path $PSScriptRoot 'state\identity.json')) }
    if (Test-Flag 'swap-accepted') { [IO.File]::Delete((Join-Path $PSScriptRoot 'refused')) }
    if (Test-Flag 'swap-open') { [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'open'), '') }
    return @{ ServerUrl = $ServerUrl; Fingerprint = 'b' * 64 } }
function Test-SetupKeyRefused { return (Test-Flag 'refused') }
function Test-SetupDomainController { return (Test-Flag 'dc') }
function Get-SetupDone { return @{ Step = 'Done' } }
function Get-SetupDeliveryConsent { return @{ Step = 'Delivery' } }
function Set-SetupDeliveryConsent($Directory, $Allow, $Fields) { Note "delivery $Allow $($Fields.Confirmation)"; return @{ Step = 'Delivery' } }
function Open-WorkerOperationLock { if (Test-Flag 'busy') { throw 'in use' }; return [IO.MemoryStream]::new() }
function Open-WorkerRemovalGuard { return [IO.MemoryStream]::new() }
function Test-WorkerRemovalPending { return $true }
function Remove-WorkerRemovalRemnant { return $false } # unreadable fixture still has journal.jsonl
function Open-WorkerJournal { if (Test-Flag 'damaged') { throw 'journal_invalid' }; return @{ Import = $null } }
function Get-WorkerUnsettled($Directory, $Journal) { if (Test-Flag 'open') { 'One change is open.'; 'Another one too.' } }
function Get-WorkerRequestReceipts {}
function Get-WorkerFileHash([string] $Path) { return [string](Test-Flag 'open') }
function Get-WorkerSha256([byte[]] $Bytes) { return [Text.Encoding]::UTF8.GetString($Bytes) }
function Move-SetupAside($Directory, $Operation, $Key) { if (!$Operation.CanRead -or $Key -cne (Get-SetupKept).Key) { throw 'unlocked' }; Note 'aside'; if (Test-Flag 'stuck') { throw 'service_left' }; return 'C:\Example\state.before-0123456789abcdef' }
function Install-SetupService { Note 'install'; if (Test-Flag 'blocked') { throw 'service_blocked' } }
function Add-SetupTrayResult($Result) { return $Result }
function Get-SetupUpdate { if (Test-Flag 'old') { return @{ Step = 'Update'; From = '1.1.42'; To = '1.1.43' } } }
function Get-SetupServiceIdentity { if (Test-Flag 'garbled') { throw 'identity_invalid' }; if (!(Test-Flag 'waiting')) { throw 'service_identity_active' }; return @{ Key = $(if (Test-Flag 'swapped') { 'another-key-of-the-agent' } else { 'reviewed-key-of-the-agent' }); Name = 'server.example.test'; Address = 'https://old.example.test:8444/' } }
function Get-SetupIdentity { return @{ Key = 'd' * 64; Name = 'server.example.test'; Address = 'https://old.example.test:8444/'; Ready = $false; Sent = $true } }
function Get-SetupMarker { return @{ Key = 'd' * 64; Adoption = $true } }
function Get-SetupLdapsConsent { if (Test-Flag 'dc') { return @{ Step = 'Ldaps' } } }
function Get-SetupAdcsConsent { return @{ Step = 'Adcs' } }
function Set-SetupLdapsConsent { Note 'ldaps'; return @{ Step = 'Ldaps' } }
function Set-SetupAdcsConsent { Note 'adcs'; return @{ Step = 'Adcs' } }
function Submit-SetupEnrolment($Fields, $Options) { Note "enrol $($Options.ServerUrl) $($Options.RootFingerprint)" }
function Set-SetupMarker { Note 'marker' }
function Clear-SetupMarker { Note 'clear' }
'@ + [Environment]::NewLine + $define))
            foreach ($name in @('Windows','Wire','Clock')) { [IO.File]::WriteAllText("$folder/$name.ps1", '') }
            [IO.File]::WriteAllText("$folder/State.ps1", '$script:WorkerLaterRecords = @(@{ File = ''service-changes-2.jsonl'' })')
            # The state of the computer: the words are files that the replaced functions look for. "own" and "other" are the root that the agent trusts now.
            function Set-Computer([string] $State) {
                foreach ($file in @(Get-ChildItem -LiteralPath $folder -File | Where-Object { !$_.Extension })) { [IO.File]::Delete($file.FullName) }
                if ([IO.Directory]::Exists("$folder/state")) { [IO.Directory]::Delete("$folder/state", $true) }
                foreach ($word in @($State -split ' ' | Where-Object { $_ })) {
                    if ($word -cin @('own', 'other', 'unreadable')) {
                        [void](New-Item -ItemType Directory "$folder/state")
                        # Records without an identity. A folder with none at all is no agent.
                        if ($word -ceq 'unreadable') { [IO.File]::WriteAllText("$folder/state/journal.jsonl", '') }
                        else { [IO.File]::WriteAllText("$folder/state/identity.json", $(if ($word -ceq 'own') { 'b' * 64 } else { 'a' * 64 })) }
                    } elseif ($word -clike 'setup_*') { [IO.File]::WriteAllText("$folder/load", $word) }
                    else { [IO.File]::WriteAllText("$folder/$word", '') }
                }
            }
            function Invoke-Phase([string] $Name, [hashtable] $Data) {
                [IO.File]::Delete("$folder/calls.txt")
                $WizardData = $Data
                $script:Result = & "$folder/Steps.ps1" -Phase $Name
                $script:Calls = if ([IO.File]::Exists("$folder/calls.txt")) { [IO.File]::ReadAllText("$folder/calls.txt") } else { '' }
                return $script:Result
            }
            $beside = 'C:\Setup\vernimp-setup.json'
            $sources = [ordered]@{
                name = @{ Program = 'C:\Setup\VERNIMP-Setup_new.example.test_8444_' + ('b' * 16) + '.exe'; SetupFile = $beside }
                file = @{ Program = 'C:\Setup\VERNIMP-Setup.exe'; SetupFile = $beside }
                typed = @{ Program = 'C:\Setup\VERNIMP-Setup-Manual.exe'; SetupFile = $beside; Address = 'new.example.test:8444'; Fingerprint = ('BB:' * 31 + 'BB') }
            }
        }

        It 'knows its server before it looks at the computer, or asks for it' {
            # A state that would stop every other phase: the first one must not look at it.
            Set-Computer 'service unreadable refused'
            foreach ($source in $sources.Keys) {
                $result = Invoke-Phase 'Server' $sources[$source]
                $result.Step | Should -BeExactly 'Server' -Because $source
                $result.Server.ServerUrl | Should -BeExactly 'https://new.example.test:8444/'
                $result.Server.Fingerprint | Should -BeExactly $(if ($source -ceq 'name') { 'b' * 16 } else { 'b' * 64 })
                [bool]$result.Server['Typed'] | Should -Be ($source -ceq 'typed')
                $script:Calls | Should -BeExactly ''
            }
            # The name wins over a file that can be left from another server; that also holds for a name that says nothing or is damaged.
            Set-Computer 'broken'
            (Invoke-Phase 'Server' $sources.name).Step | Should -BeExactly 'Server'
            foreach ($name in @('VERNIMP-Setup-Manual', 'VERNIMP-Setup-Manual (1)', 'vernimp-setup-manual - Copy', ('VERNIMP-Setup_new.example.test_8444_' + 'b' * 15), 'VERNIMP-Setup_new.example.test', 'vernimp-setup_')) {
                $result = Invoke-Phase 'Server' @{ Program = "C:\Setup\$name.exe"; SetupFile = $beside }
                "$(@($result.Keys)) $($result.Step)" | Should -BeExactly 'Step Ask' -Because $name
            }
            # Any other name without a file asks too. A file that can't be used stops: it was meant to be there.
            foreach ($name in @('VERNIMP-Setup', 'VERNIMP-Setup (1)', 'agent')) {
                (Invoke-Phase 'Server' @{ Program = "C:\Setup\$name.exe" }).Step | Should -BeExactly 'Ask' -Because $name
                $result = Invoke-Phase 'Server' @{ Program = "C:\Setup\$name.exe"; SetupFile = $beside }
                $result.Step | Should -BeExactly 'Failure' -Because $name
                $result.Message | Should -BeLike 'The server settings of this setup could not be used.*'
            }
            foreach ($wrong in @(@{ Address = 'http://new.example.test' }, @{ Address = '' }, @{ Fingerprint = 'b' * 16 })) {
                $data = $sources.typed.Clone(); foreach ($key in $wrong.Keys) { $data[$key] = $wrong[$key] }
                $result = Invoke-Phase 'Server' $data
                $result.Step | Should -BeExactly 'Ask'
                $result.Message | Should -BeLike 'Enter the *'
            }
        }

        It 'shows the same page for the same computer, wherever the setup knows its server from' {
            $pages = [ordered]@{
                '' = 'Connect'; 'setup_unreachable' = 'Unreachable'; 'setup_unknown' = 'Unreachable'
                'service own old' = 'Update'; 'service own' = 'Adcs'; 'service own dc' = 'Ldaps'
                # Reopened while the computer waits for its confirmation: the page with the match code, not a question.
                'service own waiting' = 'Waiting'; 'service own waiting setup_unreachable' = 'Waiting';
                # A newer setup still shows the comparison first, and offers the update beside it (F25). Without an identity it can read, only the update.
                'service own old waiting' = 'Waiting'; 'service own old waiting garbled' = 'Update'; 'task own' = 'Review'; 'task own setup_unreachable' = 'Review'
                'own' = 'Return'; 'own setup_unreachable' = 'Return'; 'own damaged' = 'Failure'
                'own refused' = 'Again'; 'service own refused' = 'Again'; 'service own old refused' = 'Again'; 'service own refused disabled' = 'Again'; 'task own refused' = 'Again'; 'service own refused open' = 'Again'; 'service own refused busy' = 'Failure'
                'other' = 'Other'; 'service other' = 'Other'; 'service other old' = 'Other'; 'service other waiting' = 'Other'; 'task other' = 'Other'
                'other refused' = 'Other'; 'service other refused' = 'Other'; 'other setup_unknown' = 'Other'
                'unreadable' = 'Unreadable'; 'service unreadable' = 'Unreadable'; 'task unreadable' = 'Unreadable'; 'service unreadable refused' = 'Unreadable'; 'service' = 'Failure'; 'service old' = 'Failure'; 'task' = 'Failure'
            }
            $seen = 0
            foreach ($source in $sources.Keys) {
                foreach ($state in $pages.Keys) {
                    Set-Computer $state
                    $server = (Invoke-Phase 'Server' $sources[$source]).Server
                    $result = Invoke-Phase 'Check' @{ Server = $server }
                    # Only typed values can be wrong and corrected; they are asked for again.
                    $page = if ($source -ceq 'typed' -and $pages[$state] -ceq 'Unreachable') { 'Ask' } else { $pages[$state] }
                    # A computer without an agent is the only one for which a server is asked. Nothing is ever changed.
                    $calls = if ($state -cin @('', 'setup_unreachable', 'setup_unknown')) { 'load https://new.example.test:8444/;' } else { '' }
                    "$source, $state`: $($result.Step) $script:Calls" | Should -BeExactly "$source, $state`: $page $calls"
                    switch ($page) {
                        'Connect' { $result.Server.Fingerprint | Should -BeExactly ('b' * 64) }
                        'Again' { $result.Address | Should -BeExactly 'https://old.example.test:8444/'; $result.Key | Should -BeExactly 'reviewed-key-of-the-agent'
                            $result.Service | Should -BeExactly $(if ($state -cmatch 'disabled') { 'Disabled' } elseif ($state -cmatch 'service') { 'Running' } else { 'Missing' })
                            $result.Open | Should -BeExactly $(if ($state -cmatch 'open') { "One change is open.`nAnother one too." } else { '' }) }
                        'Other' {
                            $result.Address | Should -BeExactly 'https://old.example.test:8444/'
                            $result.Root | Should -BeExactly ('a' * 64)
                            $result.Server.Fingerprint | Should -BeExactly $server.Fingerprint
                            $result.Agent | Should -BeExactly $(if ($state -cmatch 'service') { 'Service' } elseif ($state -cmatch 'task') { 'Task' } else { 'Uninstalled' })
                        }
                        'Unreadable' {
                            $result.File | Should -BeExactly (Join-Path $folder 'state\identity.json')
                        }
                        'Waiting' { "$(if ($result['Update']) { $result.Update.To })" | Should -BeExactly $(if ($state -cmatch 'old') { '1.1.43' } else { '' }) -Because $state }
                        'Failure' { if ($state -cmatch 'busy') { $result.Message | Should -BeLike '*is working right now. Nothing was changed. Run setup again in a minute.' } elseif ($state -cmatch 'damaged') { $result.Message | Should -BeLike '*can''t read the records of the agent in *Nothing was changed.*remove the agent completely*' } elseif ($state -cne 'task') { $result.Message | Should -Match 'its data is gone from .*Nothing was changed.*Uninstall VERNIMP Agent in Windows' } }
                    }
                    $seen++
                }
            }
            $seen | Should -Be ($sources.Count * $pages.Count)
        }

        It 'keeps active management working with a populated removal sibling' {
            $data = @{ Server = @{ ServerUrl = 'https://new.example.test:8444/'; Fingerprint = 'b' * 64 } }
            $sibling = [IO.Directory]::CreateDirectory("$folder/state.removing").FullName
            [IO.File]::WriteAllText("$sibling/identity.json",'prior')
            try {
                Set-Computer 'service own old'
                (Invoke-Phase 'Check' $data).Step | Should -BeExactly 'Update'
                (Invoke-Phase 'Update' $data).Step | Should -BeExactly 'Adcs'
                $script:Calls | Should -BeExactly 'install;'
                (Invoke-Phase 'ShowAdcs' $data).Step | Should -BeExactly 'Adcs'
                Set-Computer 'own'
                (Invoke-Phase 'Return' $data).Step | Should -BeExactly 'Done'
                Set-Computer ''
                (Invoke-Phase 'Enrol' $data).Step | Should -BeExactly 'ReleaseBlocked'
                [IO.File]::ReadAllText("$sibling/identity.json") | Should -BeExactly 'prior'
            } finally { [IO.File]::Delete("$sibling/identity.json"); [IO.Directory]::Delete($sibling) }
        }

        It 'changes nothing when the root of the agent is another one than on the page before' {
            $server = @{ ServerUrl = 'https://new.example.test:8444/'; Fingerprint = 'b' * 64 }
            $data = { @{ Server = $server; Name = 'server.example.test'; RootConfirmed = $true; Code = [Security.SecureString]::new(); Key = $(if ($phase -cin @('SetAside', 'Look')) { 'reviewed-key-of-the-agent' } else { 'd' * 64 }); Records = $(if ($phase -ceq 'SetAside') { $script:Seen.Records }); Confirmation = 'INITIALIZE' } }
            # Each phase on the computer that it is meant for, and what it then does.
            $phases = [ordered]@{
                Enrol = @('', "enrol https://new.example.test:8444/ $('b' * 64);marker;install;clear;"); Install = @('task own', 'install;clear;'); Update = @('service own old', 'install;')
                Look = @('service own waiting', ''); Return = @('own', 'install;'); SetAside = @('service own refused', 'load https://new.example.test:8444/;aside;')
                AllowLdaps = @('service own dc', 'ldaps;'); RevokeLdaps = @('service own dc', 'ldaps;'); AllowAdcs = @('service own', 'adcs;'); RevokeAdcs = @('service own', 'adcs;')
                AllowDelivery = @('service own dc', 'delivery True INITIALIZE;'); RevokeDelivery = @('service own dc', 'delivery False INITIALIZE;')
                ShowLdaps = @('service own dc', ''); ShowAdcs = @('service own dc', ''); ShowDelivery = @('service own dc', '')
            }
            # Steps.ps1 has no phase that this test does not know.
            $all = @($steps.ParamBlock.Parameters[0].Attributes | Where-Object { $_.TypeName.Name -eq 'ValidateSet' } | ForEach-Object { $_.PositionalArguments.Value })
            # Release is local even with a different root. SetupAside exercises these phases
            # against real records, including replacement during a review.
            $local = @('ShowRelease', 'ConfirmRelease', 'Release')
            @($all | Where-Object { $_ -cnotin @('Server', 'Check', 'Define') } | Sort-Object) -join ',' | Should -BeExactly (@(($local + @($phases.Keys)) | Sort-Object) -join ',')
            foreach ($phase in $phases.Keys) {
                $state, $calls = $phases[$phase]
                Set-Computer $state
                if ($phase -ceq 'SetAside') { $script:Seen = Invoke-Phase 'Check' @{ Server = $server } }
                (Invoke-Phase $phase (& $data)).Step | Should -Not -BeExactly 'Failure' -Because $phase
                "$phase $script:Calls" | Should -BeExactly "$phase $calls"
                $changed = if ($state) { $state.Replace('own', 'other') } else { 'other' }
                foreach ($now in @($changed, "service $changed")) {
                    Set-Computer $now
                    "$phase, $now`: $((Invoke-Phase $phase (& $data)).Step) $script:Calls" | Should -BeExactly "$phase, $now`: Other "
                }
                Set-Computer 'service unreadable refused'
                "$phase $((Invoke-Phase $phase (& $data)).Step) $script:Calls" | Should -BeExactly "$phase Unreadable "
            }
            # A second agent of the same server came in between: no second request.
            Set-Computer 'own'
            "$((Invoke-Phase 'Enrol' (& $data)).Step) $script:Calls" | Should -BeExactly 'Failure '
            Set-Computer ''
            $unconfirmed = & $data; $unconfirmed.RootConfirmed = $false
            "$((Invoke-Phase 'Enrol' $unconfirmed).Step) $script:Calls" | Should -BeExactly 'Correct '
        }

        It 'goes on from the page that waits when the computer was confirmed, and to no page about permissions' {
            $server = (Invoke-Phase 'Server' $sources.name).Server
            foreach ($state in @('service own waiting', 'service own', 'service own dc', 'service own old')) {
                Set-Computer $state
                "$state`: $((Invoke-Phase 'Look' @{ Server = $server; Key = 'reviewed-key-of-the-agent' }).Step) $script:Calls" | Should -BeExactly "$state`: $(if ($state -cmatch 'waiting') { 'Waiting' } else { 'Done' }) "
                # Another agent of the same server is not the one that the page is about.
                $other = Invoke-Phase 'Look' @{ Server = $server; Key = 'key-of-the-agent-before' }
                "$($other.Step) $($other.Message) $script:Calls" | Should -BeExactly 'Failure Another agent took the place of this one while this page was open. Nothing was changed. Run setup again. '
            }
            # Replaced while setup read it, or a file that says neither: no match code of another agent, and no success.
            foreach ($state in @('service own waiting swapped', 'service own inconsistent')) {
                Set-Computer $state
                $none = Invoke-Phase 'Look' @{ Server = $server; Key = 'reviewed-key-of-the-agent' }
                "$state`: $($none.Step) $($none.Message)" | Should -BeLike "$state`: Failure Setup could not read whether this computer was confirmed.*"
            }
        }

        It 'sets a refused agent aside only as the page showed it, and installs a kept one again' {
            $named = (Invoke-Phase 'Server' $sources.name).Server
            $typed = (Invoke-Phase 'Server' $sources.typed).Server
            $load = 'load https://new.example.test:8444/;'
            foreach ($state in @('own refused', 'service own refused', 'service own refused open')) {
                Set-Computer $state
                $seen = Invoke-Phase 'Check' @{ Server = $named }
                $data = @{ Server = $named; Key = $seen.Key; Records = $seen.Records }
                $result = Invoke-Phase 'SetAside' $data
                "$($result.Step) $($result.Aside) $script:Calls" | Should -BeExactly "Connect C:\Example\state.before-0123456789abcdef ${load}aside;"
                $result.Server.Fingerprint | Should -BeExactly ('b' * 64)
                foreach ($reason in @('setup_unreachable', 'setup_unknown')) {
                    Set-Computer "$state $reason"
                    "$((Invoke-Phase 'SetAside' $data).Step) $script:Calls" | Should -BeExactly "Unreachable $load"
                    "$((Invoke-Phase 'SetAside' @{ Server = $typed; Key = $seen.Key; Records = $seen.Records }).Step) $script:Calls" | Should -BeExactly "Ask $load"
                }
                Set-Computer "$state stuck"
                (Invoke-Phase 'SetAside' $data).Message | Should -BeLike '*could not be set aside*were not changed*run setup again. It goes on from here.'
                Set-Computer "$state busy"
                "$((Invoke-Phase 'SetAside' $data).Message) $script:Calls" | Should -BeLike "*is working right now. Nothing was changed.* $load"
            }
            Set-Computer 'service own refused'
            $data = @{ Server = $named; Key = 'reviewed-key-of-the-agent'; Records = (Invoke-Phase 'Check' @{ Server = $named }).Records }
            # Accepted again, never refused, unreadable or of another root, also when that came while the settings loaded.
            foreach ($state in @('own', 'service own', 'service own refused swap-root', 'service own refused swap-gone', 'service own refused swap-accepted')) {
                Set-Computer $state
                $result = Invoke-Phase 'SetAside' $data
                "$state`: $($result.Step) $script:Calls" | Should -BeExactly "$state`: Failure $load"
                $result.Message | Should -BeLike '*changed, or its server accepts it again. Nothing was changed. Run setup again.*'
            }
            # Another agent or another unfinished change than on the page: the page comes again with what is true now, and that one counts.
            foreach ($state in @('own refused rejoined', 'service own refused swap-key', 'service own refused open', 'service own refused swap-open')) {
                Set-Computer $state
                $result = Invoke-Phase 'SetAside' $data
                "$state`: $($result.Step) $script:Calls" | Should -BeExactly "$state`: Again $load"
                $result.Message | Should -BeLike '*has changed since this page was shown. Setup did nothing.*'
                "$($result.Key) $([bool]$result.Open)" | Should -BeExactly $(if ($state -cmatch 'open') { 'reviewed-key-of-the-agent True' } else { 'another-key-of-the-agent False' })
                (Invoke-Phase 'SetAside' @{ Server = $named; Key = $result.Key; Records = $result.Records }).Step | Should -BeExactly 'Connect'
            }
            Set-Computer 'own blocked'
            (Invoke-Phase 'Return' @{ Server = $named }).Message | Should -Match 'refused to start the VERNIMP Agent: access denied.*Microsoft Defender can be the reason.*Then run setup again'
            Set-Computer 'service own'
            "$((Invoke-Phase 'Return' @{ Server = $named }).Step) $script:Calls" | Should -BeExactly 'Failure '
        }
    }

    It 'asks for the server first, sends it with every step and gives the one way out for an agent of another root' {
        $folder = Join-Path $TestDrive 'ask-first'
        [void](New-Item -ItemType Directory $folder)
        Copy-Item -LiteralPath "$setup/Wizard.xaml" -Destination $folder
        Copy-Item -LiteralPath "$worker/../../web/brand/icon-192.png" -Destination $folder
        [IO.File]::WriteAllText("$folder/Steps.ps1", @'
param($Phase)
$new = @{ ServerUrl = 'https://new.example.test:8444/'; Fingerprint = ('b' * 64); Typed = $true }
if ($Phase -eq 'Server') {
    if (!$WizardData.ContainsKey('Address')) { return @{ Step = 'Ask' } }
    if ($WizardData.Address -cne 'new.example.test:8444') { return @{ Step = 'Ask'; Message = 'Enter the address.' } }
    if ($WizardData.Fingerprint -cne ('BB' * 32)) { throw 'typed_root' }
    return @{ Step = 'Server'; Server = $new }
}
if ($WizardData.Server.ServerUrl -cne $new.ServerUrl -or $WizardData.Server.Fingerprint -cne $new.Fingerprint) { throw 'server_not_sent' }
if ($Phase -eq 'SetAside' -and ($WizardData.Key -cne 'reviewed-key-of-the-agent' -or $WizardData.Records -cne 'read-records')) { throw 'page_not_sent' }
switch ($Phase) {
    'Check' { return @{ Step = 'Again'; Name = 'server.example.test'; Address = 'https://old.example.test:8444/'; Key = 'reviewed-key-of-the-agent'; Open = "One change is open.`nAnother one too."; Records = 'read-records'; Stuck = $false; Service = 'Running' } }
    'SetAside' { return @{ Step = 'Connect'; Name = 'server.example.test'; Server = $new; Aside = 'C:\ProgramData\Example.before-0123456789abcdef' } }
    'ShowRelease' { return @{ Step = 'Release'; Release = @{ Digest = '7' * 64; Fingerprint = 'd' * 64; Present = $true; Moved = $false; Unreadable = $true; Second = $false } } }
    'ConfirmRelease' {
        if ($WizardData.Release.Digest -cne ('7' * 64) -or $WizardData.Release.Second) { throw 'wrong_first_review' }
        $WizardData.Release.Second = $true
        return @{ Step = 'ConfirmRelease'; Release = $WizardData.Release }
    }
    'Release' {
        if (!$WizardData.Release.Second -or $WizardData.Release.Digest -cne ('7' * 64) -or $WizardData.ContainsKey('Code')) { throw 'wrong_second_review' }
        return @{ Step = 'Released' }
    }
    'Return' { return @{ Step = 'Done' } }
}
'@)
        $exercises = @'
function Read-Block($Block) { return [Windows.Documents.TextRange]::new($Block.ContentStart, $Block.ContentEnd).Text }
function Wait-Stage {
    if (!$state.Handle.AsyncWaitHandle.WaitOne(120000)) { throw 'runspace timeout' }
    Complete-SetupStep
}
function Invoke-Stage($phase) { Start-SetupStep $phase; Wait-Stage }
function Assert-Page([string[]] $Shown) {
    foreach ($name in $panels) { if ($controls[$name].Visibility -ne $(if ($name -cin $Shown) { 'Visible' } else { 'Collapsed' })) { throw "page $Shown`: $name" } }
}
function Read-Page { return (@($controls.State.Text, (Read-Block $controls.Intro)) + @('AgentAddress', 'AgentRoot', 'SetupAddress', 'SetupRoot', 'File' | ForEach-Object { $controls[$_].Text }) + @(Read-Block $controls.Advice)) -join ' ' }
try {
    Assert-Page ''
    Invoke-Stage $state.Next
    Assert-Page 'Ask'
    if ($controls.Heading.Text -cne 'Which server is this setup for?' -or $controls.Action.Content -cne 'Continue' -or !$controls.Action.IsEnabled -or !$controls.Action.IsDefault) { throw 'ask page' }
    if ($state.Next -cne 'Server' -or $state.ExitCode -ne 1602 -or $controls.Status.Text) { throw 'ask state' }
    $controls.Address.Text = 'x'; $controls.Fingerprint.Text = 'BB' * 32
    Invoke-Stage $state.Next
    Assert-Page 'Ask'
    if ($controls.Status.Text -cne 'Enter the address.' -or $controls.Address.Text -cne 'x' -or !$controls.Ask.IsEnabled) { throw 'corrected in place' }
    $controls.Address.Text = 'new.example.test:8444'
    Invoke-Stage $state.Next
    # The answer starts the next step by itself.
    if (!$state.Busy -or $controls.Action.IsEnabled -or $controls.Ask.IsEnabled) { throw 'check did not start' }
    Wait-Stage
    Assert-Page 'Facts', 'Advice'
    # Everything that is true, and what is open before the decision.
    foreach ($word in @('Not accepted by the server now', 'its request was rejected or expired, or its customer is suspended', 'If only its customer is suspended, choose Cancel. The agent continues by itself when the customer is active again.', 'Unfinished on this computer.', "One change is open.", 'Another one too.', 'has to be allowed again', 'The records and the key of the former agent stay')) { if (!(Read-Page).Contains($word)) { throw "again text: $word" } }
    if ((Read-Page) -match 'delete' -or $controls.Status.Text -cnotlike 'The agent left something unfinished.*') { throw 'again warning' }
    if ($state.Next -cne 'SetAside' -or $controls.Action.Content -cne 'Connect again' -or $controls.Action.IsDefault) { throw 'again page' }
    Invoke-Stage $state.Next
    Assert-Page 'Connect', 'FileRow'
    if ($controls.FileName.Text -cne 'Former agent' -or $controls.File.Text -cne 'C:\ProgramData\Example.before-0123456789abcdef' -or $controls.Status.Text) { throw 'where it is' }
    # The page still says it after a refused value.
    Set-SetupResult @{ Step = 'Correct'; Message = 'Once more.' }
    Assert-Page 'Connect', 'FileRow'
    # Without open work there is no word of it, and a page that comes again says why.
    Set-SetupResult @{ Step = 'Again'; Name = 'server.example.test'; Address = 'https://old.example.test:8444/'; Key = 'k'; Open = ''; Records = 'r'; Stuck = $false; Service = 'Missing' }
    if ((Read-Page).Contains('Unfinished') -or $controls.Status.Text) { throw 'nothing open' }
    # An agent without its service, or with a disabled one, does not continue by itself.
    if ((Read-Page).Contains('by itself') -or !(Read-Page).Contains('choose Cancel, and run setup again when the customer is active again.')) { throw 'missing service' }
    # What keeps setup from installing the service again also keeps it from sending a person round in circles.
    Set-SetupResult @{ Step = 'Again'; Name = 'server.example.test'; Address = 'https://old.example.test:8444/'; Key = 'k'; Open = 'x'; Records = 'r'; Stuck = $true; Service = 'Missing' }
    if ((Read-Page).Contains('run setup again') -or (Read-Page).Contains('choose Cancel') -or !(Read-Page).Contains('So choose Connect again now, also if only its customer is suspended.')) { throw 'stuck' }
    Set-SetupResult @{ Step = 'Again'; Name = 'server.example.test'; Address = 'https://old.example.test:8444/'; Key = 'k'; Open = ''; Records = 'r'; Stuck = $false; Service = 'Stopped' }
    if (!(Read-Page).Contains('The service of the agent is stopped: start VERNIMP Agent in Windows Services. Then the agent continues by itself')) { throw 'stopped service' }
    Set-SetupResult @{ Step = 'Again'; Name = 'server.example.test'; Address = 'https://old.example.test:8444/'; Key = 'k'; Open = ''; Records = 'r'; Stuck = $false; Service = 'Disabled' }
    if (!(Read-Page).Contains('choose Cancel. The service of the agent is disabled: set VERNIMP Agent to Automatic in Windows Services and start it. Then the agent continues by itself')) { throw 'disabled service' }
    Set-SetupResult @{ Step = 'Again'; Name = 'server.example.test'; Address = 'https://old.example.test:8444/'; Key = 'k'; Open = 'x'; Records = 'y'; Stuck = $false; Service = 'Running'; Message = 'It changed.' }
    if ($controls.Status.Text -cne 'It changed.' -or $state.Records -cne 'y') { throw 'changed page' }
    Set-SetupResult @{ Step = 'Connect'; Name = 'server.example.test'; Server = @{ ServerUrl = 'https://new.example.test:8444/'; Fingerprint = ('b' * 64); Typed = $true } }
    Assert-Page 'Connect'
    if ($controls.ConfiguredUrl.Text -cne 'https://new.example.test:8444' -or ($controls.ConfiguredRoot.Text -replace '\s') -cne ('b' * 64) -or $state.Next -cne 'Enrol') { throw 'connect values' }
    if ($controls.Action.Content -cne 'Ask to join' -or $controls.Action.IsEnabled) { throw 'root not confirmed' }
    Set-SetupResult @{ Step = 'Unreachable'; Message = 'No server.' }
    Assert-Page ''
    if ($state.Next -cne 'Check' -or $controls.Action.Content -cne 'Try again' -or !$controls.Action.IsEnabled -or (Read-Block $controls.Intro) -cne 'No server.' -or $state.ExitCode -eq 0) { throw 'unreachable page' }
    # Each kind of agent has its own way that keeps it, and no page names the way of another.
    $advice = [ordered]@{ Service = 'takes the new root by itself'; Task = 'confirm this computer there under Agents'; Uninstalled = 'The agent was uninstalled.' }
    foreach ($agent in $advice.Keys) {
        foreach ($root in @(('b' * 16), ('b' * 64))) {
            Set-SetupResult @{ Step = 'Other'; Address = 'https://old.example.test:8444/'; Root = ('a' * 64); Server = @{ ServerUrl = 'https://new.example.test:8444/'; Fingerprint = $root }; Agent = $agent }
            Assert-Page 'Roots', 'Advice'
            $all = Read-Page
            if ($controls.State.Text -cne 'Nothing was changed' -or $controls.AgentAddress.Text -cne 'https://old.example.test:8444' -or $controls.SetupAddress.Text -cne 'https://new.example.test:8444') { throw 'other addresses' }
            if (($controls.AgentRoot.Text -replace '\s') -cne ('a' * 64) -or ($controls.SetupRoot.Text -replace '\s') -cne ($(if ($root.Length -lt 64) { 'startswith' }) + $root)) { throw 'other roots' }
            foreach ($kind in $advice.Keys) { if ($all.Contains($advice[$kind]) -ne ($kind -ceq $agent)) { throw "other advice: $agent, $kind" } }
            # Setup knows only that the root is another one. It claims nothing about the owner.
            foreach ($word in @('belongs to another', 'agent of another', 'another customer of')) { if (($controls.Heading.Text + $all).Contains($word)) { throw "other claim: $word" } }
            if ($controls.Other.Visibility -ne 'Visible' -or $state.Other -cne 'ShowRelease' -or $all -notlike '*Review removal*' -or $all -match 'Uninstall-Worker|\.ps1') { throw 'other way out' }
            if ($state.Next -cne 'Check' -or $controls.Action.Content -cne 'Check again' -or $controls.Action.IsDefault -or $state.ExitCode -ne 2 -or $controls.CloseSetup.Content -cne 'Close') { throw 'other end' }
        }
    }
    # Without a readable identity: a second try, then a backup. Nothing tells a person to delete the folder.
    Set-SetupResult @{ Step = 'Unreadable'; File = 'C:\ProgramData\Example\identity.json' }
    Assert-Page 'FileRow', 'Advice'
    foreach ($word in @('Nothing was changed', 'C:\ProgramData\Example\identity.json', 'choose Check again first', 'from a backup', 'Review removal')) { if (!(Read-Page).Contains($word)) { throw "unreadable text: $word" } }
    if ((Read-Page) -match 'delete|Uninstall-Worker') { throw 'unreadable by hand' }
    if ($state.Next -cne 'Check' -or $controls.Action.Content -cne 'Check again' -or $state.ExitCode -ne 2) { throw 'unreadable end' }
    foreach ($button in 'ShowRelease', 'Action', 'Release') {
        $control = $controls[$button]
        if (!$control.IsEnabled -or $control.Visibility -ne 'Visible' -or $control.IsDefault) { throw "missing choice $button" }
        $control.RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Button]::ClickEvent))
        Wait-Stage
    }
    if ($controls.State.Text -cne 'Agent removed' -or $state.ExitCode -ne 0) { throw 'damaged agent review' }
    $item = @{ Name = 'old.example.test'; Address = 'https://old.example.test:8444/'; Fingerprint = 'd' * 64; Digest = '7' * 64; Unreadable = $false; Second = $false; Moved = $false; Present = $true }
    Set-SetupResult @{ Step = 'Release'; Release = $item }
    if ($controls.Release.Visibility -ne 'Visible' -or $controls.Release.IsDefault -or $state.Next -or $controls.Action.IsDefault -or !$controls.CloseSetup.IsCancel) { throw 'unsafe release' }
    if ($controls.FactComputer.Text -cne $item.Name -or ($controls.Key.Text -replace '\s') -cne $item.Fingerprint -or !$controls.FullKey.IsExpanded -or $controls.ServiceStep.Visibility -ne 'Collapsed') { throw 'release identity' }
    $item.Unreadable = $true
    Set-SetupResult @{ Step = 'Release'; Release = $item }
    if ($controls.Release.Visibility -ne 'Collapsed' -or $state.Next -cne 'ConfirmRelease' -or ($controls.File.Text -replace '\s') -cne $item.Digest) { throw 'damaged file confirmation' }
    $item.Second = $true
    Set-SetupResult @{ Step = 'ConfirmRelease'; Release = $item }
    if ($controls.Release.Visibility -ne 'Visible' -or $controls.Release.IsDefault -or $state.Next -or $controls.Action.IsDefault) { throw 'second confirmation' }
    Set-SetupResult @{ Step = 'ReleaseBlocked'; Message = 'Check the certificate of IIS.' }
    if ($controls.Release.Visibility -ne 'Collapsed' -or $state.Release -or $state.Next -cne 'Check' -or (Read-Page) -notlike '*Check the certificate of IIS.*') { throw 'blocked removal' }
    Set-SetupResult @{ Step = 'Released' }
    if ($state.Next -cne 'Check' -or $controls.Release.Visibility -ne 'Collapsed' -or $state.ExitCode -ne 0) { throw 'released' }
    Set-SetupResult @{ Step = 'Return'; Name = 'server.example.test'; Address = 'https://old.example.test:8444/' }
    Assert-Page 'Facts'
    if ($state.Next -cne 'Return' -or $controls.Action.Content -cne 'Install agent' -or $controls.Action.Visibility -ne 'Visible' -or $controls.Action.IsDefault -or $state.ExitCode -ne 1602) { throw 'return page' }
    if ((Read-Block $controls.Intro) -cnotlike '*kept its access to the server.*' -or $controls.FactComputer.Text -cne 'server.example.test' -or $controls.FactAddress.Text -cne 'https://old.example.test:8444') { throw 'return text' }
    Invoke-Stage $state.Next
    if ($state.ExitCode -ne 0 -or $controls.Heading.Text -cne 'The agent is installed') { throw 'installed again' }
    'success'
} finally { $window.Close() }
'@
        $start = $gui.IndexOf('$ErrorActionPreference')
        $end = $gui.IndexOf('[void]$window.ShowDialog()')
        [IO.File]::WriteAllText("$folder/UI.ps1", '$Program = ''C:\Setup\VERNIMP-Setup-Manual.exe''; $SetupFile = $null' + [Environment]::NewLine + $gui.Substring($start, $end - $start) + $exercises)
        $rs = [RunspaceFactory]::CreateRunspace()
        $ps = [PowerShell]::Create()
        try {
            $rs.ApartmentState = 'STA'
            $rs.Open()
            $ps.Runspace = $rs
            [void]$ps.AddCommand("$folder/UI.ps1")
            $ps.Invoke() | Should -BeExactly 'success'
            $ps.HadErrors | Should -BeFalse
        } finally { $ps.Dispose(); $rs.Dispose() }
    }

    It 'removes an agent by hand only when nothing is open or somebody insists, and never an installed one' {
        $folder = Join-Path $TestDrive 'uninstall by hand {0}'
        [void](New-Item -ItemType Directory $folder)
        Copy-Item -LiteralPath "$worker/Uninstall-Worker.ps1" -Destination $folder
        foreach ($name in @('Clock','Wire')) { [IO.File]::WriteAllText("$folder/$name.ps1", '') }
        Initialize-WorkerTls
        $functions = [Management.Automation.Language.Parser]::ParseFile("$worker/State.ps1", [ref]$null, [ref]$null)
        $shared = $functions.EndBlock.Statements | Where-Object {
            ($_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -match 'Removal|^Get-WorkerSha256$') -or
            ($_ -is [Management.Automation.Language.AssignmentStatementAst] -and $_.Left.Extent.Text -match 'WorkerRemovalLocks|WorkerLaterRecords|WorkerCodeFiles')
        }
        [IO.File]::WriteAllText("$folder/State.ps1", (@($shared | ForEach-Object { $_.Extent.Text }) -join [Environment]::NewLine))
        [IO.File]::WriteAllText("$folder/Windows.ps1", @'
function Note([string] $What) { [IO.File]::AppendAllText((Join-Path $PSScriptRoot 'calls.txt'), $What + ';') }
function Test-Flag([string] $Name) { return [IO.File]::Exists((Join-Path $PSScriptRoot $Name)) }
function Assert-WorkerRuntime {}
function Assert-WorkerAdmin {}
function Initialize-WorkerTls {}
function New-WorkerClock {}
function Stop-WorkerTask { Note 'stop' }
function Get-WorkerDirectory { return (Join-Path $PSScriptRoot 'state') }
function Get-WorkerSystemFolder { return $PSScriptRoot }
function Assert-WorkerAncestors {}
function Initialize-WorkerDirectory([string] $Path) { [void][IO.Directory]::CreateDirectory($Path) }
function Assert-WorkerAcl {}
function Open-WorkerRemovalKey {
    $item = [pscustomobject]@{}
    $item | Add-Member ScriptMethod Dispose {}
    $item | Add-Member ScriptMethod Delete { Remove-WorkerIdentity 'key-name' }
    return $item
}
function Remove-WorkerRemovalCertificates {}
function Assert-WorkerStateTree {}
function Get-WorkerLocalService { if (Test-Flag 'service') { @{ Status = 'Running' } } }
function Get-OwnedWorkerTask { if (Test-Flag 'task') { @{} } }
function Remove-WorkerNpsFiles { [IO.File]::AppendAllText((Join-Path $PSScriptRoot 'nps.txt'), 'nps;') }
function Read-WorkerIdentityState($Directory) { if ((Test-Flag 'unreadable') -or ![IO.File]::Exists("$Directory/identity.json")) { throw 'state_file' }; return @{ key = 'key-name'; public_key = $(if (Test-Flag 'other') { 'new' } else { 'old' }) } }
function Open-WorkerOperationLock($Directory) { Note 'operation'; return [IO.File]::Open((Join-Path $Directory 'operation.lock'), 'OpenOrCreate', 'ReadWrite', 'None') }
function Repair-WorkerJournal { Note 'repair'; if (Test-Flag 'stuck') { throw 'journal_fault' }; [IO.File]::Delete((Join-Path $PSScriptRoot 'import')) }
function Unregister-WorkerTask { Note 'unregister' }
function Open-WorkerJournal { if (Test-Flag 'damaged') { Note 'read'; throw 'journal_invalid' }; return [pscustomobject]@{ Import = $(if (Test-Flag 'import') { @{ fingerprint = 'abc' } }) } }
function Get-WorkerUnsettled($Directory, $Journal) { if ($null -eq $Journal) { 'The records can''t be read.' } elseif ($null -ne $Journal.Import) { 'An import is open.' }; if (Test-Flag 'open') { 'A change is open.' } }
function Enter-WorkerUninstall($Directory, $Clock, $Stop, $Unregister, $Operation) {
    Note 'enter'
    # What changed since the uninstaller read the identity, before the agent stops and after it.
    if (Test-Flag 'replaced') { [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'other'), '') }
    & $Stop
    if (Test-Flag 'replaced late') { [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'other'), '') }
    if (Test-Flag 'late') { [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'open'), '') }
    if ($null -eq $Operation) { $Operation = Open-WorkerOperationLock }
    $instance = [IO.File]::Open((Join-Path $Directory 'instance.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
    try { & $Unregister } catch { $Operation.Dispose(); $instance.Dispose(); throw }
    return @{ Instance = $instance; Operation = $Operation }
}
function Remove-WorkerIdentity([string] $Key) {
    if ([IO.Directory]::Exists("$PSScriptRoot/state") -or !(Test-Flag 'state.removing\identity.json') -or (Test-Flag 'state.removing\journal.jsonl')) { Note 'wrong order' }
    if (Test-Flag 'blocked-key') { throw 'key_busy' }
    Note "key $Key"
}
'@)
        $run = {
            param([string[]] $flags, [hashtable] $switches = @{})
            foreach ($name in @('calls.txt', 'service', 'import', 'open', 'late', 'unreadable', 'replaced', 'replaced late', 'other', 'damaged', 'stuck')) { [IO.File]::Delete("$folder/$name") }
            foreach ($name in $flags) { [IO.File]::WriteAllText("$folder/$name", '') }
            [void](New-Item -ItemType Directory "$folder/state" -Force)
            foreach ($name in @('identity.json', 'journal.jsonl')) { [IO.File]::WriteAllText("$folder/state/$name", '{}') }
            $global:LASTEXITCODE = 0
            $script:said = @(& "$folder/Uninstall-Worker.ps1" @switches 6>&1 | ForEach-Object { [string]$_ }) -join ' '
            return "$global:LASTEXITCODE $(if ([IO.File]::Exists("$folder/calls.txt")) { [IO.File]::ReadAllText("$folder/calls.txt") })$(if ([IO.Directory]::Exists("$folder/state")) { @(Get-ChildItem -LiteralPath "$folder/state" -Force | Where-Object { $_.Name -cnotlike '*.lock' } | Sort-Object Name | ForEach-Object Name) -join ',' } else { 'gone' })"
        }
        & $run @() | Should -BeExactly '0 operation;enter;stop;unregister;key key-name;gone'
        $log = Join-Path (New-Item -ItemType Directory "$folder/state").FullName 'worker.log'
        $busy = [IO.File]::Open($log, 'CreateNew', 'ReadWrite', 'None')
        try {
            & $run @() @{ Force = $true } | Should -BeExactly '1 identity.json,journal.jsonl,worker.log'
            $script:said | Should -BeExactly "Cannot open $log. Check permissions, close programs using the file and try again."
        } finally { $busy.Dispose() }
        [IO.File]::Delete($log)
        # Everything that is open is named, and nothing is touched. -Force is the known way past it, and names it too.
        & $run @('open', 'import') | Should -BeExactly '1 operation;identity.json,journal.jsonl'
        $script:said | Should -BeLike 'An unfinished change is recorded.*An import is open. A change is open.*run powershell -ExecutionPolicy Bypass -File "*\uninstall by hand {0}\Status-Worker.ps1" in*check it yourself and use -Force. powershell -ExecutionPolicy Bypass -File "*\uninstall by hand {0}\Clear-WorkerHold.ps1" closes only*'
        # Every switch of the script that it names is said with what it closes.
        foreach ($name in [Management.Automation.Language.Parser]::ParseFile("$worker/Clear-WorkerHold.ps1", [ref]$null, [ref]$null).ParamBlock.Parameters.Name.VariablePath.UserPath) { $script:said | Should -BeLike "*with -$name *" }
        & $run @('open', 'import') @{ Force = $true } | Should -BeExactly '0 operation;enter;stop;unregister;repair;key key-name;gone'
        $script:said | Should -BeLike 'Not settled. A change is open.*'
        # Records that can't be read stop it before the agent does. With -Force it goes to the end and says so.
        & $run @('damaged') | Should -BeExactly '1 operation;read;identity.json,journal.jsonl'
        $script:said | Should -BeExactly 'The records of the agent can''t be read, so a change can be unfinished. Nothing was removed. Check the services of this computer, then use -Force.'
        & $run @('damaged') @{ Force = $true } | Should -BeExactly '0 operation;read;enter;stop;unregister;read;key key-name;gone'
        $script:said | Should -BeLike '*journal.jsonl*Not settled. The records can''t be read.*'
        # An import that can't be undone is named, and everything stays for the next run.
        & $run @('import', 'stuck') @{ Force = $true } | Should -BeExactly '1 operation;enter;stop;unregister;repair;identity.json,journal.jsonl'
        $script:said | Should -BeLike 'An unfinished certificate import can''t be undone: SHA-256 abc *'
        # A record that can't be deleted is named, and the key stays, so that the next run can finish.
        $protected = "$folder/state/roots.json"
        [void](New-Item -ItemType Directory "$folder/state" -Force); [IO.File]::WriteAllText($protected, '{}'); [IO.File]::SetAttributes($protected, 'ReadOnly')
        & $run @() @{ Force = $true } | Should -BeExactly '1 identity.json,journal.jsonl,roots.json'
        $script:said | Should -BeLike 'This file can''t be deleted: *roots.json Check its permissions*'
        [IO.File]::SetAttributes($protected, 'Normal')
        [IO.File]::SetAttributes("$folder/state/identity.json", 'ReadOnly')
        try {
            & "$folder/Uninstall-Worker.ps1" -Force 6>$null
            $LASTEXITCODE | Should -Be 1
            [IO.File]::Exists("$folder/state/journal.jsonl") | Should -BeTrue
        } finally { [IO.File]::SetAttributes("$folder/state/identity.json", 'Normal') }
        $held = [IO.File]::Open("$folder/state/operation.lock", 'OpenOrCreate', 'ReadWrite', 'None')
        try {
            & $run @() @{ Force = $true } | Should -BeExactly '1 identity.json,journal.jsonl,roots.json'
            $script:said | Should -Match 'operation.lock.*permissions'
        } finally { $held.Dispose() }
        Rename-Item "$folder/state/identity.json" -NewName 'saved'
        Rename-Item "$folder/state/saved" -NewName 'Identity.json'
        & $run @('blocked-key') @{ Force = $true } | Should -BeExactly '1 operation;enter;stop;unregister;gone'
        ((Get-ChildItem "$folder/state.removing" -Force).Name -ccontains 'Identity.json') | Should -BeTrue
        [IO.File]::Delete("$folder/blocked-key")
        $resume = & "$folder/Uninstall-Worker.ps1" 6>&1
        $global:LASTEXITCODE | Should -Be 0 -Because "$resume"
        [IO.Directory]::Exists("$folder/state.removing") | Should -BeFalse
        # So does what the agent recorded until it stopped.
        & $run @('late') | Should -BeExactly '1 operation;enter;stop;identity.json,journal.jsonl'
        $script:said | Should -BeLike 'An unfinished change is recorded.*'
        # Setup can set the agent aside meanwhile and connect another one, or be about to: then nothing is removed, even with -Force.
        & $run @('replaced') @{ Force = $true } | Should -BeExactly '1 operation;enter;identity.json,journal.jsonl'
        & $run @('replaced late') @{ Force = $true } | Should -BeExactly '1 operation;enter;stop;identity.json,journal.jsonl'
        $script:said | Should -BeExactly 'Another agent has taken the place of this one. Nothing was removed.'
        # Nothing is removed without a readable identity, nor while the service is installed.
        & $run @('unreadable') | Should -BeExactly '1 operation;identity.json,journal.jsonl'
        & $run @('service') @{ Force = $true } | Should -BeExactly '1 identity.json,journal.jsonl'
        $script:said | Should -BeLike 'The agent runs as a Windows service. Nothing was removed. Uninstall VERNIMP Agent in Windows first.*'
        $script:said = ''; & $run @('unreadable') | Out-Null
        $script:said | Should -BeLike 'The identity of the agent in *state is missing or can''t be read. Nothing was removed*'
        # F64: a removal by hand that was cut off at its very end leaves only lock files or an empty folder. Running it again finishes it.
        $leftover = {
            param([string[]] $names, [string[]] $flags = @(), [string] $held = '')
            foreach ($name in @('calls.txt', 'task', 'unreadable', 'nps.txt')) { [IO.File]::Delete("$folder/$name") }
            foreach ($name in $flags) { [IO.File]::WriteAllText("$folder/$name", '') }
            if ([IO.Directory]::Exists("$folder/state")) { [IO.Directory]::Delete("$folder/state", $true) }
            if ($null -ne $names) { [void](New-Item -ItemType Directory "$folder/state"); foreach ($name in $names) { [IO.File]::WriteAllText("$folder/state/$name", '') } }
            $lock = if ($held) { [IO.File]::Open("$folder/state/$held", 'Open', 'ReadWrite', 'None') }
            try {
                $global:LASTEXITCODE = 0
                $script:said = @(& "$folder/Uninstall-Worker.ps1" 6>&1 | ForEach-Object { [string]$_ }) -join ' '
            } finally { if ($lock) { $lock.Dispose() } }
            return "$global:LASTEXITCODE $(if ([IO.Directory]::Exists("$folder/state")) { @(Get-ChildItem -LiteralPath "$folder/state" -Force | Sort-Object Name | ForEach-Object Name) -join ',' } else { 'gone' })"
        }
        foreach ($names in @(@(), @('instance.lock'), @('instance.lock', 'operation.lock'), @('agent-install.lock'))) {
            & $leftover $names | Should -BeExactly '0 gone' -Because ($names -join ',')
            $script:said | Should -BeLike 'The agent was already removed. *Nothing of it is left now.'
        }
        & $leftover $null | Should -BeExactly '0 gone'
        $script:said | Should -BeExactly ('The agent was already removed: ' + (Join-Path $folder 'state') + ' is not there.')
        # The shared secrets that a cut-off delivery to Network Policy Server left go in both of these cases too.
        foreach ($names in @($null, @('instance.lock'))) {
            & $leftover $names | Should -BeExactly '0 gone'
            [IO.File]::ReadAllText("$folder/nps.txt") | Should -BeExactly 'nps;' -Because ($names -join ',')
        }
        # Without the folder, a task that is still registered is not a removed agent.
        & $leftover $null @('task') | Should -BeExactly '1 gone'
        $script:said | Should -BeLike 'The folder *state is not there, but the task VERNIMP Worker is still registered. Nothing was removed.*'
        [IO.File]::Exists("$folder/nps.txt") | Should -BeFalse
        # A former agent that the setup set aside stays, and is named.
        $former = [IO.Directory]::CreateDirectory("$folder/state.before-0123456789abcdef").FullName
        foreach ($names in @($null, @('instance.lock'))) {
            & $leftover $names | Should -BeExactly '0 gone'
            $script:said | Should -BeLike ('*The setup set a former agent aside in ' + $former + '. It stays, with the key of that agent.*')
        }
        [IO.Directory]::Exists($former) | Should -BeTrue
        [IO.Directory]::Delete($former)
        # A lock that a program holds, a registered task or records without an identity: everything stays, and the script says why.
        & $leftover @('instance.lock', 'operation.lock') -held 'operation.lock' | Should -BeExactly '1 instance.lock,operation.lock'
        $script:said | Should -BeLike 'Cannot open *operation.lock. Check permissions*'
        & $leftover @('instance.lock') @('task', 'unreadable') | Should -BeExactly '1 instance.lock,operation.lock'
        $script:said | Should -BeLike 'The identity of the agent in *state is missing or can''t be read. Nothing was removed*'
        & $leftover @('journal.jsonl') @('unreadable') | Should -BeExactly '1 journal.jsonl,operation.lock'
        $script:said | Should -BeLike 'The identity of the agent in *state is missing or can''t be read. Nothing was removed*'
    }

    It 'offers adoption only through a blank code and stays out of a running service' {
        $text = $steps.Extent.Text
        $text | Should -Match ([regex]::Escape('$adoption = $WizardData.Code.Length -eq 0'))
        $text | Should -Match ([regex]::Escape('Set-SetupMarker $identity.Key $adoption'))
        # The waiting view only reads; any other service state keeps the existing failure.
        $waiting = $steps.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-SetupServiceIdentity'}, $false).Extent.Text
        $waiting | Should -Match 'Assert-WorkerStateTree \$Directory -ServiceInstalled'
        $waiting | Should -Not -Match 'Save-|Set-|Remove-|Delete|Install-|Start-'
        $waiting | Should -Match "throw 'service_identity_active'"
    }

    It 'forwards only the fixed package path from the NSIS bootstrap' {
        $nsi = [IO.File]::ReadAllText("$setup/setup.nsi")
        $nsi.Contains('Icon "installer.ico"') | Should -BeTrue
        Test-Path -LiteralPath "$setup/installer.ico" -PathType Leaf | Should -BeTrue
        $nsi.Contains('IfFileExists "$EXEDIR\vernimp-setup.json"') | Should -BeTrue
        # The program always names itself: Read-SetupName reads the server from it.
        $nsi.Contains('StrCpy $R1 '' -Program "$EXEPATH"''') | Should -BeTrue
        $nsi.Contains('StrCpy $R1 ''$R1 -SetupFile "$EXEDIR\vernimp-setup.json"''') | Should -BeTrue
        $nsi.Contains('-File "$INSTDIR\Wizard.ps1"$R1''') | Should -BeTrue
        $nsi | Should -Not -Match '\$CMDLINE'
        # The caller's parameters are read once and only written to a file as data.
        @([regex]::Matches($nsi, '\$Arguments')).Count | Should -Be 4
        foreach ($line in ($nsi -split "`n" | Where-Object { $_ -match 'ExecWait|nsExec::' })) { $line | Should -Not -Match '\$Arguments' }
        $nsi.Contains('-File "$INSTDIR\Unattended.ps1" -ArgumentFile "$INSTDIR\arguments.txt"$R1''') | Should -BeTrue
        # Only the installed agent opens the page of the tray with -InstalledAdcs.
        $gui.Contains('param([string] $SetupFile, [string] $Program, [switch] $InstalledAdcs)') | Should -BeTrue
        $nsi | Should -Not -Match 'InstalledAdcs'
    }

    It 'clears away the folder of a setup that was cut off, and no other' {
        $programs = Join-Path $TestDrive 'Program Files'
        $id = { 'VERNIMP Setup {' + [guid]::NewGuid().ToString().ToUpperInvariant() + '}' }
        $own, $left, $half, $open, $nested, $foreign, $empty = 1..7 | ForEach-Object { & $id }
        $half += '.old'
        $others = 'VERNIMP Agent', 'VERNIMP Setup {x}', 'VERNIMP Setup', ((& $id) + ' copy')
        foreach ($name in @($own, $left, $half, $open, $nested, $foreign) + $others) {
            [void](New-Item -ItemType Directory (Join-Path $programs $name))
            [IO.File]::WriteAllText((Join-Path $programs "$name/Wizard.ps1"), 'x')
        }
        [void](New-Item -ItemType Directory (Join-Path $programs "$nested/inner"))
        [IO.File]::WriteAllText((Join-Path $programs "$nested/inner/kept.txt"), 'x')
        # Something that no setup puts there, and a setup that has only just made its folder.
        [IO.File]::WriteAllText((Join-Path $programs "$foreign/notes.txt"), 'x'); [IO.File]::WriteAllText((Join-Path $programs "$left/arguments.txt"), 'x')
        [void](New-Item -ItemType Directory (Join-Path $programs $empty))
        # A folder that only points somewhere else.
        $target = Join-Path $TestDrive 'elsewhere'; [void](New-Item -ItemType Directory $target); [IO.File]::WriteAllText("$target/kept.txt", 'x')
        $link = & $id; [void](New-Item -ItemType Junction -Path (Join-Path $programs $link) -Value $target)
        # The other setup is still open. It works in its folder, as the NSIS program does (SetOutPath).
        [IO.File]::ReadAllText("$setup/setup.nsi") | Should -Match 'SetOutPath "\$INSTDIR"'
        $start = [Diagnostics.ProcessStartInfo]::new("$env:SystemRoot\System32\cmd.exe", '/d /q /k'); $start.WorkingDirectory = Join-Path $programs $open
        $start.UseShellExecute = $false; $start.CreateNoWindow = $true; $start.RedirectStandardInput = $true; $start.RedirectStandardOutput = $true
        $running = [Diagnostics.Process]::Start($start)
        try {
            # Its answer proves that it works in the folder.
            $running.StandardInput.WriteLine('echo ready'); while ($running.StandardOutput.ReadLine() -cnotmatch 'ready$') { if ($running.HasExited) { throw 'cmd ended' } }
            Remove-SetupLeftovers (Join-Path $programs $own)
        } finally { $running.StandardInput.Close(); [void]$running.WaitForExit(30000); $running.Dispose() }
        $now = @([IO.DirectoryInfo]::new($programs).GetDirectories() | ForEach-Object Name | Sort-Object)
        $now -join '|' | Should -BeExactly (@(@($own, $open, $nested, $foreign, $empty, $link) + $others | Sort-Object) -join '|')
        foreach ($name in @($own, $open, $nested, $foreign) + $others) { [IO.File]::Exists((Join-Path $programs "$name/Wizard.ps1")) | Should -BeTrue -Because $name }
        [IO.File]::Exists((Join-Path $programs "$foreign/notes.txt")) | Should -BeTrue
        [IO.File]::Exists((Join-Path $programs "$nested/inner/kept.txt")) | Should -BeTrue -Because 'setup itself never makes a folder there'
        [IO.File]::Exists("$target/kept.txt") | Should -BeTrue
        # Once the other setup has ended, its folder goes too. From another place nothing is touched.
        $hidden = Join-Path $programs "$open/arguments$([char]0x200b).txt"
        [IO.File]::WriteAllText($hidden,'keep')
        Remove-SetupLeftovers (Join-Path $programs $own)
        [IO.File]::ReadAllText($hidden) | Should -BeExactly 'keep'
        [IO.File]::Delete($hidden)
        Remove-SetupLeftovers $programs
        [IO.Directory]::Exists((Join-Path $programs $open)) | Should -BeTrue
        Remove-SetupLeftovers (Join-Path $programs $own)
        [IO.Directory]::Exists((Join-Path $programs $open)) | Should -BeFalse
        [IO.Directory]::Delete((Join-Path $programs $link))
        $source = [IO.File]::ReadAllText("$setup/Steps.ps1")
        $source | Should -Match "if \(\`$Phase -ceq 'Check'\) \{ Remove-SetupLeftovers \}"
    }

    It 'keeps every NSIS message box off the unattended path' {
        $lines = [IO.File]::ReadAllLines("$setup/setup.nsi")
        for ($i = 0; $i -lt $lines.Count; $i++) {
            if ($lines[$i] -notmatch '^\s*MessageBox ') { continue }
            # Either skipped for unattended runs, or inside a block reached only by the wizard path.
            $guarded = $lines[$i - 1].Trim() -ceq 'StrCmp $Unattended 1 +2' -or
                ($lines[$i - 1].Trim() -ceq '${AndIf} $Arguments != ""' -and $lines[$i - 2].Trim() -ceq '${If} $Unattended == 0') -or
                ($lines[$i - 2].Trim() -ceq 'Quit' -and $lines[$i - 4].Trim() -ceq '${If} $Unattended == 1')
            $guarded | Should -BeTrue -Because $lines[$i]
        }
    }

    Context 'first tray start after interactive setup' {
        BeforeEach {
            $script:fakePrograms = Join-Path $TestDrive ('Programs' + [guid]::NewGuid().ToString('N'))
            $script:fakeTray = Join-Path $script:fakePrograms 'VERNIMP Agent\tray\vernimp-agent.exe'
            [void](New-Item -ItemType Directory (Split-Path $script:fakeTray))
            [IO.File]::WriteAllBytes($script:fakeTray, [byte[]]@(0))
            $script:states = [Collections.Generic.Queue[int]]::new()
            $script:launches = [Collections.Generic.List[object]]::new()
            $script:shell = [uint32]4242
            $script:launchFails = $false
            function Get-WorkerSystemFolder([string] $Folder) {
                if ($Folder -cne 'ProgramFiles') { throw 'unexpected_folder' }
                return $script:fakePrograms
            }
            function Get-SetupTrayState { if ($script:states.Count) { return $script:states.Dequeue() }; return 0 }
            function Get-SetupTrayShell { return $script:shell }
            function Invoke-SetupDesktopLaunch([uint32] $Shell, [string] $File, [string] $Arguments, [string] $Directory) {
                $script:launches.Add(@{ Shell = $Shell; File = $File; Arguments = $Arguments; Directory = $Directory })
                if ($script:launchFails) { throw 'shell_launch' }
                return $true
            }
        }

        It 'asks the signed-in user''s shell once for the installed tray with the fixed argument and reports a start it saw' {
            foreach ($value in @(0, 0, 1)) { $script:states.Enqueue($value) }
            $result = Start-SetupTray 5
            $result.Tray | Should -BeExactly 'Started'
            $result.ContainsKey('TrayCommand') | Should -BeFalse
            $script:launches.Count | Should -Be 1
            $launch = $script:launches[0]
            $launch.Shell | Should -Be 4242
            $launch.File | Should -BeExactly ([IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell', 'v1.0', 'powershell.exe'))
            $launch.Directory | Should -BeExactly ([Environment]::SystemDirectory)
            $folder = Split-Path $script:fakeTray
            $launch.Arguments | Should -BeExactly ("-NoLogo -NoProfile -NonInteractive -Command `"Start-Process -FilePath '$($script:fakeTray)' -ArgumentList 'tray' -WorkingDirectory '$folder' -NoNewWindow`"")
            $launch.Arguments | Should -Not -Match '(?i)runas|-verb|credential|encodedcommand|executionpolicy|windowstyle'
            # The hidden host receives one fixed Start-Process command: constant strings only, no variables or expressions.
            $inner = $launch.Arguments.Substring($launch.Arguments.IndexOf('-Command "') + 10).TrimEnd('"')
            $tokens = $null; $errors = $null
            $ast = [Management.Automation.Language.Parser]::ParseInput($inner, [ref]$tokens, [ref]$errors)
            $errors | Should -BeNullOrEmpty
            $commands = @($ast.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] }, $true))
            $commands.Count | Should -Be 1
            $commands[0].GetCommandName() | Should -BeExactly 'Start-Process'
            @($ast.FindAll({ param($n) $n -is [Management.Automation.Language.VariableExpressionAst] -or $n -is [Management.Automation.Language.SubExpressionAst] -or $n -is [Management.Automation.Language.ExpandableStringExpressionAst] }, $true)).Count | Should -Be 0
            $values = @($commands[0].CommandElements | Where-Object { $_ -is [Management.Automation.Language.StringConstantExpressionAst] -and $_.StringConstantType -eq 'SingleQuoted' } | ForEach-Object Value)
            $values | Should -Be @($script:fakeTray, 'tray', $folder)
        }

        It 'reports an unconfirmed start truthfully, offers the manual command and never asks twice' {
            $result = Start-SetupTray 0.3
            $result.Tray | Should -BeExactly 'Unconfirmed'
            $result.TrayCommand | Should -BeExactly ('"' + $script:fakeTray + '" tray')
            $script:launches.Count | Should -Be 1
        }

        It 'keeps a failed request from failing setup or repeating it' {
            $script:launchFails = $true
            { $script:result = Start-SetupTray 0.3 } | Should -Not -Throw
            $script:result.Tray | Should -BeExactly 'Failed'
            $script:result.TrayCommand | Should -BeExactly ('"' + $script:fakeTray + '" tray')
            $script:launches.Count | Should -Be 1
            function Get-SetupTrayShell { throw 'shell_unknown' }
            $script:launches.Clear()
            (Start-SetupTray 0.3).Tray | Should -BeExactly 'Failed'
            $script:launches.Count | Should -Be 0
        }

        It 'starts nothing when the tray already runs, the state is unknown or no suitable shell exists' {
            $script:states.Enqueue(1)
            $running = Start-SetupTray 0.3
            $running.Tray | Should -BeExactly 'Running'
            $running.ContainsKey('TrayCommand') | Should -BeFalse
            $script:states.Enqueue(-1)
            (Start-SetupTray 0.3).Tray | Should -BeExactly 'Failed'
            $script:shell = [uint32]0
            $none = Start-SetupTray 0.3
            $none.Tray | Should -BeExactly 'NoDesktop'
            $none.ContainsKey('TrayCommand') | Should -BeFalse
            $script:launches.Count | Should -Be 0
        }

        It 'starts only an existing tray at a path that needs no quoting' {
            [IO.File]::Delete($script:fakeTray)
            $missing = Start-SetupTray 0.3
            $missing.Tray | Should -BeExactly 'Failed'
            $missing.ContainsKey('TrayCommand') | Should -BeFalse
            $script:fakePrograms = "C:\Program Files'; Remove-Item x; '"
            (Start-SetupTray 0.3).ContainsKey('TrayCommand') | Should -BeFalse
            $script:launches.Count | Should -Be 0
        }
    }

    It 'chooses only a non-elevated Explorer in this interactive session' {
        $script:filtered = $true
        function Test-SetupShellFiltered { return $script:filtered }
        function Get-SetupDesktopFacts { return $script:facts }
        $base = @{ Session = 1; Shell = 10; ShellSession = 1; Integrity = 0x2000 }
        $cases = @(
            @(@{}, 10), @(@{ Integrity = 0x1000 }, 10), @(@{ Integrity = 0x3000 }, 0), @(@{ Integrity = 0x4000 }, 0),
            @(@{ Session = 0; ShellSession = 0 }, 0), @(@{ ShellSession = 2 }, 0), @(@{ Shell = 0 }, 0), @(@{ Session = -1 }, 0),
            @(@{ Integrity = -1 }, 10))
        foreach ($case in $cases) {
            $script:facts = $base.Clone()
            foreach ($key in $case[0].Keys) { $script:facts[$key] = $case[0][$key] }
            Get-SetupTrayShell | Should -Be $case[1] -Because ($case[0] | ConvertTo-Json -Compress)
        }
        # Another account's shell that UAC may not filter is never used.
        $script:filtered = $false
        $script:facts = $base.Clone(); $script:facts.Integrity = -1
        Get-SetupTrayShell | Should -Be 0
    }

    It 'checks the tray marker through the compiled helper without changing anything' {
        Initialize-SetupDesktop
        $name = 'Local\VERNIMPSetupTest' + [guid]::NewGuid().ToString('N')
        [Vernimp.Setup.Desktop]::ObjectState($name) | Should -Be 0
        $marker = [Threading.Mutex]::new($false, $name)
        try { [Vernimp.Setup.Desktop]::ObjectState($name) | Should -Be 1 } finally { $marker.Dispose() }
        # The same single-instance name as the tray itself.
        $agent = [IO.File]::ReadAllText("$worker/../../internal/agent/tray_windows.go")
        $agent.Contains('trayInstance{name: `Local\VERNIMPAgentTray`}') | Should -BeTrue
        $state = $steps.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-SetupTrayState'}, $false).Extent.Text
        $state.Contains("ObjectState('Local\VERNIMPAgentTray')") | Should -BeTrue
        # Inspection reads integrity only: no token duplication, impersonation, privilege or permission change.
        $helper = $steps.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Initialize-SetupDesktop'}, $false).Extent.Text
        $helper | Should -Not -Match 'DuplicateToken|ImpersonateLoggedOnUser|CreateProcessWithToken|CreateProcessAsUser|AdjustTokenPrivileges|SetTokenInformation|SetSecurityInfo|WTSQueryUserToken'
        $helper | Should -Match 'OpenProcess\(0x1000, false, process\)'
        $helper | Should -Match 'OpenProcessToken\(handle, 0x0008, out token\)'
    }

    It 'tries the tray once after each successful interactive install and leaves silent setup alone' {
        $text = $steps.Extent.Text
        $body = $text.Substring($text.IndexOf("if (`$Phase -eq 'Define') { return }"))
        @([regex]::Matches($body, 'Add-SetupTrayResult')).Count | Should -Be 4
        $enrol = $body.Substring($body.IndexOf('Set-SetupMarker $identity.Key $adoption'))
        $enrol = $enrol.Substring(0, $enrol.IndexOf('} else {'))
        # A failed service install returns before any tray start.
        $enrol.IndexOf('$identity.ServiceFailed = ') | Should -BeLessThan $enrol.IndexOf('Add-SetupTrayResult')
        $enrol.IndexOf('Clear-SetupMarker') | Should -BeLessThan $enrol.IndexOf('Add-SetupTrayResult')
        $install = $body.Substring($body.IndexOf("if (`$Phase -eq 'Install') {"))
        $install.IndexOf('Clear-SetupMarker') | Should -BeLessThan $install.IndexOf('Add-SetupTrayResult')
        $install | Should -Match ([regex]::Escape('return (Add-SetupTrayResult (Get-SetupDone $directory))'))
        # Check (including the waiting view) never starts anything.
        $check = $body.Substring(0, $body.IndexOf("if (`$Phase -eq 'Enrol') {"))
        # Its part for an uninstalled agent installs only in the phase Return, which the flow test drives.
        $check.Replace('return (Add-SetupTrayResult (Get-SetupDone $directory))', '') | Should -Not -Match 'SetupTray'
        $service = $steps.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Install-SetupService'}, $false).Extent.Text
        $service | Should -Not -Match 'Tray'
        [IO.File]::ReadAllText("$setup/Unattended.ps1") | Should -Not -Match 'SetupTray|SetupDesktop'
    }

    It 'says what happened to the tray, offers a copyable command only when it may not run, and keeps the setup outcome' {
        $folder = Join-Path $TestDrive 'tray-note'
        [void](New-Item -ItemType Directory $folder)
        Copy-Item -LiteralPath "$setup/Wizard.xaml" -Destination $folder
        Copy-Item -LiteralPath "$worker/../../web/brand/icon-192.png" -Destination $folder
        [IO.File]::WriteAllText("$folder/Steps.ps1", "param(`$Phase)`nthrow 'not_used'")
        $exercises = @'
function Read-Block($Block) { return [Windows.Documents.TextRange]::new($Block.ContentStart, $Block.ContentEnd).Text }
$command = '"C:\Program Files\VERNIMP Agent\tray\vernimp-agent.exe" tray'
function Assert-Tray($Result, [string] $Note, [bool] $Offered) {
    Set-SetupResult $Result
    if ($state.ExitCode -ne 0 -or $controls.Tray.Visibility -ne 'Visible') { throw "outcome $($Result.Tray)" }
    if (!$controls.TrayNote.Text.StartsWith($Note)) { throw "note $($Result.Tray): $($controls.TrayNote.Text)" }
    if ($Offered) {
        if ($controls.TrayCommandBox.Visibility -ne 'Visible' -or $controls.TrayCommand.Text -cne $command -or !$controls.TrayCommand.IsReadOnly) { throw "command $($Result.Tray)" }
        if ($controls.TrayNote.Text -notmatch 'press Windows\+R, enter this command and choose OK\.$') { throw "command hint $($Result.Tray)" }
    } elseif ($controls.TrayCommandBox.Visibility -ne 'Collapsed' -or $controls.TrayCommand.Text -cne '' -or $controls.TrayNote.Text -match 'Windows\+R') { throw "no command $($Result.Tray)" }
}
try {
    if ($controls.Tray.Visibility -ne 'Collapsed') { throw 'tray note before install' }
    Assert-Tray @{ Step = 'Done'; Tray = 'Started' } 'Setup started the VERNIMP tray. Its icon is in the notification area' $false
    if ((Read-Block $controls.Intro) -match 'sign-in' -or $controls.Heading.Text -cne 'The agent is installed') { throw 'done text' }
    Assert-Tray @{ Step = 'Done'; Tray = 'Running' } 'The VERNIMP tray is already running.' $false
    Assert-Tray @{ Step = 'Done'; Tray = 'Failed'; TrayCommand = $command } 'Setup could not start the VERNIMP tray. The tray starts at the next Windows sign-in.' $true
    Assert-Tray @{ Step = 'Done'; Tray = 'Failed' } 'Setup could not start the VERNIMP tray. The tray starts at the next Windows sign-in.' $false
    # The last page keeps what an earlier page of the same setup said about the tray. A setup that never started it has only the general note.
    Assert-Tray @{ Step = 'Done' } 'Setup could not start the VERNIMP tray.' $false
    $state.Tray = $null
    Assert-Tray @{ Step = 'Done' } 'The tray starts at the next Windows sign-in.' $false
    Assert-Tray @{ Step = 'Submitted'; Key = ('e' * 64); Name = 'server.example.test'; Address = 'https://worker.example.test:8444/'; Adoption = $true; Sent = $true; Tray = 'Unconfirmed'; TrayCommand = $command } 'Setup asked Windows to start the VERNIMP tray but could not confirm that it is running.' $true
    if ($controls.Heading.Text -cne 'Confirm this computer in VERNIMP' -or $controls.MatchCode.Text -cne 'EEEE EEEE EEEE EEEE') { throw 'submitted identity' }
    Assert-Tray @{ Step = 'Submitted'; Key = ('e' * 64); Name = 'server.example.test'; Address = 'https://worker.example.test:8444/'; Adoption = $true; Sent = $true; Tray = 'NoDesktop'; TrayCommand = $command } 'Setup did not start the VERNIMP tray, because this session has no Windows desktop that runs without administrator rights.' $false
    'success'
} finally { $window.Close() }
'@
        $start = $gui.IndexOf('$ErrorActionPreference')
        $end = $gui.IndexOf('[void]$window.ShowDialog()')
        [IO.File]::WriteAllText("$folder/UI.ps1", '$Program = $null; $SetupFile = $null' + [Environment]::NewLine + $gui.Substring($start, $end - $start) + $exercises)
        $rs = [RunspaceFactory]::CreateRunspace()
        $ps = [PowerShell]::Create()
        try {
            $rs.ApartmentState = 'STA'
            $rs.Open()
            $ps.Runspace = $rs
            [void]$ps.AddCommand("$folder/UI.ps1")
            $ps.Invoke() | Should -BeExactly 'success'
            $ps.HadErrors | Should -BeFalse
        } finally { $ps.Dispose(); $rs.Dispose() }
    }
}
