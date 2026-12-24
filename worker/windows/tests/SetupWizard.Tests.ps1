# No real enrolment, task, registry, service, network or visible window.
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

    It 'validates address, DNS name and SHA-256 before it asks a server or sends anything' {
        $folder = Join-Path $TestDrive 'input'
        function Read-WorkerRoot([string] $File, [string] $Fingerprint) {
            if ($File -cne (Join-Path $folder 'vernimp-root.pem') -or $Fingerprint -cne ('a' * 64)) { throw 'untrusted' }
            return [IO.MemoryStream]::new()
        }
        $script:asked = @()
        function Get-SetupSettings([string] $ServerUrl, [string] $Root, [string] $Folder) { $script:asked += "$ServerUrl $Root"; if ($script:answer) { throw $script:answer } }
        $script:answer = ''
        $fields = @{ Name = 'Worker.Example.test'; Address = ' https://worker.example.test:8444'; Fingerprint = 'AA:' * 31 + 'AA' }
        foreach ($address in @($fields.Address, 'Worker.example.test:8444')) {
            $values = $fields.Clone(); $values.Address = $address
            $result = Get-SetupInput $values $folder
            $result.ServerUrl | Should -BeExactly 'https://worker.example.test:8444/'
            $result.HostName | Should -BeExactly 'worker.example.test'
            $result.RootFile | Should -BeExactly (Join-Path $folder 'vernimp-root.pem')
        }
        $script:asked | Should -BeExactly @("https://worker.example.test:8444/ $('a' * 64)", "https://worker.example.test:8444/ $('a' * 64)")
        $script:asked = @()
        foreach ($bad in @(@{ Address = 'http://worker.example.test' }, @{ Address = 'https://worker.example.test/?a' }, @{ Address = '' },
            @{ Name = 'wrong..example' }, @{ Fingerprint = '0' * 63 }, @{ Fingerprint = '0' * 63 + 'g' }, @{ Fingerprint = '' })) {
            $values = $fields.Clone()
            foreach ($key in $bad.Keys) { $values[$key] = $bad[$key] }
            { Get-SetupInput $values $folder } | Should -Throw
        }
        $script:asked.Count | Should -Be 0
        # Known settings are not asked for again. A server that is not there or is another one says so.
        [void](Get-SetupInput ($fields + @{ Configured = $true }) $folder)
        $script:asked.Count | Should -Be 0
        $script:answer = 'setup_unreachable'
        { Get-SetupInput $fields $folder } | Should -Throw "*can't reach the VERNIMP server at https://worker.example.test:8444/*Nothing was changed*"
        $script:answer = 'setup_unknown'
        { Get-SetupInput $fields $folder } | Should -Throw '*answers, but not with the root certificate*'
    }

    It 'says when Windows blocks the agent, and nothing else is taken for that' {
        $folder = Join-Path $TestDrive 'blocked'; [void](New-Item -ItemType Directory $folder)
        $install = $steps.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Install-SetupService'}, $false).Extent.Text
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

    It 'keeps configured package failures visible instead of switching to manual entry' {
        $text = $steps.Extent.Text
        $text.IndexOf('} elseif ($beside) {') | Should -BeGreaterThan 0
        $text.IndexOf('$failure = ''The server settings of this setup could not be used') | Should -BeLessThan $text.LastIndexOf('Read-SetupConfiguration $beside')
        $text.IndexOf("`$WizardData['RootConfirmed'] -ne `$true") | Should -BeGreaterThan 0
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
    }

    It 'drives the real off-screen WPF form through an isolated runspace without installing' {
        Copy-Item -LiteralPath "$setup/Wizard.xaml" -Destination $TestDrive
        Copy-Item -LiteralPath "$worker/../../web/brand/icon-192.png" -Destination $TestDrive
        $fake = @'
param($Phase)
switch ($Phase) {
    'Check' { return @{ Step = 'Connect'; Name = 'server.example.test' } }
    'Enrol' {
        if ($WizardData.Code -isnot [Security.SecureString]) { throw 'expected_secure' }
        return @{ Step = 'Review'; Key = ('a' * 64); Name = $WizardData.Name; Address = $WizardData.Address }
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
    if (!$state.Handle.AsyncWaitHandle.WaitOne(15000)) { throw 'runspace timeout' }
    Complete-SetupStep
}
try {
    Invoke-Stage 'Check'
    if ($controls.ServerName.Text -cne 'server.example.test') { throw 'incorrect prefill' }
    if ($controls.Manual.Visibility -ne 'Visible' -or $controls.Configured.Visibility -ne 'Collapsed') { throw 'manual mode' }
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

    It 'shows a configured package read-only and requires root confirmation before enrolling' {
        $folder = Join-Path $TestDrive 'configured'
        [void](New-Item -ItemType Directory $folder)
        Copy-Item -LiteralPath "$setup/Wizard.xaml" -Destination $folder
        Copy-Item -LiteralPath "$worker/../../web/brand/icon-192.png" -Destination $folder
        $fake = @'
param($Phase)
switch ($Phase) {
    'Check' {
        if ($WizardData.SetupFile -cne 'C:\Setup\vernimp-setup.json') { throw 'missing_setup_file' }
        return @{ Step = 'Connect'; Name = 'server.example.test'; Configured = @{ ServerUrl = 'https://worker.example.test:8444/'; Fingerprint = ('b' * 64) } }
    }
    'Enrol' {
        if (!$WizardData.Configured -or $WizardData.RootConfirmed -ne $true -or $WizardData.ContainsKey('File')) { throw 'configured_fields' }
        if ($WizardData.Address -cne 'https://worker.example.test:8444/' -or $WizardData.Fingerprint -cne ('b' * 64)) { throw 'configured_values' }
        if ($WizardData.Code -isnot [Security.SecureString]) { throw 'expected_secure' }
        return @{ Step = 'Review'; Key = ('a' * 64); Name = $WizardData.Name; Address = $WizardData.Address }
    }
}
'@
        [IO.File]::WriteAllText("$folder/Steps.ps1", $fake)
        $exercises = @'
function Invoke-Stage($phase) {
    Start-SetupStep $phase
    if (!$state.Handle.AsyncWaitHandle.WaitOne(15000)) { throw 'runspace timeout' }
    Complete-SetupStep
}
try {
    Invoke-Stage 'Check'
    if ($controls.Configured.Visibility -ne 'Visible' -or $controls.Manual.Visibility -ne 'Collapsed' -or $controls.ManualRoot.Visibility -ne 'Collapsed') { throw 'configured layout' }
    if (!$controls.ConfiguredUrl.IsReadOnly -or !$controls.ConfiguredRoot.IsReadOnly) { throw 'editable configuration' }
    if ($controls.ConfiguredUrl.Text -cne 'https://worker.example.test:8444/' -or $controls.ConfiguredRoot.Text -cne ('b' * 64)) { throw 'configured values' }
    if ($controls.Action.IsEnabled) { throw 'enroll before confirmation' }
    $controls.RootConfirmed.IsChecked = $true
    if (!$controls.Action.IsEnabled) { throw 'confirmation ignored' }
    $controls.RootConfirmed.IsChecked = $false
    if ($controls.Action.IsEnabled) { throw 'unconfirmed enroll' }
    $controls.RootConfirmed.IsChecked = $true
    $controls.Address.Text = 'https://attacker.example.test'
    Invoke-Stage 'Enrol'
    if ($controls.Review.Visibility -ne 'Visible' -or $controls.Action.IsEnabled) { throw 'host review gate' }
    'success'
} finally { $window.Close() }
'@
        $start = $gui.IndexOf('$ErrorActionPreference')
        $end = $gui.IndexOf('[void]$window.ShowDialog()')
        $prefix = '$Program = $null; $SetupFile = ''C:\Setup\vernimp-setup.json''' + [Environment]::NewLine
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
    'Check' { return @{ Step = 'Connect'; Name = 'server.example.test' } }
    'Enrol' {
        if ($WizardData.Code -isnot [Security.SecureString] -or $WizardData.Code.Length -ne 0) { throw 'expected_blank' }
        return @{ Step = 'Submitted'; Key = ('a' * 64); Name = $WizardData.Name; Address = $WizardData.Address; Adoption = $true; Sent = $true }
    }
}
'@
        [IO.File]::WriteAllText("$folder/Steps.ps1", $fake)
        $exercises = @'
function Invoke-Stage($phase) {
    Start-SetupStep $phase
    if (!$state.Handle.AsyncWaitHandle.WaitOne(15000)) { throw 'runspace timeout' }
    Complete-SetupStep
}
try {
    Invoke-Stage 'Check'
    if ($controls.Action.Content -cne 'Ask to join') { throw 'blank label' }
    $controls.Code.Password = 'x'
    if ($controls.Action.Content -cne 'Connect with code') { throw 'code label' }
    $controls.Code.Clear()
    if ($controls.Action.Content -cne 'Ask to join') { throw 'cleared label' }
    $controls.Address.Text = 'https://worker.example.test:8444'
    Invoke-Stage 'Enrol'
    # Submitted: the service is installed and claims in the background. Nothing waits in setup.
    if ($controls.Heading.Text -cne 'Request sent' -or $controls.Key.Text -cne ('a' * 64)) { throw 'adoption submitted' }
    if ($controls.MatchCode.Text -cne 'AAAA AAAA AAAA AAAA' -or !$controls.MatchCode.IsReadOnly) { throw 'match code' }
    if ($controls.Action.Visibility -ne 'Collapsed' -or $controls.ServiceStep.Visibility -ne 'Collapsed') { throw 'nothing left to do' }
    if ($state.ExitCode -ne 0 -or !$controls.CloseSetup.IsEnabled -or $controls.CloseSetup.Content -cne 'Close' -or $state.Busy) { throw 'close at once' }
    if ($controls.Mode.Text -notlike 'Inspect only.*') { throw 'mode' }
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
    'Check' { return @{ Step = 'Connect'; Name = 'server.example.test' } }
    'Enrol' {
        if ($WizardData.Name -ceq 'unknown.example.test') { return @{ Step = 'Submitted'; Key = ('c' * 64); Name = $WizardData.Name; Address = 'https://worker.example.test:8444/'; Adoption = $true; Sent = $false } }
        return @{ Step = 'Review'; Key = ('d' * 64); Name = $WizardData.Name; Address = 'https://worker.example.test:8444/'; Adoption = $true; ServiceFailed = 'The Windows service could not be installed. Do not send a second request.' }
    }
    'Install' {
        if ($WizardData.Key -cne ('d' * 64)) { throw 'reviewed_key' }
        return @{ Step = 'Submitted'; Key = ('d' * 64); Name = 'retry.example.test'; Address = 'https://worker.example.test:8444/'; Adoption = $true; Sent = $true }
    }
}
'@)
        $exercises = @'
function Invoke-Stage($phase) {
    Start-SetupStep $phase
    if (!$state.Handle.AsyncWaitHandle.WaitOne(15000)) { throw 'runspace timeout' }
    Complete-SetupStep
}
try {
    Invoke-Stage 'Check'
    $controls.Address.Text = 'https://worker.example.test:8444'
    $controls.ServerName.Text = 'unknown.example.test'
    Invoke-Stage 'Enrol'
    if ($controls.Heading.Text -cne 'The request may have been sent' -or $controls.Intro.Text -notmatch 'Do not run setup again or send a second request') { throw 'unknown outcome' }
    if ($controls.Action.Visibility -ne 'Collapsed' -or $state.ExitCode -ne 0) { throw 'unknown outcome actions' }
    'success'
} finally { $window.Close() }
'@
        $retry = @'
function Invoke-Stage($phase) {
    Start-SetupStep $phase
    if (!$state.Handle.AsyncWaitHandle.WaitOne(15000)) { throw 'runspace timeout' }
    Complete-SetupStep
}
try {
    Invoke-Stage 'Check'
    $controls.Address.Text = 'https://worker.example.test:8444'
    $controls.ServerName.Text = 'retry.example.test'
    Invoke-Stage 'Enrol'
    if ($controls.Heading.Text -cne 'Request sent' -or $controls.Status.Text -notmatch 'could not be installed.*Do not send a second request') { throw 'service failure' }
    if ($controls.Action.Content -cne 'Install service' -or !$controls.Action.IsEnabled -or $controls.Checked.Visibility -ne 'Collapsed') { throw 'retry offered' }
    if ($state.Next -cne 'Install' -or $controls.MatchCode.Text -cne 'DDDD DDDD DDDD DDDD') { throw 'retry state' }
    Invoke-Stage 'Install'
    if ($controls.Heading.Text -cne 'Request sent' -or $controls.Action.Visibility -ne 'Collapsed' -or $state.ExitCode -ne 0) { throw 'retry submitted' }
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
return @{ Step = 'Waiting'; Key = ('b' * 64); Name = 'server.example.test'; Address = 'https://worker.example.test:8444/'; Adoption = $true }
'@)
        $exercises = @'
try {
    Start-SetupStep 'Check'
    if (!$state.Handle.AsyncWaitHandle.WaitOne(15000)) { throw 'runspace timeout' }
    Complete-SetupStep
    if ($controls.Heading.Text -cne 'Waiting for approval in Agents' -or $controls.Key.Text -cne ('b' * 64)) { throw 'waiting view' }
    if ($controls.MatchCode.Text -cne 'BBBB BBBB BBBB BBBB') { throw 'waiting match code' }
    if ($controls.Action.Visibility -ne 'Collapsed' -or $controls.ServiceStep.Visibility -ne 'Collapsed' -or $controls.Connect.Visibility -ne 'Collapsed') { throw 'waiting actions' }
    if ($controls.Review.Visibility -ne 'Visible' -or $controls.Mode.Text -notlike 'Inspect only.*' -or !$controls.Key.IsReadOnly) { throw 'waiting details' }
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
        $check = $part.IndexOf("if (`$Phase -ceq 'Check') { return `$update }")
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
try {
    Start-SetupStep 'Check'
    if (!$state.Handle.AsyncWaitHandle.WaitOne(15000)) { throw 'runspace timeout' }
    Complete-SetupStep
    if ($controls.Heading.Text -cne 'Update the agent on this computer' -or $controls.Intro.Text -notlike '*1.1.42*1.1.43*') { throw 'update view' }
    if ($controls.Action.Content -cne 'Update agent' -or !$controls.Action.IsEnabled -or $controls.Action.Visibility -ne 'Visible') { throw 'update action' }
    if ($controls.Connect.Visibility -ne 'Collapsed' -or $state.ExitCode -eq 0) { throw 'update not done yet' }
    Set-SetupResult @{ Step = 'Update'; From = ''; To = '1.1.43' }
    if ($controls.Intro.Text -notlike 'An older version of the VERNIMP Agent is installed.*1.1.43*') { throw 'update without a version' }
    Start-SetupStep $state.Next
    if (!$state.Handle.AsyncWaitHandle.WaitOne(15000)) { throw 'runspace timeout' }
    Complete-SetupStep
    if ($controls.Adcs.Visibility -ne 'Visible' -or $controls.Status.Text -cne 'The agent was updated to version 1.1.43.') { throw 'updated view' }
    if ($state.Next -cne 'AllowAdcs' -or $state.ExitCode -ne 0) { throw 'updated state' }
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

    It 'knows a package of another server by its root and its address together' {
        $kept = @{ Address = 'https://old.example.test:8444/'; Roots = @(('a' * 64), ('b' * 64)) }
        $package = { param($url, $root) @{ ServerUrl = $url; Fingerprint = $root } }
        Test-SetupOtherServer $kept (& $package 'https://new.example.test:8444/' ('c' * 64)) | Should -BeTrue
        # A new address of the same server, its other root, and a new root at the same address stay.
        Test-SetupOtherServer $kept (& $package 'https://new.example.test:8444/' ('b' * 64)) | Should -BeFalse
        Test-SetupOtherServer $kept (& $package 'https://old.example.test:8444/' ('c' * 64)) | Should -BeFalse
        Test-SetupOtherServer $kept $null | Should -BeFalse
        Test-SetupOtherServer $null (& $package 'https://new.example.test:8444/' ('c' * 64)) | Should -BeFalse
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
        function Clear-WorkerSecrets {}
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
            }
            $script:answer = 401
            Test-SetupKeyRefused 'none' | Should -BeTrue
            # Asking renews nothing: the server refuses this body after it has checked the key.
            $script:asked | Should -BeExactly $(if ($client) { 'renew:check' } else { 'claim:receipt' })
        }
    }

    It 'finds the kept agent, removes it only on request and installs it again for the same server' {
        $folder = Join-Path $TestDrive 'kept-agent'
        [void](New-Item -ItemType Directory $folder)
        $text = [IO.File]::ReadAllText("$setup/Steps.ps1")
        $define = "if (`$Phase -eq 'Define') { return }"
        $text.Contains($define) | Should -BeTrue
        # Everything that touches this computer is replaced. The decisions are the real ones.
        [IO.File]::WriteAllText("$folder/Steps.ps1", $text.Replace($define, @'
function Note([string] $What) { [IO.File]::AppendAllText((Join-Path $PSScriptRoot 'calls.txt'), $What + ';') }
function Test-Flag([string] $Name) { return [IO.File]::Exists((Join-Path $PSScriptRoot $Name)) }
function Assert-WorkerAdmin {}
function Assert-WorkerRuntime {}
function Assert-WorkerInstallationPolicy {}
function Get-WorkerDirectory { return (Join-Path $PSScriptRoot 'state') }
function Get-WorkerLocalService { return (Test-Flag 'service') }
function Get-OwnedWorkerTask { if (Test-Flag 'task') { return @{} } }
function Get-WorkerSystemFolder { return $PSScriptRoot }
function Get-WorkerLocalFqdn { return 'server.example.test' }
function Initialize-WorkerTls {}
function Get-SetupKept { if (Test-Flag 'damaged') { return $null }; if (Test-Flag 'state\identity.json') { return @{ Name = 'server.example.test'; Address = 'https://old.example.test:8444/'; Roots = @('a' * 64) } } }
function Read-SetupConfiguration { if (Test-Flag 'broken') { throw 'setup_file' }; return @{ ServerUrl = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'url')); Fingerprint = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'root')) } }
function Get-SetupSettings([string] $ServerUrl) { Note "load $ServerUrl"; if (Test-Flag 'load') { throw [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'load')) }; return @{ ServerUrl = $ServerUrl; Fingerprint = 'b' * 64 } }
function Test-SetupKeyRefused { return (Test-Flag 'refused') }
function Remove-SetupWorker { Note 'remove'; if (Test-Flag 'stuck') { throw 'worker_removal_failed' }; return 'One change was not settled.' }
function Install-SetupService { Note 'install'; if (Test-Flag 'blocked') { throw 'service_blocked' } }
function Add-SetupTrayResult($Result) { return $Result }
function Get-SetupUpdate { return @{ Step = 'Update'; From = '1.1.42'; To = '1.1.43' } }
foreach ($name in @('Submit-SetupEnrolment','Set-SetupMarker','Clear-SetupMarker','Set-SetupLdapsConsent','Set-SetupAdcsConsent','Stop-WorkerTask','Suspend-WorkerTask','Unregister-WorkerTask','Remove-WorkerIdentity','Save-WorkerPending')) {
    Set-Item "function:$name" ([scriptblock]::Create("Note '$name'"))
}
'@ + [Environment]::NewLine + $define))
        foreach ($name in @('Windows','Wire','State','Clock')) { [IO.File]::WriteAllText("$folder/$name.ps1", '') }
        [void](New-Item -ItemType Directory "$folder/state")
        $set = { param($name, $value) [IO.File]::WriteAllText("$folder/$name", $value) }
        $run = {
            param([string] $phase, [hashtable] $data)
            [IO.File]::Delete("$folder/calls.txt")
            $WizardData = $data
            & "$folder/Steps.ps1" -Phase $phase
        }
        $calls = { if ([IO.File]::Exists("$folder/calls.txt")) { [IO.File]::ReadAllText("$folder/calls.txt") } else { '' } }
        & $set 'state/identity.json' '{}'
        & $set 'url' 'https://new.example.test:8444/'
        & $set 'root' ('b' * 64)
        $package = @{ SetupFile = 'C:\Setup\vernimp-setup.json' }

        # The name of the setup decides, also when an old file is beside it. An agent of another server or of another
        # customer at the same address stays as it is, and no server is asked, so it does not matter what one says.
        $byName = @{ Program = 'C:\Setup\VERNIMP-Setup_new.example.test_8444_' + ('b' * 16) + '.exe'; SetupFile = $package.SetupFile }
        $shared = @{ Program = 'C:\Setup\VERNIMP-Setup_old.example.test_8444_' + ('b' * 16) + '.exe'; SetupFile = $package.SetupFile }
        & $set 'refused' ''
        foreach ($service in @($true, $false)) {
            if ($service) { & $set 'service' '' } else { [IO.File]::Delete("$folder/service") }
            foreach ($data in @($byName, $shared)) {
                $result = & $run 'Check' $data
                $result.Step | Should -BeExactly 'Other'
                $result.Address | Should -BeExactly 'https://old.example.test:8444/'
                $result.Root | Should -BeExactly ('a' * 64)
                $result.ContainsKey('Configured') | Should -BeFalse
                & $calls | Should -BeExactly ''
            }
            $result.Server | Should -BeExactly $result.Address
            $result.SetupRoot | Should -BeExactly ('b' * 16)
        }
        [IO.File]::Delete("$folder/refused")
        # The agent here belongs to that server: it is shown as before, also when the server is not there.
        & $set 'load' 'setup_unreachable'
        foreach ($service in @($true, $false)) {
            if ($service) { & $set 'service' '' } else { [IO.File]::Delete("$folder/service") }
            (& $run 'Check' @{ Program = 'C:\Setup\VERNIMP-Setup_new.example.test_8444_' + ('a' * 16) + '.exe' }).Step | Should -BeExactly $(if ($service) { 'Update' } else { 'Return' })
        }
        [IO.File]::Delete("$folder/load")
        & $set 'broken' ''
        [IO.File]::Delete("$folder/broken")
        # On a new computer, and after the server is there again.
        [IO.Directory]::Move("$folder/state", "$folder/away")
        & $set 'load' 'setup_unreachable'
        (& $run 'Check' $byName).Step | Should -BeExactly 'Unreachable'
        [IO.File]::Delete("$folder/load")
        $result = & $run 'Check' $byName
        $result.Step | Should -BeExactly 'Connect'
        $result.Configured.ServerUrl | Should -BeExactly 'https://new.example.test:8444/'
        # Another name: the file beside it, or both values from the person.
        (& $run 'Check' @{ Program = 'C:\Setup\VERNIMP-Setup.exe'; SetupFile = $package.SetupFile }).Configured.ServerUrl | Should -BeExactly 'https://new.example.test:8444/'
        $result = & $run 'Check' @{ Program = 'C:\Setup\VERNIMP-Setup.exe' }
        $result.Step | Should -BeExactly 'Connect'
        $result['Configured'] | Should -BeNullOrEmpty
        # A damaged name is no deliberate one: setup asks instead of taking a file that can be left from before.
        foreach ($damaged in @(('VERNIMP-Setup_new.example.test_8444_' + 'b' * 15), 'VERNIMP-Setup_new.example.test', 'vernimp-setup_')) {
            $result = & $run 'Check' @{ Program = "C:\Setup\$damaged.exe"; SetupFile = $package.SetupFile }
            $result.Step | Should -BeExactly 'Connect'
            $result['Configured'] | Should -BeNullOrEmpty
        }
        # The download for an address that is too long for a name, on a new computer: setup asks for both values.
        $unknown = @('VERNIMP-Setup-Manual.exe', 'VERNIMP-Setup-Manual (1).exe', 'vernimp-setup-manual - Copy.exe', ('VERNIMP-Setup_new.example.test_8444_' + 'b' * 15 + '.exe'), 'VERNIMP-Setup_new.example.test.exe')
        foreach ($download in $unknown) {
            $result = & $run 'Check' @{ Program = "C:\Setup\$download"; SetupFile = $package.SetupFile }
            $result.Step | Should -BeExactly 'Connect'
            $result['Configured'] | Should -BeNullOrEmpty
        }
        [IO.Directory]::Move("$folder/away", "$folder/state")
        # Such a setup does not know its server. Whatever is left of an agent here, it says so and only closes.
        foreach ($here in @('service', 'service refused', 'service damaged', 'task', 'task kept', 'kept', 'kept refused', 'damaged', 'service task kept refused')) {
            $has = $here -split ' '
            foreach ($flag in @('service', 'task', 'refused', 'damaged')) { if ($flag -cin $has) { & $set $flag '' } else { [IO.File]::Delete("$folder/$flag") } }
            $gone = $here -ceq 'service' -or $here -ceq 'task' # without any state
            if ($gone) { [IO.Directory]::Move("$folder/state", "$folder/away") }
            foreach ($download in $unknown) {
                foreach ($file in @($package.SetupFile, $null)) {
                    $result = & $run 'Check' @{ Program = "C:\Setup\$download"; SetupFile = $file }
                    "$here, $download`: $($result.Step) $(@($result.Keys | Sort-Object) -join ',') $(& $calls)" | Should -BeExactly "$here, $download`: Failure Message,Step "
                    $result.Message | Should -Match 'has or had a VERNIMP agent\..*nothing was changed\.'
                }
            }
            if ($gone) { [IO.Directory]::Move("$folder/away", "$folder/state") }
        }
        foreach ($flag in @('service', 'task', 'refused', 'damaged')) { [IO.File]::Delete("$folder/$flag") }

        # A package of another server asks first, with and without the service, before any update.
        foreach ($service in @($true, $false)) {
            if ($service) { & $set 'service' '' } else { [IO.File]::Delete("$folder/service") }
            $result = & $run 'Check' $package
            $result.Step | Should -BeExactly 'Move'
            $result.From | Should -BeExactly 'https://old.example.test:8444/'
            & $calls | Should -BeExactly ''
        }
        $moved = & $run 'Move' @{ Configured = $result.Configured }
        $moved.Step | Should -BeExactly 'Connect'
        $moved.Configured.ServerUrl | Should -BeExactly 'https://new.example.test:8444/'
        $moved.Message | Should -BeExactly 'One change was not settled.'
        & $calls | Should -BeExactly 'remove;'
        & $set 'stuck' ''
        (& $run 'Move' @{ Configured = $result.Configured }).Message | Should -Match 'could not be removed completely'
        [IO.File]::Delete("$folder/stuck")
        # A package of the agent's own server never removes anything.
        (& $run 'Move' @{ Configured = @{ ServerUrl = 'https://new.example.test:8444/'; Fingerprint = ('a' * 64) } }).Step | Should -BeExactly 'Failure'
        & $calls | Should -BeExactly ''
        & $set 'root' ('a' * 64)
        # Its own server no longer accepts it: setup offers a new start, with and without the service.
        & $set 'refused' ''
        foreach ($service in @($true, $false)) {
            if ($service) { & $set 'service' '' } else { [IO.File]::Delete("$folder/service") }
            $result = & $run 'Check' $package
            $result.Step | Should -BeExactly 'Again'
            $result.Address | Should -BeExactly 'https://old.example.test:8444/'
            & $calls | Should -BeExactly ''
        }
        (& $run 'Move' @{ Configured = $result.Configured }).Step | Should -BeExactly 'Connect'
        & $calls | Should -BeExactly 'remove;'
        [IO.File]::Delete("$folder/refused")
        foreach ($data in @($package, @{})) {
            $result = & $run 'Check' $data
            $result.Step | Should -BeExactly 'Return'
            $result.Address | Should -BeExactly 'https://old.example.test:8444/'
        }
        (& $run 'Return' @{}).Step | Should -BeExactly 'Done'
        & $calls | Should -BeExactly 'install;'
        & $set 'blocked' ''
        (& $run 'Return' @{}).Message | Should -Match 'refused to start the VERNIMP Agent: access denied.*Microsoft Defender can be the reason.*Then run setup again'
        [IO.File]::Delete("$folder/blocked")
        & $set 'service' ''
        (& $run 'Check' $package).Step | Should -BeExactly 'Update'
        # A damaged package next to a working agent still shows that agent.
        & $set 'broken' ''
        (& $run 'Check' $package).Step | Should -BeExactly 'Update'
        (& $run 'Return' @{}).Step | Should -BeExactly 'Failure'
    }

    It 'connects this computer to another server only after a click, and installs an uninstalled agent again' {
        $folder = Join-Path $TestDrive 'other-server'
        [void](New-Item -ItemType Directory $folder)
        Copy-Item -LiteralPath "$setup/Wizard.xaml" -Destination $folder
        Copy-Item -LiteralPath "$worker/../../web/brand/icon-192.png" -Destination $folder
        [IO.File]::WriteAllText("$folder/Steps.ps1", @'
param($Phase)
$new = @{ ServerUrl = 'https://new.example.test:8444/'; Fingerprint = ('b' * 64) }
switch ($Phase) {
    'Check' { return @{ Step = 'Move'; Name = 'server.example.test'; From = 'https://old.example.test:8444/'; Configured = $new } }
    'Move' {
        if ($WizardData.Configured.Fingerprint -cne ('b' * 64)) { throw 'other_package' }
        return @{ Step = 'Connect'; Name = 'server.example.test'; Configured = $WizardData.Configured; Message = 'One change was not settled.' }
    }
    'Return' { return @{ Step = 'Done' } }
}
'@)
        $exercises = @'
function Invoke-Stage($phase) {
    Start-SetupStep $phase
    if (!$state.Handle.AsyncWaitHandle.WaitOne(15000)) { throw 'runspace timeout' }
    Complete-SetupStep
}
try {
    Invoke-Stage 'Check'
    if ($controls.Move.Visibility -ne 'Visible' -or $controls.Connect.Visibility -ne 'Collapsed' -or $controls.Action.IsDefault) { throw 'move page' }
    if ($controls.MoveFrom.Text -cne 'https://old.example.test:8444/' -or $controls.MoveTo.Text -cne 'https://new.example.test:8444/') { throw 'both servers' }
    if ($state.Next -cne 'Move' -or !$controls.Action.IsEnabled) { throw 'move action' }
    Invoke-Stage $state.Next
    if ($controls.Move.Visibility -ne 'Collapsed' -or $controls.Connect.Visibility -ne 'Visible') { throw 'connect page' }
    if ($controls.ConfiguredUrl.Text -cne 'https://new.example.test:8444/' -or $state.Next -cne 'Enrol') { throw 'connect values' }
    if ($controls.Action.Content -cne 'Ask to join' -or $controls.Action.IsEnabled) { throw 'root not confirmed' }
    if ($controls.Status.Text -cne 'One change was not settled.') { throw 'open change' }
    Set-SetupResult @{ Step = 'Again'; Name = 'server.example.test'; Address = 'https://old.example.test:8444/'; Configured = $null }
    if ($state.Next -cne 'Move' -or $controls.Action.Content -cne 'Connect again' -or $controls.Action.IsDefault -or $null -ne $state.Moving) { throw 'again page' }
    Set-SetupResult @{ Step = 'Unreachable'; Message = 'No server.' }
    if ($state.Next -cne 'Check' -or $controls.Action.Content -cne 'Try again' -or !$controls.Action.IsEnabled -or $controls.Intro.Text -cne 'No server.' -or $state.ExitCode -eq 0) { throw 'unreachable page' }
    Invoke-Stage $state.Next
    if ($controls.Move.Visibility -ne 'Visible' -or $controls.Status.Text) { throw 'tried again' }
    Set-SetupResult @{ Step = 'Other'; Address = 'https://old.example.test:8444/'; Root = ('a' * 64); Server = 'https://new.example.test:8444/'; SetupRoot = ('b' * 16) }
    # Only Close is left: no comparison and no way to remove the agent from here.
    foreach ($name in @('Action','Move','Connect','Review','Ldaps','Adcs')) { if ($controls[$name].Visibility -ne 'Collapsed') { throw "other page: $name" } }
    foreach ($word in @('https://old.example.test:8444/', ('a' * 64), 'https://new.example.test:8444/', ('b' * 16), 'The agent on this computer trusts another root certificate than this setup. Nothing was changed.', 'it takes the new root by itself after contact', 'run this setup again later', '"Windows: remove the agent completely"')) { if (!$controls.Intro.Text.Contains($word)) { throw "other text: $word" } }
    # A new root of its own server looks the same: setup claims nothing about the owner and names no way to delete before the harmless one.
    foreach ($word in @('Uninstall', 'belongs to another', 'agent of another', 'another customer of')) { if (($controls.Heading.Text + $controls.Intro.Text).Contains($word)) { throw "other claim: $word" } }
    if ($controls.Intro.Text.IndexOf('by itself') -gt $controls.Intro.Text.IndexOf('remove the agent')) { throw 'other order' }
    if ($state.ExitCode -ne 2 -or $controls.CloseSetup.Content -cne 'Close') { throw 'other end' }
    $controls.Action.Visibility = 'Visible'
    Set-SetupResult @{ Step = 'Return'; Name = 'server.example.test'; Address = 'https://old.example.test:8444/' }
    if ($state.Next -cne 'Return' -or $controls.Action.Content -cne 'Install agent') { throw 'return page' }
    if ($controls.Intro.Text -cnotlike '*server.example.test kept its access to https://old.example.test:8444/*') { throw 'return text' }
    Invoke-Stage $state.Next
    if ($state.ExitCode -ne 0 -or $controls.Heading.Text -cne 'Windows service installed') { throw 'installed again' }
    'success'
} finally { $window.Close() }
'@
        $start = $gui.IndexOf('$ErrorActionPreference')
        $end = $gui.IndexOf('[void]$window.ShowDialog()')
        [IO.File]::WriteAllText("$folder/UI.ps1", '$Program = $null; $SetupFile = ''C:\Setup\vernimp-setup.json''' + [Environment]::NewLine + $gui.Substring($start, $end - $start) + $exercises)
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
        $gui.Contains('param([string] $SetupFile, [string] $Program)') | Should -BeTrue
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
        $install | Should -Match ([regex]::Escape("return (Add-SetupTrayResult @{ Step = 'Done' })"))
        # Check (including the waiting view) never starts anything.
        $check = $body.Substring(0, $body.IndexOf("if (`$Phase -eq 'Enrol') {"))
        # Its part for an uninstalled agent installs only in the phase Return, which the flow test drives.
        $check.Replace("return (Add-SetupTrayResult @{ Step = 'Done' })", '') | Should -Not -Match 'SetupTray'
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
$command = '"C:\Program Files\VERNIMP Agent\tray\vernimp-agent.exe" tray'
function Assert-Tray($Result, [string] $Note, [bool] $Offered) {
    Set-SetupResult $Result
    if ($state.ExitCode -ne 0 -or $controls.Tray.Visibility -ne 'Visible') { throw "outcome $($Result.Tray)" }
    if (!$controls.TrayNote.Text.StartsWith($Note)) { throw "note $($Result.Tray): $($controls.TrayNote.Text)" }
    if ($Offered) {
        if ($controls.TrayCommand.Visibility -ne 'Visible' -or $controls.TrayCommand.Text -cne $command -or !$controls.TrayCommand.IsReadOnly) { throw "command $($Result.Tray)" }
        if ($controls.TrayNote.Text -notmatch 'press Windows\+R, enter this command and choose OK\.$') { throw "command hint $($Result.Tray)" }
    } elseif ($controls.TrayCommand.Visibility -ne 'Collapsed' -or $controls.TrayCommand.Text -cne '' -or $controls.TrayNote.Text -match 'Windows\+R') { throw "no command $($Result.Tray)" }
}
try {
    if ($controls.Tray.Visibility -ne 'Collapsed') { throw 'tray note before install' }
    Assert-Tray @{ Step = 'Done'; Tray = 'Started' } 'Setup started the VERNIMP tray. Its icon is in the notification area' $false
    if ($controls.Intro.Text -match 'sign-in' -or $controls.Heading.Text -cne 'Windows service installed') { throw 'done text' }
    Assert-Tray @{ Step = 'Done'; Tray = 'Running' } 'The VERNIMP tray is already running.' $false
    Assert-Tray @{ Step = 'Done'; Tray = 'Failed'; TrayCommand = $command } 'Setup could not start the VERNIMP tray. The tray starts at the next Windows sign-in.' $true
    Assert-Tray @{ Step = 'Done'; Tray = 'Failed' } 'Setup could not start the VERNIMP tray. The tray starts at the next Windows sign-in.' $false
    Assert-Tray @{ Step = 'Done' } 'The tray starts at the next Windows sign-in.' $false
    Assert-Tray @{ Step = 'Submitted'; Key = ('e' * 64); Name = 'server.example.test'; Address = 'https://worker.example.test:8444/'; Adoption = $true; Sent = $true; Tray = 'Unconfirmed'; TrayCommand = $command } 'Setup asked Windows to start the VERNIMP tray but could not confirm that it is running.' $true
    if ($controls.Heading.Text -cne 'Request sent' -or $controls.MatchCode.Text -cne 'EEEE EEEE EEEE EEEE') { throw 'submitted identity' }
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
