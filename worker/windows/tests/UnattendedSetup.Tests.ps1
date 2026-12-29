# Unattended setup, the protected code file and adoption requests. No real enrolment, task,
# registry, service, network or elevated process: every machine step is a local fake.
BeforeAll { Set-StrictMode -Version 3 }
Describe 'Windows service script policy' {
    BeforeAll { . "$PSScriptRoot/../Windows.ps1" }

    It 'uses the service scopes and the measured Windows default even with inherited Process Bypass' {
        # Machine policy, SYSTEM user policy, SYSTEM current user, local machine, Windows default, expected.
        $u = 'Undefined'
        foreach ($case in @(
            @($u,$u,$u,'Restricted','RemoteSigned','Restricted'),
            @($u,$u,$u,'AllSigned','RemoteSigned','AllSigned'),
            @($u,$u,$u,$u,'Restricted','Restricted'),
            @($u,$u,$u,$u,'RemoteSigned','RemoteSigned'),
            @($u,$u,$u,$u,'Unrestricted','Unrestricted'),
            @($u,$u,$u,'RemoteSigned','Restricted','RemoteSigned'),
            @($u,$u,'AllSigned','Bypass','RemoteSigned','AllSigned'),
            @($u,'Restricted','Bypass','RemoteSigned','RemoteSigned','Restricted'),
            @('RemoteSigned','Restricted','AllSigned','Restricted','Restricted','RemoteSigned'),
            @('AllSigned',$u,$u,'Unrestricted','RemoteSigned','AllSigned')
        )) {
            $scopes = @{ MachinePolicy = $case[0]; SystemUserPolicy = $case[1]; SystemCurrentUser = $case[2]; LocalMachine = $case[3]; Default = $case[4]
                Process = 'Bypass'; CurrentUser = 'AllSigned'; UserPolicy = 'Unrestricted' }
            Get-WorkerServicePolicy $scopes | Should -BeExactly $case[5]
        }
        $scopes.MachinePolicy = 'unexpected'
        { Get-WorkerServicePolicy $scopes } | Should -Throw '*policy_unavailable*'
    }

    It 'asks Windows PowerShell for the machine scopes and the default, not for the inherited Bypass' {
        function Invoke-PolicyChild {
            param([switch] $NoProfile, [switch] $NonInteractive, [string] $Command)
            if (!$NoProfile -or !$NonInteractive -or $args.Count) { throw 'unexpected invocation' }
            if ($Command -notlike 'Remove-Item Env:PSExecutionPolicyPreference *; Get-ExecutionPolicy -Scope MachinePolicy; Get-ExecutionPolicy -Scope LocalMachine; Get-ExecutionPolicy -Scope UserPolicy; Get-ExecutionPolicy -Scope CurrentUser; Get-ExecutionPolicy') { throw 'unexpected policy probe' }
            return $answer
        }
        function Get-WorkerServicePolicy($Scopes) { return $Scopes }
        $LASTEXITCODE = 0
        $answer = 'Restricted','RemoteSigned','Undefined','Undefined','Restricted'
        $scopes = Read-WorkerServicePolicy 'Invoke-PolicyChild'
        $scopes.MachinePolicy | Should -BeExactly 'Restricted'
        $scopes.LocalMachine | Should -BeExactly 'RemoteSigned'
        # The machine policy keeps this away from the registry of the computer that runs the test.
        foreach ($case in @(@('Undefined','Undefined','RemoteSigned','RemoteSigned'), @('Undefined','Bypass','Bypass','Restricted'), @('Unrestricted','Undefined','Unrestricted','Restricted'))) {
            $answer = @('AllSigned','Undefined') + $case[0..2]
            (Read-WorkerServicePolicy 'Invoke-PolicyChild').Default | Should -BeExactly $case[3]
        }
        $answer = 'Restricted','RemoteSigned'
        { Read-WorkerServicePolicy 'Invoke-PolicyChild' } | Should -Throw '*policy_unavailable*'
    }

    It 'refuses a blocked service before AppLocker and explains the policy' {
        function Read-WorkerServicePolicy { return $blocked }
        foreach ($blocked in 'Restricted','AllSigned') {
            { Assert-WorkerInstallationPolicy } | Should -Throw "*script policy of this computer ($blocked)*Nothing was changed or sent*"
        }
    }
}

Describe 'Unattended Windows setup' {
    BeforeAll {
        $worker = [IO.Path]::GetFullPath("$PSScriptRoot/..")
        $setup = Join-Path $worker 'setup'
        . "$worker/Windows.ps1"
        . "$worker/Wire.ps1"
        Initialize-WorkerTls
        $tokens = $null; $errors = $null
        $unattended = [Management.Automation.Language.Parser]::ParseFile("$setup/Unattended.ps1", [ref]$tokens, [ref]$errors)
        if ($errors) { throw 'Malformed unattended setup' }
        $installer = [Management.Automation.Language.Parser]::ParseFile("$worker/Install-Worker.ps1", [ref]$tokens, [ref]$errors)
        if ($errors) { throw 'Malformed installer' }
        # The functions and the exit table, without the entry point at the end of the script.
        $definitions = [Text.StringBuilder]::new()
        $exitTable = $unattended.Find({param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -ceq '$script:SetupExit'}, $false)
        [void]$definitions.AppendLine($exitTable.Extent.Text)
        foreach ($fn in $unattended.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst]}, $false)) {
            [void]$definitions.AppendLine($fn.Extent.Text)
        }
        # What the name of the setup says is read as in the wizard.
        $steps = [Management.Automation.Language.Parser]::ParseFile("$setup/Steps.ps1", [ref]$tokens, [ref]$errors)
        [void]$definitions.AppendLine($steps.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Read-SetupName'}, $false).Extent.Text)
        foreach ($name in @('Test-SetupDownload', 'Test-SetupOtherRoot')) { [void]$definitions.AppendLine($steps.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name}, $false).Extent.Text) }
        $script:UnattendedText = $definitions.ToString()
        $reader = $installer.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Read-WorkerCodeFile'}, $false)
        . ([scriptblock]::Create($reader.Extent.Text))
        $check = $installer.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-WorkerCodeFileRules'}, $false)
        . ([scriptblock]::Create($check.Extent.Text))
        . ([scriptblock]::Create($script:UnattendedText))

        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try { $script:Self = $identity.User.Value } finally { $identity.Dispose() }
        $script:Code = 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8' # 32 bytes, canonical Base64URL
        function Set-TestAcl([string] $Path, [string[]] $Allow, [string[]] $Deny = @()) {
            $acl = [Security.AccessControl.FileSecurity]::new()
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($sid in $Allow) { $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid), 'FullControl', 'Allow')) }
            foreach ($sid in $Deny) { $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid), 'Write', 'Deny')) }
            if ($PSVersionTable.PSEdition -eq 'Desktop') { [IO.File]::SetAccessControl($Path, $acl) }
            else { [IO.FileSystemAclExtensions]::SetAccessControl([IO.FileInfo]::new($Path), $acl) }
        }
        $script:Case = 0
        function New-CodeFile($Bytes, [string[]] $Allow = @('S-1-5-18', 'S-1-5-32-544', $script:Self), [string[]] $Deny = @()) {
            $script:Case++
            $path = Join-Path $TestDrive "code$script:Case.txt"
            [IO.File]::WriteAllBytes($path, [byte[]]$Bytes)
            Set-TestAcl $path $Allow $Deny
            return $path
        }
        function Get-SecretText($Secret) {
            try { return [Text.Encoding]::UTF8.GetString([Vernimp.Windows.WireJson]::Encode(@{ c = $Secret })) }
            finally { $Secret.Dispose() }
        }
    }

    It 'refuses a code file without a positive access rule' {
        { Assert-WorkerCodeFileRules -Rules $null -Allowed @($script:Self) } | Should -Throw -ExpectedMessage 'worker_code_file'
        { Assert-WorkerCodeFileRules -Rules @() -Allowed @($script:Self) } | Should -Throw -ExpectedMessage 'worker_code_file'
        { Assert-WorkerCodeFileRules -Rules @(@{AccessControlType='Deny'}) -Allowed @($script:Self) } | Should -Throw -ExpectedMessage 'worker_code_file'
    }

    Context 'Command line' {
        It 'accepts only the fixed switches, each once, and requires /S' {
            $root = 'AB' * 32
            $parsed = ConvertFrom-SetupArguments "/S /ROOTSHA256=$root /CODEFILE=`"C:\Program Data\VERNIMP\code.txt`" /HOSTNAME=Web01.Example.test"
            $parsed.Silent | Should -BeTrue
            $parsed.RootSha256 | Should -BeExactly $root.ToLowerInvariant()
            $parsed.CodeFile | Should -BeExactly 'C:\Program Data\VERNIMP\code.txt'
            $parsed.HostName | Should -BeExactly 'web01.example.test'
            $minimal = ConvertFrom-SetupArguments "  /ROOTSHA256=$root   /S "
            $minimal.CodeFile | Should -BeExactly ''
            $minimal.HostName | Should -BeExactly ''
            $minimal.Server | Should -BeExactly ''
            (ConvertFrom-SetupArguments '/SERVER=https://Agents.example.test:9443 /S').Server | Should -BeExactly 'https://agents.example.test:9443/'
            (ConvertFrom-SetupArguments '/S').RootSha256 | Should -BeExactly ''
            foreach ($bad in @('', ' ', '/s', "/ROOTSHA256=$root", '/S /S', "/S /ROOTSHA256=$root /ROOTSHA256=$root",
                '/S /ROOTSHA256=abc', "/S /ROOTSHA256=$($root)00", "/S /rootsha256=$root", '/S /D=C:\Other', '/S /NCRC', '/S /CODE=x',
                '/S /CODEFILE=code.txt', '/S /CODEFILE=\\server\share\code.txt', '/S /CODEFILE=\\?\C:\code.txt', '/S /CODEFILE=C:\a\b:stream',
                '/S /CODEFILE="C:\unterminated', '/S /HOSTNAME=bad_name.test', '/S /HOSTNAME=-bad.test', '/S /HOSTNAME=bad..test',
                "/S /HOSTNAME=a`nb", "/S`t/ROOTSHA256=$root", ('/S /HOSTNAME=' + ('a' * 2100)), '/S /HOSTNAME=', '/S /CODEFILE=', '/S /SERVER=', '/S /SERVER=agents.example.test', '/S /SERVER=http://agents.example.test', '/S /SERVER=https://agents.example.test/a', '/SOMETHING')) {
                { ConvertFrom-SetupArguments $bad } | Should -Throw -Because $bad
            }
        }

        It 'reads the parameters NSIS wrote as UTF-16LE, with or without a byte order mark' {
            $text = '/S /CODEFILE="C:\' + [char]0xdc + 'n' + [char]0xef + 'code\code.txt"'
            $plain = Join-Path $TestDrive 'plain.txt'
            [IO.File]::WriteAllBytes($plain, [Text.Encoding]::Unicode.GetBytes($text))
            Read-SetupArgumentFile $plain | Should -BeExactly $text
            $marked = Join-Path $TestDrive 'marked.txt'
            [IO.File]::WriteAllBytes($marked, [byte[]](0xFF, 0xFE) + [Text.Encoding]::Unicode.GetBytes($text))
            Read-SetupArgumentFile $marked | Should -BeExactly $text
            $odd = Join-Path $TestDrive 'odd.txt'
            [IO.File]::WriteAllBytes($odd, [byte[]](0x2F, 0x00, 0x53))
            { Read-SetupArgumentFile $odd } | Should -Throw
            $surrogate = Join-Path $TestDrive 'surrogate.txt'
            [IO.File]::WriteAllBytes($surrogate, [byte[]](0x00, 0xD8, 0x2F, 0x00))
            { Read-SetupArgumentFile $surrogate } | Should -Throw
            $large = Join-Path $TestDrive 'large.txt'
            [IO.File]::WriteAllBytes($large, [byte[]]::new(8194))
            { Read-SetupArgumentFile $large } | Should -Throw
            { Read-SetupArgumentFile (Join-Path $TestDrive 'absent.txt') } | Should -Throw
        }

        It 'maps installer results to the documented exit codes and nothing else' {
            Get-SetupInstallExit 0 | Should -Be 0
            Get-SetupInstallExit 10 | Should -Be 10
            Get-SetupInstallExit 14 | Should -Be 14
            Get-SetupInstallExit 20 | Should -Be 20
            Get-SetupInstallExit 21 | Should -Be 21
            foreach ($other in @(1, 2, 3, 11, 12, 13, 15, 16, 22, 23, 1602, -1)) { Get-SetupInstallExit $other | Should -Be 1 }
        }
    }

    Context 'Protected code file' {
        It 'reads one code from an ASCII, UTF-8 or UTF-16LE file that only administrators and SYSTEM can open' {
            $ascii = [Text.Encoding]::ASCII.GetBytes($script:Code)
            foreach ($bytes in @(
                $ascii,
                ($ascii + [byte[]](13, 10)),
                ($ascii + [byte[]](10)),
                ([byte[]](0xEF, 0xBB, 0xBF) + $ascii),
                ([byte[]](0xFF, 0xFE) + [Text.Encoding]::Unicode.GetBytes($script:Code + "`r`n")))) {
                $path = New-CodeFile $bytes
                Get-SecretText (Read-WorkerCodeFile $path) | Should -BeExactly ('{"c":"' + $script:Code + '"}')
                # The file is left as it was: a bulk code may serve the next host.
                [IO.File]::ReadAllBytes($path) | Should -Be $bytes
            }
            # A deny entry only narrows access.
            $path = New-CodeFile $ascii -Deny @('S-1-1-0')
            Get-SecretText (Read-WorkerCodeFile $path) | Should -BeExactly ('{"c":"' + $script:Code + '"}')
        }

        It 'refuses a file other accounts can open' {
            $ascii = [Text.Encoding]::ASCII.GetBytes($script:Code)
            foreach ($other in @('S-1-5-32-545', 'S-1-1-0', 'S-1-5-11', 'S-1-3-4')) {
                $path = New-CodeFile $ascii -Allow @('S-1-5-18', 'S-1-5-32-544', $script:Self, $other)
                { Read-WorkerCodeFile $path } | Should -Throw -ExpectedMessage 'worker_code_file' -Because $other
            }
        }

        It 'refuses anything but one complete code' {
            foreach ($content in @('', "`r`n", ($script:Code.Substring(1)), ($script:Code + 'A'), ($script:Code + ' '), (' ' + $script:Code),
                ($script:Code + "`r`n`r`n"), ($script:Code + "`n" + $script:Code), ($script:Code.Substring(0, 42) + 'B'), ($script:Code.Replace('A', '+')))) {
                $path = New-CodeFile ([Text.Encoding]::ASCII.GetBytes($content))
                { Read-WorkerCodeFile $path } | Should -Throw -ExpectedMessage 'worker_code_file' -Because "content [$content]"
            }
            $path = New-CodeFile ([Text.Encoding]::UTF8.GetBytes($script:Code.Substring(0, 42) + [char]0xc9))
            { Read-WorkerCodeFile $path } | Should -Throw -ExpectedMessage 'worker_code_file'
            $path = New-CodeFile ([byte[]](0xFF, 0xFE) + [Text.Encoding]::Unicode.GetBytes($script:Code) + [byte[]](0x41))
            { Read-WorkerCodeFile $path } | Should -Throw -ExpectedMessage 'worker_code_file'
            $path = New-CodeFile ([Text.Encoding]::ASCII.GetBytes($script:Code + (' ' * 300)))
            { Read-WorkerCodeFile $path } | Should -Throw -ExpectedMessage 'worker_code_file'
        }

        It 'refuses paths other than an existing file on a drive' {
            $path = New-CodeFile ([Text.Encoding]::ASCII.GetBytes($script:Code))
            $folder = Split-Path $path
            $name = Split-Path $path -Leaf
            foreach ($bad in @($name, ".\$name", "$folder\..\$(Split-Path $folder -Leaf)\$name", "$path ", "$path.", "${path}:stream",
                ('\\localhost\' + $path.Substring(0, 1) + '$' + $path.Substring(2)), ('\\?\' + $path), $folder, (Join-Path $folder 'absent.txt'))) {
                { Read-WorkerCodeFile $bad } | Should -Throw -ExpectedMessage 'worker_code_file' -Because $bad
            }
        }

        It 'reads the code before the installer creates anything and never takes it as an argument' {
            $names = @($installer.ParamBlock.Parameters.Name.VariablePath.UserPath)
            $names | Should -Contain 'CodeFile'
            $names | Should -Contain 'RequestAdoption'
            $names | Should -Not -Contain 'Code'
            $commands = @($installer.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] }, $true))
            $first = { param($name) @($commands | Where-Object { $_.GetCommandName() -eq $name } | ForEach-Object { $_.Extent.StartOffset } | Sort-Object)[0] }
            $read = & $first 'Read-WorkerCodeFile'
            $read | Should -Not -BeNullOrEmpty
            $read | Should -BeLessThan (& $first 'Initialize-WorkerDirectory')
            $read | Should -BeLessThan (& $first 'Save-WorkerIdentityState')
            $text = $installer.Extent.Text
            # Unattended switches only for a fresh read-only install, one at a time; a refused file exits 14.
            $text | Should -Match ([regex]::Escape("if ((`$CodeFile -or `$RequestAdoption) -and (!`$FreshInstallOnly -or (`$CodeFile -and `$RequestAdoption)))"))
            $text | Should -Match '(?s)worker_code_file''\) \{.*?exit 14'
            $text | Should -Match 'if \(\$enrolmentFailure -ne ''''\) \{ exit 20 \}'
            $text | Should -Match 'if \(\$refused\) \{ exit 21 \}'
        }

        It 'sends an adoption request with the receipt and without any code' {
            $text = $installer.Extent.Text
            $text | Should -Match ([regex]::Escape('$body = @{ hostname = $HostName; receipt = $state.receipt; csr = [Convert]::ToBase64String($csr.Der) }'))
            $text | Should -Match ([regex]::Escape('if ($adoption) { $body.adoption = $true } else { $body.code = $code }'))
            $text | Should -Match ([regex]::Escape("Invoke-WorkerFirstRequest `$context 'enrol' `$body"))
            # The prompt is skipped for a code file and for an explicit adoption request.
            $text | Should -Match ([regex]::Escape("elseif (!`$adoption) {"))
            # The wire encoding of that body: a JSON true, no code member, the receipt as a secret.
            $receipt = [Vernimp.Windows.Secret]::Parse($script:Code)
            try {
                $json = [Text.Encoding]::UTF8.GetString([Vernimp.Windows.WireJson]::Encode([ordered]@{ hostname = 'web01.example.test'; receipt = $receipt; csr = 'AA=='; adoption = $true }))
                $json | Should -BeExactly ('{"hostname":"web01.example.test","receipt":"' + $script:Code + '","csr":"AA==","adoption":true}')
            } finally { $receipt.Dispose() }
        }
    }

    Context 'Unattended flow' {
        BeforeAll {
            $script:Flow = Join-Path $TestDrive 'flow'
            [void](New-Item -ItemType Directory $script:Flow)
            [IO.File]::WriteAllText((Join-Path $script:Flow 'Functions.ps1'), $script:UnattendedText)
            # The installer stand-in records the switches it received and exits as told.
            [IO.File]::WriteAllText((Join-Path $script:Flow 'Install-Worker.ps1'), @'
param([string] $ServerUrl, [string] $HostName, [string] $RootFile, [string] $RootFingerprint, [switch] $ReadOnly, [switch] $FreshInstallOnly, [string] $CodeFile, [switch] $RequestAdoption)
if ($args.Count) { throw 'unexpected_arguments' }
$seen = @($PSBoundParameters.Keys | Sort-Object) -join ','
[IO.File]::WriteAllText((Join-Path $PSScriptRoot 'installer.txt'), "$seen|$ServerUrl|$HostName|$RootFile|$RootFingerprint|$CodeFile")
exit ([int][IO.File]::ReadAllText((Join-Path $PSScriptRoot 'installer-exit.txt')))
'@)
            . (Join-Path $script:Flow 'Functions.ps1')
            $script:Root = 'c' * 64
            function Assert-WorkerAdmin { if ($script:Fake.NotAdmin) { throw 'admin' } }
            function Assert-WorkerRuntime { }
            function Assert-WorkerInstallationPolicy { if ($script:Fake['PolicyBlocked']) { throw 'Restricted' } }
            function Get-WorkerDirectory { return (Join-Path $script:Flow 'state') }
            . "$worker/State.ps1"
            function Open-WorkerRemovalGuard { $script:Fake.Calls.Add('guard'); [IO.MemoryStream]::new() }
            function Assert-WorkerAncestors {}
            function Assert-WorkerStateTree {}
            function Get-WorkerLocalService([string] $Name) { return $script:Fake.Service }
            function Get-OwnedWorkerTask([string] $Path) { return $script:Fake['Task'] }
            function Read-SetupConfiguration([string] $Path, [string] $Folder) {
                $script:Fake.Calls.Add('configuration')
                if ($script:Fake.BadPackage) { throw 'setup_schema' }
                return @{ ServerUrl = 'https://worker.example.test:8444/'; Fingerprint = $script:Root }
            }
            function Get-SetupSettings([string] $ServerUrl, [string] $Root, [string] $Folder) {
                $script:Fake.Calls.Add("load $ServerUrl")
                if ($script:Fake['DuringLoad']) { & $script:Fake.DuringLoad }
                if ($script:Fake['Load']) { throw $script:Fake.Load }
                # As the real one: the server finds a root by its start, and the settings have to match what was asked for.
                if (!$script:Root.StartsWith($Root, [StringComparison]::Ordinal)) { throw 'setup_unknown' }
                return @{ ServerUrl = $ServerUrl; Fingerprint = $script:Root }
            }
            function Get-WorkerLocalFqdn { return $script:Fake.Fqdn }
            function Get-SetupKept([string] $Directory) { return $script:Fake['Kept'] }
            function Test-SetupKeyRefused([string] $Directory) { return $script:Fake['Refused'] -eq $true }
            function Initialize-WorkerTls { }
            function Get-SetupIdentity([string] $Directory) { return @{ Key = ('d' * 64); Sent = $script:Fake.Sent; Ready = $false } }
            function Set-SetupMarker([string] $Key, [bool] $Adoption) { $script:Fake.Calls.Add("marker:${Key}:$Adoption") }
            function Install-SetupService { $script:Fake.Calls.Add('service'); if ($script:Fake.ServiceFails) { throw 'service_setup_failed' } }
            function Clear-SetupMarker { $script:Fake.Calls.Add('clear') }
            function Invoke-Case([string] $Arguments, [hashtable] $Change = @{}, [int] $InstallerExit = 0, [switch] $NoPackage, [string] $Program) {
                $script:Fake = @{ Service = $null; Fqdn = 'web01.example.test'; Sent = $true; ServiceFails = $false; BadPackage = $false; NotAdmin = $false
                    Calls = [Collections.Generic.List[string]]::new() }
                foreach ($k in $Change.Keys) { $script:Fake[$k] = $Change[$k] }
                [IO.File]::WriteAllText((Join-Path $script:Flow 'installer-exit.txt'), [string]$InstallerExit)
                [IO.File]::Delete((Join-Path $script:Flow 'installer.txt'))
                $file = Join-Path $script:Flow 'arguments.txt'
                [IO.File]::WriteAllBytes($file, [Text.Encoding]::Unicode.GetBytes($Arguments))
                $script:ArgumentFile = $file
                $script:SetupFile = if ($NoPackage) { '' } else { 'C:\Setup\vernimp-setup.json' }
                $ArgumentFile = $script:ArgumentFile; $SetupFile = $script:SetupFile
                return (Invoke-SetupUnattended)
            }
            function Get-InstallerCall {
                $path = Join-Path $script:Flow 'installer.txt'
                if (![IO.File]::Exists($path)) { return '' }
                return [IO.File]::ReadAllText($path)
            }
        }

        It 'finds its server in /SERVER, its name or the file beside it, and says when it is not there' {
            $name = 'C:\Setup\VERNIMP-Setup_named.example.test_8444_' + ('c' * 16) + '.exe'
            foreach ($case in @(@('/SERVER=https://Given.example.test:9443', $name, 'load https://given.example.test:9443/'), @('', $name, 'load https://named.example.test:8444/'), @('', 'C:\Setup\VERNIMP-Setup.exe', 'configuration;load https://worker.example.test:8444/'))) {
                Invoke-Case "/S $($case[0]) /ROOTSHA256=$script:Root" -Program $case[1] | Should -Be 0
                $script:Fake.Calls -join ';' | Should -BeLike "$($case[2]);marker:*"
            }
            Invoke-Case "/S /ROOTSHA256=$script:Root" -Program 'C:\Setup\VERNIMP-Setup.exe' -NoPackage | Should -Be 12
            foreach ($case in @(@('setup_unreachable', 17), @('setup_unknown', 12), @('setup_schema', 12))) {
                foreach ($program in @($name, 'C:\Setup\VERNIMP-Setup.exe')) {
                    Invoke-Case "/S /ROOTSHA256=$script:Root" @{ Load = $case[0] } -Program $program | Should -Be $case[1]
                    Get-InstallerCall | Should -BeExactly ''
                }
            }
            # The right start and another end: the server has settings, but not of this root.
            $close = 'c' * 63 + '0'
            foreach ($server in @('', '/SERVER=https://given.example.test:9443 ')) {
                Invoke-Case "/S $server/ROOTSHA256=$close" -Program $name | Should -Be 13
                Get-InstallerCall | Should -BeExactly ''
                $script:Fake.Calls | Should -Not -Contain 'service'
            }
            # Neither the name for a long address nor a damaged one falls back to a file that can be left from before. /SERVER still helps.
            foreach ($damaged in @('C:\Setup\VERNIMP-Setup-Manual.exe', 'C:\Setup\VERNIMP-Setup-Manual (1).exe', $name.Replace('cccc.exe', 'ccc.exe'), 'C:\Setup\VERNIMP-Setup_named.example.test.exe')) {
                Invoke-Case "/S /ROOTSHA256=$script:Root" -Program $damaged | Should -Be 12
                $script:Fake.Calls.Count | Should -Be 0
                Invoke-Case "/S /SERVER=https://given.example.test:9443 /ROOTSHA256=$script:Root" -Program $damaged | Should -Be 0
            }
            # The whole SHA-256 decides: without it, or with another one, nobody is asked.
            foreach ($line in @('/S', '/S /SERVER=https://given.example.test:9443', "/S /ROOTSHA256=$('e' * 64)")) {
                Invoke-Case $line -Program $name | Should -Be 13
                $script:Fake.Calls.Count | Should -Be 0
            }
        }

        It 'sends an adoption request without a code file and installs the service' {
            Invoke-Case "/S /ROOTSHA256=$script:Root" | Should -Be 0
            $rootFile = Join-Path $script:Flow 'vernimp-root.pem'
            Get-InstallerCall | Should -BeExactly "FreshInstallOnly,HostName,ReadOnly,RequestAdoption,RootFile,RootFingerprint,ServerUrl|https://worker.example.test:8444/|web01.example.test|$rootFile|$script:Root|"
            ($script:Fake.Calls -join ';') | Should -BeExactly "configuration;load https://worker.example.test:8444/;marker:$('d' * 64):True;service;clear"
        }

        It 'installs an uninstalled agent again with the identity it kept, only for the same server' {
            Invoke-Case "/S /ROOTSHA256=$script:Root" @{ Kept = @{ Roots = @(('e' * 64), $script:Root) } } | Should -Be 0
            ($script:Fake.Calls -join ';') | Should -BeExactly 'configuration;service'
            Get-InstallerCall | Should -BeExactly ''
            Invoke-Case "/S /ROOTSHA256=$script:Root" @{ Kept = @{ Roots = @('e' * 64) } } | Should -Be 16
            ($script:Fake.Calls -join ';') | Should -BeExactly 'configuration'
            # Its server removed the computer: the installed agent would never work.
            Invoke-Case "/S /ROOTSHA256=$script:Root" @{ Kept = @{ Roots = @($script:Root) }; Refused = $true } | Should -Be 16
            ($script:Fake.Calls -join ';') | Should -BeExactly 'configuration'
            # The server comes from the name or the line: only the root that the agent trusts now counts, and no server is asked about another one.
            $named = "C:\Setup\VERNIMP-Setup_named.example.test_9443_$('c' * 16).exe"
            foreach ($server in @('', '/SERVER=https://named.example.test:9443 ')) {
                foreach ($roots in @(@('e' * 64), @($script:Root, ('e' * 64)))) {
                    Invoke-Case "/S $server/ROOTSHA256=$script:Root" @{ Kept = @{ Roots = $roots }; Load = 'setup_unknown' } -Program $named | Should -Be 16
                    $script:Fake.Calls.Count | Should -Be 0
                    Get-InstallerCall | Should -BeExactly ''
                }
                Invoke-Case "/S $server/ROOTSHA256=$script:Root" @{ Kept = @{ Roots = @($script:Root) } } -Program $named | Should -Be 0
                Invoke-Case "/S $server/ROOTSHA256=$('c' * 63 + '0')" @{ Kept = @{ Roots = @($script:Root) } } -Program $named | Should -Be 16
            }
        }

        It 'passes only the code file path to the installer and uses an explicit host name' {
            Invoke-Case "/S /ROOTSHA256=$($script:Root.ToUpperInvariant()) /CODEFILE=`"C:\Secure Codes\code.txt`" /HOSTNAME=App01.Example.test" | Should -Be 0
            Get-InstallerCall | Should -BeLike 'CodeFile,FreshInstallOnly,HostName,ReadOnly,RootFile,RootFingerprint,ServerUrl|*|app01.example.test|*|C:\Secure Codes\code.txt'
            ($script:Fake.Calls -join ';') | Should -BeExactly "configuration;load https://worker.example.test:8444/;marker:$('d' * 64):False;service;clear"
        }

        It 'stops before any change with a distinct code for each refusal' {
            Invoke-Case "/S /ROOTSHA256=$script:Root" @{ PolicyBlocked = $true } | Should -Be 11
            $script:Fake.Calls.Count | Should -Be 0
            Get-InstallerCall | Should -BeExactly ''
            Invoke-Case "/ROOTSHA256=$script:Root" | Should -Be 10
            Invoke-Case "/S /ROOTSHA256=$script:Root" @{ BadPackage = $true } | Should -Be 12
            # A damaged file comes before a missing root.
            Invoke-Case '/S' @{ BadPackage = $true } | Should -Be 12
            Invoke-Case "/S /ROOTSHA256=$('e' * 64)" | Should -Be 13
            Get-InstallerCall | Should -BeExactly ''
            $script:Fake.Calls | Should -Not -Contain 'service'
        }

        It 'reports the first reason when there are several, in the documented order' {
            $name = 'C:\Setup\VERNIMP-Setup_named.example.test_8444_' + ('c' * 16) + '.exe'
            # Everything is wrong at first. Each step repairs the reason that was reported.
            $order = @('arguments', 'admin', 'service', 'task', 'server', 'root', 'unreadable', 'other', 'refused', 'unreachable', 'unknown', 'end', 'name', 'installer', 'install', 'sent', 'done')
            $codes = @(10, 11, 16, 16, 12, 13, 16, 16, 16, 17, 12, 13, 15, 14, 22, 23, 0)
            $state = Join-Path $script:Flow 'state'
            [void](New-Item -ItemType Directory $state)
            [IO.File]::WriteAllText((Join-Path $state 'identity.json'), 'damaged')
            for ($i = 0; $i -lt $order.Count; $i++) {
                $bad = { param([string] $What) [array]::IndexOf($order, $What) -ge $i }
                if (!(& $bad 'unreadable') -and [IO.Directory]::Exists($state)) { [IO.Directory]::Delete($state, $true) }
                $root = if (& $bad 'end') { 'c' * 63 + '0' } else { $script:Root }
                $line = '/S' + $(if (& $bad 'arguments') { ' /UNKNOWN' }) + $(if (!(& $bad 'root')) { " /ROOTSHA256=$root" })
                $change = @{ NotAdmin = & $bad 'admin'; Service = $(if (& $bad 'service') { 'VERNIMPAgent' }); Task = $(if (& $bad 'task') { @{} })
                    Load = $(if (& $bad 'unreachable') { 'setup_unreachable' } elseif (& $bad 'unknown') { 'setup_unknown' }); Refused = & $bad 'refused'
                    Kept = $(if (& $bad 'unreadable') { } elseif (& $bad 'other') { @{ Roots = @($root, ('e' * 64)) } } elseif (& $bad 'refused') { @{ Roots = @($root) } })
                    Fqdn = $(if (& $bad 'name') { '' } else { 'web01.example.test' }); ServiceFails = & $bad 'install'; Sent = !(& $bad 'sent') }
                "$($order[$i]) $(Invoke-Case $line $change -InstallerExit $(if (& $bad 'installer') { 14 } else { 0 }) -Program $(if (& $bad 'server') { 'C:\Setup\VERNIMP-Setup-Manual.exe' } else { $name }))" | Should -BeExactly "$($order[$i]) $($codes[$i])"
                # Up to 17 nothing is changed, and no server is asked about an agent that is here.
                if ($i -lt [array]::IndexOf($order, 'installer')) { Get-InstallerCall | Should -BeExactly ''; $script:Fake.Calls | Should -Not -Contain 'service' }
                if ($i -lt [array]::IndexOf($order, 'unreachable')) { $script:Fake.Calls.Count | Should -Be 0 }
            }
        }

        It 'refuses a busy remnant and rechecks the computer after loading server settings' {
            $state = Get-WorkerDirectory
            $pending = [IO.Directory]::CreateDirectory("$state.removing")
            $lock = Join-Path $pending.FullName 'instance.lock'
            $held = [IO.File]::Open($lock,'CreateNew','ReadWrite','None')
            try {
                $line = "/S /ROOTSHA256=$script:Root"
                Invoke-Case $line | Should -Be 16
                $script:Fake.Calls | Should -Not -Contain 'guard'
                $held.Dispose()
                try {
                    Invoke-Case $line @{ DuringLoad = { $script:Fake.Held = [IO.File]::Open($lock,'Open','ReadWrite','None') } } | Should -Be 16
                    $script:Fake.Calls | Should -Not -Contain 'guard'
                } finally { if ($script:Fake['Held']) { $script:Fake.Held.Dispose() } }
                foreach ($change in { $script:Fake.Service = $true },{ $script:Fake.Task = $true },
                    { [void][IO.Directory]::CreateDirectory($state) },{ [IO.File]::WriteAllText("$state/notes",'keep') }) {
                    Invoke-Case $line @{ DuringLoad = $change } | Should -Be 16
                    $script:Fake.Calls | Should -Not -Contain 'guard'
                    [IO.File]::Exists($lock) | Should -BeTrue
                    Get-InstallerCall | Should -BeExactly ''
                }
                [IO.File]::ReadAllText("$state/notes") | Should -BeExactly 'keep'
            } finally {
                $held.Dispose()
                [IO.File]::Delete($lock)
                $pending.Delete()
                if ([IO.Directory]::Exists($state)) { [IO.File]::Delete("$state/notes"); [IO.Directory]::Delete($state) }
            }
        }

        It 'does not change remnants on a silent refusal' {
            $pending = [IO.Directory]::CreateDirectory((Join-Path $script:Flow 'state.removing'))
            $lock = Join-Path $pending.FullName 'instance.lock'
            [IO.File]::WriteAllText($lock,'')
            try {
                $lookalike = Join-Path $pending.FullName ("instance" + [char]0x200b + ".lock")
                [IO.File]::WriteAllText($lookalike,'')
                try {
                    Invoke-Case "/S /ROOTSHA256=$script:Root" | Should -Be 16
                    $script:Fake.Calls | Should -Not -Contain 'guard'
                    [IO.File]::Exists($lookalike) | Should -BeTrue
                } finally { [IO.File]::Delete($lookalike) }
                foreach ($reason in @(@{Service=$true},@{Task=$true},@{Fqdn=''})) {
                    Invoke-Case "/S /ROOTSHA256=$script:Root" $reason | Should -Be $(if ($reason.ContainsKey('Fqdn')) {15} else {16})
                    $script:Fake.Calls | Should -Not -Contain 'guard'
                    [IO.File]::Exists($lock) | Should -BeTrue
                }
                Invoke-Case "/S /ROOTSHA256=$script:Root" | Should -Be 0
                [IO.Directory]::Exists($pending.FullName) | Should -BeFalse
            } finally { if ([IO.Directory]::Exists($pending.FullName)) { [IO.File]::Delete($lock); $pending.Delete() } }
        }

        It 'does not install over an interrupted release' {
            $pending = [IO.Directory]::CreateDirectory((Join-Path $script:Flow 'state.removing'))
            [IO.File]::WriteAllText((Join-Path $pending.FullName 'identity.json'), 'damaged')
            try {
                Invoke-Case "/S /ROOTSHA256=$script:Root" | Should -Be 16
                Get-InstallerCall | Should -BeExactly ''
            } finally { [IO.File]::Delete((Join-Path $pending.FullName 'identity.json')); $pending.Delete() }
        }

        It 'takes an empty folder for no agent, and anything in it or a link for one' {
            $line = "/S /ROOTSHA256=$script:Root"
            $state = Join-Path $script:Flow 'state'; $elsewhere = Join-Path $script:Flow 'elsewhere'
            [void][IO.Directory]::CreateDirectory($state)
            # Every reason to stop before the installation leaves the folder there.
            Invoke-Case $line @{ Fqdn = '' } | Should -Be 15
            [IO.Directory]::Exists($state) | Should -BeTrue
            # The installer refuses any folder, so it has to be gone.
            Invoke-Case $line | Should -Be 0
            [IO.Directory]::Exists($state) | Should -BeFalse
            Get-InstallerCall | Should -Not -BeNullOrEmpty
            foreach ($name in 'operation.lock', 'folder', 'link') {
                switch ($name) {
                    'folder' { [void][IO.Directory]::CreateDirectory("$state/$name") }
                    'link' { [void][IO.Directory]::CreateDirectory($elsewhere); [void](New-Item -ItemType Junction -Path $state -Target $elsewhere) }
                    default { [void][IO.Directory]::CreateDirectory($state); [IO.File]::WriteAllText("$state/$name", '') }
                }
                try {
                    Invoke-Case $line | Should -Be 16 -Because $name
                    [IO.Directory]::Exists($state) | Should -BeTrue -Because $name
                    Get-InstallerCall | Should -BeExactly '' -Because $name
                } finally { [IO.Directory]::Delete($state, $name -cne 'link') }
            }
            # Something came into the folder while the server was asked.
            [void][IO.Directory]::CreateDirectory($state)
            Mock Get-WorkerLocalFqdn { [IO.File]::WriteAllText("$state/identity.json", ''); 'web01.example.test' }
            Invoke-Case $line | Should -Be 16
            Get-InstallerCall | Should -BeExactly ''
            [IO.File]::Exists("$state/identity.json") | Should -BeTrue
            [IO.Directory]::Delete($state, $true)
            # The folder became a link while the server was asked. Its deletion alone would only remove the link and go on.
            [void][IO.Directory]::CreateDirectory($state)
            Mock Get-WorkerLocalFqdn { [IO.Directory]::Delete($state); [void](New-Item -ItemType Junction -Path $state -Target $elsewhere); 'web01.example.test' }
            Invoke-Case $line | Should -Be 16
            Get-InstallerCall | Should -BeExactly ''
            [IO.File]::GetAttributes($state) -band [IO.FileAttributes]::ReparsePoint | Should -Not -Be 0
            [IO.Directory]::Delete($state)
        }

        It 'installs a kept agent again without its settings, so also when the server gives none' {
            $name = 'C:\Setup\VERNIMP-Setup_named.example.test_8444_' + ('c' * 16) + '.exe'
            Invoke-Case "/S /ROOTSHA256=$script:Root" @{ Kept = @{ Roots = @($script:Root) }; Load = 'setup_unreachable' } -Program $name | Should -Be 0
            ($script:Fake.Calls -join ';') | Should -BeExactly 'service'
            Invoke-Case "/S /ROOTSHA256=$script:Root" @{ Kept = @{ Roots = @($script:Root) }; ServiceFails = $true } -Program $name | Should -Be 22
        }

        It 'reports installer refusals and leaves the service alone' {
            foreach ($case in @(@(14, 14), @(20, 20), @(21, 21), @(10, 10), @(1, 1), @(2, 1))) {
                Invoke-Case "/S /ROOTSHA256=$script:Root /CODEFILE=C:\c.txt" -InstallerExit $case[0] | Should -Be $case[1]
                $script:Fake.Calls | Should -Not -Contain 'service'
            }
        }

        It 'keeps the receipt and the marker when the service cannot be installed, and flags an unknown outcome' {
            Invoke-Case "/S /ROOTSHA256=$script:Root" @{ ServiceFails = $true } | Should -Be 22
            ($script:Fake.Calls -join ';') | Should -BeExactly "configuration;load https://worker.example.test:8444/;marker:$('d' * 64):True;service"
            Invoke-Case "/S /ROOTSHA256=$script:Root" @{ Sent = $false } | Should -Be 23
            $script:Fake.Calls | Should -Contain 'service'
        }
    }

    Context 'Direct PowerShell setup' {
        It 'forwards only its named unattended switches to the installer' {
            $tree = [Management.Automation.Language.Parser]::ParseFile("$worker/Setup-Agent.ps1", [ref]$null, [ref]$null)
            $names = @($tree.ParamBlock.Parameters.Name.VariablePath.UserPath)
            $names | Should -Contain 'CodeFile'
            $names | Should -Contain 'RequestAdoption'
            $names | Should -Not -Contain 'Code'
            $text = $tree.Extent.Text
            $text | Should -Match '-ReadOnly -FreshInstallOnly @enrolment'
            $text | Should -Not -Match '@args|\$args|@PSBoundParameters'
            $text | Should -Match ([regex]::Escape('if ($CodeFile) { $enrolment.CodeFile = $CodeFile }'))
            $text | Should -Match ([regex]::Escape('if ($RequestAdoption) { $enrolment.RequestAdoption = $true }'))
        }
    }

    Context 'NSIS bootstrap' {
        It 'detects /S through the shared include and starts the unattended script hidden' {
            $nsi = [IO.File]::ReadAllText("$setup/setup.nsi")
            $include = [IO.File]::ReadAllText("$setup/Arguments.nsh")
            $harness = [IO.File]::ReadAllText("$setup/arguments_test.nsi")
            foreach ($text in @($nsi, $harness)) {
                $text.Contains('!include "Arguments.nsh"') | Should -BeTrue
                $text.Contains('!insertmacro VernimpDetectUnattended $Arguments $Unattended') | Should -BeTrue
            }
            $include.Contains('${AndIf} $R0 S== " /S "') | Should -BeTrue
            $include.Contains('FileWriteUTF16LE $R0 ${ARGUMENTS}') | Should -BeTrue
            $nsi | Should -Match 'nsExec::Exec ''"\$WINDIR\\Sysnative\\WindowsPowerShell\\v1\.0\\powershell\.exe" -NoLogo -NoProfile -NonInteractive -File "\$INSTDIR\\Unattended\.ps1"'
            $nsi.Contains('File "Unattended.ps1"') | Should -BeTrue
            $nsi | Should -Not -Match '(?i)-executionpolicy'
            # Unattended exit codes reach the caller unchanged.
            $nsi | Should -Match '(?s)nsExec::Exec.*?Pop \$0.*?cleanup:.*?SetErrorLevel \$0'
        }
    }
}
