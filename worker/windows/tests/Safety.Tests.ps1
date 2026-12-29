BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Clock.ps1"
    . "$base/Wire.ps1"
    . "$base/State.ps1"
    . "$base/Windows.ps1"
    . "$base/Agent.ps1"
    Initialize-WorkerTls
    function New-TestSecretText {
        $bytes = [byte[]]::new(32)
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
        return [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+','-').Replace('/','_')
    }
    function ConvertFrom-TestJson([string] $Text) { return ,(ConvertFrom-WorkerJson ([Text.Encoding]::UTF8.GetBytes($Text))) }
    function New-TestDirectory { $d = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N')); $null = [IO.Directory]::CreateDirectory($d); return $d }
    # Runs $Body while the current user may not read a key the suite itself made under HKCU, then
    # takes the rule off again (the owner may always do that).
    function Invoke-WithUnreadableKey([string] $Path, [scriptblock] $Body) {
        if ($Path -notlike 'HKCU:\VernimpTest-*') { throw 'test_key_only' }
        $open = { [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($Path.Substring(6), [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [Security.AccessControl.RegistryRights]'ChangePermissions') }
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try { $rule = [Security.AccessControl.RegistryAccessRule]::new($identity.User, [Security.AccessControl.RegistryRights]'QueryValues,EnumerateSubKeys', 'Deny') }
        finally { $identity.Dispose() }
        $set = { param([bool] $Deny)
            $key = & $open
            try {
                $acl = $key.GetAccessControl('Access')
                if ($Deny) { $acl.AddAccessRule($rule) } else { [void]$acl.RemoveAccessRule($rule) }
                $key.SetAccessControl($acl)
            } finally { $key.Close() }
        }
        & $set $true
        try { & $Body } finally { & $set $false }
    }
    function Get-ScriptFunctions([string] $Path) {
        $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
        return @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] }, $true))
    }
    # Stand-ins for HKLM and HKCU policy keys, under a per-run key directly in HKCU
    # (avoiding Software\Classes, where PowerShell's RegistryProvider enumerates thousands of
    # class keys on every missing-key lookup).
    $registryRoot = 'HKCU:\VernimpTest-' + [Guid]::NewGuid().ToString('N')
    $userRegistryRoot = 'HKCU:\VernimpTest-user-' + [Guid]::NewGuid().ToString('N')
}
AfterAll {
    foreach ($root in @($registryRoot, $userRegistryRoot)) {
        if ($root -and $root -like 'HKCU:\VernimpTest-*' -and (Test-Path -LiteralPath $root)) { Remove-Item -LiteralPath $root -Recurse }
    }
}
Describe 'Read-only is the default and delivery needs the typed word' {
    BeforeEach {
        # The suite's own standard input may be redirected; the cases below stand for a console.
        Mock Test-WorkerInputRedirected { $false }
    }
    It 'writes read-only for a fresh install without the switch and never asks' {
        $asked = @{ Count = 0 }
        $confirm = { $asked.Count++; 'ENABLE' }.GetNewClosure()
        $mode = Resolve-WorkerInstallMode $false $confirm @{ ModuleLogging = $false; Transcription = $false }
        $mode | Should -BeExactly 'read-only'
        $asked.Count | Should -Be 0
        $directory = New-TestDirectory
        Set-WorkerMode $directory ($mode -cne 'delivery')
        Read-WorkerMode $directory | Should -BeTrue
    }
    It 'treats a missing mode file as read-only' {
        Read-WorkerMode (New-TestDirectory) | Should -BeTrue
    }
    It 'changes nothing when ENABLE is not typed exactly' {
        foreach ($typed in @('', 'enable', 'ENABLE ', 'yes', ' ENABLE')) {
            $answer = $typed
            $confirm = { $answer }.GetNewClosure()
            { Resolve-WorkerInstallMode $true $confirm @{ ModuleLogging = $false; Transcription = $false } } | Should -Throw -ExpectedMessage 'worker_mode_change_cancelled'
        }
    }
    It 'says that delivery was not enabled when there is no console to ask on' {
        $asked = { throw [InvalidOperationException]::new('PowerShell is in NonInteractive mode.') }
        { Resolve-WorkerInstallMode $true $asked @{ ModuleLogging = $false; Transcription = $false } } | Should -Throw -ExpectedMessage 'worker_mode_no_console'
        $text = Get-WorkerEventText 'worker_mode_no_console'
        $text | Should -Match 'no console'
        $text | Should -Match 'Delivery was not enabled and nothing was changed'
        # The installer reports it with that text instead of its generic failure line, before anything is created.
        $installer = [IO.File]::ReadAllText((Join-Path $base 'Install-Worker.ps1'))
        $installer | Should -Match "'worker_mode_change_cancelled','worker_mode_no_console'"
        # Without the switch no question is asked, so a console is not needed.
        Resolve-WorkerInstallMode $false $asked @{ ModuleLogging = $false; Transcription = $false } | Should -BeExactly 'read-only'
    }
    It 'does not ask, or accept an answer, when input is redirected' {
        Mock Test-WorkerInputRedirected { $true }
        $asked = @{ Count = 0 }
        $confirm = { $asked.Count++; 'ENABLE' }.GetNewClosure()
        { Resolve-WorkerInstallMode $true $confirm @{ ModuleLogging = $false; Transcription = $false } } | Should -Throw -ExpectedMessage 'worker_mode_no_console'
        $asked.Count | Should -Be 0
        Resolve-WorkerInstallMode $false $confirm @{ ModuleLogging = $false; Transcription = $false } | Should -BeExactly 'read-only'
        Get-WorkerEventText 'worker_mode_no_console' | Should -Match 'piped or redirected input'
    }
    It 'cannot be answered by piping ENABLE into the shell that runs it' {
        # A real child shell with piped input, running the real decision with the real Read-Host.
        # Not the installer: it only decides and prints.
        $probe = Join-Path (New-TestDirectory) 'probe.ps1'
        [IO.File]::WriteAllText($probe, @'
param([string] $Base)
. "$Base/Windows.ps1"
. "$Base/State.ps1"
try { 'mode=' + (Resolve-WorkerInstallMode $true { Read-Host 'Type ENABLE' } @{ ModuleLogging = $false; Transcription = $false }) }
catch { 'refused=' + $_.Exception.Message }
'@)
        $shell = (Get-Process -Id $PID).Path
        $out = @('ENABLE' | & $shell -NoLogo -NoProfile -File $probe -Base $base) -join "`n"
        $out | Should -Match 'refused=worker_mode_no_console'
        $out | Should -Not -Match 'mode='
    }
    It 'names the mode file when it is corrupt, whatever is wrong with it' {
        $directory = New-TestDirectory
        $path = Join-Path $directory 'mode.json'
        foreach ($content in @('not json', '', '{"read_only":"yes"}', '{"read_only":1}', '{"read_only":true,"extra":1}', '{}', '[true]', ('{"read_only":true}' + (' ' * 200)))) {
            [IO.File]::WriteAllText($path, $content)
            { Read-WorkerMode $directory } | Should -Throw -ExpectedMessage 'worker_mode_invalid' -Because $content
        }
        [IO.File]::WriteAllText($path, '{"read_only":false}')
        Read-WorkerMode $directory | Should -BeFalse
    }
    It 'keeps the mode of an existing installation unless a switch says otherwise, and asks only to enable' {
        $clear = @{ ModuleLogging = $false; Transcription = $false }
        $logged = @{ ModuleLogging = $true; Transcription = $false }
        $asked = @{ Count = 0 }
        $confirm = { $asked.Count++; 'ENABLE' }.GetNewClosure()
        # Neither switch: a new installation is read-only, an existing one keeps what it has.
        Resolve-WorkerInstallMode $false $confirm $clear $false $false | Should -BeExactly 'read-only'
        Resolve-WorkerInstallMode $false $confirm $logged $false $true | Should -BeExactly 'keep'
        # Turning delivery off needs no question, whatever logging is set.
        Resolve-WorkerInstallMode $false $confirm $logged $true $true | Should -BeExactly 'read-only'
        Resolve-WorkerInstallMode $false $confirm $logged $true $false | Should -BeExactly 'read-only'
        $asked.Count | Should -Be 0
        { Resolve-WorkerInstallMode $true $confirm $clear $true $true } | Should -Throw -ExpectedMessage 'worker_mode_switches_conflict'
        $asked.Count | Should -Be 0
        # -EnableDelivery asks, on an existing installation as on a new one.
        Resolve-WorkerInstallMode $true $confirm $clear $false $true | Should -BeExactly 'delivery'
        $asked.Count | Should -Be 1
        { Resolve-WorkerInstallMode $true { '' } $clear $false $true } | Should -Throw -ExpectedMessage 'worker_mode_change_cancelled'
    }
    It 'refuses to enable delivery while PowerShell logging could record secrets, without asking' {
        $asked = @{ Count = 0 }
        foreach ($policy in @(@{ ModuleLogging = $true; Transcription = $false }, @{ ModuleLogging = $false; Transcription = $true })) {
            $confirm = { $asked.Count++; 'ENABLE' }.GetNewClosure()
            { Resolve-WorkerInstallMode $true $confirm $policy } | Should -Throw -ExpectedMessage 'powershell_logging_active'
        }
        $asked.Count | Should -Be 0
    }
    It 'says what delivery allows before the question' {
        $text = Get-WorkerDeliveryWarning
        $text | Should -Match 'LocalMachine\\My'
        $text | Should -Match 'RD Gateway'
        $text | Should -Match 'NETWORK SERVICE'
        $text | Should -Match 'LDAPS'
        $text | Should -Match 'WinRM HTTPS'
        $text | Should -Match 'SSTP'
        $text | Should -Match 'RDS'
        $text | Should -Match 'removes the previous certificate entry from NTDS\\My'
        $text | Should -Match 'SSTP and RDS certificate updates may restart the affected service'
        $text | Should -Match 'SQL Server, report servers, .+ are not included\. Each needs its own choice for this host in the console, and so does a restart of SQL Server'
    }
    It 'decides the mode before the installer creates anything, and suspends the task to upgrade' {
        $path = Join-Path $base 'Install-Worker.ps1'
        $ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$null)
        $names = @($ast.ParamBlock.Parameters.Name.VariablePath.UserPath)
        $names | Should -Contain 'EnableDelivery'
        $names | Should -Contain 'ReadOnly'
        $commands = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] }, $true))
        $first = { param($name) @($commands | Where-Object { $_.GetCommandName() -eq $name } | ForEach-Object { $_.Extent.StartOffset } | Sort-Object)[0] }
        $decision = & $first 'Resolve-WorkerInstallMode'
        $decision | Should -Not -BeNullOrEmpty
        $decision | Should -BeLessThan (& $first 'Initialize-WorkerDirectory')
        $decision | Should -BeLessThan (& $first 'Set-WorkerMode')
        $setters = @($commands | Where-Object { $_.GetCommandName() -eq 'Set-WorkerMode' })
        # Revocation can only set read-only on a leftover task. A new
        # installation uses the mode decision, as does a task upgrade.
        $setters.Count | Should -Be 2
        @($setters | ForEach-Object { $_.CommandElements[2].Extent.Text }) | Should -Be @('$true', '$readOnly')
        $upgrade = @($commands | Where-Object { $_.GetCommandName() -eq 'Update-WorkerInstallation' })
        $upgrade.Count | Should -Be 1
        $upgrade[0].CommandElements[4].Extent.Text | Should -BeExactly '$mode'
        $upgrade[0].CommandElements[6].Extent.Text | Should -BeExactly '{ Suspend-WorkerTask $directory $context.Clock }'
        $upgrade[0].CommandElements[7].Extent.Text | Should -BeExactly '{ Resume-WorkerTask $directory }'
        $decide = @($commands | Where-Object { $_.GetCommandName() -eq 'Resolve-WorkerInstallMode' })[0]
        @($decide.CommandElements[-2..-1].Extent.Text) | Should -Be @('([bool]$ReadOnly)', '$existing')
        $decision | Should -BeLessThan $upgrade[0].Extent.StartOffset
    }
}
Describe 'PowerShell logging policy' {
    It 'reads a value the way Windows PowerShell 5.1 does: any type that reads as 1 counts as on' {
        $empty = Get-WorkerLoggingPolicy $registryRoot $userRegistryRoot
        $empty.ModuleLogging | Should -BeFalse
        $empty.ScriptBlockLogging | Should -BeFalse
        $empty.Transcription | Should -BeFalse
        foreach ($root in @($registryRoot, $userRegistryRoot)) {
            foreach ($pair in @(@('ModuleLogging','EnableModuleLogging'), @('ScriptBlockLogging','EnableScriptBlockLogging'), @('Transcription','EnableTranscripting'))) {
                $null = New-Item -Path ($root + '\' + $pair[0]) -Force
            }
        }
        Set-ItemProperty -LiteralPath ($registryRoot + '\ModuleLogging') -Name EnableModuleLogging -Value 1 -Type DWord
        Set-ItemProperty -LiteralPath ($registryRoot + '\ScriptBlockLogging') -Name EnableScriptBlockLogging -Value 0 -Type DWord
        Set-ItemProperty -LiteralPath ($registryRoot + '\Transcription') -Name EnableTranscripting -Value '1' -Type String
        $found = Get-WorkerLoggingPolicy $registryRoot $userRegistryRoot
        $found.ModuleLogging | Should -BeTrue
        $found.ScriptBlockLogging | Should -BeFalse
        $found.Transcription | Should -BeTrue -Because 'PowerShell compares value.ToString() with "1", so REG_SZ "1" is on'
        Set-ItemProperty -LiteralPath ($registryRoot + '\Transcription') -Name EnableTranscripting -Value 1 -Type QWord
        (Get-WorkerLoggingPolicy $registryRoot $userRegistryRoot).Transcription | Should -BeTrue
        foreach ($off in @(0, 2, '0', 'true', '01', ' 1', '')) {
            $type = if ($off -is [string]) { 'String' } else { 'DWord' }
            Set-ItemProperty -LiteralPath ($registryRoot + '\Transcription') -Name EnableTranscripting -Value $off -Type $type
            (Get-WorkerLoggingPolicy $registryRoot $userRegistryRoot).Transcription | Should -BeFalse -Because ('value ' + $off)
        }
    }
    It 'reads HKCU after HKLM: a user-scope policy counts, and HKLM saying 0 does not hide it' {
        foreach ($root in @($registryRoot, $userRegistryRoot)) {
            foreach ($key in @('ModuleLogging','ScriptBlockLogging')) { $null = New-Item -Path ($root + [char]92 + $key) -Force }
        }
        Set-ItemProperty -LiteralPath ($registryRoot + '\ModuleLogging') -Name EnableModuleLogging -Value 1 -Type DWord
        Set-ItemProperty -LiteralPath ($registryRoot + '\ScriptBlockLogging') -Name EnableScriptBlockLogging -Value 0 -Type DWord
        Remove-ItemProperty -LiteralPath ($userRegistryRoot + '\ModuleLogging') -Name EnableModuleLogging -ErrorAction SilentlyContinue
        Set-ItemProperty -LiteralPath ($userRegistryRoot + '\ScriptBlockLogging') -Name EnableScriptBlockLogging -Value 1 -Type DWord
        Set-ItemProperty -LiteralPath ($userRegistryRoot + '\ModuleLogging') -Name EnableModuleLogging -Value '1' -Type String
        $found = Get-WorkerLoggingPolicy $registryRoot $userRegistryRoot
        $found.ScriptBlockLogging | Should -BeTrue
        $found.ModuleLogging | Should -BeTrue
        # Only the machine key set: still on, so the user hive is an addition, not a replacement.
        (Get-WorkerLoggingPolicy $registryRoot ($userRegistryRoot + '-absent')).ModuleLogging | Should -BeTrue
        (Get-WorkerLoggingPolicy ($registryRoot + '-absent') ($userRegistryRoot + '-absent')).ModuleLogging | Should -BeFalse
    }
    It 'refuses writes for Module Logging or Transcription and only reports Script Block Logging' {
        Get-WorkerLoggingRefusal @{ ModuleLogging = $true; ScriptBlockLogging = $false; Transcription = $false } | Should -BeExactly 'powershell_logging_active'
        Get-WorkerLoggingRefusal @{ ModuleLogging = $false; ScriptBlockLogging = $false; Transcription = $true } | Should -BeExactly 'powershell_logging_active'
        Get-WorkerLoggingRefusal @{ ModuleLogging = $false; ScriptBlockLogging = $true; Transcription = $false } | Should -BeExactly ''
        Format-WorkerLoggingPolicy @{ ModuleLogging = $true; ScriptBlockLogging = $false; Transcription = $false } | Should -BeExactly 'PowerShell logging policy: Module Logging ON, Script Block Logging off, Transcription off'
    }
    It 'reports what SYSTEM sees: HKLM and the S-1-5-18 user hive, never the signed-in user''s HKCU' {
        $script:read = @()
        Mock Get-ItemProperty { $script:read += $LiteralPath }
        $null = Get-WorkerSystemLoggingPolicy
        $user = @($script:read | Where-Object { $_ -notlike 'HKLM:*' })
        $user.Count | Should -Be 3
        $user | ForEach-Object { $_ | Should -BeLike 'Registry::HKEY_USERS\S-1-5-18\SOFTWARE\Policies\Microsoft\Windows\PowerShell\*' }
        @($script:read | Where-Object { $_ -like 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\*' }).Count | Should -Be 3
        # The status script uses that view.
        $status = [IO.File]::ReadAllText((Join-Path $base 'Status-Worker.ps1'))
        $status | Should -Match 'Get-WorkerSystemLoggingPolicy'
        $status | Should -Not -Match 'Get-WorkerLoggingPolicy'
    }
    It 'says which hive turned a setting on' {
        # Stand-ins as above: the SYSTEM view takes the two roots it should read.
        $machine = $registryRoot + '-hives'; $system = $userRegistryRoot + '-hives'
        try {
            foreach ($path in @("$machine\ModuleLogging", "$machine\Transcription", "$system\ScriptBlockLogging", "$system\Transcription")) { $null = New-Item -Path $path -Force }
            Set-ItemProperty -LiteralPath "$machine\ModuleLogging" -Name EnableModuleLogging -Value 1
            Set-ItemProperty -LiteralPath "$system\ScriptBlockLogging" -Name EnableScriptBlockLogging -Value 1
            Set-ItemProperty -LiteralPath "$machine\Transcription" -Name EnableTranscripting -Value 1
            Set-ItemProperty -LiteralPath "$system\Transcription" -Name EnableTranscripting -Value 1
            $found = Get-WorkerSystemLoggingPolicy $machine $system
            Format-WorkerLoggingPolicy $found 'SYSTEM''s user hive' | Should -BeExactly "PowerShell logging policy: Module Logging ON (set in HKLM), Script Block Logging ON (set in SYSTEM's user hive), Transcription ON (set in HKLM and SYSTEM's user hive)"
            Format-WorkerLoggingPolicy (Get-WorkerSystemLoggingPolicy ($machine + '-absent') ($system + '-absent')) 'SYSTEM''s user hive' | Should -BeExactly 'PowerShell logging policy: Module Logging off, Script Block Logging off, Transcription off'
        } finally {
            foreach ($path in @($machine, $system)) { if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse } }
        }
    }
    It 'reads PowerShell 7''s own policy keys and configuration files when it is present' {
        $core = $registryRoot + '-core'; $userCore = $userRegistryRoot + '-core'
        $install = New-TestDirectory; $userConfig = Join-Path (New-TestDirectory) 'powershell.config.json'
        $none = Join-Path (New-TestDirectory) 'powershell.config.json'
        $read = { param($config = $none) Get-WorkerCoreLoggingPolicy @($install) $core $userCore $config }
        try {
            Get-WorkerCoreLoggingPolicy @() $core $userCore $none | Should -BeNullOrEmpty
            Get-WorkerLoggingRefusal (& $read) | Should -BeExactly ''
            foreach ($pair in @(@($core, 'ModuleLogging', 'EnableModuleLogging'), @($userCore, 'Transcription', 'EnableTranscripting'), @($core, 'ScriptBlockLogging', 'EnableScriptBlockLogging'))) {
                $key = $pair[0] + [char]92 + $pair[1]
                $null = New-Item -Path $key -Force
                Set-ItemProperty -LiteralPath $key -Name $pair[2] -Value 1 -Type DWord
                (& $read)[$pair[1]] | Should -BeTrue -Because $key
                # Not present, so not read.
                Get-WorkerCoreLoggingPolicy @() $core $userCore $none | Should -BeNullOrEmpty
                Remove-Item -LiteralPath $key
            }
            $file = Join-Path $install 'powershell.config.json'
            foreach ($case in @(
                @('{"PowerShellPolicies":{"ModuleLogging":{"EnableModuleLogging":true}}}', $true, $false),
                @('{"PowerShellPolicies":{"Transcription":{"EnableTranscripting":true}}}', $false, $true),
                @('{"Transcription":{"EnableTranscripting":"True"}}', $false, $true),
                @('{"powershellpolicies":{"modulelogging":{"enablemodulelogging":1}}}', $true, $false),
                @('{"PowerShellPolicies":{"ModuleLogging":{"EnableModuleLogging":false},"Transcription":{"EnableTranscripting":false}}}', $false, $false),
                @('{"Microsoft.PowerShell:ExecutionPolicy":"RemoteSigned","PowerShellPolicies":{"ScriptBlockLogging":{"EnableScriptBlockLogging":true}}}', $false, $false),
                @('{ not json', $true, $true)
            )) {
                foreach ($target in @($file, $userConfig)) {
                    [IO.File]::WriteAllText($target, $case[0])
                    $found = & $read $userConfig
                    $found.ModuleLogging | Should -Be $case[1] -Because ($case[0] + ' in ' + $target)
                    $found.Transcription | Should -Be $case[2] -Because ($case[0] + ' in ' + $target)
                    [IO.File]::Delete($target)
                }
            }
            [IO.File]::WriteAllText($file, '{ not json')
            Format-WorkerLoggingPolicy (& $read) 'HKCU' 'PowerShell 7' | Should -Match '^PowerShell 7 logging policy: Module Logging ON \(set in .*powershell\.config\.json \(unreadable\)\)'
        } finally {
            foreach ($path in @($core, $userCore)) { if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse } }
        }
    }
    It 'pins the registry keys that are read by default' {
        $default = {
            param([string] $Function, [string] $Name)
            $found = @((Get-Command $Function).ScriptBlock.Ast.Parameters | Where-Object { $_.Name.VariablePath.UserPath -ceq $Name })
            $found.Count | Should -Be 1 -Because "$Function -$Name"
            return $found[0].DefaultValue.SafeGetValue()
        }
        $policies = 'SOFTWARE\Policies\Microsoft'
        & $default 'Get-WorkerLoggingPolicy' 'Root' | Should -BeExactly "HKLM:\$policies\Windows\PowerShell"
        & $default 'Get-WorkerLoggingPolicy' 'UserRoot' | Should -BeExactly "HKCU:\$policies\Windows\PowerShell"
        & $default 'Get-WorkerCoreLoggingPolicy' 'Root' | Should -BeExactly "HKLM:\$policies\PowerShellCore"
        & $default 'Get-WorkerCoreLoggingPolicy' 'UserRoot' | Should -BeExactly "HKCU:\$policies\PowerShellCore"
        & $default 'Get-WorkerSystemLoggingPolicy' 'Root' | Should -BeExactly "HKLM:\$policies\Windows\PowerShell"
        & $default 'Get-WorkerSystemLoggingPolicy' 'UserRoot' | Should -BeExactly "Registry::HKEY_USERS\S-1-5-18\$policies\Windows\PowerShell"
        & $default 'Get-WorkerCorePowerShellHomes' 'Installed' | Should -BeExactly 'HKLM:\SOFTWARE\Microsoft\PowerShellCore\InstalledVersions'
    }
    It 'counts a policy value that is there but cannot be read as on, and says so' {
        $machine = $registryRoot + '-denied'; $user = $userRegistryRoot + '-denied'
        try {
            foreach ($root in @($machine, $user)) {
                $null = New-Item -Path "$root\ModuleLogging" -Force
                Set-ItemProperty -LiteralPath "$root\ModuleLogging" -Name EnableModuleLogging -Value 0 -Type DWord
            }
            $null = New-Item -Path "$machine\Transcription" -Force # a key with no values is off
            $read = { Get-WorkerLoggingPolicy $machine $user }
            (& $read).ModuleLogging | Should -BeFalse
            (& $read).Transcription | Should -BeFalse
            Invoke-WithUnreadableKey "$machine\ModuleLogging" {
                $found = & $read
                $found.ModuleLogging | Should -BeTrue
                $found.Transcription | Should -BeFalse
                $found.Hives.ModuleLogging | Should -Be @('HKLM (unreadable)')
                Get-WorkerLoggingRefusal $found | Should -BeExactly 'powershell_logging_active'
                Format-WorkerLoggingPolicy $found | Should -Match 'Module Logging ON \(unreadable\), .*Transcription off'
            }
            Invoke-WithUnreadableKey "$user\ModuleLogging" {
                $found = & $read
                Get-WorkerLoggingRefusal $found | Should -BeExactly 'powershell_logging_active'
                Format-WorkerLoggingPolicy $found 'SYSTEM''s user hive' | Should -Match 'Module Logging ON \(set in SYSTEM''s user hive \(unreadable\)\)'
            }
            (& $read).ModuleLogging | Should -BeFalse -Because 'the value itself reads as 0'
        } finally {
            foreach ($path in @($machine, $user)) { if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse } }
        }
    }
    It 'counts a PowerShell 7 configuration file that cannot be read as on' {
        $install = New-TestDirectory
        # Something is there under that name, and reading it is refused.
        $null = [IO.Directory]::CreateDirectory((Join-Path $install 'powershell.config.json'))
        $found = Get-WorkerCoreLoggingPolicy @($install) ($registryRoot + '-none') ($userRegistryRoot + '-none') (Join-Path (New-TestDirectory) 'powershell.config.json')
        $found.ModuleLogging | Should -BeTrue
        $found.Transcription | Should -BeTrue
        Format-WorkerLoggingPolicy $found 'HKCU' 'PowerShell 7' | Should -Match 'powershell\.config\.json \(unreadable\)'
    }
    It 'still counts what cannot be read as on after the readers have run often enough to be compiled' {
        # Windows PowerShell 5.1 compiles a script block after some runs; missing and unreadable
        # then take the same path through it, interleaved.
        $install = New-TestDirectory; $blocked = New-TestDirectory
        $null = [IO.Directory]::CreateDirectory((Join-Path $blocked 'powershell.config.json'))
        $none = Join-Path (New-TestDirectory) 'powershell.config.json'
        $machine = $registryRoot + '-compiled'; $absent = $userRegistryRoot + '-compiled-absent'
        $null = New-Item -Path "$machine\ModuleLogging" -Force
        try {
            Invoke-WithUnreadableKey "$machine\ModuleLogging" {
                for ($i = 0; $i -lt 40; $i++) {
                    $found = Get-WorkerCoreLoggingPolicy @($install) $absent $absent $none
                    $found.ModuleLogging | Should -BeFalse -Because "missing, run $i"
                    $found = Get-WorkerCoreLoggingPolicy @($blocked) $absent $absent $none
                    $found.ModuleLogging | Should -BeTrue -Because "unreadable file, run $i"
                    (Get-WorkerLoggingPolicy $machine $absent).ModuleLogging | Should -BeTrue -Because "unreadable key, run $i"
                    (Get-WorkerLoggingPolicy $absent $absent).ModuleLogging | Should -BeFalse -Because "absent key, run $i"
                }
            }
        } finally { Remove-Item -LiteralPath $machine -Recurse }
    }
    It 'has no typed catch in a shipped script, which Windows PowerShell 5.1 can mismatch' {
        foreach ($file in Get-ChildItem -LiteralPath $base -Filter '*.ps1') {
            $ast = [Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$null)
            $typed = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.CatchClauseAst] -and $node.CatchTypes.Count -gt 0 }, $true))
            @($typed | ForEach-Object { $_.Extent.Text }) | Should -BeNullOrEmpty -Because $file.Name
        }
    }
    It 'fails PowerShell 7 discovery when it cannot look: <what>' -TestCases @(
        @{ what = 'the registrations' }, @{ what = 'one registration' }, @{ what = 'Program Files' }
    ) {
        $key = $registryRoot + '-installed-denied-' + $what.Replace(' ', '')
        $programs = New-TestDirectory
        $null = New-Item -Path "$key\a" -Force
        Set-ItemProperty -LiteralPath "$key\a" -Name InstallLocation -Value (New-TestDirectory)
        try {
            Get-WorkerCorePowerShellHomes $key $programs '' | Should -BeNullOrEmpty
            # Whatever the caller does with errors.
            $look = { $ErrorActionPreference = 'SilentlyContinue'; Get-WorkerCorePowerShellHomes $key $programs '' }
            if ($what -eq 'Program Files') {
                [IO.File]::WriteAllText((Join-Path $programs 'PowerShell'), 'not a directory')
                { & $look } | Should -Throw -ExpectedMessage 'powershell_discovery_failed'
            } else {
                $denied = if ($what -eq 'one registration') { "$key\a" } else { $key }
                Invoke-WithUnreadableKey $denied { { & $look } | Should -Throw -ExpectedMessage 'powershell_discovery_failed' }
            }
        } finally { if (Test-Path -LiteralPath $key) { Remove-Item -LiteralPath $key -Recurse } }
    }
    It 'counts everything as on, and refuses delivery, when PowerShell 7 discovery fails' {
        Mock Test-WorkerInputRedirected { $false }
        Mock Get-WorkerCorePowerShellHomes { throw 'powershell_discovery_failed' }
        $seven = Get-WorkerCoreLoggingPolicy -Root ($registryRoot + '-none') -UserRoot ($userRegistryRoot + '-none') -UserConfig (Join-Path (New-TestDirectory) 'powershell.config.json')
        $seven | Should -Not -BeNullOrEmpty
        $seven.ModuleLogging | Should -BeTrue
        $seven.ScriptBlockLogging | Should -BeTrue
        $seven.Transcription | Should -BeTrue
        Format-WorkerLoggingPolicy $seven 'HKCU' 'PowerShell 7' | Should -Match 'Module Logging ON \(set in the list of PowerShell 7 installations \(unreadable\)\)'
        $clear = @{ ModuleLogging = $false; ScriptBlockLogging = $false; Transcription = $false }
        $merged = Get-WorkerInstallerLoggingPolicy $clear $seven
        { Resolve-WorkerInstallMode $true { 'ENABLE' } $merged } | Should -Throw -ExpectedMessage 'powershell_logging_active'
        Resolve-WorkerInstallMode $false { 'ENABLE' } $merged | Should -BeExactly 'read-only'
        # Looked for and found none is still "no PowerShell 7".
        Mock Get-WorkerCorePowerShellHomes { }
        Get-WorkerCoreLoggingPolicy -Root ($registryRoot + '-none') -UserRoot ($userRegistryRoot + '-none') | Should -BeNullOrEmpty
    }
    It 'finds PowerShell 7 by what runs, what is registered and what is in Program Files' {
        $programs = New-TestDirectory; $running = New-TestDirectory; $registered = New-TestDirectory; $absent = New-TestDirectory
        $seven = Join-Path (Join-Path $programs 'PowerShell') '7'
        $null = [IO.Directory]::CreateDirectory($seven)
        $key = $registryRoot + '-installed'
        try {
            foreach ($directory in @($seven, $running, $registered)) { [IO.File]::WriteAllBytes((Join-Path $directory 'pwsh.exe'), [byte[]]@(0)) }
            Get-WorkerCorePowerShellHomes ($key + '-none') (New-TestDirectory) '' | Should -BeNullOrEmpty
            foreach ($pair in @(@('a', ($registered + '\')), @('b', $absent))) {
                $null = New-Item -Path ($key + [char]92 + $pair[0]) -Force
                Set-ItemProperty -LiteralPath ($key + [char]92 + $pair[0]) -Name InstallLocation -Value $pair[1]
            }
            $found = @(Get-WorkerCorePowerShellHomes $key $programs $running)
            $found | Should -Be @(@($seven, $running, $registered) | Sort-Object)
        } finally { if (Test-Path -LiteralPath $key) { Remove-Item -LiteralPath $key -Recurse } }
    }
    It 'refuses to enable delivery in the installer when only PowerShell 7 logging is on' {
        Mock Test-WorkerInputRedirected { $false }
        $clear = @{ ModuleLogging = $false; ScriptBlockLogging = $false; Transcription = $false }
        foreach ($name in @('ModuleLogging','Transcription')) {
            $seven = $clear.Clone(); $seven[$name] = $true
            $merged = Get-WorkerInstallerLoggingPolicy $clear $seven
            { Resolve-WorkerInstallMode $true { 'ENABLE' } $merged } | Should -Throw -ExpectedMessage 'powershell_logging_active' -Because $name
            # A read-only install is not refused.
            Resolve-WorkerInstallMode $false { 'ENABLE' } $merged | Should -BeExactly 'read-only'
        }
        Resolve-WorkerInstallMode $true { 'ENABLE' } (Get-WorkerInstallerLoggingPolicy $clear $null) | Should -BeExactly 'delivery'
        $on = @{ ModuleLogging = $true; ScriptBlockLogging = $false; Transcription = $false }
        (Get-WorkerInstallerLoggingPolicy $on $clear).ModuleLogging | Should -BeTrue
        # The installer decides with that merged view; the SYSTEM task, which is 5.1, keeps its own.
        $installer = [IO.File]::ReadAllText((Join-Path $base 'Install-Worker.ps1'))
        $installer | Should -Match '\$logging = Get-WorkerInstallerLoggingPolicy\b'
        $installer | Should -Not -Match 'Get-WorkerLoggingPolicy'
    }
    It 'gives every refusal code a plain sentence and a place in the log' {
        $codes = 'worker_read_only','powershell_logging_active','worker_mode_no_console','worker_mode_invalid','import_leaf_foreign_key','import_leaf_selected','import_selection_unreadable','binding_http_sys_rdgw','binding_http_sys_foreign_owner','binding_http_sys_absent_specific_ip','binding_http_sys_absent_sni','binding_http_sys_sni_shadows','binding_iis_tls_flags_unsupported','binding_http_sys_unreadable','binding_http_sys_rdgw_unconfigured','binding_http_sys_other_changed','binding_http_sys_other_unverified','binding_certificate_not_delivered','binding_shared_iis_endpoint','binding_iis_other_changed','binding_iis_other_unverified','binding_iis_write_held','binding_iis_commit_failed','iis_hold_set','iis_hold_cleared','worker_hold_no_console','worker_hold_clear_cancelled','worker_hold_busy'
        $context = New-WorkerContext (New-TestDirectory) $null $null (New-WorkerClock)
        foreach ($code in $codes) {
            Get-WorkerEventText $code | Should -Not -BeNullOrEmpty
            { Write-WorkerLog $context $code } | Should -Not -Throw
        }
    }
}
Describe 'Secrets are never PowerShell strings' {
    It 'reveals nothing through ToString, JSON, formatting or string interpolation' {
        $text = New-TestSecretText
        $secret = [Vernimp.Windows.Secret]::Parse($text)
        try {
            foreach ($shown in @($secret.ToString(), "$secret", (ConvertTo-Json @{ s = $secret } -Depth 4), ($secret | Format-List * | Out-String), ($secret | Out-String), (@($secret) -join ','))) { $shown | Should -Not -Match ([regex]::Escape($text)) }
            @($secret.GetType().GetProperties() | ForEach-Object Name) | Should -Be @('IsEmpty')
        } finally { $secret.Dispose() }
    }
    It 'accepts only the canonical 43-character form and rejects everything else' {
        foreach ($bad in @('', 'short', ('A' * 44), ('A' * 42 + 'B'), ('A' * 41 + '!A'), ('A' * 42 + '=') )) {
            { [Vernimp.Windows.Secret]::Parse($bad) } | Should -Throw
        }
        [Vernimp.Windows.Secret]::Generate().IsEmpty | Should -BeFalse
        [Vernimp.Windows.Secret]::None().IsEmpty | Should -BeTrue
    }
    It 'decodes lease secrets straight into holders and refuses a malformed one' {
        $password = New-TestSecretText; $token = New-TestSecretText
        $lease = ConvertFrom-TestJson ('{"id":"op","lease":"l","lease_seconds":120,"operation":{"kind":"import_pfx","fingerprint":"' + ('a' * 64) + '","password":"' + $password + '","artifact_token":"' + $token + '"}}')
        $lease.operation.password | Should -BeOfType ([Vernimp.Windows.Secret])
        $lease.operation.artifact_token | Should -BeOfType ([Vernimp.Windows.Secret])
        { Assert-WorkerLease $lease } | Should -Not -Throw
        ((ConvertTo-Json $lease -Depth 6) -cmatch [regex]::Escape($password)) | Should -BeFalse
        { ConvertFrom-TestJson ('{"operation":{"password":"' + ('A' * 42 + 'B') + '"}}') } | Should -Throw -ExpectedMessage 'protocol_value'
        { ConvertFrom-TestJson '{"operation":{"password":7}}' | ForEach-Object { Assert-WorkerSecret $_.operation.password } } | Should -Throw -ExpectedMessage 'protocol_value'
    }
    It 'writes a request body with secrets as bytes, and the identity file keeps its on-disk shape' {
        $code = New-TestSecretText
        $bytes = [Vernimp.Windows.WireJson]::Encode(@{ hostname = 'h.example.test'; code = [Vernimp.Windows.Secret]::Parse($code); n = 3 })
        $decoded = ConvertFrom-WorkerJson $bytes
        $decoded.hostname | Should -BeExactly 'h.example.test'
        [Text.Encoding]::UTF8.GetString($bytes) | Should -Match ('"code":"' + $code + '"')
        $directory = New-TestDirectory
        $context = New-WorkerContext $directory $null $null (New-WorkerClock)
        $receipt = New-TestSecretText
        $state = [ordered]@{ origin = 'https://h.example.test:8444/'; hostname = 'h.example.test'; root = ('a' * 64); key = ('VernimpWorker-' + ('b' * 32))
            public_key = ('c' * 64); receipt = [Vernimp.Windows.Secret]::Parse($receipt); id = ''; client = '' }
        Save-WorkerIdentityState $context $state
        ([IO.File]::ReadAllText((Join-Path $directory 'identity.json'))) | Should -Match ('"receipt":"' + $receipt + '"')
        $back = Read-WorkerIdentityState $directory
        $back.receipt | Should -BeOfType ([Vernimp.Windows.Secret])
        $back.receipt.IsEmpty | Should -BeFalse
        # A file written by an earlier agent has an empty receipt after confirmation.
        $state.receipt = [Vernimp.Windows.Secret]::None()
        Save-WorkerIdentityState $context $state
        (Read-WorkerIdentityState $directory).receipt.IsEmpty | Should -BeTrue
    }
    It 'fails if a secret-carrying function takes a [string] again' {
        $allowed = @{
            'Install-WorkerPfx' = @('Fingerprint','Id','Personal','Intermediate'); 'Open-WorkerPfx' = @()
            # UpdateId and RequestTags identify operations. Both are validated before use in headers.
            # A tag grants no access. The authenticated host scopes every lookup.
            # AgentRoot is one of five fixed words in a request, and a public certificate in the stored state.
            'Invoke-WorkerFirstRequest' = @('Route')
            'Invoke-WorkerRequest' = @('Route','ReportBody','UpdateId','RequestTags','AgentRoot'); 'Write-WorkerAtomic' = @('Path'); 'Write-WorkerText' = @('Path','Text')
            # FileName is identity.json as the folder spells it. It holds no secret.
            'Save-WorkerIdentityState' = @(); 'Read-WorkerIdentityState' = @('Directory','FileName'); 'ConvertFrom-WorkerJson' = @()
            'Assert-WorkerSecret' = @(); 'Get-WorkerClientState' = @('Store','AgentRoot'); 'Save-WorkerPending' = @(); 'Invoke-WorkerLease' = @()
            'Invoke-WorkerLeaseUnguarded' = @(); 'Invoke-WorkerOperation' = @(); 'Invoke-WorkerCycle' = @(); 'New-WorkerSecret' = @()
        }
        $functions = @{}
        foreach ($file in Get-ChildItem -LiteralPath $base -Filter '*.ps1') { foreach ($f in Get-ScriptFunctions $file.FullName) { $functions[$f.Name] = $f } }
        foreach ($name in $allowed.Keys) {
            $functions.ContainsKey($name) | Should -BeTrue -Because $name
            foreach ($parameter in $functions[$name].Parameters) {
                $type = if ($parameter.Attributes.Count -gt 0 -and $parameter.Attributes[0] -is [Management.Automation.Language.TypeConstraintAst]) { $parameter.Attributes[0].TypeName.FullName } else { '' }
                $variable = $parameter.Name.VariablePath.UserPath
                if ($type -eq 'string') { $variable | Should -BeIn $allowed[$name] -Because "$name takes a [string] $variable" }
            }
        }
        # And any parameter anywhere named like a secret must not be a [string].
        foreach ($f in $functions.Values) {
            foreach ($parameter in $f.Parameters) {
                $variable = $parameter.Name.VariablePath.UserPath
                if ($f.Name -ne 'Get-WorkerEventText' -and $variable -match '(?i)password|token|secret|receipt|\Acode\z' -and $parameter.Attributes.Count -gt 0) { $parameter.Attributes[0].TypeName.FullName | Should -Not -Be 'string' -Because ($f.Name + ' ' + $variable) }
            }
        }
        $typeOf = { param($fn, $name) ($functions[$fn].Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq $name }).Attributes[0].TypeName.FullName }
        (& $typeOf 'Install-WorkerPfx' 'Password') | Should -Be 'Vernimp.Windows.Secret'
        (& $typeOf 'Open-WorkerPfx' 'Password') | Should -Be 'Vernimp.Windows.Secret'
        (& $typeOf 'ConvertFrom-WorkerJson' 'Utf8') | Should -Be 'byte[]'
        (& $typeOf 'Write-WorkerAtomic' 'Bytes') | Should -Be 'byte[]'
    }
    It 'keeps plaintext conversions of secrets out of the shipped scripts' {
        foreach ($file in Get-ChildItem -LiteralPath $base -Filter '*.ps1') {
            $text = [IO.File]::ReadAllText($file.FullName)
            $text | Should -Not -Match '\[Vernimp\.Windows\.Secret\]::Parse' -Because $file.Name
            $text | Should -Not -Match '(?i)AsPlainText|PtrToStringBSTR|SecureStringToBSTR|ConvertFrom-SecureString' -Because $file.Name
        }
    }
}
Describe 'The strict wire reader' {
    It 'refuses what the contract refuses' {
        $cases = [ordered]@{
            '{"a":1,"a":2}' = 'protocol_field'; '{"A":1}' = 'protocol_field'; ('{"a' + [char]92 + 'u0062":1}') = 'protocol_field'; '{"a":01}' = 'protocol_json'
            '{"a":1.5}' = 'protocol_number'; '{"a":1e3}' = 'protocol_number'; '{"a":1}{}' = 'protocol_json'; '[1]' = 'protocol_json'
            '{"a":[1,]}' = 'protocol_json'; '{"a":"x\q"}' = 'protocol_json'; '{"a":9223372036854775808}' = 'protocol_number'
        }
        foreach ($text in $cases.Keys) { { ConvertFrom-TestJson $text } | Should -Throw -ExpectedMessage $cases[$text] -Because $text }
        { ConvertFrom-WorkerJson ([byte[]](0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0xff, 0x22, 0x7d)) } | Should -Throw -ExpectedMessage 'protocol_json'
        { ConvertFrom-TestJson ('{"a":' + ('[' * 13) + (']' * 13) + '}') } | Should -Throw -ExpectedMessage 'protocol_json'
        { ConvertFrom-TestJson ('{"a":[' + ((1..257) -join ',') + ']}') } | Should -Throw -ExpectedMessage 'protocol_array'
    }
    It 'decodes typed values as the PowerShell reader did' {
        $bs = [string][char]92
        $value = ConvertFrom-TestJson ('{"s":"a' + $bs + 'u00e9' + $bs + 'n","n":-12,"t":true,"f":false,"z":null,"o":{"x":[1,"2",{"y":3}]}}')
        $value.s | Should -BeExactly ("a" + [char]0xe9 + "`n")
        $value.n | Should -BeOfType ([long])
        $value.n | Should -Be -12
        $value.t | Should -BeTrue
        $value.z | Should -BeNullOrEmpty
        $value.o.x -is [object[]] | Should -BeTrue
        $value.o.x[2].y | Should -Be 3
    }
}
Describe 'A reply that fails to parse leaves no secret holder behind' {
    BeforeAll {
        function Test-SecretDisposed($Secret) {
            try { $null = $Secret.ImportPfx([byte[]]@(1,2,3), [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet); return $false }
            catch { $e = $_.Exception; while ($null -ne $e.InnerException) { $e = $e.InnerException }; return ($e -is [ObjectDisposedException]) }
        }
        function Invoke-TestParse([string] $Text, $Made) { return ,([Vernimp.Windows.WireJson]::Parse([Text.Encoding]::UTF8.GetBytes($Text), $Made)) }
    }
    It 'disposes every holder already decoded when <name>' -TestCases @(
        @{ name = 'a later member is invalid, inside the same object'; shape = '{"operation":{"password":"P","artifact_token":"T","a":1.5}}' }
        @{ name = 'the next secret is not canonical'; shape = '{"operation":{"password":"P","artifact_token":"short"}}' }
        @{ name = 'a member is repeated after a nested object'; shape = '{"operation":{"password":"P","artifact_token":"T"},"operation":1}' }
        @{ name = 'data follows the document'; shape = '{"password":"P","artifact_token":"T"}x' }
        @{ name = 'the document is truncated'; shape = '{"operation":{"password":"P","artifact_token":"T",' }
        @{ name = 'a later array is too deep'; shape = '{"password":"P","artifact_token":"T","a":[[[[[[[[[[[[[1]]]]]]]]]]]]]}' }
    ) {
        $text = $shape.Replace('"P"', '"' + (New-TestSecretText) + '"').Replace('"T"', '"' + (New-TestSecretText) + '"')
        $made = [Collections.Generic.List[Vernimp.Windows.Secret]]::new()
        { Invoke-TestParse $text $made } | Should -Throw
        $made.Count | Should -BeGreaterOrEqual 1
        foreach ($holder in $made) { Test-SecretDisposed $holder | Should -BeTrue }
    }
    It 'keeps the holders of a reply that parses' {
        $made = [Collections.Generic.List[Vernimp.Windows.Secret]]::new()
        $value = Invoke-TestParse ('{"operation":{"password":"' + (New-TestSecretText) + '"}}') $made
        $made.Count | Should -Be 1
        [object]::ReferenceEquals($made[0], $value.operation.password) | Should -BeTrue
        Test-SecretDisposed $value.operation.password | Should -BeFalse
        $value.operation.password.Dispose()
    }
    It 'disposes a secret that an identity answer has no place for: claim <status>' -TestCases @(@{ status = 202 }, @{ status = 200 }) {
        $ctx = New-WorkerContext (New-TestDirectory) $null $null (New-WorkerClock)
        $script:status = $status
        $script:stray = [Vernimp.Windows.Secret]::Generate()
        Mock Invoke-WorkerRequest { @{ Status = $script:status; RetryAfter = 0; Value = @{ id = 'host_1'; state = 'pending'; password = $script:stray } } }
        $receipt = [Vernimp.Windows.Secret]::Generate()
        { Invoke-WorkerCycle $ctx @{ id = ''; receipt = $receipt } @{} } | Should -Throw
        Test-SecretDisposed $script:stray | Should -BeTrue
        Test-SecretDisposed $receipt | Should -BeFalse
        $receipt.Dispose()
    }
    It 'disposes a secret that a renewal answer has no place for' {
        $ctx = New-WorkerContext (New-TestDirectory) $null $null (New-WorkerClock)
        $ctx.Client = @{ NotAfter = (& $ctx.Clock.Utc).AddDays(1) }
        $script:stray = [Vernimp.Windows.Secret]::Generate()
        Mock Invoke-WorkerRequest { @{ Status = 204; RetryAfter = 0 } } -ParameterFilter { $Route -eq 'poll' }
        Mock Invoke-WorkerRequest { @{ Status = 200; RetryAfter = 0; Value = @{ id = 'host_1'; password = $script:stray } } } -ParameterFilter { $Route -eq 'renew' }
        { Invoke-WorkerCycle $ctx @{ id = 'host_1' } @{} } | Should -Throw
        Test-SecretDisposed $script:stray | Should -BeTrue
    }
}
Describe 'The wire reader and writer and unpaired surrogates' {
    It 'refuses a lone surrogate escape with a fixed code, anywhere in a string' {
        $bs = [string][char]92
        foreach ($escape in @('ud800', 'udbff', 'udc00', 'udfff', ('ud800' + $bs + 'u0041'), ('udc00' + $bs + 'ud800'), ('ud83d' + $bs + 'ud83d'), ('ud83d' + 'x'), ('ud83d' + $bs + 'n'))) {
            { ConvertFrom-TestJson ('{"a":"' + $bs + $escape + '"}') } | Should -Throw -ExpectedMessage 'protocol_json' -Because $escape
            { ConvertFrom-TestJson ('{"a":"before' + $bs + $escape + 'after"}') } | Should -Throw -ExpectedMessage 'protocol_json' -Because ('inside ' + $escape)
        }
        { ConvertFrom-TestJson ('{"password":"' + $bs + 'ud800' + ('A' * 40) + '"}') } | Should -Throw -ExpectedMessage 'protocol_json'
    }
    It 'decodes a valid pair and every other escape to the exact characters' {
        $bs = [string][char]92
        $value = ConvertFrom-TestJson ('{"a":"x' + $bs + 'ud83d' + $bs + 'ude00' + $bs + 'u00e9' + $bs + 'n' + $bs + '/' + $bs + '"' + $bs + $bs + 'z","b":"' + $bs + 'uD83D' + $bs + 'uDE00"}')
        $expected = 'x' + [char]0xd83d + [char]0xde00 + [char]0xe9 + "`n" + '/"' + '\' + 'z'
        $value.a | Should -BeExactly $expected
        $value.b | Should -BeExactly ([string][char]0xd83d + [char]0xde00)
        $value.a.Length | Should -Be 9
        # An escaped character of a secret decodes like a plain one.
        $escaped = ($bs + 'u0041') * 43
        (ConvertFrom-TestJson ('{"password":"' + $escaped + '"}')).password | Should -BeOfType ([Vernimp.Windows.Secret])
        { ConvertFrom-TestJson ('{"password":"' + ($bs + 'u0041') * 42 + 'B"}') } | Should -Throw -ExpectedMessage 'protocol_value'
    }
    It 'never throws an unclassified exception from the writer' {
        $lone = [string][char]0xd800
        { [Vernimp.Windows.WireJson]::Encode(@{ a = $lone }) } | Should -Throw -ExpectedMessage '*protocol_json*'
        { [Vernimp.Windows.WireJson]::Encode(@{ a = ('x' + [char]0xdc00 + 'y') }) } | Should -Throw -ExpectedMessage '*protocol_json*'
        { [Vernimp.Windows.WireJson]::Encode(@{ ($lone) = 1 }) } | Should -Throw -ExpectedMessage '*protocol_json*'
        $disposed = [Vernimp.Windows.Secret]::Generate(); $disposed.Dispose()
        { [Vernimp.Windows.WireJson]::Encode(@{ a = $disposed }) } | Should -Throw -ExpectedMessage '*protocol_json*'
        $numeric = [Collections.Hashtable]::new(); $numeric.Add(1, 'x')
        { [Vernimp.Windows.WireJson]::Encode($numeric) } | Should -Throw -ExpectedMessage '*protocol_json*'
        { [Vernimp.Windows.WireJson]::Encode(@{ a = [datetime]::UtcNow }) } | Should -Throw -ExpectedMessage '*protocol_json*'
        # A valid pair still encodes, and the output is strict UTF-8.
        $pair = [string][char]0xd83d + [char]0xde00
        [Text.Encoding]::UTF8.GetString([Vernimp.Windows.WireJson]::Encode(@{ a = $pair })) | Should -BeExactly ('{"a":"' + $pair + '"}')
    }
    It 'builds a secret in an array of exactly its length, with no growing list behind it' {
        [IO.File]::ReadAllText((Join-Path $base 'Secrets.cs')) | Should -Not -Match 'List<char>'
        # A fuzz over escaped and plain secrets: whatever the escapes, the result is the canonical text or a fixed code.
        $bs = [string][char]92
        $rng = [Random]::new(7)
        $plain = New-TestSecretText
        for ($n = 0; $n -lt 200; $n++) {
            $text = [Text.StringBuilder]::new()
            foreach ($c in $plain.ToCharArray()) { if ($rng.Next(3) -eq 0) { [void]$text.Append($bs + 'u' + ([int]$c).ToString('x4')) } else { [void]$text.Append($c) } }
            $value = (ConvertFrom-TestJson ('{"password":"' + $text + '"}')).password
            $value | Should -BeOfType ([Vernimp.Windows.Secret])
            $value.Dispose()
        }
    }
}
Describe 'Vernimp-Worker-Versions may list several versions' {
    It 'continues when 1 is listed, with spaces tolerated, on one or several header lines' {
        foreach ($values in @(@('1'), @('1,2'), @('2, 1'), @(' 1 , 2 '), @("2`t,`t1"), @('3', '1,2'))) { Test-WorkerVersionHeader $values | Should -BeTrue -Because ($values -join '|') }
    }
    It 'refuses when 1 is missing or the list is malformed' {
        foreach ($values in @(@('2'), @('2,3'), @('11'), @('01'), @('1x'), @('1,,2'), @(''), @(' '), @('one'), @('1;2'), @('-1'))) { Test-WorkerVersionHeader $values | Should -BeFalse -Because ($values -join '|') }
    }
}
Describe 'Uninstall takes both locks before it unregisters the task' {
    BeforeEach {
        $directory = New-TestDirectory
        $script:order = @()
        $script:waits = 0
        $script:holder = $null
        $script:releaseAt = 3
        $clock = @{ Wait = { param($seconds) $script:waits++; if ($script:waits -eq $script:releaseAt -and $null -ne $script:holder) { $script:holder.Dispose(); $script:holder = $null } } }
        $stop = { $script:order += 'stop' }
        $unregister = {
            $script:order += 'unregister'
            { Open-WorkerLock $directory } | Should -Throw
            { Open-WorkerOperationLock $directory } | Should -Throw
        }
    }
    It 'waits for a worker that is still releasing its lock, then unregisters' {
        $script:holder = Open-WorkerLock $directory
        $locks = Enter-WorkerUninstall $directory $clock $stop $unregister
        try {
            @($script:order) | Should -Be @('stop', 'unregister')
            $script:waits | Should -Be 3
        } finally { $locks.Instance.Dispose(); $locks.Operation.Dispose() }
    }
    It 'waits for the operation lock the same way under -Force' {
        $script:holder = Open-WorkerOperationLock $directory
        $locks = Enter-WorkerUninstall $directory $clock $stop $unregister
        try { @($script:order) | Should -Be @('stop', 'unregister') } finally { $locks.Instance.Dispose(); $locks.Operation.Dispose() }
    }
    It 'leaves the task registered when a lock never frees' {
        $script:holder = Open-WorkerLock $directory
        $script:releaseAt = 999
        { Enter-WorkerUninstall $directory $clock $stop $unregister } | Should -Throw -ExpectedMessage 'The worker is still running*'
        @($script:order) | Should -Be @('stop')
        $script:waits | Should -BeLessOrEqual 10
        $script:holder.Dispose()
        $again = Open-WorkerLock $directory # nothing was left locked by the failed attempt
        $again.Dispose()
    }
    It 'refuses a lock that gained content during the stop before unregistering' {
        $path = Join-Path $directory 'instance.lock'
        { Enter-WorkerUninstall $directory $clock { [IO.File]::WriteAllText($path,'keep') } $unregister } | Should -Throw '*instance.lock*'
        $script:order.Count | Should -Be 0
        [IO.File]::ReadAllText($path) | Should -BeExactly 'keep'
    }
    It 'does not dispose an operation lock the caller already holds' {
        $held = Open-WorkerOperationLock $directory
        try {
            $locks = Enter-WorkerUninstall $directory $clock $stop { $script:order += 'unregister' } $held
            $locks.Operation | Should -Be $held
            $held.CanWrite | Should -BeTrue
            $locks.Instance.Dispose()
        } finally { $held.Dispose() }
    }
    It 'is what the uninstaller calls, not a direct unregister' {
        $text = [IO.File]::ReadAllText((Join-Path $base 'Uninstall-Worker.ps1'))
        $text | Should -Match 'Enter-WorkerUninstall'
        $text | Should -Not -Match 'Remove-WorkerTask'
        $text | Should -Not -Match 'Unregister-ScheduledTask'
    }
}
Describe 'A poll carries at most one request code' {
    It 'accepts exactly one header value of ten characters from the code alphabet' {
        Get-WorkerRequestCode @('ABCDEFGHJK') | Should -BeExactly 'ABCDEFGHJK'
        Get-WorkerRequestCode @('23456789ZZ') | Should -BeExactly '23456789ZZ'
        foreach ($values in @(@(), @('abcdefghjk'), @('ABCDEFGHJI'), @('ABCDEFGH0K'), @('ABCDEFGH1K'), @('ABCDEFGHJ'), @('ABCDEFGHJKL'),
            @('ABCDE FGHJ'), @("ABCDEFGHJK`n"), @('ABCDEFGHJK','ABCDEFGHJK'))) {
            Get-WorkerRequestCode $values | Should -BeExactly ''
        }
        Get-WorkerRequestCode $null | Should -BeExactly ''
    }
}

Describe 'Request status from a binary poll' {
    It 'binds each decision to its exact attempt and rejects malformed or repeated data' {
        $a = 'a' * 32
        $b = 'b' * 32
        Assert-WorkerRequestTags $a 'certificate-requests'
        Assert-WorkerRequestTags "$a,$b" 'poll'
        { Assert-WorkerRequestTags "$a,$b" 'certificate-requests' } | Should -Throw
        { Assert-WorkerRequestTags "$a,$a" 'poll' } | Should -Throw
        { Assert-WorkerRequestTags $a 'report' } | Should -Throw
        { Assert-WorkerRequestTags ('A' * 32) 'poll' } | Should -Throw
        $eight = (1..8 | ForEach-Object { $_.ToString('x32') }) -join ','
        Assert-WorkerRequestTags $eight 'poll'
        { Assert-WorkerRequestTags "$eight,$a" 'poll' } | Should -Throw
        { Assert-WorkerRequestTags "$a`r`n" 'certificate-requests' } | Should -Throw
        { Assert-WorkerRequestTags ('a' * 31) 'poll' } | Should -Throw
        $expected = "$a=approved,$b=pending"
        Get-WorkerRequestDecisions @($expected) "$a,$b" | Should -BeExactly $expected
        Get-WorkerRequestDecisions @("$a=verified,$b=readback") "$a,$b" | Should -BeExactly "$a=verified,$b=readback"
        Get-WorkerRequestDecisions @($expected,$expected) "$a,$b" | Should -BeExactly ''
        foreach ($bad in @("$a=approved","$a=approved,$a=declined","$b=approved,$a=pending","$a=Approved,$b=pending","$a=somewhere,$b=unknown","$a=,$b=unknown","$a=approved,$b=pending`n")) {
            Get-WorkerRequestDecisions @($bad) "$a,$b" | Should -BeExactly ''
        }
    }
    It 'accepts only one fixed decision state' {
        foreach ($valid in @('none','pending','approved','declined')) {
            Get-WorkerRequestStatus @($valid) | Should -BeExactly $valid
        }
        foreach ($bad in @('','pending,approved','Approved','approve',' approved','approved extra',"approved`n")) {
            Get-WorkerRequestStatus @($bad) | Should -BeExactly ''
        }
        Get-WorkerRequestStatus @('pending','pending') | Should -BeExactly ''
        Get-WorkerRequestStatus $null | Should -BeExactly ''
    }
}

Describe 'Destination proposals from a binary poll' {
    It 'keeps proposals bound to tracked, offered Windows services and preserves the old body' {
        $scope = 'a' * 64
        $selection = 'b' * 64
        $tag = 'c' * 32
        $context = @{ RequestDestinations = 'auto,windows_store,iis'; RequestScope = $scope }
        $old = New-WorkerCertificateRequest $context $null '' $null
        $old.Count | Should -Be 1
        $old.destination | Should -BeExactly 'auto'
        foreach ($purpose in @('renewal', 'adoption')) {
            $body = New-WorkerCertificateRequest $context 'iis' $tag ($purpose + ':' + $selection)
            $body.Count | Should -Be 2
            $body.destination | Should -BeExactly 'iis'
            $body.proposal.Count | Should -Be 2
            $body.proposal.purpose | Should -BeExactly $purpose
            $body.proposal.selection | Should -BeExactly $selection
        }
        $valid = 'adoption:' + $selection
        foreach ($invalid in @('', 'adoption:short', ('other:' + $selection), ($valid + '#'))) {
            { New-WorkerCertificateRequest $context 'iis' $tag $invalid } | Should -Throw
        }
        { New-WorkerCertificateRequest $context 'iis' '' $valid } | Should -Throw
        { New-WorkerCertificateRequest $context 'windows_store' $tag $valid } | Should -Throw
        { New-WorkerCertificateRequest $context 'rdgw' $tag $valid } | Should -Throw
        $context.RequestScope = ''
        { New-WorkerCertificateRequest $context 'iis' $tag $valid } | Should -Throw
        (New-WorkerCertificateRequest $context 'iis' $tag $null).Count | Should -Be 1
    }
    It 'only accepts one canonical subset starting with auto' {
        foreach ($valid in @('auto','auto,iis','auto,windows_ldaps,winrm_https','auto,windows_store,windows_ldaps,iis,rdp_listener,rdgw,winrm_https,sstp,rds_role')) {
            Get-WorkerRequestDestinations @($valid) | Should -BeExactly $valid
        }
        foreach ($bad in @('','iis','auto,','auto, IIS','auto,IIS','auto,iis,iis','auto,rdgw,iis','auto,unknown',"auto,iis`n")) {
            Get-WorkerRequestDestinations @($bad) | Should -BeExactly ''
        }
        Get-WorkerRequestDestinations @('auto','auto,iis') | Should -BeExactly ''
        Get-WorkerRequestDestinations $null | Should -BeExactly ''
    }
}
