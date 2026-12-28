# All machine changes are isolated here. Tests substitute the functions that
# touch machine state, or explicitly use the current-user key/store instead.
. "$PSScriptRoot/Bootstrap-Worker.ps1" -DefineOnly
. "$PSScriptRoot/RolesDirectory.ps1"
. "$PSScriptRoot/RolesRemote.ps1"
. "$PSScriptRoot/Services.ps1"
. "$PSScriptRoot/ServiceTargets.ps1"
. "$PSScriptRoot/Dns.ps1"

# The complete command for a script of the agent, to copy. Without a folder, for the script beside this file.
function Get-WorkerScriptCommand([string] $Name, [string] $Option = '', [string] $Folder = $PSScriptRoot) {
    return 'powershell -ExecutionPolicy Bypass -File "' + (Join-Path $Folder ($Name + '.ps1')) + '"' + $(if ($Option) { ' ' + $Option })
}

function Assert-WorkerRuntime {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or ![Environment]::Is64BitProcess) { throw 'VERNIMP requires 64-bit PowerShell on Windows.' }
    Assert-WorkerBuild ([Environment]::OSVersion.Version.Build)
    $framework = Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -Name Release -ErrorAction SilentlyContinue
    if ($framework -lt 528040) { throw 'VERNIMP requires .NET Framework 4.8 or later.' }
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { throw 'VERNIMP requires FullLanguage for its Windows APIs and TLS validator.' }
}
function Assert-WorkerBuild([int] $Build) {
    if ($Build -lt 17763) { throw 'VERNIMP requires Windows Server 2019 (build 17763) or later.' }
}
# Windows PowerShell runs the service as LocalSystem. Neither the installer's
# user scopes nor its Process scope (also inherited by child processes) apply.
function Get-WorkerServicePolicy($Scopes) {
    foreach ($name in 'MachinePolicy','SystemUserPolicy','SystemCurrentUser','LocalMachine','Default') {
        $value = $Scopes[$name]
        if ($value -isnot [string]) { throw 'policy_unavailable' }
        if ($value -eq 'Undefined') { continue }
        if ($value -notin @('Restricted','AllSigned','RemoteSigned','Unrestricted','Bypass')) { throw 'policy_unavailable' }
        return $value
    }
    throw 'policy_unavailable'
}

function Read-WorkerServicePolicy([string] $Target) {
    # Query the edition that runs the scripts, even when setup runs in PowerShell 7.
    # The last value is the effective policy without an inherited Process scope.
    $values = @(& $Target -NoProfile -NonInteractive -Command 'Remove-Item Env:PSExecutionPolicyPreference -ErrorAction SilentlyContinue; Get-ExecutionPolicy -Scope MachinePolicy; Get-ExecutionPolicy -Scope LocalMachine; Get-ExecutionPolicy -Scope UserPolicy; Get-ExecutionPolicy -Scope CurrentUser; Get-ExecutionPolicy')
    if ($LASTEXITCODE -ne 0 -or $values.Count -ne 5) { throw 'policy_unavailable' }
    # The default of Windows is measured, not assumed: Windows Server 2025 with nothing set gives
    # Restricted, although the documentation says RemoteSigned. A setting of the person who runs
    # setup hides the default. Then the strict one counts.
    $default = if ($values[2] -eq 'Undefined' -and $values[3] -eq 'Undefined') { $values[4] } else { 'Restricted' }
    $scopes = @{ MachinePolicy = $values[0]; LocalMachine = $values[1]; SystemUserPolicy = 'Undefined'; SystemCurrentUser = 'Undefined'; Default = $default }
    if ($scopes.MachinePolicy -eq 'Undefined') {
        # An absent setting is undefined. An unreadable SYSTEM hive is not.
        $system = [Microsoft.Win32.Registry]::Users.OpenSubKey('S-1-5-18')
        if (!$system) { throw 'policy_unavailable' }
        try {
            $group = $system.OpenSubKey('Software\Policies\Microsoft\Windows\PowerShell')
            if ($group) {
                try {
                    $enabled = $group.GetValue('EnableScripts')
                    if ($null -ne $enabled) {
                        $scopes.SystemUserPolicy = switch ([string]$enabled) {
                            '0' { 'Restricted' }
                            '1' { $group.GetValue('ExecutionPolicy') }
                            default { throw 'policy_unavailable' }
                        }
                    }
                } finally { $group.Dispose() }
            }
            $shell = $system.OpenSubKey('Software\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell')
            if ($shell) {
                try { $scopes.SystemCurrentUser = $shell.GetValue('ExecutionPolicy', 'Undefined') }
                finally { $shell.Dispose() }
            }
        } finally { $system.Dispose() }
    }
    return Get-WorkerServicePolicy $scopes
}

function Assert-WorkerInstallationPolicy {
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { throw 'VERNIMP cannot install under Constrained Language Mode. Use a policy-approved deployment.' }
    $target = [IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell\v1.0\powershell.exe')
    try { $policy = Read-WorkerServicePolicy $target }
    catch { throw 'Setup could not read the Windows PowerShell script policy of this computer for the agent service. Nothing was changed or sent.' }
    if ($policy -notin @('RemoteSigned','Unrestricted','Bypass')) {
        throw "The Windows PowerShell script policy of this computer ($policy) prevents the agent service from running its scripts. Nothing was changed or sent."
    }
    try {
        $xml = (& $target -NoProfile -NonInteractive -Command 'Get-AppLockerPolicy -Effective -Xml') -join "`n"
        if ($LASTEXITCODE -ne 0) { throw 'policy_unavailable' }
        $appLocker = ([xml]$xml).AppLockerPolicy
        if ($null -eq $appLocker) { throw 'policy_unavailable' }
    } catch { throw 'VERNIMP cannot inspect AppLocker policy; use a policy-approved deployment.' }
    # A transient compiler executable/assembly cannot be preapproved by this
    # installer. Do not claim a SYSTEM policy is safe based on an admin probe.
    if (@($appLocker.SelectNodes('RuleCollection') | Where-Object { $_.GetAttribute('EnforcementMode') -ne 'AuditOnly' -and $_.ChildNodes.Count -gt 0 }).Count -gt 0) {
        throw 'VERNIMP cannot install under enforced AppLocker rules; use a policy-approved deployment.'
    }
}
function Test-WorkerNotThere($Failure) {
    # True only when the error says the thing does not exist. The exception is looked at inside a
    # plain catch, never matched by a typed one: Windows PowerShell 5.1 hands some
    # UnauthorizedAccessExceptions to "catch [IO.DirectoryNotFoundException]" once the script block
    # has run often enough to be compiled, which would read "cannot look" as "not there".
    $exception = $Failure.Exception
    if ($exception -is [Management.Automation.MethodInvocationException]) { $exception = $exception.InnerException }
    return ($exception -is [Management.Automation.ItemNotFoundException] -or $exception -is [IO.FileNotFoundException] -or $exception -is [IO.DirectoryNotFoundException])
}
function Get-WorkerLoggingPolicy([string] $Root = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell', [string] $UserRoot = 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\PowerShell') {
    # Group Policy values for Windows PowerShell 5.1, which runs the worker task (the installer
    # also reads PowerShell 7's own, with Get-WorkerCoreLoggingPolicy). PowerShell
    # reads them from HKLM, then HKCU (Utils.GetGroupPolicySetting with
    # RegLocalMachineThenCurrentUser) and compares value.ToString() with "1", so a REG_SZ "1"
    # or a REG_QWORD 1 counts as on. Which hive wins when both are set was not established;
    # a value that reads as 1 in either hive counts as on, the conservative side. HKCU is the
    # running account's: SYSTEM for the task, the administrator for the installer. Hives names
    # where each setting was found: 'HKLM' and 'HKCU' (that is, $UserRoot), with ' (unreadable)'
    # where the key is there but cannot be read. That counts as on: it is not shown to be off.
    $read = {
        param([string] $Hive, [string] $Key, [string] $Name)
        try { $item = Get-ItemProperty -LiteralPath ($Hive + [char]92 + $Key) -ErrorAction Stop }
        catch { if (Test-WorkerNotThere $_) { return '' }; return 'unreadable' }
        if ($null -eq $item) { return '' } # a key with no values
        $property = $item.PSObject.Properties[$Name]
        if ($null -ne $property -and $null -ne $property.Value -and $property.Value.ToString() -ceq '1') { return 'on' }
        return ''
    }
    $found = {
        param([string] $Key, [string] $Name)
        foreach ($pair in @(@($Root, 'HKLM'), @($UserRoot, 'HKCU'))) {
            $state = & $read $pair[0] $Key $Name
            if ($state -ceq 'on') { $pair[1] }
            elseif ($state -ceq 'unreadable') { $pair[1] + ' (unreadable)' }
        }
    }.GetNewClosure()
    $hives = @{
        ModuleLogging = @(& $found 'ModuleLogging' 'EnableModuleLogging')
        ScriptBlockLogging = @(& $found 'ScriptBlockLogging' 'EnableScriptBlockLogging')
        Transcription = @(& $found 'Transcription' 'EnableTranscripting')
    }
    return @{
        ModuleLogging = $hives.ModuleLogging.Count -gt 0
        ScriptBlockLogging = $hives.ScriptBlockLogging.Count -gt 0
        Transcription = $hives.Transcription.Count -gt 0
        Hives = $hives
    }
}
function Get-WorkerCorePowerShellHomes([string] $Installed = 'HKLM:\SOFTWARE\Microsoft\PowerShellCore\InstalledVersions', [string] $Programs = (Get-WorkerSystemFolder ProgramFiles), [string] $Current = $(if ($PSVersionTable.PSEdition -ceq 'Core') { $PSHOME } else { '' })) {
    # The directories of the PowerShell 7 installations found: the one running this, the MSI's
    # registrations, and Program Files\PowerShell\*. A copy unpacked elsewhere is not found
    # unless it is the one running. Only "not there" means none: a list or a candidate that cannot
    # be read throws powershell_discovery_failed, so that a failed look never reads as "no
    # PowerShell 7". Every call here is made to throw, whatever the caller's $ErrorActionPreference.
    try {
        $candidates = @($Current)
        $registered = $true
        try { $null = Get-Item -LiteralPath $Installed -ErrorAction Stop }
        catch { if (!(Test-WorkerNotThere $_)) { throw }; $registered = $false }
        if ($registered) { $candidates += @(foreach ($key in Get-ChildItem -LiteralPath $Installed -ErrorAction Stop) { $key.GetValue('InstallLocation', $null, 'DoNotExpandEnvironmentNames') }) }
        if ($Programs) {
            try { $candidates += [IO.Directory]::GetDirectories([IO.Path]::Combine((ConvertTo-WorkerFolderPath $Programs), 'PowerShell')) }
            catch { if (!(Test-WorkerNotThere $_)) { throw } }
        }
        $found = @(foreach ($candidate in $candidates) {
            if (!$candidate) { continue }
            $candidate = ConvertTo-WorkerFolderPath $candidate
            try { $null = [IO.File]::GetAttributes([IO.Path]::Combine([string]$candidate, 'pwsh.exe')) }
            catch { if (!(Test-WorkerNotThere $_)) { throw }; continue }
            ([string]$candidate).TrimEnd([char]92)
        })
    } catch { throw 'powershell_discovery_failed' }
    return @($found | Sort-Object -Unique)
}
function Get-WorkerCoreLoggingPolicy([string[]] $Homes, [string] $Root = 'HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore', [string] $UserRoot = 'HKCU:\SOFTWARE\Policies\Microsoft\PowerShellCore', [string] $UserConfig) {
    # PowerShell 7 keeps its own logging policy, apart from Windows PowerShell's: Group Policy
    # under PowerShellCore, and powershell.config.json beside pwsh.exe and in the user's own
    # PowerShell folder. $null when no PowerShell 7 was found. A setting that is on in any of them
    # counts; which one PowerShell 7 lets win is not modelled. "Use Windows PowerShell Policy
    # setting" points at the keys Get-WorkerLoggingPolicy reads. Without -Homes the installations
    # are looked for; when that fails, every setting counts as on.
    $unlisted = $false
    if (!$PSBoundParameters.ContainsKey('Homes')) {
        try { $Homes = @(Get-WorkerCorePowerShellHomes) }
        catch { $unlisted = $true; $Homes = @() }
    }
    if (!$unlisted -and @($Homes | Where-Object { $_ }).Count -eq 0) { return $null }
    $policy = Get-WorkerLoggingPolicy $Root $UserRoot
    $files = @(foreach ($directory in $Homes) { if ($directory) { [IO.Path]::Combine($directory, 'powershell.config.json') } })
    if (!$PSBoundParameters.ContainsKey('UserConfig')) {
        try { $UserConfig = [IO.Path]::Combine((Get-WorkerSystemFolder Documents), 'PowerShell', 'powershell.config.json') }
        catch { $UserConfig = '' }
    }
    if ($UserConfig) { $files += $UserConfig }
    $settings = @(@('ModuleLogging','EnableModuleLogging'), @('ScriptBlockLogging','EnableScriptBlockLogging'), @('Transcription','EnableTranscripting'))
    # Property names are matched without regard to case. $null for anything that is not an object.
    $member = {
        param($Object, [string] $Name)
        if ($Object -isnot [Management.Automation.PSCustomObject]) { return $null }
        $property = $Object.PSObject.Properties[$Name]
        if ($null -eq $property) { return $null }
        return $property.Value
    }
    foreach ($file in $files) {
        try { $json = [IO.File]::ReadAllText($file) | ConvertFrom-Json -ErrorAction Stop }
        catch {
            if (Test-WorkerNotThere $_) { continue }
            # A file this shell cannot read or parse is not shown to leave logging off.
            foreach ($pair in $settings) { $policy.Hives[$pair[0]] = @($policy.Hives[$pair[0]]) + ($file + ' (unreadable)') }
            continue
        }
        # PowerShell 7 reads the settings under PowerShellPolicies; some Microsoft examples show
        # them at the top level, so both places count.
        foreach ($section in @((& $member $json 'PowerShellPolicies'), $json)) {
            foreach ($pair in $settings) {
                $value = & $member (& $member $section $pair[0]) $pair[1]
                if ($null -ne $value -and [string]$value -notin @('False','0','')) { $policy.Hives[$pair[0]] = @($policy.Hives[$pair[0]]) + $file }
            }
        }
    }
    foreach ($pair in $settings) {
        if ($unlisted) { $policy.Hives[$pair[0]] = @($policy.Hives[$pair[0]]) + 'the list of PowerShell 7 installations (unreadable)' }
        if (!$UserConfig) { $policy.Hives[$pair[0]] = @($policy.Hives[$pair[0]]) + 'the user PowerShell configuration path (unreadable)' }
        $policy[$pair[0]] = @($policy.Hives[$pair[0]]).Count -gt 0
    }
    return $policy
}
function Get-WorkerInstallerLoggingPolicy($Desktop = (Get-WorkerLoggingPolicy), $Core = (Get-WorkerCoreLoggingPolicy)) {
    # What the installer refuses -EnableDelivery on: either PowerShell's logging. The running
    # worker is Windows PowerShell 5.1 and checks only that one.
    $merged = @{ ModuleLogging = [bool]$Desktop.ModuleLogging; ScriptBlockLogging = [bool]$Desktop.ScriptBlockLogging; Transcription = [bool]$Desktop.Transcription; Desktop = $Desktop; Core = $Core }
    if ($null -ne $Core) {
        foreach ($name in @('ModuleLogging','ScriptBlockLogging','Transcription')) { $merged[$name] = $merged[$name] -or [bool]$Core[$name] }
    }
    return $merged
}
function Get-WorkerSystemLoggingPolicy([string] $Root = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell', [string] $UserRoot = 'Registry::HKEY_USERS\S-1-5-18\SOFTWARE\Policies\Microsoft\Windows\PowerShell') {
    # The policy as the worker task, which runs as SYSTEM, sees it: HKLM and SYSTEM's own user
    # hive. For an administrator's session, whose HKCU is a different hive.
    return Get-WorkerLoggingPolicy $Root $UserRoot
}
function Get-WorkerLoggingRefusal($Logging) {
    # Script Block Logging records code text, which holds no secret. Module Logging
    # records parameter values and Transcription records host output.
    if ($Logging.ModuleLogging -or $Logging.Transcription) { return 'powershell_logging_active' }
    return ''
}
function Format-WorkerLoggingPolicy($Logging, [string] $UserHive = '', [string] $Subject = 'PowerShell') {
    # With $UserHive, the name to give the user hive, each setting that is on says where it was set.
    $state = {
        param([string] $Name)
        if (!$Logging[$Name]) { return 'off' }
        if ($UserHive -ceq '') {
            # Say so when nothing read as on and it counts only because it could not be read.
            if ($Logging.ContainsKey('Hives') -and @($Logging.Hives[$Name] | Where-Object { $_ -cnotlike '* (unreadable)' }).Count -eq 0) { return 'ON (unreadable)' }
            return 'ON'
        }
        $where = @(foreach ($hive in $Logging.Hives[$Name]) { $hive -creplace '\AHKCU(?=\z| \(unreadable\)\z)', $UserHive })
        return 'ON (set in ' + ($where -join ' and ') + ')'
    }
    return ($Subject + ' logging policy: Module Logging ' + (& $state 'ModuleLogging') + ', Script Block Logging ' + (& $state 'ScriptBlockLogging') + ', Transcription ' + (& $state 'Transcription'))
}
function Assert-WorkerAcl([string] $Path, [switch] $Root) {
    $entry = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'state_reparse_point' }
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $sids = @('S-1-5-18','S-1-5-32-544')
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $sids -or ($Root -and !$acl.AreAccessRulesProtected)) { throw 'state_acl' }
    $allow = @{}
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        $id = $rule.IdentityReference.Value
        if ($id -notin $sids -or $rule.AccessControlType -ne 'Allow' -or ($Root -and $rule.IsInherited)) { throw 'state_acl' }
        if (!$Root -or ($rule.PropagationFlags -eq 'None' -and [int]$rule.InheritanceFlags -eq 3)) {
            $allow[$id] = [int]$allow[$id] -bor [int]$rule.FileSystemRights
        }
    }
    $full = [int][Security.AccessControl.FileSystemRights]::FullControl
    foreach ($id in $sids) { if (([int]$allow[$id] -band $full) -ne $full) { throw 'state_acl' } }
}
function Assert-WorkerStateTree([string] $Path, [switch] $ServiceInstalled, [switch] $AllowHistoryRename, [switch] $Removal) {
    Assert-WorkerAcl $Path -Root
    # Local consent and IIS hold checks can inspect the installed service's code directory.
    # Reject junctions before enumerating any child. Never load code from here.
    foreach ($entry in Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop) {
        if ($entry.PSIsContainer) {
            if (!$ServiceInstalled -or !$entry.Name.Equals('agent-code')) {
                if ($Removal) { Stop-WorkerRemovalUnexpected $entry.FullName }
                throw 'state_subdirectory'
            }
            Assert-WorkerAcl $entry.FullName -Root
            foreach ($file in Get-ChildItem -LiteralPath $entry.FullName -Force -ErrorAction Stop) {
                if ($file.PSIsContainer) {
                    if ($Removal) { Stop-WorkerRemovalUnexpected $file.FullName }
                    throw 'state_subdirectory'
                }
                Assert-WorkerAcl $file.FullName
            }
            continue
        }
        # The service may commit this file between enumeration, Get-Item
        # and Get-Acl. A present file must pass the ordinary checks.
        if (!$AllowHistoryRename -or !$entry.Name.Equals('agent-request-history.json.tmp', [StringComparison]::Ordinal)) {
            Assert-WorkerAcl $entry.FullName
            continue
        }
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'state_reparse_point' }
        for ($attempt = 0; ; $attempt++) {
            try { Assert-WorkerAcl $entry.FullName; break }
            catch {
                if (!(Test-WorkerNotThere $_)) { throw }
                # Confirm absence independently. If another save has already
                # started, validate the replacement; bound retries on errors.
                try { $attributes = [IO.File]::GetAttributes($entry.FullName) }
                catch { if (Test-WorkerNotThere $_) { break }; throw }
                if ($attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'state_reparse_point' }
                if ($attributes -band [IO.FileAttributes]::Directory) { throw 'state_subdirectory' }
                if ($attempt -ge 2) { throw }
            }
        }
    }
}
function Initialize-WorkerDirectory([string] $Path) {
    if (Test-Path -LiteralPath $Path) { Assert-WorkerStateTree $Path; return }
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $admins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $acl.SetOwner($admins)
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($id in @($admins, [Security.Principal.SecurityIdentifier]::new('S-1-5-18'))) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($id, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    if ($PSVersionTable.PSEdition -eq 'Desktop') { ([IO.DirectoryInfo]::new($Path)).Create($acl) }
    else { [void][IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($Path), $acl) }
    Assert-WorkerStateTree $Path
}
function Assert-WorkerAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { if (!([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run from an elevated administrator PowerShell.' } }
    finally { $identity.Dispose() }
}
function Assert-WorkerSystem {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { if (!$identity.IsSystem) { throw 'The VERNIMP worker must run as SYSTEM.' } }
    finally { $identity.Dispose() }
}
function Install-WorkerTask([string] $Path, $Clock) {
    $scriptFile = [IO.Path]::Combine($Path, 'Bootstrap-Worker.ps1')
    $existing = Get-OwnedWorkerTask $Path
    if ($null -ne $existing) { throw 'worker_task_already_exists' }
    $target = [IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell\v1.0\powershell.exe')
    $action = New-ScheduledTaskAction -Execute $target -Argument ('-NoLogo -NoProfile -NonInteractive -File "' + $scriptFile + '"') -WorkingDirectory $Path
    # Separate boot and clock triggers: recovery works even before the first
    # reboot. Omit Duration to repeat indefinitely regardless of exit status.
    $repeat = New-ScheduledTaskTrigger -Once -At ((& $Clock.Utc).ToLocalTime().AddMinutes(5)) -RepetitionInterval ([TimeSpan]::FromMinutes(5))
    $repeat.Repetition.StopAtDurationEnd = $false
    $trigger = @((New-ScheduledTaskTrigger -AtStartup), $repeat)
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    [void](Register-ScheduledTask -TaskName 'VERNIMP Worker' -TaskPath '\' -Action $action -Trigger $trigger -Principal $principal -Settings $settings)
}
function Start-WorkerTask { Start-ScheduledTask -TaskName 'VERNIMP Worker' -TaskPath '\' }
function Get-OwnedWorkerTask([string] $Path) {
    # Enumerate rather than guessing which provider error IDs mean absence.
    # Only a successful query with no matching root task establishes that.
    try { $task = Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -eq '\' -and $_.TaskName -eq 'VERNIMP Worker' } }
    catch { throw 'worker_task_query_failed' }
    if ($null -eq $task) { return }
    $expected = @('Bootstrap-Worker.ps1','Start-Worker.ps1') | ForEach-Object { '-NoLogo -NoProfile -NonInteractive -File "' + [IO.Path]::Combine($Path, $_) + '"' }
    $target = [IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell\v1.0\powershell.exe')
    if (@($task).Count -ne 1 -or @($task.Actions).Count -ne 1 -or $task.Actions[0].Arguments -cnotin $expected -or $task.Actions[0].Execute -ine $target -or $task.Actions[0].WorkingDirectory -ine $Path -or $task.Principal.UserId -notin @('SYSTEM','NT AUTHORITY\SYSTEM','S-1-5-18')) { throw 'worker_task_not_owned' }
    return $task
}
function Get-WorkerRemovalHolder([string] $Path) { [Vernimp.Windows.InstanceLock]::Owner($Path) }
function Get-WorkerRemovalTaskProcess {
    $scheduler = New-Object -ComObject 'Schedule.Service'
    $scheduler.Connect()
    $runs = $scheduler.GetFolder('\').GetTask('VERNIMP Worker').GetInstances(0)
    if ($runs.Count -eq 1) { return $runs.Item(1).EnginePID }
}
# The service runs Binary-Worker.ps1 in a dedicated child. Task Scheduler
# reports either the action itself or the engine that launched the action.
function Test-WorkerRemovalOwner([string] $Directory, [string] $Path) {
    if ($Directory -ine (Get-WorkerDirectory)) { return $false }
    $owner = Get-WorkerRemovalHolder $Path
    if (!$owner -or $owner -eq $PID) { return $false }
    $process = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$owner" -ErrorAction Stop
    if (!$process) { return $false }
    $task = Get-OwnedWorkerTask $Directory
    if ($task -and $task.State -eq 'Running') {
        $engine = Get-WorkerRemovalTaskProcess
        if ($engine -and $engine -in $owner,$process.ParentProcessId) {
            $exe = $task.Actions[0].Execute
            $arguments = $task.Actions[0].Arguments
            if ($process.ExecutablePath -ieq $exe -and $process.CommandLine -in "$exe $arguments",('"' + $exe + '" ' + $arguments)) {
                return ($owner -eq (Get-WorkerRemovalHolder $Path))
            }
        }
    }
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='VERNIMPAgent'" -ErrorAction Stop
    if (!$service -or $service.State -ne 'Running' -or !(Test-WorkerRemovalService $service) -or
        !$service.ProcessId -or $process.ParentProcessId -ne $service.ProcessId) { return $false }
    $parent = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$($service.ProcessId)" -ErrorAction Stop
    $exe = [IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell\v1.0\powershell.exe')
    $scriptFile = [IO.Path]::Combine($Directory, 'agent-code', 'Binary-Worker.ps1')
    $command = $exe + ' -NoLogo -NoProfile -NonInteractive -File '
    if ($exe.Contains(' ')) { $command = '"' + $exe + '" -NoLogo -NoProfile -NonInteractive -File ' }
    return $parent -and $parent.CreationDate -le $process.CreationDate -and $process.ExecutablePath -ieq $exe -and
        $process.CommandLine -in ($command + $scriptFile),($command + '"' + $scriptFile + '"') -and $owner -eq (Get-WorkerRemovalHolder $Path)
}
function Test-WorkerRemovalService($Config) {
    $exe = [IO.Path]::Combine((Get-WorkerSystemFolder ProgramFiles), 'VERNIMP Agent', 'vernimp-agent.exe')
    return $Config -and $Config.PathName -ieq ('"' + $exe + '" service') -and $Config.StartName -ieq 'LocalSystem' -and $Config.ServiceType -ieq 'Own Process'
}
function Stop-WorkerTask([string] $Path) {
    # Stops the owned task only. The caller must still wait for the process to
    # release its locks before it unregisters anything.
    $task = Get-OwnedWorkerTask $Path
    if ($null -ne $task) { Stop-ScheduledTask -InputObject $task }
}
function Suspend-WorkerTask([string] $Path, $Clock) {
    # For an upgrade: nothing may start the worker while its files are swapped. Disabled before it
    # is stopped, so that nothing starts in between. The marker says this installer disabled it; a
    # task an administrator had disabled gets none and stays disabled.
    $task = Get-OwnedWorkerTask $Path
    if ($null -eq $task) { throw 'worker_installation_needs_recovery' }
    if ($task.Settings.Enabled) {
        Write-WorkerText ([IO.Path]::Combine($Path, 'task.suspended')) 'disabled by Install-Worker.ps1'
        $null = Disable-ScheduledTask -InputObject $task
    }
    Stop-ScheduledTask -InputObject $task
    for ($attempt = 0; (Get-OwnedWorkerTask $Path).State -eq 'Running'; $attempt++) {
        if ($attempt -ge 10) { throw 'worker_task_still_running' }
        & $Clock.Wait 1
    }
}
function Resume-WorkerTask([string] $Path) {
    $marker = [IO.Path]::Combine($Path, 'task.suspended')
    $task = Get-OwnedWorkerTask $Path
    if ($null -eq $task) { throw 'worker_installation_needs_recovery' }
    if ([IO.File]::Exists($marker)) {
        $null = Enable-ScheduledTask -InputObject $task
        [IO.File]::Delete($marker)
    } elseif (!$task.Settings.Enabled) {
        Write-Host 'The VERNIMP Worker task was disabled before this run and stays disabled.'
        return
    }
    if ((Get-OwnedWorkerTask $Path).State -ne 'Running') { Start-WorkerTask }
}
function Unregister-WorkerTask([string] $Path) {
    $task = Get-OwnedWorkerTask $Path
    if ($null -ne $task) { Unregister-ScheduledTask -InputObject $task -Confirm:$false }
}
function Open-WorkerKey([string] $Name, [bool] $Machine = $true) {
    $options = if ($Machine) { [Security.Cryptography.CngKeyOpenOptions]::MachineKey } else { [Security.Cryptography.CngKeyOpenOptions]::None }
    return [Security.Cryptography.CngKey]::Open($Name, [Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider, $options)
}
function New-WorkerKey([string] $Name, [bool] $Machine = $true, [string] $Policy = '') {
    $parameters = [Security.Cryptography.CngKeyCreationParameters]::new()
    $parameters.Provider = [Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider
    $parameters.ExportPolicy = [Security.Cryptography.CngExportPolicies]::None
    $parameters.KeyUsage = [Security.Cryptography.CngKeyUsages]::Signing
    if ($Machine) {
        $parameters.KeyCreationOptions = [Security.Cryptography.CngKeyCreationOptions]::MachineKey
        # DACL_SECURITY_INFORMATION. The machine key created by an elevated
        # installer must be usable by SYSTEM, not the interactive user alone.
        $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new('D:P(A;;GA;;;SY)(A;;GA;;;BA)')
        $dacl = [byte[]]::new($descriptor.BinaryLength)
        $descriptor.GetBinaryForm($dacl, 0)
        $parameters.Parameters.Add([Security.Cryptography.CngProperty]::new('Security Descr', $dacl, [Security.Cryptography.CngPropertyOptions]4))
    }
    $algorithm = [Security.Cryptography.CngAlgorithm]::Rsa
    if ($Policy -ceq 'ecdsa-p256') { $algorithm = [Security.Cryptography.CngAlgorithm]::ECDsaP256 }
    elseif ($Policy -ceq 'ecdsa-p384') { $algorithm = [Security.Cryptography.CngAlgorithm]::ECDsaP384 }
    else {
        # The agent identity signs only. A server RSA key can also decrypt.
        $bits = 2048
        if ($Policy) {
            Assert-WorkerPattern $Policy '\Arsa-(?:2048|3072|4096)\z'
            $bits = [int]$Policy.Substring(4)
            $parameters.KeyUsage = $parameters.KeyUsage -bor [Security.Cryptography.CngKeyUsages]::Decryption
        }
        $parameters.Parameters.Add([Security.Cryptography.CngProperty]::new('Length', [BitConverter]::GetBytes($bits), 'None'))
    }
    return [Security.Cryptography.CngKey]::Create($algorithm, $Name, $parameters)
}
function Get-WorkerSpki($Rsa) {
    if ($PSVersionTable.PSEdition -ne 'Desktop') { return ,$Rsa.ExportSubjectPublicKeyInfo() }
    # CryptoAPI exports the DER SPKI on Framework without exporting a private key.
    return ,([Vernimp.Windows.TlsValidation]::ExportSpki($Rsa.Key.Handle))
}
function New-WorkerCsr($Key) {
    $rsa = [Security.Cryptography.RSACng]::new($Key)
    try {
        $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=VERNIMP worker', $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        return @{ Der = $request.CreateSigningRequest(); Fingerprint = Get-WorkerSha256 (Get-WorkerSpki $rsa) }
    } finally { $rsa.Dispose() }
}
# A job has one CNG container. Keep the existing journal format, including on
# downgrade after installation. A delivered key has a random version 4 GUID.
# Reserve the version 8 nibble for job names so undo, even with no state file
# or after a restart, can never delete the only copy of a computer's key.
function Get-WorkerLocalKeyName([string] $Job) {
    Assert-WorkerId $Job
    $hash = Get-WorkerSha256 ([Text.Encoding]::ASCII.GetBytes('VERNIMP local key ' + $Job))
    return 'VernimpDelivery-' + $hash.Substring(0,12) + '8' + $hash.Substring(13,19)
}
function Test-WorkerLocalKeyExists([string] $Name, [bool] $Machine) {
    $options = if ($Machine) { [Security.Cryptography.CngKeyOpenOptions]::MachineKey } else { [Security.Cryptography.CngKeyOpenOptions]::None }
    return [Security.Cryptography.CngKey]::Exists($Name, [Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider, $options)
}
function Read-WorkerLocalKey([string] $Path) {
    try { $bytes = [IO.File]::ReadAllBytes($Path) } catch {
        if ($_.Exception.GetBaseException() -is [IO.FileNotFoundException]) { return }
        throw 'local_key_unreadable'
    }
    $record = ConvertFrom-WorkerJson $bytes
    Assert-WorkerShape $record @('job','at','spec','public','csr','expired','linked','key_id','request_hash','server_at') @('retiring')
    Assert-WorkerId $record.job
    if ([IO.Path]::GetFileName($Path) -cne ('local-key-' + $record.job + '.json') -or $record.expired -isnot [bool]) { throw 'local_key_unreadable' }
    $null = ConvertFrom-WorkerUtc $record.at
    if ($record.linked -isnot [bool] -or $record.server_at -isnot [string]) { throw 'local_key_unreadable' }
    if ($record.server_at) { $null = ConvertFrom-WorkerUtc $record.server_at }
    Assert-WorkerFingerprint $record.key_id -Optional
    Assert-WorkerFingerprint $record.request_hash -Optional
    Assert-WorkerFingerprint $record.spec
    Assert-WorkerFingerprint $record.public -Optional
    Assert-WorkerPattern $record.csr '\A[A-Za-z0-9+/]{0,21846}={0,2}\z'
    if ((!$record.csr) -ne (!$record.public)) { throw 'local_key_unreadable' }
    if ($record.csr -and (!$record.key_id -or $record.request_hash -cne (Get-WorkerSha256 ([Text.Encoding]::ASCII.GetBytes($record.csr))))) { throw 'local_key_unreadable' }
    if ($record.Contains('retiring')) {
        if ($record.linked -or $record.expired -or !$record.csr -or !$record.server_at) { throw 'local_key_unreadable' }
        $null = ConvertFrom-WorkerUtc $record.retiring
    }
    return $record
}
function Get-WorkerLocalKeyStatus([string] $Directory, $Journal) {
    $installed = @{}
    $requests = @{}
    if ($null -ne $Journal) {
        foreach ($entry in $Journal.Imported.Values) { $installed[$entry.Key] = $true }
        if ($Journal['KeyRequests']) { $requests = $Journal.KeyRequests.Clone() }
    }
    try { $paths = [IO.Directory]::GetFiles($Directory, 'local-key-*.json') }
    catch { 'The private key records cannot be listed. Keep the keys and restore access to the agent folder.'; return }
    foreach ($path in $paths) {
        try {
            $record = Read-WorkerLocalKey $path
            if ($null -eq $record) { throw 'local_key_unreadable' }
            $requests.Remove($record.request_hash)
            if ($record.expired -or $installed.ContainsKey((Get-WorkerLocalKeyName $record.job))) { continue }
            $label = if ($record.public) { ' (public key SHA-256 ' + $record.public + ')' } else { '' }
            if ($record['retiring']) {
                'Cleanup of a private key was interrupted' + $label + '. Let the agent check it again before uninstalling or connecting again.'
                continue
            }
            $state = if ($record.linked) { 'The import of a private key may be unfinished' } else { 'A private key is waiting for its certificate' }
            $state + ' since ' + $record.at + $label + '. Check the order in VERNIMP. Uninstalling the agent or connecting again leaves the key on this computer. The new agent cannot use or remove it.'
        } catch { 'A private key record cannot be read. Keep the key and restore the agent records before uninstalling.' }
    }
    if ($requests.Count) { 'A private key record is missing for a request in the journal. Keep the key and restore the agent records before uninstalling.' }
}
function Test-WorkerWaitingKey($Journal) {
    return @(Get-WorkerLocalKeyStatus $Journal.Directory $Journal).Count -gt 0
}
function Test-WorkerKeyStillLinked([string] $Name, [bool] $Machine, [string[]] $Stores) {
    if ($Machine) { return [Vernimp.Windows.DeliveryKey]::MachineLinks($Name) }
    # Isolated CurrentUser stores in the tests only. Never default to a user's My.
    if (!$Stores.Count) { throw 'local_key_unreadable' }
    foreach ($item in $Stores) {
        $store = Open-WorkerStore $item $false $false
        try { if ([Vernimp.Windows.DeliveryKey]::StoreLinks($store.StoreHandle, $Name, ('CurrentUser\' + $item))) { return $true } }
        finally { $store.Dispose() }
    }
    return $false
}
function Remove-WorkerExpiredLocalKeys($Journal, [datetime] $Utc, [bool] $Machine = $true, [string[]] $Stores = @(), $ServerUtc = $null) {
    # Never infer age from the computer's clock alone. The server date is from
    # a successful authenticated poll, both at creation and at retirement.
    if ($ServerUtc -isnot [datetime] -or [Math]::Abs(($Utc - $ServerUtc).TotalMinutes) -gt 5) { return }
    $paths = [IO.Directory]::GetFiles($Journal.Directory, 'local-key-*.json')
    if (!$paths.Count -and !$Journal.KeyRequests.Count) { return }
    $current = Open-WorkerJournal $Journal.Directory
    if ($null -ne $current.Import -or $null -ne $Journal.Import) { return }
    $missing = $current.KeyRequests.Clone()
    $installed = @{}
    foreach ($entry in @($Journal.Imported.Values) + @($current.Imported.Values)) { $installed[$entry.Key] = $true }
    $unreadable = $false; $blocked = $null
    foreach ($path in $paths) {
        try {
            $record = Read-WorkerLocalKey $path
            $missing.Remove($record.request_hash)
            if ($record.expired -or $record.linked) { continue }
            $name = Get-WorkerLocalKeyName $record.job
            if ($installed.ContainsKey($name)) { continue }
            # Saving the intent makes the record newer than the journal. On
            # recovery require at least the journal we checked before that write.
            $journalAt = [IO.File]::GetLastWriteTimeUtc($current.Path)
            $required = if ($record['retiring']) { ConvertFrom-WorkerUtc $record.retiring } else { [IO.File]::GetLastWriteTimeUtc($path) }
            if (!$record.server_at -or !$record.csr -or !$current.KeyRequests.ContainsKey($record.request_hash) -or
                $journalAt -lt $required) { throw 'local_key_unreadable' }
            if ((ConvertFrom-WorkerUtc $record.at).AddDays(90) -gt $Utc -or
                (ConvertFrom-WorkerUtc $record.server_at).AddDays(90) -gt $ServerUtc) { continue }
            # Only a recorded deletion can explain an absent key. If the key
            # still exists, repeat every check before trying to delete it.
            if (!$record['retiring'] -or (Test-WorkerLocalKeyExists $name $Machine)) {
                $key = Open-WorkerKey $name $Machine
                try {
                    if ($record.key_id -cne (Get-WorkerSha256 ($script:WorkerUtf8.GetBytes($key.UniqueName))) -or
                        (Test-WorkerKeyStillLinked $name $Machine $Stores)) { throw 'local_key_unreadable' }
                    if (!$record['retiring']) {
                        $record.retiring = ConvertTo-WorkerUtc $journalAt
                        Write-WorkerText $path (ConvertTo-Json -Compress -InputObject $record)
                    }
                    $key.Delete()
                } finally { $key.Dispose() }
            }
            [void]$record.Remove('retiring')
            $record.expired = $true
            $record.csr = ''; $record.public = ''
            Write-WorkerText $path (ConvertTo-Json -Compress -InputObject $record)
        } catch {
            $unreadable = $true
            $failure = $_.Exception.GetBaseException()
            if ($failure.Data['LinkFingerprint']) { $blocked = $failure }
        }
    }
    if ($null -ne $blocked) { throw $blocked }
    if ($unreadable -or $missing.Count) { throw 'local_key_unreadable' }
}
function Invoke-WorkerKeyMaintenance($Context, $Journal, [bool] $Machine = $true, [string[]] $Stores = @()) {
    # Idle polls keep running even when there are no new orders. Use elapsed
    # time for spacing so a clock correction cannot delay the next check.
    if ($Context['PollDate'] -isnot [datetime] -or (& $Context.Clock.Elapsed) -lt $Context['NextKeyCheck']) { return }
    $lock = $null
    try {
        $lock = Open-WorkerOperationLock $Context.Directory
        $Context.NextKeyCheck = (& $Context.Clock.Elapsed) + 86400
        Remove-WorkerExpiredLocalKeys $Journal (& $Context.Clock.Utc) $Machine $Stores $Context.PollDate
    } catch {
        $details = $_.Exception.GetBaseException().Data
        try {
            if ($details['LinkFingerprint']) {
                # The local log is one word per event. Never copy free text into it.
                $store = $details['LinkStore']
                if ($store -cnotmatch '\A[A-Za-z0-9._\\ -]{1,80}\z') { $store = 'sha256-' + (Get-WorkerSha256 ($script:WorkerUtf8.GetBytes($store))) }
                Write-WorkerLog $Context 'local_key_link_unreadable' ('store=' + $store.Replace(' ', '%20') + ',sha256=' + $details['LinkFingerprint'])
            } else { Write-WorkerLog $Context 'local_key_unreadable' }
        } catch { }
    }
    finally { if ($null -ne $lock) { $lock.Dispose() } }
}
function New-WorkerLocalRequest($Journal, $Request, [datetime] $Utc, [scriptblock] $MayWrite, [bool] $Machine = $true, $ServerUtc = $null) {
    Assert-WorkerKeyRequest $Request
    $name = Get-WorkerLocalKeyName $Request.job
    $path = Join-Path $Journal.Directory ('local-key-' + $Request.job + '.json')
    $ext = $Request.extensions[0]
    $critical = [bool]$ext['critical']
    $spec = Get-WorkerSha256 ([Text.Encoding]::ASCII.GetBytes(($Request.key, $Request.subject, $critical, $ext.value) -join ':'))
    $key = $null; $signer = $null
    try {
        & $MayWrite
        $record = Read-WorkerLocalKey $path
        $exists = Test-WorkerLocalKeyExists $name $Machine
        if ($null -eq $record) {
            if ($exists) { throw 'local_key_unreadable' }
            $record = @{ job = $Request.job; at = ConvertTo-WorkerUtc $Utc; spec = $spec; public = ''; csr = ''; expired = $false
                linked = $false; request_hash = ''; key_id = ''; server_at = '' }
            if ($ServerUtc -is [datetime]) {
                $record.server_at = ConvertTo-WorkerUtc $ServerUtc
                # Do not let a local clock set far ahead postpone retirement for years.
                if ($Utc -gt $ServerUtc) { $record.at = $record.server_at }
            }
            Write-WorkerText $path (ConvertTo-Json -Compress -InputObject $record)
        }
        if ($record.spec -cne $spec) { throw 'local_key_unreadable' }
        if ($record.expired -or ($record.csr -and !$exists)) { throw 'local_key_missing' }
        if ($exists) { $key = Open-WorkerKey $name $Machine }
        else {
            & $MayWrite
            $key = New-WorkerKey $name $Machine $Request.key
        }
        if ($key.ExportPolicy -ne [Security.Cryptography.CngExportPolicies]::None) { throw 'local_key_unreadable' }
        $subject = [Security.Cryptography.X509Certificates.X500DistinguishedName]::new([Convert]::FromBase64String($Request.subject))
        $sha = [Security.Cryptography.HashAlgorithmName]::SHA256
        if ($Request.key.StartsWith('rsa-')) {
            $signer = [Security.Cryptography.RSACng]::new($key)
            $csr = [Security.Cryptography.X509Certificates.CertificateRequest]::new($subject, $signer, $sha, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        } else {
            $signer = [Security.Cryptography.ECDsaCng]::new($key)
            $csr = [Security.Cryptography.X509Certificates.CertificateRequest]::new($subject, $signer, $sha)
        }
        $public = Get-WorkerSha256 $csr.PublicKey.EncodedKeyValue.RawData
        if ($record.csr) {
            if ($record.public -cne $public) { throw 'local_key_unreadable' }
            return @{ csr = $record.csr }
        }
        $csr.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509Extension]::new($ext.id, [Convert]::FromBase64String($ext.value), $critical))
        $record.public = $public
        $record.key_id = Get-WorkerSha256 ($script:WorkerUtf8.GetBytes($key.UniqueName))
        $record.csr = [Convert]::ToBase64String($csr.CreateSigningRequest())
        $record.request_hash = Get-WorkerSha256 ([Text.Encoding]::ASCII.GetBytes($record.csr))
        Write-WorkerText $path (ConvertTo-Json -Compress -InputObject $record)
        return @{ csr = $record.csr }
    } catch {
        if ($_.TargetObject -cin @('lease_expired','local_key_missing')) { throw }
        throw 'local_key_unreadable'
    } finally {
        if ($null -ne $signer) { $signer.Dispose() }
        if ($null -ne $key) { $key.Dispose() }
    }
}
function Find-WorkerLocalKey($Leaf, $Journal, [bool] $Machine, [scriptblock] $BeforeLink = $null) {
    $public = Get-WorkerSha256 $Leaf.PublicKey.EncodedKeyValue.RawData
    $failure = 'local_key_missing'
    try { $paths = [IO.Directory]::GetFiles($Journal.Directory, 'local-key-*.json') } catch { throw 'local_key_unreadable' }
    foreach ($path in $paths) {
        $key = $null; $private = $null; $verify = $null
        try {
            $record = Read-WorkerLocalKey $path
            if ($record.expired -or $record.public -cne $public) { continue }
            $name = Get-WorkerLocalKeyName $record.job
            if (!(Test-WorkerLocalKeyExists $name $Machine)) { continue }
            $key = Open-WorkerKey $name $Machine
            if ($key.ExportPolicy -ne [Security.Cryptography.CngExportPolicies]::None) { throw 'local_key_unreadable' }
            $verify = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Leaf)
            if ($null -ne $verify) { $private = [Security.Cryptography.RSACng]::new($key) }
            else {
                $verify = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Leaf)
                $private = [Security.Cryptography.ECDsaCng]::new($key)
            }
            if (Test-WorkerKeySignature $private $verify) {
                if ($null -ne $BeforeLink -and !$record.linked) {
                    # Durable before the first possible store write. Never clear this
                    # protection, even on an interrupted import or a restored journal.
                    & $BeforeLink
                    [void]$record.Remove('retiring')
                    $record.linked = $true
                    Write-WorkerText $path (ConvertTo-Json -Compress -InputObject $record)
                }
                return $name
            }
            $failure = 'local_key_unreadable'
        } catch {
            if ($_.TargetObject -ceq 'lease_expired') { throw }
            $failure = 'local_key_unreadable'
        }
        finally {
            if ($null -ne $verify) { $verify.Dispose() }
            if ($null -ne $private) { $private.Dispose() }
            if ($null -ne $key) { $key.Dispose() }
        }
    }
    throw $failure
}
function Open-WorkerStore([string] $Name, [bool] $Write = $false, [bool] $Machine = $true) {
    $location = if ($Machine) { 'LocalMachine' } else { 'CurrentUser' }
    $store = [Security.Cryptography.X509Certificates.X509Store]::new($Name, $location)
    try {
        $flags = [Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly
        # Also what a delivery to Exchange has put out of sight: another service of this computer can still use it.
        if ($Name -cnotin @('Root','Disallowed')) { $flags = $flags -bor [Security.Cryptography.X509Certificates.OpenFlags]::IncludeArchived }
        if ($Write) { $flags = $flags -bor [Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite }
        $store.Open($flags)
        return $store
    } catch { $store.Dispose(); throw }
}
function Get-WorkerCertificates {
    $store = Open-WorkerStore 'My'
    try { return ,$store.Certificates } finally { $store.Dispose() }
}

# Display text for an explicit inspection (feature certificate-details). A name never selects,
# matches or authorizes anything; the fingerprint identifies the leaf. Only one simple name per
# subject and issuer and the subject alternative dNSName entries are read: no distinguished name,
# e-mail, UPN, URI, IP, raw data or key. Each part is read on its own, so a name that cannot be
# read or shown is left out and the rest of the inventory stays as it is. The server accepts
# exactly these character classes and bounds (internal/workerchan/certificate_details.go).
$script:WorkerDisplayName = '\A[A-Za-z0-9\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u017F*][A-Za-z0-9\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u017F ._*(),:/+-]{0,63}\z'
$script:WorkerDetailDnsNames = 4
function Get-WorkerDisplayName([string] $Value) {
    $Value = $Value.Trim()
    if ($Value -cmatch $script:WorkerDisplayName) { return $Value }
    return ''
}
function Test-WorkerDetailDnsName([string] $Name) {
    if ($Name.Length -gt 253) { return $false }
    if ($Name.StartsWith('*.')) { $Name = $Name.Substring(2) }
    foreach ($label in $Name.Split('.')) {
        if ($label -cnotmatch '\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z') { return $false }
    }
    return $true
}
function Get-WorkerSanDnsNames($Certificate) {
    # CertEnroll decodes the extension; no hand-written ASN.1. Other name types are skipped.
    $extension = $Certificate.Extensions['2.5.29.17']
    if ($null -eq $extension) { return }
    $san = $null
    try {
        $san = New-Object -ComObject 'X509Enrollment.CX509ExtensionAlternativeNames' -ErrorAction Stop
        $san.InitializeDecode(1, [Convert]::ToBase64String($extension.RawData))
        foreach ($name in $san.AlternativeNames) {
            if ($name.Type -eq 3) { [string]$name.strValue }
        }
    } finally {
        if ($null -ne $san) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($san) }
    }
}
# Use only on leases that request these extra labels. SimpleName may be
# an organization or email address when the certificate has no CN.
function Add-WorkerCertificateLabels($out, $Certificate) {
    try {
        $friendly = Get-WorkerDisplayName $Certificate.FriendlyName
        if ($friendly) { $out.friendly_name = $friendly }
    } catch { }
    try {
        $flags = [Security.Cryptography.X509Certificates.X500DistinguishedNameFlags]'UseNewLines'
        foreach ($line in ($Certificate.SubjectName.Decode($flags) -split "`r?`n")) {
            if ($line -cmatch '\A(?i:CN)=([^+]+)\z') {
                $cn = Get-WorkerDisplayName $Matches[1]
                if ($cn) { $out.common_name = $cn }
                break
            }
        }
    } catch { }
}

function Get-WorkerCertificateDetails($Certificate) {
    $details = [ordered]@{}
    $simple = [Security.Cryptography.X509Certificates.X509NameType]::SimpleName
    try { $name = Get-WorkerDisplayName $Certificate.GetNameInfo($simple, $false); if ($name) { $details.name = $name } } catch { }
    try { $issuer = Get-WorkerDisplayName $Certificate.GetNameInfo($simple, $true); if ($issuer) { $details.issuer = $issuer } } catch { }
    try {
        $names = [Collections.Generic.List[string]]::new()
        $more = $false
        foreach ($value in @(Get-WorkerSanDnsNames $Certificate)) {
            $dns = ([string]$value).ToLowerInvariant()
            if (!(Test-WorkerDetailDnsName $dns) -or $names.Contains($dns)) { continue }
            if ($names.Count -ge $script:WorkerDetailDnsNames) { $more = $true; break }
            $names.Add($dns)
        }
        if ($names.Count) { $details.dns_names = [string[]]$names.ToArray() }
        if ($more) { $details.more_dns_names = $true }
    } catch { }
    return $details
}

# The discovery report describes local selections. Do not retain native objects, paths,
# exception text, undocumented settings or commands in it. A report never authorizes a write.
function Add-WorkerDiscoveredUse($Scan, [string] $Place, [byte[]] $Hash, [string] $Endpoint = '', [string] $Fingerprint = '', [string] $Store = 'My') {
    $provider = $Scan.provider
    if ($Scan.uses.Count -ge 160 -or ($Scan.uses.Count - $Scan.start) -ge 72) {
        $Scan.coverage[$provider] = 'truncated'
        return
    }
    if ($Place -cnotmatch '\A[a-zA-Z0-9 ._:\[\]*()-]{1,320}\z' -or !$Place.Trim()) {
        $Scan.coverage[$provider] = 'partial'
        return
    }
    if ($Hash.Length -gt 0) {
        try {
            $certs = $Scan.certs
            $fingerprints = $Scan.myFingerprints
            if ($Store -ieq 'WebHosting') {
                # Only open this fixed local store, once and read-only. Never pass a
                # site-supplied path or store name to the store API.
                if (!$Scan.ContainsKey('web')) {
                    $Scan.web = @()
                    $hosting = Open-WorkerStore 'WebHosting' $false
                    try { $Scan.web = $hosting.Certificates } finally { $hosting.Dispose() }
                }
                $certs = $Scan.web
                $fingerprints = $Scan.webFingerprints
            } elseif ($Store -notin @('','My')) { throw 'binding_other_store' }
            # Only reuse a unique match within this store snapshot. Keep failures
            # local to the provider and never carry a result into another scan.
            $key = [BitConverter]::ToString($Hash)
            if (!$fingerprints.ContainsKey($key)) {
                $certificate = Find-WorkerThumbprint $certs $Hash
                $fingerprints[$key] = Get-WorkerSha256 $certificate.RawData
            }
            $Fingerprint = $fingerprints[$key]
        } catch { $Scan.coverage[$provider] = 'partial' }
    }
    $row = @{ provider = $provider; place = $Place; fingerprint = $Fingerprint }
    $Scan.uses.Add($row)
    if ($Endpoint) {
        if (!$Scan.listeners.ContainsKey($Endpoint)) { $Scan.listeners[$Endpoint] = [Collections.Generic.List[object]]::new() }
        $Scan.listeners[$Endpoint].Add($row)
    }
}

function Format-WorkerListener([string] $Mode, [string] $Name, [int] $Port) {
    if ($Name.Contains(':')) { $Name = '[' + $Name + ']' }
    return $Mode + ' ' + $Name + ':' + $Port
}

function Read-WorkerIisUses($Scan) {
    try { $manager = Open-WorkerIis }
    catch {
        if ($_.Exception.Message -cne 'binding_role_missing') { throw }
        $Scan.coverage.iis = 'absent'
        return
    }
    try {
        foreach ($site in $manager.Sites) {
            # Associate Exchange only with sites hosting Exchange applications.
            # Site names and a port number alone are insufficient evidence.
            $exchange = $false
            if ($Scan.extended -and $site.PSObject.Properties['Applications']) {
                foreach ($app in $site.Applications) {
                    if ($app.Path -in @('/owa','/ecp','/EWS','/Microsoft-Server-ActiveSync','/mapi','/OAB','/Autodiscover') -and
                        $app.ApplicationPoolName -like 'MSExchange*') { $exchange = $true; break }
                }
            }
            foreach ($binding in $site.Bindings) {
                if ($binding.Protocol -ine 'https') { continue }
                if ($Scan.coverage.iis -ceq 'truncated') { return }
                try {
                    $selector = [string]$binding.BindingInformation
                    if ($selector -cnotmatch '\A(\[[^\]]+\]|[^:]+):([0-9]{1,5}):([^:]*)\z') { throw 'binding_iis_endpoint_invalid' }
                    $ip = $Matches[1].Trim('[',']'); $port = [int]$Matches[2]; $name = $Matches[3]
                    if ($ip -ceq '*') { $ip = '0.0.0.0' }
                    $flags = [int]$binding.SslFlags
                    $endpoint = if ($flags -band 1) { Format-WorkerListener 'sni' $name $port } else { Format-WorkerListener 'ip' $ip $port }
                    $place = [string]$site.Name + ' ' + $selector
                    $before = $Scan.uses.Count
                    if (($flags -band 2) -or !$binding.CertificateHash) {
                        $Scan.coverage.iis = 'partial'
                        Add-WorkerDiscoveredUse $Scan $place @() $endpoint
                    } else { Add-WorkerDiscoveredUse $Scan $place $binding.CertificateHash $endpoint -Store $binding.CertificateStoreName }
                    if ($exchange -and $Scan.uses.Count -gt $before) { $Scan.exchange.Add($Scan.uses[$before]) }
                } catch { $Scan.coverage.iis = 'partial' }
            }
        }
    } finally { $manager.Dispose() }
}

function Get-WorkerLocalHttpsListeners {
    Get-WSManInstance -ResourceURI 'winrm/config/Listener' -Enumerate -SessionOption (New-WorkerWinRMSessionOption) -ErrorAction Stop |
        Where-Object { $_.Transport -ceq 'HTTPS' }
}

function Get-WorkerLocalService([string] $Name) {
    try { return Get-Service -Name $Name -ErrorAction Stop }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoServiceFoundForGivenName,*') { return $null }
        throw
    }
}

function Get-WorkerAdfsCommand([ValidateSet('Get-AdfsSslCertificate','Get-AdfsCertificate')] [string] $Name) { return (Get-WorkerSystemCommand 'ADFS' $Name) }
function Get-WorkerSystemCommand([ValidateSet('ADFS','WebApplicationProxy','NPS')] [string] $ModuleName, [string] $Name) {
    # Resolve exclusively from the built-in system module. Do not select a
    # command by name on PSModulePath or load a supplied script or snap-in.
    $base = [IO.Path]::Combine([Environment]::SystemDirectory,"WindowsPowerShell\v1.0\Modules\$ModuleName")
    $manifest = [IO.Path]::Combine($base,"$ModuleName.psd1")
    foreach ($path in @($base,$manifest)) {
        if ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint) { throw 'operation_failed' }
    }
    $module = Import-Module -Name $manifest -Scope Local -PassThru -ErrorAction Stop
    $cmd = $module.ExportedCommands[$Name]
    if ($module.ModuleBase -ine $base -or ($cmd -isnot [Management.Automation.CmdletInfo] -and $cmd -isnot [Management.Automation.FunctionInfo])) { throw 'operation_failed' }
    return $cmd
}
function Get-WorkerAdfsSslBindings {
    $cmd = Get-WorkerAdfsCommand 'Get-AdfsSslCertificate'
    & $cmd -ErrorAction Stop | Select-Object -First 73
}
function Get-WorkerAdfsIdentities {
    $cmd = Get-WorkerAdfsCommand 'Get-AdfsCertificate'
    & $cmd -CertificateType @('Token-Signing','Token-Decrypting','Service-Communications') -ErrorAction Stop | Select-Object -First 73
}

function Read-WorkerTomcatUses($Scan) { Read-WorkerSnapshotUses $Scan }
function Read-WorkerSnapshotUses($Scan) {
    $provider = $Scan.provider
    switch ($provider) {
        'tomcat' { $name = 'tomcat-inventory.json'; $prefix = 'Tomcat' }
        'exchange' { $name = 'exchange-inventory.json'; $prefix = 'Exchange' }
        'rds_role' { $name = 'rds-inventory.json'; $prefix = 'RDS' }
        default { throw 'unavailable' }
    }
    $directory = $Scan.context.Directory
    Assert-WorkerAcl $directory -Root
    $file = [IO.Path]::Combine($directory, $name)
    $now = & $Scan.context.Clock.Utc
    $data = [Vernimp.Windows.RoleObservation]::Read($directory, $provider, $now)
    if ($null -eq $data) { $Scan.coverage[$provider] = 'unsupported'; return }
    $report = $null
    try {
        Assert-WorkerAcl $file
        $report = ConvertFrom-WorkerJson $data
        if ($provider -ceq 'tomcat') { Assert-WorkerShape $report @('coverage','uses') }
        else {
            Assert-WorkerShape $report @('coverage','uses','computer','captured')
            if ($report.computer -isnot [string] -or $report.computer -ine [Environment]::MachineName) { throw 'unavailable' }
            $age = $now - (ConvertFrom-WorkerUtc $report.captured)
            if ($age.TotalSeconds -lt 0 -or $age.TotalHours -ge 24) { throw 'unavailable' }
        }
        Assert-WorkerPattern $report.coverage '\A(?:read|partial|truncated|unavailable)\z'
        if ($report.uses -isnot [object[]] -or $report.uses.Count -gt 64 -or
            ($report.coverage -ceq 'unavailable' -and $report.uses.Count)) { throw 'protocol_value' }
        # Validate the entire document before accepting any row.
        foreach ($row in $report.uses) {
            Assert-WorkerShape $row @('place','fingerprint')
            Assert-WorkerPattern $row.place '\A[a-zA-Z0-9 ._:\[\]*()-]{1,320}\z'
            if (!$row.place.StartsWith($prefix + ' ',[StringComparison]::Ordinal) -or $row.place.Trim().Length -le $prefix.Length) { throw 'protocol_value' }
            Assert-WorkerFingerprint $row.fingerprint -Optional
            if (!$row.fingerprint -and $report.coverage -ceq 'read') { $report.coverage = 'partial' }
        }
        $Scan.coverage[$provider] = $report.coverage
        foreach ($row in $report.uses) { Add-WorkerDiscoveredUse $Scan $row.place @() '' $row.fingerprint }
    } finally {
        [Array]::Clear($data,0,$data.Length)
        if ($null -ne $report) { Clear-WorkerSecrets $report }
    }
}

function Get-WorkerDirectoryLeaf([string] $Name, [int] $Port) {
    return Get-WorkerSha256 ([Vernimp.Windows.DirectoryCertificate]::ReadTrustedDirectoryLeaf($Name, $Port))
}

function Read-WorkerProviderUses($Scan) {
    switch ($Scan.provider) {
        'iis' { Read-WorkerIisUses $Scan }
        'tomcat' { Read-WorkerTomcatUses $Scan }
        'rds_role' { Read-WorkerSnapshotUses $Scan }
        'exchange' {
            # Keep IIS evidence when an administrative snapshot is unavailable.
            try { Read-WorkerSnapshotUses $Scan } catch { $Scan.coverage.exchange = 'unavailable' }
            $snapshot = $Scan.coverage.exchange
            $installed = $null
            try { $installed = $null -ne (Get-WorkerLocalService 'MSExchangeServiceHost') } catch { }
            if (!$Scan.exchange.Count -and $snapshot -cin @('unsupported','unavailable')) {
                # No positive observations. A failed read is not a certificate use.
                $Scan.coverage.exchange = if ($false -eq $installed -and $snapshot -ceq 'unsupported') { 'absent' } else { 'unavailable' }
                return
            }
            if ($snapshot -cne 'read' -or !$installed -or $Scan.coverage.iis -cne 'read') {
                $Scan.coverage.exchange = 'partial'
            }
            foreach ($use in $Scan.exchange) {
                if ($Scan.coverage.exchange -ceq 'truncated') { break }
                Add-WorkerDiscoveredUse $Scan ('IIS ' + $use.place) @() '' $use.fingerprint
            }
            if ($snapshot -ceq 'truncated') { $Scan.coverage.exchange = 'truncated' }
        }
        'adfs' {
            $service = Get-WorkerLocalService 'adfssrv'
            if ($null -eq $service) { $Scan.coverage.adfs = 'absent'; return }
            if ($service.Status -ne 'Running') { throw 'unavailable' }
            # Query TLS and identity metadata independently. No private-key access.
            try {
                foreach ($binding in @(Get-WorkerAdfsSslBindings)) {
                    if ($Scan.coverage.adfs -ceq 'truncated') { return }
                    try {
                        $port = [int]$binding.PortNumber
                        if ([string]::IsNullOrWhiteSpace($binding.HostName) -or $port -lt 1 -or $port -gt 65535 -or !$binding.CertificateHash) { throw 'unavailable' }
                        $place = Format-WorkerListener 'TLS' $binding.HostName $port
                        Add-WorkerDiscoveredUse $Scan $place (ConvertFrom-WorkerThumbprint $binding.CertificateHash)
                    } catch { $Scan.coverage.adfs = 'partial' }
                }
            } catch { $Scan.coverage.adfs = 'partial' }
            if ($Scan.coverage.adfs -ceq 'truncated') { return }
            if ($Scan.uses.Count -eq $Scan.start) { $Scan.coverage.adfs = 'partial' }
            $identityKinds = @{}
            try {
                foreach ($identity in @(Get-WorkerAdfsIdentities)) {
                    if ($Scan.coverage.adfs -ceq 'truncated') { return }
                    try {
                        $kind = switch (([string]$identity.CertificateType).Replace('-','')) {
                            'TokenSigning' { 'Token-Signing' }
                            'TokenDecrypting' { 'Token-Decrypting' }
                            'ServiceCommunications' { 'Service-Communications' }
                            default { throw 'unavailable' }
                        }
                        if ($identity.IsPrimary -isnot [bool] -or !$identity.Certificate.RawData) { throw 'unavailable' }
                        if ($identity.IsPrimary) {
                            if ($identityKinds.ContainsKey($kind)) { $Scan.coverage.adfs = 'partial' }
                            $identityKinds[$kind] = $true
                        }
                        $priority = if ($identity.IsPrimary) { 'primary' } else { 'secondary' }
                        Add-WorkerDiscoveredUse $Scan "$kind $priority" @() '' (Get-WorkerSha256 $identity.Certificate.RawData)
                    } catch { $Scan.coverage.adfs = 'partial' }
                }
            } catch { $Scan.coverage.adfs = 'partial' }
            if ($identityKinds.Count -lt 3 -and $Scan.coverage.adfs -ceq 'read') { $Scan.coverage.adfs = 'partial' }
            if ($Scan.uses.Count -eq $Scan.start -and $Scan.coverage.adfs -cne 'truncated') { $Scan.coverage.adfs = 'unavailable' }
        }
        'http_sys' {
            foreach ($entry in @(Get-WorkerHttpSysPortEntries 0)) {
                if ($Scan.coverage.http_sys -ceq 'truncated') { break }
                $place = Format-WorkerListener $entry.Mode $entry.Name $entry.Port
                if ($entry.Mode -ceq 'ccs' -or !$entry.Hash) {
                    $Scan.coverage.http_sys = 'partial'
                    Add-WorkerDiscoveredUse $Scan $place @() $place
                } else { Add-WorkerDiscoveredUse $Scan $place $entry.Hash $place -Store $entry.Store }
            }
        }
        'rdgw' {
            $gateway = Get-WorkerGatewayState
            if (!$gateway.Present) { $Scan.coverage.rdgw = 'absent'; return }
            $label = 'RD Gateway'; $endpoint = ''
            try {
                $ports = Get-WorkerGatewayPorts
                $label += ' HTTPS ' + $ports.Http + ' RPC ' + $ports.Rpc
                $endpoint = 'ip 0.0.0.0:' + $ports.Http
            } catch { $Scan.coverage.rdgw = 'partial' }
            if (!$gateway.Configured) { $Scan.coverage.rdgw = 'partial' }
            Add-WorkerDiscoveredUse $Scan $label $gateway.Hash $endpoint
        }
        'rdp_listener' {
            Add-WorkerDiscoveredUse $Scan 'RDP-Tcp' (Get-WorkerRdpHash (Get-WorkerTerminalSetting))
        }
        'winrm_https' {
            foreach ($listener in @(Get-WorkerLocalHttpsListeners)) {
                if ($Scan.coverage.winrm_https -ceq 'truncated') { break }
                try {
                    $ip = if ($listener.Address -ceq '*') { '0.0.0.0' } else { $listener.Address -replace '^IP:', '' }
                    $place = [string]$listener.Address + ':' + $listener.Port
                    Add-WorkerDiscoveredUse $Scan $place (Get-WorkerWinRMListenerHash $listener) (Format-WorkerListener 'ip' $ip $listener.Port)
                } catch { $Scan.coverage.winrm_https = 'partial' }
            }
        }
        'sstp' {
            $fp = Get-WorkerSstpConfiguredFingerprint
            Add-WorkerDiscoveredUse $Scan 'SSTP 443' @() 'ip 0.0.0.0:443' $fp
        }
        'ldaps' {
            $service = Get-WorkerLocalService 'NTDS'
            if ($null -eq $service) { $Scan.coverage.ldaps = 'absent'; return }
            if ($service.Status -ne 'Running') { throw 'binding_ldaps_dc_unavailable' }
            if ($Scan.extended) {
                $fqdn = try { Get-WorkerLocalFqdn } catch { '' }
                if ($fqdn) {
                    foreach ($port in @(636,3269)) {
                        # TLS handshake on loopback only. No LDAP query, no untrusted fallback.
                        try {
                            $fp = Get-WorkerDirectoryLeaf $fqdn $port
                            Add-WorkerDiscoveredUse $Scan "Local TLS $fqdn`:$port" @() '' $fp
                        } catch { $Scan.coverage.ldaps = 'partial' }
                    }
                }
            }
            $store = Open-WorkerNtdsStore $false
            if ($null -eq $store) { throw 'binding_ldaps_store_unavailable' }
            $entries = @()
            try {
                $entries = @($store.Certificates)
                $Scan.coverage.ldaps = 'partial'
                foreach ($cert in $entries) {
                    if ($Scan.coverage.ldaps -ceq 'truncated') { break }
                    Add-WorkerDiscoveredUse $Scan 'NTDS candidate' @() '' (Get-WorkerSha256 $cert.RawData)
                }
                if ($Scan.extended -and $Scan.uses.Count -eq $Scan.start -and $Scan.coverage.ldaps -cne 'truncated') { $Scan.coverage.ldaps = 'unavailable' }
            } finally {
                foreach ($cert in $entries) { $cert.Dispose() }
                $store.Dispose()
            }
        }
    }
}

function Read-WorkerBindingDiscovery($Certificates, $Clock, [double] $Deadline, $Context) {
    $scan = @{
        certs = $Certificates; uses = [Collections.Generic.List[object]]::new(); listeners = @{}
        myFingerprints = @{}; webFingerprints = @{}
        context = $Context; extended = $Context['ExtendedDiscovery'] -eq $true; exchange = [Collections.Generic.List[object]]::new()
        coverage = @{ personal_store = 'read'; rds_role = 'unsupported' }
    }
    $providers = @('rdgw','rdp_listener','winrm_https','sstp','ldaps','iis','http_sys')
    if ($scan.extended) { $providers += @('exchange','adfs','rds_role','tomcat') }
    try {
        foreach ($provider in $providers) {
            $scan.provider = $provider
            $scan.start = $scan.uses.Count
            $scan.coverage[$provider] = 'read'
            try {
                Assert-WorkerLeaseTime $Clock $Deadline 15
                Read-WorkerProviderUses $scan
            } catch {
                $scan.coverage[$provider] = if ($scan.start -eq $scan.uses.Count) { 'unavailable' } else { 'partial' }
            }
        }
    } finally {
        foreach ($cert in $scan['web']) { $cert.Dispose() }
    }
    # A site's HTTP.sys registration is a second view of the same selection.
    # Only flag known sharing between two or more service selectors.
    foreach ($rows in $scan.listeners.Values) {
        if (@($rows | Where-Object { $_.provider -cne 'http_sys' }).Count -gt 1) {
            foreach ($item in $rows) { $item.shared = $true }
        }
    }
    return @{ coverage = $scan.coverage; uses = $scan.uses.ToArray() }
}
function Find-WorkerCertificate($Certificates, [string] $Fingerprint) {
    foreach ($cert in $Certificates) { if ((Get-WorkerSha256 $cert.RawData) -ceq $Fingerprint) { return $cert } }
    return $null
}
function Find-WorkerThumbprint($Certificates, [byte[]] $Hash) {
    if ($null -eq $Hash -or $Hash.Length -eq 0) { return $null }
    if ($Hash.Length -ne 20) { throw 'binding_invalid_hash' }
    $thumb = [BitConverter]::ToString($Hash).Replace('-', '')
    $found = @($Certificates | Where-Object Thumbprint -CEQ $thumb)
    if ($found.Count -ne 1) { throw 'binding_certificate_missing_or_ambiguous' }
    return $found[0]
}
function Test-WorkerKeyOwner($Certificate, [string] $Name, [bool] $Machine, [switch] $AnyAgent) {
    # AnyAgent: the key of any agent of this computer, by the exact form of the names that Install-Worker.ps1 makes.
    if (!$Certificate.HasPrivateKey -or $Certificate.PublicKey.Oid.Value -ne '1.2.840.113549.1.1.1' -or
        $null -eq $Certificate.Extensions['2.5.29.37'] -or $null -ne $Certificate.Extensions['2.5.29.17']) { return $false }
    $ext = $Certificate.Extensions['2.5.29.37']
    $usage = ([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($ext, $ext.Critical)).EnhancedKeyUsages
    if ($usage.Count -ne 1 -or $usage[0].Value -ne '1.3.6.1.5.5.7.3.2') { return $false }
    $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
    try {
        return ($rsa -is [Security.Cryptography.RSACng] -and $(if ($AnyAgent) { $rsa.Key.KeyName -cmatch '\AVernimpWorker-[a-f0-9]{32}\z' } else { $rsa.Key.KeyName -ceq $Name }) -and $rsa.Key.IsMachineKey -eq $Machine -and $rsa.Key.Provider.Provider -eq 'Microsoft Software Key Storage Provider' -and $rsa.Key.ExportPolicy -eq 'None')
    } finally { if ($null -ne $rsa) { $rsa.Dispose() } }
}
function Save-WorkerClientCertificate($Leaf, $Key, [bool] $Machine = $true, [string] $StoreName = 'My') {
    $rsa = [Security.Cryptography.RSACng]::new($Key)
    $attached = $null; $store = $null
    try {
        $attached = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($Leaf, $rsa)
        # CopyWithPrivateKey verifies that the supplied public parameters match
        # the certificate before it returns an attached certificate.
        $store = Open-WorkerStore $StoreName $true $Machine
        $store.Add($attached)
        $cert = Find-WorkerCertificate $store.Certificates (Get-WorkerSha256 $Leaf.RawData)
        if ($null -eq $cert -or !(Test-WorkerKeyOwner $cert $Key.KeyName $Machine)) { throw 'identity_key_attachment' }
        return $cert
    } finally {
        if ($null -ne $store) { $store.Dispose() }
        if ($null -ne $attached) { $attached.Dispose() }
        $rsa.Dispose()
    }
}
function Get-WorkerRemovalKeyNames { [Vernimp.Windows.AgentKeyNames]::Read() }
function Get-WorkerRemovalFingerprint($Key) {
    $rsa = [Security.Cryptography.RSACng]::new($Key)
    try { return Get-WorkerSha256 (Get-WorkerSpki $rsa) } finally { $rsa.Dispose() }
}
# The caller owns this verified handle. Never look up a key by name again to delete it.
function Open-WorkerRemovalKey([string] $Name, [string] $Fingerprint) {
    if (!$Name -or !$Fingerprint) { return }
    $key = $null
    try {
        $key = Open-WorkerKey $Name
        if ($key.ExportPolicy -eq 'None' -and $key.KeyUsage -eq 'Signing' -and $key.IsMachineKey -and
            $key.KeyName -ceq $Name -and (Get-WorkerRemovalFingerprint $key) -ceq $Fingerprint) {
            $verified = $key; $key = $null
            return $verified
        }
    } catch { return } finally { if ($key) { $key.Dispose() } }
}
function Remove-WorkerRemovalCertificates($Key, [bool] $Machine = $true, [string] $StoreName = 'My') {
    $store = Open-WorkerStore $StoreName $true $Machine
    $certs = @()
    try {
        $rsa = [Security.Cryptography.RSACng]::new($Key)
        try { $expected = $rsa.ExportParameters($false) } finally { $rsa.Dispose() }
        $certs = $store.Certificates
        foreach ($cert in $certs) {
            if (!(Test-WorkerKeyOwner $cert $Key.KeyName $Machine)) { continue }
            $public = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert)
            try { $actual = $public.ExportParameters($false) } finally { $public.Dispose() }
            if ([Convert]::ToBase64String($actual.Modulus) -cne [Convert]::ToBase64String($expected.Modulus) -or
                [Convert]::ToBase64String($actual.Exponent) -cne [Convert]::ToBase64String($expected.Exponent)) { continue }
            $store.Remove($cert)
        }
    } finally {
        foreach ($cert in $certs) { $cert.Dispose() }
        $store.Dispose()
    }
}
function Remove-WorkerIdentity([string] $Name, [bool] $Machine = $true, [string] $StoreName = 'My') {
    $options = if ($Machine) { [Security.Cryptography.CngKeyOpenOptions]::MachineKey } else { [Security.Cryptography.CngKeyOpenOptions]::None }
    if ([Security.Cryptography.CngKey]::Exists($Name, [Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider, $options)) {
        $key = Open-WorkerKey $Name $Machine
        try { Remove-WorkerRemovalCertificates $key $Machine $StoreName; $key.Delete() } finally { $key.Dispose() }
    }
}
function Remove-WorkerPriorClient($Client, [string] $Name) {
    if (!(Test-WorkerKeyOwner $Client $Name $true)) { throw 'identity_key_attachment' }
    $store = Open-WorkerStore 'My' $true
    try { $store.Remove($Client) } finally { $store.Dispose() }
}
function Open-WorkerPfx([byte[]] $Bytes, [Vernimp.Windows.Secret] $Password, $Flags) {
    # The password never leaves its holder: the import runs inside it.
    return ,$Password.ImportPfx($Bytes, $Flags)
}
function Open-WorkerPublicBundle([byte[]] $Bytes) {
    # Only ordinary DER certificates inside PEM blocks. In particular never
    # hand an untyped artifact or an embedded PFX to the Windows importer.
    $result = [Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
    try {
        $text = $script:WorkerUtf8.GetString($Bytes)
        $blocks = $text.Split(@('-----END CERTIFICATE-----'), [StringSplitOptions]::None)
        if ($blocks.Count -lt 2 -or $blocks.Count -gt 34 -or $blocks[-1].Trim()) { throw 'pfx_type' }
        for ($i = 0; $i -lt $blocks.Count - 1; $i++) {
            $block = $blocks[$i].Trim()
            $begin = '-----BEGIN CERTIFICATE-----'
            if (!$block.StartsWith($begin, [StringComparison]::Ordinal)) { throw 'pfx_type' }
            $raw = [Convert]::FromBase64String($block.Substring($begin.Length))
            if ([Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($raw) -ne 'Cert') { throw 'pfx_type' }
            $item = [Security.Cryptography.X509Certificates.X509Certificate2]::new($raw)
            [void]$result.Add($item)
            if ($item.HasPrivateKey -or $item.RawData.Length -ne $raw.Length) { throw 'pfx_type' }
        }
        return ,$result
    } catch {
        foreach ($item in $result) { $item.Dispose() }
        throw
    }
}
function Find-WorkerPfxLeaf($Certificates, [string] $Fingerprint, [switch] $PublicOnly) {
    $leaf = $null
    foreach ($cert in $Certificates) {
        $ca = $cert.Extensions['2.5.29.19']
        if ($null -ne $ca -and ([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($ca, $ca.Critical)).CertificateAuthority) {
            if ($cert.HasPrivateKey) { throw 'pfx_unexpected_key' }
        } else {
            if ($null -ne $leaf -or $cert.HasPrivateKey -eq [bool]$PublicOnly -or (Get-WorkerSha256 $cert.RawData) -cne $Fingerprint) { throw 'pfx_unexpected_leaf' }
            $leaf = $cert
        }
    }
    if ($null -eq $leaf) { throw 'pfx_missing_leaf' }
    return $leaf
}
function Remove-WorkerPfxKey($Certificate) {
    # Only called for a certificate from this attempt's persistent import.
    $private = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
    try {
        if ($null -eq $private) { $private = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($Certificate) }
        if ($private -is [Security.Cryptography.RSACng] -or $private -is [Security.Cryptography.ECDsaCng]) { $private.Key.Delete(); return }
        if ($private -is [Security.Cryptography.RSACryptoServiceProvider]) { $private.PersistKeyInCsp = $false; $private.Clear(); return }
        throw 'pfx_rollback_unsupported_key'
    } finally { if ($null -ne $private) { $private.Dispose() } }
}
function Assert-WorkerCertificateValidity($Certificate, [datetime] $Utc) {
    if ($Utc -lt $Certificate.NotBefore.ToUniversalTime() -or $Utc -ge $Certificate.NotAfter.ToUniversalTime()) { throw 'binding_certificate_validity' }
}
function Assert-WorkerServingCertificate($Certificate, [datetime] $Utc) {
    Assert-WorkerCertificateValidity $Certificate $Utc
    $ca = $Certificate.Extensions['2.5.29.19']
    if ($null -ne $ca -and ([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($ca, $ca.Critical)).CertificateAuthority) { throw 'binding_certificate_usage' }
    $ext = $Certificate.Extensions['2.5.29.37']
    if ($null -ne $ext -and '1.3.6.1.5.5.7.3.1' -notin ([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($ext, $ext.Critical)).EnhancedKeyUsages.Value) { throw 'binding_certificate_usage' }
}
function Test-WorkerKeySignature($Private, $Public) {
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $challenge = [byte[]]::new(32)
    $sha = [Security.Cryptography.HashAlgorithmName]::SHA256
    try {
        $rng.GetBytes($challenge)
        if ($Private -is [Security.Cryptography.RSA] -and $Public -is [Security.Cryptography.RSA]) {
            $padding = [Security.Cryptography.RSASignaturePadding]::Pkcs1
            return $Public.VerifyData($challenge, $Private.SignData($challenge, $sha, $padding), $sha, $padding)
        }
        if ($Private -is [Security.Cryptography.ECDsa] -and $Public -is [Security.Cryptography.ECDsa]) {
            return $Public.VerifyData($challenge, $Private.SignData($challenge, $sha), $sha)
        }
        return $false
    } finally { $rng.Dispose() }
}
function Assert-WorkerKeyMatch($Certificate) {
    $private = $null; $public = $null
    try {
        $private = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
        if ($null -ne $private) { $public = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Certificate) }
        else {
            $private = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($Certificate)
            $public = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Certificate)
        }
        if (!(Test-WorkerKeySignature $private $public)) { throw 'pfx_key_mismatch' }
    } finally {
        if ($null -ne $private) { $private.Dispose() }
        if ($null -ne $public) { $public.Dispose() }
    }
}
function Assert-WorkerProviderLink($Link) {
    Assert-WorkerShape $Link @('container','provider','type','flags','spec')
    foreach ($value in @($Link.container,$Link.provider)) { Assert-WorkerPattern $value '\A[^\x00-\x1f]{1,4096}\z' }
    foreach ($value in @($Link.type,$Link.flags,$Link.spec)) { if ($value -isnot [long] -or $value -lt 0 -or $value -gt [uint32]::MaxValue) { throw 'pfx_provider_link' } }
}
function Test-WorkerDeliveryKey($Certificate, [string] $Name, [bool] $Machine) {
    if (!$Certificate.HasPrivateKey) { return $false }
    $link = [Vernimp.Windows.DeliveryKey]::ReadLink($Certificate)
    $flags = if ($Machine) { 32 } else { 0 }
    if ($null -eq $link -or $link.Container -cne $Name -or $link.Flags -ne $flags) { return $false }
    return (($link.Provider -ceq 'Microsoft Software Key Storage Provider' -and $link.Type -eq 0) -or (Test-WorkerLegacyKeyLink $link))
}
function Test-WorkerLegacyKeyLink($Link) {
    # The classic exchange key that SQL Server needs (DeliveryKey.PersistLegacy).
    return ($null -ne $Link -and $Link.Provider -ceq [Vernimp.Windows.DeliveryKey]::LegacyProvider -and
        $Link.Type -eq [Vernimp.Windows.DeliveryKey]::LegacyType -and $Link.KeySpec -eq [Vernimp.Windows.DeliveryKey]::LegacySpec)
}
function Find-WorkerInStore($Store, [string] $Fingerprint) {
    $certs = $Store.Certificates
    $match = Find-WorkerCertificate $certs $Fingerprint
    foreach ($cert in $certs) { if (![object]::ReferenceEquals($match, $cert)) { $cert.Dispose() } }
    return $match
}
function Test-WorkerLocalKeyName([string] $Name) {
    return ($Name -cmatch '\AVernimpDelivery-[a-f0-9]{12}8[a-f0-9]{19}\z')
}
function Get-WorkerImportMarker($Intent) {
    # Different imports can share a local key. Each may undo only the
    # intermediate certificates that it added itself.
    if (Test-WorkerLocalKeyName $Intent.key) { return $Intent.key + '-' + $Intent.id }
    return $Intent.key
}
function Undo-WorkerPfx($Intent, [bool] $Machine = $true, [string] $Personal = 'My', [string] $Intermediate = 'CA') {
    $my = $null; $ca = $null; $current = $null
    try {
        $my = Open-WorkerStore $Personal $true $Machine
        $current = Find-WorkerInStore $my $Intent.fingerprint
        if ($null -ne $current -and (Test-WorkerDeliveryKey $current $Intent.key $Machine)) {
            if (!$Intent.had_leaf) { $my.Remove($current) }
            elseif ($null -eq $Intent.prior_key) { [Vernimp.Windows.DeliveryKey]::ClearLink($current) }
            else {
                $prior = $Intent.prior_key
                [Vernimp.Windows.DeliveryKey]::WriteLink($current, $prior.container, $prior.provider, $prior.type, $prior.flags, $prior.spec)
            }
        }
        $ca = Open-WorkerStore $Intermediate $true $Machine
        foreach ($fp in $Intent.intermediates) {
            $cert = Find-WorkerInStore $ca $fp
            if ($null -eq $cert) { continue }
            try { if ([Vernimp.Windows.DeliveryKey]::HasMarker($cert, (Get-WorkerImportMarker $Intent))) { $ca.Remove($cert) } }
            finally { $cert.Dispose() }
        }
        # A local import owns the link only. Its waiting key survives even a
        # recovery from the journal with the job file temporarily unreadable.
        if (Test-WorkerLocalKeyName $Intent.key) { return }
        # The journal does not say which provider the import used. The name is unique to it.
        [void][Vernimp.Windows.DeliveryKey]::DeleteLegacy($Intent.key, $Machine)
        $options = if ($Machine) { [Security.Cryptography.CngKeyOpenOptions]::MachineKey } else { [Security.Cryptography.CngKeyOpenOptions]::None }
        if ([Security.Cryptography.CngKey]::Exists($Intent.key, [Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider, $options)) {
            $key = Open-WorkerKey $Intent.key $Machine
            try { $key.Delete() } finally { $key.Dispose() }
        }
    } finally {
        if ($null -ne $current) { $current.Dispose() }
        if ($null -ne $ca) { $ca.Dispose() }
        if ($null -ne $my) { $my.Dispose() }
    }
}
function Install-WorkerPfx([byte[]] $Bytes, [Vernimp.Windows.Secret] $Password, [string] $Fingerprint, [scriptblock] $MayWrite, $Journal, [string] $Id, [bool] $Machine = $true, [string] $Personal = 'My', [string] $Intermediate = 'CA', [bool] $LegacyKey = $false, [scriptblock] $Aside = $null, [switch] $LocalKey) {
    # With $Aside the certificate stays out of sight. That is also a check of the leaf before the first write.
    $temporary = $null; $mine = $null; $my = $null; $ca = $null; $check = $null
    try {
        if ($LocalKey) {
            if ($LegacyKey -or $null -ne $Aside -or $null -ne $Password) { throw 'protocol_value' }
            $temporary = Open-WorkerPublicBundle $Bytes
            $leaf = Find-WorkerPfxLeaf $temporary $Fingerprint -PublicOnly
            $keyName = Find-WorkerLocalKey $leaf $Journal $Machine $MayWrite
        } else {
            if ([Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($Bytes) -ne 'Pfx') { throw 'pfx_type' }
            $flags = [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet -bor [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
            $temporary = Open-WorkerPfx $Bytes $Password $flags
            $leaf = Find-WorkerPfxLeaf $temporary $Fingerprint
            $keyName = 'VernimpDelivery-' + [Guid]::NewGuid().ToString('N')
        }
        if ($null -ne $Aside) { & $Aside $leaf; & $MayWrite }
        # Only an RSA key can go into the older provider. The service that needs one refuses another key itself.
        if ($leaf.PublicKey.Oid.Value -cne '1.2.840.113549.1.1.1') { $LegacyKey = $false }
        $issuers = @($temporary | Where-Object { ![object]::ReferenceEquals($_, $leaf) -and $_.Subject -cne $_.Issuer })
        if ($issuers.Count -gt 32) { throw 'pfx_chain_limit' }
        $my = Open-WorkerStore $Personal $true $Machine
        $ca = Open-WorkerStore $Intermediate $true $Machine
        $mine = Find-WorkerInStore $my $Fingerprint
        $prior = if ($null -ne $mine) { [Vernimp.Windows.DeliveryKey]::ReadLink($mine) } else { $null }
        $intent = @{
            phase = 'import_intent'; id = $Id; fingerprint = $Fingerprint; key = $keyName
            had_leaf = $null -ne $mine
            prior_key = if ($null -ne $prior) { @{ container = $prior.Container; provider = $prior.Provider; type = [long]$prior.Type; flags = [long]$prior.Flags; spec = [long]$prior.KeySpec } } else { $null }
            intermediates = @($issuers | ForEach-Object { Get-WorkerSha256 $_.RawData })
        }
        if ($null -ne $intent.prior_key) { Assert-WorkerProviderLink $intent.prior_key }
        # Only the journal's facts survive this first look. An open Windows
        # store can still enumerate its cached snapshot after another writer
        # has changed the persisted store.
        if ($null -ne $mine) { $mine.Dispose(); $mine = $null }
        $my.Dispose(); $my = $null
        Add-WorkerJournal $Journal $intent
        $Journal.Import = $intent
        try {
            $dacl = $null; $scope = 0
            if ($Machine) {
                $sd = [Security.AccessControl.RawSecurityDescriptor]::new('D:P(A;;GA;;;SY)(A;;GA;;;BA)')
                $dacl = [byte[]]::new($sd.BinaryLength); $sd.GetBinaryForm($dacl, 0)
                $scope = 32
            }
            $provider = if ($LegacyKey) { [Vernimp.Windows.DeliveryKey]::LegacyProvider } else { 'Microsoft Software Key Storage Provider' }
            $type = if ($LegacyKey) { [Vernimp.Windows.DeliveryKey]::LegacyType } else { 0 }
            $spec = if ($LegacyKey) { [Vernimp.Windows.DeliveryKey]::LegacySpec } else { 0 }
            # Put the provider link in the store before creating the key. An
            # interruption before key creation leaves only a recoverable link;
            # once the key exists it already has a certificate pointing to it.
            & $MayWrite
            # Reopen at the write boundary instead of relying on when CryptoAPI
            # refreshes an existing handle. Link only over no key or our own key.
            # The native property write is still separate from this check.
            $my = Open-WorkerStore $Personal $true $Machine
            $mine = Find-WorkerInStore $my $Fingerprint
            if ($null -ne $mine -and $mine.HasPrivateKey) {
                $own = $false
                if ($Journal.Imported.ContainsKey($Fingerprint)) {
                    # A link that cannot be read is not shown to be ours.
                    try { $own = Test-WorkerDeliveryKey $mine $Journal.Imported[$Fingerprint].Key $Machine } catch { }
                }
                if (!$own) { throw 'import_leaf_foreign_key' }
            }
            # Exchange would use one that is in sight as soon as it has a key, before anything was checked.
            if ($null -ne $Aside -and $null -ne $mine -and !$mine.HasPrivateKey -and !$mine.Archived) { throw 'import_exchange_leaf' }
            if ($intent.had_leaf -ne ($null -ne $mine)) { throw 'pfx_concurrent_leaf' }
            if ($null -eq $mine) {
                $mine = [Security.Cryptography.X509Certificates.X509Certificate2]::new($leaf.RawData)
                [Vernimp.Windows.DeliveryKey]::WriteLink($mine, $intent.key, $provider, $type, $scope, $spec)
                if ($null -ne $Aside) { $mine.Archived = $true }
                if (![Vernimp.Windows.DeliveryKey]::AddNew($my, $mine, $null)) { throw 'pfx_concurrent_leaf' }
            } else { [Vernimp.Windows.DeliveryKey]::WriteLink($mine, $intent.key, $provider, $type, $scope, $spec) }
            $mine.Dispose(); $mine = $null
            $my.Dispose(); $my = $null
            & $MayWrite
            if (!$LocalKey) {
                if ($LegacyKey) { [Vernimp.Windows.DeliveryKey]::PersistLegacy($leaf, $intent.key, $Machine, $dacl) }
                else { [Vernimp.Windows.DeliveryKey]::Persist($leaf, $intent.key, $Machine, $dacl) }
            }
            & $MayWrite
            $my = Open-WorkerStore $Personal $false $Machine
            $check = Find-WorkerInStore $my $Fingerprint
            if ($null -eq $check -or !(Test-WorkerDeliveryKey $check $intent.key $Machine)) { throw 'pfx_store_readback' }
            Assert-WorkerKeyMatch $check
            foreach ($issuer in $issuers) {
                & $MayWrite
                [void][Vernimp.Windows.DeliveryKey]::AddNew($ca, $issuer, (Get-WorkerImportMarker $intent))
            }
        } catch {
            # Thrown before the first write, so there is nothing to undo.
            if ($_.Exception.Message -cin @('import_leaf_foreign_key','import_exchange_leaf')) { throw $_.Exception.Message }
            try { Undo-WorkerPfx $intent $Machine $Personal $Intermediate } catch { throw 'pfx_rollback_uncertain' }
            # The rollback finished. Let the report preserve the original refusal or exception type.
            throw
        }
    } finally {
        if ($null -ne $my) { $my.Dispose() }; if ($null -ne $ca) { $ca.Dispose() }; if ($null -ne $check) { $check.Dispose() }
        if ($null -ne $mine) { $mine.Dispose() }
        foreach ($item in $temporary) { $item.Dispose() }
    }
}
function Test-WorkerRdpCimNotFound([Exception] $Exception) {
    return ($Exception -is [Microsoft.Management.Infrastructure.CimException] -and
        $Exception.NativeErrorCode -in @('InvalidNamespace', 'InvalidClass', 'NotFound'))
}
function Get-WorkerTerminalSetting([switch] $Gateway) {
    if ($Gateway) { $rows = @(Get-CimInstance -Namespace 'root/CIMV2/TerminalServices' -ClassName Win32_TSGatewayServerSettings -OperationTimeoutSec 8) }
    else {
        try {
            $rows = @(Get-CimInstance -Namespace 'root/CIMV2/TerminalServices' -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-Tcp'" -OperationTimeoutSec 8 -ErrorAction Stop)
        } catch {
            if (Test-WorkerRdpCimNotFound $_.Exception) { throw 'binding_rdp_listener_not_found' }
            # Preserve the read reason for a CIM query failure such as timeout or access denied.
            if ($_.Exception -is [Microsoft.Management.Infrastructure.CimException]) { throw 'binding_role_missing_or_ambiguous' }
            throw
        }
        if ($rows.Count -eq 0) { throw 'binding_rdp_listener_not_found' }
    }
    if ($rows.Count -ne 1) { throw 'binding_role_missing_or_ambiguous' }
    return $rows[0]
}
function Open-WorkerIis {
    $assembly = [IO.Path]::Combine([Environment]::SystemDirectory, 'inetsrv\Microsoft.Web.Administration.dll')
    if (![IO.File]::Exists($assembly)) { throw 'binding_role_missing' }
    Add-Type -Path $assembly
    return [Microsoft.Web.Administration.ServerManager]::new()
}
# The per-binding TLS settings of IIS 10 (Microsoft Learn, <binding> sslFlags). A certificate change
# updates the existing HTTP.sys entry with its own flags, and both the entry's settings and the
# binding's sslFlags are compared afterwards. Creating an entry would lose them.
$script:WorkerIisTlsFlags = @(@(4,'disable_http2'), @(8,'disable_ocsp_stapling'), @(16,'disable_quic'), @(32,'disable_tls13_over_tcp'), @(64,'disable_legacy_tls'))
function Get-WorkerIisSslRefusal([int] $Flags, [string] $HostName) {
    # '' means supported. 1 is SNI, which needs a host name. 2 is the central certificate store;
    # it and any unknown bit are refused.
    if (($Flags -band (-bnot 125)) -ne 0) { return 'binding_ssl_flags' }
    if (($Flags -band 1) -ne 0 -and $HostName -ceq '') { return 'binding_ssl_flags' }
    return ''
}
function Get-WorkerIisCreationRefusal([int] $Flags) {
    # A new HTTP.sys entry starts without the TLS settings that the binding asks for.
    $set = @(foreach ($pair in $script:WorkerIisTlsFlags) { if (($Flags -band $pair[0]) -ne 0) { $pair[1] } })
    if ($set.Count -gt 0) { return 'binding_iis_tls_flags_unsupported:' + ($set -join '+') }
    return ''
}
function Find-WorkerIisBinding($Manager, $Params) {
    # Site and endpoint are compared as data; nothing is evaluated as a query.
    $ip = $Params.ip
    if ($ip.Contains(':')) { $ip = '[' + $ip + ']' }
    $endpoint = $ip + ':' + $Params.port + ':' + $Params.hostname
    $sites = @($Manager.Sites | Where-Object Name -CEQ $Params.site)
    if ($sites.Count -ne 1) { throw 'binding_site_missing' }
    $bindings = @($sites[0].Bindings | Where-Object { $_.Protocol -ceq 'https' -and $_.BindingInformation -ceq $endpoint })
    if ($bindings.Count -ne 1) { throw 'binding_place_missing_or_ambiguous' }
    $b = $bindings[0]
    # Refuse CCS and unknown HTTP.sys routing flags, not just CCS-only sites.
    $refusal = Get-WorkerIisSslRefusal ([int]$b.SslFlags) $Params.hostname
    if ($refusal -cne '') { throw $refusal }
    $sslMode = $Params['option.iis_ssl_mode']
    $sni = ([int]$b.SslFlags -band 1) -ne 0
    if (($sslMode -ceq 'IP:port' -and $sni) -or ($sslMode -ceq 'SNI' -and !$sni)) { throw 'binding_iis_ssl_mode_mismatch' }
    return $b
}
function Get-WorkerRdpHash($Row) {
    # Default self-signed is not a configured selection. Policy or an invalid
    # configured hash is not evidence that it is safe to bind.
    if ($Row.SSLCertificateSHA1HashType -eq 1) { return ,([byte[]]@()) }
    if ($Row.SSLCertificateSHA1HashType -ne 3 -or $Row.SSLCertificateSHA1Hash -notmatch '\A[0-9a-fA-F]{40}\z') { throw 'binding_rdp_policy_or_invalid' }
    return ,([byte[]]@(for ($i = 0; $i -lt 40; $i += 2) { [Convert]::ToByte($Row.SSLCertificateSHA1Hash.Substring($i, 2), 16) }))
}
function Assert-WorkerPriorHash($Certificates, [byte[]] $Hash, [string] $Previous) {
    $prior = Find-WorkerThumbprint $Certificates $Hash
    $fp = if ($null -eq $prior) { '' } else { Get-WorkerSha256 $prior.RawData }
    if ($fp -cne $Previous) { throw 'binding_previous_mismatch' }
}
function Get-WorkerBindingHash($Binding, [ref] $Shared, $Certificates = @(), $Intent = $null, [string] $Written = '') {
    switch ($Binding.kind) {
        'rdgw' { return ,([byte[]](Get-WorkerTerminalSetting -Gateway).CertHash) }
        'rdp_listener' { return ,(Get-WorkerRdpHash (Get-WorkerTerminalSetting)) }
        'ldaps' { return ,(Get-WorkerLdapsHash $Binding.params.dc_fqdn $Intent $Written) }
        'winrm_https' { return ,(Get-WorkerWinRMHash $Binding.params.address) }
        'sstp' { return ,(Get-WorkerSstpHash $Binding.params $Certificates) }
        'rds_role' { return ,(Get-WorkerRdsHash $Binding.params.role) }
        'http_sys_app' { return ,(Get-WorkerHttpSysAppHash $Binding.params) }
        { Test-WorkerServiceTarget $_ } { return ,(Get-WorkerServiceHash $Binding) }
        'iis' {
            $manager = Open-WorkerIis
            try {
                $b = Find-WorkerIisBinding $manager $Binding.params
                if ($null -ne $b.CertificateHash -and $b.CertificateHash.Length -gt 0 -and $b.CertificateStoreName -ine 'My') { throw 'binding_other_store' }
                if ($null -ne $Shared) {
                    foreach ($site in $manager.Sites) {
                        foreach ($neighbor in $site.Bindings) {
                            if (Test-WorkerOtherIisBinding $site $neighbor $Binding.params $b) {
                                try {
                                    if (([int]$b.SslFlags -band 1) -eq 0) { if (Test-WorkerSharedIisEndpoint $Binding.params $neighbor) { $Shared.Value = $true } }
                                    elseif (Test-WorkerSharedSniEntry $Binding.params $neighbor) { $Shared.Value = $true }
                                } catch { } # absent means unknown; the write path still fails closed
                            }
                        }
                    }
                }
                return ,([byte[]]$b.CertificateHash)
            } finally { $manager.Dispose() }
        }
    }
    throw 'binding_unknown'
}
function Grant-WorkerRdpKeyFileRead([string] $Path, [scriptblock] $MayWrite, [string] $Sid = 'S-1-5-20') {
    try { $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop }
    catch {
        if (Test-WorkerNotThere $_) { throw 'binding_rdp_key_file' }
        throw
    }
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'binding_rdp_key_file' }
    try { $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop }
    catch {
        if (Test-WorkerNotThere $_) { throw 'binding_rdp_key_acl_read_not_found' }
        throw
    }
    $reader = [Security.Principal.SecurityIdentifier]::new($Sid)
    $read = [int][Security.AccessControl.FileSystemRights]::Read
    $alreadyReadable = $false
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.IdentityReference -ne $reader) { continue }
        if ($rule.AccessControlType -eq 'Deny' -and ($rule.FileSystemRights -band $read)) { throw 'binding_rdp_key_access_denied' }
        if ($rule.AccessControlType -eq 'Allow' -and ($rule.FileSystemRights -band $read) -eq $read) { $alreadyReadable = $true }
    }
    if ($alreadyReadable) { return }
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($reader, 'Read', 'Allow'))
    & $MayWrite
    try { Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop }
    catch {
        if (Test-WorkerNotThere $_) { throw 'binding_rdp_key_acl_write_not_found' }
        throw
    }
}
function Get-WorkerRdpKeyPath([ValidateSet('Microsoft\Crypto\Keys', 'Microsoft\Crypto\RSA\MachineKeys')][string] $Directory, [string] $Name) {
    # The name comes from the locally opened key handle, never the lease.
    if ($Name -cnotmatch '\A[a-fA-F0-9]{32}_[a-fA-F0-9-]{36}\z') { throw 'binding_rdp_key_file' }
    try { return [IO.Path]::Combine((Get-WorkerSystemFolder ProgramData), $Directory, $Name) }
    catch { throw 'binding_rdp_key_file' }
}
function Grant-WorkerRdpKeyRead($Certificate, [scriptblock] $MayWrite) {
    # Microsoft documents NETWORK SERVICE for the RDP listener. Refuse a
    # customized account rather than granting access to an assumed identity.
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='TermService'" -OperationTimeoutSec 8
    if ($null -eq $service -or $service.StartName -notin @('NT AUTHORITY\NetworkService','NT AUTHORITY\Network Service')) { throw 'binding_rdp_custom_account' }
    Grant-WorkerKeyRead $Certificate 'S-1-5-20' $MayWrite
}
function Grant-WorkerKeyRead($Certificate, [string] $Sid, [scriptblock] $MayWrite) { Grant-WorkerRdpKeyFileRead (Get-WorkerKeyFile $Certificate) $MayWrite $Sid }
function Get-WorkerKeyFolder([string] $Provider) {
    # .NET can open a key of a classic provider as a CNG key too. The provider decides where its file is, not the class.
    if ($Provider -ceq 'Microsoft Software Key Storage Provider') { return 'Microsoft\Crypto\Keys' }
    if ($Provider -in @('Microsoft Enhanced Cryptographic Provider v1.0','Microsoft Strong Cryptographic Provider','Microsoft Base Cryptographic Provider v1.0','Microsoft Enhanced RSA and AES Cryptographic Provider','Microsoft RSA SChannel Cryptographic Provider')) { return 'Microsoft\Crypto\RSA\MachineKeys' }
    throw 'binding_rdp_key_provider'
}
function Get-WorkerKeyFile($Certificate, [bool] $Machine = $true) {
    $key = $null
    try {
        $key = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
        if ($null -eq $key) { $key = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($Certificate) }
        if ($key -is [Security.Cryptography.RSACng] -or $key -is [Security.Cryptography.ECDsaCng]) {
            if ($key.Key.IsMachineKey -ne $Machine) { throw 'binding_rdp_key_provider' }
            $directory = Get-WorkerKeyFolder $key.Key.Provider.Provider
            $name = $key.Key.UniqueName
        } elseif ($key -is [Security.Cryptography.RSACryptoServiceProvider]) {
            $info = $key.CspKeyContainerInfo
            if ($info.MachineKeyStore -ne $Machine -or $info.HardwareDevice) { throw 'binding_rdp_key_provider' }
            $directory = Get-WorkerKeyFolder $info.ProviderName
            $name = $info.UniqueKeyContainerName
        } else { throw 'binding_rdp_key_provider' }
        return Get-WorkerRdpKeyPath $directory $name
    } finally { if ($null -ne $key) { $key.Dispose() } }
}
function Test-WorkerOtherIisBinding($Site, $Binding, $Params, $Target) {
    return ($Binding.Protocol -ceq 'https' -and !($Site.Name -ceq $Params.site -and $Binding.BindingInformation -ceq $Target.BindingInformation))
}
function Test-WorkerSharedIisEndpoint($Params, $Binding, [switch] $IncludeWildcardOverlap) {
    # The SNI bit, not the presence of a host header, identifies an IP:port
    # endpoint. -IncludeWildcardOverlap also counts one address and "all addresses" of a port, which
    # may share an entry. Get-WorkerIisNeighborEntry tells for IIS writes. Every other caller refuses.
    if (([int]$Binding.SslFlags -band 1) -ne 0 -or (!$IncludeWildcardOverlap -and ([int]$Binding.SslFlags -band 2) -ne 0)) { return $false }
    if ($Binding.BindingInformation -cnotmatch '\A(\[[^\]]+\]|[^:]+):([0-9]+):[^:]*\z') { throw 'binding_iis_endpoint_invalid' }
    $ip = $Matches[1].Trim('[', ']')
    $port = [int]$Matches[2]
    if ($port -ne [int]$Params.port) { return $false }
    $otherAddress = [Net.IPAddress]::Parse($(if ($ip -eq '*') { '0.0.0.0' } else { $ip }))
    $targetAddress = [Net.IPAddress]::Parse($(if ($Params.ip -eq '*') { '0.0.0.0' } else { $Params.ip }))
    return ($targetAddress.Equals($otherAddress) -or ($IncludeWildcardOverlap -and ($ip -in @('*','0.0.0.0','::') -or $Params.ip -in @('*','0.0.0.0','::'))))
}
function Get-WorkerIisNeighborEntry($Params, $Neighbor) {
    # What HTTP.sys holds for a binding that overlaps the target of a write without SNI, or '' if the
    # write would change its certificate too. Measured on Exchange Server SE, whose website has both
    # *:443 and 127.0.0.1:443: each has its own entry, and changing one left the other as it was. An
    # address without its own entry is served by the one for all addresses. The central store
    # has one entry for the whole port. Any other single address beside all addresses stays refused:
    # the live check of the one could be answered by the other.
    if (([int]$Neighbor.SslFlags -band 2) -ne 0) { return '' }
    $all = @('0.0.0.0','::')
    $address = @(foreach ($ip in $Params.ip, ($Neighbor.BindingInformation -creplace ':[0-9]+:[^:]*\z', '').Trim('[', ']')) {
        if ($ip -eq '*') { '0.0.0.0' } else { [Net.IPAddress]::Parse($ip).ToString() }
    })
    # A write for all addresses changes the [::] entry with 0.0.0.0.
    if (@($address | Where-Object { $_ -cin $all }).Count -ne 1 -or !@($address | Where-Object { [Net.IPAddress]::IsLoopback([Net.IPAddress]::Parse($_)) })) { return '' }
    $state = Get-WorkerHttpSysState (Read-WorkerHttpSysEntry $address[1] ([int]$Params.port))
    # Whether a target with an address has its own entry is up to Assert-WorkerHttpSysOwner.
    if ($address[0] -cin $all -and $state.Length -ne 40) { return '' }
    return $state
}
function Test-WorkerSharedSniEntry($Params, $Binding) {
    # HTTP.sys keeps one entry per host name and port, whatever the IP. Two SNI
    # bindings with the same host name and port therefore share one certificate.
    if (([int]$Binding.SslFlags -band 1) -eq 0) { return $false }
    if ($Binding.BindingInformation -cnotmatch '\A(?:\[[^\]]+\]|[^:]+):([0-9]+):([^:]*)\z') { throw 'binding_iis_endpoint_invalid' }
    return ([int]$Matches[1] -eq [int]$Params.port -and [string]::Equals($Matches[2], $Params.hostname, [StringComparison]::OrdinalIgnoreCase))
}
function Get-WorkerIisSnapshot($Manager, $Params) {
    $target = Find-WorkerIisBinding $Manager $Params
    $snapshot = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    foreach ($site in $Manager.Sites) {
        foreach ($b in $site.Bindings) {
            if (!(Test-WorkerOtherIisBinding $site $b $Params $target)) { continue }
            $entry = ''
            if (([int]$target.SslFlags -band 1) -eq 0 -and (Test-WorkerSharedIisEndpoint $Params $b -IncludeWildcardOverlap)) {
                $entry = Get-WorkerIisNeighborEntry $Params $b
                if ($entry -ceq '') { throw 'binding_shared_iis_endpoint' }
            }
            if (([int]$target.SslFlags -band 1) -ne 0 -and (Test-WorkerSharedSniEntry $Params $b)) { throw 'binding_shared_iis_endpoint' }
            $key = $site.Name + [char]0 + $b.BindingInformation
            if ($snapshot.ContainsKey($key)) { throw 'binding_place_missing_or_ambiguous' }
            $snapshot.Add($key, ([Convert]::ToBase64String([byte[]]@($b.CertificateHash | Where-Object { $null -ne $_ })) + '|' + $b.CertificateStoreName + '|' + [int]$b.SslFlags + '|' + $entry))
        }
    }
    return ,$snapshot
}
function Get-WorkerGatewayState {
    # Present is false only when the role's WMI namespace or class does not exist.
    # Any other failure is unknown, not "absent", and the caller refuses.
    try { $rows = @(Get-CimInstance -Namespace 'root/CIMV2/TerminalServices' -ClassName Win32_TSGatewayServerSettings -OperationTimeoutSec 8 -ErrorAction Stop) }
    catch {
        if ($_.Exception -is [Microsoft.Management.Infrastructure.CimException] -and $_.Exception.NativeErrorCode.ToString() -in @('InvalidNamespace','InvalidClass')) {
            return @{ Present = $false; Configured = $false; Hash = [byte[]]@(); Ports = @() }
        }
        throw 'binding_role_state_unknown'
    }
    if ($rows.Count -eq 0) { return @{ Present = $false; Configured = $false; Hash = [byte[]]@(); Ports = @() } }
    if ($rows.Count -ne 1) { throw 'binding_role_missing_or_ambiguous' }
    $hash = if ($null -eq $rows[0].CertHash) { [byte[]]@() } else { [byte[]]$rows[0].CertHash }
    # A missing or null IsConfigured is not "configured" and not a known "unconfigured" either.
    $property = $rows[0].PSObject.Properties['IsConfigured']
    $configured = $null -ne $property -and $null -ne $property.Value -and [bool]$property.Value
    return @{ Present = $true; Configured = $configured; Hash = $hash; Ports = @() }
}
function Test-WorkerHashIsCertificate($Hash, $Certificate) {
    return ($null -ne $Hash -and @($Hash).Count -eq 20 -and [BitConverter]::ToString([byte[]]$Hash).Replace('-', '') -ceq $Certificate.Thumbprint)
}
function Assert-WorkerLeafNotSelected($Certificate) {
    # Relinking the key of a certificate that RDP-Tcp or RD Gateway uses would swap
    # its key under a running role, and the new key grants those services nothing.
    # If their selection cannot be read, whether the certificate is in use is unknown.
    try {
        $rdp = Get-WorkerRdpHash (Get-WorkerTerminalSetting)
        $gateway = Get-WorkerGatewayState
    } catch { throw 'import_selection_unreadable' }
    if (Test-WorkerHashIsCertificate $rdp $Certificate) { throw 'import_leaf_selected' }
    if ($gateway.Present -and (Test-WorkerHashIsCertificate $gateway.Hash $Certificate)) { throw 'import_leaf_selected' }
}
function ConvertTo-WorkerHex($Bytes) {
    if ($null -eq $Bytes -or @($Bytes).Count -eq 0) { return '' }
    return [BitConverter]::ToString([byte[]]$Bytes).Replace('-', '').ToLowerInvariant()
}
function Read-WorkerHttpSysEntry([string] $Ip, [int] $Port) {
    # HttpQueryServiceConfiguration through the C# helper: no netsh, no string building.
    try { $entry = [Vernimp.Windows.HttpSys]::Query($Ip, $Port) } catch { throw 'binding_http_sys_unreadable' }
    return @{ Found = [bool]$entry.Found; Hash = [byte[]]$entry.Hash; AppId = [string]$entry.AppId; Store = [string]$entry.Store; Policy = $entry.Policy; Native = $entry }
}
function Read-WorkerHttpSysExtended([string] $Mode, [string] $Name, [int] $Port) {
    # A digest of the settings that HTTP.sys keeps outside the standard parameters. '' on a Windows
    # version without them. A certificate change does not pass them on, so they are compared.
    # ':unread=' and type numbers follow the digest when Windows does not return some of them.
    try { return [Vernimp.Windows.HttpSys]::ReadExtended($Mode, $Name, $Port) } catch { throw 'binding_http_sys_extended_unreadable' }
}
# The application ID IIS registers on its HTTP.sys SSL entries. HTTP.sys, not IIS, keeps the
# certificate hash, so an IIS write is safe only on an entry IIS itself owns. Documented, not
# verified on a host: Microsoft Learn, "Troubleshooting SSL related issues (Server Certificate)",
# scenario 4, shows this ID on the working 0.0.0.0:443 entry of an IIS site. The page does not
# say IIS always uses it. The lab confirms it on Server 2019, 2022 and 2025 before delivery.
$script:WorkerIisAppId = '4dc3e181-e14b-4a21-b022-59fc669b0914'
function Read-WorkerHttpSysSniEntry([string] $HostName, [int] $Port) {
    try { $entry = [Vernimp.Windows.HttpSys]::QuerySni($HostName, $Port) } catch { throw 'binding_http_sys_unreadable' }
    return @{ Found = [bool]$entry.Found; Hash = [byte[]]$entry.Hash; AppId = [string]$entry.AppId; Store = [string]$entry.Store; Policy = $entry.Policy; Native = $entry }
}
function Get-WorkerHttpSysEndpoints($Params) {
    # A wildcard binding can have an IPv4 and an IPv6 registration.
    if ($Params.ip -in @('*','0.0.0.0')) { return @('0.0.0.0', '::') }
    return @($Params.ip)
}
function Get-WorkerHttpSysRefusal($Params, $Readings, $Gateway) {
    # Pure decision over injected readings. '' means the write may go ahead.
    # RD Gateway shares IIS's HTTPS listener: on its ports every IIS write is refused, SNI or not
    # and whatever the IP, because HTTP.sys prefers an ip:port entry and then a hostname:port entry
    # over the gateway's wildcard entry.
    # A gateway that is installed but does not report itself configured may be configured later and
    # would then serve what IIS put on its port: 443 by default, and any port it already names.
    if ($Gateway.Present) {
        if ($Gateway.Configured) {
            if ([int]$Params.port -in @($Gateway.Ports)) { return 'binding_http_sys_rdgw' }
        } elseif ([int]$Params.port -in (@(443) + @($Gateway.Ports))) { return 'binding_http_sys_rdgw_unconfigured' }
    }
    foreach ($reading in $Readings) {
        if ($reading.Found) {
            # A present entry must be IIS's, or the write would change the certificate of whatever
            # else (SSTP, ADFS, WAP) owns it.
            if ($reading.AppId -cne $script:WorkerIisAppId) { return 'binding_http_sys_foreign_owner' }
        }
        # A first write creates only the IPv4 wildcard, which has the lowest precedence.
        # An exact ip:port entry (or [::] by itself) would take
        # precedence over wildcard and host-name entries that others use on this port.
        elseif ($Params.ip -notin @('*','0.0.0.0')) { return 'binding_http_sys_absent_specific_ip' }
    }
    return ''
}
function Get-WorkerHttpSysSniRefusal($Named, $Wildcards) {
    # Pure decision for an SNI write, after the gateway rule. $Named is the hostname:port entry the
    # write changes, $Wildcards the 0.0.0.0 and [::] entries of that port. HTTP.sys picks an exact
    # ip:port entry first, then hostname:port (the client sends that name), then the central store,
    # then [::], then 0.0.0.0. So the hostname:port entry cannot take clients from a specific ip:port
    # entry, but it does take them from a wildcard entry.
    if ($Named.Found -and $Named.AppId -cne $script:WorkerIisAppId) { return 'binding_http_sys_foreign_owner' }
    foreach ($reading in $Wildcards) {
        if ($reading.Found -and $reading.AppId -cne $script:WorkerIisAppId) { return 'binding_http_sys_sni_shadows' }
    }
    # The write would create the entry. As for a specific address, the first certificate is
    # assigned by hand.
    if (!$Named.Found) { return 'binding_http_sys_absent_sni' }
    return ''
}
function Assert-WorkerHttpSysOwner($Params, [bool] $Sni = $false) {
    # Refuses, or returns the target registrations and the readings it must leave alone.
    try { $gateway = Get-WorkerGatewayState } catch { throw 'binding_http_sys_unreadable' }
    if ($gateway.Present) {
        try { $ports = Get-WorkerGatewayPorts; $gateway.Ports = @($ports.Http, $ports.Rpc) } catch { throw 'binding_http_sys_unreadable' }
    }
    $refusal = Get-WorkerHttpSysRefusal $Params @() $gateway
    if ($refusal -cne '') { throw $refusal }
    # An SNI write changes a hostname:port entry, not an ip:port one.
    if ($Sni) {
        $named = Read-WorkerHttpSysSniEntry $Params.hostname ([int]$Params.port)
        $wildcards = @(foreach ($ip in @('0.0.0.0', '::')) { Read-WorkerHttpSysEntry $ip ([int]$Params.port) })
        $refusal = Get-WorkerHttpSysSniRefusal $named $wildcards
        # Say which entry: a DNS name and a port, both validated, never free text.
        if ($refusal -cne '') { throw ($refusal + ':' + $Params.hostname + ':' + $Params.port) }
        return @{
            Targets = @(@{ Sni = $true; Name = [string]$Params.hostname; Port = [int]$Params.port; Before = $named })
            Others = @(
                @{ Sni = $false; Name = '0.0.0.0'; Port = [int]$Params.port; Entry = '0.0.0.0:' + $Params.port; Before = $wildcards[0] }
                @{ Sni = $false; Name = '::'; Port = [int]$Params.port; Entry = '[::]:' + $Params.port; Before = $wildcards[1] }
            )
        }
    }
    $endpoints = @(Get-WorkerHttpSysEndpoints $Params)
    $readings = @(foreach ($ip in $endpoints) { Read-WorkerHttpSysEntry $ip ([int]$Params.port) })
    $refusal = Get-WorkerHttpSysRefusal $Params $readings $gateway
    if ($refusal -cne '') { throw $refusal }
    $targets = @(@{ Sni = $false; Name = $endpoints[0]; Port = [int]$Params.port; Before = $readings[0] })
    $others = @()
    if ($endpoints.Count -eq 2) {
        $ipv6 = @{ Sni = $false; Name = '::'; Port = [int]$Params.port; Entry = '[::]:' + $Params.port; Before = $readings[1] }
        if ($readings[1].Found) { $targets += $ipv6 } else { $others += $ipv6 }
    }
    return @{ Targets = $targets; Others = $others }
}
function Get-WorkerHttpSysState($Reading) {
    # 'none', the 40-digit hash, or 'unreadable' for a present entry with no SHA-1 hash.
    if (!$Reading['Found']) { return 'none' }
    $hex = ConvertTo-WorkerHex $Reading['Hash']
    if ($hex.Length -eq 40) { return $hex }
    return 'unreadable'
}
function Read-WorkerHttpSysAgain($Watched) {
    if ($Watched.Sni) { return Read-WorkerHttpSysSniEntry $Watched.Name $Watched.Port }
    return Read-WorkerHttpSysEntry $Watched.Name $Watched.Port
}
function Test-WorkerHttpSysUnread($Entries) {
    # Whether an entry has settings that Windows does not return. Equal answers then do not show that
    # a change kept them.
    foreach ($entry in $Entries) { if ([string]$entry.Extended -clike '*:unread=*') { return $true } }
    return $false
}
function Read-WorkerHttpSysWatchedExtended($Watched) {
    return Read-WorkerHttpSysExtended $(if ($Watched.Sni) { 'sni' } else { 'ip' }) $Watched.Name $Watched.Port
}
function Test-WorkerHttpSysSameEntry($Before, $After) {
    # Include the standard SSL options in the comparison.
    return ([bool]$Before['Found'] -eq [bool]$After['Found'] -and (ConvertTo-WorkerHex $Before['Hash']) -ceq (ConvertTo-WorkerHex $After['Hash']) -and
        [string]$Before['AppId'] -ceq [string]$After['AppId'] -and [string]$Before['Store'] -ieq [string]$After['Store'] -and
        [string]$Before['Policy'] -ceq [string]$After['Policy'] -and [string]$Before['Extended'] -ceq [string]$After['Extended'])
}
function Set-WorkerIisHttpSysEntry($Target, [byte[]] $Hash) {
    if ($Hash.Length -eq 0) { [Vernimp.Windows.HttpSys]::RemoveCreatedIisWildcard($Target.Port, $Target.Before.Native) }
    else { [Vernimp.Windows.HttpSys]::SetIisCertificate($Target.Name, $Target.Sni, $Target.Port, $Target.Before.Native, $Hash) }
}
function Assert-WorkerHttpSysUnchanged($Watch, [byte[]] $Hash, $Evidence) {
    # Record observable changes, and require the expected selection on every target.
    $changed = @(); $unread = @(); $others = @()
    foreach ($watched in $Watch.Others) {
        $now = $null
        try {
            $read = Read-WorkerHttpSysAgain $watched
            if ($read.Found -and $watched.Before.Found -and $watched.Before.ContainsKey('Extended')) { $read.Extended = Read-WorkerHttpSysWatchedExtended $watched }
            $now = $read
        } catch { }
        if ($null -eq $now) { $unread += $watched.Entry; $state = 'unreadable' }
        elseif (!(Test-WorkerHttpSysSameEntry $watched.Before $now)) { $changed += $watched.Entry; $state = Get-WorkerHttpSysState $now }
        else { continue }
        $others += @{ entry = $watched.Entry; before = Get-WorkerHttpSysState $watched.Before; after = $state }
    }
    if ($others.Count -gt 0) { $Evidence.http_sys_others = $others }
    $wantedHash = ConvertTo-WorkerHex $Hash
    $applied = $true
    $extended = $true
    foreach ($target in $Watch.Targets) {
        $after = try { Read-WorkerHttpSysAgain $target } catch { $null }
        $target.After = $after
        if ($null -eq $after) { $applied = $false; continue }
        if ($wantedHash -ceq '') {
            if ($after.Found) { $applied = $false }
        } elseif (!$after.Found -or $after.AppId -cne $script:WorkerIisAppId -or ($after['Store'] -and $after.Store -ine 'My') -or
            (ConvertTo-WorkerHex $after.Hash) -cne $wantedHash -or
            ($target.Before.Found -and $after['Policy'] -cne $target.Before['Policy'])) {
            $applied = $false
        } elseif ($target.Before.Found) {
            $kept = try { Read-WorkerHttpSysWatchedExtended $target } catch { $null }
            if ($null -eq $kept -or !$target.Before.ContainsKey('Extended') -or $kept -cne $target.Before.Extended) { $extended = $false }
        }
    }
    if ($null -ne $Watch.Targets[0].After) { $Evidence.http_sys.after = Get-WorkerHttpSysState $Watch.Targets[0].After }
    if ($changed.Count -gt 0) { 'binding_http_sys_other_changed:' + ($changed -join '+') }
    elseif ($unread.Count -gt 0) { 'binding_http_sys_other_unverified:' + ($unread -join '+') }
    if (!$extended) { 'binding_http_sys_extended_changed' }
    if (!$applied -and !$Evidence.ContainsKey('commit_failed')) { 'binding_iis_not_applied' }
}
function Get-WorkerGatewayPorts($Row = $null) {
    # The HTTPS listener ports RD Gateway has configured, from GetIPAndPort for the HTTP and the
    # RPC-over-HTTP transports (transport types 1 and 0; documented for Server 2012 and later).
    # A failed or empty answer is unknown, never a default.
    if ($null -eq $Row) { $Row = Get-WorkerTerminalSetting -Gateway }
    $ports = @{}
    foreach ($pair in @(@('Http', 1), @('Rpc', 0))) {
        $answer = Invoke-CimMethod -InputObject $Row -MethodName GetIPAndPort -Arguments @{ TransportType = [uint16]$pair[1] } -OperationTimeoutSec 8
        $port = 0
        try { if ($answer.ReturnValue -eq 0) { $port = [int]$answer.Port } } catch { } # a field is missing or no number
        if ($port -lt 1 -or $port -gt 65535) { throw 'binding_role_state_unknown' }
        $ports[$pair[0]] = $port
    }
    return $ports
}
function Get-WorkerGatewayHttpSys([int] $Port) { return Get-WorkerHttpSysState (Read-WorkerHttpSysEntry '0.0.0.0' $Port) }
function Get-WorkerFailureRecord([Exception] $Exception) {
    # The type and number of a platform failure, for the journal. Never its message, which could
    # carry anything.
    $base = $Exception.GetBaseException()
    $type = $base.GetType().FullName
    if ($type -cnotmatch '\A[A-Za-z_][A-Za-z0-9_.+`]{0,199}\z') { $type = 'unknown' }
    $hresult = $base.HResult
    if ($base -is [ComponentModel.Win32Exception]) {
        # HRESULT_FROM_WIN32 preserves the Windows API error in the existing journal format.
        $code = $base.NativeErrorCode
        $hresult = if ($code -gt 0) { 0x80070000 -bor ($code -band 0xffff) } else { $code }
    }
    return @{ type = $type; hresult = ('0x{0:x8}' -f $hresult) }
}
function Assert-WorkerIisSelection($Binding, $Certificates, [string] $Fingerprint) {
    # An idempotent bind still needs independent HTTP.sys evidence, including absence
    # on an already cleared binding. The same ownership and sharing rules apply.
    $manager = Open-WorkerIis
    try {
        $b = Find-WorkerIisBinding $manager $Binding.params
        if ($null -ne $b.CertificateHash -and $b.CertificateHash.Length -gt 0 -and $b.CertificateStoreName -ine 'My') { throw 'binding_other_store' }
        $null = Get-WorkerIisSnapshot $manager $Binding.params
        Assert-WorkerPriorHash $Certificates $b.CertificateHash $Fingerprint
        $sni = ([int]$b.SslFlags -band 1) -ne 0
    } finally { $manager.Dispose() }
    $watch = Assert-WorkerHttpSysOwner $Binding.params $sni
    foreach ($target in $watch.Targets) {
        if ($target.Before.Found) {
            if ($target.Before['Store'] -and $target.Before.Store -ine 'My') { throw 'binding_other_store' }
            if ($Fingerprint -ceq '') { throw 'binding_iis_not_applied' }
        }
        Assert-WorkerPriorHash $Certificates $target.Before.Hash $Fingerprint
    }
}
function Set-WorkerBindingHash($Binding, $Certificate, [scriptblock] $MayWrite, $Certificates, [string] $Previous, [bool] $GrantKeyRead = $false, [scriptblock] $Written = $null, [scriptblock] $Hold = $null, [string] $CreatedIisPolicy = '', [scriptblock] $Prepare = $null, $Intent = $null, [bool] $RoleRollback = $false, [scriptblock] $RecordRestore = $null, [scriptblock] $TimeLeft = { 60 }) {
    # $Written runs as soon as the platform write call has returned and before any
    # read-back, so the effect is journalled even if the read-back then fails.
    # $Hold, for iis: 'arm' before the write, so that nothing between the write and the end of its
    # checks can leave the address and port unmarked; 'release' once every check passed;
    # 'failed' with the reason when a check did not pass or the write threw.
    if ($null -eq $Certificate -and ($Binding.kind -cne 'iis' -or $CreatedIisPolicy -ceq '')) { throw 'binding_clear_requires_operator' }
    $hash = [byte[]]@()
    if ($null -ne $Certificate) { $hash = $Certificate.GetCertHash() }
    switch ($Binding.kind) {
        'ldaps' { Set-WorkerLdapsCertificate $Binding.params.dc_fqdn $Certificate $Certificates $Previous $Prepare $MayWrite $Intent $RoleRollback $RecordRestore; return }
        'winrm_https' { Set-WorkerWinRMCertificate $Binding.params.address $Certificate $Certificates $Previous $Prepare; return }
        'sstp' { Set-WorkerSstpCertificate $Binding.params $Certificate $Certificates $Previous $Prepare $MayWrite; return }
        'rds_role' { Set-WorkerRdsCertificate $Binding.params.role $Certificate $Certificates $Previous $Prepare; return }
        'http_sys_app' { Set-WorkerHttpSysAppCertificate $Binding.params $Certificate $Certificates $Previous $Prepare $RecordRestore $TimeLeft; return }
        'rdgw' {
            $row = Get-WorkerTerminalSetting -Gateway
            if (!$row.IsConfigured) { throw 'binding_rdgw_not_configured' }
            Assert-WorkerPriorHash $Certificates $row.CertHash $Previous
            try { $port = (Get-WorkerGatewayPorts $row).Http } catch { throw 'binding_http_sys_unreadable' }
            $httpBefore = Get-WorkerGatewayHttpSys $port
            & $MayWrite
            # SetCertificate sets the certificate of the gateway's HTTPS listener, on its configured port.
            # Do not call Configure (general IIS/RPC setup) or restart anything.
            $result = Invoke-CimMethod -InputObject $row -MethodName SetCertificate -Arguments @{ CertHash = $hash } -OperationTimeoutSec 8
            if ($result.ReturnValue -ne 0) { throw 'binding_rdgw_set' }
            # Journal the effect before the native read below: a read that kills the process must
            # not lose it, or rollback would be refused. The second row carries the real reading.
            if ($null -ne $Written) { & $Written @{ http_sys = @{ before = $httpBefore; after = 'unreadable' } } }
            $httpAfter = try { Get-WorkerGatewayHttpSys $port } catch { 'unreadable' }
            if ($null -ne $Written -and $httpAfter -cne 'unreadable') { & $Written @{ http_sys = @{ before = $httpBefore; after = $httpAfter } } }
            return
        }
        'rdp_listener' {
            $row = Get-WorkerTerminalSetting
            Assert-WorkerPriorHash $Certificates (Get-WorkerRdpHash $row) $Previous
            if ($GrantKeyRead) { Grant-WorkerRdpKeyRead $Certificate $MayWrite }
            $row = Get-WorkerTerminalSetting
            Assert-WorkerPriorHash $Certificates (Get-WorkerRdpHash $row) $Previous
            & $MayWrite
            try {
                Set-CimInstance -InputObject $row -Property @{ SSLCertificateSHA1Hash = $Certificate.Thumbprint } -OperationTimeoutSec 8 -ErrorAction Stop
            } catch {
                if (Test-WorkerRdpCimNotFound $_.Exception) { throw 'binding_rdp_listener_not_found' }
                throw
            }
            if ($null -ne $Written) { & $Written @{} }
            return
        }
        'iis' {
            $manager = Open-WorkerIis
            try {
                $b = Find-WorkerIisBinding $manager $Binding.params
                if ($null -ne $b.CertificateHash -and $b.CertificateHash.Length -gt 0 -and $b.CertificateStoreName -ine 'My') { throw 'binding_other_store' }
                Assert-WorkerPriorHash $Certificates $b.CertificateHash $Previous
                $before = Get-WorkerIisSnapshot $manager $Binding.params
                $flags = [int]$b.SslFlags
            } finally { $manager.Dispose() }
            $watch = Assert-WorkerHttpSysOwner $Binding.params (($flags -band 1) -ne 0)
            $primary = $watch.Targets[0]
            foreach ($target in $watch.Targets) {
                if ($target.Before.Found -and $target.Before['Store'] -and $target.Before.Store -ine 'My') { throw 'binding_other_store' }
                Assert-WorkerPriorHash $Certificates $target.Before.Hash $Previous
            }
            # Only the agent's verified first IPv4 wildcard creation can be cleared.
            if ($hash.Length -eq 0 -and ($watch.Targets.Count -ne 1 -or $primary.Sni -or $primary.Name -cne '0.0.0.0' -or
                !$primary.Before.Found -or $CreatedIisPolicy -cne $primary.Before['Policy'])) { throw 'binding_clear_requires_operator' }
            $creating = !$primary.Before.Found
            if ($creating) {
                $refusal = Get-WorkerIisCreationRefusal $flags
                if ($refusal -cne '') { throw $refusal }
            }
            if ($hash.Length -ne 0) {
                foreach ($watched in @($watch.Targets) + @($watch.Others)) {
                    if (!$watched.Before.Found) { continue }
                    $watched.Before.Extended = Read-WorkerHttpSysWatchedExtended $watched
                    if ($null -ne $watched.Before['Native']) { $watched.Before.Native.Extended = $watched.Before.Extended }
                }
            }
            $evidence = @{ http_sys = @{ before = Get-WorkerHttpSysState $primary.Before; after = 'unreadable' } }
            if (Test-WorkerHttpSysUnread @(foreach ($watched in @($watch.Targets) + @($watch.Others)) {
                if ($watched.Before.Found -and $watched.Before.ContainsKey('Extended')) { [pscustomobject]@{ Extended = $watched.Before.Extended } }
            })) { $evidence.http_sys_unread = $true }
            $problems = @()
            $wroteTarget = $false
            & $MayWrite
            if ($null -ne $Hold) { & $Hold 'arm' }
            foreach ($target in $watch.Targets) {
                $attempted = $false
                try {
                    & $MayWrite
                    $attempted = $true
                    Set-WorkerIisHttpSysEntry $target $hash
                } catch {
                    $failure = $_.Exception.GetBaseException()
                    if (!$wroteTarget -and (!$attempted -or $failure -is [Vernimp.Windows.HttpSysWriteRefusedException])) {
                        if ($null -ne $Hold) { & $Hold 'release' }
                        if (!$attempted) { throw }
                        throw $failure.Reason
                    }
                    $evidence.commit_failed = Get-WorkerFailureRecord $_.Exception
                    $problems += 'binding_iis_commit_failed'
                    if (!$wroteTarget -and $null -ne $Written) { & $Written @{ commit_failed = $evidence.commit_failed } }
                    break
                }
                if (!$wroteTarget -and $null -ne $Written) {
                    & $Written @{ http_sys = @{ before = $evidence.http_sys.before; after = 'unreadable' } }
                }
                $wroteTarget = $true
            }
            $problems += @(Assert-WorkerHttpSysUnchanged $watch $hash $evidence)
            # The configuration is compared whatever HTTP.sys showed, and both are told.
            $configuration = 'unverified'
            try {
                $changed = $false
                $wantedHash = ConvertTo-WorkerHex $hash
                $manager = Open-WorkerIis
                try {
                    $after = Get-WorkerIisSnapshot $manager $Binding.params
                    $readBack = Find-WorkerIisBinding $manager $Binding.params
                    if (!$evidence.ContainsKey('commit_failed') -and ([int]$readBack.SslFlags -ne $flags -or
                        (ConvertTo-WorkerHex $readBack.CertificateHash) -cne $wantedHash -or
                        ($wantedHash -cne '' -and $readBack.CertificateStoreName -ine 'My'))) {
                        if ($problems -cnotcontains 'binding_iis_not_applied') { $problems += 'binding_iis_not_applied' }
                    }
                    $changed = $before.Count -ne $after.Count
                    foreach ($key in $before.Keys) {
                        if (!$after.ContainsKey($key) -or $before[$key] -cne $after[$key]) { $changed = $true }
                    }
                } finally { $manager.Dispose() }
                if ($changed) { $problems += 'binding_iis_other_changed'; $configuration = 'changed' }
                else { $configuration = 'same' }
            } catch { $problems += 'binding_iis_other_unverified' }
            if ($evidence.ContainsKey('commit_failed')) { $evidence.commit_failed.iis = $configuration }
            # Grant delete authority only after a successful Add and both read-backs.
            if ($creating -and $problems.Count -eq 0) { $evidence.iis_created = $primary.After.Policy }
            if ($null -ne $Written) { & $Written $evidence }
            if ($problems.Count -gt 0) {
                # What changed comes before what could not be read.
                $rank = @('binding_iis_commit_failed','binding_http_sys_other_changed','binding_iis_other_changed','binding_http_sys_extended_changed','binding_http_sys_other_unverified','binding_iis_other_unverified','binding_iis_not_applied')
                $problems = @($problems | Sort-Object { [Array]::IndexOf($rank, ($_ -split ':')[0]) })
                if ($null -ne $Hold) { & $Hold 'failed' (($problems[0] -split ':')[0]) }
                throw ($problems -join ';')
            }
            if ($null -ne $Hold) { & $Hold 'release' }
            return
        }
    }
    throw 'binding_unknown'
}

# Trusted root certificates (operations trust_root and read_root). VERNIMP removes only an entry that it can
# prove it added: roots.json in the protected directory holds a receipt with a mark, and the entry carries the
# same mark as its friendly name. Any other entry is somebody else's, also one without a mark or with another.
# The receipt is written before the change. States: adding, added, removing.
function Read-WorkerRootReceipts([string] $Directory) {
    $path = Join-Path $Directory 'roots.json'
    $receipts = @{}
    if (![IO.File]::Exists($path)) { return $receipts }
    try {
        $state = ConvertFrom-WorkerJson ([IO.File]::ReadAllBytes($path))
        Assert-WorkerShape $state @('roots')
        foreach ($entry in $state.roots) {
            Assert-WorkerShape $entry @('fingerprint','mark','state')
            Assert-WorkerFingerprint $entry.fingerprint
            Assert-WorkerPattern $entry.mark '\AAdded by VERNIMP [0-9a-f]{16}\z'
            Assert-WorkerPattern $entry.state '\A(?:adding|added|removing)\z'
            $receipts[$entry.fingerprint] = @{ fingerprint = $entry.fingerprint; mark = $entry.mark; state = $entry.state }
        }
    } catch { throw 'trust_root_write_failed' }
    return $receipts
}
function Set-WorkerRootReceipt([string] $Directory, [string] $Fingerprint, [string] $Mark, [string] $State) {
    # An empty state drops the receipt.
    $receipts = Read-WorkerRootReceipts $Directory
    if ($State) { $receipts[$Fingerprint] = @{ fingerprint = $Fingerprint; mark = $Mark; state = $State } } else { $receipts.Remove($Fingerprint) }
    try { Write-WorkerText (Join-Path $Directory 'roots.json') (ConvertTo-Json -Compress -Depth 4 -InputObject @{ roots = @($receipts.Values) }) }
    catch { throw 'trust_root_write_failed' }
}
function Get-WorkerRootLabel([string] $Fingerprint, [bool] $Machine, [string] $Store) {
    # The friendly name of the entry of this computer, nothing if there is no entry.
    $own = [Vernimp.Windows.RegistryStore]::Open($Store, $Machine, $false)
    try {
        $entry = Find-WorkerInStore $own $Fingerprint
        if ($null -eq $entry) { return }
        try { return [string]$entry.FriendlyName } finally { $entry.Dispose() }
    } finally { $own.Dispose() }
}
function Test-WorkerStoreHas([string] $Fingerprint, [bool] $Machine, [string] $Store) {
    $all = Open-WorkerStore $Store $false $Machine
    try {
        $entry = Find-WorkerInStore $all $Fingerprint
        if ($null -eq $entry) { return $false }
        $entry.Dispose()
        return $true
    } finally { $all.Dispose() }
}
function Read-WorkerRootTrust([string] $Fingerprint, [string] $Directory, [bool] $Machine = $true, [string] $Store = 'Root', [string] $Distrusted = 'Disallowed') {
    $receipt = (Read-WorkerRootReceipts $Directory)[$Fingerprint]
    if ($null -ne $receipt -and $receipt.state -cne 'added') { throw 'trust_root_unfinished' }
    return @{
        trusted = (Test-WorkerStoreHas $Fingerprint $Machine $Store) -and !(Test-WorkerStoreHas $Fingerprint $Machine $Distrusted)
        added = $null -ne $receipt -and (Get-WorkerRootLabel $Fingerprint $Machine $Store) -ceq $receipt.mark
    }
}
function Open-WorkerRootCertificate($Root, [datetime] $Utc) {
    # The server checked and approved this root. The agent does not take its word for it.
    $certificate = $null; $chain = $null; $good = $false
    try {
        $raw = [Convert]::FromBase64String($Root.certificate)
        if ((Get-WorkerSha256 $raw) -cne $Root.fingerprint -or
            [Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($raw) -ne 'Cert') { throw 'trust_root_invalid' }
        $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($raw)
        $basic = $certificate.Extensions['2.5.29.19']
        $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
        $chain.ChainPolicy.RevocationMode = 'NoCheck'
        [void]$chain.Build($certificate)
        $good = (Get-WorkerSha256 $certificate.RawData) -ceq $Root.fingerprint -and
            [Convert]::ToBase64String($certificate.SubjectName.RawData) -ceq [Convert]::ToBase64String($certificate.IssuerName.RawData) -and
            $null -ne $basic -and ([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($basic, $basic.Critical)).CertificateAuthority -and
            $Utc -ge $certificate.NotBefore.ToUniversalTime() -and $Utc -lt $certificate.NotAfter.ToUniversalTime() -and
            # Windows checks the signature here. Whether it trusts the root already does not matter yet.
            $chain.ChainElements.Count -eq 1 -and 'NotSignatureValid' -cnotin @($chain.ChainStatus | ForEach-Object { [string]$_.Status })
    } catch { $good = $false }
    finally {
        if ($null -ne $chain) { $chain.Dispose() }
        if (!$good -and $null -ne $certificate) { $certificate.Dispose() }
    }
    if (!$good) { throw 'trust_root_invalid' }
    return $certificate
}
function Remove-WorkerRootEntry([string] $Fingerprint, [string] $Mark, [bool] $Machine, [string] $Store) {
    $own = [Vernimp.Windows.RegistryStore]::Open($Store, $Machine, $true)
    try {
        $entry = Find-WorkerInStore $own $Fingerprint
        if ($null -eq $entry) { return }
        try { if ($entry.FriendlyName -ceq $Mark) { $own.Remove($entry) } } finally { $entry.Dispose() }
    } finally { $own.Dispose() }
}
function Test-WorkerRootsUnfinished($Context) {
    # Whether a change was interrupted that the agent may finish now.
    if ($Context.ReadOnly -or (Test-WorkerRoleBlock $Context.Directory)) { return $false }
    try { return @((Read-WorkerRootReceipts $Context.Directory).Values | Where-Object { $_.state -cne 'added' }).Count -gt 0 } catch { return $false }
}
function Complete-WorkerRootTrust([string] $Directory, [scriptblock] $MayWrite, [bool] $Machine = $true, [string] $Store = 'Root') {
    # Ends every change whose receipt says adding or removing: the entry of VERNIMP goes, and only once
    # that was read back the receipt goes too. An entry of somebody else stays.
    foreach ($receipt in @((Read-WorkerRootReceipts $Directory).Values)) {
        if ($receipt.state -ceq 'added') { continue }
        & $MayWrite
        try {
            Remove-WorkerRootEntry $receipt.fingerprint $receipt.mark $Machine $Store
            if ((Get-WorkerRootLabel $receipt.fingerprint $Machine $Store) -ceq $receipt.mark) { throw 'still there' }
            Set-WorkerRootReceipt $Directory $receipt.fingerprint '' ''
        } catch { throw 'trust_root_unfinished' }
    }
}
function Invoke-WorkerRootTrust($Root, [datetime] $Utc, [string] $Directory, [scriptblock] $MayWrite, [bool] $Machine = $true, [string] $Store = 'Root', [string] $Distrusted = 'Disallowed') {
    $fingerprint = $Root.fingerprint
    if ($Root.action -ceq 'remove') {
        Complete-WorkerRootTrust $Directory $MayWrite $Machine $Store
        $receipt = (Read-WorkerRootReceipts $Directory)[$fingerprint]
        if ($null -ne $receipt) {
            & $MayWrite
            Set-WorkerRootReceipt $Directory $fingerprint $receipt.mark 'removing'
            Complete-WorkerRootTrust $Directory $MayWrite $Machine $Store
        }
        return (Read-WorkerRootTrust $fingerprint $Directory $Machine $Store $Distrusted)
    }
    $certificate = Open-WorkerRootCertificate $Root $Utc
    try {
        if (Test-WorkerStoreHas $fingerprint $Machine $Distrusted) { throw 'trust_root_distrusted' }
        Complete-WorkerRootTrust $Directory $MayWrite $Machine $Store
        $seen = Read-WorkerRootTrust $fingerprint $Directory $Machine $Store $Distrusted
        if ($seen.trusted) { return $seen }
        # The entry of somebody else is there, and Windows does not use it. Another one would not help.
        if (!$seen.added -and $null -ne (Get-WorkerRootLabel $fingerprint $Machine $Store)) { throw 'trust_root_not_used' }
        & $MayWrite
        $mark = 'Added by VERNIMP ' + [Guid]::NewGuid().ToString('N').Substring(0, 16)
        if ($seen.added) {
            Set-WorkerRootReceipt $Directory $fingerprint (Read-WorkerRootReceipts $Directory)[$fingerprint].mark 'removing'
            Complete-WorkerRootTrust $Directory $MayWrite $Machine $Store
        }
        Set-WorkerRootReceipt $Directory $fingerprint $mark 'adding'
        $added = $false
        try {
            # The mark is written with the entry. The call adds nothing if an entry is there by now.
            $certificate.FriendlyName = $mark
            $added = [Vernimp.Windows.RegistryStore]::AddNew($Store, $Machine, $certificate)
        } catch { } # read back below
        if ((Get-WorkerRootLabel $fingerprint $Machine $Store) -ceq $mark -and
            (Test-WorkerStoreHas $fingerprint $Machine $Store) -and !(Test-WorkerStoreHas $fingerprint $Machine $Distrusted)) {
            try { Set-WorkerRootReceipt $Directory $fingerprint $mark 'added' } catch { throw 'trust_root_unfinished' }
            return (Read-WorkerRootTrust $fingerprint $Directory $Machine $Store $Distrusted)
        }
        # Leave nothing behind. The lease may be over by now, but this only takes back what was just written.
        Complete-WorkerRootTrust $Directory { } $Machine $Store
        $seen = Read-WorkerRootTrust $fingerprint $Directory $Machine $Store $Distrusted
        if ($seen.trusted) { return $seen } # somebody else was first
        # Windows kept the entry but does not use it, for example under a policy.
        throw $(if ($added) { 'trust_root_not_used' } else { 'trust_root_write_failed' })
    } finally { $certificate.Dispose() }
}
