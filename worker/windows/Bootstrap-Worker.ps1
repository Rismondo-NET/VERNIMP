#Requires -Version 5.1
param([switch] $CheckAncestorsOnly, [switch] $DefineOnly)

function Get-WorkerFolderRegistryValue([Microsoft.Win32.RegistryKey] $Hive, [string] $SubKey, [string] $Name) {
    $entry = $Hive.OpenSubKey($SubKey)
    if ($null -eq $entry) { return }
    try { return $entry.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }
    finally { $entry.Dispose() }
}
function ConvertTo-WorkerFolderPath([string] $Value, [string] $ProfileRoot = '') {
    $windows = [IO.Path]::GetDirectoryName([Environment]::SystemDirectory)
    $tokens = @{
        '%SystemDrive%' = [IO.Path]::GetPathRoot($windows).TrimEnd([char]92)
        '%SystemRoot%' = $windows
        '%windir%' = $windows
    }
    if ($ProfileRoot) { $tokens['%UserProfile%'] = $ProfileRoot }
    $path = [regex]::Replace($Value, '%[^%\\/]+%', [Text.RegularExpressions.MatchEvaluator]{
        param($match)
        if ($tokens.ContainsKey($match.Value)) { return $tokens[$match.Value] }
        return $match.Value
    })
    # IsPathRooted also accepts paths relative to a drive or to the current drive's root.
    if ($path -match '%' -or $path -cnotmatch '\A(?:[A-Za-z]:[\\/]|\\\\(?![?.]\\)[^\\/:?]+\\[^\\/:?]+(?:\\|$))') {
        throw 'worker_system_path_unavailable'
    }
    return [IO.Path]::GetFullPath($path)
}
function Get-WorkerSystemFolder([ValidateSet('ProgramData','ProgramFiles','Documents')][string] $Folder) {
    # Bootstrap uses these definitions from its own file before trusting any
    # sibling file. A freshly started bridge has no user or drive variables.
    $profileList = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    $machine = $null
    try {
        $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
        switch ($Folder) {
            'ProgramData' { $value = Get-WorkerFolderRegistryValue $machine $profileList 'ProgramData' }
            'ProgramFiles' { $value = Get-WorkerFolderRegistryValue $machine 'SOFTWARE\Microsoft\Windows\CurrentVersion' 'ProgramFilesDir' }
            'Documents' {
                $value = Get-WorkerFolderRegistryValue ([Microsoft.Win32.Registry]::CurrentUser) 'Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' 'Personal'
                $profileRoot = ''
                if ($null -eq $value -or $value -match '%UserProfile%') {
                    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
                    try { $sid = $identity.User.Value } finally { $identity.Dispose() }
                    $profileRoot = ConvertTo-WorkerFolderPath (Get-WorkerFolderRegistryValue $machine ($profileList + '\' + $sid) 'ProfileImagePath')
                    if ($null -eq $value) { $value = [IO.Path]::Combine($profileRoot, 'Documents') }
                }
                # The user may redirect Documents or have no such directory yet.
                return (ConvertTo-WorkerFolderPath $value $profileRoot)
            }
        }
        $path = ConvertTo-WorkerFolderPath $value
        if ($path -cnotmatch '\A[A-Za-z]:[\\/]') { throw 'worker_system_path_unavailable' }
        $attributes = [IO.File]::GetAttributes($path)
        if (!($attributes -band [IO.FileAttributes]::Directory) -or ($attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'worker_system_path_unavailable'
        }
        return $path
    } catch { throw 'worker_system_path_unavailable' }
    finally { if ($null -ne $machine) { $machine.Dispose() } }
}
function Get-WorkerDirectory { return [IO.Path]::Combine((Get-WorkerSystemFolder ProgramData), 'VERNIMP-Worker') }

function Get-WorkerRecoveryFiles {
    # Recovery runs before any sibling script can be trusted, including
    # State.ps1. Keep retired payload names here for interrupted downgrades.
    @('Bootstrap-Worker.ps1','Windows.ps1','RolesDirectory.ps1','RolesRemote.ps1','Clock.ps1','Wire.ps1',
        'State.ps1','Agent.ps1','TlsValidation.cs','Secrets.cs','HttpSys.cs','WindowsTargets.cs',
        'Start-Worker.ps1','Status-Worker.ps1','Clear-WorkerHold.ps1','Uninstall-Worker.ps1','Dns.ps1','Adcs.ps1','Services.ps1','ServiceTargets.ps1')
}

function Restore-WorkerCode([string] $Directory) {
    # Puts back the code set that an upgrade had not finished replacing. The marker lists what was
    # being changed, and <file>.old holds a file already replaced. Without the marker the set is
    # whole. This lives here because it has to run before any other release file is loaded.
    $marker = [IO.Path]::Combine($Directory, 'upgrade.pending')
    if (![IO.File]::Exists($marker)) { return $false }
    $owned = @(Get-WorkerRecoveryFiles)
    if (([IO.FileInfo]::new($marker)).Length -gt 4096) { throw 'worker_upgrade_marker' }
    $lines = @([IO.File]::ReadAllLines($marker))
    if (!$lines.Count -or $lines.Count -gt $owned.Count) { throw 'worker_upgrade_marker' }
    $seen = @{}
    foreach ($line in $lines) {
        if ($line -cnotmatch '\A(?:replace|add) ([A-Za-z0-9][A-Za-z0-9-]*\.(?:ps1|cs))\z') { throw 'worker_upgrade_marker' }
        $name = $Matches[1]
        if ($name -cnotin $owned -or $seen.ContainsKey($name)) { throw 'worker_upgrade_marker' }
        $seen[$name] = $true
    }
    [Array]::Reverse($lines)
    foreach ($line in $lines) {
        $action, $name = $line.Split(' ')
        $path = [IO.Path]::Combine($Directory, $name)
        if ($action -ceq 'add') { [IO.File]::Delete($path) }
        elseif ([IO.File]::Exists($path + '.old')) { [IO.File]::Delete($path); [IO.File]::Move($path + '.old', $path) }
        [IO.File]::Delete($path + '.new')
    }
    [IO.File]::Delete($marker)
    return $true
}
function Resume-WorkerCode([string] $Directory) {
    # Whether the code in the directory may be loaded. Never a half-replaced set: an unfinished
    # upgrade is undone first, unless an installer still holds instance.lock and is at work.
    if (![IO.File]::Exists([IO.Path]::Combine($Directory, 'upgrade.pending'))) { return $true }
    try {
        $held = [IO.File]::Open([IO.Path]::Combine($Directory, 'instance.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
        try { $null = Restore-WorkerCode $Directory } finally { $held.Dispose() }
    } catch { return $false }
    Write-Host 'An unfinished upgrade was undone; the previous code runs.'
    return $true
}
function Assert-WorkerAncestors([string] $Expected) {
    $trusted = @('S-1-5-18','S-1-5-32-544')
    $owners = $trusted + 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' # TrustedInstaller
    # Delete or rename an ancestor, delete a child regardless of its DACL,
    # or take over the ancestor's ACL/ownership. Creating unrelated siblings
    # (a normal ProgramData permission) is not authority over an existing child.
    $dangerous = [int]([Security.AccessControl.FileSystemRights]'Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership')
    for ($parent = [IO.Directory]::GetParent($expected); $null -ne $parent; $parent = $parent.Parent) {
        $entry = Get-Item -LiteralPath $parent.FullName -Force
        if (!$entry.PSIsContainer -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'worker_code_ancestor' }
        $acl = Get-Acl -LiteralPath $entry.FullName
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $owners) { throw 'worker_code_ancestor' }
        foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $owners -and
                !($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
                (([int]$rule.FileSystemRights -band $dangerous) -ne 0)) { throw 'worker_code_ancestor' }
        }
    }
}
if ($DefineOnly) { return }
$ErrorActionPreference = 'Stop'

# This is the task's entry point. Do not load any other release file until
# the code directory, all its files, and every ancestor have been checked.
try {
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { throw 'worker_language_mode' }
    $expected = Get-WorkerDirectory
    $trusted = @('S-1-5-18','S-1-5-32-544')
    Assert-WorkerAncestors $expected
    if ($CheckAncestorsOnly -and ![IO.Directory]::Exists($expected)) { exit 0 }
    if (!$CheckAncestorsOnly -and $PSScriptRoot -ine $expected) { throw 'worker_not_installed' }
    $root = Get-Item -LiteralPath $expected -Force
    foreach ($entry in @($root) + @(Get-ChildItem -LiteralPath $expected -Force)) {
        $isRoot = $entry.FullName -ieq $expected
        # Installer preflight only. The installer checks the service files
        # before consent changes. A task may never start over a service tree.
        $serviceCode = $CheckAncestorsOnly -and !$isRoot -and $entry.Name -ceq 'agent-code'
        if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $entry.PSIsContainer -ne ($isRoot -or $serviceCode)) { throw 'worker_code_tree' }
        $acl = Get-Acl -LiteralPath $entry.FullName
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted -or ($entry.PSIsContainer -and !$acl.AreAccessRulesProtected)) { throw 'worker_code_tree' }
        foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($rule.IdentityReference.Value -notin $trusted -or $rule.AccessControlType -ne 'Allow') { throw 'worker_code_tree' }
        }
    }
} catch {
    if ($_.Exception.Message -ceq 'worker_system_path_unavailable') {
        Write-Host 'VERNIMP did not load (worker_system_path_unavailable). Check the Windows ProgramData location.'
        exit 1
    }
    Write-Host 'VERNIMP did not load: FullLanguage and an administrator/SYSTEM-controlled, non-reparse-point installation path are required.'
    exit 1
}
if ($CheckAncestorsOnly) { exit 0 }
if (!(Resume-WorkerCode $expected)) {
    Write-Host 'VERNIMP did not load: an upgrade is running or was left unfinished. Rerun the installer.'
    exit 1
}
& "$PSScriptRoot/Start-Worker.ps1"
exit $LASTEXITCODE
