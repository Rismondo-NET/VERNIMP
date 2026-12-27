#Requires -Version 5.1
# Unattended setup, started by the NSIS bootstrap for /S. It shows no window and asks nothing.
# NSIS writes its raw parameters to a file in its new protected folder; they are parsed here
# against a fixed list and never reach a command line. The enrollment code is read only from the
# protected file named by /CODEFILE=. Without it the host sends an adoption request.
# The exit code is the only result:
#   0  Request accepted (with or without a code). Service installed; the computer waits for its confirmation in
#      Agents. Also: the agent was uninstalled here before and is installed again with the identity it kept.
#   1  Unexpected failure, or setup could not start. Check Agents and the local state before retrying.
#  10  Invalid command line. 11 Requirements not met (x64, administrator, Windows PowerShell 5.1,
#      .NET Framework 4.8, language mode or policy). 12 No server: neither /SERVER=, nor the name of the download,
#      nor a valid vernimp-setup.json beside it. Or the server does not know the root.
#  13  /ROOTSHA256= missing or not the root of this setup. 14 Code file refused. 15 No usable DNS name.
#  16  An agent service, worker task or state already exists, belongs to another server, or its server no
#      longer accepts it. Run the setup interactively to connect the computer anew. An empty folder is no
#      state: it is removed just before the installation.
#  17  The server could not be reached for its settings. Preflight refusals leave both folders
#      alone. Once installation begins, empty folders and idle, empty locks may already be gone.
#  20  Enrollment not sent (TLS or connection). 21 Refused by the server. Local state was removed.
#  22  Request accepted but the service was not installed. The worker task keeps claiming with the
#      saved receipt; run the setup EXE interactively to finish. Do not enroll again.
#  23  Outcome unknown. Service installed and claiming with the saved receipt. Check Agents; do not
#      enroll again or reuse a one-use code.
param([Parameter(Mandatory)][string] $ArgumentFile, [string] $SetupFile, [string] $Program)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

$script:SetupExit = @{
    Pending = 0; Failed = 1; Arguments = 10; Requirements = 11; Package = 12; Root = 13; CodeFile = 14
    Name = 15; Existing = 16; Unreachable = 17; NotSent = 20; Refused = 21; Service = 22; Unknown = 23
}

# Splits the parameter text on spaces outside double quotes. Quotes only group; they are not kept.
# Accepts /S, /SERVER=<https address>, /ROOTSHA256=<64 hex>, /CODEFILE=<local path> and /HOSTNAME=<DNS name>, each once.
function ConvertFrom-SetupArguments([string] $Text) {
    if ($Text.Length -gt 2048 -or $Text -cmatch '[\x00-\x1f]') { throw 'setup_arguments' }
    $tokens = [Collections.Generic.List[string]]::new()
    $current = [Text.StringBuilder]::new()
    $quoted = $false; $started = $false
    foreach ($c in $Text.ToCharArray()) {
        if ($c -eq '"') { $quoted = !$quoted; $started = $true; continue }
        if ($c -eq ' ' -and !$quoted) {
            if ($started) { $tokens.Add($current.ToString()); [void]$current.Clear(); $started = $false }
            continue
        }
        [void]$current.Append($c); $started = $true
    }
    if ($quoted) { throw 'setup_arguments' }
    if ($started) { $tokens.Add($current.ToString()) }
    $result = @{ Silent = $false; Server = ''; RootSha256 = ''; CodeFile = ''; HostName = '' }
    $seen = @{}
    foreach ($token in $tokens) {
        if ($token -ceq '/S') { $name = 'S'; $value = '' }
        elseif ($token -cmatch '\A/(SERVER|ROOTSHA256|CODEFILE|HOSTNAME)=(.+)\z') { $name = $Matches[1]; $value = $Matches[2] }
        else { throw 'setup_arguments' }
        if ($seen.ContainsKey($name)) { throw 'setup_arguments' }
        $seen[$name] = $true
        switch -CaseSensitive ($name) {
            'S' { $result.Silent = $true }
            'SERVER' { $result.Server = (ConvertTo-WorkerOrigin $value.ToLowerInvariant()).AbsoluteUri }
            'ROOTSHA256' {
                if ($value -cnotmatch '\A[0-9A-Fa-f]{64}\z') { throw 'setup_arguments' }
                $result.RootSha256 = $value.ToLowerInvariant()
            }
            'CODEFILE' {
                # Install-Worker checks the file itself. Here: a drive path, nothing else.
                if ($value -cnotmatch '\A[A-Za-z]:\\[^:*?"<>|]+\z') { throw 'setup_arguments' }
                $result.CodeFile = $value
            }
            'HOSTNAME' {
                if ($value -cnotmatch '\A[A-Za-z0-9.-]{1,253}\z') { throw 'setup_arguments' }
                $name = $value.ToLowerInvariant()
                Assert-WorkerDNS $name
                $result.HostName = $name
            }
        }
    }
    if (!$result.Silent) { throw 'setup_arguments' }
    return $result
}

function Read-SetupArgumentFile([string] $Path) {
    $file = [IO.FileInfo]::new($Path)
    if (!$file.Exists -or $file.Length -gt 8192 -or ($file.Length % 2)) { throw 'setup_arguments' }
    $bytes = [IO.File]::ReadAllBytes($file.FullName)
    $offset = if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) { 2 } else { 0 }
    try { return [Text.UnicodeEncoding]::new($false, $false, $true).GetString($bytes, $offset, $bytes.Length - $offset) }
    catch { throw 'setup_arguments' }
}

# Maps the installer's exit code. Install-Worker removes new local state for 14, 20 and 21.
function Get-SetupInstallExit([int] $Code) {
    switch ($Code) {
        0 { return 0 }
        10 { return $script:SetupExit.Arguments }
        14 { return $script:SetupExit.CodeFile }
        20 { return $script:SetupExit.NotSent }
        21 { return $script:SetupExit.Refused }
        default { return $script:SetupExit.Failed }
    }
}

. "$PSScriptRoot/Steps.ps1" -Phase Define

# An empty folder is no agent. Anybody can have made it, so it is not used either. A link is not followed.
function Test-SetupFolderEmpty([string] $Directory) {
    return !([IO.File]::GetAttributes($Directory) -band [IO.FileAttributes]::ReparsePoint) -and
        !@(Get-ChildItem -LiteralPath $Directory -Force -ErrorAction Stop).Count
}

# A refusal must not even create the machine maintenance lock. Check again
# after fetching settings, before the guarded cleanup reopens every lock.
function Test-SetupRemovalBlocked([string] $Path) {
    if (!(Test-Path -LiteralPath $Path -ErrorAction Stop)) { return $false }
    Assert-WorkerAncestors $Path
    Assert-WorkerStateTree $Path
    foreach ($entry in Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop) {
        if ($entry.PSIsContainer -or !$script:WorkerRemovalLocks.Contains($entry.Name)) { return $true }
        Assert-WorkerRemovalLock $Path $entry
    }
    return $false
}

function Invoke-SetupUnattended {
    try { $arguments = ConvertFrom-SetupArguments (Read-SetupArgumentFile $ArgumentFile) }
    catch { return $script:SetupExit.Arguments }
    try { Assert-WorkerAdmin; Assert-WorkerRuntime; Assert-WorkerInstallationPolicy }
    catch { return $script:SetupExit.Requirements }
    try {
        $directory = Get-WorkerDirectory
        if ((Get-WorkerLocalService 'VERNIMPAgent') -or (Get-OwnedWorkerTask $directory)) { return $script:SetupExit.Existing }
        # Uninstalling keeps the identity.
        $kept = Get-SetupKept $directory
        $pending = $directory + '.removing'
        if (!$kept -and (Test-SetupRemovalBlocked $pending)) { return $script:SetupExit.Existing }
        $folder = $null -eq $kept -and (Test-Path -LiteralPath $directory -ErrorAction Stop)
        $empty = $folder -and (Test-SetupFolderEmpty $directory)
    } catch { return $script:SetupExit.Existing }
    try { Initialize-WorkerTls } catch { return $script:SetupExit.Requirements }
    # Which server, then which root, then whose agent is here, and only then the network.
    $server = if ($arguments.Server) { @{ ServerUrl = $arguments.Server; Fingerprint = '' } } else { Read-SetupName $Program }
    if (!$server -and $SetupFile -and !(Test-SetupDownload $Program)) {
        try { $server = Read-SetupConfiguration $SetupFile $PSScriptRoot } catch { return $script:SetupExit.Package }
    }
    if (!$server) { return $script:SetupExit.Package }
    if (!$arguments.RootSha256 -or !$arguments.RootSha256.StartsWith($server.Fingerprint, [StringComparison]::Ordinal)) { return $script:SetupExit.Root }
    if (($folder -and !$empty) -or (Test-SetupOtherRoot $kept $arguments.RootSha256)) { return $script:SetupExit.Existing }
    if ($null -ne $kept) {
        if (Test-SetupKeyRefused $directory) { return $script:SetupExit.Existing }
        try { Install-SetupService } catch { return $script:SetupExit.Service }
        return $script:SetupExit.Pending
    }
    try { $configured = Get-SetupSettings $server.ServerUrl $arguments.RootSha256.Substring(0, 16) $PSScriptRoot } # the rest is compared below
    catch {
        if ($_.Exception.Message -ceq 'setup_unreachable') { return $script:SetupExit.Unreachable }
        return $script:SetupExit.Package
    }
    if ($configured.Fingerprint -cne $arguments.RootSha256) { return $script:SetupExit.Root }
    $name = $arguments.HostName
    if (!$name) { $name = try { Get-WorkerLocalFqdn } catch { '' } }
    if (!$name) { return $script:SetupExit.Name }

    $options = @{
        ServerUrl = $configured.ServerUrl; HostName = $name
        RootFile = (Join-Path $PSScriptRoot 'vernimp-root.pem'); RootFingerprint = $arguments.RootSha256
    }
    if ($arguments.CodeFile) { $options.CodeFile = $arguments.CodeFile } else { $options.RequestAdoption = $true }
    # The server was asked since the first look. Recheck both folders and
    # registrations before even opening a maintenance guard for cleanup.
    try {
        if ((Get-WorkerLocalService 'VERNIMPAgent') -or (Get-OwnedWorkerTask $directory)) { return $script:SetupExit.Existing }
        if ($empty) {
            if (!(Test-SetupFolderEmpty $directory)) { return $script:SetupExit.Existing }
        } elseif (Test-Path -LiteralPath $directory -ErrorAction Stop) { return $script:SetupExit.Existing }
        if ((Test-SetupRemovalBlocked $pending) -or (Test-WorkerRemovalPending $pending)) { return $script:SetupExit.Existing }
        if ($empty) { [IO.Directory]::Delete($directory) }
    } catch { return $script:SetupExit.Existing }
    # -NonInteractive makes any unexpected prompt fail instead of waiting.
    & "$PSScriptRoot/Install-Worker.ps1" @options -ReadOnly -FreshInstallOnly *> $null
    $installed = Get-SetupInstallExit $LASTEXITCODE
    if ($installed -ne 0) { return $installed }

    try {
        $identity = Get-SetupIdentity $directory
        Set-SetupMarker $identity.Key (!$arguments.CodeFile)
    } catch { return $script:SetupExit.Failed }
    # The service claims with the saved receipt until an administrator confirms or adopts the host.
    try { Install-SetupService } catch { return $script:SetupExit.Service }
    try { Clear-SetupMarker } catch { }
    if (!$identity.Sent) { return $script:SetupExit.Unknown }
    return $script:SetupExit.Pending
}

try { $code = Invoke-SetupUnattended } catch { $code = $script:SetupExit.Failed }
exit $code
