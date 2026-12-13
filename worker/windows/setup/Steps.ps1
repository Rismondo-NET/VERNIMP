#Requires -Version 5.1
# Run in an in-process runspace. WizardData is supplied by the UI. No code
# passes through command arguments, process environments or temporary files.
# Unattended.ps1 dot-sources this file with -Phase Define for the functions only.
param([ValidateSet('Check', 'Enrol', 'Install', 'Define')][string] $Phase)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
. "$PSScriptRoot/Windows.ps1"
. "$PSScriptRoot/Wire.ps1"
. "$PSScriptRoot/State.ps1"

function Get-SetupInput($Fields) {
    try { $origin = ConvertTo-WorkerOrigin $Fields.Address.Trim().ToLowerInvariant() }
    catch { throw 'Enter the worker HTTPS address, including its port. Omit paths and query strings.' }
    $name = $Fields.Name.Trim().ToLowerInvariant()
    try { Assert-WorkerDNS $name }
    catch { throw 'Enter the DNS name used in Hosts, including the suffix. Use letters, digits, hyphens and dots.' }
    $fingerprint = ($Fields.Fingerprint -replace '[ :\-]', '').ToLowerInvariant()
    try {
        if ($Fields.File -cnotmatch '\A[A-Za-z]:\\') { throw 'local_file_required' }
        $root = Read-WorkerRoot $Fields.File $fingerprint
        $root.Dispose()
    } catch {
        if ($Fields['Configured']) { throw 'The packaged root could not be verified. Download a new setup ZIP from Hosts and extract it again.' }
        throw 'Choose the local internal root certificate and enter its SHA-256 fingerprint from a trusted source. They must match.'
    }
    return @{ ServerUrl = $origin.AbsoluteUri; HostName = $name; RootFile = $Fields.File; RootFingerprint = $fingerprint }
}

# The package configuration is untrusted data from the folder that holds the
# installer. Read it once, accept exactly four keys, and confirm the public
# root through Read-WorkerRoot. The root is written as a new file in the
# protected setup folder; the input file is never changed.
function Read-SetupConfiguration([string] $Path, [string] $Folder) {
    if ($Path -cnotmatch '\A[A-Za-z]:\\' -or [IO.Path]::GetFileName($Path) -cne 'vernimp-setup.json') { throw 'setup_file_path' }
    $file = [IO.FileInfo]::new($Path)
    if (!$file.Exists -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $file.Length -gt 32768) { throw 'setup_file' }
    $size = $file.Length
    $modified = $file.LastWriteTimeUtc
    $stream = [IO.FileStream]::new($file.FullName, 'Open', 'Read', 'Read')
    try {
        # Recheck the directory entry while the open file denies writes and deletion.
        $file.Refresh()
        if (!$file.Exists -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $file.LastWriteTimeUtc -ne $modified -or $file.Length -ne $size -or $stream.Length -ne $size) { throw 'setup_file' }
        $buffer = [byte[]]::new(32769)
        $length = 0
        while (($read = $stream.Read($buffer, $length, $buffer.Length - $length)) -gt 0) { $length += $read }
    } finally { $stream.Dispose() }
    if ($length -ne $size -or $length -gt 32768) { throw 'setup_file' }
    $offset = if ($length -ge 3 -and $buffer[0] -eq 0xEF -and $buffer[1] -eq 0xBB -and $buffer[2] -eq 0xBF) { 3 } else { 0 }
    $text = [Text.UTF8Encoding]::new($false, $true).GetString($buffer, $offset, $length - $offset)
    # ConvertFrom-Json unrolls a one-element array, so require a single top-level object first.
    if ($text.Trim() -cnotmatch '\A\{[\s\S]*\}\z') { throw 'setup_schema' }
    $data = ConvertFrom-Json $text
    # ConvertFrom-Json keeps the last of duplicate keys. After it accepted the
    # syntax, every string followed by a colon is a key: decode and count them.
    $keys = @([regex]::Matches($text, '"(?:[^"\\]|\\.)*"(?=\s*:)') | ForEach-Object { ConvertFrom-Json $_.Value })
    if ($keys.Count -ne 4 -or @($keys | Select-Object -Unique).Count -ne 4) { throw 'setup_schema' }
    if ($data -isnot [Management.Automation.PSCustomObject]) { throw 'setup_schema' }
    $names = @($data.PSObject.Properties | ForEach-Object Name)
    if ($names.Count -ne 4 -or ((@($names | Sort-Object)) -join ',') -cne 'rootPem,rootSha256,serverUrl,version') { throw 'setup_schema' }
    if (($data.version -isnot [int] -and $data.version -isnot [long]) -or $data.version -ne 1) { throw 'setup_version' }
    foreach ($value in @($data.serverUrl, $data.rootPem, $data.rootSha256)) { if ($value -isnot [string]) { throw 'setup_schema' } }
    $origin = ConvertTo-WorkerOrigin $data.serverUrl
    Assert-WorkerFingerprint $data.rootSha256
    if ($data.rootPem -cnotmatch '\A-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\r?\n?\z') { throw 'setup_root' }
    $target = Join-Path $Folder 'vernimp-root.pem'
    $bytes = [Text.Encoding]::ASCII.GetBytes($data.rootPem)
    $output = [IO.FileStream]::new($target, 'CreateNew', 'Write', 'None')
    try { $output.Write($bytes, 0, $bytes.Length) } finally { $output.Dispose() }
    try { $root = Read-WorkerRoot $target $data.rootSha256; $root.Dispose() }
    catch { [IO.File]::Delete($target); throw 'setup_root' }
    return @{ ServerUrl = $origin.AbsoluteUri; Fingerprint = $data.rootSha256 }
}

function Submit-SetupEnrolment($Fields, $Options) {
    # Limit the override to this invocation and refuse any unexpected prompt.
    # Install-Worker owns and disposes the copy it receives.
    function Read-Host([string] $Prompt, [switch] $AsSecureString) {
        if (!$AsSecureString -or $Prompt -cne 'Enrollment code (leave blank to request adoption)' -or $null -eq $Fields.Code) { throw 'unexpected_prompt' }
        $copy = $Fields.Code.Copy()
        $Fields.Code.Dispose()
        $Fields.Code = $null
        return $copy
    }
    # A blank code is an adoption request, sent without any prompt.
    $request = @{}
    if ($Fields.Code.Length -eq 0) {
        $Fields.Code.Dispose()
        $Fields.Code = $null
        $request.RequestAdoption = $true
    }
    & "$PSScriptRoot/Install-Worker.ps1" @Options -ReadOnly -FreshInstallOnly @request *> $null
    if ($LASTEXITCODE -ne 0 -or $null -ne $Fields.Code) { throw 'enrolment_incomplete' }
}

function Get-SetupIdentity([string] $Directory) {
    Assert-WorkerStateTree $Directory
    if ((Get-WorkerModeName $Directory) -cne 'read-only' -or !(Get-OwnedWorkerTask $Directory)) { throw 'other_installation' }
    $identity = Read-WorkerIdentityState $Directory
    try {
        Assert-WorkerFingerprint $identity.public_key
        # Sent: the server answered 202 and named the pending host. Otherwise the outcome is unknown
        # and the worker keeps claiming with its saved receipt.
        return @{ Key = $identity.public_key; Name = $identity.hostname; Address = $identity.origin; Ready = [bool]$identity.client; Sent = $identity.id -cne '' }
    } finally { $identity.receipt.Dispose() }
}

function Test-SetupTransition($Identity, [string] $PendingKey, [string] $ReviewedKey) {
    if (!$PendingKey -or $Identity.Key -cne $PendingKey -or $ReviewedKey -cne $Identity.Key) { throw 'identity_changed' }
    return $Identity.Ready
}

# A service installed by unattended setup that still waits for Confirm or Adopt in Hosts. Shows
# only public facts so the fingerprint can be compared on this computer. Never changes anything.
function Get-SetupServiceIdentity([string] $Directory) {
    Assert-WorkerStateTree $Directory -ServiceInstalled
    $identity = Read-WorkerIdentityState $Directory
    try {
        Assert-WorkerFingerprint $identity.public_key
        if ($identity.client -cne '' -or $identity.receipt.IsEmpty) { throw 'service_identity_active' }
        return @{ Key = $identity.public_key; Name = $identity.hostname; Address = $identity.origin }
    } finally { $identity.receipt.Dispose() }
}

$marker = 'SOFTWARE\VERNIMP\Setup'
# The marker holds only the public key fingerprint and whether a code or an adoption request was sent.
function Set-SetupMarker([string] $Key, [bool] $Adoption) {
    $store = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($marker)
    try {
        $store.SetValue('PendingKey', $Key)
        $store.SetValue('PendingRequest', $(if ($Adoption) { 'adoption' } else { 'code' }))
    } finally { $store.Dispose() }
}
function Get-SetupMarker {
    $key = [Microsoft.Win32.Registry]::GetValue("HKEY_LOCAL_MACHINE\$marker", 'PendingKey', '')
    $request = [Microsoft.Win32.Registry]::GetValue("HKEY_LOCAL_MACHINE\$marker", 'PendingRequest', '')
    return @{ Key = [string]$key; Adoption = $request -ceq 'adoption' }
}
function Clear-SetupMarker {
    $store = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($marker, $true)
    if ($null -eq $store) { return }
    try { $store.DeleteValue('PendingKey', $false); $store.DeleteValue('PendingRequest', $false) } finally { $store.Dispose() }
}
# Replaces the enrollment task with the Windows service. The service keeps claiming with the
# saved receipt until the host is confirmed or adopted in Hosts.
function Install-SetupService {
    $start = [Diagnostics.ProcessStartInfo]::new((Join-Path $PSScriptRoot 'vernimp-agent.exe'), 'install')
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $process = [Diagnostics.Process]::Start($start)
    try {
        $process.WaitForExit()
        if ($process.ExitCode -ne 0) { throw 'service_setup_failed' }
    } finally { $process.Dispose() }
}
if ($Phase -eq 'Define') { return }

# Store only the public key fingerprint. If setup is closed during approval,
# only a worker created by this wizard can resume. Never replay enrolment.
$failure = 'Check that you have administrator rights, Windows Server 2019 or later, .NET Framework 4.8 and permission to run Windows PowerShell scripts.'
try {
    Assert-WorkerAdmin
    Assert-WorkerRuntime
    Assert-WorkerInstallationPolicy
    $directory = Get-WorkerDirectory
    $failure = 'An installation already exists or could not be verified. Use Hosts to check the agent or review recovery in the Windows agent guide.'
    $recovery = 'Check Windows Services and the identity in Hosts. If service or tray setup was interrupted, use the matching support ZIP and follow Windows agent recovery. Do not enroll again.'
    if (Get-WorkerLocalService 'VERNIMPAgent') {
        $failure = "The service already exists. $recovery"
        if ($Phase -eq 'Check') {
            # After unattended setup: show the fingerprint while the host waits in Hosts.
            Initialize-WorkerTls
            $waiting = Get-SetupServiceIdentity $directory
            $waiting.Step = 'Waiting'
            return $waiting
        }
        throw 'existing_service'
    }
    $existing = Test-Path -LiteralPath $directory -ErrorAction Stop
    if (!$existing -and $Phase -eq 'Check') {
        if (Get-OwnedWorkerTask $directory) { throw 'existing_task' }
        $result = @{ Step = 'Connect'; Name = Get-WorkerLocalFqdn }
        if ($WizardData['SetupFile']) {
            # A package file was found. Never fall back to manual entry when it is unusable.
            $failure = 'The setup file next to the installer could not be used. Download the package from Hosts again, or remove vernimp-setup.json and enter the worker details manually.'
            $result.Configured = Read-SetupConfiguration $WizardData.SetupFile $PSScriptRoot
        }
        return $result
    }
    Initialize-WorkerTls
    if ($Phase -eq 'Enrol') {
        if ($existing) { throw 'existing_worker' }
        $failure = 'Setup could not confirm enrollment. Check Hosts and the worker connection before trying again. Do not reuse the code if the request may have been sent.'
        if ($WizardData['Configured']) {
            # Only the root this wizard wrote to its protected folder, never a path from the UI.
            if ($WizardData['RootConfirmed'] -ne $true) { return @{ Step = 'Correct'; Message = 'Confirm that the root fingerprint matches the one from a trusted source. No request was sent.' } }
            $WizardData.File = Join-Path $PSScriptRoot 'vernimp-root.pem'
        }
        try { $options = Get-SetupInput $WizardData }
        catch { return @{ Step = 'Correct'; Message = $_.Exception.Message } }
        # A blank code is an adoption request. A typed code must be complete before anything is sent.
        $adoption = $WizardData.Code.Length -eq 0
        if (!$adoption) {
            try { $validated = [Vernimp.Windows.Secret]::FromSecureString($WizardData.Code); $validated.Dispose() }
            catch { return @{ Step = 'Correct'; Message = 'Enter the complete code from Hosts, or clear the field to request adoption. No request was sent.' } }
        }
        Submit-SetupEnrolment $WizardData $options
        $identity = Get-SetupIdentity $directory
        Set-SetupMarker $identity.Key $adoption
        $identity.Adoption = $adoption
    } else {
        $identity = Get-SetupIdentity $directory
        $saved = Get-SetupMarker
        $pending = $saved.Key
        $identity.Adoption = $saved.Adoption
        $reviewed = if ($Phase -eq 'Install') { $WizardData.Key } else { $identity.Key }
        $failure = 'This worker is not linked to this setup. Check its fingerprint in Hosts. For an interrupted setup, follow Windows agent recovery with the matching support ZIP. Do not enroll again.'
        $ready = Test-SetupTransition $identity $pending $reviewed
        if ($Phase -eq 'Install') {
            if (!$ready) { return @{ Step = 'Pending' } }
            $failure = "Service setup did not finish. $recovery"
            Install-SetupService
            Clear-SetupMarker
            return @{ Step = 'Done' }
        }
    }
    $identity.Step = 'Review'
    return $identity
} catch { return @{ Step = 'Failure'; Message = $failure } }
