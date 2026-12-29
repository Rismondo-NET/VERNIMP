#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $ServerUrl,
    [Parameter(Mandatory)][string] $HostName,
    [Parameter(Mandatory)][string] $RootFile,
    [Parameter(Mandatory)][string] $RootFingerprint,
    [switch] $EnableDelivery,
    [switch] $ReadOnly,
    [switch] $AllowDowngrade,
    [string] $ReleaseDirectory,
    [switch] $FreshInstallOnly,
    # Unattended fresh setup only. The code comes from a protected local file, never from an
    # argument; without a code the host sends an adoption request for an administrator.
    [string] $CodeFile,
    [switch] $RequestAdoption,
    # The separate local consent to the first setup of this domain controller's LDAPS binding.
    # Off by default; asked for at the console; ends after one completed setup or 24 hours.
    [switch] $AllowLdapsInitialization,
    [switch] $RevokeLdapsInitialization,
    # The local consent to certificate requests to Microsoft AD CS through this computer account.
    # Off by default. With a new installation, or on its own for an installed agent.
    [switch] $AllowCertificateRequests,
    [switch] $RevokeCertificateRequests,
    # In-process wizard feedback only. Never return response bodies or exception details.
    [hashtable] $SetupProgress = @{}
)
$SetupProgress.Outcome = 'local'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version 3
. "$PSScriptRoot/Windows.ps1"
. "$PSScriptRoot/Clock.ps1"
. "$PSScriptRoot/Wire.ps1"
. "$PSScriptRoot/State.ps1"
. "$PSScriptRoot/Agent.ps1"

function Assert-WorkerCodeFileRules($Rules, [string[]] $Allowed) {
    # A missing discretionary ACL can yield no rules. Require affirmative
    # evidence of a restricted allow list before reading any code bytes.
    $hasAllow = $false
    foreach ($rule in $Rules) {
        if ($rule.AccessControlType -ne 'Allow') { continue }
        if ($rule.IdentityReference.Value -notin $Allowed) { throw 'worker_code_file' }
        $hasAllow = $true
    }
    if (!$hasAllow) { throw 'worker_code_file' }
}

# Reads one enrollment code (one-use or bulk, same format) from a local file that only SYSTEM,
# Administrators and the account running setup can open. The characters pass through a
# SecureString into the Secret holder and never become a PowerShell string.
function Read-WorkerCodeFile([string] $Path) {
    $trusted = @('S-1-5-18', 'S-1-5-32-544')
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { $self = $identity.User.Value } finally { $identity.Dispose() }
    $allowed = @($trusted) + $self
    $stream = $null; $bytes = $null; $chars = $null; $secure = $null
    try {
        # A drive path only: no share, device namespace, alternate stream or relative segment.
        # Windows drops trailing dots and spaces from a name; refuse them instead of guessing.
        if ($Path -cnotmatch '\A[A-Za-z]:\\[^:*?"<>|]+\z' -or $Path -cmatch '[ .](?:\\|\z)' -or [IO.Path]::GetFullPath($Path) -cne $Path) { throw 'worker_code_file' }
        $file = [IO.FileInfo]::new($Path)
        if (!$file.Exists -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $file.Length -gt 256) { throw 'worker_code_file' }
        $stream = [IO.FileStream]::new($Path, 'Open', 'Read', 'Read')
        # Check the access list of the file actually opened, not of a path that could change.
        $acl = if ($PSVersionTable.PSEdition -eq 'Desktop') { $stream.GetAccessControl() } else { [IO.FileSystemAclExtensions]::GetAccessControl($stream) }
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $allowed) { throw 'worker_code_file' }
        Assert-WorkerCodeFileRules ($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) $allowed
        $file.Refresh()
        if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'worker_code_file' }
        $bytes = [byte[]]::new(257)
        $length = 0
        while ($length -lt $bytes.Length -and ($read = $stream.Read($bytes, $length, $bytes.Length - $length)) -gt 0) { $length += $read }
        if ($length -gt 256) { throw 'worker_code_file' }
        # ASCII, UTF-8 with a byte order mark, or UTF-16LE with one (Out-File in Windows PowerShell).
        $chars = [char[]]::new(256)
        $count = 0
        if ($length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) {
            if ($length % 2) { throw 'worker_code_file' }
            for ($i = 2; $i -lt $length; $i += 2) {
                if ($bytes[$i + 1] -ne 0 -or $bytes[$i] -ge 0x80) { throw 'worker_code_file' }
                $chars[$count++] = [char]$bytes[$i]
            }
        } else {
            $start = if ($length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { 3 } else { 0 }
            for ($i = $start; $i -lt $length; $i++) {
                if ($bytes[$i] -ge 0x80) { throw 'worker_code_file' }
                $chars[$count++] = [char]$bytes[$i]
            }
        }
        # One trailing line break is allowed.
        if ($count -gt 0 -and $chars[$count - 1] -eq [char]10) { $count-- }
        if ($count -gt 0 -and $chars[$count - 1] -eq [char]13) { $count-- }
        $secure = [Security.SecureString]::new()
        for ($i = 0; $i -lt $count; $i++) { $secure.AppendChar($chars[$i]) }
        try { return [Vernimp.Windows.Secret]::FromSecureString($secure) }
        catch { throw 'worker_code_file' }
    } catch {
        throw 'worker_code_file'
    } finally {
        if ($null -ne $bytes) { [Array]::Clear($bytes, 0, $bytes.Length) }
        if ($null -ne $chars) { [Array]::Clear($chars, 0, $chars.Length) }
        if ($null -ne $secure) { $secure.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

if (($CodeFile -or $RequestAdoption) -and (!$FreshInstallOnly -or ($CodeFile -and $RequestAdoption))) {
    Write-Host 'Use -CodeFile or -RequestAdoption, not both, and only with -ReadOnly -FreshInstallOnly. No changes were made.'
    exit 10
}

try {
    Assert-WorkerInstallationPolicy; Assert-WorkerRuntime; Assert-WorkerAdmin
    & "$PSScriptRoot/Bootstrap-Worker.ps1" -CheckAncestorsOnly
    if ($LASTEXITCODE -ne 0) { exit 1 }
}
catch { Write-Host $_.Exception.Message; exit 1 }
$lock = $null; $root = $null; $key = $null; $operationLock = $null; $fileCode = $null; $adoption = [bool]$RequestAdoption
$cleanup = $false; $owned = [Collections.Generic.List[string]]::new(); $enrolmentFailure = ''
$directory = Get-WorkerDirectory
# An existing installation: this run upgrades it or changes its mode.
$existing = [IO.File]::Exists((Join-Path $directory 'identity.json'))
if ((Test-Path -LiteralPath ($directory + '.removing')) -and (Test-WorkerRemovalPending ($directory + '.removing')) -and !$existing) {
    Write-Host "An earlier removal did not finish in $directory.removing. Run the Windows setup to finish it before installing an agent."
    exit 1
}
if ($FreshInstallOnly) {
    if (!$ReadOnly -or $EnableDelivery -or $AllowDowngrade -or $ReleaseDirectory) {
        Write-Host 'Fresh setup requires -ReadOnly and cannot change delivery or install a different release.'
        exit 1
    }
    try { $inUse = $existing -or (Test-Path -LiteralPath $directory) -or (Get-WorkerLocalService 'VERNIMPAgent') -or (Get-OwnedWorkerTask $directory) }
    catch {
        Write-Host 'Could not confirm a clean installation. Check the worker directory, service and scheduled task. No changes were made.'
        exit 1
    }
    if ($inUse) {
        Write-Host 'Found an existing worker or installation state. Check its status in Hosts before recovery or upgrade. No changes were made.'
        exit 1
    }
}
if ($AllowLdapsInitialization -or $RevokeLdapsInitialization) {
    # This run changes only that consent: no code, mode, identity or task.
    if (($AllowLdapsInitialization -and $RevokeLdapsInitialization) -or $EnableDelivery -or $ReadOnly -or $AllowDowngrade -or
        $ReleaseDirectory -or $FreshInstallOnly -or $CodeFile -or $RequestAdoption) {
        Write-Host 'Use -AllowLdapsInitialization or -RevokeLdapsInitialization on its own. No changes were made.'
        exit 1
    }
    if (!$existing) {
        Write-Host 'Install the agent and allow delivery first. No changes were made.'
        exit 1
    }
    try {
        Initialize-WorkerTls
        Assert-WorkerStateTree $directory -ServiceInstalled:($null -ne (Get-WorkerLocalService 'VERNIMPAgent'))
        $operationLock = Open-WorkerOperationLock $directory
        try {
            if ($RevokeLdapsInitialization) {
                Remove-WorkerInitializeConsent $directory
                Write-Host 'Local consent to the first LDAPS setup revoked.'
                exit 0
            }
            # Whether LDAPS is selected can be decided in VERNIMP only, so just the stop of this computer counts here.
            if (Test-WorkerRoleBlock $directory) { Write-Host 'Delivery to Windows services is stopped on this computer. Rerun with -EnableDelivery first. No changes were made.'; exit 1 }
            if (Test-WorkerInputRedirected) { Write-Host 'Run this at an interactive console. No changes were made.'; exit 1 }
            Write-Host (Get-WorkerInitializeWarning)
            $answer = try { Read-Host 'Type INITIALIZE to allow the first LDAPS setup for 24 hours' } catch { '' }
            if ($answer -cne 'INITIALIZE') { Write-Host 'Cancelled. No changes were made.'; exit 1 }
            $utc = & (New-WorkerClock).Utc
            Save-WorkerInitializeConsent $directory $utc 24
            Write-Host ('First LDAPS setup allowed until ' + (ConvertTo-WorkerUtc $utc.AddHours(24)) + '. It still needs its approval in the VERNIMP console.')
        } finally { $operationLock.Dispose() }
    } catch {
        Write-Host (Get-WorkerFailureText $_.Exception.Message)
        exit 1
    }
    exit 0
}
if ($RevokeCertificateRequests -or ($AllowCertificateRequests -and $existing)) {
    # This run changes only that consent: no code, mode, identity or task.
    if (($AllowCertificateRequests -and $RevokeCertificateRequests) -or $EnableDelivery -or $ReadOnly -or $AllowDowngrade -or
        $ReleaseDirectory -or $FreshInstallOnly -or $CodeFile -or $RequestAdoption -or !$existing) {
        Write-Host 'Use -AllowCertificateRequests or -RevokeCertificateRequests on its own for an installed agent. No changes were made.'
        exit 1
    }
    try {
        Initialize-WorkerTls
        Assert-WorkerStateTree $directory -ServiceInstalled:($null -ne (Get-WorkerLocalService 'VERNIMPAgent'))
        $operationLock = Open-WorkerOperationLock $directory
        try {
            if ($RevokeCertificateRequests) {
                Remove-WorkerEnrollmentConsent $directory
                Write-Host 'Certificate requests to Microsoft AD CS are no longer allowed by a local consent.'
                if ([IO.File]::Exists((Join-Path $directory 'adcs-operations.json'))) { Write-Host 'adcs-operations.json still allows the pairs listed in it. Remove the file to stop them too.' }
            } else {
                Save-WorkerEnrollmentConsent $directory
                Write-Host (Get-WorkerEnrollmentWarning)
                Write-Host 'Certificate requests to Microsoft AD CS allowed on this computer.'
                if ([IO.File]::Exists((Join-Path $directory 'adcs-operations.json'))) { Write-Host 'adcs-operations.json exists. Only the pairs listed in it are allowed.' }
            }
        } finally { $operationLock.Dispose() }
    } catch {
        Write-Host (Get-WorkerFailureText $_.Exception.Message)
        exit 1
    }
    exit 0
}
$compiled = $false
try {
    $source = $PSScriptRoot
    if ($ReleaseDirectory) {
        if (!$existing -or !$AllowDowngrade) { throw 'worker_downgrade_refused' }
        $source = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ReleaseDirectory)
        if (![IO.Directory]::Exists($source)) { throw 'worker_release_incomplete' }
    }
    Assert-WorkerDNS $HostName
    $origin = ConvertTo-WorkerOrigin $ServerUrl
    $root = Read-WorkerRoot $RootFile $RootFingerprint
    try { Initialize-WorkerTls } catch { throw 'worker_compile_policy' }
    $compiled = $true
    # Read and check the code file before anything is created.
    if ($CodeFile) { $fileCode = Read-WorkerCodeFile $CodeFile }
    $context = New-WorkerContext $directory $origin $root (New-WorkerClock)
    # A new worker is read-only unless the local administrator types ENABLE here, and a rerun keeps
    # the mode unless a switch says otherwise. Decide this before anything is created or changed, so
    # a refused or cancelled choice changes nothing.
    $logging = Get-WorkerInstallerLoggingPolicy
    Write-Host (Format-WorkerLoggingPolicy $logging.Desktop)
    if ($null -ne $logging.Core) { Write-Host (Format-WorkerLoggingPolicy $logging.Core 'HKCU' 'PowerShell 7') }
    $mode = Resolve-WorkerInstallMode ([bool]$EnableDelivery) { Write-Host (Get-WorkerDeliveryWarning); Read-Host 'Type ENABLE to allow delivery' } $logging ([bool]$ReadOnly) $existing
    if ($existing) {
        $serviceConsent = $null -ne (Get-WorkerLocalService 'VERNIMPAgent')
        if ($serviceConsent -and ($mode -ceq 'keep' -or $AllowDowngrade)) {
            Write-Host 'Update the Windows service from Hosts. Use this installer on service hosts only for local role consent with -ReadOnly or -EnableDelivery.'
            exit 1
        }
        Assert-WorkerStateTree $directory -ServiceInstalled:$serviceConsent
        $installed = Read-WorkerIdentityState $directory
        if ($installed.origin -cne $origin.AbsoluteUri -or $installed.hostname -cne $HostName -or $RootFingerprint -cnotin @(Get-WorkerRootFingerprints $installed)) { throw 'worker_exists_different_identity' }
        if ($serviceConsent) {
            # The binary service keeps its server-selected mode. Its leftover
            # scheduled task uses the local mode and must also stop writing.
            $operationLock = Open-WorkerOperationLock $directory
            if ($mode -ceq 'read-only') {
                if (!(Test-WorkerRoleBlock $directory)) { Write-WorkerText (Join-Path $directory 'roles-disabled') 'disabled' }
                # Neither keeps the other from being done, and both failures are named.
                $left = ''
                try { Remove-WorkerHostConsent $directory } catch { $left = $_.Exception.Message }
                try { if ($null -ne (Get-OwnedWorkerTask $directory)) { Set-WorkerMode $directory $true } }
                catch { if ($left) { Write-Host (Get-WorkerFailureText $left) }; throw }
                if ($left) { throw $left }
                Write-Host 'Local Windows role delivery consent revoked. Change the agent service mode in Hosts.'
            } else {
                # A permission for the first LDAPS setup from before the stop must not come back with this one.
                if (Test-WorkerRoleBlock $directory) { Remove-WorkerInitializeConsent $directory }
                Save-WorkerRoleConsent $directory
                [IO.File]::Delete((Join-Path $directory 'roles-disabled'))
                Write-Host 'Local Windows role delivery consent recorded. The agent service uses its server-selected mode.'
            }
            return
        }
        $task = Get-OwnedWorkerTask $directory
        if ($null -eq $task -or $task.Actions[0].Arguments -cnotlike '*\Bootstrap-Worker.ps1"' -or ![IO.File]::Exists((Join-Path $directory 'Bootstrap-Worker.ps1'))) { throw 'worker_installation_needs_recovery' }
        Update-WorkerInstallation $source $directory $context.Clock $mode ([bool]$AllowDowngrade) { Suspend-WorkerTask $directory $context.Clock } { Resume-WorkerTask $directory }
        return
    }
    if ((Test-Path -LiteralPath $directory) -or (Test-Path -LiteralPath ($directory + '.removing'))) { throw 'worker_installation_needs_recovery' }
    Initialize-WorkerDirectory $directory
    $SetupProgress.Cleaned = $false
    $cleanup = $true
    $lock = Open-WorkerLock $directory
    $owned.Add((Join-Path $directory 'instance.lock'))
    $readOnly = $mode -cne 'delivery'
    foreach ($file in @('identity.json','identity.json.new','identity.json.old','mode.json','mode.json.new','mode.json.old',
        'delivery-consent.json','delivery-consent.json.new','delivery-consent.json.old',
        'enrollment-consent.json','enrollment-consent.json.new','enrollment-consent.json.old')) { $owned.Add((Join-Path $directory $file)) }
    Set-WorkerMode $directory $readOnly
    if (!$readOnly) { Save-WorkerRoleConsent $directory }
    if ($AllowCertificateRequests) { Save-WorkerEnrollmentConsent $directory }
    Write-Host ('Local mode of this new installation: ' + (Get-WorkerModeName $directory) + '.')
    $state = [ordered]@{
        origin = $origin.AbsoluteUri; hostname = $HostName; root = $RootFingerprint
        key = 'VernimpWorker-' + [Guid]::NewGuid().ToString('N'); public_key = ''; receipt = [Vernimp.Windows.Secret]::None(); id = ''; client = ''
    }
    # Record ownership before creating anything that uninstall has to remove.
    Save-WorkerIdentityState $context $state
    $key = New-WorkerKey $state.key
    $csr = New-WorkerCsr $key
    $state.public_key = $csr.Fingerprint
    $state.receipt.Dispose(); $state.receipt = New-WorkerSecret
    Save-WorkerIdentityState $context $state
    foreach ($file in $script:WorkerCodeFiles) {
        $copy = Join-Path $directory $file
        [IO.File]::Copy((Join-Path $PSScriptRoot $file), $copy, $false)
        $owned.Add($copy)
        Unblock-File -LiteralPath $copy
    }
    $owned.Add((Join-Path $directory 'root.cer'))
    [IO.File]::WriteAllBytes((Join-Path $directory 'root.cer'), $root.RawData)
    Assert-WorkerStateTree $directory
    Write-Host ('Review this public key SHA-256 in the VERNIMP console: ' + $csr.Fingerprint)
    $secure = $null
    $code = $null
    try {
        if ($null -ne $fileCode) { $code = $fileCode; $fileCode = $null }
        elseif (!$adoption) {
            $secure = Read-Host 'Enrollment code (leave blank to request adoption)' -AsSecureString
            # The code goes from the SecureString into a holder object; it is never a PowerShell string.
            if ($secure.Length -gt 0) { $code = [Vernimp.Windows.Secret]::FromSecureString($secure) } else { $adoption = $true }
        }
        $body = @{ hostname = $HostName; receipt = $state.receipt; csr = [Convert]::ToBase64String($csr.Der) }
        # Without a code the server records an adoption request. Only an administrator's Adopt in Hosts activates it.
        if ($adoption) { $body.adoption = $true } else { $body.code = $code }
        if ($adoption) { Write-Host 'No code was given. Sending an adoption request for an administrator to review in Hosts.' }
        $answer = $null
        $SetupProgress.Outcome = 'unknown'
        try { $answer = Invoke-WorkerFirstRequest $context 'enrol' $body }
        catch {
            $clock = (Get-WorkerRequestFailure $context $_.Exception.Message) -ceq 'clock'
            $enrolmentFailure = switch -CaseSensitive ($_.Exception.Message) {
                'tls_certificate_root' { 'The TLS chain did not validate directly to the pinned installation root.' }
                'tls_certificate_name' { 'The server TLS name or CA name constraints did not match the worker URL.' }
                'tls_certificate_validity' { if ($clock) { 'The clock of this computer is behind the server''s. Correct the time.' } else { 'The server TLS certificate or pinned root is expired or not yet valid.' } }
                'tls_certificate_usage' { 'The server TLS certificate is not suitable for server authentication.' }
                'tls_certificate_missing' { 'The server did not present a TLS certificate.' }
                'transport_not_connected' { 'Could not connect to the worker listener.' }
                default { if ($context['NotSent']) { 'The connection to the worker listener was not established in time.' } else { '' } }
            }
            if ($enrolmentFailure -ne '') {
                $SetupProgress.Outcome = if (!$_.Exception.Message.StartsWith('tls_certificate_', [StringComparison]::Ordinal)) { 'connection' } elseif ($clock) { 'clock' } else { 'tls' }
                throw 'enrolment_not_sent'
            }
            $cleanup = $false # unknown whether the code was consumed; keep the receipt
            if ($adoption) { Write-Host 'Enrollment response not established. The worker will claim using the saved receipt; do not send another request.' }
            else { Write-Host 'Enrollment response not established. The worker will claim using the saved receipt; do not reuse the code.' }
        }
        if ($null -ne $answer) {
            if ($answer.Status -ne 202) {
                $SetupProgress.Status = [int]$answer.Status
                $SetupProgress.Outcome = 'refused'
                throw 'enrolment_refused'
            }
            $SetupProgress.Outcome = 'accepted'
            $cleanup = $false
            try { Save-WorkerPending $context $state $answer.Value } finally { Clear-WorkerSecrets $answer.Value }
        }
    } finally {
        if ($null -ne $code) { $code.Dispose() }
        if ($null -ne $secure) { $secure.Dispose() }
    }
    Install-WorkerTask $directory $context.Clock
    $lock.Dispose(); $lock = $null
    Start-WorkerTask
    Write-Host 'Check the console hostname, direct source IP and fingerprint before confirming. The worker can only claim an active certificate after confirmation.'
} catch {
    if ($_.Exception.Message -ceq 'worker_compile_policy') {
        Write-Host 'VERNIMP could not compile the Windows TLS support. Check AppLocker, WDAC and language-mode policy. No worker task or installation state was created.'
        exit 1
    }
    if ($existing) {
        foreach ($line in (Get-WorkerUpgradeAdvice $_.Exception.Message $directory)) { Write-Host $line }
        if ($compiled) { Write-Host ('Local mode now: ' + (Get-WorkerModeName $directory) + '.') }
        exit 1
    }
    if ($_.Exception.Message -ceq 'worker_code_file') {
        # Decided before anything was created.
        Write-Host 'The code file was refused. Use a local file on a drive path that only SYSTEM and Administrators can open, holding just the enrollment code. No changes were made.'
        exit 14
    }
    if ($_.Exception.Message -cin @('worker_mode_switches_conflict','worker_mode_change_cancelled','worker_mode_no_console','powershell_logging_active')) {
        # Decided before anything was created.
        Write-Host (Get-WorkerFailureText $_.Exception.Message)
        exit 1
    }
    if ($enrolmentFailure -ne '') { Write-Host ('Enrollment was not sent. ' + $enrolmentFailure) }
    $refused = $_.Exception.Message -ceq 'enrolment_refused'
    if ($refused -and $SetupProgress.Status -eq 403) { Write-Host 'The server refused this source address (HTTP 403). Check the device networks for this environment and the address the server sees.' }
    elseif ($refused -and $adoption) { Write-Host 'The server refused the adoption request. Check that adoption is enabled and review pending requests in Hosts.' }
    elseif ($refused) { Write-Host 'The server refused the code. Check in Hosts that the code is current and allows this DNS name.' }
    if ($cleanup) {
        try {
            if ($null -ne $key) { $key.Delete(); $key.Dispose(); $key = $null }
            if ($null -ne $lock) { $lock.Dispose(); $lock = $null }
            foreach ($path in $owned) { [IO.File]::Delete($path) }
            [IO.Directory]::Delete($directory)
            $SetupProgress.Cleaned = $true
            Write-Host 'No worker task was registered and new local state was removed. Correct the cause and rerun the installer.'
            if ($enrolmentFailure -ne '') { exit 20 }
            if ($refused) { exit 21 }
        } catch { Write-Host 'Local cleanup did not finish. Inspect the protected state before retrying. No worker task was registered.' }
    } else { Write-Host 'Installation did not finish. Check the URL, root fingerprint, code and permissions. If local state exists, inspect status and follow the recovery instructions before trying again.' }
    exit 1
} finally {
    if ($null -ne $fileCode) { $fileCode.Dispose() }
    if ($null -ne $operationLock) { $operationLock.Dispose() }
    if ($null -ne $key) { $key.Dispose() }
    if ($null -ne $root) { $root.Dispose() }
    if ($null -ne $lock) { $lock.Dispose() }
}
