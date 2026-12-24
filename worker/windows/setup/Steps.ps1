#Requires -Version 5.1
# Run in an in-process runspace. WizardData is supplied by the UI. No code
# passes through command arguments, process environments or temporary files.
# Unattended.ps1 dot-sources this file with -Phase Define for the functions only.
param([ValidateSet('Check', 'Enrol', 'Install', 'Update', 'Move', 'Return', 'AllowLdaps', 'RevokeLdaps', 'AllowAdcs', 'RevokeAdcs', 'Define')][string] $Phase)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
. "$PSScriptRoot/Windows.ps1"
. "$PSScriptRoot/Wire.ps1"
. "$PSScriptRoot/State.ps1"
. "$PSScriptRoot/Clock.ps1"

function Get-SetupInput($Fields, [string] $Folder) {
    $address = $Fields.Address.Trim().ToLowerInvariant()
    if (!$address.Contains('://')) { $address = 'https://' + $address }
    try { $origin = ConvertTo-WorkerOrigin $address }
    catch { throw 'Enter the address that VERNIMP shows for this setup, for example https://agents.example.com:9443.' }
    $name = $Fields.Name.Trim().ToLowerInvariant()
    try { Assert-WorkerDNS $name }
    catch { throw 'Enter the DNS name shown under Agents in the console, including the suffix. Use letters, digits, hyphens and dots.' }
    $fingerprint = ($Fields.Fingerprint -replace '[ :\-]', '').ToLowerInvariant()
    if ($fingerprint -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Enter the SHA-256 of the root certificate that VERNIMP shows for this setup. It has 64 digits, 0 to 9 and a to f.' }
    if (!$Fields['Configured']) {
        try { [void](Get-SetupSettings $origin.AbsoluteUri $fingerprint $Folder) }
        catch { throw (Get-SetupLoadFailure $origin.AbsoluteUri $_.Exception.Message) }
    }
    # Only the root that this setup wrote to its protected folder.
    $file = Join-Path $Folder 'vernimp-root.pem'
    try { $root = Read-WorkerRoot $file $fingerprint; $root.Dispose() }
    catch { throw 'The root certificate in this setup could not be verified. Download the setup again under Agents in VERNIMP.' }
    return @{ ServerUrl = $origin.AbsoluteUri; HostName = $name; RootFile = $file; RootFingerprint = $fingerprint }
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

# The console names its download after the server: VERNIMP-Setup_HOST_PORT_ROOT.exe, with the first 16 digits
# of the SHA-256 of the root (setupName in internal/httpapi/agent_setup.go). Browsers and Explorer add " (1)" or
# " - Copy" when that name is taken. Returns $null for every other name.
function Read-SetupName([string] $Program) {
    if ([IO.Path]::GetFileName($Program).ToLowerInvariant() -cmatch '\Avernimp-setup_([a-z0-9.-]{1,253})_([0-9]{1,5})_([0-9a-f]{16})(?: ?\([0-9]{1,3}\)| - \p{L}[\p{L} ]{0,30})*\.exe\z') {
        $name, $port, $root = $Matches[1], $Matches[2], $Matches[3]
        # The Windows form of an IPv6 address: a file name cannot hold colons.
        if ($name.EndsWith('.ipv6-literal.net')) { $name = '[' + $name.Substring(0, $name.Length - 17).Replace('-', ':') + ']' }
        try { return @{ ServerUrl = (ConvertTo-WorkerOrigin "https://${name}:$port").AbsoluteUri; Fingerprint = $root } } catch { }
    }
    return $null
}

# A download of the console: with a name for Read-SetupName, a damaged one, or VERNIMP-Setup-Manual.exe when the
# address is too long. A file vernimp-setup.json beside it can be left from another server, so it does not count.
function Test-SetupDownload([string] $Program) {
    $name = [IO.Path]::GetFileName($Program)
    return $name -like 'VERNIMP-Setup_*' -or $name -like 'VERNIMP-Setup-Manual*'
}

# Loads vernimp-setup.json from the server. The certificate of the server proves nothing here, and nothing is
# trusted because of it: address and root must be the ones asked for, and the whole SHA-256 of the root is
# compared by a person or given with /ROOTSHA256=. Every later request is pinned to that root.
function Get-SetupSettings([string] $ServerUrl, [string] $Root, [string] $Folder) {
    Initialize-WorkerTls
    $handler = [Net.Http.HttpClientHandler]::new()
    $client = [Net.Http.HttpClient]::new($handler)
    try {
        $handler.AllowAutoRedirect = $false
        $handler.UseProxy = $false
        $handler.UseCookies = $false
        $handler.SslProtocols = [Security.Authentication.SslProtocols]::Tls12
        $handler.ServerCertificateCustomValidationCallback = [Net.Http.HttpClientHandler]::DangerousAcceptAnyServerCertificateValidator
        $client.Timeout = [TimeSpan]::FromSeconds(20)
        $client.MaxResponseContentBufferSize = 32768
        try {
            $answer = $client.GetAsync([Uri]::new([Uri]$ServerUrl, '/worker/v1/setup/' + $Root.Substring(0, 16) + '.json')).GetAwaiter().GetResult()
            $bytes = $answer.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
        } catch { throw 'setup_unreachable' }
        if ([int]$answer.StatusCode -in @(404, 421)) { throw 'setup_unknown' }
        if ([int]$answer.StatusCode -ne 200) { throw 'setup_unreachable' }
    } finally { $client.Dispose() }
    $file = Join-Path $Folder 'vernimp-setup.json'
    [IO.File]::WriteAllBytes($file, $bytes)
    [IO.File]::Delete((Join-Path $Folder 'vernimp-root.pem')) # of an attempt before
    $configured = Read-SetupConfiguration $file $Folder
    if ($configured.ServerUrl -cne $ServerUrl -or !$configured.Fingerprint.StartsWith($Root, [StringComparison]::Ordinal)) { throw 'setup_unknown' }
    return $configured
}
function Get-SetupLoadFailure([string] $ServerUrl, [string] $Reason) {
    if ($Reason -ceq 'setup_unreachable') { return "This computer can't reach the VERNIMP server at $ServerUrl. Check the network, the name in DNS and the firewalls between them. Nothing was changed on this computer." }
    return "The server at $ServerUrl answers, but not with the root certificate that this setup expects. Compare the address and the SHA-256 with VERNIMP, or download the setup there again. Nothing was changed on this computer."
}

# Only locally defined outcomes and numeric statuses may reach the wizard.
function Get-SetupEnrollmentFailure([hashtable] $Result, [bool] $Adoption) {
    $request = if ($Adoption) { 'request to join' } else { 'code' }
    $retry = if ($Result['Cleaned'] -eq $true) { 'Then run setup again.' }
             else { 'Check local agent state before retrying. Cleanup did not finish.' }
    switch -CaseSensitive ($Result['Outcome']) {
        'local' {
            $hint = 'Setup stopped before sending a request. Check administrator rights, the local agent files and Windows Services.'
            if ($Result.ContainsKey('Cleaned')) { return "$hint $retry" }
            return $hint
        }
        'connection' { return "No request was sent. Check the worker HTTPS address, port and network connection. $retry" }
        'clock' { return "No request was sent. The clock of this computer is behind the server's. Correct the time. $retry" }
        'tls' { return "No request was sent. Check the server name, certificate validity and root fingerprint against the package from Agents. $retry" }
        'accepted' { return "The server accepted the $request, but local setup did not finish. Check Agents and follow Windows agent recovery. Do not enroll again." }
        'refused' {
            $status = [int]$Result['Status']
            $hint = switch ($status) {
                400 { 'Check the DNS name and use the setup package from this server.' }
                401 {
                    if ($Adoption) { 'Ask an administrator to check whether computers may ask to join this server.' }
                    else { 'Check the code, its expiration and the computer name under Agents in the console.' }
                }
                403 {
                    if ($Adoption) { 'Ask an administrator to check that the source IP seen by the server belongs to exactly one configured device network.' }
                    else { 'Check that the source IP seen by the server matches the address or environment assigned to this code.' }
                }
                409 { 'Check Agents for existing or pending requests for this computer.' }
                421 { 'Check the worker address against the package from Agents.' }
                429 { 'Wait a few minutes before trying again.' }
                503 { 'Check that the worker service is available.' }
                default { 'Check the worker connection and server history.' }
            }
            if ($status -ge 500) {
                return "The server returned HTTP $status for the $request. $hint Check Agents before trying again. Do not send a duplicate request."
            }
            return "The server refused the $request (HTTP $status). $hint $retry"
        }
        default {
            if ($Adoption) { return 'Setup could not confirm the request to join. Check Agents before trying again. Do not send a second request if this computer is already pending.' }
            return 'Setup could not confirm enrollment. Check Agents and the worker connection before trying again. Do not reuse the code if the request may have been sent.'
        }
    }
}

function Submit-SetupEnrolment($Fields, $Options, [hashtable] $Result = @{}) {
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
    $request = @{ SetupProgress = $Result }
    if ($Fields.Code.Length -eq 0) {
        $Fields.Code.Dispose()
        $Fields.Code = $null
        $request.RequestAdoption = $true
    }
    if ($Fields['CertificateRequests'] -eq $true) { $request.AllowCertificateRequests = $true }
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

# A service installed by unattended setup that still waits for Confirm or Adopt in Agents. Shows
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

# A domain controller is where the first LDAPS setup applies. Read only; any failure means no.
function Test-SetupDomainController {
    try { return (Get-Service -Name NTDS -ErrorAction Stop).Status -eq 'Running' } catch { return $false }
}

# The local consent to the first LDAPS setup (initialize_binding), offered only on an active agent
# service of a domain controller: the state it can take effect in. It is the same consent as
# Install-Worker -AllowLdapsInitialization, from the same functions. Returns $null when it does not
# apply. Reads only; never sets, extends or implies a consent.
function Get-SetupLdapsConsent([string] $Directory) {
    if (!(Test-SetupDomainController)) { return $null }
    Assert-WorkerStateTree $Directory -ServiceInstalled
    $identity = Read-WorkerIdentityState $Directory
    try {
        Assert-WorkerFingerprint $identity.public_key
        if ($identity.client -ceq '') { return $null }
        $result = @{ Step = 'Ldaps'; Key = $identity.public_key; Name = $identity.hostname; Address = $identity.origin }
        $root = $identity.root
    } finally { $identity.receipt.Dispose() }
    $result.RoleConsent = $true
    try { Assert-WorkerRoleConsent $Directory 'ldaps' } catch { $result.RoleConsent = $false }
    $until = Get-WorkerInitializeConsentUntil $Directory (& (New-WorkerClock).Utc)
    $result.Until = if ($null -ne $until) { ConvertTo-WorkerUtc $until } else { '' }
    $result.Warning = Get-WorkerInitializeWarning
    # Without local LDAPS delivery the consent could not take effect. That separate consent is given
    # with the installer from the Windows agent ZIP in Agents; these are the values it must repeat.
    $quote = { param([string] $Value) "'" + $Value.Replace("'", "''") + "'" }
    $result.DeliveryCommand = '.\Install-Worker.ps1 -ServerUrl ' + (& $quote $result.Address) + ' -HostName ' + (& $quote $result.Name) +
        ' -RootFile ' + (& $quote (Join-Path $Directory 'root.cer')) + ' -RootFingerprint ' + (& $quote $root) + ' -EnableDelivery'
    return $result
}

# Allows (typed INITIALIZE, 24 hours, never over a consent in force) or revokes that consent under the
# operation lock, as Install-Worker does. Every outcome returns the state read again afterwards.
function Set-SetupLdapsConsent([string] $Directory, [bool] $Allow, $Fields) {
    try { $lock = Open-WorkerOperationLock $Directory }
    catch {
        $state = Get-SetupLdapsConsent $Directory
        if ($null -ne $state) { $state.Message = 'The agent is running an operation. Nothing was changed. Try again in a minute.' }
        return $state
    }
    try {
        $state = Get-SetupLdapsConsent $Directory
        if ($null -eq $state) { return $null }
        if ($Allow) {
            if (!$state.RoleConsent) { $state.Message = 'Delivery to LDAPS is not allowed on this computer. Nothing was changed.'; return $state }
            if ($state.Until -cne '') { $state.Message = 'The first LDAPS setup is already allowed. Nothing was changed.'; return $state }
            if ([string]$Fields['Confirmation'] -cne 'INITIALIZE') { $state.Message = 'Type INITIALIZE in capital letters to allow the first LDAPS setup. Nothing was changed.'; return $state }
            Save-WorkerInitializeConsent $Directory (& (New-WorkerClock).Utc) 24
        } else { Remove-WorkerInitializeConsent $Directory }
    } finally { $lock.Dispose() }
    $state = Get-SetupLdapsConsent $Directory
    if ($null -ne $state) { $state.Changed = if ($Allow) { 'Allowed' } else { 'Revoked' } }
    return $state
}

# The local consent to certificate requests to Microsoft AD CS, shown when setup runs again on an
# active agent. It is the same consent as Install-Worker -AllowCertificateRequests.
function Get-SetupAdcsConsent([string] $Directory) {
    Assert-WorkerStateTree $Directory -ServiceInstalled
    $identity = Read-WorkerIdentityState $Directory
    try {
        Assert-WorkerFingerprint $identity.public_key
        if ($identity.client -ceq '') { return $null }
        return @{
            Step = 'Adcs'; Name = $identity.hostname; Address = $identity.origin; Allowed = Test-WorkerEnrollmentConsent $Directory
            LocalFile = [IO.File]::Exists((Join-Path $Directory 'adcs-operations.json')); Warning = Get-WorkerEnrollmentWarning
        }
    } finally { $identity.receipt.Dispose() }
}
function Set-SetupAdcsConsent([string] $Directory, [bool] $Allow) {
    try { $lock = Open-WorkerOperationLock $Directory }
    catch {
        $state = Get-SetupAdcsConsent $Directory
        if ($null -ne $state) { $state.Message = 'The agent is running an operation. Nothing was changed. Try again in a minute.' }
        return $state
    }
    try {
        if ($null -eq (Get-SetupAdcsConsent $Directory)) { return $null }
        if ($Allow) { Save-WorkerEnrollmentConsent $Directory } else { Remove-WorkerEnrollmentConsent $Directory }
    } finally { $lock.Dispose() }
    $state = Get-SetupAdcsConsent $Directory
    if ($null -ne $state) { $state.Changed = if ($Allow) { 'Allowed' } else { 'Revoked' } }
    return $state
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
# saved receipt until the host is confirmed or adopted in Agents.
function Install-SetupService {
    $start = [Diagnostics.ProcessStartInfo]::new((Join-Path $PSScriptRoot 'vernimp-agent.exe'), 'install')
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    # Access denied (5) for an administrator: Windows blocks this program, here or when its service starts.
    try { $process = [Diagnostics.Process]::Start($start) }
    catch {
        $cause = $_.Exception.GetBaseException()
        if ($cause -is [ComponentModel.Win32Exception] -and $cause.NativeErrorCode -eq 5) { throw 'service_blocked' }
        throw
    }
    try {
        $process.WaitForExit()
        if ($process.ExitCode -eq 5) { throw 'service_blocked' }
        if ($process.ExitCode -ne 0) { throw 'service_setup_failed' }
    } finally { $process.Dispose() }
}

$blocked = 'Windows refused to start the VERNIMP Agent: access denied. Microsoft Defender can be the reason: some of its rules block programs that are not signed and not widely known. If so, ask its administrator to allow the agent. VERNIMP says how under Agents, Install an agent, Nothing arrives.'

# What uninstalling the service keeps, or an installed service uses. Returns $null without a readable
# identity. Roots: every root that the agent's server can be known by. Reads only.
function Get-SetupKept([string] $Directory) {
    if (![IO.File]::Exists((Join-Path $Directory 'identity.json'))) { return $null }
    Initialize-WorkerTls
    try { $identity = Read-WorkerIdentityState $Directory } catch { return $null }
    try { return @{ Name = $identity.hostname; Address = $identity.origin; Roots = @(Get-WorkerRootFingerprints $identity) } }
    finally { $identity.receipt.Dispose() }
}

# A package of another server than the one this agent belongs to. The address alone can change and the
# root alone too, so both must differ.
function Test-SetupOtherServer($Kept, $Configured) {
    return $null -ne $Kept -and $null -ne $Configured -and $Configured.Fingerprint -cnotin $Kept.Roots -and
        ([Uri]$Configured.ServerUrl).Authority -cne ([Uri]$Kept.Address).Authority
}

# The name of a setup selects a root, by its first digits. When it is another one than this agent trusts now, setup
# cannot know why: it is of another server or customer, or the agent has not taken the new root of its own yet. It
# does that by itself, never from a setup.
function Test-SetupOtherRoot($Kept, [string] $Root) {
    return $null -ne $Kept -and !$Kept.Roots[-1].StartsWith($Root, [StringComparison]::Ordinal)
}

# Asks the server of this agent once whether it still accepts the key. $true only for its clear no: the
# computer was removed, its request rejected or expired, or its tenant is suspended.
function Test-SetupKeyRefused([string] $Directory) {
    $identity = $null; $context = $null
    try {
        Initialize-WorkerTls
        $identity = Read-WorkerIdentityState $Directory
        $context = @{ Origin = ConvertTo-WorkerOrigin $identity.origin; Root = Read-WorkerPinnedRoot $Directory $identity; Clock = New-WorkerClock; Client = $null; ClockOff = 0 }
        if ($identity.client -cne '') {
            $certs = Get-WorkerCertificates
            $context.Client = Find-WorkerCertificate $certs $identity.client
            foreach ($cert in $certs) { if (![Object]::ReferenceEquals($context.Client, $cert)) { $cert.Dispose() } }
            # The server checks the key before it reads this body, which it then refuses. So nothing is renewed.
            $answer = Invoke-WorkerRequest $context 'renew' @{ check = 'setup' }
        } else {
            $answer = Invoke-WorkerRequest $context 'claim' @{ receipt = $identity.receipt }
        }
        Clear-WorkerSecrets $answer.Value
        return $answer.Status -eq 401
    } catch { return $false }
    finally {
        if ($null -ne $context) { foreach ($part in @($context.Client, $context.Root)) { if ($null -ne $part) { $part.Dispose() } } }
        if ($null -ne $identity) { $identity.receipt.Dispose() }
    }
}

# Ends this computer's part in its former server: the service, the identity, its key and every local
# consent. Certificates in use stay. Returns what the agent had not settled.
function Remove-SetupWorker {
    if (Get-WorkerLocalService 'VERNIMPAgent') {
        $installed = [IO.Path]::Combine((Get-WorkerSystemFolder ProgramFiles), 'VERNIMP Agent', 'vernimp-agent.exe')
        $start = [Diagnostics.ProcessStartInfo]::new($installed, 'uninstall')
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $process = [Diagnostics.Process]::Start($start)
        try { $process.WaitForExit(); if ($process.ExitCode -ne 0) { throw 'service_removal_failed' } } finally { $process.Dispose() }
    }
    $global:LASTEXITCODE = 0
    $said = @(& "$PSScriptRoot/Uninstall-Worker.ps1" -Force 6>&1 | ForEach-Object { [string]$_ })
    if ($LASTEXITCODE -ne 0) { throw 'worker_removal_failed' }
    Clear-SetupMarker
    return (@($said | Where-Object { $_ -clike '*was not settled.*' }) -join ' ')
}

# Both versions when this setup has a newer agent than the installed one. Reads only.
function Get-SetupUpdate([string] $Packaged, [string] $Installed) {
    if (![IO.File]::Exists($Packaged) -or ![IO.File]::Exists($Installed)) { return $null }
    $found = foreach ($file in @($Packaged, $Installed)) {
        $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($file)
        @{ Number = [Version]::new($info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart); Text = [string]$info.ProductVersion }
    }
    if ($found[0].Number -le $found[1].Number) { return $null }
    return @{ Step = 'Update'; From = $found[1].Text; To = $found[0].Text }
}

# First tray start after interactive setup installed the service. Setup runs elevated, so it never
# starts the tray itself: it asks the signed-in user's own Explorer (the desktop shell window of this
# session) to run it, the supported way to start a program without setup's administrator token.
# Explorer runs Windows PowerShell hidden, which starts only the installed tray with the fixed
# argument "tray". The hidden hop avoids a console flash without hiding the tray's first window.
# No token, permission, account or registry value is changed. The sign-in entry stays the fallback.
function Initialize-SetupDesktop {
    if ('Vernimp.Setup.Desktop' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;
namespace Vernimp.Setup {
    [ComImport, Guid("85CB6900-4D95-11CF-960C-0080C7F4EE85"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
    interface IShellWindows {
        int Count { get; }
        [return: MarshalAs(UnmanagedType.IDispatch)] object Item(object index);
        [return: MarshalAs(UnmanagedType.IUnknown)] object NewEnum();
        void Register();
        void RegisterPending();
        void Revoke();
        void OnNavigate();
        void OnActivated();
        [return: MarshalAs(UnmanagedType.IDispatch)]
        object FindWindowSW(ref object location, ref object root, int windowClass, out int window, int options);
    }
    [ComImport, Guid("6D5140C1-7436-11CE-8034-00AA006009FA"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IShellServiceProvider {
        [return: MarshalAs(UnmanagedType.IUnknown)] object QueryService(ref Guid service, ref Guid id);
    }
    // Only the slot order matters for the placeholders before the one method called.
    [ComImport, Guid("000214E2-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IShellBrowser {
        void GetWindow(); void ContextSensitiveHelp(); void InsertMenusSB(); void SetMenuSB(); void RemoveMenusSB();
        void SetStatusTextSB(); void EnableModelessSB(); void TranslateAcceleratorSB(); void BrowseObject();
        void GetViewStateStream(); void GetControlWindow(); void SendControlMsg();
        IShellView QueryActiveShellView();
    }
    [ComImport, Guid("000214E3-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IShellView {
        void GetWindow(); void ContextSensitiveHelp(); void TranslateAccelerator(); void EnableModeless(); void UIActivate();
        void Refresh(); void CreateViewWindow(); void DestroyViewWindow(); void GetCurrentInfo(); void AddPropertySheetPages();
        void SaveViewState(); void SelectItem();
        [return: MarshalAs(UnmanagedType.IUnknown)] object GetItemObject(uint item, ref Guid id);
    }
    public static class Desktop {
        [DllImport("user32.dll")] static extern IntPtr GetShellWindow();
        [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool ProcessIdToSessionId(uint process, out uint session);
        [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, uint process);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr OpenMutexW(uint access, bool inherit, string name);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetTokenInformation(IntPtr token, int kind, IntPtr data, int length, out int needed);
        [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSQuerySessionInformationW(IntPtr server, uint session, int kind, out IntPtr data, out int length);
        [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr data);

        // 1: the named object exists in this session, also when this account may not open it.
        // 0: it does not exist. -1: unknown.
        public static int ObjectState(string name) {
            IntPtr handle = OpenMutexW(0x00100000, false, name);
            if (handle != IntPtr.Zero) { CloseHandle(handle); return 1; }
            int error = Marshal.GetLastWin32Error();
            return error == 5 ? 1 : error == 2 ? 0 : -1;
        }
        public static long Session(uint process) {
            uint session;
            return ProcessIdToSessionId(process, out session) ? (long)session : -1L;
        }
        public static uint ShellProcess() {
            IntPtr window = GetShellWindow();
            uint process = 0;
            if (window != IntPtr.Zero) GetWindowThreadProcessId(window, out process);
            return process;
        }
        // Mandatory integrity level of a process, read without duplicating its token.
        // -1: this account may not query it (the shell belongs to another account).
        public static int Integrity(uint process) {
            IntPtr handle = OpenProcess(0x1000, false, process);
            if (handle == IntPtr.Zero) {
                if (Marshal.GetLastWin32Error() == 5) return -1;
                throw new InvalidOperationException("shell_process");
            }
            try {
                IntPtr token;
                if (!OpenProcessToken(handle, 0x0008, out token)) {
                    if (Marshal.GetLastWin32Error() == 5) return -1;
                    throw new InvalidOperationException("shell_token");
                }
                try {
                    int needed;
                    GetTokenInformation(token, 25, IntPtr.Zero, 0, out needed);
                    if (needed <= 0 || needed > 4096) throw new InvalidOperationException("shell_integrity");
                    IntPtr data = Marshal.AllocHGlobal(needed);
                    try {
                        if (!GetTokenInformation(token, 25, data, needed, out needed)) throw new InvalidOperationException("shell_integrity");
                        IntPtr sid = Marshal.ReadIntPtr(data);
                        int count = Marshal.ReadByte(sid, 1);
                        if (count < 1) throw new InvalidOperationException("shell_integrity");
                        return Marshal.ReadInt32(sid, 8 + 4 * (count - 1));
                    } finally { Marshal.FreeHGlobal(data); }
                } finally { CloseHandle(token); }
            } finally { CloseHandle(handle); }
        }
        // 5: user name, 7: domain of the account signed in to this session.
        public static string SessionAccount(int kind) {
            IntPtr data; int length;
            if (!WTSQuerySessionInformationW(IntPtr.Zero, 0xFFFFFFFF, kind, out data, out length)) throw new InvalidOperationException("session_account");
            try { return Marshal.PtrToStringUni(data); } finally { WTSFreeMemory(data); }
        }
        // Asks the desktop's own Explorer to run one program. A hung shell cannot hold setup:
        // false means no answer within the limit. The request may still be carried out later.
        public static bool Launch(uint shell, string file, string arguments, string directory, int milliseconds) {
            Exception failure = null;
            Thread worker = new Thread(() => {
                try { Execute(shell, file, arguments, directory); } catch (Exception e) { failure = e; }
            });
            worker.IsBackground = true;
            worker.SetApartmentState(ApartmentState.STA);
            worker.Start();
            if (!worker.Join(milliseconds)) return false;
            if (failure != null) throw new InvalidOperationException("shell_launch", failure);
            return true;
        }
        static void Execute(uint shell, string file, string arguments, string directory) {
            object windows = null, desktop = null, browser = null, view = null, folder = null, application = null;
            try {
                windows = Activator.CreateInstance(Type.GetTypeFromCLSID(new Guid("9BA05972-F6A8-11CF-A442-00A0C90A8F39"), true));
                object location = 0, root = null;
                int window;
                desktop = ((IShellWindows)windows).FindWindowSW(ref location, ref root, 8, out window, 1);
                uint owner = 0;
                GetWindowThreadProcessId(new IntPtr(window), out owner);
                if (desktop == null || owner != shell) throw new InvalidOperationException("shell_changed");
                Guid service = new Guid("4C96BE40-915C-11CF-99D3-00AA004AE837"), browserId = typeof(IShellBrowser).GUID;
                browser = ((IShellServiceProvider)desktop).QueryService(ref service, ref browserId);
                view = ((IShellBrowser)browser).QueryActiveShellView();
                Guid dispatch = new Guid("00020400-0000-0000-C000-000000000046");
                folder = ((IShellView)view).GetItemObject(0, ref dispatch);
                application = folder.GetType().InvokeMember("Application", BindingFlags.GetProperty, null, folder, null);
                application.GetType().InvokeMember("ShellExecute", BindingFlags.InvokeMethod, null, application,
                    new object[] { file, arguments, directory, "open", 0 });
            } finally {
                foreach (object item in new object[] { application, folder, view, browser, desktop, windows }) {
                    if (item != null && Marshal.IsComObject(item)) Marshal.ReleaseComObject(item);
                }
            }
        }
    }
}
'@
}

# The tray's single-instance mutex, created by internal/agent in each signed-in session.
function Get-SetupTrayState { Initialize-SetupDesktop; return [Vernimp.Setup.Desktop]::ObjectState('Local\VERNIMPAgentTray') }

# Fixed installed path from the 64-bit Program Files folder. Only characters that need no quoting.
function Get-SetupTrayPath {
    $path = [IO.Path]::Combine((Get-WorkerSystemFolder ProgramFiles), 'VERNIMP Agent', 'tray', 'vernimp-agent.exe')
    if ($path -cnotmatch '\A[A-Za-z]:\\[A-Za-z0-9 ._()~\\-]+\z') { throw 'tray_path' }
    foreach ($item in @([IO.FileInfo]::new($path), [IO.DirectoryInfo]::new([IO.Path]::GetDirectoryName($path)))) {
        if (!$item.Exists -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'tray_missing' }
    }
    return $path
}

function Get-SetupDesktopFacts {
    Initialize-SetupDesktop
    $shell = [Vernimp.Setup.Desktop]::ShellProcess()
    $facts = @{ Session = [Vernimp.Setup.Desktop]::Session([uint32]$PID); Shell = $shell; ShellSession = -1; Integrity = -1 }
    if ($shell -ne 0) {
        $facts.ShellSession = [Vernimp.Setup.Desktop]::Session($shell)
        $facts.Integrity = [Vernimp.Setup.Desktop]::Integrity($shell)
    }
    return $facts
}

# For another account's Explorer, which this account may not inspect: with UAC on, Explorer runs
# without administrator rights, except for the built-in Administrator outside admin approval mode.
function Test-SetupShellFiltered {
    $policy = 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $uac = [Microsoft.Win32.Registry]::GetValue($policy, 'EnableLUA', $null)
    if ($null -ne $uac -and $uac -ne 1) { return $false }
    if ([Microsoft.Win32.Registry]::GetValue($policy, 'FilterAdministratorToken', $null) -eq 1) { return $true }
    $domain = [Vernimp.Setup.Desktop]::SessionAccount(7)
    $user = [Vernimp.Setup.Desktop]::SessionAccount(5)
    if (!$user) { return $false }
    # A domain or cloud account is never this computer's built-in Administrator.
    if ($domain -ine [Environment]::MachineName) { return $true }
    $sid = [Security.Principal.NTAccount]::new($domain, $user).Translate([Security.Principal.SecurityIdentifier])
    return $sid.Value -notmatch '-500\z'
}

# The Explorer of this interactive session, if it runs without administrator rights. Otherwise 0.
function Get-SetupTrayShell {
    $facts = Get-SetupDesktopFacts
    if ($facts.Session -le 0 -or $facts.Shell -eq 0 -or $facts.ShellSession -ne $facts.Session) { return 0 }
    if ($facts.Integrity -ge 0) {
        # Medium or lower. High and System mean an elevated shell: never start the tray from it.
        if ($facts.Integrity -lt 0x3000) { return $facts.Shell }
        return 0
    }
    if (Test-SetupShellFiltered) { return $facts.Shell }
    return 0
}

function Invoke-SetupDesktopLaunch([uint32] $Shell, [string] $File, [string] $Arguments, [string] $Directory) {
    Initialize-SetupDesktop
    return [Vernimp.Setup.Desktop]::Launch($Shell, $File, $Arguments, $Directory, 10000)
}

# Tries once and never throws: the installation stands whatever happens here, and nothing retries.
# Started: the tray was not running, setup asked Explorer and then saw the tray's own marker.
# Running: already running, nothing started. NoDesktop: no suitable non-elevated shell, nothing
# started. Unconfirmed: asked, not seen in time. Failed: not asked, or the request failed.
function Start-SetupTray([double] $Limit = 10) {
    $result = @{ Tray = 'Failed' }
    try {
        $tray = Get-SetupTrayPath
        $result.TrayCommand = '"' + $tray + '" tray'
        $state = Get-SetupTrayState
        if ($state -eq 1) { return @{ Tray = 'Running' } }
        if ($state -ne 0) { return $result }
        $shell = Get-SetupTrayShell
        if ($shell -eq 0) { return @{ Tray = 'NoDesktop' } }
        $system = [Environment]::SystemDirectory
        $hostFile = [IO.Path]::Combine($system, 'WindowsPowerShell', 'v1.0', 'powershell.exe')
        if ($hostFile -cnotmatch '\A[A-Za-z]:\\[A-Za-z0-9 ._()~\\-]+\z') { return $result }
        $folder = [IO.Path]::GetDirectoryName($tray)
        # Fixed text plus the two validated paths in single quotes. No setup data or user input.
        $arguments = "-NoLogo -NoProfile -NonInteractive -Command `"Start-Process -FilePath '$tray' -ArgumentList 'tray' -WorkingDirectory '$folder' -NoNewWindow`""
        # A shell that does not answer in time may still run the request later: report it as unconfirmed.
        try { [void](Invoke-SetupDesktopLaunch $shell $hostFile $arguments $system) } catch { return $result }
        $result.Tray = 'Unconfirmed'
        $clock = New-WorkerClock
        do {
            if ((Get-SetupTrayState) -eq 1) { return @{ Tray = 'Started' } }
            & $clock.Wait 1
        } while ((& $clock.Elapsed) -lt $Limit)
        if ((Get-SetupTrayState) -eq 1) { return @{ Tray = 'Started' } }
        return $result
    } catch { return $result }
}

function Add-SetupTrayResult([hashtable] $Result) {
    $tray = Start-SetupTray
    foreach ($key in $tray.Keys) { $Result[$key] = $tray[$key] }
    # Completion screens explain when the first LDAPS setup of a domain controller can be allowed.
    $Result.DomainController = Test-SetupDomainController
    return $Result
}
if ($Phase -eq 'Define') { return }

# Store only the public key fingerprint. If setup is closed during approval,
# only a worker created by this wizard can resume. Never replay enrolment.
$failure = 'Check that you have administrator rights, Windows Server 2019 or later, .NET Framework 4.8 and permission to run Windows PowerShell scripts.'
try {
    Assert-WorkerAdmin
    Assert-WorkerRuntime
    Assert-WorkerInstallationPolicy
    # The name comes first: a file vernimp-setup.json beside this setup can be left from an older download.
    $named = if ($Phase -ceq 'Check' -and $WizardData['Program']) { Read-SetupName $WizardData.Program }
    $download = $Phase -ceq 'Check' -and (Test-SetupDownload $WizardData['Program'])
    $beside = if ($Phase -ceq 'Check' -and !$download) { $WizardData['SetupFile'] }
    $directory = Get-WorkerDirectory
    $failure = 'An installation already exists or could not be verified. Use Agents to check the agent or review recovery in the Windows agent guide.'
    $recovery = 'Check Windows Services and the identity in Agents. If service or tray setup was interrupted, use the matching support ZIP and follow Windows agent recovery. Do not enroll again.'
    # A download that does not know its server only sets up a computer that never had an agent.
    if ($download -and !$named -and ((Get-WorkerLocalService 'VERNIMPAgent') -or (Test-Path -LiteralPath $directory -ErrorAction Stop) -or (Get-OwnedWorkerTask $directory))) {
        return @{ Step = 'Failure'; Message = "This computer has or had a VERNIMP agent. The name of this setup does not say which server it is for, so nothing was changed.`r`n`r`nTo update the agent, open this computer in VERNIMP under Systems, Agents.`r`n`r`nTo connect it anew, use the setup that has the address of the server in its name, or VERNIMP-Setup.exe with the file vernimp-setup.json of the server beside it." }
    }
    if ($Phase -cin @('Check', 'Move') -and ($kept = Get-SetupKept $directory)) {
        # The package can name another server, for example after the former one was replaced.
        $configured = $WizardData['Configured']
        # Without usable settings of its own server, setup shows this computer's own agent.
        if ($named) {
            if (Test-SetupOtherRoot $kept $named.Fingerprint) { return @{ Step = 'Other'; Address = $kept.Address; Root = $kept.Roots[-1]; Server = $named.ServerUrl; SetupRoot = $named.Fingerprint } }
            try { $configured = Get-SetupSettings $named.ServerUrl $named.Fingerprint $PSScriptRoot } catch { $configured = $null }
        } elseif ($beside) {
            try { $configured = Read-SetupConfiguration $beside $PSScriptRoot } catch { $configured = $null }
        }
        $other = Test-SetupOtherServer $kept $configured
        if ($Phase -ceq 'Move') {
            if (!$other -and !(Test-SetupKeyRefused $directory)) { throw 'identity_changed' }
            $failure = 'The former agent could not be removed completely, so this computer was not connected. Run setup again to continue. Certificates in use were not changed.'
            $open = Remove-SetupWorker
            return @{ Step = 'Connect'; Name = $kept.Name; Configured = $configured; Message = $open }
        }
        if ($other) { return @{ Step = 'Move'; Name = $kept.Name; From = $kept.Address; Configured = $configured } }
        if ($Phase -ceq 'Check' -and (Test-SetupKeyRefused $directory)) { return @{ Step = 'Again'; Name = $kept.Name; Address = $kept.Address; Configured = $configured } }
    }
    if (Get-WorkerLocalService 'VERNIMPAgent') {
        $failure = "The service already exists. $recovery"
        $updated = ''
        if ($Phase -cin @('Check', 'Update')) {
            $update = Get-SetupUpdate (Join-Path $PSScriptRoot 'vernimp-agent.exe') ([IO.Path]::Combine((Get-WorkerSystemFolder ProgramFiles), 'VERNIMP Agent', 'vernimp-agent.exe'))
            if ($null -ne $update) {
                if ($Phase -ceq 'Check') { return $update }
                # The service, the identity and the local consents stay.
                $failure = 'The update did not finish. Check in Windows Services that VERNIMP Agent is running, then run setup again. This computer keeps its identity.'
                Install-SetupService
                $updated = $update.To
                $failure = "The agent was updated to version $updated. Setup could not show its state. Check the agent in Agents."
            }
            $Phase = 'Check'
        }
        if ($Phase -eq 'Check') {
            # After unattended setup: show the fingerprint while the host waits in Agents.
            Initialize-WorkerTls
            try { $waiting = Get-SetupServiceIdentity $directory }
            catch {
                # An active service offers its local consents: the first LDAPS setup on a domain
                # controller, and certificate requests to AD CS everywhere else.
                # Every other service state keeps the failure above.
                if ([string]$_.Exception.Message -cne 'service_identity_active') { throw }
                $ldaps = Get-SetupLdapsConsent $directory
                if ($null -ne $ldaps) { $ldaps.Updated = $updated; return $ldaps }
                $adcs = Get-SetupAdcsConsent $directory
                if ($null -eq $adcs) { throw }
                $adcs.Updated = $updated
                return $adcs
            }
            $waiting.Step = 'Waiting'
            $waiting.Updated = $updated
            $waiting.DomainController = Test-SetupDomainController
            return $waiting
        }
        if ($Phase -cin @('AllowLdaps', 'RevokeLdaps')) {
            $failure = 'Setup could not change the local consent to the first LDAPS setup. Check the agent in Agents and Windows Services, then run setup again.'
            Initialize-WorkerTls
            $ldaps = Set-SetupLdapsConsent $directory ($Phase -ceq 'AllowLdaps') $WizardData
            if ($null -eq $ldaps) { throw 'ldaps_consent_not_applicable' }
            return $ldaps
        }
        if ($Phase -cin @('AllowAdcs', 'RevokeAdcs')) {
            $failure = 'Setup could not change whether this computer may request certificates. Check the agent in Agents and Windows Services, then run setup again.'
            Initialize-WorkerTls
            $adcs = Set-SetupAdcsConsent $directory ($Phase -ceq 'AllowAdcs')
            if ($null -eq $adcs) { throw 'adcs_consent_not_applicable' }
            return $adcs
        }
        throw 'existing_service'
    }
    if ($Phase -cnotin @('Check', 'Enrol', 'Install', 'Return')) { throw 'unexpected_phase' }
    $existing = Test-Path -LiteralPath $directory -ErrorAction Stop
    # Uninstalling keeps the identity. Without an enrollment task, only the service is missing.
    if ($existing -and $Phase -cin @('Check', 'Return') -and !(Get-OwnedWorkerTask $directory) -and ($kept = Get-SetupKept $directory)) {
        if ($Phase -ceq 'Check') { return @{ Step = 'Return'; Name = $kept.Name; Address = $kept.Address } }
        $failure = 'The Windows service could not be installed. This computer keeps its identity. Run setup again.'
        Install-SetupService
        return (Add-SetupTrayResult @{ Step = 'Done' })
    }
    if ($Phase -ceq 'Return') { throw 'identity_changed' }
    if (!$existing -and $Phase -eq 'Check') {
        if (Get-OwnedWorkerTask $directory) { throw 'existing_task' }
        $result = @{ Step = 'Connect'; Name = Get-WorkerLocalFqdn }
        if ($named) {
            try { $result.Configured = Get-SetupSettings $named.ServerUrl $named.Fingerprint $PSScriptRoot }
            catch { return @{ Step = 'Unreachable'; Message = Get-SetupLoadFailure $named.ServerUrl $_.Exception.Message } }
        } elseif ($beside) {
            # Setup has settings. Never fall back to manual entry when it is unusable.
            $failure = 'The server settings of this setup could not be used. Download the setup again under Agents in VERNIMP. If a file vernimp-setup.json is beside it, delete that file first.'
            $result.Configured = Read-SetupConfiguration $beside $PSScriptRoot
        }
        return $result
    }
    Initialize-WorkerTls
    if ($Phase -eq 'Enrol') {
        if ($existing) { throw 'existing_worker' }
        if ($WizardData['Configured'] -and $WizardData['RootConfirmed'] -ne $true) { return @{ Step = 'Correct'; Message = 'Confirm that the root fingerprint matches the one from a trusted source. No request was sent.' } }
        try { $options = Get-SetupInput $WizardData $PSScriptRoot }
        catch { return @{ Step = 'Correct'; Message = $_.Exception.Message } }
        # A blank code is an adoption request. A typed code must be complete before anything is sent.
        $adoption = $WizardData.Code.Length -eq 0
        if (!$adoption) {
            try { $validated = [Vernimp.Windows.Secret]::FromSecureString($WizardData.Code); $validated.Dispose() }
            catch { return @{ Step = 'Correct'; Message = 'Enter the complete code from Agents, or clear the field to ask without a code. No request was sent.' } }
        }
        $progress = @{}
        try { Submit-SetupEnrolment $WizardData $options $progress }
        catch { return @{ Step = 'Failure'; Message = Get-SetupEnrollmentFailure $progress $adoption } }
        $failure = Get-SetupEnrollmentFailure $progress $adoption
        $identity = Get-SetupIdentity $directory
        Set-SetupMarker $identity.Key $adoption
        $identity.Adoption = $adoption
        if ($adoption) {
            # Like unattended setup: install the service now. It keeps claiming with the saved
            # receipt and finishes in the background once an administrator adopts this computer,
            # so setup can be closed immediately. The marker stays if the service did not install,
            # so reopening setup resumes this request instead of sending another one.
            try { Install-SetupService }
            catch {
                $identity.Step = 'Review'
                $identity.ServiceFailed = if ($_.Exception.Message -ceq 'service_blocked') { $blocked + ' Then choose Install service. Do not send a second request.' }
                    else { 'The Windows service could not be installed. Choose Install service to try again. Do not send a second request.' }
                return $identity
            }
            try { Clear-SetupMarker } catch { }
            $identity.Step = 'Submitted'
            return (Add-SetupTrayResult $identity)
        }
    } else {
        $identity = Get-SetupIdentity $directory
        $saved = Get-SetupMarker
        $pending = $saved.Key
        $identity.Adoption = $saved.Adoption
        $reviewed = if ($Phase -eq 'Install') { $WizardData.Key } else { $identity.Key }
        $failure = 'This worker is not linked to this setup. Check its fingerprint in Agents. For an interrupted setup, follow Windows agent recovery with the matching support ZIP. Do not enroll again.'
        $ready = Test-SetupTransition $identity $pending $reviewed
        if ($Phase -eq 'Install') {
            # A code enrollment installs the service after confirmation. An adoption request
            # installs it while still pending; the service finishes claiming in the background.
            if (!$ready -and !$identity.Adoption) { return @{ Step = 'Pending' } }
            $failure = "Service setup did not finish. $recovery"
            Install-SetupService
            Clear-SetupMarker
            # Once per successful install in this window. Its outcome never changes the step.
            if (!$ready) { $identity.Step = 'Submitted'; return (Add-SetupTrayResult $identity) }
            return (Add-SetupTrayResult @{ Step = 'Done' })
        }
    }
    $identity.Step = 'Review'
    return $identity
} catch {
    if ($_.Exception.Message -ceq 'service_blocked') { $failure = $blocked + ' Then run setup again. It goes on from here.' }
    return @{ Step = 'Failure'; Message = $failure }
}
