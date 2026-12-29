#Requires -Version 5.1
# Run in an in-process runspace. WizardData is supplied by the UI. No code
# passes through command arguments, process environments or temporary files.
# Unattended.ps1 dot-sources this file with -Phase Define for the functions only.
param([ValidateSet('Server', 'Check', 'Enrol', 'Install', 'Look', 'Update', 'SetAside', 'Return', 'ShowRelease', 'ConfirmRelease', 'Release', 'AllowLdaps', 'RevokeLdaps', 'AllowAdcs', 'RevokeAdcs', 'AllowDelivery', 'RevokeDelivery', 'ShowLdaps', 'ShowAdcs', 'ShowDelivery', 'Define')][string] $Phase)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
. "$PSScriptRoot/Windows.ps1"
. "$PSScriptRoot/Wire.ps1"
. "$PSScriptRoot/State.ps1"
. "$PSScriptRoot/Clock.ps1"

# The two values that a person copied from the console.
function Read-SetupInput($Fields) {
    $address = $Fields.Address.Trim().ToLowerInvariant()
    if (!$address.Contains('://')) { $address = 'https://' + $address }
    try { $origin = ConvertTo-WorkerOrigin $address }
    catch { throw 'Enter the address that VERNIMP shows for this setup, for example https://agents.example.com:9443.' }
    $fingerprint = ($Fields.Fingerprint -replace '[ :\-]', '').ToLowerInvariant()
    if ($fingerprint -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Enter the SHA-256 of the root certificate that VERNIMP shows for this setup. It has 64 digits, 0 to 9 and a to f.' }
    return @{ ServerUrl = $origin.AbsoluteUri; Fingerprint = $fingerprint; Typed = $true }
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
    # This first response is not yet authenticated. Only suggest a clock
    # check, never set the time or make a trust decision from this header.
    $date = $answer.Headers.Date
    if ($null -ne $date) {
        $configured.ClockWarning = [Math]::Abs(((& (New-WorkerClock).Utc) - $date.UtcDateTime).TotalSeconds) -gt 300
    }
    return $configured
}
# A computer without an agent: loads the settings of the server for the comparison. Typed values can be corrected.
function Get-SetupConnect($Server, [string] $Name) {
    try { return @{ Step = 'Connect'; Name = $Name; Server = Get-SetupSettings $Server.ServerUrl $Server.Fingerprint $PSScriptRoot } }
    catch { return @{ Step = $(if ($Server['Typed']) { 'Ask' } else { 'Unreachable' }); Message = Get-SetupLoadFailure $Server.ServerUrl $_.Exception.Message } }
}
function Get-SetupLoadFailure([string] $ServerUrl, [string] $Reason) {
    if ($Reason -ceq 'setup_unreachable') { return "This computer can't reach the VERNIMP server at $ServerUrl. Check the agent port in Systems > Agents > Install an agent, DNS and outbound HTTPS. Then try again. Nothing was changed on this computer." }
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
        'connection' { return "No request was sent. Check the agent address, port and network connection. $retry" }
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
                421 { 'Check the agent address against the one in VERNIMP.' }
                429 { 'Wait a few minutes before trying again.' }
                503 { 'Check that the server is available.' }
                default { 'Check the connection of the agent and the history in VERNIMP.' }
            }
            if ($status -ge 500) {
                return "The server returned HTTP $status for the $request. $hint Check Agents before trying again. Do not send a duplicate request."
            }
            return "The server refused the $request (HTTP $status). $hint $retry"
        }
        default {
            if ($Adoption) { return 'Setup could not confirm the request to join. Check Agents before trying again. Do not send a second request if this computer is already pending.' }
            return 'Setup could not confirm enrollment. Check Agents and the connection of the agent before trying again. Do not reuse the code if the request may have been sent.'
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

# The agent writes its identity again only when the server has taken the request and when it was confirmed. The page
# that waits looks at the time of the file, so this is read before the file: a change in between is never missed.
function Get-SetupWatch([string] $Directory) {
    $file = Join-Path $Directory 'identity.json'
    return @{ File = $file; Time = [IO.File]::GetLastWriteTimeUtc($file) }
}

function Get-SetupIdentity([string] $Directory, [string] $Outcome = '') {
    Assert-WorkerStateTree $Directory
    if ((Get-WorkerModeName $Directory) -cne 'read-only' -or !(Get-OwnedWorkerTask $Directory)) { throw 'other_installation' }
    $watch = Get-SetupWatch $Directory
    $identity = Read-WorkerIdentityState $Directory
    try {
        Assert-WorkerFingerprint $identity.public_key
        # A 202 in this run or an ID saved by enrolment or a later claim proves receipt.
        # A locally generated receipt alone says nothing about delivery.
        return @{ Key = $identity.public_key; Name = $identity.hostname; Address = $identity.origin; Ready = [bool]$identity.client; Sent = $Outcome -ceq 'accepted' -or [bool]$identity.id; Watch = $watch }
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
    $watch = Get-SetupWatch $Directory
    $identity = Read-WorkerIdentityState $Directory
    try {
        Assert-WorkerFingerprint $identity.public_key
        if ($identity.client -cne '' -or $identity.receipt.IsEmpty) { throw 'service_identity_active' }
        return @{ Key = $identity.public_key; Name = $identity.hostname; Address = $identity.origin; Sent = [bool]$identity.id; Watch = $watch }
    } finally { $identity.receipt.Dispose() }
}

# A domain controller is where the first LDAPS setup applies. Read only; any failure means no.
function Test-SetupDomainController {
    try { return (Get-Service -Name NTDS -ErrorAction Stop).Status -eq 'Running' } catch { return $false }
}

# What this computer says about deliveries to its Windows services, on an active agent service.
# Stopped: the agent changes none of them, whatever VERNIMP selects. Allowed: the services of the
# local permission. Neither: the selection in VERNIMP counts, which setup can't see. Returns $null when it does
# not apply. Reads only.
function Get-SetupDeliveryConsent([string] $Directory) {
    Assert-WorkerStateTree $Directory -ServiceInstalled
    $identity = Read-WorkerIdentityState $Directory
    try {
        Assert-WorkerFingerprint $identity.public_key
        if ($identity.client -ceq '') { return $null }
        $result = @{ Step = 'Delivery'; Key = $identity.public_key; Name = $identity.hostname; Address = $identity.origin; Allowed = $true }
    } finally { $identity.receipt.Dispose() }
    $result.DomainController = Test-SetupDomainController
    $result.Stopped = Test-WorkerRoleBlock $Directory
    try { Assert-WorkerRoleConsent $Directory 'ldaps' } catch { $result.Allowed = $false }
    $result.Held = !$result.Stopped -and !$result.Allowed -and (Test-SetupHeldFile (Join-Path $Directory 'delivery-consent.json'))
    $result.LocalFile = [IO.File]::Exists((Join-Path $Directory 'adcs-operations.json'))
    # A stop withdraws these two, so one of them beside a stop is a stop that did not finish.
    if ($result.Stopped -and @('delivery-consent.json', 'initialize-consent.json' | Where-Object { [IO.File]::Exists((Join-Path $Directory $_)) }).Count) { Set-SetupUnfinished $result }
    # The next page: the first LDAPS setup is for domain controllers, and not while delivery is stopped.
    $result.Other = if ($result.Stopped -or !$result.DomainController) { 'ShowAdcs' } else { 'ShowLdaps' }
    return $result
}

# What another program keeps closed can still count for the agent, so its page does not call it not allowed.
function Test-SetupHeldFile([string] $Path) {
    if (![IO.File]::Exists($Path)) { return $false }
    try { [IO.File]::OpenRead($Path).Dispose(); return $false } catch [IO.FileNotFoundException] { return $false } catch { return $true }
}

# Stopping can be repeated until everything is withdrawn. Nothing has to be allowed for that.
function Set-SetupUnfinished($State) {
    $State.Unfinished = $true
    $State.Message = 'Delivery is stopped, but a permission of this computer could not be withdrawn yet' +
        $(if ($State.DomainController) { ', for example the one for the first LDAPS setup or for certificate requests' }) + '. Choose Stop delivery again in a minute.'
}

# A decision is about the agent on the page. Setup can stay open while the computer gets another one.
function Test-SetupOtherAgent($State, $Fields) {
    if ([string]$Fields['Key'] -ceq $State.Key) { return $false }
    $State.Message = 'The agent of this computer is no longer the one that this page showed. Check the computer and the address, then decide again. Nothing was changed.'
    return $true
}

# Allows or withdraws it the way Install-Worker -EnableDelivery and -ReadOnly do on a computer with the agent
# service, with the same functions. Withdrawing also ends the two other permissions of this computer, and works
# while PowerShell records. The consent is written before a local stop is lifted: a failure in between allows nothing.
function Set-SetupDeliveryConsent([string] $Directory, [bool] $Allow, $Fields) {
    try { $lock = Open-WorkerOperationLock $Directory }
    catch {
        $state = Get-SetupDeliveryConsent $Directory
        if ($null -ne $state) { $state.Message = 'The agent is running an operation. Nothing was changed. Try again in a minute.' }
        return $state
    }
    $done = $false; $left = $true
    try {
        $state = Get-SetupDeliveryConsent $Directory
        if ($null -eq $state) { return $null }
        if (Test-SetupOtherAgent $state $Fields) { return $state }
        if ($Allow) {
            if ([string]$Fields['Confirmation'] -cne 'ENABLE') { $state.Message = 'Type ENABLE in capital letters to allow delivery. Nothing was changed.'; return $state }
            if ((Get-WorkerLoggingRefusal (Get-WorkerInstallerLoggingPolicy)) -cne '') {
                $state.Message = 'Delivery can''t be allowed while Module Logging or Transcription of PowerShell is on for this computer, or setup can''t read whether it is. They could record what the agent does. Turn them off in Group Policy or in the settings of PowerShell 7, then try again. Nothing was changed.'
                return $state
            }
            # A permission for the first LDAPS setup from before the stop must not come back with this one.
            if ($state.Stopped) {
                try { Remove-WorkerInitializeConsent $Directory } catch { $state.Message = 'An earlier permission for the first LDAPS setup could not be withdrawn, because another program uses its file. Delivery stays stopped. Try again in a minute.'; return $state }
            }
        }
        try {
            if ($Allow) {
                Save-WorkerRoleConsent $Directory
                [IO.File]::Delete((Join-Path $Directory 'roles-disabled'))
            } else {
                # Stopping again only withdraws what was left.
                if (!$state.Stopped) { Write-WorkerText (Join-Path $Directory 'roles-disabled') 'disabled' }
                # A scheduled task left from before the service has a mode of its own. Neither keeps the other
                # from being done.
                try { Remove-WorkerHostConsent $Directory; $left = $false }
                finally { if ($null -ne (Get-OwnedWorkerTask $Directory)) { Set-WorkerMode $Directory $true } }
            }
            $done = $true
        } catch { }
    } finally { $lock.Dispose() }
    $state = Get-SetupDeliveryConsent $Directory
    if ($null -eq $state) { return $null }
    if (!$Allow -and !$done -and $state.Stopped) {
        Set-SetupUnfinished $state
        if (!$left) { $state.Message = 'Delivery is stopped and the permissions of this computer are withdrawn, but an old scheduled task of the agent could not be checked or set to inspect only. Choose Stop delivery again in a minute.' }
        return $state
    }
    if (!$done -or $state.Allowed -ne $Allow -or $state.Stopped -eq $Allow) { $state.Message = 'Setup could not finish the change. This page shows what is allowed now. Try again.'; return $state }
    if (!$Allow) { $state.Changed = 'Revoked' }
    elseif ($state.DomainController) { $state = Get-SetupLdapsConsent $Directory; $state.Changed = 'Delivery' }
    else { $state.Changed = 'Allowed' }
    return $state
}

# The local consent to the first LDAPS setup (initialize_binding). While delivery is stopped it could not take
# effect, so that decision comes first, on its own page. It is the same consent as Install-Worker
# -AllowLdapsInitialization, from the same functions. Reads only; never sets, extends or implies a consent.
# Other computers have only the decision before it: $null unless delivery is stopped there.
function Get-SetupLdapsConsent([string] $Directory) {
    $result = Get-SetupDeliveryConsent $Directory
    if ($null -eq $result -or $result.Stopped) { return $result }
    if (!$result.DomainController) { return $null }
    # A domain controller can also be the CA. Its other page is one button away.
    $result.Step = 'Ldaps'; $result.Other = 'ShowAdcs'
    $until = Get-WorkerInitializeConsentUntil $Directory (& (New-WorkerClock).Utc)
    $result.Until = if ($null -ne $until) { ConvertTo-WorkerUtc $until } else { '' }
    $result.Unread = $null -eq $until -and (Test-SetupHeldFile (Join-Path $Directory 'initialize-consent.json'))
    $result.Warning = Get-WorkerInitializeWarning
    return $result
}

# Allows (typed INITIALIZE, 24 hours, never over a consent in force) or revokes that consent under the
# operation lock, as Install-Worker does. Every outcome returns the state read again afterwards.
function Set-SetupLdapsConsent([string] $Directory, [bool] $Allow, $Fields) {
    $left = $false
    try { $lock = Open-WorkerOperationLock $Directory }
    catch {
        $state = Get-SetupLdapsConsent $Directory
        if ($null -ne $state) { $state.Message = 'The agent is running an operation. Nothing was changed. Try again in a minute.' }
        return $state
    }
    try {
        $state = Get-SetupLdapsConsent $Directory
        if ($null -eq $state) { return $null }
        if (Test-SetupOtherAgent $state $Fields) { return $state }
        if ($Allow) {
            if ($state.Step -cne 'Ldaps') { $state.Message = 'Delivery is stopped on this computer. Nothing was changed.'; return $state }
            if ($state.Until -cne '') { $state.Message = 'The first LDAPS setup is already allowed. Nothing was changed.'; return $state }
            if ([string]$Fields['Confirmation'] -cne 'INITIALIZE') { $state.Message = 'Type INITIALIZE in capital letters to allow the first LDAPS setup. Nothing was changed.'; return $state }
            Save-WorkerInitializeConsent $Directory (& (New-WorkerClock).Utc) 24
        } else { try { Remove-WorkerInitializeConsent $Directory } catch { $left = $true } }
    } finally { $lock.Dispose() }
    $state = Get-SetupLdapsConsent $Directory
    if ($null -eq $state) { return $null }
    if ($left) { $state.Message = 'The consent could not be revoked, because another program uses its file. It may still count. Try again in a minute.' }
    elseif ($state.Step -ceq 'Ldaps') { $state.Changed = if ($Allow) { 'Allowed' } else { 'Revoked' } }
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
        $result = @{
            Step = 'Adcs'; Key = $identity.public_key; Other = $(if ((Test-SetupDomainController) -and !(Test-WorkerRoleBlock $Directory)) { 'ShowLdaps' } else { 'ShowDelivery' }); Name = $identity.hostname; Address = $identity.origin; Allowed = Test-WorkerEnrollmentConsent $Directory
            LocalFile = [IO.File]::Exists((Join-Path $Directory 'adcs-operations.json')); Warning = Get-WorkerEnrollmentWarning
        }
        # An unreadable or damaged record must never look like an invitation to allow.
        $result.Unread = !$result.Allowed -and [IO.File]::Exists((Join-Path $Directory 'enrollment-consent.json'))
        return $result
    } finally { $identity.receipt.Dispose() }
}
function Set-SetupAdcsConsent([string] $Directory, [bool] $Allow, $Fields) {
    $left = $false
    try { $lock = Open-WorkerOperationLock $Directory }
    catch {
        $state = Get-SetupAdcsConsent $Directory
        if ($null -ne $state) { $state.Message = 'The agent is running an operation. Nothing was changed. Try again in a minute.' }
        return $state
    }
    try {
        $state = Get-SetupAdcsConsent $Directory
        if ($null -eq $state) { return $null }
        if (Test-SetupOtherAgent $state $Fields) { return $state }
        $seen = $Fields['Seen']
        if (($seen -and ($seen.Allowed -ne $state.Allowed -or $seen.Unread -ne $state.Unread -or $seen.LocalFile -ne $state.LocalFile)) -or
            ($Allow -eq ($state.Allowed -or $state.Unread))) {
            $state.Message = 'This setting changed while the page was open. Check it again. Nothing was changed.'
            return $state
        }
        $requestLogged = Write-WorkerConsentLog $Directory $Allow
        if ($Allow -and !$requestLogged) {
            $state.Message = 'The agent could not write to worker.log. Check the file and try again. Nothing was changed.'
            return $state
        }
        if ($Allow) { Save-WorkerEnrollmentConsent $Directory } else { try { Remove-WorkerEnrollmentConsent $Directory } catch { $left = $true } }
        $state = Get-SetupAdcsConsent $Directory
        if ($null -eq $state) { return $null }
        if ($left) { $state.Message = 'The permission could not be withdrawn, because another program uses its file. It may still count. Try again in a minute.' }
        elseif ($state.Unread -or $state.Allowed -ne $Allow) { $state.Message = 'The agent could not confirm the change. Check the setting again.' }
        elseif (!(Write-WorkerConsentLog $Directory $Allow -Completed)) {
            $state.Applied = $true
            $state.Message = if ($Allow) { 'The setting changed, but the result could not be recorded. Check worker.log.' }
                else { 'The saved permission was withdrawn. The agent could not write to worker.log.' }
        } elseif (!$requestLogged) {
            $state.Applied = $true
            $state.Message = 'The saved permission was withdrawn. Only the result was recorded in worker.log.'
        } else { $state.Changed = if ($Allow) { 'Allowed' } else { 'Revoked' } }
        return $state
    } finally { $lock.Dispose() }
}

# Setup and the installed copy share this dispatch and the decision above.
function Invoke-SetupAdcsStep([string] $Directory, [string] $Phase, $Fields) {
    Initialize-WorkerTls
    if ($Phase -ceq 'ShowAdcs') { $page = Get-SetupAdcsConsent $Directory }
    elseif ($Phase -cin @('AllowAdcs','RevokeAdcs')) { $page = Set-SetupAdcsConsent $Directory ($Phase -ceq 'AllowAdcs') $Fields }
    else { throw 'unexpected_phase' }
    if ($null -eq $page) { throw 'adcs_consent_not_applicable' }
    return $page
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
function Invoke-SetupAgent([string] $Command) {
    $start = [Diagnostics.ProcessStartInfo]::new((Join-Path $PSScriptRoot 'vernimp-agent.exe'), $Command)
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
        return $process.ExitCode
    } finally { $process.Dispose() }
}
# Replaces the enrollment task with the Windows service. The service keeps claiming with the
# saved receipt until the host is confirmed or adopted in Agents.
function Install-SetupService { if ((Invoke-SetupAgent 'install') -ne 0) { throw 'service_setup_failed' } }

$blocked = 'Windows refused to start the VERNIMP Agent: access denied. Microsoft Defender can be the reason: some of its rules block programs that are not signed and not widely known. If so, ask its administrator to allow the agent. VERNIMP says how under Agents, Install an agent, Nothing arrives.'

# What uninstalling the service keeps, or an installed service uses. Returns $null without a readable
# identity. Roots: every root that the agent's server can be known by. Reads only.
function Get-SetupKept([string] $Directory) {
    if (![IO.File]::Exists((Join-Path $Directory 'identity.json'))) { return $null }
    Initialize-WorkerTls
    try { $identity = Read-WorkerIdentityState $Directory } catch { return $null }
    try { return @{ Name = $identity.hostname; Address = $identity.origin; Key = $identity.public_key; Confirmed = $identity.client -cne ''; Roots = @(Get-WorkerRootFingerprints $identity) } }
    finally { $identity.receipt.Dispose() }
}

# Root is the SHA-256 or, from the name of a setup, its first digits. When it is another one than this agent trusts
# now, setup cannot know why: it is of another server or customer, or the agent has not taken the new root of its own
# yet. It does that by itself, never from a setup.
function Test-SetupOtherRoot($Kept, [string] $Root) {
    return $null -ne $Kept -and !$Kept.Roots[-1].StartsWith($Root, [StringComparison]::Ordinal)
}

# Asks the server of this agent once whether it still accepts the key. Refused only for its clear no: the
# computer was removed, its request rejected or expired, or its tenant is suspended. Known when it reads the
# key of a confirmed agent and refuses only the empty request. That says nothing about the source address or
# about a suspended computer. Otherwise empty: no answer, or one that says neither.
function Get-SetupKeyAnswer([string] $Directory) {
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
            $answer = Invoke-WorkerFirstRequest $context 'renew' @{ check = 'setup' }
        } else {
            $answer = Invoke-WorkerFirstRequest $context 'claim' @{ receipt = $identity.receipt }
        }
        Clear-WorkerSecrets $answer.Value
        if ($answer.Status -eq 401) { return 'Refused' }
        if ($answer.Status -eq 400 -and $identity.client -cne '') { return 'Known' }
        return ''
    } catch { return '' }
    finally {
        if ($null -ne $context) { foreach ($part in @($context.Client, $context.Root)) { if ($null -ne $part) { $part.Dispose() } } }
        if ($null -ne $identity) { $identity.receipt.Dispose() }
    }
}

function Test-SetupKeyRefused([string] $Directory) { return (Get-SetupKeyAnswer $Directory) -ceq 'Refused' }

# The last page: whether the server answered, and on a domain controller what this computer says about delivery.
function Get-SetupDone([string] $Directory) {
    $page = $null
    # The agent is installed, whatever this finds out.
    try { $page = Get-SetupDeliveryConsent $Directory } catch { }
    return @{ Step = 'Done'; Known = (Get-SetupKeyAnswer $Directory) -ceq 'Known'
        Delivery = $(if ($null -eq $page -or !$page.DomainController -or $page.Allowed -or $page.Held) { '' } elseif ($page.Stopped) { 'Stopped' } else { 'Console' }) }
}

# The page before an agent is set aside, with everything that it did not finish. The caller holds the operation lock.
# Records is one hash of the files that this was read from: two changes can have the same sentence.
function Get-SetupAgain([string] $Directory, $Kept, $Service) {
    $journal = $null
    try { $journal = Open-WorkerJournal $Directory } catch { }
    $files = @(@(@('journal.jsonl', 'role-bindings.jsonl', 'service-bindings.jsonl', 'service-changes.jsonl', 'ldaps-initialize.jsonl') + $script:WorkerLaterRecords.File | ForEach-Object { Join-Path $Directory $_ }) + @('holds.json', 'roots.json', 'upgrade.pending' | ForEach-Object { Join-Path $Directory $_ }) + @(Get-WorkerRequestReceipts $Directory))
    $files += @([IO.Directory]::GetFiles($Directory, 'local-key-*.json') | Sort-Object)
    $records = @($files | ForEach-Object { [IO.Path]::GetFileName($_) + '=' + (Get-WorkerFileHash $_) }) -join "`n"
    $upgrade = [IO.File]::Exists((Join-Path $Directory 'upgrade.pending'))
    $open = @(
        Get-WorkerUnsettled $Directory $journal
        if ($upgrade) { 'An upgrade of the agent was cut off (upgrade.pending). Certificates are not affected.' }
    )
    return @{ Step = 'Again'; Name = $Kept.Name; Address = $Kept.Address; Key = $Kept.Key; Open = $open -join "`n"
        # What keeps setup from installing the service of this agent again.
        Stuck = $upgrade -or $null -eq $journal -or $null -ne $journal.Import
        Records = Get-WorkerSha256 ([Text.Encoding]::UTF8.GetBytes($records))
        Service = $(if (!$Service) { 'Missing' } elseif ($Service.StartType -eq 'Disabled') { 'Disabled' } elseif ($Service.Status -eq 'Running') { 'Running' } else { 'Stopped' }) }
}

# Where the records of the agent with $Key go. The name says whose they are, so that a setup finds what an earlier one began.
function Get-SetupAside([string] $Directory, [string] $Key) { return $Directory + '.before-' + $Key.Substring(0, 16) }

# Only identity.json makes a folder an agent. It goes last, so a folder without it is a move that was cut off.
function Test-SetupAsideOpen([string] $Aside) { return [IO.Directory]::Exists($Aside) -and ![IO.File]::Exists((Join-Path $Aside 'identity.json')) }

# DriveInfo describes the drive root. Do not report a measurement across a
# mounted folder or junction. The actual installation still checks every write.
function Get-SetupFreeSpace([string] $Path) {
    try {
        $folder = [IO.DirectoryInfo]::new($Path)
        while ($folder) {
            if (!$folder.Exists -or ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return }
            $folder = $folder.Parent
        }
        return [IO.DriveInfo]::new([IO.Path]::GetPathRoot($Path)).AvailableFreeSpace
    } catch { return }
}

# Another program can have a file open for a moment.
function Invoke-SetupRetry($Clock, [scriptblock] $Do) {
    for ($attempt = 0; ; $attempt++) { try { & $Do; return } catch { if ($attempt -ge 10) { throw }; & $Clock.Wait 1 } }
}

# Moves every record but identity.json, each with one rename. The two locks stay: whoever holds them stays alone.
function Move-SetupRecords([string] $From, [string] $To, $Clock) {
    foreach ($entry in @(Get-ChildItem -LiteralPath $From -Force)) {
        if ($entry.Name -cin @('identity.json', 'instance.lock', 'operation.lock')) { continue }
        Invoke-SetupRetry $Clock { [IO.Directory]::Move($entry.FullName, (Join-Path $To $entry.Name)) } # also moves a file
    }
}

# Takes back a move that was cut off. The caller holds the operation lock.
function Undo-SetupAside([string] $Directory, [string] $Aside, $Clock) {
    Move-SetupRecords $Aside $Directory $Clock
    [IO.Directory]::Delete($Aside)
}

# A folder with nothing but locks is no agent. An uninstall or a move that could not remove it leaves one.
# Fails while a lock is in use, also by an installation that has only begun.
function Remove-SetupEmptyFolder([string] $Directory) {
    $null = Remove-WorkerRemovalRemnant $Directory -Active
}

function Get-SetupRemovalConflict([string] $Active) {
    return @{ Step = 'ReleaseBlocked'; Message = "Keep $Active in place. Move $Active.removing to a protected backup as described in the agent guide before you connect again or remove the active agent. Then choose Check again." }
}
# Sets the agent aside and returns where. Its service and task go. Its folder is emptied into another one, which
# keeps every record, and identity.json in it names the key and the certificate, which stay in Windows. So with the
# old name the folder is the former agent again. Every part can already be done by a setup that did not finish.
# $Operation is the operation lock, which the caller holds and disposes: the agent begins nothing new.
# The records of any agent but the one with $Key stay where they are.
function Move-SetupAside([string] $Directory, $Operation, [string] $Key) {
    $clock = New-WorkerClock
    if ($Operation.Length) { Stop-WorkerRemovalUnexpected (Join-Path $Directory 'operation.lock') }
    Assert-WorkerRemovalInstance $Directory
    $installLock = Join-Path $Directory 'agent-install.lock'
    if (Test-Path -LiteralPath $installLock -ErrorAction Stop) {
        Assert-WorkerRemovalLock $Directory (Get-Item -LiteralPath $installLock -Force -ErrorAction Stop)
    }
    # What the next installation needs gone: the service, and a program that can be of another version. Anything
    # else that the uninstaller could not remove does not matter, so its exit code decides nothing.
    $program = [IO.Path]::Combine((Get-WorkerSystemFolder ProgramFiles), 'VERNIMP Agent', 'vernimp-agent.exe')
    $installed = { (Get-WorkerLocalService 'VERNIMPAgent') -or [IO.File]::Exists($program) }
    if (& $installed) {
        $null = Invoke-SetupAgent 'uninstall'
        # Windows keeps a deleted service until every program has closed it.
        for ($attempt = 0; & $installed; $attempt++) {
            if ($attempt -ge 10) { throw 'agent_left' }
            & $clock.Wait 1
        }
    }
    $locks = Enter-WorkerUninstall $Directory $clock { Stop-WorkerTask $Directory } {
        $now = Get-SetupKept $Directory
        if ($null -eq $now -or $now.Key -cne $Key) { throw 'agent_replaced' }
        Unregister-WorkerTask $Directory
    } $Operation
    try {
        # Every program that removes an agent holds both locks for it, and only ever looks at $Directory.
        $aside = Get-SetupAside $Directory $Key
        Initialize-WorkerDirectory $aside
        try {
            Move-SetupRecords $Directory $aside $clock
            Invoke-SetupRetry $clock { [IO.File]::Move((Join-Path $Directory 'identity.json'), (Join-Path $aside 'identity.json')) }
        } catch {
            $cause = $_
            # What stays there now goes back when setup looks at this computer again.
            try { Undo-SetupAside $Directory $aside $clock } catch { }
            throw $cause
        }
    } finally { $locks.Operation.Dispose(); $locks.Instance.Dispose() }
    # The agent is set aside now. Every phase that needs the folder gone tries this again.
    try { Invoke-SetupRetry $clock { if ([IO.Directory]::Exists($Directory)) { Remove-SetupEmptyFolder $Directory } } } catch { }
    return $aside
}

# A key name is never evidence. Review the public key in the identity and
# remember whether it matched. Final deletion needs that same proof again.
function Get-SetupReleaseIdentity([string] $Directory, [string] $Active) {
    $file = Get-WorkerRemovalIdentityFile $Directory
    $digest = Get-WorkerRemovalDigest $Directory
    $identity = try { Read-WorkerIdentityState $Directory $file } catch { $null }
    $seen = @{ Digest = $digest; File = $file; Unreadable = $null -eq $identity; Moved = $Directory -cne $Active
        Name = ''; Address = ''; Fingerprint = ''; Present = $false; Second = $false }
    if ($identity) {
        try {
            $seen.Name = $identity.hostname
            $seen.Address = $identity.origin
            $seen.Fingerprint = $identity.public_key
            if ($seen.Fingerprint -and !(Test-Path -LiteralPath (Get-SetupAside $Active $seen.Fingerprint))) {
                $key = Open-WorkerRemovalKey $identity.key $seen.Fingerprint
                if ($key) { $key.Dispose(); $seen.Present = $true }
            }
        } finally { $identity.receipt.Dispose() }
    }
    if ((Get-WorkerRemovalDigest $Directory) -cne $digest) { throw 'agent_key_changed' }
    return $seen
}
function Assert-SetupReleaseIdentity($Seen, $Now) {
    foreach ($field in 'File','Digest','Fingerprint','Present','Unreadable','Moved') {
        if (!$Seen -or $Seen[$field] -cne $Now[$field]) { throw 'agent_key_changed' }
    }
}

function Get-SetupReleaseBlock([string] $Directory) {
    foreach ($name in 'upgrade.pending', 'agent-update.json') {
        if ([IO.File]::Exists((Join-Path $Directory $name))) { return "An update of the agent is unfinished ($name). Let it finish or repair the update first." }
    }
    try { $journal = Open-WorkerJournal $Directory }
    catch { return "Setup can't read the agent records in $Directory. Check journal.jsonl and the other .jsonl files. Restore damaged records before releasing this computer." }
    $open = @(Get-WorkerUnsettled $Directory $journal)
    if ($open.Count) { return ($open -join [Environment]::NewLine) }
}

# Stop without deleting. Only touch the service registered for this program and
# account. The setup's own agent verifies the registration again at uninstall.
function Get-SetupReleaseService {
    $service = Get-WorkerLocalService 'VERNIMPAgent'
    if (!$service) { return }
    try {
        $config = Get-CimInstance -ClassName Win32_Service -Filter "Name='VERNIMPAgent'" -ErrorAction Stop
        if (!(Test-WorkerRemovalService $config) -or @($service.DependentServices | Where-Object { $_.Status -ne 'Stopped' }).Count) {
            throw 'service_not_owned'
        }
        return $service
    } catch { $service.Dispose(); throw }
}
function Stop-SetupReleaseService($Recovery) {
    $service = Get-SetupReleaseService
    try {
        if (!$service -or $service.Status -ne 'Running') { throw 'service_changed' }
        $service.Stop()
        $Recovery.Service = $true
        $clock = New-WorkerClock
        for ($i = 0; $service.Status -ne 'Stopped'; $i++) {
            if ($i -ge 135) { throw 'service_busy' }
            & $clock.Wait 1
            $service.Refresh()
        }
    } finally { if ($service) { $service.Dispose() } }
}
function Restart-SetupReleaseService {
    $service = Get-SetupReleaseService
    if (!$service) { return }
    try {
        $clock = New-WorkerClock
        for ($i = 0; $service.Status -eq 'StopPending' -and $i -lt 10; $i++) {
            & $clock.Wait 1
            $service.Refresh()
        }
        if ($service.Status -eq 'Stopped') { $service.Start() }
    } finally { $service.Dispose() }
}
function Get-SetupReleaseRecovery([string] $Active, [string] $Service, [string] $Task) {
    if ($Service -eq 'unknown' -or $Task -eq 'unknown') { return 'Check access to Windows Services and Task Scheduler. Then choose Check again.' }
    if ([IO.Directory]::Exists($Active + '.removing')) {
        if ([IO.Directory]::Exists($Active)) { return (Get-SetupRemovalConflict $Active).Message }
        return 'Choose Check again to finish removal.'
    }
    if (![IO.File]::Exists((Join-Path $Active 'identity.json'))) { return "Restore identity.json from a backup of this computer to $Active and choose Check again." }
    if (!(Get-SetupKept $Active)) { return 'Restore identity.json from a backup of this computer or choose Review removal for the damaged identity.' }
    if ($Service -eq 'missing') {
        if ([IO.Directory]::Exists((Join-Path $Active 'agent-code'))) {
            return 'Program files remain in agent-code. Choose Review removal to finish removing the program and identity.'
        }
        if ($Task -ne 'missing') {
            return 'Check VERNIMP Worker in Task Scheduler before relying on renewal. To finish uninstalling and remove its identity, choose Review removal.'
        }
        return 'Choose Check again. If setup offers to reinstall the service, choose Install agent to keep the identity. To remove the identity, choose Review removal.'
    }
    if ($Service -ne 'Running' -or $Task -notin 'missing','Running') {
        return 'Check Windows Services and Task Scheduler. Confirm the agent is running before relying on automatic renewal.'
    }
    return 'Check the agent in VERNIMP before trying again.'
}
function Restore-SetupRelease($Recovery, [string] $Active) {
    if ($Recovery.Service) { try { Restart-SetupReleaseService } catch { } }
    if ($Recovery.Task) { try { if (Get-OwnedWorkerTask $Active) { Start-WorkerTask } } catch { } }
    $clock = New-WorkerClock
    for ($i = 0; ; $i++) {
        $status = try {
            $observed = Get-WorkerLocalService 'VERNIMPAgent'
            if ($observed) { try { [string]$observed.Status } finally { $observed.Dispose() } } else { 'missing' }
        } catch { 'unknown' }
        $task = try { $item = Get-OwnedWorkerTask $Active; if ($item) { [string]$item.State } else { 'missing' } } catch { 'unknown' }
        if ($i -ge 10 -or ($status -notin 'StartPending','StopPending' -and (!$Recovery.Task -or $task -notin 'Queued','Ready'))) { break }
        & $clock.Wait 1
    }
    $next = Get-SetupReleaseRecovery $Active $status $task
    return "VERNIMP Agent service is $status. VERNIMP Worker task is $task. $next"
}
# The dry run and both confirmations repeat the same checks. Keep the operation
# lock even while the supplied uninstaller takes over the installation lock.
function Invoke-SetupRelease([string] $Active, [string] $Phase, $Seen) {
    $guard = $install = $operation = $locks = $service = $null
    $recovery = @{ Service = $false; Task = $false; Attempted = $false }
    $failed = $false
    $destination = $Active + '.removing'
    $why = 'Check that no other setup is running and that only Administrators and SYSTEM can change the VERNIMP Agent Maintenance folder in Program Files.'
    try {
        $guard = Open-WorkerRemovalGuard
        $why = "Check access to $Active and its records. Only Administrators and SYSTEM may change them."
        $null = & "$PSScriptRoot/Bootstrap-Worker.ps1" -CheckAncestorsOnly
        if ($LASTEXITCODE -ne 0) {
            # Bootstrap also refuses unexpected directories. Name one only
            # after checking all ancestors independently.
            Assert-WorkerAncestors $Active
            Assert-WorkerStateTree $Active -ServiceInstalled -AllowHistoryRename -Removal
            throw 'worker_code_ancestor'
        }
        $directory = $Active
        $why = 'Check the program, account and dependencies of VERNIMP Agent in Windows Services and the VERNIMP Worker task in Task Scheduler. Setup could not verify them.'
        $service = Get-SetupReleaseService
        $task = Get-OwnedWorkerTask $Active
        if (Test-Path -LiteralPath $destination) {
            if (Test-Path -LiteralPath $Active) { return (Get-SetupRemovalConflict $Active) }
            $why = "Check Windows Services and Task Scheduler. Restore the original installation or uninstall the remaining program before finishing removal in $destination."
            if ($service -or $task) { throw 'agent_replaced' }
            if (Remove-WorkerRemovalRemnant $destination) {
                return @{ Step = 'Released'; Message = Get-WorkerRemovalNotice -Uncertain }
            }
            $directory = $destination
        }
        $why = "Check the permissions of $directory and its files. Restore identity.json from a backup if it is missing."
        Assert-WorkerStateTree $directory -ServiceInstalled -AllowHistoryRename -Removal
        Initialize-WorkerTls
        if ($directory -ceq $destination -and [IO.File]::Exists((Join-Path $directory 'removal.json'))) {
            $why = "Setup could not verify the removal decision or the remaining files in $directory. Restore the original records before trying again."
            return @{ Step = 'Released'; Message = Complete-WorkerRemoval $directory $destination }
        }
        $why = "Check whether the agent or another setup is busy and check permissions on the lock files in $directory."
        Assert-WorkerRemovalFiles $directory -Detached:($directory -ceq $destination)
        if ($directory -ceq $destination -and ![IO.File]::Exists((Join-Path $directory 'identity.json'))) {
            return @{ Step = 'ReleaseBlocked'; Message = "No identity or removal decision remains. Move the remaining files in $directory to a protected backup and choose Check again." }
        }
        $install = [IO.File]::Open((Join-Path $directory 'agent-install.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
        $operation = Open-WorkerOperationLock $directory
        $why = "Setup can't verify the agent key. Check identity.json in $directory and restore it from a backup if needed."
        $current = Get-SetupReleaseIdentity $directory $Active
        if ($Phase -cne 'ShowRelease') { Assert-SetupReleaseIdentity $Seen $current }
        $why = "Close programs that use files in $directory and check their permissions."
        Assert-WorkerRemovalFiles $directory -Locked
        $block = Get-SetupReleaseBlock $directory
        if ($block) { return @{ Step = 'ReleaseBlocked'; Message = $block } }
        if ($Phase -ceq 'ShowRelease') { return @{ Step = 'Release'; Release = $current } }
        if ($Phase -ceq 'ConfirmRelease' -and $current.Unreadable) {
            $current.Second = $true
            return @{ Step = 'ConfirmRelease'; Release = $current }
        }
        if ($Phase -cne 'Release' -or ($current.Unreadable -and !$Seen['Second'])) { throw 'agent_key_changed' }
        if (!$current.Moved) {
            Assert-WorkerRemovalInstance $directory
            $why = 'Check VERNIMP Agent in Windows Services and the VERNIMP Worker task. Setup could not confirm that both stopped safely.'
            if ($service) {
                try {
                    if ($service.Status -eq 'Running') { Stop-SetupReleaseService $recovery }
                    elseif ($service.Status -ne 'Stopped') { throw 'service_busy' }
                } finally { $service.Dispose(); $service = $null }
            }
            $recovery.Task = $task -and $task.State -eq 'Running'
            $locks = Enter-WorkerUninstall $directory (New-WorkerClock) { Stop-WorkerTask $directory } {} $operation
            Assert-SetupReleaseIdentity $Seen (Get-SetupReleaseIdentity $directory $Active)
            Assert-WorkerRemovalFiles $directory -Locked
            $block = Get-SetupReleaseBlock $directory
            if ($block) { $why = $block; throw 'work_pending' }
            $why = 'Setup could not finish removing the program.'
            $install.Dispose(); $install = $null
            $recovery.Attempted = $true
            if ((Invoke-SetupAgent 'uninstall') -ne 0) {
                Assert-WorkerStateTree $directory -ServiceInstalled -Removal
                Assert-WorkerRemovalFiles $directory -Locked
                throw 'uninstall_failed'
            }
            $install = [IO.File]::Open((Join-Path $directory 'agent-install.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
            if (Get-WorkerLocalService 'VERNIMPAgent') { throw 'agent_left' }
            Assert-WorkerStateTree $directory -Removal
            Assert-WorkerRemovalFiles $directory -Locked
            Assert-SetupReleaseIdentity $Seen (Get-SetupReleaseIdentity $directory $Active)
            $block = Get-SetupReleaseBlock $directory
            if ($block) { $why = $block; throw 'work_pending' }
            Unregister-WorkerTask $directory
            if (Get-OwnedWorkerTask $directory) { throw 'task_left' }
            $recovery.Task = $false
            Remove-WorkerNpsFiles
            Clear-SetupMarker
        }
        $current.Records = @(Get-WorkerRemovalRecords $directory)
        $block = Get-SetupReleaseBlock $directory
        if ($block) { $why = $block; throw 'work_pending' }
        $why = "Removal did not finish. Close programs that use $directory or $destination and run setup again."
        if ($locks) { $locks.Instance.Dispose(); $locks = $null }
        $operation.Dispose(); $operation = $null
        $install.Dispose(); $install = $null
        return @{ Step = 'Released'; Message = Complete-WorkerRemoval $directory $destination $current }
    } catch {
        $failed = $true
        if ($_.Exception.Message -cmatch '^(Move |Cannot open |The worker is still running |This file can.t be deleted: |The agent key could not be removed\.)') { $why = $_.Exception.Message }
        switch -Exact ($_.Exception.Message) {
            'agent_key_changed' { $why = 'The identity of the agent changed or its key does not match. Review the current agent before releasing it.' }
            'identity_missing_or_ambiguous' { $why = "Setup needs exactly one identity.json in $directory. Restore the correct file before trying again." }
        }
    } finally {
        if ($service) { $service.Dispose() }
        if ($locks) { $locks.Instance.Dispose() }
        if ($operation) { $operation.Dispose() }
        if ($install) { $install.Dispose() }
        try {
            if ($failed -and ($recovery.Service -or $recovery.Task -or $recovery.Attempted)) {
                $why += ' ' + (Restore-SetupRelease $recovery $Active)
            }
        } finally { if ($guard) { $guard.Dispose() } }
    }
    return @{ Step = 'ReleaseBlocked'; Message = $why; CanReview = ($recovery.Attempted -or $recovery.Service -or $recovery.Task) -and [IO.File]::Exists((Join-Path $Active 'identity.json')) }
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
    # A page that waits for the confirmation says what a domain controller needs after it.
    $Result.DomainController = Test-SetupDomainController
    return $Result
}

# A Windows session that ends while setup is open leaves the folder of that setup behind. Setup works in its own
# folder, and Windows does not rename a folder that a program works in: one that can be renamed is left over.
# One without the wizard is just being filled. One with anything that this setup does not have itself is not touched.
# Deletes the files in it and the folder, never a subtree. Clearing away is not what a person started setup for,
# so a failure says nothing. The next setup tries again.
function Remove-SetupLeftovers([string] $Folder = $PSScriptRoot) {
    $names = '^VERNIMP Setup \{[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}\}(\.old)?$'
    $own = [IO.DirectoryInfo]::new($Folder)
    if ($own.Name -cnotmatch $names) { return }
    $known = @($own.GetFiles().Name) + 'arguments.txt'
    foreach ($left in $own.Parent.GetDirectories('VERNIMP Setup {*')) {
        if ($left.Name -ceq $own.Name -or $left.Name -cnotmatch $names -or $left.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
        try {
            $inside = @($left.GetFileSystemInfos())
            if (@($inside | Where-Object { !$known.Contains($_.Name) -or $_ -isnot [IO.FileInfo] -or $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count -or
                (!$left.Extension -and !@($inside.Name).Contains('Wizard.ps1'))) { continue }
            if (!$left.Extension) { $left.MoveTo($left.FullName + '.old') }
            foreach ($file in $inside) { [IO.File]::Delete((Join-Path $left.FullName $file.Name)) }
            $left.Delete()
        } catch { }
    }
}
if ($Phase -eq 'Define') { return }

# Store only the public key fingerprint. If setup is closed during approval,
# only a worker created by this wizard can resume. Never replay enrolment.
$failure = 'Check that you have administrator rights, Windows Server 2019 or later, .NET Framework 4.8 and permission to run Windows PowerShell scripts.'
try {
    Assert-WorkerAdmin
    $failure = 'This computer needs Windows Server 2019 or later (x64), Windows PowerShell 5.1 and .NET Framework 4.8. Check the installed versions and ask the administrator whether policy restricts PowerShell to Constrained Language mode.'
    Assert-WorkerRuntime
    $failure = 'Windows policy prevented setup. Ask the administrator to check the PowerShell policy and the application event log before running setup again.'
    try { Assert-WorkerInstallationPolicy }
    catch {
        if ($_.Exception.Message -like '*Windows PowerShell script policy of this computer*') { $failure = $_.Exception.Message }
        throw
    }
    if ($WizardData['InstalledAdcs']) {
        # No setup file, server lookup, repair or enrollment. The service can
        # be stopped. Its identity must be confirmed and the tree trusted
        # even before opening the operation lock.
        $failure = 'Check that VERNIMP Agent is installed in Windows Services and that this computer is confirmed under Agents.'
        if ($Phase -cnotin @('ShowAdcs','AllowAdcs','RevokeAdcs') -or !(Get-WorkerLocalService 'VERNIMPAgent')) { throw 'installed_page_unavailable' }
        & "$PSScriptRoot/Bootstrap-Worker.ps1" -CheckAncestorsOnly
        if ($LASTEXITCODE -ne 0) { throw 'worker_code_ancestor' }
        $directory = Get-WorkerDirectory
        Assert-WorkerStateTree $directory -ServiceInstalled
        $failure = if ($Phase -ceq 'ShowAdcs') { 'The agent could not read the AD CS setting. Review the local agent files and worker.log, then choose Check again.' }
            else { 'The agent could not confirm the change. Choose Check again to read the current setting.' }
        $page = Invoke-SetupAdcsStep $directory $Phase $WizardData
        $page.Other = ''
        return $page
    }
    if ($Phase -ceq 'Server') {
        # Setup knows its server before it looks at this computer.
        if ($WizardData.ContainsKey('Address')) {
            try { return @{ Step = 'Server'; Server = Read-SetupInput $WizardData } } catch { return @{ Step = 'Ask'; Message = $_.Exception.Message; Field = $(if ($_.Exception.Message -clike 'Enter the SHA-256*') { 'Fingerprint' } else { 'Address' }) } }
        }
        $server = Read-SetupName $WizardData['Program']
        if (!$server -and $WizardData['SetupFile'] -and !(Test-SetupDownload $WizardData['Program'])) {
            # Never fall back to manual entry when the file is unusable.
            $failure = 'The server settings of this setup could not be used. Download the setup again under Agents in VERNIMP. If a file vernimp-setup.json is beside it, delete that file first.'
            $server = Read-SetupConfiguration $WizardData.SetupFile $PSScriptRoot
        }
        if (!$server) { return @{ Step = 'Ask' } }
        return @{ Step = 'Server'; Server = $server }
    }
    $failure = 'An installation already exists or could not be verified. Use Agents to check the agent or review recovery in the Windows agent guide.'
    $recovery = 'Check Windows Services and the identity in Agents. If service or tray setup was interrupted, use the matching support ZIP and follow Windows agent recovery. Do not enroll again.'
    $server = $WizardData.Server
    if ($Phase -ceq 'Check') { Remove-SetupLeftovers }
    $directory = Get-WorkerDirectory
    if ($Phase -cin @('ShowRelease','ConfirmRelease','Release')) { return (Invoke-SetupRelease $directory $Phase $WizardData['Release']) }
    $existing = Test-Path -LiteralPath $directory -ErrorAction Stop
    $service = Get-WorkerLocalService 'VERNIMPAgent'
    $kept = Get-SetupKept $directory
    $busy = 'The agent on this computer is working right now. Nothing was changed. Run setup again in a minute.'
    if ($existing -and !$kept -and !$service -and !(Get-OwnedWorkerTask $directory)) {
        $before = $failure
        $failure = $busy
        try { Remove-SetupEmptyFolder $directory }
        catch {
            if ($_.Exception.Message -cmatch '^(Move |Cannot open )') { $failure = $_.Exception.Message }
            throw
        }
        $existing = Test-Path -LiteralPath $directory -ErrorAction Stop
        $failure = $before
    }
    $pending = $directory + '.removing'
    if (Test-Path -LiteralPath $pending) {
        if (!(Test-WorkerRemovalPending $pending)) {
            if (!$existing -and !$service -and $Phase -ceq 'Check' -and !(Get-OwnedWorkerTask $directory)) {
                Initialize-WorkerTls
                return @{ Step = 'Released'; Message = Get-WorkerRemovalNotice -Uncertain }
            }
        } elseif (!$existing -or $Phase -cin 'Enrol','SetAside') {
            if ($Phase -ceq 'Check') { return (Invoke-SetupRelease $directory 'ShowRelease' $null) }
            return (Get-SetupRemovalConflict $directory)
        }
    }
    # Compared again in every phase: the agent can have changed since the page before.
    if (Test-SetupOtherRoot $kept $server.Fingerprint) {
        return @{ Step = 'Other'; Address = $kept.Address; Root = $kept.Roots[-1]; Server = $server
            Agent = $(if ($service) { 'Service' } elseif (Get-OwnedWorkerTask $directory) { 'Task' } else { 'Uninstalled' }) }
    }
    if (!$kept -and ($service -or $existing)) {
        if ($existing) { return @{ Step = 'Unreadable'; File = Join-Path $directory 'identity.json' } }
        $failure = "The service of the agent is installed, but its data is gone from $directory. Nothing was changed. Uninstall VERNIMP Agent in Windows, then run setup again."
        throw 'identity_missing'
    }
    $trust = 'Setup can''t trust the folder {0}. Nothing was changed. Only Administrators and SYSTEM may have access to it and to every file in it, one of them must own them, and it must hold no other folder than agent-code and no link. Correct that, then run setup again.'
    # An installation that has only begun has no key yet.
    $aside = if ($kept -and $kept.Key) { Get-SetupAside $directory $kept.Key } else { '' }
    if ($Phase -ceq 'Check' -and $aside -and (Test-SetupAsideOpen $aside)) {
        # Setup was cut off while it set this agent aside, or another one is at it. First the folder is whole again.
        $before = $failure
        $failure = $busy
        $lock = Open-WorkerOperationLock $directory
        try {
            # Only what is true under the lock counts: the other setup can have finished until now.
            $now = Get-SetupKept $directory
            if ($null -eq $now -or $now.Key -cne $kept.Key -or !(Test-SetupAsideOpen $aside)) { throw 'identity_changed' }
            $failure = $trust -f $aside
            Assert-WorkerStateTree $aside -ServiceInstalled
            $failure = 'Setup was cut off while it set the former agent aside, and could not bring back its records from {0}. Close every program that uses that folder, then run setup again.' -f $aside
            Undo-SetupAside $directory $aside (New-WorkerClock)
        } finally { $lock.Dispose() }
        $failure = $before
    }
    if ($kept -and ($Phase -ceq 'SetAside' -or ($Phase -ceq 'Check' -and (Test-SetupKeyRefused $directory)))) {
        if (Test-Path -LiteralPath $pending) { return (Get-SetupRemovalConflict $directory) }
        $result = if ($Phase -ceq 'SetAside') { Get-SetupConnect $server $kept.Name } else { $null }
        if ($null -ne $result -and $result.Step -cne 'Connect') { return $result }
        $changed = 'The agent on this computer changed, or its server accepts it again. Nothing was changed. Run setup again.'
        # Loading can take a while, and the agent can be uninstalled meanwhile.
        if (![IO.Directory]::Exists($directory)) { $failure = $changed; throw 'identity_changed' }
        $failure = $trust -f $directory
        # An uninstall that was cut off can leave agent-code without the service.
        Assert-WorkerStateTree $directory -ServiceInstalled -AllowHistoryRename
        $failure = $busy
        $lock = Open-WorkerOperationLock $directory
        try {
            $unread = 'Setup can''t read every record of the agent in {0}. Nothing was changed. Another program can have one of them open, for example a backup or an editor. Close it, then run setup again.' -f $directory
            if ($null -eq $result) { $failure = $unread; return (Get-SetupAgain $directory $kept $service) }
            # Only what the page was about is set aside, and only while its server refuses it.
            $kept = Get-SetupKept $directory
            $failure = $changed
            if (!$kept -or (Test-SetupOtherRoot $kept $result.Server.Fingerprint) -or !(Test-SetupKeyRefused $directory)) { throw 'identity_changed' }
            $failure = $unread
            $page = Get-SetupAgain $directory $kept $service
            if ($page.Key -cne $WizardData.Key -or $page.Records -cne $WizardData.Records) {
                $page.Message = 'The agent has changed since this page was shown. Setup did nothing. Read the page again.'
                return $page
            }
            if (Test-Path -LiteralPath $aside) { $failure = 'The records of the agent go to {0}, but that name is taken. Nothing was changed. Give what is there another name, then run setup again.' -f $aside; throw 'aside_taken' }
            $failure = 'The former agent could not be set aside, so this computer was not connected. Its records and certificates in use were not changed. Close Windows Services and every program that uses {0}, then run setup again. It goes on from here.' -f $directory
            $guard = Open-WorkerRemovalGuard
            try {
                if (Test-Path -LiteralPath $pending) { return (Get-SetupRemovalConflict $directory) }
                $result.Aside = Move-SetupAside $directory $lock $kept.Key
            } catch {
                if ($_.Exception.Message -cmatch '^(Move |Cannot open |The worker is still running )') { $failure = $_.Exception.Message }
                throw
            }
            finally { $guard.Dispose() }
            return $result
        } finally { $lock.Dispose() }
    }
    if ($Phase -ceq 'Look') {
        # The page is about one agent. What another one says is not its answer.
        $failure = 'Another agent took the place of this one while this page was open. Nothing was changed. Run setup again.'
        if (!$kept -or $kept.Key -cne $WizardData.Key) { throw 'identity_changed' }
    }
    if ($service) {
        $failure = "The service already exists. $recovery"
        $updated = ''
        if ($Phase -cin @('Check', 'Update')) {
            $update = Get-SetupUpdate (Join-Path $PSScriptRoot 'vernimp-agent.exe') ([IO.Path]::Combine((Get-WorkerSystemFolder ProgramFiles), 'VERNIMP Agent', 'vernimp-agent.exe'))
            if ($null -ne $update) {
                if ($Phase -ceq 'Check') {
                    # A computer that still waits for its confirmation shows the comparison, with the update
                    # beside it. An identity that can't be read, or an active one, gets the update page only.
                    try { Initialize-WorkerTls; $waiting = Get-SetupServiceIdentity $directory } catch { return $update }
                    $waiting.Step = 'Waiting'
                    $waiting.Update = $update
                    $waiting.DomainController = Test-SetupDomainController
                    return $waiting
                }
                # The service, the identity and the local consents stay.
                $failure = 'The update did not finish. Check in Windows Services that VERNIMP Agent is running, then run setup again. This computer keeps its identity.'
                Install-SetupService
                $updated = $update.To
                $failure = "The agent was updated to version $updated. Setup could not show its state. Check the agent in Agents."
            }
            $Phase = 'Check'
        }
        if ($Phase -cin @('Check', 'Look')) {
            # After unattended setup: show the fingerprint while the host waits in Agents.
            if ($Phase -ceq 'Look') { $failure = 'Setup could not read whether this computer was confirmed. Look for it in VERNIMP under Systems, Agents. If it isn''t connected there, check in Windows Services that VERNIMP Agent is running.' }
            Initialize-WorkerTls
            try { $waiting = Get-SetupServiceIdentity $directory }
            catch {
                # An active service offers its local consents: delivery where it is stopped, the first LDAPS
                # setup on a domain controller, and certificate requests to AD CS on every computer.
                # Every other service state keeps the failure above.
                if ([string]$_.Exception.Message -cne 'service_identity_active') { throw }
                # Confirmed while the page was open.
                if ($Phase -ceq 'Look') {
                    $done = Get-SetupDone $directory
                    $now = Get-SetupKept $directory
                    if (!$now -or $now.Key -cne $WizardData.Key -or !$now.Confirmed) { throw 'identity_changed' }
                    return $done
                }
                $ldaps = Get-SetupLdapsConsent $directory
                if ($null -ne $ldaps) { $ldaps.Updated = $updated; return $ldaps }
                $adcs = Get-SetupAdcsConsent $directory
                if ($null -eq $adcs) { throw }
                $adcs.Updated = $updated
                return $adcs
            }
            if ($Phase -ceq 'Look' -and $waiting.Key -cne $WizardData.Key) { throw 'identity_changed' }
            $waiting.Step = 'Waiting'
            $waiting.Updated = $updated
            $waiting.DomainController = Test-SetupDomainController
            return $waiting
        }
        if ($Phase -cin @('ShowLdaps', 'ShowDelivery')) {
            $failure = 'Setup could not read what is allowed on this computer. Nothing was changed. Run setup again.'
            Initialize-WorkerTls
            $page = switch ($Phase) { 'ShowLdaps' { Get-SetupLdapsConsent $directory } 'ShowDelivery' { Get-SetupDeliveryConsent $directory } }
            if ($null -eq $page) { throw 'consent_not_applicable' }
            return $page
        }
        if ($Phase -cin @('AllowDelivery', 'RevokeDelivery')) {
            $failure = 'Setup could not change whether VERNIMP may deliver to the services of this computer. Check the agent in Agents and Windows Services, then run setup again.'
            Initialize-WorkerTls
            $delivery = Set-SetupDeliveryConsent $directory ($Phase -ceq 'AllowDelivery') $WizardData
            if ($null -eq $delivery) { throw 'delivery_consent_not_applicable' }
            return $delivery
        }
        if ($Phase -cin @('AllowLdaps', 'RevokeLdaps')) {
            $failure = 'Setup could not change the local consent to the first LDAPS setup. Check the agent in Agents and Windows Services, then run setup again.'
            Initialize-WorkerTls
            $ldaps = Set-SetupLdapsConsent $directory ($Phase -ceq 'AllowLdaps') $WizardData
            if ($null -eq $ldaps) { throw 'ldaps_consent_not_applicable' }
            return $ldaps
        }
        if ($Phase -cin @('ShowAdcs', 'AllowAdcs', 'RevokeAdcs')) {
            $failure = if ($Phase -ceq 'ShowAdcs') { 'Setup could not read the AD CS setting. Nothing was changed. Run setup again.' }
                else { 'Setup could not change whether this computer may request certificates. Check the agent in Agents and Windows Services, then run setup again.' }
            return (Invoke-SetupAdcsStep $directory $Phase $WizardData)
        }
        throw 'existing_service'
    }
    if ($Phase -cnotin @('Check', 'Enrol', 'Install', 'Return')) { throw 'unexpected_phase' }
    # Uninstalling keeps the identity. Without an enrollment task, only the service is missing.
    if ($kept -and $Phase -cin @('Check', 'Return') -and !(Get-OwnedWorkerTask $directory)) {
        if ($Phase -ceq 'Check') {
            $failure = 'Setup can''t read the records of the agent in {0}. Nothing was changed. If another program has one of them open, for example a backup or an editor, close it and run setup again. Otherwise one of the .jsonl files there is damaged: restore it from a backup, or connect this computer as a new one. The agent guide (docs/agents/README.md) says how under "Windows: remove the agent completely".' -f $directory
            Initialize-WorkerTls
            $journal = Open-WorkerJournal $directory
            # The agent would refuse this every time. Only a person can tell whether the certificate is in use by now.
            $cut = @(if ($null -ne $journal.Import) { 'a certificate import' }; if ([IO.File]::Exists((Join-Path $directory 'upgrade.pending'))) { 'an upgrade of the agent (upgrade.pending)' }) -join ' and '
            if ($cut) {
                $failure = 'The agent on this computer was uninstalled while it had not finished {0}. Setup can''t install it again. Nothing was changed. Connect this computer as a new one. The agent guide (docs/agents/README.md) says how under "Windows: remove the agent completely".' -f $cut
                throw 'agent_unfinished'
            }
            return @{ Step = 'Return'; Name = $kept.Name; Address = $kept.Address }
        }
        $failure = 'The Windows service could not be installed. This computer keeps its identity. Run setup again.'
        Install-SetupService
        return (Add-SetupTrayResult (Get-SetupDone $directory))
    }
    if ($Phase -ceq 'Return') { throw 'identity_changed' }
    if (!$existing -and $Phase -eq 'Check') {
        if (Get-OwnedWorkerTask $directory) { throw 'existing_task' }
        $page = Get-SetupConnect $server (Get-WorkerLocalFqdn)
        if ($page.Step -ceq 'Connect') {
            $program = [IO.FileInfo]::new((Join-Path $PSScriptRoot 'vernimp-agent.exe'))
            $target = Get-WorkerSystemFolder ProgramFiles
            $page.Destination = Join-Path $target 'VERNIMP Agent'
            $page.Data = $directory
            if ($program.Exists) {
                $page.Version = [Diagnostics.FileVersionInfo]::GetVersionInfo($program.FullName).ProductVersion
                $available = Get-SetupFreeSpace $target
                if ($null -ne $available) {
                    if ($available -lt $program.Length) {
                        return @{ Step = 'Space'; Message = "Free at least $([Math]::Ceiling($program.Length / 1MB)) MB for the program in $target, then choose Try again. No request was sent." }
                    }
                    $page.SpaceChecked = $true
                }
            }
        }
        return $page
    }
    Initialize-WorkerTls
    if ($Phase -eq 'Enrol') {
        if ($existing) { throw 'existing_worker' }
        if ($WizardData['RootConfirmed'] -ne $true) { return @{ Step = 'Correct'; Message = 'Compare the two values with the ones in VERNIMP first. No request was sent.' } }
        # Only the root that this setup wrote to its protected folder.
        $options = @{ ServerUrl = $server.ServerUrl; HostName = $WizardData.Name.Trim().ToLowerInvariant(); RootFile = Join-Path $PSScriptRoot 'vernimp-root.pem'; RootFingerprint = $server.Fingerprint }
        try { Assert-WorkerDNS $options.HostName }
        catch { return @{ Step = 'Correct'; Field = 'ServerName'; Message = 'Enter the DNS name shown under Agents in the console, including the suffix. Use letters, digits, hyphens and dots.' } }
        try { (Read-WorkerRoot $options.RootFile $options.RootFingerprint).Dispose() }
        catch { return @{ Step = 'Correct'; Message = 'The root certificate in this setup could not be verified. Download the setup again under Agents in VERNIMP.' } }
        # A blank code is an adoption request. A typed code must be complete before anything is sent.
        $adoption = $WizardData.Code.Length -eq 0
        if (!$adoption) {
            try { $validated = [Vernimp.Windows.Secret]::FromSecureString($WizardData.Code); $validated.Dispose() }
            catch { return @{ Step = 'Correct'; Field = 'Code'; Message = 'Enter the complete code from Agents, or clear the field to ask without a code. No request was sent.' } }
        }
        $progress = @{}
        try { Submit-SetupEnrolment $WizardData $options $progress }
        catch { return @{ Step = 'Failure'; Message = Get-SetupEnrollmentFailure $progress $adoption } }
        $failure = Get-SetupEnrollmentFailure $progress $adoption
        $identity = Get-SetupIdentity $directory $progress['Outcome']
        Set-SetupMarker $identity.Key $adoption
        $identity.Fresh = $true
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
        if ($Phase -ceq 'Check' -and [IO.Directory]::Exists((Join-Path $directory 'agent-code'))) {
            return @{ Step = 'ReleaseBlocked'; CanReview = $true; Message = Get-SetupReleaseRecovery $directory 'missing' 'registered' }
        }
        try {
            $identity = Get-SetupIdentity $directory
            $saved = Get-SetupMarker
            $pending = $saved.Key
            $identity.Adoption = $saved.Adoption
            $reviewed = if ($Phase -eq 'Install') { $WizardData.Key } else { $identity.Key }
            $failure = 'This agent is not linked to this setup. Check its fingerprint in Agents. For an interrupted setup, follow Windows agent recovery with the matching support ZIP. Do not enroll again.'
            $ready = Test-SetupTransition $identity $pending $reviewed
        } catch {
            if ($Phase -cne 'Check') { throw }
            return @{ Step = 'ReleaseBlocked'; CanReview = $true; Message = Get-SetupReleaseRecovery $directory 'missing' 'registered' }
        }
        if ($Phase -eq 'Install') {
            # A code enrollment installs the service after confirmation. An adoption request
            # installs it while still pending; the service finishes claiming in the background.
            if (!$ready -and !$identity.Adoption) { return @{ Step = 'Pending' } }
            $failure = "Service setup did not finish. $recovery"
            Install-SetupService
            Clear-SetupMarker
            # Once per successful install in this window. Its outcome never changes the step.
            if (!$ready) { $identity.Step = 'Submitted'; return (Add-SetupTrayResult $identity) }
            return (Add-SetupTrayResult (Get-SetupDone $directory))
        }
    }
    $identity.Step = 'Review'
    return $identity
} catch {
    if ($_.Exception.Message -in 'worker_task_query_failed','worker_task_not_owned') {
        return @{ Step = 'ReleaseBlocked'; Message = 'Check access to Task Scheduler and verify the VERNIMP Worker task belongs to this installation. Then choose Check again.' }
    }
    if ($_.Exception.Message -ceq 'service_blocked') { $failure = $blocked + ' Then run setup again. It goes on from here.' }
    return @{ Step = 'Failure'; Message = $failure }
}
