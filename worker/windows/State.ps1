function Open-WorkerLock([string] $Directory) {
    return [IO.File]::Open((Join-Path $Directory 'instance.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
}
function Write-WorkerAtomic([string] $Path, [byte[]] $Bytes) {
    # The caller owns the instance lock. Write, flush to disk, and replace on
    # the same volume. Never delete the destination to make a rename succeed.
    # The body is bytes, never a string, because it can hold the receipt.
    # The caller clears its own copy.
    $temp = $Path + '.new'
    $stream = [IO.FileStream]::new($temp, 'Create', 'Write', 'None', 4096, 'WriteThrough')
    try { $stream.Write($Bytes, 0, $Bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
    if ([IO.File]::Exists($Path)) {
        $backup = $Path + '.old'
        # Framework's PowerShell binder turns a null string into an empty
        # path. Always use an explicit protected backup on both editions.
        [IO.File]::Replace($temp, $Path, $backup)
        [IO.File]::Delete($backup)
    } else { [IO.File]::Move($temp, $Path) }
}
function Write-WorkerText([string] $Path, [string] $Text) {
    # Only for content that never holds a secret: the mode and the log.
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes($Text)
    try { Write-WorkerAtomic $Path $bytes } finally { [Array]::Clear($bytes, 0, $bytes.Length) }
}
function Save-WorkerIdentityState($Context, $State) {
    # The state holds the receipt as a Secret; the C# writer puts it straight into bytes.
    $bytes = [Vernimp.Windows.WireJson]::Encode($State)
    try { Write-WorkerAtomic (Join-Path $Context.Directory 'identity.json') $bytes } finally { [Array]::Clear($bytes, 0, $bytes.Length) }
}
function Read-WorkerIdentityState([string] $Directory, [string] $FileName = 'identity.json', $Held = $null) {
    if ($Held) { $raw = $Held.Read(4096) }
    else {
        $file = [IO.FileInfo]::new((Join-Path $Directory $FileName))
        if (!$file.Exists -or $file.Length -gt 4096) { throw 'identity_missing_or_invalid' }
        $raw = [IO.File]::ReadAllBytes($file.FullName)
    }
    try { $state = ConvertFrom-WorkerJson $raw } finally { [Array]::Clear($raw, 0, $raw.Length) }
    # agent_root: the root of the host's tenant, once the agent changed to it. It replaces the installed
    # root, and is one file with the identity so that both change together.
    Assert-WorkerShape $state @('origin','hostname','root','key','public_key','receipt','id','client') @('agent_root')
    $null = ConvertTo-WorkerOrigin $state.origin
    Assert-WorkerDNS $state.hostname
    Assert-WorkerFingerprint $state.root
    Assert-WorkerPattern $state.key '\AVernimpWorker-[a-f0-9]{32}\z'
    Assert-WorkerFingerprint $state.public_key -Optional
    Assert-WorkerFingerprint $state.client -Optional
    if ($state.id -isnot [string] -or $state.receipt -isnot [Vernimp.Windows.Secret]) { throw 'identity_missing_or_invalid' }
    if ($state.id -cne '') { Assert-WorkerId $state.id }
    if ($state.Contains('agent_root')) { Assert-WorkerAgentRoot $state.agent_root }
    return ,$state
}
# The installed root and the one of the tenant. A setup package can carry either.
function Get-WorkerRootFingerprints($State) {
    $State.root
    if ($State.Contains('agent_root')) { Get-WorkerSha256 ([Convert]::FromBase64String($State.agent_root)) }
}
# The one root that this agent trusts.
function Read-WorkerPinnedRoot([string] $Directory, $State) {
    if ($State.Contains('agent_root')) { return (ConvertTo-WorkerAgentRoot $State.agent_root) }
    return (Read-WorkerRoot (Join-Path $Directory 'root.cer') $State.root)
}
function Open-WorkerOperationLock([string] $Directory) {
    return [IO.File]::Open((Join-Path $Directory 'operation.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
}
# Windows requires all handles inside the state directory closed for the rename.
# Program Files is fixed for the machine, even if ProgramData was redirected.
function Open-WorkerRemovalGuard {
    $directory = Join-Path (Get-WorkerSystemFolder ProgramFiles) 'VERNIMP Agent Maintenance'
    Assert-WorkerAncestors $directory
    Initialize-WorkerDirectory $directory
    $path = Join-Path $directory 'removal.lock'
    $lock = [IO.File]::Open($path, 'OpenOrCreate', 'ReadWrite', 'None')
    try { Assert-WorkerAcl $path; return $lock } catch { $lock.Dispose(); throw }
}
function Get-WorkerRemovalIdentityFile([string] $Directory, [string[]] $Paths = [IO.Directory]::GetFiles($Directory)) {
    $names = @(foreach ($path in $Paths) {
        $leaf = [IO.Path]::GetFileName($path)
        if ($leaf.Equals('identity.json', [StringComparison]::OrdinalIgnoreCase)) { $leaf }
    })
    if ($names.Count -ne 1) { throw 'identity_missing_or_ambiguous' }
    return $names[0]
}
# Names written by the task, service and their setup. Code and later journals
# come from the writer tables below. A local administrator's own files (even
# adcs-operations.json) must be moved out by that administrator.
$script:WorkerRemovalLocks = 'agent-install.lock','operation.lock','instance.lock'
function Test-WorkerRemovalRecord([string] $Name, [switch] $Code) {
    # Go's os.CreateTemp writes a uint32 in decimal. Only the state folder
    # receives updater files. The bridge writes .agent-* in both folders.
    if ($Name -cmatch '\A\.agent-(update-)?([0-9]{1,10})\z') {
        [uint32]$number = 0
        return (!$Code -or !$Matches[1]) -and [uint32]::TryParse($Matches[2], [ref]$number) -and
            $number.ToString([Globalization.CultureInfo]::InvariantCulture).Equals($Matches[2])
    }
    # String.Equals and array Contains use ordinal equality, unlike -ceq
    # and -cin. Leave interrupted .new and .old swaps for protected backup.
    if ($Code) {
        return $Name.Equals('Binary-Worker.ps1') -or ($script:WorkerCodeFiles.Contains($Name) -and !$Name.Equals('Start-Worker.ps1'))
    }
    return $Name.Equals('identity.json', [StringComparison]::OrdinalIgnoreCase) -or $script:WorkerRemovalLocks.Contains($Name) -or
        $script:WorkerCodeFiles.Contains($Name) -or $script:WorkerLaterRecords.File.Contains($Name) -or
        @('root.cer','journal.jsonl','role-bindings.jsonl','service-bindings.jsonl','service-changes.jsonl',
        'ldaps-initialize.jsonl','agent-active','agent-proof.json','agent-request-history.json','agent-request-history.json.tmp',
        'agent-update.json','agent-update-ack','agent-update-refusal','agent-download.bin','release-rotation.json',
        'agent-install.log','exchange-inventory.json','rds-inventory.json','mode.json','delivery-consent.json',
        'enrollment-consent.json','initialize-consent.json','roles-disabled','roots.json','holds.json','task.suspended',
        'agent-legacy-mode-sent','upgrade.pending','worker.log','agent-update.log').Contains($Name) -or
        $Name -cmatch '\Aagent-rolled-back-[a-f0-9]{64}\z' -or
        $Name -cmatch '\A(?:adcs|local-key)-job_[a-f0-9]{24}\.json\z' -or
        $Name -cmatch '\A(?:iis-created|service-settings)-[a-f0-9]{64}\.json\z'
}
function Stop-WorkerRemovalUnexpected([string] $Path) {
    throw "Move $Path to a protected backup outside the agent folder, then try again. Setup cannot verify this file."
}
function Open-WorkerRemovalFile([string] $Path, [switch] $Decision) {
    try { return [Vernimp.Windows.RemovalFile]::new($Path, $Decision.IsPresent) }
    catch { throw "Cannot open $Path. Check permissions, close programs using the file and try again." }
}
# An empty directory or a few idle, empty locks can be cleared without
# interpreting it as an installation. Acquire every handle before deleting.
function Remove-WorkerRemovalRemnant([string] $Directory, [switch] $Active) {
    Assert-WorkerAncestors $Directory
    Assert-WorkerStateTree $Directory -ServiceInstalled:$Active -Removal
    $files = @(Get-ChildItem -LiteralPath $Directory -Force -ErrorAction Stop)
    if (@($files | Where-Object { $_.PSIsContainer -or !$script:WorkerRemovalLocks.Contains($_.Name) }).Count) { return $false }
    $held = @()
    try {
        if ($files.Count) { Initialize-WorkerTls }
        foreach ($file in $files) {
            $held += Open-WorkerRemovalFile $file.FullName
            if ($held[-1].Stream.Length) { Stop-WorkerRemovalUnexpected $file.FullName }
        }
        foreach ($lock in $held) { $lock.Delete() }
    } finally { foreach ($lock in $held) { $lock.Dispose() } }
    [IO.Directory]::Delete($Directory)
    return $true
}
function Test-WorkerRemovalPending([string] $Directory) {
    if (!(Test-Path -LiteralPath $Directory)) { return $false }
    try {
        $held = Open-WorkerRemovalGuard
        try { return !(Remove-WorkerRemovalRemnant $Directory) } finally { $held.Dispose() }
    } catch { return $true }
}
function Open-WorkerRemovalRead([string] $Path) {
    try { return [IO.File]::OpenRead($Path) }
    catch { throw "Cannot open $Path. Check permissions, close programs using the file and try again." }
}
function Get-WorkerRemovalHash([string] $Path) {
    $file = Open-WorkerRemovalRead $Path
    try {
        $sha = [Security.Cryptography.SHA256]::Create()
        try { return [BitConverter]::ToString($sha.ComputeHash($file)).Replace('-', '').ToLowerInvariant() }
        finally { $sha.Dispose() }
    } finally { $file.Dispose() }
}
function Get-WorkerRemovalDigest([string] $Directory) {
    return Get-WorkerRemovalHash (Join-Path $Directory (Get-WorkerRemovalIdentityFile $Directory))
}
function Get-WorkerRemovalNotice([switch] $Uncertain) {
    $why = if ($Uncertain) { 'Setup cannot confirm which keys or certificates were removed.' }
        else { 'Setup could not verify the key. Check any remaining keys and certificates in Windows.' }
    try {
        Initialize-WorkerTls
        $names = @(Get-WorkerRemovalKeyNames)
        if ($names.Count) { return $why + [Environment]::NewLine + ($names -join [Environment]::NewLine) }
        return $why + ' No agent key was found.'
    } catch { return $why + ' Windows could not list the agent keys.' }
}
function Assert-WorkerRemovalLock([string] $Directory, $Entry, [switch] $BeforeStop) {
    if ($Entry.Length) { Stop-WorkerRemovalUnexpected $Entry.FullName }
    try { [IO.File]::Open($Entry.FullName,'Open','ReadWrite','None').Dispose() }
    catch {
        if ($BeforeStop -and $Entry.Name.Equals('instance.lock')) {
            try { if (Test-WorkerRemovalOwner $Directory $Entry.FullName) { return } } catch { }
        }
        throw ("Cannot open " + $Entry.FullName + '. Check permissions and wait for any active delivery or setup to finish, then try again.')
    }
}
function Assert-WorkerRemovalInstance([string] $Directory) {
    $path = Join-Path $Directory 'instance.lock'
    if (Test-Path -LiteralPath $path -ErrorAction Stop) {
        Assert-WorkerRemovalLock $Directory (Get-Item -LiteralPath $path -Force -ErrorAction Stop) -BeforeStop
    }
}
function Assert-WorkerRemovalFiles([string] $Directory, [switch] $Detached, [switch] $Locked) {
    foreach ($entry in Get-ChildItem -LiteralPath $Directory -Force -ErrorAction Stop) {
        if ($entry.PSIsContainer) {
            if ($Detached -or !$entry.Name.Equals('agent-code')) { Stop-WorkerRemovalUnexpected $entry.FullName }
            foreach ($code in Get-ChildItem -LiteralPath $entry.FullName -Force -ErrorAction Stop) {
                if ($code.PSIsContainer -or !(Test-WorkerRemovalRecord $code.Name -Code)) { Stop-WorkerRemovalUnexpected $code.FullName }
                (Open-WorkerRemovalRead $code.FullName).Dispose()
            }
            continue
        }
        if ($Detached -and $entry.Name.Equals('removal.json')) { continue }
        if (!(Test-WorkerRemovalRecord $entry.Name)) { Stop-WorkerRemovalUnexpected $entry.FullName }
        if ($script:WorkerRemovalLocks.Contains($entry.Name)) {
            if (!$Locked) { Assert-WorkerRemovalLock $Directory $entry -BeforeStop:(!$Detached) }
            elseif ($entry.Length) { Stop-WorkerRemovalUnexpected $entry.FullName }
            continue
        }
        if ($entry.IsReadOnly) { throw ("This file can't be deleted: " + $entry.FullName + ' Check its permissions and try again.') }
        (Open-WorkerRemovalRead $entry.FullName).Dispose()
    }
}
function Get-WorkerRemovalToken([string] $Name, [string] $Hash) {
    return (Get-WorkerSha256 ([Text.Encoding]::UTF8.GetBytes($Name))) + $Hash
}
# The caller owns the zero-length locks during the last check before rename.
function Get-WorkerRemovalRecords([string] $Directory, $Entries = @(Get-ChildItem -LiteralPath $Directory -Force -ErrorAction Stop)) {
    foreach ($entry in $Entries) {
        if ($entry.PSIsContainer -or !(Test-WorkerRemovalRecord $entry.Name)) { Stop-WorkerRemovalUnexpected $entry.FullName }
        if ($entry.Name.Equals('identity.json', [StringComparison]::OrdinalIgnoreCase)) { continue }
        $hash = if ($script:WorkerRemovalLocks.Contains($entry.Name)) {
            if ($entry.Length) { Stop-WorkerRemovalUnexpected $entry.FullName }
            Get-WorkerSha256 ([byte[]]::new(0))
        } else { Get-WorkerRemovalHash $entry.FullName }
        Get-WorkerRemovalToken $entry.Name $hash
    }
}
function Remove-WorkerRemovalFile([string] $Path, $Handle) { $Handle.Delete() }
function Assert-WorkerRemovalRemaining([string] $Directory, [string] $Identity = '') {
    foreach ($entry in Get-ChildItem -LiteralPath $Directory -Force -ErrorAction Stop) {
        if (!$entry.Name.Equals('removal.json') -and !$entry.Name.Equals($Identity)) { Stop-WorkerRemovalUnexpected $entry.FullName }
    }
}

# Publish one flushed decision, without overwriting an earlier decision or its
# staging file. A partial write cannot authorize anything.
function New-WorkerRemovalDecision([string] $Path, $Plan) {
    $text = ConvertTo-Json -InputObject $Plan -Compress
    $bytes = [Text.Encoding]::UTF8.GetBytes($text)
    $stream = [IO.File]::Open($Path + '.new', 'CreateNew', 'Write', 'None')
    try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
    [IO.File]::Move($Path + '.new', $Path)
    Assert-WorkerAcl $Path
    $held = Open-WorkerRemovalFile $Path -Decision
    try {
        if ($held.Digest() -cne (Get-WorkerSha256 $bytes)) { throw 'removal_changed' }
        return $held
    } catch { $held.Dispose(); throw }
}
# A resume checks survivors against the decision, never against a partial journal.
function Complete-WorkerRemoval([string] $Directory, [string] $Destination, $Checked = $null) {
    if ($Directory -cne $Destination) {
        try { [IO.Directory]::Move($Directory, $Destination) }
        catch { throw ("The agent folder could not be renamed. Close programs that use $Directory and try again.") }
    }
    Assert-WorkerStateTree $Destination -Removal
    Assert-WorkerRemovalFiles $Destination -Detached
    $marker = Join-Path $Destination 'removal.json'
    $left = @(Get-ChildItem -LiteralPath $Destination -Force -ErrorAction Stop | Where-Object { !$_.Name.Equals('removal.json') })
    $decision = $held = $key = $null
    $notice = ''
    try {
        if ($Checked) {
            $records = @(Get-WorkerRemovalRecords $Destination $left)
            if ([IO.File]::Exists($marker) -or ($records -join ',') -cne ($Checked.Records -join ',')) { throw 'removal_changed' }
            $plan = @{ File = $Checked.File; Digest = $Checked.Digest; RemoveKey = [bool]$Checked.Present; Records = $records }
        } else {
            $decision = Open-WorkerRemovalFile $marker -Decision
            $lines = [Text.Encoding]::UTF8.GetString($decision.Read(16777216)).Split([char]10)
            try { $plan = ConvertFrom-Json -InputObject $lines[0] -ErrorAction Stop }
            catch { throw 'removal_changed' }
            if ($plan.RemoveKey -isnot [bool] -or $plan.Digest -isnot [string] -or $plan.Digest -cnotmatch '\A[a-f0-9]{64}\z' -or
                $plan.File -isnot [string] -or !$plan.File.Equals('identity.json', [StringComparison]::OrdinalIgnoreCase) -or
                $plan.Records -isnot [array] -or @($plan.Records | Where-Object { $_ -isnot [string] -or $_ -cnotmatch '\A[a-f0-9]{128}\z' }).Count) { throw 'removal_changed' }
        }
        $identity = Join-Path $Destination $plan.File
        if (!$Checked -and ($lines.Count -gt 1 -or !$left.Count)) {
            # Even the first byte of an append comes AFTER the key action.
            # Never replay it. Old, torn or unrecognized outcomes require a
            # fresh inventory. Do not display text supplied by a saved file.
            if ($lines.Count -ne 3 -or $lines[2] -cne '' -or !$plan.RemoveKey -or $lines[1] -cne '{"Removed":true}') {
                $notice = Get-WorkerRemovalNotice -Uncertain
            }
            Assert-WorkerRemovalRemaining $Destination $plan.File
            if ($left.Count) {
                $held = Open-WorkerRemovalFile $identity
                if ($held.Digest() -cne $plan.Digest) { throw 'removal_changed' }
            }
        } else {
            if ((Get-WorkerRemovalIdentityFile $Destination) -cne $plan.File) { throw 'removal_changed' }
            $held = Open-WorkerRemovalFile $identity
            if ($held.Digest() -cne $plan.Digest) { throw 'removal_changed' }
            if ($plan.RemoveKey) {
                $saved = Read-WorkerIdentityState $Destination $plan.File $held
                try { $key = Open-WorkerRemovalKey $saved.key $saved.public_key }
                finally { if ($saved['receipt']) { $saved.receipt.Dispose() } }
            }
            if ($Checked) {
                $plan.RemoveKey = $null -ne $key
                $decision = New-WorkerRemovalDecision $marker $plan
            }
            foreach ($entry in $left) {
                if ($entry.Name.Equals($plan.File)) { continue }
                $file = Open-WorkerRemovalFile $entry.FullName
                try {
                    if ((Get-WorkerRemovalToken $entry.Name $file.Digest()) -cnotin $plan.Records) { Stop-WorkerRemovalUnexpected $entry.FullName }
                    Remove-WorkerRemovalFile $entry.FullName $file
                } finally { $file.Dispose() }
            }
            Assert-WorkerRemovalRemaining $Destination $plan.File
            if ($key) {
                try { Remove-WorkerRemovalCertificates $key; $key.Delete() }
                catch { throw ("The agent key could not be removed. Some sign-in certificates may already be gone. Its identity is in $Destination. Run removal again.") }
            } else { $notice = Get-WorkerRemovalNotice -Uncertain:(!$Checked -and $plan.RemoveKey) }
            # Flush the observed result before deleting the identity.
            $stream = $decision.Stream
            $stream.Position = $stream.Length
            $outcome = [Text.Encoding]::UTF8.GetBytes([char]10 + (ConvertTo-Json -Compress -InputObject @{Removed=($null -ne $key)}) + [char]10)
            $stream.Write($outcome,0,$outcome.Length)
            $stream.Flush($true)
        }
        if ($held) {
            Assert-WorkerRemovalRemaining $Destination $plan.File
            Remove-WorkerRemovalFile $identity $held
        }
        Assert-WorkerRemovalRemaining $Destination
        Remove-WorkerRemovalFile $marker $decision
        try { [IO.Directory]::Delete($Destination) }
        catch {
            # A late restore after the final disposition must be named too.
            foreach ($entry in Get-ChildItem -LiteralPath $Destination -Force -ErrorAction Stop) { Stop-WorkerRemovalUnexpected $entry.FullName }
            throw
        }
        return $notice
    } finally { foreach ($item in $held,$key,$decision) { if ($item) { $item.Dispose() } } }
}
function Enter-WorkerUninstall([string] $Directory, $Clock, [scriptblock] $Stop, [scriptblock] $Unregister, $Operation = $null) {
    # Stop the task, take the instance lock and the operation lock (the stopped process may need a
    # moment to release them; the retry is bounded), and only then unregister the task. If a lock
    # never frees, nothing is unregistered. A lock passed in stays the caller's to dispose.
    & $Stop
    $instance = $null; $opened = $null
    try {
        for ($attempt = 0; ; $attempt++) {
            try {
                if ($null -eq $instance) { $instance = Open-WorkerLock $Directory }
                if ($null -eq $Operation) { $opened = Open-WorkerOperationLock $Directory; $Operation = $opened }
                break
            } catch {
                if ($attempt -ge 10) {
                    $name = if ($instance) { 'operation.lock' } else { 'instance.lock' }
                    throw ("The worker is still running or another program holds " + (Join-Path $Directory $name) + '. Check the task and close programs using the file before retrying.')
                }
                & $Clock.Wait 1
            }
        }
        if ($instance.Length) { Stop-WorkerRemovalUnexpected (Join-Path $Directory 'instance.lock') }
        if ($Operation.Length) { Stop-WorkerRemovalUnexpected (Join-Path $Directory 'operation.lock') }
        & $Unregister
        return @{ Instance = $instance; Operation = $Operation }
    } catch {
        if ($null -ne $instance) { $instance.Dispose() }
        if ($null -ne $opened) { $opened.Dispose() }
        throw
    }
}
# The installed code, in the order it is hashed and replaced. Bootstrap comes first: it is what
# undoes a half-done upgrade, so it has to be in place before anything else changes.
$script:WorkerCodeFiles = @('Bootstrap-Worker.ps1','Windows.ps1','RolesDirectory.ps1','RolesRemote.ps1','Clock.ps1','Wire.ps1','State.ps1','Agent.ps1','TlsValidation.cs','Secrets.cs','HttpSys.cs','WindowsTargets.cs','Start-Worker.ps1','Status-Worker.ps1','Clear-WorkerHold.ps1','Uninstall-Worker.ps1','Dns.ps1','Adcs.ps1','Services.ps1','ServiceTargets.ps1')
# Record the first release containing each file added to the installed set.
# A downgrade can remove only names owned by the installed release.
$script:WorkerCodeIntroduced = @{
    'Dns.ps1' = [version]'1.1.15'
    'RolesDirectory.ps1' = [version]'1.1.18'
    'RolesRemote.ps1' = [version]'1.1.18'
    'WindowsTargets.cs' = [version]'1.1.18'
    'Adcs.ps1' = [version]'1.1.22'
    'Services.ps1' = [version]'1.1.40'
    'ServiceTargets.ps1' = [version]'1.1.41'
}
# Parallel releases carry different files even when their version numbers overlap in these ranges.
$script:WorkerCodeOmitted = @{
    '1.1.18' = @('Dns.ps1')
    '1.1.19' = @('Dns.ps1')
    '1.1.20' = @('Dns.ps1')
    '1.1.22' = @('RolesDirectory.ps1','RolesRemote.ps1','WindowsTargets.cs')
}
function Get-WorkerSha256([byte[]] $Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() }
}
function Get-WorkerFileHash([string] $Path) {
    if (![IO.File]::Exists($Path)) { return '-' }
    return Get-WorkerSha256 ([IO.File]::ReadAllBytes($Path))
}
function Get-WorkerCodeHash([string] $Path) {
    # A code file's identity: CRLF counts as LF, so a checkout, an archive and a copy of one release
    # agree. Latin-1 maps every byte to one character and back, so nothing else changes.
    if (![IO.File]::Exists($Path)) { return '-' }
    $latin = [Text.Encoding]::GetEncoding(28591)
    return Get-WorkerSha256 ($latin.GetBytes($latin.GetString([IO.File]::ReadAllBytes($Path)).Replace("`r`n", "`n")))
}
function Get-WorkerCodeDigest([string] $Directory) {
    $lines = @(foreach ($name in (Get-WorkerReleaseFiles $Directory)) {
        $name + ':' + (Get-WorkerCodeHash (Join-Path $Directory $name))
    })
    return Get-WorkerSha256 ([Text.Encoding]::ASCII.GetBytes($lines -join "`n"))
}
function Get-WorkerCodeRelease([string] $Directory) {
    # The release number in that directory's Wire.ps1, read as text; empty when there is none.
    $path = Join-Path $Directory 'Wire.ps1'
    if (![IO.File]::Exists($path)) { return '' }
    $found = [regex]::Match([IO.File]::ReadAllText($path), "\bAgent = '([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})'")
    if ($found.Success) { return $found.Groups[1].Value }
    return ''
}
function Get-WorkerReleaseFiles([string] $Directory) {
    $release = Get-WorkerCodeRelease $Directory
    foreach ($name in $script:WorkerCodeFiles) {
        if ($name -cin $script:WorkerCodeOmitted[$release]) { continue }
        if (!$script:WorkerCodeIntroduced.ContainsKey($name) -or
            ($release -cne '' -and [version]$release -ge $script:WorkerCodeIntroduced[$name])) { $name }
    }
}
function Get-WorkerAgentVersion([string] $Directory) {
    # <release>+<8 hex of the code digest>: which release, and which bytes.
    $release = Get-WorkerCodeRelease $Directory
    if ($release -ceq '') { $release = '0.0.0' }
    return $release + '+' + (Get-WorkerCodeDigest $Directory).Substring(0, 8)
}
function Get-WorkerCodeChanges([string] $Source, [string] $Directory) {
    if ((Get-WorkerCodeRelease $Source) -ceq '') { throw 'worker_release_incomplete' }
    $offered = @(Get-WorkerReleaseFiles $Source)
    foreach ($name in $offered) {
        $new = Get-WorkerCodeHash (Join-Path $Source $name)
        if ($new -ceq '-') { throw 'worker_release_incomplete' }
        if ($new -cne (Get-WorkerCodeHash (Join-Path $Directory $name))) { $name }
    }
    foreach ($name in (Get-WorkerReleaseFiles $Directory)) {
        if ($name -cnotin $offered -and [IO.File]::Exists((Join-Path $Directory $name))) { $name }
    }
}
function Test-WorkerDowngrade([string] $Source, [string] $Directory) {
    # Hashes do not order releases; the release number does. An installed number that cannot be
    # read is not shown to be older. Two builds with one number cannot be told apart.
    $installed = Get-WorkerCodeRelease $Directory
    $offered = Get-WorkerCodeRelease $Source
    if ($installed -ceq '' -or $offered -ceq '') { return $true }
    return ([version]$installed -gt [version]$offered)
}
function Test-WorkerReadsServiceBindings([string] $Source, $Journal) {
    # service-bindings.jsonl exists since 1.1.40, service-changes.jsonl since 1.1.41, and each later record
    # since the version in $script:WorkerLaterRecords. An unreadable number is not shown to know them.
    $open = @(Get-WorkerServiceIntents $Journal -Kind service)
    $needed = if ($open.Count) { '1.1.41' } else { '1.1.40' }
    $lost = @(Get-WorkerLostRecords $Journal | ForEach-Object { $_.Kind })
    foreach ($record in $script:WorkerLaterRecords) { if ($record.Kind -cin $lost -or @($open | Where-Object { $_.binding.kind -ceq $record.Kind }).Count) { $needed = $record.Since } }
    $offered = Get-WorkerCodeRelease $Source
    return ($offered -cne '' -and [version]$offered -ge [version]$needed)
}
function Test-WorkerTrustsTenantRoot([string] $Directory) {
    # By the installed root or by the one that the agent changed to.
    $state = Read-WorkerIdentityState $Directory
    $state.receipt.Dispose()
    $root = Read-WorkerPinnedRoot $Directory $state
    try { return ((Get-WorkerAgentRootName $root) -cne '') } finally { $root.Dispose() }
}
function Test-WorkerReadsTenantRoot([string] $Source) {
    # Since 1.1.43. An unreadable number is not shown to do it.
    $offered = Get-WorkerCodeRelease $Source
    return ($offered -cne '' -and [version]$offered -ge [version]'1.1.43')
}
function Move-WorkerCodeFile([string] $New, [string] $Target, [string] $Old) {
    if ([IO.File]::Exists($Target)) { [IO.File]::Replace($New, $Target, $Old) } else { [IO.File]::Move($New, $Target) }
}
function Install-WorkerCode([string] $Source, [string] $Directory, [string[]] $Names) {
    # The caller holds both locks. Every new file is staged and checked first; then the marker is
    # written, the files are swapped, and removing the marker commits. Any failure puts the previous
    # set back, here or, if this process dies, at the next start (Restore-WorkerCode).
    $offered = @(Get-WorkerReleaseFiles $Source)
    $installed = @(Get-WorkerReleaseFiles $Directory)
    foreach ($name in $Names) {
        if ($name -cnotin $offered -and $name -cnotin $installed) { throw 'worker_upgrade_failed' }
    }
    $marker = Join-Path $Directory 'upgrade.pending'
    try {
        $lines = @()
        foreach ($name in $Names) {
            $path = Join-Path $Directory $name
            [IO.File]::Delete($path + '.old'); [IO.File]::Delete($path + '.new')
            if ($name -cnotin $offered) {
                if (![IO.File]::Exists($path)) { throw 'worker_upgrade_failed' }
                # The older bootstrap also understands a replacement with
                # only a backup. It will restore the file after interruption.
                $lines += 'replace ' + $name
                continue
            }
            [IO.File]::Copy((Join-Path $Source $name), $path + '.new', $false)
            Unblock-File -LiteralPath ($path + '.new')
            if ((Get-WorkerFileHash ($path + '.new')) -cne (Get-WorkerFileHash (Join-Path $Source $name))) { throw 'worker_upgrade_failed' }
            $lines += $(if ([IO.File]::Exists($path)) { 'replace ' + $name } else { 'add ' + $name })
        }
        Write-WorkerText $marker (($lines -join "`r`n") + "`r`n")
        foreach ($name in $Names) {
            $path = Join-Path $Directory $name
            if ($name -cin $offered) { Move-WorkerCodeFile ($path + '.new') $path ($path + '.old') }
            else { [IO.File]::Move($path, $path + '.old') }
        }
        [IO.File]::Delete($marker)
    } catch {
        try {
            $null = Restore-WorkerCode $Directory
            foreach ($name in $Names) { [IO.File]::Delete((Join-Path $Directory $name) + '.new') }
        } catch { throw 'worker_upgrade_restore_failed' }
        throw 'worker_upgrade_failed'
    }
    foreach ($name in $Names) { try { [IO.File]::Delete((Join-Path $Directory $name) + '.old') } catch { } }
}
function Test-WorkerReportMayBePending([string] $Directory, $Journal, $Clock) {
    # Releases before 1.1.0 free the operation lock before they send the report, and keep trying
    # until the lease deadline. No lease is longer than 120 seconds, so after that nothing is sent.
    $installed = Get-WorkerCodeRelease $Directory
    if ($installed -cne '' -and [version]$installed -ge [version]'1.1.0') { return $false }
    if ($null -ne $Journal.Pending -or ![IO.File]::Exists($Journal.Path)) { return $false }
    $age = ((& $Clock.Utc) - [IO.File]::GetLastWriteTimeUtc($Journal.Path)).TotalSeconds
    return ([Math]::Abs($age) -lt $script:WorkerV1.Lease)
}
function Get-WorkerModeName([string] $Directory) {
    try { if (Read-WorkerMode $Directory) { return 'read-only' } else { return 'delivery' } }
    catch { return 'unreadable' }
}
function Format-WorkerModeStatement([string] $Before, [bool] $ReadOnly) {
    $after = if ($ReadOnly) { 'read-only' } else { 'delivery' }
    $change = if ($Before -ceq $after) { 'The mode did not change.' }
    elseif ($ReadOnly) { 'THE MODE CHANGED: delivery is off, imports and bindings are refused.' }
    else { 'THE MODE CHANGED: delivery is on.' }
    return 'Local mode before this run: ' + $Before + '. Local mode now: ' + $after + '. ' + $change
}
function Update-WorkerInstallation([string] $Source, [string] $Directory, $Clock, [ValidateSet('keep','read-only','delivery')][string] $Mode, [bool] $AllowDowngrade, [scriptblock] $Stop, [scriptblock] $Start) {
    # An existing installation: replace the code if any of it differs, then set the mode, which stays
    # as it is unless one was asked for. A refusal changes nothing. Identity, holds, journal, keys
    # and the task's registration are never replaced.
    try { $operation = Open-WorkerOperationLock $Directory } catch { throw 'worker_operation_running' }
    $instance = $null; $stopped = $false; $done = $false; $restartFailed = $false
    try {
        $before = Get-WorkerModeName $Directory
        # What cannot be read cannot be kept: that becomes read-only, the same as a missing file.
        $readOnly = if ($Mode -ceq 'keep') { $before -cne 'delivery' } else { $Mode -ceq 'read-only' }
        $unfinished = [IO.File]::Exists((Join-Path $Directory 'upgrade.pending'))
        $names = @(Get-WorkerCodeChanges $Source $Directory)
        if ($unfinished -or $names.Count -gt 0) {
            # Wire.ps1 in an interrupted swap may belong to either release.
            if (!$unfinished -and !$AllowDowngrade -and (Test-WorkerDowngrade $Source $Directory)) { throw 'worker_downgrade_refused' }
            # With the operation lock held no operation runs. An interrupted import still has to be
            # undone, by the code that started it. Any other intent without a result is dead: its
            # process is gone, nothing replays it, and it stays in the journal for the server to
            # settle by reading the host.
            $journal = Open-WorkerJournal $Directory
            if ($null -ne $journal.Import) { throw 'worker_operation_unresolved' }
            $offered = Get-WorkerCodeRelease $Source
            if ((!$offered -or [version]$offered -lt [version]'1.1.53') -and (Test-WorkerWaitingKey $journal)) { throw 'worker_local_key_open' }
            # An unfinished first LDAPS setup is known only to releases that read its journal. Even
            # with -AllowDowngrade, no older release (or one whose number cannot be read) replaces them.
            if ($null -ne $journal.LdapsInit -and (Test-WorkerDowngrade $Source $Directory)) { throw 'worker_ldaps_initialize_open' }
            # The same for an unfinished change of an HTTP.sys application or a service, which older releases do not see.
            $openService = Test-WorkerServiceIntentOpen $journal
            if ($openService -and !(Test-WorkerReadsServiceBindings $Source $journal)) { throw 'worker_service_binding_open' }
            # Such a release asks for another certificate of the server than this agent trusts, and never connects again.
            if (!(Test-WorkerReadsTenantRoot $Source) -and (Test-WorkerTrustsTenantRoot $Directory)) { throw 'worker_tenant_root' }
            if (Test-WorkerReportMayBePending $Directory $journal $Clock) { throw 'worker_report_may_be_pending' }
            $stopped = $true
            $locks = Enter-WorkerUninstall $Directory $Clock $Stop {} $operation
            $instance = $locks.Instance
            # Before comparing: staging over an unfinished swap would delete the only previous copy.
            $null = Restore-WorkerCode $Directory
            if ($null -ne $journal.LdapsInit -and (Test-WorkerDowngrade $Source $Directory)) { throw 'worker_ldaps_initialize_open' }
            if ($openService -and !(Test-WorkerReadsServiceBindings $Source $journal)) { throw 'worker_service_binding_open' }
            if (!$AllowDowngrade -and (Test-WorkerDowngrade $Source $Directory)) { throw 'worker_downgrade_refused' }
            if ($null -ne $journal.Pending) {
                Write-WorkerLog @{ Directory = $Directory; Clock = $Clock } 'upgrade_dead_intent' $journal.Pending
                Write-Host (Get-WorkerEventText ('upgrade_dead_intent:' + $journal.Pending))
            }
            $old = Get-WorkerCodeDigest $Directory
            $names = @(Get-WorkerCodeChanges $Source $Directory)
            if ($names.Count -gt 0) { Install-WorkerCode $Source $Directory $names }
            Write-Host ('Installed code replaced. Old digest: ' + $old)
            Write-Host ('                         New digest: ' + (Get-WorkerCodeDigest $Directory))
        } else { Write-Host ('Installed code is unchanged. Digest: ' + (Get-WorkerCodeDigest $Directory)) }
        Set-WorkerMode $Directory $readOnly
        if ($Mode -ceq 'delivery') { Save-WorkerRoleConsent $Directory }
        if ($Mode -ceq 'read-only') { Remove-WorkerHostConsent $Directory }
        Write-Host (Format-WorkerModeStatement $before $readOnly)
        $done = $true
    } finally {
        if ($null -ne $instance) { $instance.Dispose() }
        $operation.Dispose()
        # Whatever happened, a task that was suspended is resumed; and a finished run leaves the
        # worker running, which also repairs a task an interrupted run left disabled. A failure here
        # does not take the place of an earlier one.
        if ($stopped -or $done) {
            try { & $Start }
            catch { $restartFailed = $true; Write-Host (Get-WorkerEventText 'worker_task_restart_failed') }
        }
    }
    if ($restartFailed) { throw 'worker_task_restart_failed' }
}
# The words for a failure, or what the failure itself says where there are none. Never nothing.
function Get-WorkerFailureText([string] $Message, [string] $Folder = $PSScriptRoot) {
    $text = Get-WorkerEventText $Message $Folder
    if ($text -ceq '') { return $Message }
    return $text
}
function Get-WorkerUpgradeAdvice([string] $Message, [string] $Directory) {
    # What to say when a run on an existing installation did not finish. The installed scripts know every record
    # on this host. The ones of the release that was refused may not.
    $text = Get-WorkerFailureText $Message $Directory
    if ($Message -ceq 'worker_task_restart_failed') { $text } else { 'The upgrade did not finish. ' + $text }
    'This host already has a worker: do not uninstall it and do not delete anything in its state directory. To see the installed version and mode, run ' + (Get-WorkerScriptCommand 'Status-Worker' '' $Directory) + ' in an elevated console. Correct the cause and run the installer again.'
    if ([IO.File]::Exists((Join-Path $Directory 'upgrade.pending'))) {
        'upgrade.pending is present: a swap was neither completed nor undone. The worker does not load a half-replaced set; running the installer again restores the previous one first.'
    }
}
function Read-WorkerMode([string] $Directory) {
    $path = Join-Path $Directory 'mode.json'
    if (![IO.File]::Exists($path)) { return $true }
    if (([IO.FileInfo]::new($path)).Length -gt 128) { throw 'worker_mode_invalid' }
    $bytes = [IO.File]::ReadAllBytes($path)
    # Whatever is wrong with the content, the cause is the mode file, not the network or the protocol.
    try {
        $mode = ConvertFrom-WorkerJson $bytes
        Assert-WorkerShape $mode @('read_only')
        if ($mode.read_only -isnot [bool]) { throw 'worker_mode_invalid' }
    } catch { throw 'worker_mode_invalid' }
    return $mode.read_only
}
function Set-WorkerMode([string] $Directory, [bool] $ReadOnly) {
    Write-WorkerText (Join-Path $Directory 'mode.json') (ConvertTo-Json -Compress @{ read_only = $ReadOnly })
}
# Every name a grant can hold. One with _restart allows the restart of that service. A service with
# its own certificate selection, and its restart, needs an explicit choice in the console: neither
# -EnableDelivery nor a consent file on this host allows it.
$script:WorkerRestartRoles = @('sql_server_restart')
$script:WorkerRoleNames = [string[]](@('http_sys_app','iis','ldaps','rdgw','rdp_listener','rds_role','sstp','winrm_https') +
    $script:WorkerServiceTargetKinds + $script:WorkerRestartRoles)
[Array]::Sort($script:WorkerRoleNames, [StringComparer]::Ordinal)
function Test-WorkerConsoleRole([string] $Name) { return ((Test-WorkerServiceTarget $Name) -or $Name -cin $script:WorkerRestartRoles) }
function Save-WorkerRoleConsent([string] $Directory) {
    $consent = @{ version = $script:WorkerV1.Agent; kinds = @($script:WorkerRoleNames | Where-Object { !(Test-WorkerConsoleRole $_) }) }
    Write-WorkerText (Join-Path $Directory 'delivery-consent.json') (ConvertTo-Json -Compress $consent)
}
# A service operator can veto console role grants locally. Unmanaged
# scheduled tasks never accept a server policy.
function Test-WorkerRoleBlock([string] $Directory) {
    return [IO.File]::Exists((Join-Path $Directory 'roles-disabled'))
}
function Test-WorkerRoleSet([string] $Value) {
    if ($Value -ceq '-') { return $true }
    if (!$Value -or $Value.Length -gt 256) { return $false }
    $previous = ''
    foreach ($part in $Value.Split('+')) {
        if ($part -cnotin $script:WorkerRoleNames -or
            [string]::CompareOrdinal($previous,$part) -ge 0) { return $false }
        $previous = $part
    }
    return $true
}
function Get-WorkerRoleReport($Context) {
    if (Test-WorkerRoleBlock $Context.Directory) { return 'blocked' }
    if ($Context['ConsoleRoles']) {
        if (!(Test-WorkerRoleSet $Context.ConsoleRoles)) { return 'blocked' }
        return ('managed:' + $Context.ConsoleRoles)
    }
    # The original three selectors use the host delivery mode alone.
    $names = foreach ($kind in $script:WorkerRoleNames) {
        if ($kind -cin @('iis','rdgw','rdp_listener')) { $kind; continue }
        try { Assert-WorkerRoleConsent $Context.Directory $kind; $kind } catch { }
    }
    return ('local:' + ($names -join '+'))
}
function Split-WorkerRoleReport([string] $Report) {
    # A server before worker 1.1.40 refuses a poll that names a role it does not know, and ignores
    # a header it does not know. Later roles therefore travel in their own header.
    $source, $roles = $Report.Split(':')
    if (!$roles) { return @{ Roles = $Report; Extra = ''; Services = '' } }
    $names = $roles.Split('+')
    $services = @($names | Where-Object { Test-WorkerConsoleRole $_ })
    $rest = @($names | Where-Object { $_ -cne 'http_sys_app' -and $_ -cnotin $services })
    return @{
        Roles = $source + ':' + $(if ($rest.Count) { $rest -join '+' } else { '-' })
        Extra = $(if ('http_sys_app' -cin $names) { 'http_sys_app' } else { '' })
        Services = $services -join '+'
    }
}
function Assert-WorkerBindingRoles([string] $Directory, $Binding, [string] $ConsoleRoles) {
    Assert-WorkerRoleConsent $Directory $Binding.kind $ConsoleRoles
    if (!$ConsoleRoles) { return }
    if (($Binding.kind -ceq 'sstp' -and $Binding.params['option.sstp_owner'] -ceq 'IIS wildcard') -or
        ($Binding.kind -ceq 'rds_role' -and $Binding.params['role'] -ceq 'RDWebAccess')) {
        Assert-WorkerRoleConsent $Directory 'iis' $ConsoleRoles
    }
    if ($Binding.kind -ceq 'rds_role' -and $Binding.params['role'] -ceq 'RDRedirector') {
        Assert-WorkerRoleConsent $Directory 'rdp_listener' $ConsoleRoles
    }
}
function Test-WorkerRestartGrant([string] $Directory, [string] $Kind, [string] $ConsoleRoles) {
    if (!$ConsoleRoles) { return $false }
    try { Assert-WorkerRoleConsent $Directory ($Kind + '_restart') $ConsoleRoles; return $true } catch { return $false }
}
function Assert-WorkerRoleConsent([string] $Directory, [string] $Kind, [string] $ConsoleRoles = '') {
    if (Test-WorkerRoleBlock $Directory) { throw 'worker_role_consent_required' }
    if ($ConsoleRoles) {
        if (!(Test-WorkerRoleSet $ConsoleRoles) -or $Kind -cnotin $ConsoleRoles.Split('+')) { throw 'worker_role_consent_required' }
        return
    }
    if (Test-WorkerConsoleRole $Kind) { throw 'worker_role_consent_required' }
    try {
        $path = Join-Path $Directory 'delivery-consent.json'
        if (([IO.FileInfo]::new($path)).Length -gt 1024) { throw 'worker_role_consent_required' }
        $consent = ConvertFrom-WorkerJson ([IO.File]::ReadAllBytes($path))
        Assert-WorkerShape $consent @('version','kinds')
        Assert-WorkerAgentVersion $consent.version
        if ($consent.kinds -isnot [array] -or $Kind -cnotin $consent.kinds) { throw 'worker_role_consent_required' }
    } catch { throw 'worker_role_consent_required' }
}
# The host administrator's separate consent to the first setup of the local LDAPS binding
# (initialize_binding). It is off unless written here, it ends at "until" (at most seven days
# ahead), and the first setup that completes removes it. Delivery consent does not imply it.
$script:WorkerInitializeConsentMaxHours = 168
function Save-WorkerInitializeConsent([string] $Directory, [datetime] $Utc, [int] $Hours = 24) {
    if ($Hours -lt 1 -or $Hours -gt $script:WorkerInitializeConsentMaxHours) { throw 'worker_initialize_consent_hours' }
    $consent = [ordered]@{ version = $script:WorkerV1.Agent; kinds = @('ldaps'); until = ConvertTo-WorkerUtc $Utc.ToUniversalTime().AddHours($Hours) }
    Write-WorkerText (Join-Path $Directory 'initialize-consent.json') (ConvertTo-Json -Compress $consent)
}
# The end of a consent in force, or $null when there is none (absent, unreadable, ended, or too far ahead).
function Get-WorkerInitializeConsentUntil([string] $Directory, [datetime] $Utc) {
    try {
        $path = Join-Path $Directory 'initialize-consent.json'
        $file = [IO.FileInfo]::new($path)
        if (!$file.Exists -or $file.Length -gt 1024) { return $null }
        $consent = ConvertFrom-WorkerJson ([IO.File]::ReadAllBytes($path))
        Assert-WorkerShape $consent @('version','kinds','until')
        Assert-WorkerAgentVersion $consent.version
        if ($consent.kinds -isnot [array] -or 'ldaps' -cnotin $consent.kinds) { return $null }
        $until = ConvertFrom-WorkerUtc $consent.until
        $now = $Utc.ToUniversalTime()
        if ($now -lt $until -and $until -le $now.AddHours($script:WorkerInitializeConsentMaxHours)) { return $until }
        return $null
    } catch { return $null }
}
function Test-WorkerInitializeConsent([string] $Directory, [datetime] $Utc) {
    return ($null -ne (Get-WorkerInitializeConsentUntil $Directory $Utc))
}
function Assert-WorkerInitializeConsent([string] $Directory, [datetime] $Utc) {
    if (!(Test-WorkerInitializeConsent $Directory $Utc)) { throw 'worker_initialize_consent_required' }
}
function Remove-WorkerInitializeConsent([string] $Directory) { Remove-WorkerHostConsent $Directory @('initialize-consent.json') }
function Close-WorkerInitializeConsent($Context) {
    # The setup it was given for has ended, and that result stands. A consent left behind ends by itself within
    # a day and only allows what the server still has to approve on its own. Returns whether it is gone.
    try { Remove-WorkerInitializeConsent $Context.Directory; return $true }
    catch {
        try { Write-WorkerLog $Context 'worker_consent_not_withdrawn' } catch { }
        return $false
    }
}
# Withdraws what the administrator of this computer allowed on it. One that can't be removed does not keep the
# others, and only what is gone counts as withdrawn.
function Remove-WorkerHostConsent([string] $Directory, [string[]] $Names = @('delivery-consent.json','initialize-consent.json','enrollment-consent.json')) {
    $left = $false
    foreach ($name in $Names) {
        $path = Join-Path $Directory $name
        try { [IO.File]::Delete($path) } catch { $left = $true }
        if ([IO.File]::Exists($path)) { $left = $true }
    }
    if ($left) { throw 'worker_consent_not_withdrawn' }
}
# The host administrator's consent to certificate requests through this computer's account. Without
# it, and without adcs-operations.json, no server can make this agent request a certificate.
# A signed-in server never writes it: only the installer and setup do, on this computer.
function Save-WorkerEnrollmentConsent([string] $Directory) {
    $consent = [ordered]@{ version = $script:WorkerV1.Agent; kinds = @('adcs') }
    Write-WorkerText (Join-Path $Directory 'enrollment-consent.json') (ConvertTo-Json -Compress $consent)
}
function Test-WorkerEnrollmentConsent([string] $Directory) {
    try {
        $file = [IO.FileInfo]::new((Join-Path $Directory 'enrollment-consent.json'))
        if (!$file.Exists -or $file.Length -gt 1024) { return $false }
        $consent = ConvertFrom-WorkerJson ([IO.File]::ReadAllBytes($file.FullName))
        Assert-WorkerShape $consent @('version','kinds')
        Assert-WorkerAgentVersion $consent.version
        return ($consent.kinds -is [array] -and 'adcs' -cin $consent.kinds)
    } catch { return $false }
}
function Remove-WorkerEnrollmentConsent([string] $Directory) { Remove-WorkerHostConsent $Directory @('enrollment-consent.json') }
function Get-WorkerEnrollmentWarning {
    return @(
        'This allows VERNIMP to request certificates from Microsoft AD CS through this computer.'
        'The CA sees the requests as coming from this computer account. Which CAs and templates are used is set in the VERNIMP console, and only certificates with approval are requested.'
        'To limit this computer to certain CAs and templates, also create adcs-operations.json as described in the Windows agent guide.'
    ) -join [Environment]::NewLine
}
function Get-WorkerInitializeWarning {
    return @(
        'This allows VERNIMP, once, to set up the LDAPS certificate of this domain controller for the first time:'
        '  - if the controller serves a certificate it picked from LocalMachine\My on its own and the NTDS store is empty,'
        '    VERNIMP adds exactly that certificate to the NTDS store, so that later renewals cannot change it by accident;'
        '  - if the controller serves no certificate, VERNIMP adds the certificate it delivered to the NTDS store.'
        'Each needs a single-use approval in the VERNIMP console as well. VERNIMP never removes a certificate it did not add.'
        'The consent ends after the first setup that completes, or at the time shown, whichever comes first.'
    ) -join [Environment]::NewLine
}
function Get-WorkerDeliveryWarning {
    return @(
        'Enabling delivery lets VERNIMP, over the private worker channel, do all of the following on this host:'
        '  - import a private key and certificate into LocalMachine\My and its intermediate certificates into LocalMachine\CA;'
        '  - change which certificate an EXISTING IIS HTTPS binding, the RD Gateway, or the RDP listener uses;'
        '  - rotate the local NTDS LDAPS certificate, a named WinRM HTTPS listener, an RRAS SSTP certificate or one role in a local RDS deployment;'
        '  - change the certificate of an existing HTTP.sys registration of another application, named by address, port and application ID;'
        '  - update a shared SSTP and IIS wildcard only when the pairing explicitly chooses it;'
        '  - for the RDP listener, grant NETWORK SERVICE read access to the key it imported.'
        'An LDAPS rotation removes the previous certificate entry from NTDS\My. Its key and its LocalMachine\My copy are retained.'
        'SSTP and RDS certificate updates may restart the affected service.'
        'SQL Server, report servers, the IIS Management Service, AD FS and Web Application Proxy are not included. Each needs its own choice for this host in the console, and so does a restart of SQL Server.'
        'Confirm only after the host, the roles and the paired bindings have been verified.'
    ) -join [Environment]::NewLine
}
function Test-WorkerInputRedirected { return [Console]::IsInputRedirected }
function Resolve-WorkerInstallMode([bool] $EnableDelivery, [scriptblock] $Confirm, $Logging, [bool] $ReadOnly = $false, [bool] $Existing = $false) {
    # Returns 'read-only', 'delivery' or, for an existing installation with neither switch, 'keep'.
    # A new installation is read-only without a question, and so is -ReadOnly. Turning delivery on
    # needs the local administrator to type ENABLE, every time the switch is given, and is refused
    # while PowerShell logging could record the worker's secrets.
    if ($EnableDelivery -and $ReadOnly) { throw 'worker_mode_switches_conflict' }
    if (!$EnableDelivery) {
        if ($Existing -and !$ReadOnly) { return 'keep' }
        return 'read-only'
    }
    $refusal = Get-WorkerLoggingRefusal $Logging
    if ($refusal -cne '') { throw $refusal }
    # Read-Host takes its answer from piped or redirected input, so that is refused before the
    # question; with -NonInteractive it throws.
    if (Test-WorkerInputRedirected) { throw 'worker_mode_no_console' }
    try { $answer = & $Confirm } catch { throw 'worker_mode_no_console' }
    if ($answer -cne 'ENABLE') { throw 'worker_mode_change_cancelled' }
    return 'delivery'
}
# A hold stops IIS writes to an address and port after a write there that did not pass its checks.
# It outlasts the operation and the process, and only a host administrator releases it, with
# Clear-WorkerHold.ps1. No lease can: the server has no operation for it.
$script:WorkerHoldReasons = @('check_not_completed','binding_http_sys_other_changed','binding_http_sys_other_unverified','binding_iis_other_changed','binding_iis_other_unverified','binding_iis_commit_failed')
function Format-WorkerEndpoint([string] $Ip, [string] $Port) {
    if ($Ip.Contains(':')) { return '[' + $Ip + ']:' + $Port }
    return $Ip + ':' + $Port
}
function Read-WorkerIisHolds([string] $Directory) {
    # No file is no hold. A file that is there but cannot be read or understood throws: it is not
    # shown to hold nothing.
    $path = Join-Path $Directory 'holds.json'
    try {
        try { $null = [IO.File]::GetAttributes($path) }
        catch { if (Test-WorkerNotThere $_) { return }; throw }
        if (([IO.FileInfo]::new($path)).Length -gt 65536) { throw 'hold_state_unreadable' }
        $state = ConvertFrom-WorkerJson ([IO.File]::ReadAllBytes($path))
        Assert-WorkerShape $state @('holds')
        if ($state.holds -isnot [array]) { throw 'hold_state_unreadable' }
        foreach ($hold in $state.holds) {
            Assert-WorkerShape $hold @('ip','port','since','reason','operation')
            Assert-WorkerPattern $hold.ip '\A(?:\*|[0-9a-f:.]{2,45})\z'
            Assert-WorkerPattern $hold.port '\A[0-9]{1,5}\z'
            $null = ConvertFrom-WorkerUtc $hold.since
            if ($script:WorkerHoldReasons -cnotcontains $hold.reason) { throw 'hold_state_unreadable' }
            Assert-WorkerId $hold.operation
        }
    } catch { throw 'hold_state_unreadable' }
    return $state.holds
}
function Save-WorkerIisHolds([string] $Directory, $Holds) {
    # Under the operation lock: the agent writes while it runs a lease, the clear script takes it.
    Write-WorkerText (Join-Path $Directory 'holds.json') (ConvertTo-Json -Compress -Depth 4 -InputObject @{ holds = @($Holds) })
}
function Find-WorkerIisHold([string] $Directory, $Params) {
    # The hold that covers a write to this binding, or nothing. "*" and the wildcard addresses
    # cover every address of their port, both ways: their HTTP.sys entries serve it too.
    try { $holds = @(Read-WorkerIisHolds $Directory) }
    catch { return @{ ip = [string]$Params.ip; port = [string]$Params.port; reason = 'hold_state_unreadable' } }
    $any = @('*','0.0.0.0','::')
    foreach ($hold in $holds) {
        if ($hold.port -ceq $Params.port -and ($hold.ip -ceq $Params.ip -or $any -ccontains $hold.ip -or $any -ccontains $Params.ip)) { return $hold }
    }
}
function Find-WorkerIisPortHold([string] $Directory, [string] $Port) {
    # Any IIS hold on this port, whatever its address, or nothing.
    try { $holds = @(Read-WorkerIisHolds $Directory) }
    catch { return @{ ip = '*'; port = $Port; reason = 'hold_state_unreadable' } }
    foreach ($hold in $holds) { if ($hold.port -ceq $Port) { return $hold } }
}
function Set-WorkerIisHold([string] $Directory, $Params, [string] $Reason, [string] $Operation, [datetime] $Utc) {
    $others = @(Read-WorkerIisHolds $Directory | Where-Object { !($_.ip -ceq $Params.ip -and $_.port -ceq $Params.port -and $_.operation -ceq $Operation) })
    $hold = [ordered]@{ ip = [string]$Params.ip; port = [string]$Params.port; since = ConvertTo-WorkerUtc $Utc; reason = $Reason; operation = $Operation }
    Save-WorkerIisHolds $Directory (@($others) + @($hold))
}
function Remove-WorkerIisHold([string] $Directory, $Params, [string] $Operation) {
    # Only the operation that set a hold releases it, once its own checks have passed.
    $others = @(Read-WorkerIisHolds $Directory | Where-Object { !($_.ip -ceq $Params.ip -and $_.port -ceq $Params.port -and $_.operation -ceq $Operation) })
    Save-WorkerIisHolds $Directory $others
}
function Clear-WorkerIisHolds($Context, [scriptblock] $Confirm) {
    # The administrator's release, at the console, as ENABLE is asked. Returns the endpoints
    # released. Only what was shown is released: a hold set while the question stood stays.
    $unreadable = $false; $shown = @()
    try { $shown = @(Read-WorkerIisHolds $Context.Directory) } catch { $unreadable = $true }
    if (!$unreadable -and $shown.Count -eq 0) { Write-Host 'No IIS write is held on this host.'; return }
    if ($unreadable) { Write-Host 'The hold file (holds.json) cannot be read, so every IIS write is refused. Releasing it forgets whatever it held.' }
    foreach ($hold in $shown) { Write-Host ('  ' + (Format-WorkerEndpoint $hold.ip $hold.port) + '  since ' + $hold.since + '  ' + $hold.reason) }
    if (Test-WorkerInputRedirected) { throw 'worker_hold_no_console' }
    try { $answer = & $Confirm } catch { throw 'worker_hold_no_console' }
    if ($answer -cne 'CLEAR') { throw 'worker_hold_clear_cancelled' }
    try { $lock = Open-WorkerOperationLock $Context.Directory } catch { throw 'worker_hold_busy' }
    try {
        if ($unreadable) {
            Save-WorkerIisHolds $Context.Directory @()
            Write-WorkerLog $Context 'iis_hold_cleared'
            return
        }
        $keys = @(foreach ($hold in $shown) { $hold.ip + '|' + $hold.port + '|' + $hold.operation })
        $now = @(Read-WorkerIisHolds $Context.Directory)
        Save-WorkerIisHolds $Context.Directory @($now | Where-Object { $keys -cnotcontains ($_.ip + '|' + $_.port + '|' + $_.operation) })
        foreach ($hold in $shown) {
            $endpoint = Format-WorkerEndpoint $hold.ip $hold.port
            Write-WorkerLog $Context 'iis_hold_cleared' $endpoint
            $endpoint
        }
    } finally { $lock.Dispose() }
}
function Get-WorkerBindingKey($Binding) {
    $p = $Binding.params
    # Delimiters cannot occur in the site or host. The endpoint uses canonical IP text.
    switch -CaseSensitive ($Binding.kind) {
        'iis' { return ('iis|' + $p.site + '|' + $p.ip + '|' + $p.port + '|' + $p.hostname) }
        'winrm_https' { return ('winrm_https|' + $p.address) }
        'rds_role' { return ('rds_role|' + $p.role) }
        { $_ -cin @('reporting_services','sql_server') } { return ($_ + '|' + $p.instance) }
        # Names of policies can differ only in a way that a comparison of text does not see, for example ss and the sharp s.
        'nps' { return ('nps|' + (Get-WorkerSha256 ($script:WorkerUtf8.GetBytes($p.policy)))) }
        'http_sys_app' { return ('http_sys_app|' + $p.address + '|' + $p.port + '|' + $p.app_id) }
        default { return $Binding.kind }
    }
}
function Test-WorkerRoleBindIntent($Binding) { return ($Binding.kind -cin @('ldaps','winrm_https','sstp','rds_role','http_sys_app') -or (Test-WorkerServiceTarget $Binding.kind)) }
function Test-WorkerRoleLeafRecorded($Journal, [string] $Fingerprint) {
    foreach ($intent in $Journal.RoleBindIntents.Values) {
        if ($intent.previous -ceq $Fingerprint -or $intent.written -ceq $Fingerprint) { return $true }
    }
    # The first LDAPS setup links the NTDS entry to this key; it is not replaced under it.
    $init = $Journal['LdapsInit']
    if (($null -ne $init -and $init.written -ceq $Fingerprint) -or $Journal['LdapsInitialized'] -ceq $Fingerprint) { return $true }
    foreach ($table in @($Journal.Previous, $Journal.Written)) {
        foreach ($key in $table.Keys) {
            if (($key -cmatch '\A(?:ldaps\z|sstp\z|winrm_https\||rds_role\||http_sys_app\|)' -or (Test-WorkerServiceTarget $key.Split('|')[0])) -and $table[$key] -ceq $Fingerprint) { return $true }
        }
    }
    return $false
}
function Set-WorkerRoleBindIntent($Journal, $Row) {
    Assert-WorkerShape $Row @('phase','id','binding','previous','written','scope') @('rollback')
    Assert-WorkerBinding $Row.binding
    Assert-WorkerFingerprint $Row.previous -Optional
    Assert-WorkerFingerprint $Row.written
    Assert-WorkerFingerprint $Row.scope -Optional
    $httpsScope = $Row.binding.kind -cin @('sstp','http_sys_app') -or ($Row.binding.kind -ceq 'rds_role' -and $Row.binding.params.role -ceq 'RDWebAccess')
    if (!(Test-WorkerRoleBindIntent $Row.binding) -or (Test-WorkerServiceTarget $Row.binding.kind) -or $Row.previous -ceq $Row.written -or $httpsScope -ne ($Row.scope -cne '')) { throw 'journal_invalid' }
    if ($Row.Contains('rollback') -and ($Row.binding.kind -cne 'ldaps' -or $Row.rollback -isnot [bool])) { throw 'journal_invalid' }
    $Journal.RoleBindIntents[(Get-WorkerBindingKey $Row.binding)] = $Row
}
function Set-WorkerRoleEvent($Journal, $Row) {
    Assert-WorkerId $Row.id
    if (!$Journal.Seen.Contains($Row.id)) { throw 'journal_invalid' }
    if ($Row.phase -ceq 'bind_intent') { Set-WorkerRoleBindIntent $Journal $Row; return }
    if ($Row.phase -ceq 'bind_observed') {
        Assert-WorkerShape $Row @('phase','id','binding','observed','reason')
        Assert-WorkerFingerprint $Row.observed
        if ($Row.reason -cne 'store_and_ldaps_agree') { throw 'journal_invalid' }
    } else { Assert-WorkerShape $Row @('phase','id','binding') }
    Assert-WorkerBinding $Row.binding
    if ($Row.phase -cin @('bind_unapplied','bind_cleared') -and $Row.binding.kind -cne 'http_sys_app') { throw 'journal_invalid' }
    $key = Get-WorkerBindingKey $Row.binding
    if (!$Journal.RoleBindIntents.ContainsKey($key)) { throw 'journal_invalid' }
    $intent = $Journal.RoleBindIntents[$key]
    if ($intent.id -cne $Row.id -or $intent.binding.kind -cne $Row.binding.kind) { throw 'journal_invalid' }
    $ldaps = $intent.binding.kind -ceq 'ldaps'
    $restoring = $intent.Contains('restoring')
    switch -CaseSensitive ($Row.phase) {
        'bind_effect' {
            if ($restoring) { throw 'journal_invalid' }
            Set-WorkerJournalEffect $Journal $Row.id @{ kind = 'bind'; binding = $intent.binding; previous = $intent.previous; written = $intent.written }
            if ($ldaps) { $Journal.LdapsWasRollback = $intent['rollback'] -eq $true }
        }
        'bind_observed' {
            if (!$ldaps) { throw 'journal_invalid' }
            if (!$restoring -and $Row.observed -ceq $intent.written) {
                Set-WorkerJournalEffect $Journal $Row.id @{ kind = 'bind'; binding = $intent.binding; previous = $intent.previous; written = $intent.written }
                $Journal.LdapsWasRollback = $intent['rollback'] -eq $true
            }
            [void]$Journal.RoleBindIntents.Remove($key)
        }
        'bind_restore' {
            if (!$ldaps -or $restoring) { throw 'journal_invalid' }
            $intent['restoring'] = $true
        }
        'bind_restored' {
            if (!$ldaps -or !$restoring) { throw 'journal_invalid' }
            [void]$Journal.RoleBindIntents.Remove($key)
        }
        # HTTP.sys applications only: the write did not take effect.
        'bind_unapplied' { [void]$Journal.RoleBindIntents.Remove($key) }
        'bind_cleared' {
            # Cleared by a host administrator (Clear-WorkerHttpSysAppIntents). The registration can hold
            # either certificate, so the keys of both stay protected as after a write.
            Set-WorkerJournalEffect $Journal $Row.id @{ kind = 'bind'; binding = $intent.binding; previous = $intent.previous; written = $intent.written }
        }
        default { throw 'journal_invalid' }
    }
}
# A certificate change of a service with its own selection (ServiceTargets.ps1) keeps its own journal,
# service-changes.jsonl, which an older agent does not read. The phases are explained there. An agent
# before the version in Since refuses that file with a kind it does not know, so each of these kinds has
# a record of its own.
# Mark: journal.jsonl gets this one row before the first change of the kind: an operation that never had a
# lease, which every agent reads as one without a result. From then on the file has to exist. A restore
# that leaves it out would otherwise look like a host without an unfinished change.
$script:WorkerLaterRecords = @(
    @{ Kind = 'adfs'; Since = '1.1.43'; File = 'service-changes-2.jsonl'; Mark = 'service_changes_2_started'; Lost = 'binding_adfs_record_missing'
        Label = 'AD FS'; Check = 'Check the certificates of AD FS on every server.' }
    @{ Kind = 'nps'; Since = '1.1.46'; File = 'service-changes-3.jsonl'; Mark = 'service_changes_3_started'; Lost = 'binding_nps_record_missing'
        Label = 'Network Policy Server'; Check = 'Check the certificate of each network policy in nps.msc.' }
    @{ Kind = 'exchange'; Since = '1.1.48'; File = 'service-changes-4.jsonl'; Mark = 'service_changes_4_started'; Lost = 'binding_exchange_record_missing'
        Label = 'the mail services of Exchange'; Check = 'Check the certificate of each connector, of IMAP and of POP.' })
function Get-WorkerLaterRecord([string] $Kind) { return ($script:WorkerLaterRecords | Where-Object { $_.Kind -ceq $Kind }) }
function Get-WorkerChangePath($Journal, [string] $Kind) {
    $record = Get-WorkerLaterRecord $Kind
    return $(if ($null -eq $record) { $Journal.ServiceChangePath } else { Join-Path $Journal.Directory $record.File })
}
function Get-WorkerLostRecords($Journal) {
    return @($script:WorkerLaterRecords | Where-Object { $null -ne $Journal['Seen'] -and $Journal.Seen.Contains($_.Mark) -and ![IO.File]::Exists((Join-Path $Journal.Directory $_.File)) })
}
function Assert-WorkerServiceRecord($Journal, $Binding) {
    foreach ($record in @(Get-WorkerLostRecords $Journal)) { if ($record.Kind -ceq $Binding.kind) { throw $record.Lost } }
}
function Register-WorkerServiceRecord($Journal, [string] $Kind) {
    $record = Get-WorkerLaterRecord $Kind
    if ($null -eq $record -or $Journal.Seen.Contains($record.Mark)) { return }
    try { New-WorkerServiceRecord $Journal $record } catch { throw 'journal_fault' }
    Add-WorkerJournal $Journal @{ phase = 'intent'; id = $record.Mark }
    [void]$Journal.Seen.Add($record.Mark)
}
function New-WorkerServiceRecord($Journal, $Record) {
    # Never replaces a file.
    $stream = [IO.FileStream]::new((Join-Path $Journal.Directory $Record.File), 'OpenOrCreate', 'ReadWrite', 'Read', 4096, 'WriteThrough')
    try { $stream.Flush($true) } finally { $stream.Dispose() }
}
function Set-WorkerServiceRightsOver($Journal, [string] $Key, [string] $Leaf, [bool] $Over) {
    # Over: no process of the service has this certificate.
    foreach ($right in @($Journal.ServiceRights.Values)) {
        if ($right.leaf -cne $Leaf -or (Get-WorkerBindingKey $right.binding) -cne $Key) { continue }
        if ($Over) { $right['over'] = $true } else { foreach ($name in @('over','process')) { [void]$right.Remove($name) } }
    }
}
function Set-WorkerServiceEvent($Journal, $Row) {
    Assert-WorkerId $Row.id
    if (!$Journal.Seen.Contains($Row.id)) { throw 'journal_invalid' }
    Assert-WorkerBinding $Row.binding
    if (!(Test-WorkerServiceTarget $Row.binding.kind)) { throw 'journal_invalid' }
    $key = Get-WorkerBindingKey $Row.binding
    if ($Row.phase -ceq 'service_intent') {
        Assert-WorkerShape $Row @('phase','id','binding','previous','written','from','to','settings','grant','services','stamp')
        Assert-WorkerFingerprint $Row.previous -Optional
        Assert-WorkerFingerprint $Row.written
        if ($Journal.RoleBindIntents.ContainsKey($key) -or $Row.previous -ceq $Row.written -or $Row.from -isnot [array] -or $Row.to -isnot [array] -or
            $Row.from.Count -lt 1 -or $Row.from.Count -gt 256 -or $Row.to.Count -ne $Row.from.Count) { throw 'journal_invalid' }
        for ($i = 0; $i -lt $Row.from.Count; $i++) {
            foreach ($fact in @($Row.from[$i], $Row.to[$i])) { Assert-WorkerPattern $fact '\A[\x20-\x7e]{1,1023}=[\x20-\x7e]{0,255}\z' }
            if ((Split-WorkerServiceFact $Row.from[$i])[0] -cne (Split-WorkerServiceFact $Row.to[$i])[0]) { throw 'journal_invalid' }
        }
        Assert-WorkerFingerprint $Row.settings -Optional
        Assert-WorkerPattern $Row.stamp '\A[0-9]{0,19}\z'
        if ($Row.grant -cne '') { Assert-WorkerPattern $Row.grant '\AS-1-[0-9-]{3,180}\z' }
        if ($Row.services -isnot [array] -or $Row.services.Count -gt 32) { throw 'journal_invalid' }
        foreach ($service in $Row.services) {
            Assert-WorkerShape $service @('name','process')
            Assert-WorkerPattern $service.name ('\A' + $script:WorkerServiceName + '\z')
            # Process 0: the service was stopped before the change. Then it is the only one here.
            if (($service.process -isnot [int] -and $service.process -isnot [long]) -or $service.process -lt $(if ($Row.services.Count -eq 1) { 0 } else { 1 })) { throw 'journal_invalid' }
        }
        $Journal.RoleBindIntents[$key] = $Row
        Set-WorkerServiceRightsOver $Journal $key $Row.written $false
        if ($Row.grant -cne '') { $Journal.ServiceRights[$Row.id] = @{ id = $Row.id; binding = $Row.binding; leaf = $Row.written; reader = $Row.grant } }
        return
    }
    # Read access that the agent gave to a service, by the operation that gave it.
    if ($Row.phase -ceq 'service_right') {
        Assert-WorkerShape $Row @('phase','id','binding','leaf','reader')
        Assert-WorkerFingerprint $Row.leaf
        Assert-WorkerPattern $Row.reader '\AS-1-[0-9-]{3,180}\z'
        if ($Journal.ServiceRights.ContainsKey($Row.id)) { throw 'journal_invalid' }
        $Journal.ServiceRights[$Row.id] = @{ id = $Row.id; binding = $Row.binding; leaf = $Row.leaf; reader = $Row.reader }
        return
    }
    if ($Row.phase -cin @('service_right_waits','service_right_ended')) {
        # waits: another certificate is selected, but this process can still have the one of the right. 0: not any more.
        $ended = $Row.phase -ceq 'service_right_ended'
        Assert-WorkerShape $Row $(if ($ended) { @('phase','id','binding') } else { @('phase','id','binding','process') })
        if (!$Journal.ServiceRights.ContainsKey($Row.id) -or (Get-WorkerBindingKey $Journal.ServiceRights[$Row.id].binding) -cne $key) { throw 'journal_invalid' }
        if ($ended) { [void]$Journal.ServiceRights.Remove($Row.id); return }
        if (($Row.process -isnot [int] -and $Row.process -isnot [long]) -or $Row.process -lt 0) { throw 'journal_invalid' }
        $Journal.ServiceRights[$Row.id]['process'] = $Row.process
        [void]$Journal.ServiceRights[$Row.id].Remove('over')
        return
    }
    if (!$Journal.RoleBindIntents.ContainsKey($key) -or $Journal.RoleBindIntents[$key].id -cne $Row.id) { throw 'journal_invalid' }
    $intent = $Journal.RoleBindIntents[$key]
    switch -CaseSensitive ($Row.phase) {
        'service_writing' {
            Assert-WorkerShape $Row @('phase','id','binding')
            if (@($intent.services).Count -eq 0) { throw 'journal_invalid' }
            $intent['touched'] = $true
        }
        'service_selected' {
            # process: what ran when the new selection was seen, or 0. It can have read either one.
            Assert-WorkerShape $Row @('phase','id','binding','process','stamp')
            Assert-WorkerPattern $Row.stamp '\A[0-9]{0,19}\z'
            if (($Row.process -isnot [int] -and $Row.process -isnot [long]) -or $Row.process -lt 0 -or
                @($intent.services).Count -eq 0 -or ($intent.Contains('selected') -and $intent.stamp -ceq $Row.stamp) -or $intent['back']) { throw 'journal_invalid' }
            $intent['selected'] = $Row.process
            $intent['stamp'] = $Row.stamp
        }
        { $_ -cin @('service_stopping','service_stopped','service_started') } {
            Assert-WorkerShape $Row @('phase','id','binding','name')
            $service = @($intent.services | Where-Object { $_.name -ceq $Row.name })
            if ($service.Count -ne 1) { throw 'journal_invalid' }
            $before = @{ service_stopping = @($null,'stopping','stopped','started'); service_stopped = @('stopping'); service_started = @('stopping','stopped') }[$Row.phase]
            if ($service[0]['state'] -cnotin $before) { throw 'journal_invalid' }
            $service[0]['state'] = $Row.phase.Substring(8)
            # The service was seen stopped, so no process from before is left.
            if ($Row.phase -ceq 'service_stopped' -and $Row.name -ceq @($intent.services)[-1].name) {
                foreach ($process in @('selected','stale')) { if ($intent.Contains($process)) { $intent[$process] = 0 } }
            }
        }
        'service_back' {
            # stale: the process that can still have another certificate, or 0.
            Assert-WorkerShape $Row @('phase','id','binding','stale','stamp')
            Assert-WorkerPattern $Row.stamp '\A[0-9]{0,19}\z'
            if (($Row.stale -isnot [int] -and $Row.stale -isnot [long]) -or $Row.stale -lt 0 -or ($intent.Contains('stale') -and $intent.stamp -ceq $Row.stamp)) { throw 'journal_invalid' }
            $intent['back'] = $true
            $intent['stale'] = $Row.stale
            $intent['stamp'] = $Row.stamp
        }
        'service_held' {
            Assert-WorkerShape $Row @('phase','id','binding','reason','down')
            if ($Row.reason -cnotin $script:WorkerServiceHoldReasons -or $Row.down -isnot [array] -or
                # Exchange has no service here that the agent stops. Its row names what cannot be read, or the port that does not show its former certificate.
                ($Row.reason -cin @('binding_exchange_not_back','binding_exchange_unreadable')) -ne ($intent.binding.kind -ceq 'exchange' -and $Row.down.Count -eq 1 -and $Row.down[0] -cmatch ('\A' + $script:WorkerExchangeDetail + '\z')) -or
                ($intent.binding.kind -cne 'exchange' -and @($Row.down | Where-Object { $_ -cnotin @($intent.services | ForEach-Object { $_.name }) }).Count)) { throw 'journal_invalid' }
            $intent['held'] = $Row.reason
            $intent['down'] = $Row.down
            # Another selection could have been in place, so the recorded processes prove nothing now.
            if ($Row.reason -cin @('binding_service_changed','binding_service_unreadable')) {
                $intent['touched'] = $true
                foreach ($process in @('selected','stale')) { [void]$intent.Remove($process) }
            }
        }
        'service_closed' {
            Assert-WorkerShape $Row @('phase','id','binding','outcome')
            if ($Row.outcome -cnotin @('applied','unapplied','cleared')) { throw 'journal_invalid' }
            # The service was proven to run with one of the two, so its process has no other certificate.
            if ($Row.outcome -cne 'cleared' -and @($intent.services).Count) {
                foreach ($leaf in @($intent.previous, $intent.written)) { Set-WorkerServiceRightsOver $Journal $key $leaf ($leaf -cne $(if ($Row.outcome -ceq 'applied') { $intent.written } else { $intent.previous })) }
            }
            if ($Row.outcome -ceq 'unapplied') { [void]$Journal.RoleBindIntents.Remove($key); return }
            # Going back needs what each service of Exchange had before.
            if ($intent.binding.kind -ceq 'exchange') { $Journal['ExchangeLast'] = $(if ($Row.outcome -ceq 'applied') { $intent }) }
            # Cleared by a host administrator (Clear-WorkerHold.ps1): the service can have either
            # certificate, so the keys of both stay protected as after a write.
            Set-WorkerJournalEffect $Journal $Row.id @{ kind = 'bind'; binding = $intent.binding; previous = $intent.previous; written = $intent.written }
        }
        default { throw 'journal_invalid' }
    }
}
function Add-WorkerServiceEvent($Journal, $Row) {
    try {
        Set-WorkerServiceEvent $Journal $Row
        Write-WorkerJournalRow @{ Path = (Get-WorkerChangePath $Journal $Row.binding.kind) } $Row
    } catch { throw 'journal_fault' }
}
# The first setup of the LDAPS binding keeps its own journal, ldaps-initialize.jsonl, which an
# older agent does not read: its rows never change what an older agent finds in the other two.
# intent -> written -> done; intent|written -> abandoned (a complete read showed the store without
# the entry; "others" counts the entries of others it left as they were); intent|written -> recover
# -> recovered (the agent's own entry was removed again; "place" says whether the store was empty and
# port 636 then showed what it showed before: returned, changed or unknown). Rows are never removed: LdapsInitLast keeps
# how the last one ended, for the local status.
function Set-WorkerLdapsInitEvent($Journal, $Row) {
    Assert-WorkerId $Row.id
    if (!$Journal.Seen.Contains($Row.id)) { throw 'journal_invalid' }
    $pending = $Journal['LdapsInit']
    switch -CaseSensitive ($Row.phase) {
        'init_intent' {
            Assert-WorkerShape $Row @('phase','id','binding','mode','written','baseline')
            Assert-WorkerBinding $Row.binding
            Assert-WorkerFingerprint $Row.written
            Assert-WorkerFingerprint $Row.baseline -Optional
            if ($Row.binding.kind -cne 'ldaps' -or $null -ne $pending -or
                !(($Row.mode -ceq 'adopt_served' -and $Row.baseline -ceq $Row.written) -or ($Row.mode -ceq 'first_activation' -and $Row.baseline -ceq ''))) { throw 'journal_invalid' }
            $Journal.LdapsInit = @{ id = $Row.id; binding = $Row.binding; mode = $Row.mode; written = $Row.written; baseline = $Row.baseline; Phase = 'intent' }
            return
        }
        'init_done' {
            Assert-WorkerShape $Row @('phase','id','binding','observed')
            Assert-WorkerFingerprint $Row.observed
        }
        'init_recovered' {
            Assert-WorkerShape $Row @('phase','id','binding') @('place','by')
            if ($Row.Contains('place') -and ($Row.place -isnot [string] -or $Row.place -cnotin @('returned','changed','unknown'))) { throw 'journal_invalid' }
            # Closed by the host administrator (Close-WorkerLdapsInitByAdministrator): only with the place shown back.
            if ($Row.Contains('by') -and ($Row.by -isnot [string] -or $Row.by -cne 'administrator' -or !$Row.Contains('place') -or $Row.place -cne 'returned')) { throw 'journal_invalid' }
        }
        'init_abandoned' {
            Assert-WorkerShape $Row @('phase','id','binding') @('others','by')
            if ($Row.Contains('others') -and (($Row.others -isnot [int] -and $Row.others -isnot [long]) -or $Row.others -lt 0 -or $Row.others -gt 4096)) { throw 'journal_invalid' }
            if ($Row.Contains('by') -and ($Row.by -isnot [string] -or $Row.by -cne 'administrator' -or !$Row.Contains('others') -or $Row.others -ne 0)) { throw 'journal_invalid' }
        }
        default { Assert-WorkerShape $Row @('phase','id','binding') }
    }
    Assert-WorkerBinding $Row.binding
    if ($null -eq $pending -or $pending.id -cne $Row.id -or $Row.binding.kind -cne 'ldaps' -or
        $pending.binding.params.dc_fqdn -cne $Row.binding.params.dc_fqdn) { throw 'journal_invalid' }
    switch -CaseSensitive ($Row.phase) {
        'init_written' {
            if ($pending.Phase -cne 'intent') { throw 'journal_invalid' }
            $pending.Phase = 'written'
        }
        'init_done' {
            if ($pending.Phase -cne 'written' -or $Row.observed -cne $pending.written) { throw 'journal_invalid' }
            $Journal.LdapsInitialized = $pending.written
            $Journal.LdapsInit = $null
            $Journal['LdapsInitLast'] = @{ phase = 'init_done'; mode = $pending.mode; written = $pending.written }
        }
        'init_recover' {
            if ($pending.Phase -cnotin @('intent','written')) { throw 'journal_invalid' }
            $pending.Phase = 'recovering'
        }
        'init_recovered' {
            if ($pending.Phase -cne 'recovering') { throw 'journal_invalid' }
            $Journal.LdapsInit = $null
            $place = if ($Row.Contains('place')) { $Row.place } else { 'unobserved' }
            $by = if ($Row.Contains('by')) { $Row.by } else { '' }
            if ($by -ceq 'administrator') { $Journal.ClosedLdapsOperations[$Row.id] = $true }
            $Journal['LdapsInitLast'] = @{ phase = 'init_recovered'; mode = $pending.mode; written = $pending.written; place = $place; by = $by }
        }
        'init_abandoned' {
            if ($pending.Phase -cnotin @('intent','written')) { throw 'journal_invalid' }
            $Journal.LdapsInit = $null
            $others = if ($Row.Contains('others')) { [int]$Row.others } else { 0 }
            $by = if ($Row.Contains('by')) { $Row.by } else { '' }
            if ($by -ceq 'administrator') { $Journal.ClosedLdapsOperations[$Row.id] = $true }
            $Journal['LdapsInitLast'] = @{ phase = 'init_abandoned'; mode = $pending.mode; written = $pending.written; others = $others; by = $by }
        }
        default { throw 'journal_invalid' }
    }
}
function Test-WorkerAgentUpdateBlocked($Journal) {
    # No new agent is fetched while an import or a first LDAPS setup is unfinished. Which payload an
    # offered agent carries is not known here, and a payload before the first setup existed does not
    # read its journal: it would bind or rotate LDAPS under an entry it does not know.
    if ($null -ne $Journal.Import -or $null -ne $Journal['LdapsInit']) { return $true }
    # A waiting key survives replacement of the code. Only an older installer
    # target is unsafe. Do not spend automatic update attempts on this wait.
    # An unfinished change of an HTTP.sys application or a service: an older payload does not read its journal.
    if (!(Test-WorkerServiceIntentOpen $Journal)) { return $false }
    try { Sync-WorkerServiceIntents $Journal } catch { return $true }
    return Test-WorkerServiceIntentOpen $Journal
}
function Get-WorkerServiceIntents($Journal, [ValidateSet('all','app','service')] [string] $Kind = 'all') {
    # Open changes of HTTP.sys applications (app) and of services with their own selection (service).
    if ($null -eq $Journal['RoleBindIntents']) { return }
    foreach ($intent in @($Journal.RoleBindIntents.Values)) {
        if (($Kind -cne 'service' -and $intent.binding.kind -ceq 'http_sys_app') -or ($Kind -cne 'app' -and (Test-WorkerServiceTarget $intent.binding.kind))) { $intent }
    }
}
function Test-WorkerServiceIntentOpen($Journal) { return (@(Get-WorkerLostRecords $Journal).Count -gt 0 -or @(Get-WorkerServiceIntents $Journal).Count -gt 0) }
function Sync-WorkerServiceIntents($Journal) {
    # Clear-WorkerHold.ps1 closes a record in its own process. Take over what the file says now.
    try { $stored = Open-WorkerJournal $Journal.Directory } catch { throw 'journal_fault' }
    foreach ($intent in @(Get-WorkerServiceIntents $Journal)) {
        $key = Get-WorkerBindingKey $intent.binding
        if ($stored.RoleBindIntents.ContainsKey($key)) { continue }
        [void]$Journal.RoleBindIntents.Remove($key)
        if ($key -ceq 'exchange') { $Journal['ExchangeLast'] = $stored['ExchangeLast'] }
        foreach ($table in @('Previous','Written')) { if ($stored[$table].ContainsKey($key)) { $Journal[$table][$key] = $stored[$table][$key] } }
    }
}
function Format-WorkerServiceIntent($Intent) {
    $p = $Intent.binding.params
    $place = if ($Intent.binding.kind -ceq 'http_sys_app') { (Format-WorkerEndpoint $p.address $p.port) + '  application ID ' + $p.app_id } else { Get-WorkerServiceLabel $Intent.binding }
    return ($place + '  new certificate SHA-256 ' + $Intent.written + '  previous ' + $(if ($Intent.previous) { $Intent.previous } else { 'unknown' }))
}
function Get-WorkerServiceLabel($Binding) {
    $name = switch -CaseSensitive ($Binding.kind) {
        'sql_server' { 'SQL Server' }; 'reporting_services' { 'Report server' }; 'wmsvc' { 'IIS Management Service' }; 'adfs' { 'AD FS' }; 'wap' { 'Web Application Proxy' }
        'nps' { 'Network Policy Server, policy ' + $Binding.params.policy }
        'exchange' { 'Mail services of Exchange' }
        'ldaps' { 'LDAPS' }; 'winrm_https' { 'WinRM over HTTPS' }; 'sstp' { 'SSTP' }; 'rds_role' { 'Remote Desktop role ' + $Binding.params.role }
        default { $Binding.kind }
    }
    if ($Binding.params.Contains('instance')) { $name += ' ' + $Binding.params.instance }
    return $name
}
function Get-WorkerRequestReceipts([string] $Directory) {
    # adcs-<intent>.json, one for each request to Microsoft AD CS. adcs-operations.json is the permission of an administrator.
    return @([IO.Directory]::GetFiles($Directory, 'adcs-*.json') | Where-Object { [IO.Path]::GetFileName($_) -ine 'adcs-operations.json' } | Sort-Object)
}
function Get-WorkerUnsettled([string] $Directory, $Journal) {
    Get-WorkerLocalKeyStatus $Directory $Journal
    # Everything that this agent began and did not finish, in sentences for the person who checks it once the
    # agent is gone. Nothing means that nothing is open. $Journal is $null when it could not be read. An
    # operation always leaves its intent without a result, so one of a kind without its own sentence is said too.
    if ($null -eq $Journal) { 'The records of the agent can''t be read, so a change can be unfinished. Check the services of this computer.' }
    else {
        $said = @()
        if ($null -ne $Journal.Import) {
            $said += $Journal.Import.id
            'A certificate import is unfinished. The certificate stores of this computer can hold a part of it: SHA-256 ' + $Journal.Import.fingerprint
        }
        if ($null -ne $Journal.LdapsInit) {
            $said += $Journal.LdapsInit.id
            'The first LDAPS setup is unfinished. The NTDS Personal store can still hold a certificate that this agent added. Check it on this domain controller: SHA-256 ' + $Journal.LdapsInit.written
        }
        foreach ($intent in @($Journal.RoleBindIntents.Values)) {
            $said += $intent.id
            $(if ($intent.binding.kind -ceq 'http_sys_app') { 'A certificate change of an HTTP.sys application is unfinished. Check it with netsh http show sslcert: ' }
                else { 'A certificate change of a service is unfinished. Check its certificate, and that it runs: ' }) + (Format-WorkerServiceIntent $intent)
        }
        foreach ($record in @(Get-WorkerLostRecords $Journal)) { 'The record of ' + $record.Label + ' certificate changes (' + $record.File + ') is missing, so one can be unfinished. ' + $record.Check }
        foreach ($right in @($Journal.ServiceRights.Values)) {
            if ($right['over'] -or $right['process']) { 'A service can still read the key of a certificate that it no longer uses: ' + (Get-WorkerServiceLabel $right.binding) + '  account ' + $right.reader + '  certificate SHA-256 ' + $right.leaf }
        }
        if (@($Journal.Unended | Where-Object { $_ -cnotin ($said + $script:WorkerLaterRecords.Mark) }).Count) { 'At least one operation of the agent was cut off. Its records do not say whether it only read something or also changed a certificate, for example of IIS. Check the services of this computer.' }
    }
    try {
        foreach ($hold in @(Read-WorkerIisHolds $Directory)) { 'The last certificate change of IIS on ' + (Format-WorkerEndpoint $hold.ip $hold.port) + ' did not pass its check (' + (ConvertFrom-WorkerUtc $hold.since).ToString("yyyy-MM-dd HH:mm 'UTC'", [Globalization.CultureInfo]::InvariantCulture) + '). Check the certificate that is served there.' }
    } catch { 'The record of held IIS changes (holds.json) can''t be read. Check the certificates of IIS.' }
    try {
        foreach ($receipt in @((Read-WorkerRootReceipts $Directory).Values | Where-Object { $_.state -cne 'added' } | Sort-Object { $_.fingerprint })) {
            $(if ($receipt.state -ceq 'adding') { 'Adding a trusted root certificate is unfinished.' } else { 'Removing a trusted root certificate is unfinished.' }) +
                ' It can still be in the trusted root certification authorities of this computer (certlm.msc), with the friendly name ' + $receipt.mark + ': SHA-256 ' + $receipt.fingerprint
        }
    } catch { 'The record of trusted roots (roots.json) can''t be read. Check the trusted root certification authorities of this computer (certlm.msc) for friendly names that begin with Added by VERNIMP.' }
    foreach ($file in @(Get-WorkerRequestReceipts $Directory)) {
        # The agent can have finished it and not have been able to delete the file.
        $where = [IO.Path]::GetFileName($file)
        try {
            if (([IO.FileInfo]::new($file)).Length -gt 4096) { throw 'too_long' }
            $saved = ConvertFrom-WorkerJson ([IO.File]::ReadAllBytes($file))
            Assert-WorkerPattern $saved.ca_config '\A[^\p{C}]{1,512}\z'
            $where = $saved.ca_config + $(if ($saved.request_id -gt 0) { '  request ' + [long]$saved.request_id } else { '  request number unknown' })
        } catch { }
        'A certificate request to Microsoft AD CS could not be confirmed as finished. Check it on the CA: ' + $where
    }
}
function Get-WorkerServiceHoldLines($Intent) {
    # What a host administrator needs to settle a held change: the reason, and both states.
    Format-WorkerServiceIntent $Intent
    Get-WorkerEventText $(if ($Intent.binding.kind -ceq 'exchange' -and $Intent['held']) { Get-WorkerServiceHoldReason $Intent } elseif ($Intent['held']) { $Intent.held } else { 'binding_service_unfinished' })
    for ($i = 0; $i -lt @($Intent.from).Count; $i++) {
        $place, $before = Split-WorkerServiceFact $Intent.from[$i]
        $after = (Split-WorkerServiceFact $Intent.to[$i])[1]
        if ($before -ine $after) { '  ' + $place + '  before ' + $(if ($before) { $before } else { '(empty)' }) + '  after ' + $after }
    }
    # A held change names what did not run then, any other one what the agent stopped.
    $services = @($Intent.services); [Array]::Reverse($services)
    if ($Intent['held']) { $services = @($services | Where-Object { $_.name -cin $Intent.down }) }
    foreach ($line in @(@('stopped','Stopped by the agent and not started again'), @('stopping','Possibly stopped by the agent'), @('','Ran before the change and does not run, not stopped by the agent'))) {
        $names = @($services | Where-Object { $(if ($_['state'] -cin @('stopped','stopping')) { $_.state } else { '' }) -ceq $line[0] } | ForEach-Object { $_.name })
        if ($names.Count -and ($line[0] -or $Intent['held'])) { '  ' + $line[1] + '. Check and start: ' + ($names -join ', ') }
    }
}
function Clear-WorkerHttpSysAppIntents($Context, [scriptblock] $Confirm, [switch] $Service) {
    # The administrator's release of unfinished HTTP.sys application changes, or with -Service of held
    # service changes, at the console, as CLEAR is asked. It writes only the agent's journal. Only
    # what was shown is closed.
    $kind = if ($Service) { 'service' } else { 'app' }
    $shown = @(Get-WorkerServiceIntents (Open-WorkerJournal $Context.Directory) -Kind $kind)
    $lost = @(if ($Service) { Get-WorkerLostRecords (Open-WorkerJournal $Context.Directory) })
    foreach ($record in $lost) { Write-Host ('  ' + $record.Label + ': ' + (Get-WorkerEventText $record.Lost)) }
    if ($shown.Count -eq 0 -and !$lost.Count) { Write-Host $(if ($Service) { 'No unfinished certificate change of a service is recorded on this host.' } else { 'No unfinished change of an HTTP.sys application is recorded on this host.' }); return }
    foreach ($intent in $shown) { if ($Service) { foreach ($line in @(Get-WorkerServiceHoldLines $intent)) { Write-Host ('  ' + $line) } } else { Write-Host ('  ' + (Format-WorkerServiceIntent $intent)) } }
    if (Test-WorkerInputRedirected) { throw 'worker_hold_no_console' }
    try { $answer = & $Confirm } catch { throw 'worker_hold_no_console' }
    if ($answer -cne 'CLEAR') { throw 'worker_hold_clear_cancelled' }
    try { $lock = Open-WorkerOperationLock $Context.Directory } catch { throw 'worker_hold_busy' }
    try {
        $journal = Open-WorkerJournal $Context.Directory
        $ids = @($shown | ForEach-Object { $_.id })
        foreach ($record in @(Get-WorkerLostRecords $journal)) {
            if ($record.Kind -cnotin @($lost | ForEach-Object { $_.Kind })) { continue }
            New-WorkerServiceRecord $journal $record
            Write-WorkerLog $Context 'service_change_cleared'
            $record.Label
        }
        foreach ($intent in @(Get-WorkerServiceIntents $journal -Kind $kind)) {
            if ($intent.id -cnotin $ids) { continue }
            if ($Service) {
                Add-WorkerServiceEvent $journal @{ phase = 'service_closed'; id = $intent.id; binding = $intent.binding; outcome = 'cleared' }
                Write-WorkerLog $Context 'service_change_cleared'
                Get-WorkerServiceLabel $intent.binding
                continue
            }
            Add-WorkerRoleEvent $journal @{ phase = 'bind_cleared'; id = $intent.id; binding = $intent.binding }
            Write-WorkerLog $Context 'http_sys_app_cleared'
            Format-WorkerEndpoint $intent.binding.params.address $intent.binding.params.port
        }
    } finally { $lock.Dispose() }
}
function Get-WorkerLdapsInitStatus($Journal) {
    # What the local status says about the first LDAPS setup: an open one first, else how the last
    # one ended. Never a reason to delete the journal; nothing here changes anything.
    $open = $Journal['LdapsInit']
    if ($null -ne $open) {
        'An unfinished first LDAPS setup is recorded (' + $open.mode + ', certificate SHA-256 ' + $open.written + ', phase ' + $open.Phase + ').'
        if ($open.Phase -ceq 'recovering') { 'The agent was removing its own NTDS entry again and has not yet shown that it is gone.' }
        'LDAPS reads, changes and agent updates wait until this is settled. Review the original job in VERNIMP before retrying it. If NTDS Personal holds this certificate alongside others, recovery waits for an administrator to review the entries and check what port 636 serves. The agent never removes other entries.'
        'If only other entries remain, the next LDAPS operation or preflight can close the record. If the store is empty and the job will not be retried, a host administrator can run ' + (Get-WorkerScriptCommand 'Clear-WorkerHold' '-LdapsSetup') + ' in an elevated console once port 636 shows what it showed before setup. Do not delete the journal.'
        return
    }
    $last = $Journal['LdapsInitLast']
    if ($null -eq $last) { return }
    $byAdmin = $last.Contains('by') -and $last.by -ceq 'administrator'
    switch -CaseSensitive ($last.phase) {
        'init_done' { 'Last first LDAPS setup: done; certificate SHA-256 ' + $last.written + ' was pinned and served.' }
        'init_abandoned' {
            if ($byAdmin) { 'Last first LDAPS setup: closed by a host administrator; the NTDS Personal store was empty and port 636 showed what it showed before the setup (certificate SHA-256 ' + $last.written + ' was not in effect). A new first setup needs a new preflight, approval and local consent.' }
            else { 'The first LDAPS setup record was closed. NTDS Personal did not hold certificate SHA-256 ' + $last.written + '. Other entries left unchanged: ' + $last.others + '. Check what port 636 serves before starting another setup.' }
        }
        'init_recovered' {
            $tail = switch -CaseSensitive ($last.place) {
                'returned' { 'the store was empty and port 636 then showed what it showed before the setup.' }
                'changed' { 'but the store holds entries of others, or port 636 then did NOT show what it showed before the setup (a certificate in Local Computer Personal can be served now). Nothing else was removed. Check the store and port 636.' }
                'unknown' { 'whether port 636 shows what it showed before the setup could not be read. Check port 636.' }
                default { 'port 636 was not checked afterwards.' }
            }
            $text = 'Last first LDAPS setup: the agent removed its own NTDS entry (certificate SHA-256 ' + $last.written + ') again; ' + $tail
            if ($byAdmin) { $text += ' A host administrator closed the record.' }
            $text
        }
    }
}
function Add-WorkerLdapsInitEvent($Journal, $Row) {
    try {
        Set-WorkerLdapsInitEvent $Journal $Row
        Write-WorkerJournalRow @{ Path = $Journal.InitPath } $Row
    } catch { throw 'journal_fault' }
}
function Add-WorkerRoleEvent($Journal, $Row) {
    try {
        Set-WorkerRoleEvent $Journal $Row
        # An older agent refuses a journal with a binding kind it does not know, but ignores a file
        # it does not know.
        $path = if ($Row.binding.kind -ceq 'http_sys_app') { $Journal.ServicePath } else { $Journal.RolePath }
        Write-WorkerJournalRow @{ Path = $path } $Row
    } catch { throw 'journal_fault' }
}
function Get-WorkerIisCreationPath($Journal, [string] $BindingKey) {
    $digest = Get-WorkerSha256 ($script:WorkerUtf8.GetBytes($BindingKey))
    return Join-Path $Journal.Directory ('iis-created-' + $digest + '.json')
}
function Save-WorkerIisCreation($Journal, [string] $BindingKey, [string] $Id, [string] $Policy) {
    # Keep this proof beside the journal so an older binary can read the journal
    # during software rollback. The operation ID links it to the last bind effect.
    Assert-WorkerFingerprint $Policy
    $proof = @{ operation = $Id; policy = $Policy }
    Write-WorkerText (Get-WorkerIisCreationPath $Journal $BindingKey) (ConvertTo-Json -Compress -InputObject $proof)
}
function Read-WorkerIisCreationPolicy($Journal, [string] $BindingKey) {
    if (!$Journal.IisEffects.ContainsKey($BindingKey)) { return '' }
    try {
        $path = Get-WorkerIisCreationPath $Journal $BindingKey
        $file = [IO.FileInfo]::new($path)
        if (!$file.Exists -or $file.Length -gt 1024) { return '' }
        $proof = ConvertFrom-WorkerJson ([IO.File]::ReadAllBytes($path))
        Assert-WorkerShape $proof @('operation','policy')
        Assert-WorkerFingerprint $proof.policy
        if ($proof.operation -is [string] -and $proof.operation -ceq $Journal.IisEffects[$BindingKey]) { return $proof.policy }
    } catch { } # Missing, stale or unreadable proof cannot authorize a deletion.
    return ''
}
function Set-WorkerJournalEffect($Journal, [string] $Id, $Effect) {
    switch -CaseSensitive ($Effect.kind) {
        'import_pfx' {
            Assert-WorkerShape $Effect @('kind','fingerprint','at')
            Assert-WorkerFingerprint $Effect.fingerprint
            $null = ConvertFrom-WorkerUtc $Effect.at
            if ($null -eq $Journal.Import -or $Effect.fingerprint -cne $Journal.Import.fingerprint) { throw 'journal_invalid' }
            $Journal.Imported[$Effect.fingerprint] = @{ Id = $Id; At = $Effect.at; Key = $Journal.Import.key }
        }
        'bind' {
            # written: the fingerprint this agent wrote (absent in rows from before it was recorded).
            # http_sys: the HTTP.sys entry the write targets (the gateway's endpoint for rdgw) before
            # and after. http_sys_others: entries an iis write should have left alone, but changed or
            # could not be read back. commit_failed: the iis write threw; this row changes what
            # can be rolled back only if its readings do not show the target as it was.
            Assert-WorkerShape $Effect @('kind','binding','previous') @('written','http_sys','http_sys_others','commit_failed')
            Assert-WorkerBinding $Effect.binding
            Assert-WorkerFingerprint $Effect.previous -Optional
            $key = Get-WorkerBindingKey $Effect.binding
            if ($Effect.Contains('written')) { Assert-WorkerFingerprint $Effect.written }
            if ($Effect.Contains('http_sys')) {
                Assert-WorkerShape $Effect.http_sys @('before','after')
                foreach ($side in @($Effect.http_sys.before, $Effect.http_sys.after)) { Assert-WorkerPattern $side '\A(?:none|unreadable|[a-f0-9]{40})\z' }
            }
            if ($Effect.Contains('http_sys_others')) {
                if ($Effect.http_sys_others -isnot [array] -or $Effect.http_sys_others.Count -lt 1 -or $Effect.http_sys_others.Count -gt 2) { throw 'journal_invalid' }
                foreach ($other in $Effect.http_sys_others) {
                    Assert-WorkerShape $other @('entry','before','after')
                    Assert-WorkerPattern $other.entry '\A(?:0\.0\.0\.0|\[::\]):[0-9]{1,5}\z'
                    foreach ($side in @($other.before, $other.after)) { Assert-WorkerPattern $side '\A(?:none|unreadable|[a-f0-9]{40})\z' }
                }
            }
            if ($Effect.Contains('commit_failed')) {
                Assert-WorkerShape $Effect.commit_failed @('type','hresult') @('iis')
                Assert-WorkerPattern $Effect.commit_failed.type '\A[A-Za-z_][A-Za-z0-9_.+`]{0,199}\z'
                Assert-WorkerPattern $Effect.commit_failed.hresult '\A0x[0-9a-f]{8}\z'
                if ($Effect.commit_failed.Contains('iis')) { Assert-WorkerPattern $Effect.commit_failed.iis '\A(?:same|changed|unverified)\z' }
                if (!$Effect.Contains('http_sys') -or ($Effect.http_sys.after -cne 'unreadable' -and $Effect.http_sys.after -ceq $Effect.http_sys.before)) { return }
            }
            if ($Effect.binding.kind -ceq 'iis') { $Journal.IisEffects[$key] = $Id }
            if ($Effect.Contains('written')) { $Journal.Written[$key] = $Effect.written }
            else { [void]$Journal.Written.Remove($key) }
            $Journal.Previous[$key] = $Effect.previous
            if ($Journal.RoleBindIntents.ContainsKey($key) -and $Journal.RoleBindIntents[$key].id -ceq $Id) {
                [void]$Journal.RoleBindIntents.Remove($key)
            }
        }
        default { throw 'journal_invalid' }
    }
}
function Open-WorkerJournalReader([string] $Path) {
    $file = [IO.File]::OpenRead($Path)
    try {
        if ($file.Length -gt 0) {
            [void]$file.Seek(-1, 'End')
            if ($file.ReadByte() -ne 10) { throw 'journal_incomplete' }
            [void]$file.Seek(0, 'Begin')
        }
        return [IO.StreamReader]::new($file)
    } catch { $file.Dispose(); throw }
}
function Open-WorkerJournal([string] $Directory) {
    $journal = @{
        Path = Join-Path $Directory 'journal.jsonl'; Directory = $Directory
        RolePath = Join-Path $Directory 'role-bindings.jsonl'; ServicePath = Join-Path $Directory 'service-bindings.jsonl'
        ServiceChangePath = Join-Path $Directory 'service-changes.jsonl'
        InitPath = Join-Path $Directory 'ldaps-initialize.jsonl'; LdapsInit = $null; LdapsInitialized = ''; LdapsInitLast = $null
        ClosedLdapsOperations = @{}
        Seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        Imported = @{}; KeyRequests = @{}; Previous = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
        Written = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
        IisEffects = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
        RoleBindIntents = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
        ServiceRights = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
        Import = $null; Pending = $null; LdapsWasRollback = $false
        Unended = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    }
    $pending = $null
    if ([IO.File]::Exists($journal.Path)) {
        $reader = Open-WorkerJournalReader $journal.Path
        try {
            while ($null -ne ($line = $reader.ReadLine())) {
                if ($line.Length -gt 131072) { throw 'journal_invalid' }
                $row = ConvertFrom-WorkerJson ($script:WorkerUtf8.GetBytes($line)) # journal rows never hold a secret
                Assert-WorkerId $row.id
                switch -CaseSensitive ($row.phase) {
                    'intent' {
                        Assert-WorkerShape $row @('id','phase')
                        if ($null -ne $journal.Import -or !$journal.Seen.Add($row.id)) { throw 'journal_invalid' }
                        $pending = $row.id
                        [void]$journal.Unended.Add($row.id)
                    }
                    'import_intent' {
                        Assert-WorkerShape $row @('id','phase','fingerprint','key','had_leaf','prior_key','intermediates')
                        if ($pending -cne $row.id -or $null -ne $journal.Import) { throw 'journal_invalid' }
                        Assert-WorkerFingerprint $row.fingerprint
                        Assert-WorkerPattern $row.key '\AVernimpDelivery-[a-f0-9]{32}\z'
                        if ($row.had_leaf -isnot [bool] -or (!$row.had_leaf -and $null -ne $row.prior_key)) { throw 'journal_invalid' }
                        if ($null -ne $row.prior_key) { Assert-WorkerProviderLink $row.prior_key }
                        if ($row.intermediates -isnot [array] -or $row.intermediates.Count -gt 32) { throw 'journal_invalid' }
                        foreach ($fp in $row.intermediates) { Assert-WorkerFingerprint $fp }
                        $journal.Import = $row
                    }
                    'bind_intent' {
                        if ($pending -cne $row.id -or $null -ne $journal.Import) { throw 'journal_invalid' }
                        Set-WorkerRoleBindIntent $journal $row
                    }
                    'effect' {
                        # A bind writes its effect as soon as the platform write returns, before the read-back.
                        Assert-WorkerShape $row @('id','phase','effect')
                        if ($pending -cne $row.id -or $row.effect.kind -cne 'bind') { throw 'journal_invalid' }
                        Set-WorkerJournalEffect $journal $row.id $row.effect
                    }
                    'import_recovered' {
                        Assert-WorkerShape $row @('id','phase')
                        if ($pending -cne $row.id -or $null -eq $journal.Import) { throw 'journal_invalid' }
                        $journal.Import = $null; $pending = $null
                        [void]$journal.Unended.Remove($row.id)
                    }
                    'result' {
                        Assert-WorkerShape $row @('id','phase','report') @('effect')
                        if ($pending -cne $row.id -or $row.report.id -cne $row.id) { throw 'journal_invalid' }
                        # Remember proof of a returned request without changing the journal format.
                        $result = $row.report['result']
                        if ($row.report['status'] -ceq 'ok' -and $result -is [Collections.IDictionary] -and $result['csr'] -is [string]) {
                            $journal.KeyRequests[(Get-WorkerSha256 ([Text.Encoding]::ASCII.GetBytes($result.csr)))] = $true
                        }
                        if ($row.Contains('effect')) {
                            if ($row.report.status -cne 'ok') { throw 'journal_invalid' }
                            Set-WorkerJournalEffect $journal $row.id $row.effect
                        }
                        $journal.Import = $null; $pending = $null
                        [void]$journal.Unended.Remove($row.id)
                    }
                    default { throw 'journal_invalid' }
                }
            }
        } finally { $reader.Dispose() }
    }
    $changePaths = @($journal.ServiceChangePath) + @($script:WorkerLaterRecords | ForEach-Object { Join-Path $Directory $_.File })
    foreach ($path in @($journal.RolePath, $journal.ServicePath) + $changePaths) {
        if (![IO.File]::Exists($path)) { continue }
        $reader = Open-WorkerJournalReader $path
        try {
            while ($null -ne ($line = $reader.ReadLine())) {
                # A service change holds the whole state of the service, at most ConvertTo-WorkerServiceFacts twice.
                $changes = $path -cin $changePaths
                if ($line.Length -gt $(if ($changes) { 131072 } else { 4096 })) { throw 'journal_invalid' }
                $row = ConvertFrom-WorkerJson ($script:WorkerUtf8.GetBytes($line))
                if ($changes) { Set-WorkerServiceEvent $journal $row } else { Set-WorkerRoleEvent $journal $row }
                # Settled there, by the agent or an administrator, also when the operation itself was cut off.
                if ($row.phase -cin @('bind_effect','bind_observed','bind_restored','bind_unapplied','bind_cleared','service_closed')) { [void]$journal.Unended.Remove($row.id) }
            }
        } finally { $reader.Dispose() }
    }
    if ([IO.File]::Exists($journal.InitPath)) {
        $reader = Open-WorkerJournalReader $journal.InitPath
        try {
            while ($null -ne ($line = $reader.ReadLine())) {
                if ($line.Length -gt 4096) { throw 'journal_invalid' }
                $row = ConvertFrom-WorkerJson ($script:WorkerUtf8.GetBytes($line))
                Set-WorkerLdapsInitEvent $journal $row
                if ($row.phase -cin @('init_done','init_recovered','init_abandoned')) { [void]$journal.Unended.Remove($row.id) }
            }
        } finally { $reader.Dispose() }
    }
    # Even a valid intent without a result consumes its operation id forever.
    # A persisted lease has no meaning in a new process, so never replay it.
    # Unended has every one of them, for the person who takes over. The agent decides by Pending.
    $journal.Pending = $pending
    return $journal
}
function Repair-WorkerJournal($Journal, [bool] $Machine = $true, [string] $Personal = 'My', [string] $Intermediate = 'CA') {
    Repair-WorkerServiceChanges $Journal (New-WorkerClock)
    if ($null -eq $Journal.Import) { return }
    Undo-WorkerPfx $Journal.Import $Machine $Personal $Intermediate
    Add-WorkerJournal $Journal @{ phase = 'import_recovered'; id = $Journal.Import.id }
    $Journal.Import = $null
}
function Add-WorkerJournal($Journal, $Row) {
    try { Write-WorkerJournalRow $Journal $Row } catch { throw 'journal_fault' }
}
function Write-WorkerJournalRow($Journal, $Row) {
    $json = ConvertTo-Json -InputObject $Row -Compress -Depth 12
    $encoding = [Text.UTF8Encoding]::new($false)
    $bytes = $encoding.GetBytes($json + "`n")
    $stream = [IO.FileStream]::new($Journal.Path, 'OpenOrCreate', 'ReadWrite', 'Read', 4096, 'WriteThrough')
    try {
        if ($stream.Length -gt 0) {
            [void]$stream.Seek(-1, 'End')
            if ($stream.ReadByte() -ne 10) { throw 'journal_incomplete' }
        }
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    } finally { $stream.Dispose() }
}
# Why a certificate change of a service stays open. Each text says what an administrator does.
$script:WorkerServiceHoldReasons = @('binding_service_blocked','binding_service_changed','binding_service_unreadable','binding_service_not_restored','binding_service_restart_left','binding_service_down','binding_service_dependents','binding_service_stop_uncertain','binding_service_settings_changed','binding_nps_differs','binding_nps_files','binding_nps_unreadable','binding_exchange_not_back','binding_exchange_unreadable')
# A service of Exchange, an authority or a command. Any other character is replaced (Get-WorkerExchangeLabel).
$script:WorkerExchangeDetail = '[A-Za-z0-9 _.,()*-]{1,256}'
# The fixed operation codes are shared by the report classifier and log writer.
$script:WorkerFailureCodes = @(
    'local_key_missing','local_key_unreadable',
    'binding_ldaps_initialize_pending',
    'binding_ldaps_initialize_reverted',
    'binding_ldaps_initialize_recovery_unproven',
    'binding_ldaps_initialize_return_unproven',
    'binding_ldaps_initialize_write_failed',
    'binding_initialize_prestate_changed',
    'binding_initialize_target_unusable',
    'worker_initialize_consent_required',
    'binding_ldaps_intent_unsettled',
    'binding_ldaps_restored',
    'binding_ldaps_restore_not_serving',
    'worker_role_consent_required',
    'binding_ldaps_dc_unavailable',
    'binding_ldaps_probe_unavailable',
    'binding_ldaps_store_unavailable',
    'binding_ldaps_store_empty',
    'binding_ldaps_store_ambiguous',
    'binding_ldaps_selection_uncertain',
    'binding_ldaps_certificate_name',
    'binding_ldaps_previous_key_missing',
    'binding_ldaps_store_write_failed',
    'binding_ldaps_refresh_failed',
    'binding_winrm_unavailable',
    'binding_winrm_listener_missing',
    'binding_winrm_set_failed',
    'binding_winrm_shared_port',
    'binding_iis_ssl_mode_mismatch',
    'binding_sstp_unavailable',
    'binding_sstp_selection_uncertain',
    'binding_sstp_shared_port',
    'binding_sstp_set_failed',
    'binding_sstp_http_sys_changed',
    'binding_rds_module_missing',
    'binding_rds_role_missing',
    'binding_rds_deployment_not_local',
    'binding_rds_web_shared_port',
    'binding_rds_set_failed',
    'binding_https_role_scope_changed',
    'binding_http_sys_app_missing','binding_http_sys_app_reserved','binding_http_sys_app_set_failed','binding_http_sys_app_not_applied',
    'binding_http_sys_app_unsettled','binding_http_sys_extended_unreadable','binding_http_sys_extended_changed',
    'binding_service_set_failed','binding_service_restored','binding_service_down','binding_service_dependents','binding_service_stop_uncertain',
    'binding_service_blocked','binding_service_changed','binding_service_unreadable','binding_service_not_restored','binding_service_restart_left','binding_service_stop_refused',
    'binding_service_unfinished','binding_service_too_many','binding_sql_topology_unknown',
    'binding_service_key','binding_service_identity','binding_service_key_type','binding_sql_instance_missing','binding_sql_clustered',
    'binding_service_unbound','binding_service_copies_differ','binding_service_shared_port','binding_service_settings_changed','binding_report_server_missing','binding_management_service_missing','binding_federation_unavailable','binding_certificate_names',
    'binding_adfs_not_primary','binding_adfs_farm_unreadable','binding_adfs_farm_differs','binding_adfs_node_not_ready','binding_adfs_node_differs','binding_adfs_key_access',
    'binding_adfs_mode_unclear','binding_adfs_node_unchanged','binding_adfs_out_of_time','binding_adfs_record_missing',
    'binding_nps_missing','binding_nps_not_running','binding_nps_policy_missing','binding_nps_unsupported','binding_nps_unreadable',
    'binding_nps_files','binding_nps_subject','binding_nps_not_applied','binding_nps_stopped','binding_nps_replaced','binding_nps_differs','binding_nps_changed','binding_nps_held','binding_nps_record_missing',
    'binding_exchange_missing','binding_exchange_shell','binding_exchange_not_used','binding_exchange_untrusted','binding_exchange_loses','binding_exchange_moves','binding_exchange_unclear',
    'binding_exchange_named','binding_exchange_internal','binding_exchange_unexpected','binding_exchange_no_answer','binding_exchange_not_taken','binding_exchange_not_back','binding_exchange_unreadable','binding_exchange_record_missing',
    'adcs_directory_unavailable','artifact_unavailable','binding_certificate_missing_or_ambiguous','binding_certificate_not_delivered',
    'binding_certificate_usage','binding_certificate_validity','binding_clear_requires_operator',
    'binding_desired_key_missing','binding_failed','binding_http_sys_absent_sni',
    'binding_http_sys_absent_specific_ip','binding_http_sys_foreign_owner','binding_http_sys_other_changed',
    'binding_http_sys_other_unverified','binding_http_sys_rdgw','binding_http_sys_rdgw_unconfigured',
    'binding_http_sys_sni_shadows','binding_http_sys_unreadable','binding_iis_commit_failed',
    'binding_iis_endpoint_invalid','binding_iis_not_applied','binding_iis_other_changed','binding_iis_other_unverified',
    'binding_iis_tls_flags_unsupported','binding_iis_write_held','binding_invalid_hash',
    'binding_other_store','binding_place_missing_or_ambiguous','binding_previous_mismatch',
    'binding_rdgw_not_configured','binding_rdgw_set','binding_rdp_custom_account',
    'binding_rdp_key_access_denied','binding_rdp_key_acl_read_not_found','binding_rdp_key_acl_write_not_found',
    'binding_rdp_key_file','binding_rdp_key_provider','binding_rdp_listener_not_found',
    'binding_rdp_policy_or_invalid','binding_readback_mismatch','binding_role_missing',
    'binding_role_missing_or_ambiguous','binding_role_state_unknown','binding_shared_iis_endpoint',
    'binding_site_missing','binding_ssl_flags','binding_unknown',
    'dns_worker_module_missing','dns_worker_read_failed','dns_worker_write_unknown','dns_worker_zone_refused',
    'hold_state_unreadable',
    'identity_required','import_exchange_leaf','import_leaf_foreign_key','import_leaf_selected',
    'import_selection_unreadable','inventory_certificate_expiry','inventory_limit',
    'lease_expired','operation_failed','operation_refused',
    'pfx_chain_limit','pfx_concurrent_leaf','pfx_failed',
    'pfx_key_mismatch','pfx_missing_leaf','pfx_provider_link',
    'pfx_store_readback','pfx_type','pfx_unexpected_key',
    'pfx_unexpected_leaf','powershell_logging_active','protocol_content_type',
    'protocol_field','protocol_ip','protocol_missing',
    'protocol_object','protocol_port','protocol_request_size',
    'protocol_retry_after','protocol_route','protocol_size',
    'protocol_value','protocol_version','tls_certificate_missing',
    'tls_certificate_name','tls_certificate_root','tls_certificate_usage',
    'tls_certificate_validity','transport_not_connected','transport_redirect',
    'transport_timeout','worker_read_only',
    'trust_blocked','trust_root_distrusted','trust_root_invalid','trust_root_not_used','trust_root_unfinished','trust_root_write_failed'
)
$script:WorkerExceptionType = '(?:System|Microsoft)\.[A-Za-z0-9_.+]{0,170}Exception'
$script:WorkerLocalEvents = @(
    'adcs_consent_allow_requested','adcs_consent_stop_requested','adcs_consent_allowed','adcs_consent_stopped',
    'ready','pending','auth_stopped','identity_expired_reenrol',
    'certificate_request_intent','certificate_request_accepted','certificate_request_refused','certificate_request_unknown',
    'auth_suspended_reinstate_in_console','auth_resumed','poll_on_hold','poll_resumed',
    'worker_mode_invalid','worker_mode_no_console','worker_system_path_unavailable','iis_hold_set','iis_hold_cleared','http_sys_app_cleared','http_sys_settings_unread','service_next_start',
    'service_change_held','service_change_cleared','service_key_right_left','adfs_communications_changed',
    'worker_hold_no_console','worker_hold_clear_cancelled','worker_hold_busy','transport_failed',
    'worker_consent_not_withdrawn','ldaps_init_closed','worker_ldaps_init_no_console','worker_ldaps_init_close_cancelled','worker_ldaps_init_busy',
    'worker_ldaps_init_changed','worker_ldaps_init_unreadable','worker_ldaps_init_entry_present',
    'worker_ldaps_init_place_changed','worker_ldaps_init_place_unknown',
    'report_unknown','fatal','upgrade_dead_intent','pfx_rollback_uncertain','adcs_receipt_cleanup_failed','local_key_link_unreadable'
)
function Get-WorkerConsentAccount {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        # A domain controller may be unavailable. The SID still identifies
        # the administrator who answered Windows, including over-the-shoulder UAC.
        try { $name = [Uri]::EscapeDataString($identity.Name).Replace('%5C', '\') } catch { $name = '' }
        if ($name -cmatch '\A[A-Za-z0-9._~%\\-]{1,300}\z') { return $name }
        return $identity.User.Value
    } finally { $identity.Dispose() }
}
# Report each attempt separately. A failed log must never keep permission in force.
function Write-WorkerConsentLog([string] $Directory, [bool] $Allow, [switch] $Completed) {
    $code = if ($Completed) {
        if ($Allow) { 'adcs_consent_allowed' } else { 'adcs_consent_stopped' }
    } else {
        if ($Allow) { 'adcs_consent_allow_requested' } else { 'adcs_consent_stop_requested' }
    }
    try {
        Write-WorkerLog @{ Directory = $Directory; Clock = New-WorkerClock } $code
        return $true
    } catch { return $false }
}
function Write-WorkerLog($Context, $Code, [string] $Detail = '') {
    if ($Code -isnot [string] -or ($Code -cnotin $script:WorkerFailureCodes -and $Code -cnotin $script:WorkerLocalEvents)) {
        throw [ArgumentException]::new('Invalid worker log event.')
    }
    # Details are typed as endpoint names, TLS flags, an operation ID, a local
    # refusal code, or a CLR exception type. A service change names services.
    $safe = '\A(?:|(?:disable_[a-z0-9_]+)(?:\+disable_[a-z0-9_]+){0,4}|[a-z0-9.-]{1,253}:[0-9]{1,5}|(?:\*|\[[0-9a-f:.]+\]):[0-9]{1,5}|(?:0\.0\.0\.0|\[::\]):[0-9]{1,5}(?:\+(?:0\.0\.0\.0|\[::\]):[0-9]{1,5})?|[a-z0-9_]{1,80}|' + $script:WorkerExceptionType + ')\z'
    if ($Code -clike 'binding_service_*' -or $Code -clike 'binding_adfs_*' -or $Code -ceq 'service_next_start') { $safe = '\A(?:|' + $script:WorkerServiceNames + ')\z' }
    if ($Code -clike 'binding_exchange_*') { $safe = '\A(?:|' + $script:WorkerExchangeDetail + ')\z' }
    if ($Code -ceq 'binding_adfs_mode_unclear') { $safe = '\A(?:|' + $script:WorkerPlaceNames + ')\z' }
    if ($Code -ceq 'local_key_link_unreadable') { $safe = '\Astore=(?:[A-Za-z0-9._\\-]|%20){1,80},sha256=[a-f0-9]{64}\z' }
    if ($Code -clike 'adcs_consent_*') {
        if ($Detail) { throw [ArgumentException]::new('Unexpected consent log detail.') }
        $Detail = Get-WorkerConsentAccount
        $safe = '\A[A-Za-z0-9._~%\\-]{1,300}\z'
    }
    if ($Detail -cnotmatch $safe) { throw [ArgumentException]::new('Invalid worker log detail.') }
    $path = Join-Path $Context.Directory 'worker.log'
    $word = if ($Detail -cne '') { $Code + ':' + $Detail } else { $Code }
    $line = (& $Context.Clock.Utc).ToString('o') + ' ' + $word + "`r`n"
    $file = [IO.FileInfo]::new($path)
    if ($file.Exists -and $file.Length -gt 65536 - 400) { Write-WorkerText $path $line }
    else { [IO.File]::AppendAllText($path, $line, [Text.UTF8Encoding]::new($false)) }
}

$script:WorkerEventText = @{
    adcs_directory_unavailable = 'The certificate authorities and templates in Active Directory could not be read. Check that this computer is joined to the domain and reaches a domain controller.'
    worker_mode_change_cancelled = 'ENABLE was not typed. Delivery was not enabled and nothing was changed.'
    worker_read_only = 'Delivery is off on this host (local read-only mode). A host administrator must reinstall with -EnableDelivery after review.'
    powershell_logging_active = 'Delivery is refused: Module Logging or Transcription is on by policy, or whether it is cannot be read, and it could record worker activity.'
    worker_mode_no_console = 'ENABLE could not be asked because there is no console to answer on (a non-interactive session, or piped or redirected input). Delivery was not enabled and nothing was changed. Run the installer in an interactive elevated PowerShell console.'
    worker_operation_running = 'The worker is running an operation or still sending its report. Nothing was changed; run the installer again in two minutes.'
    worker_report_may_be_pending = 'The last operation was recorded less than two minutes ago, and the installed release can still be sending its report. Nothing was changed; run the installer again in two minutes.'
    worker_mode_switches_conflict = '-EnableDelivery and -ReadOnly exclude each other. Nothing was changed.'
    upgrade_dead_intent = 'An operation without a result was found. It is not replayed and stays in the journal; the server settles it by reading the host.'
    worker_operation_unresolved = 'The journal holds an interrupted import. Nothing was changed. Start the worker task and let it recover, then run the installer again.'
    worker_downgrade_refused = 'The installed code is from a newer release than this installer, or its release number cannot be read. The requested release was not installed. Use the newer release, or add -AllowDowngrade after reading the downgrade notes.'
    worker_local_key_open = 'A private key may still be waiting for its certificate. Use a Windows agent with Windows scripts 1.1.53 or later. Run {Status-Worker} to check the waiting key.'
    local_key_missing = 'The private key for this certificate is missing. In VERNIMP choose Renew now to make a new key and certificate.'
    local_key_unreadable = 'The agent could not read a key record or use its key. Check the state folder and SYSTEM access to the CNG key, then retry.'
    local_key_link_unreadable = 'The agent kept the private key because it could not read a certificate link. Check the listed store and certificate fingerprint.'
    worker_ldaps_initialize_open = 'An unfinished first LDAPS setup is recorded on this host, and the requested release is older than the installed one or its release number cannot be read. An older release does not know that setup and could change LDAPS under it, so it was not installed, also not with -AllowDowngrade. To see the setup, run {Status-Worker} in an elevated console. Let it be settled, then run the installer again.'
    worker_service_binding_open = 'An unfinished certificate change of an HTTP.sys application or a service is recorded on this host, and the requested release does not know that record or its release number cannot be read. It was not installed, also not with -AllowDowngrade. To see the record, run {Status-Worker} in an elevated console. For an HTTP.sys application, read the binding from VERNIMP again, or check the port and run {Clear-WorkerHold -HttpSysApp} there. For a service, follow the text of the record and run {Clear-WorkerHold -ServiceChange} there. Then run the installer again.'
    worker_tenant_root = 'This agent trusts the root certificate of its tenant. Releases before 1.1.43 do not know that root and could not connect to VERNIMP any more, so the requested release was not installed, also not with -AllowDowngrade. The installed agent goes on. To replace it, use release 1.1.43 or later: Hosts in the console offers the current one.'
    worker_release_incomplete = 'This copy of the release is missing worker files. Nothing was changed.'
    worker_upgrade_failed = 'The code could not be replaced. The previous set is back in place.'
    worker_upgrade_restore_failed = 'The code could not be replaced and the previous set could not be put back. The worker will not load a half-replaced set; rerun the installer.'
    worker_upgrade_marker = 'The unfinished upgrade recorded in upgrade.pending cannot be understood, so it was not undone and the worker will not start.'
    worker_task_restart_failed = 'The VERNIMP Worker task could not be enabled or started again. Enable and start it in Task Scheduler.'
    worker_task_still_running = 'The worker task did not stop. No file was replaced.'
    worker_exists_different_identity = 'This host is enrolled with another server URL, host name or root. Nothing was changed.'
    worker_installation_needs_recovery = 'The existing installation is incomplete: its task or entry script is missing. Nothing was changed.'
    journal_incomplete = 'The journal ends in a partly written row. Nothing was changed.'
    journal_invalid = 'The journal cannot be read by this release. Nothing was changed.'
    worker_mode_invalid = 'The local mode file (mode.json) is unreadable, so the worker does nothing. Rerun the installer to rewrite it; it will be read-only.'
    import_leaf_foreign_key = 'This certificate is already installed with a key VERNIMP did not deliver. Remove it or let VERNIMP deliver a new certificate.'
    pfx_rollback_uncertain = 'The worker could not finish undoing the import. Keep its journal so the next start can recover the import before taking new work.'
    import_leaf_selected = 'Import refused: the worker would replace the key of a certificate that RDP-Tcp or RD Gateway uses. Move it deliberately.'
    import_selection_unreadable = 'Import refused: the RDP-Tcp or RD Gateway selection could not be read, so use of the installed certificate is unknown.'
    binding_http_sys_rdgw = 'IIS write refused: RD Gateway uses this HTTPS port on this host. Use the rdgw role.'
    binding_http_sys_app_missing = 'HTTP.sys has no registration with this address, port and application ID.'
    binding_http_sys_app_reserved = 'Write refused: IIS, RD Gateway or another Windows role uses this HTTP.sys registration or keeps its own copy of the selection. Renew it through that role.'
    binding_http_sys_app_set_failed = 'HTTP.sys did not accept the new certificate for this registration.'
    binding_http_sys_app_not_applied = 'HTTP.sys does not show exactly the requested change on this port. Nothing was undone. Further changes of this port are held. Compare netsh http show sslcert, repair the port, then deliver again or run {Clear-WorkerHold -HttpSysApp} in an elevated console.'
    binding_http_sys_app_unsettled = 'Refused: an earlier certificate change on this port is unfinished, and the port does not show the registrations recorded before it. Compare netsh http show sslcert and repair the port, or run {Clear-WorkerHold -HttpSysApp} in an elevated console after checking.'
    binding_http_sys_extended_unreadable = 'Write refused: extended settings of an HTTP.sys registration on this port, such as HTTP/2 limits, could not be read, so whether a change keeps them cannot be checked.'
    binding_http_sys_extended_changed = 'HTTP.sys has the new certificate, but extended settings of a registration on this port, such as HTTP/2 limits, are different or could not be read back. Nothing was undone. Compare the settings, then release the hold in an elevated console: for IIS run {Clear-WorkerHold} there, and for an HTTP.sys application run {Clear-WorkerHold -HttpSysApp} instead.'
    binding_service_set_failed = 'The change did not complete. The configuration of the service shows the same state as before.'
    binding_service_restored = 'The service did not keep running with the new certificate. The previous selection is back and the service runs. Check the event log of the service.'
    binding_service_stop_refused = 'The service, or one that depends on it, did not stop or was not in a state to be restarted. The previous selection is in place, and nothing that ran before is left stopped. Check these services, then deliver again.'
    binding_service_down = 'Held: the service does not run. Check its event log and start it now. If it does not start with the selected certificate, select the previous one.'
    binding_service_dependents = 'Held: the service runs, but a service that depends on it did not start again. Start that service now.'
    binding_service_stop_uncertain = 'Held: a certificate change was interrupted while the agent stopped a service. The service is stopped, and the agent does not know who stopped it, so it does not start it. Check it and start it.'
    binding_service_changed = 'Held or refused: the configuration of the service is not the one that the agent read or wrote. Somebody else changed it, so the agent does not change it. Check the certificate of the service.'
    binding_service_unreadable = 'Held or refused: the agent cannot read the complete configuration of the service, so it does not know which certificate is in use and does not change it. Check that the service and its management interface answer.'
    binding_service_not_restored = 'Held: the change did not complete, and the agent could not put the previous state back. Set the certificate of the service with its own configuration tool now.'
    binding_service_blocked = 'Held: the previous certificate or the settings of the HTTP.sys registration have to be put back, and the agent is not allowed to write now. It continues by itself when the host is in deliver mode, has the role and has no local block.'
    binding_service_restart_left = 'Held: the agent cannot prove that the service runs with the selected certificate. Somebody may have changed the network settings of the service after its last start, or selected another certificate in between. Restart the service, then the agent. If you know that the service uses the selected certificate, run {Clear-WorkerHold -ServiceChange} in an elevated console.'
    binding_service_unfinished = 'A certificate change of this service was interrupted. The agent settles it at its next start, or with the next delivery.'
    binding_service_too_many = 'Refused: the service has more bindings than the agent reads completely. Change its certificate with its own configuration tool.'
    binding_sql_topology_unknown = 'Refused before any change: the agent cannot tell whether this SQL Server instance belongs to a failover cluster or an availability group, so it must not restart it. Remove the role Restart SQL Server from this host, deliver again, and restart the instance yourself.'
    service_change_held = 'An unfinished certificate change of a service is held. To see the service, the reason and both states, run {Status-Worker} in an elevated console. Correct the cause. The next start of the agent or the next delivery checks again. To release it after your own check, run {Clear-WorkerHold -ServiceChange} there. Check every service it lists before you type CLEAR. It releases all of them.'
    service_change_cleared = 'A host administrator released a held certificate change of a service.'
    service_key_right_left = 'A service no longer uses a certificate, and the read access to its private key that the agent gave to the service could not be taken back. Check the key file.'
    binding_service_key = 'Refused: the account of the service could not be given read access to the private key.'
    binding_service_identity = 'Refused: the service has no identity of its own, and its account can be used by other services. Run sc.exe sidtype <service> unrestricted, restart the service and deliver again.'
    binding_service_key_type = 'Refused: this service needs an RSA key in the older Windows key provider, and this certificate has another key. Choose a certificate with an RSA key, or renew this one if it has an RSA key already.'
    binding_sql_instance_missing = 'SQL Server has no instance with this name on this host.'
    binding_sql_clustered = 'Refused: this SQL Server instance belongs to a failover cluster. Set its certificate with SQL Server Configuration Manager.'
    binding_service_unbound = 'Refused: the service has no certificate binding yet. Create the first one with its own configuration tool.'
    binding_service_copies_differ = 'Refused: the service and HTTP.sys do not name the same certificate everywhere. Select one certificate for all bindings of the service with its own configuration tool.'
    binding_service_shared_port = 'Refused: the agent cannot show that this address and port belong to this service alone. IIS, another Windows role or another program has a registration or a URL reservation there. Compare netsh http show sslcert and netsh http show urlacl.'
    binding_service_settings_changed = 'Held: the certificate is in place, but settings of the HTTP.sys registration of the service, such as client certificates or TLS limits, are different from before the change or could not be read back, and the agent could not put them back. Compare netsh http show sslcert with the intended settings and restore them. The next start of the agent or the next delivery then closes the change.'
    binding_report_server_missing = 'There is no report server with this name on this host, or it has more than one version.'
    binding_management_service_missing = 'The IIS Management Service is not installed on this host.'
    binding_federation_unavailable = 'AD FS or Web Application Proxy is not installed on this host, or its commands do not answer. Check that its services run.'
    binding_adfs_not_primary = 'Refused: only the primary AD FS server changes the certificate, for every server of the farm. Give the AD FS binding to the primary server.'
    binding_adfs_farm_unreadable = 'Refused: the agent could not read the AD FS farm or one of its servers. It works as SYSTEM. AD FS must run and accept that account (AllowSystemServiceAdministration or AllowLocalAdminsServiceAdministration), and the agent needs a farm behavior level of 2016 or later, and PowerShell remoting to the other servers with the computer account of this one.'
    binding_adfs_farm_differs = 'Refused: the AD FS farm does not have the servers that were approved for this binding. Create the binding again with the present ones.'
    binding_adfs_node_not_ready = 'Refused: another server of the AD FS farm does not have this certificate with its private key. Deliver it to that server first.'
    binding_adfs_node_differs = 'Refused: the servers of the AD FS farm do not use the same certificate. Select the certificate you want on the primary server with the command that fits the present sign-in mode: Set-AdfsAlternateTlsClientBinding if Get-AdfsSslCertificate shows certauth on port 443, otherwise Set-AdfsSslCertificate. The other command switches the mode of the whole farm and restarts AD FS.'
    binding_adfs_mode_unclear = 'Refused before any change: the places of AD FS do not show in which way users sign in with a certificate, on certauth and port 443 or on another port such as 49443. The wrong command would switch the whole farm and restart AD FS. If both are there, one is left over from an earlier switch, usually the one with the older certificate. Remove it on every server with netsh http delete sslcert hostnameport=<name>:<port>. If neither is there, set the certificate once yourself.'
    binding_adfs_node_unchanged = 'The AD FS command ended without an error, but a server of the farm did not take the certificate. The previous certificate is back. Check the AD FS event log and PowerShell remoting on that server, then deliver again.'
    binding_adfs_out_of_time = 'The farm took too long to change, so the time of the operation was over before the service communications certificate could follow. The previous certificate is back. Check why a server answers slowly, then deliver again.'
    binding_adfs_record_missing = 'Refused: the record of AD FS changes (service-changes-2.jsonl) is missing on this host, for example after an incomplete restore. A change may have stopped halfway. Restore the file, or compare Get-AdfsSslCertificate on every server and Get-AdfsCertificate -CertificateType Service-Communications, set the certificate you want, and run {Clear-WorkerHold -ServiceChange} in an elevated console.'
    import_exchange_leaf = 'This certificate is already in the certificate store without its private key. With the key Exchange would use it at once, before anything was checked. Remove it from the store, then deliver again.'
    binding_exchange_missing = 'Exchange Server 2019 or Subscription Edition is not installed on this host as a mailbox server.'
    binding_exchange_shell = 'Refused, or not known: a command of Exchange failed on this server or did not answer. Check that the Exchange services run and that the Exchange Management Shell opens on this server.'
    binding_exchange_not_used = 'Refused: no mail service of this server uses the certificate that is to be replaced, or it is no longer in the certificate store with its key. Choose the one that is in use now.'
    binding_exchange_untrusted = 'Refused: this server does not trust the certificate, and Exchange would then not use it. Add the missing certificate of the authority to this server, then deliver again.'
    binding_exchange_loses = 'Refused before any change: this service uses the old certificate and would not get the new one. Exchange looks for the exact name of the service, and a connector that names a certificate takes the one with the highest thumbprint. Issue the certificate with the names of the old one, or remove another certificate that would be taken instead.'
    binding_exchange_moves = 'Refused before any change: this service uses another certificate and would change to the new one, because the new one has its name. Leave that name out of the certificate, or set another name at the service.'
    binding_exchange_unclear = 'Refused before any change: the agent cannot tell which certificate this service would take. Two of them began on the same day, or one has ended and is still in the certificate store. Remove the one that nothing needs, then deliver again.'
    binding_exchange_named = 'Refused before any change: this connector names its certificate by issuer and subject, and those of the new one are different. VERNIMP does not write to connectors. Issue the certificate with the same issuer and subject, or remove the name from the connector (TlsCertificateName) in the Exchange Management Shell, then deliver again.'
    binding_exchange_internal = 'Refused before any change: Exchange does not say which certificate the transport service uses between the servers. The agent never puts that one out of sight, so it has to know it. Check that Get-TransportService shows InternalTransportCertificateThumbprint, then deliver again.'
    binding_exchange_unexpected = 'Refused before any change: the port of this service shows another certificate than the settings of Exchange say. Restart the service, then deliver again.'
    binding_exchange_no_answer = 'Refused before any change: this port did not answer, so the agent could not check it after the change either. Check that the service runs. The delivery is tried again.'
    binding_exchange_not_back = 'Held: the previous settings are back, but this port does not answer or does not show its former certificate yet. The agent asks it again by itself. If it stays, restart the service.'
    binding_exchange_unreadable = 'The agent could not read the Exchange settings or services it needs. Check that the Exchange services run and the Exchange Management Shell opens. An unfinished change stays on hold. The agent checks it again automatically. If a connector was removed after a completed delivery, there is nothing to release. The next certificate version uses the current connectors.'
    binding_exchange_not_taken = 'Exchange did not take the new certificate, and the previous one is in use again. The new certificate is hidden again, unless IIS or the connection between Exchange servers uses it. If it stays visible, check the connectors between servers. The access to its key that the agent gave NETWORK SERVICE stays. Read the event log of the server, then deliver again.'
    binding_exchange_record_missing = 'Refused: the record of changes to the mail services of Exchange (service-changes-4.jsonl) is missing on this host, for example after an incomplete restore. A change may have stopped halfway. Restore the file, or check the certificate of each connector, of IMAP and of POP, and run {Clear-WorkerHold -ServiceChange} in an elevated console. Check every service it lists before you type CLEAR. It releases all of them.'
    binding_nps_missing = 'Network Policy Server is not installed on this host.'
    binding_nps_not_running = 'Refused: the service Network Policy Server (IAS) does not run, so its certificate can be neither confirmed nor changed. Start it, then choose Check again in VERNIMP.'
    binding_nps_policy_missing = 'Network Policy Server has no network policy with this name and an EAP certificate. It was renamed or deleted, or no longer uses EAP.'
    binding_nps_unsupported = 'Refused: this policy does not have exactly one certificate for Protected EAP (PEAP) in the form that the agent can change, or another policy has the same name. Select its certificate in the console nps.msc.'
    binding_nps_unreadable = 'Refused, or held after a change: Windows did not export the configuration of Network Policy Server, or the export could not be read. Open nps.msc and check that it shows the policies. Until the agent can read it, it changes no policy.'
    binding_nps_files = 'The agent could not create or delete its temporary export of Network Policy Server, which holds the shared secrets, or something else lies in its folder. The agent makes only folders with the name VERNIMP-Worker-NPS- and 32 hexadecimal digits in System32\config\systemprofile in the Windows folder, each with only the file configuration.xml. Look at anything else there before you remove it. Only SYSTEM can read the file. An administrator can list and delete the folder.'
    binding_nps_subject = 'Refused: the subject of the certificate is empty. Clients do not accept such a certificate from Network Policy Server. Issue it with a common name.'
    binding_nps_not_applied = 'Network Policy Server did not take the change. Its configuration is the one from before. Check the policy in nps.msc.'
    binding_nps_stopped = 'The agent selected the certificate in the network policy, but Network Policy Server did not run afterwards. The agent never starts it. Start it with Start-Service -Name IAS, then choose Check again in VERNIMP. If it does not keep running, read its event log.'
    binding_nps_replaced = 'Not applied: the agent selected the certificate, but 20 seconds later the network policy had another one or was gone. Somebody else changed it. Check the policy in nps.msc.'
    binding_nps_differs = 'Held: the configuration of Network Policy Server is not the one from before the change and not exactly the one that the agent wrote. Somebody edited it during the delivery, or the import changed more than the certificate. The agent changes no policy of this server until this is released. In nps.msc compare the network policies, RADIUS clients and connection request policies with your documentation or a backup, and select the certificate you want in the policy. Then run {Clear-WorkerHold -ServiceChange} in an elevated console.'
    binding_nps_changed = 'Refused: somebody changed the configuration of Network Policy Server directly before the import. The agent changed nothing.'
    binding_nps_held = 'Refused: a change of a network policy on this server is not settled, and each import replaces the whole configuration. To see the policy and what to do, run {Status-Worker} in an elevated console.'
    binding_nps_record_missing = 'Refused: the record of changes to Network Policy Server (service-changes-3.jsonl) is missing on this host, for example after an incomplete restore. A change may have stopped halfway. Restore the file, or check in nps.msc that each network policy has the certificate you want, and run {Clear-WorkerHold -ServiceChange} in an elevated console.'
    adfs_communications_changed = 'The service communications certificate of AD FS changed too. The agent did not restart AD FS. AD FS is known to load it by itself on the primary server (event 358). For the other servers this is not known. Look for that event on each one, or restart the service adfssrv there at a suitable time.'
    binding_adfs_key_access = 'The AD FS service cannot read the private key of the new certificate on a server of the farm. The previous certificate is back. Check the rights of NT SERVICE\adfssrv on that key.'
    binding_certificate_names = 'Refused: the certificate lacks a host name that the service uses now.'
    http_sys_app_cleared = 'A host administrator cleared the record of an unfinished HTTP.sys application change.'
    service_next_start = 'The new certificate is selected. The service was stopped before the change and still is, so it uses this certificate from its next start.'
    http_sys_settings_unread = 'The certificate was changed. Windows does not return some extended settings of the HTTP.sys registrations on this port, such as TLS session ticket keys, so whether they are unchanged is unknown. If you set such settings, check them now.'
    binding_http_sys_foreign_owner = 'IIS write refused: the HTTP.sys entry for this endpoint belongs to another application than IIS, so the change would alter its certificate.'
    binding_http_sys_absent_specific_ip = 'IIS write refused: this address has no HTTP.sys entry yet, and creating one would take precedence over other users of this port. Assign the first certificate by hand.'
    binding_http_sys_absent_sni = 'IIS write refused: IIS has a binding for this host name and port, but HTTP.sys has no entry for it. Assign the first certificate by hand, after checking what else uses the port.'
    binding_http_sys_sni_shadows = 'IIS write refused: another application than IIS owns the 0.0.0.0 or [::] HTTP.sys entry of this port, and clients that send this host name would get the IIS certificate instead.'
    binding_http_sys_unreadable = 'Write refused: the HTTP.sys entry for this endpoint or the RD Gateway configuration could not be read.'
    binding_http_sys_rdgw_unconfigured = 'IIS write refused: RD Gateway is installed but does not report itself configured, so this port is kept for it. Configure the gateway or remove the role.'
    binding_http_sys_other_changed = 'IIS wrote the certificate, and another HTTP.sys entry of this port changed too. Nothing was undone. Check netsh http show sslcert now.'
    binding_http_sys_other_unverified = 'IIS wrote the certificate, but another HTTP.sys entry of this port could not be read back, so whether it changed is unknown. Check netsh http show sslcert now.'
    binding_iis_tls_flags_unsupported = 'IIS write refused: this binding has TLS settings but no HTTP.sys entry yet, and a new entry would start without them. Assign the first certificate by hand.'
    binding_certificate_not_delivered = 'Bind refused: the certificate was not delivered by this worker or its key link is not the delivered key.'
    binding_shared_iis_endpoint = 'IIS write refused: another binding uses the same HTTP.sys entry, or its address has no entry of its own, so the change would also change its certificate.'
    binding_iis_other_changed = 'IIS write changed another binding. Inspect IIS now.'
    binding_iis_other_unverified = 'IIS wrote the certificate, but the IIS configuration could not be read back, so whether something else changed is unknown. Inspect IIS now.'
    binding_iis_commit_failed = 'The IIS certificate write failed, and part of the change may have been written. Inspect HTTP.sys and IIS now.'
    binding_iis_not_applied = 'IIS and HTTP.sys did not confirm the requested certificate selection. Inspect both before releasing the write hold.'
    hold_state_unreadable = 'The worker could not read holds.json. Check the file and inspect the affected IIS registrations before releasing a hold.'
    worker_system_path_unavailable = 'The worker could not resolve a safe Windows system folder. Check the configured Windows directory locations.'
    binding_iis_write_held = 'Write refused: an earlier IIS write to this address and port did not pass its checks. A host administrator releases the hold after checking: run {Clear-WorkerHold} in an elevated console.'
    iis_hold_set = 'IIS writes to this address and port are now held. Check netsh http show sslcert and the IIS bindings, then release the hold: run {Clear-WorkerHold} in an elevated console.'
    iis_hold_cleared = 'A host administrator released an IIS write hold.'
    worker_hold_no_console = 'CLEAR could not be asked because there is no console to answer on (a non-interactive session, or piped or redirected input). No hold was released. Run the script in an interactive elevated PowerShell console.'
    worker_hold_clear_cancelled = 'CLEAR was not typed. No hold was released.'
    worker_hold_busy = 'The worker is running an operation. No hold was released; run the script again.'
    worker_consent_not_withdrawn = 'A permission given on this computer could not be withdrawn, because another program uses its file. It may still count. Close that program or wait a minute, then withdraw it again.'
    ldaps_init_closed = 'A host administrator closed an unfinished first LDAPS setup. The NTDS Personal store was not changed.'
    worker_ldaps_init_no_console = 'CLEAR could not be asked because there is no console to answer on (a non-interactive session, or piped or redirected input). The first LDAPS setup stays open. Run the script in an interactive elevated PowerShell console.'
    worker_ldaps_init_close_cancelled = 'CLEAR was not typed. The first LDAPS setup stays open.'
    worker_ldaps_init_busy = 'The worker is running an operation. The first LDAPS setup stays open; run the script again.'
    worker_ldaps_init_changed = 'The record of the first LDAPS setup changed while the question stood. Nothing was closed. Run {Status-Worker} in an elevated console, then the script again.'
    worker_ldaps_init_unreadable = 'The NTDS Personal store could not be read, or the NTDS service is not running on this domain controller. Absence is never concluded from a failed read: the first LDAPS setup stays open.'
    worker_ldaps_init_entry_present = 'The NTDS Personal store holds the certificate this agent added for the first LDAPS setup. Only that setup, retried from VERNIMP, finishes or undoes it; the record stays open. Nothing was changed.'
    worker_ldaps_init_place_changed = 'The NTDS Personal store is empty, but port 636 does not show what it showed before the first LDAPS setup (a certificate is served that was not, or another one). The record stays open: check port 636 and LocalMachine\My, then run the script again.'
    worker_ldaps_init_place_unknown = 'The NTDS Personal store is empty, but what port 636 serves could not be read. The record stays open; run the script again when the local LDAPS port answers.'
}
$script:WorkerFlagText = @{
    disable_http2 = 'Disable HTTP/2'; disable_ocsp_stapling = 'Disable OCSP Stapling'; disable_quic = 'Disable QUIC'
    disable_tls13_over_tcp = 'Disable TLS 1.3 over TCP'; disable_legacy_tls = 'Disable Legacy TLS'
}
function Get-WorkerEventText([string] $Code, [string] $Folder = $PSScriptRoot) {
    # $Code is a log word: a code, or code:detail with the detail's names joined by '+'.
    $name, $detail = $Code -split ':', 2
    if (!$script:WorkerEventText.ContainsKey([string]$name)) { return '' }
    $text = $script:WorkerEventText[$name]
    # {Script -Option} stands for the complete command.
    $text = [regex]::Replace($text, '\{([A-Za-z-]+)(?: (-[A-Za-z]+))?\}', { param($match) Get-WorkerScriptCommand $match.Groups[1].Value $match.Groups[2].Value $Folder })
    if ($name -like 'binding_http_sys_other_*') { if ($detail) { $text += ' Entries: ' + $detail.Replace('+', ', ') + '.' } }
    elseif ($name -like 'iis_hold_*' -or $name -cin @('binding_iis_write_held','http_sys_settings_unread')) { if ($detail) { $text += ' Address and port: ' + $detail + '.' } }
    elseif ($name -like 'binding_service_*') { if ($detail) { $text += ' Ran before the change and did not run when the agent looked: ' + $detail.Replace('+', ', ') + '. Start them in this order before you release the change.' } }
    elseif ($name -ceq 'binding_adfs_mode_unclear') { if ($detail) { $text += ' Found: ' + $detail.Replace('+', ', ') + '.' } }
    elseif ($name -like 'binding_exchange_*') { if ($detail) { $text += ' ' + $(if ($name -ceq 'binding_exchange_shell') { 'Command: ' } elseif ($name -ceq 'binding_exchange_untrusted') { 'Missing: ' } elseif ($name -ceq 'binding_exchange_named') { 'Connectors: ' } elseif ($name -ceq 'binding_exchange_unreadable') { 'Not read: ' } else { 'Service: ' }) + $detail + '.' } }
    elseif ($name -like 'binding_adfs_*') { if ($detail) { $text += ' Servers: ' + $detail.Replace('+', ', ') + '.' } }
    elseif ($name -ceq 'service_next_start') { if ($detail) { $text += ' Service: ' + $detail + '.' } }
    elseif ($name -ceq 'upgrade_dead_intent') { if ($detail) { $text += ' Operation: ' + $detail + '.' } }
    elseif ($name -ceq 'service_change_held') { if ($detail) { $text = ((Get-WorkerEventText $detail $Folder) + ' ' + $text).Trim() } }
    elseif ($detail -cmatch ':') { $text += ' Host name and port: ' + $detail + '.' }
    elseif ($detail) { $text += ' Set on this binding: ' + (@(foreach ($flag in $detail.Split('+')) { $script:WorkerFlagText[$flag] }) -join ', ') + '.' }
    return $text
}
