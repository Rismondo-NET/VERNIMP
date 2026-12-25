function Get-WorkerLocalFqdn($Network = [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()) {
    if ($null -eq $Network -or !$Network.HostName -or !$Network.DomainName) { return '' }
    if ($Network.HostName -cmatch '[^A-Za-z0-9.-]' -or $Network.DomainName -cmatch '[^A-Za-z0-9.-]') { return '' }
    $name = $Network.HostName.ToLowerInvariant()
    $suffix = $Network.DomainName.ToLowerInvariant()
    # A qualified name must agree with the reported primary suffix. Never
    # infer an extra label or send a local role request to a different host.
    $dot = $name.IndexOf('.')
    if ($dot -lt 0) { $name += '.' + $suffix }
    elseif ($name.Substring($dot + 1) -cne $suffix) { return '' }
    try { Assert-WorkerDNS $name } catch { return '' }
    return $name
}
function Assert-WorkerLocalDc([string] $Fqdn) {
    try { $service = Get-Service -Name NTDS -ErrorAction Stop } catch { throw 'binding_ldaps_dc_unavailable' }
    if ($service.Status -ne 'Running' -or (Get-WorkerLocalFqdn) -cne $Fqdn) { throw 'binding_ldaps_dc_unavailable' }
}
function Open-WorkerNtdsStore([bool] $Write) {
    try { return [Vernimp.Windows.DirectoryCertificate]::OpenNtdsPersonal($Write) }
    catch { throw 'binding_ldaps_store_unavailable' }
}
function Read-WorkerLocalLdaps([string] $Fqdn) {
    try {
        $raw = [Vernimp.Windows.DirectoryCertificate]::ReadLocalLdapsLeaf($Fqdn)
        $leaf = [Security.Cryptography.X509Certificates.X509Certificate2]::new($raw)
        try { return ,$leaf.GetCertHash() } finally { $leaf.Dispose() }
    } catch { throw 'binding_ldaps_probe_unavailable' }
}
function Get-WorkerNtdsBaseline($Entries, [byte[]] $Served) {
    # A baseline in NTDS prevents the staging import into LocalMachine\My
    # from changing what a DC using automatic machine-store selection serves.
    if ($Entries.Count -eq 0) { throw 'binding_ldaps_store_empty' }
    if ($Entries.Count -gt 1) { throw 'binding_ldaps_store_ambiguous' }
    if ((ConvertTo-WorkerHex $Entries[0].GetCertHash()) -cne (ConvertTo-WorkerHex $Served)) { throw 'binding_ldaps_selection_uncertain' }
    return $Entries[0]
}
function Get-WorkerLdapsHash([string] $Fqdn, $Intent = $null, [string] $Written = '') {
    Assert-WorkerLocalDc $Fqdn
    $store = Open-WorkerNtdsStore $false
    $entries = @()
    try {
        if ($null -ne $store) { $entries = @($store.Certificates) }
        # A recorded swap can have its new context in the store while the old
        # handshake is still active. Report the configured context so the
        # server can offer the same write again or authorize a rollback.
        # Collect the output of the entire conditional. A single completed
        # write otherwise becomes a string without Count under StrictMode.
        $known = @(if ($null -ne $Intent) { $Intent.previous; $Intent.written } else { $Written })
        $knownEntries = @($entries | Where-Object { (Get-WorkerSha256 $_.RawData) -cin $known })
        if ($entries.Count -gt 0 -and $entries.Count -eq $knownEntries.Count -and $entries.Count -le $known.Count) {
            if ($entries.Count -eq 1) { return ,$entries[0].GetCertHash() }
            $staged = Find-WorkerCertificate $entries $Intent.written
            $prior = Find-WorkerCertificate $entries $Intent.previous
            if ($null -ne $staged -and $null -ne $prior) { return ,$staged.GetCertHash() }
        }
        $served = Read-WorkerLocalLdaps $Fqdn
        $null = Get-WorkerNtdsBaseline $entries $served
        return ,$served
    } finally {
        foreach ($entry in $entries) { $entry.Dispose() }
        if ($null -ne $store) { $store.Dispose() }
    }
}
function Read-WorkerStrictLdapsFingerprint([string] $Fqdn, $Certificates) {
    $leaf = Find-WorkerThumbprint $Certificates (Get-WorkerLdapsHash $Fqdn)
    if ($null -eq $leaf) { throw 'binding_ldaps_selection_uncertain' }
    return Get-WorkerSha256 $leaf.RawData
}
function Update-WorkerLdapsSelection([string] $Fqdn) {
    # MS-ADTS renewServerCertificate is a local RootDSE modify. Sign and seal
    # with the worker's existing Windows identity, with no supplied credential.
    $connection = $null
    try {
        Add-Type -AssemblyName System.DirectoryServices.Protocols -ErrorAction Stop
        $server = [DirectoryServices.Protocols.LdapDirectoryIdentifier]::new($Fqdn, 389, $true, $false)
        $connection = [DirectoryServices.Protocols.LdapConnection]::new($server)
        $connection.AuthType = [DirectoryServices.Protocols.AuthType]::Kerberos
        $connection.Timeout = [TimeSpan]::FromSeconds(5)
        $connection.SessionOptions.ProtocolVersion = 3
        $connection.SessionOptions.Signing = $true
        $connection.SessionOptions.Sealing = $true
        $connection.SessionOptions.ReferralChasing = [DirectoryServices.Protocols.ReferralChasingOptions]::None
        $change = [DirectoryServices.Protocols.ModifyRequest]::new('', [DirectoryServices.Protocols.DirectoryAttributeOperation]::Add, 'renewServerCertificate', [object[]]@('1'))
        $null = $connection.SendRequest($change)
    } catch { throw 'binding_ldaps_refresh_failed' }
    finally { if ($null -ne $connection) { $connection.Dispose() } }
}
function Assert-WorkerLdapsName($Certificate, [string] $Fqdn, [bool] $Rollback = $false) {
    if (![Vernimp.Windows.DirectoryCertificate]::NamesDomainController($Certificate, $Fqdn)) { throw 'binding_ldaps_certificate_name' }
    if ($Rollback) { return }
    $eku = $Certificate.Extensions['2.5.29.37']
    if ($null -eq $eku -or '1.3.6.1.5.5.7.3.1' -notin ([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($eku, $eku.Critical)).EnhancedKeyUsages.Value) {
        throw 'binding_certificate_usage'
    }
}
function Set-WorkerNtdsSelection($Certificate, [string] $Previous, [scriptblock] $MayWrite, [bool] $Resume) {
    & $MayWrite
    $store = Open-WorkerNtdsStore $true
    $entries = @()
    try {
        $wanted = Get-WorkerSha256 $Certificate.RawData
        $entries = @($store.Certificates)
        $old = Find-WorkerCertificate $entries $Previous
        $new = Find-WorkerCertificate $entries $wanted
        $expected = [int]($null -ne $old) + [int]($null -ne $new)
        if ($expected -eq 0 -or $entries.Count -ne $expected -or (!$Resume -and ($null -eq $old -or $null -ne $new))) {
            throw 'binding_previous_mismatch'
        }
        if ($null -eq $new) {
            & $MayWrite
            try { $store.Add($Certificate) } catch { throw 'binding_ldaps_store_write_failed' }
        }
        $linked = @($store.Certificates)
        try {
            $copy = Find-WorkerCertificate $linked $wanted
            if ($null -eq $copy -or !$copy.HasPrivateKey) { throw 'binding_ldaps_store_write_failed' }
            try { Assert-WorkerKeyMatch $copy } catch { throw 'binding_ldaps_store_write_failed' }
        } finally { foreach ($entry in $linked) { $entry.Dispose() } }
        if ($null -ne $old) {
            & $MayWrite
            try { $store.Remove($old) } catch { throw 'binding_ldaps_store_write_failed' }
        }
    } finally {
        foreach ($entry in $entries) { $entry.Dispose() }
        $store.Dispose()
    }
}
function Test-WorkerLdapsServes([string] $Fqdn, $Certificate) {
    try { return (Test-WorkerHashIsCertificate (Read-WorkerLocalLdaps $Fqdn) $Certificate) }
    catch { return $false }
}
function Restore-WorkerLdapsSelection([string] $Fqdn, $Prior, [string] $Written, [scriptblock] $MayWrite) {
    try {
        Set-WorkerNtdsSelection $Prior $Written $MayWrite $true
        & $MayWrite
        Update-WorkerLdapsSelection $Fqdn
        if (!(Test-WorkerLdapsServes $Fqdn $Prior)) { throw 'binding_ldaps_restore_not_serving' }
    } catch { throw 'binding_ldaps_restore_not_serving' }
}
function Set-WorkerLdapsCertificate([string] $Fqdn, $Certificate, $Certificates, [string] $Previous, [scriptblock] $Prepare,
    [scriptblock] $MayWrite, $Intent = $null, [bool] $Rollback = $false, [scriptblock] $RecordRestore = $null) {
    Assert-WorkerLocalDc $Fqdn
    Assert-WorkerLdapsName $Certificate $Fqdn $Rollback
    $wanted = Get-WorkerSha256 $Certificate.RawData
    if ($null -ne $Intent -and $Intent.Contains('restoring')) {
        $prior = Find-WorkerCertificate $Certificates $Intent.previous
        Restore-WorkerLdapsSelection $Fqdn $prior $Intent.written $MayWrite
        & $RecordRestore 'bind_restored'
        if ($wanted -ceq $Intent.previous) { return }
        throw 'binding_ldaps_restored'
    }
    if ($null -ne $Intent -and $wanted -ceq $Intent.written) {
        # A completed refresh can lose its response. The strict read requires
        # both a singleton store and a matching probe before closing the intent.
        try { $served = Get-WorkerLdapsHash $Fqdn } catch { $served = $null }
        if ($null -ne $served -and (Test-WorkerHashIsCertificate $served $Certificate)) { return }
    }
    $prior = Find-WorkerCertificate $Certificates $Previous
    if (!$Rollback) {
        if ($null -eq $prior -or !$prior.HasPrivateKey) { throw 'binding_ldaps_previous_key_missing' }
        try { Assert-WorkerKeyMatch $prior } catch { throw 'binding_ldaps_previous_key_missing' }
    }
    if ($null -eq $Intent -or ($Rollback -and $wanted -ceq $Intent.previous)) {
        if (!$Rollback) { Assert-WorkerPriorHash $Certificates (Get-WorkerLdapsHash $Fqdn) $Previous }
        & $MayWrite
        # Prove Kerberos and Reload-SSL-Certificate against the unchanged store.
        Update-WorkerLdapsSelection $Fqdn
        & $Prepare
    }
    Set-WorkerNtdsSelection $Certificate $Previous $MayWrite ($null -ne $Intent)
    & $MayWrite
    $refreshed = $false
    try { Update-WorkerLdapsSelection $Fqdn; $refreshed = Test-WorkerLdapsServes $Fqdn $Certificate } catch { }
    if ($refreshed) { return }
    if ($Rollback) { throw 'binding_ldaps_restore_not_serving' }
    & $RecordRestore 'bind_restore'
    Restore-WorkerLdapsSelection $Fqdn $prior $wanted $MayWrite
    & $RecordRestore 'bind_restored'
    throw 'binding_ldaps_restored'
}

# The first setup of the LDAPS binding (preflight_binding, initialize_binding).
# internal/workerchan/binding_initialization.go describes the report and holds
# the same rule as Get-WorkerLdapsInitializationState; a test keeps them apart
# from nothing but this text, so change both together.
$script:WorkerLdapsProbeOutcomes = @('certificate','closed_without_certificate','unknown')
function Read-WorkerLdapsProbe([string] $Fqdn) {
    # A failure to probe is "unknown", never "no certificate".
    $raw = $null
    try { $outcome = [Vernimp.Windows.DirectoryCertificate]::ProbeLocalLdaps($Fqdn, [ref]$raw) } catch { return [ordered]@{ outcome = 'unknown' } }
    if ($outcome -eq 0 -and $null -ne $raw -and $raw.Length -gt 0) { return [ordered]@{ outcome = 'certificate'; fingerprint = Get-WorkerSha256 $raw } }
    if ($outcome -eq 1) { return [ordered]@{ outcome = 'closed_without_certificate' } }
    return [ordered]@{ outcome = 'unknown' }
}
function Get-WorkerLdapsAbsentLeaf([string] $Fingerprint) {
    return [ordered]@{ fingerprint = $Fingerprint; present = $false; has_key = $false; key_usable = $false; names_dc = $false; valid_now = $false; usage = ''; managed = $false }
}
function Get-WorkerLdapsLeafUsage($Certificate) {
    # server_auth: the EKU lists server authentication; any: no EKU at all; other: neither, or a CA.
    # A usage word, not a failure code: the result is held in a variable, never thrown.
    $usage = 'other'
    $ca = $Certificate.Extensions['2.5.29.19']
    $eku = $Certificate.Extensions['2.5.29.37']
    if ($null -ne $ca -and ([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($ca, $ca.Critical)).CertificateAuthority) { }
    elseif ($null -eq $eku) { $usage = 'any' }
    elseif ('1.3.6.1.5.5.7.3.1' -in ([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($eku, $eku.Critical)).EnhancedKeyUsages.Value) { $usage = 'server_auth' }
    return $usage
}
function Test-WorkerLdapsSubjectNamesDc($Certificate, [string] $Fqdn) {
    # Windows also selects a leaf for LDAPS whose subject common name is the controller's name,
    # whatever its DNS SANs say (KB 321051: CN or SAN). Only for counting what Windows could
    # select on its own; what the agent pins keeps the strict rule (Assert-WorkerLdapsName).
    # Any CN of any relative name counts; a name that cannot be decoded counts as a match.
    try {
        $flags = [Security.Cryptography.X509Certificates.X500DistinguishedNameFlags]'UseNewLines, DoNotUseQuotes'
        foreach ($line in ($Certificate.SubjectName.Decode($flags) -split "`r?`n")) {
            foreach ($part in ($line -split ' \+ ')) {
                if ($part.Trim() -cmatch '\A(?i:CN)=(.*)\z') {
                    $value = $Matches[1].Trim()
                    if ($value.EndsWith('.')) { $value = $value.Substring(0, $value.Length - 1) }
                    if ([string]::Equals($value, $Fqdn, [StringComparison]::OrdinalIgnoreCase)) { return $true }
                }
            }
        }
        return $false
    } catch { return $true }
}
function Get-WorkerLdapsLeafFacts($Certificate, [string] $Fqdn, [datetime] $Utc, $Journal) {
    $fp = Get-WorkerSha256 $Certificate.RawData
    $hasKey = [bool]$Certificate.HasPrivateKey
    $names = $false
    try { $names = [Vernimp.Windows.DirectoryCertificate]::NamesDomainController($Certificate, $Fqdn) } catch { }
    $valid = $Utc -ge $Certificate.NotBefore.ToUniversalTime() -and $Utc -lt $Certificate.NotAfter.ToUniversalTime()
    $usage = 'other'
    try { $usage = Get-WorkerLdapsLeafUsage $Certificate } catch { }
    $usable = $false
    if ($hasKey) { try { Assert-WorkerKeyMatch $Certificate; $usable = $true } catch { } }
    $managed = $usable -and $Journal.Imported.ContainsKey($fp) -and (Test-WorkerDeliveryKey $Certificate $Journal.Imported[$fp].Key $true)
    $facts = [ordered]@{ fingerprint = $fp; present = $true; has_key = $hasKey; key_usable = $usable; names_dc = [bool]$names; valid_now = [bool]$valid; usage = $usage; managed = [bool]$managed }
    # Only where the strict rule does not name the controller: the subject CN alone does.
    if (!$names -and (Test-WorkerLdapsSubjectNamesDc $Certificate $Fqdn)) { $facts.cn_names_dc = $true }
    return $facts
}
function Test-WorkerLdapsCandidate($Facts) {
    # What Windows could select for LDAPS from LocalMachine\My on its own: its name in a DNS SAN or
    # in the subject CN. Never a reason to pin a leaf (Test-WorkerLdapsPinnable).
    $named = $Facts.names_dc -or $Facts['cn_names_dc'] -eq $true
    return ($Facts.present -and $Facts.has_key -and $named -and $Facts.valid_now -and $Facts.usage -cin @('server_auth','any'))
}
function Test-WorkerLdapsPinnable($Facts) {
    return ($Facts.present -and $Facts.has_key -and $Facts.key_usable -and $Facts.names_dc -and $Facts.valid_now -and $Facts.usage -ceq 'server_auth')
}
function Test-WorkerLdapsQuickCandidate($Certificate, [datetime] $Utc) {
    # Cheap filter before the per-leaf checks: a key and valid now.
    return ([bool]$Certificate.HasPrivateKey -and $Utc -ge $Certificate.NotBefore.ToUniversalTime() -and $Utc -lt $Certificate.NotAfter.ToUniversalTime())
}
# Display only, on explicit preflights. The subject's simple name can be an
# organization or e-mail address when no CN exists. Never label that as a CN.
function Get-WorkerLdapsServedNames($Certificate) {
    $out = [ordered]@{}
    # Display in MMC only. Selection and verification still use SHA-256.
    try {
        $print = $Certificate.Thumbprint
        if ($print -match '\A[0-9a-f]{40}\z') { $out.windows_thumbprint = $print }
    } catch { }
    Add-WorkerCertificateLabels $out $Certificate
    $details = Get-WorkerCertificateDetails $Certificate
    foreach ($key in @('issuer', 'dns_names', 'more_dns_names')) {
        if ($details.Contains($key)) { $out[$key] = $details[$key] }
    }
    return $out
}

function Read-WorkerLdapsPreflight([string] $Fqdn, [string] $Target, $Journal, [datetime] $Utc, [string] $Directory, [scriptblock] $MayRead = {}, [switch] $IncludeNames, [switch] $SelectServed, [string] $ConsoleRoles = '') {
    # Read-only. Every field is what was observed now; what could not be read is said to be so.
    Assert-WorkerLocalDc $Fqdn
    $result = [ordered]@{}
    & $MayRead
    $result.probe = Read-WorkerLdapsProbe $Fqdn
    & $MayRead
    $ntds = [ordered]@{ state = 'unavailable'; count = 0 }
    $store = $null; $entries = @()
    try {
        $store = Open-WorkerNtdsStore $false
        if ($null -eq $store) { $ntds.state = 'absent' }
        else {
            $entries = @($store.Certificates)
            $ntds.state = 'read'; $ntds.count = $entries.Count
            if ($entries.Count -gt 0) {
                $ntds.entries = @(foreach ($entry in @($entries | Select-Object -First 8)) {
                    [ordered]@{ fingerprint = Get-WorkerSha256 $entry.RawData; has_key = [bool]$entry.HasPrivateKey }
                })
            }
        }
    } catch { $ntds = [ordered]@{ state = 'unavailable'; count = 0 } }
    finally {
        foreach ($entry in $entries) { $entry.Dispose() }
        if ($null -ne $store) { $store.Dispose() }
    }
    $result.ntds = $ntds
    & $MayRead
    $certs = $null
    # The store comes back as one collection; @() would make it a single item and hide every leaf.
    try { $certs = Get-WorkerCertificates } catch { $certs = $null }
    try {
        if ($null -eq $certs) { $result.machine = [ordered]@{ state = 'unavailable'; count = 0 } }
        else {
            $candidates = @(foreach ($cert in $certs) {
                if ($cert.Archived -or !(Test-WorkerLdapsQuickCandidate $cert $Utc)) { continue }
                & $MayRead
                $facts = Get-WorkerLdapsLeafFacts $cert $Fqdn $Utc $Journal
                if (Test-WorkerLdapsCandidate $facts) { $facts }
            })
            $candidates = @($candidates | Sort-Object { $_.fingerprint } -CaseSensitive)
            $machine = [ordered]@{ state = 'read'; count = $candidates.Count }
            if ($candidates.Count -gt 0) { $machine.candidates = @($candidates | Select-Object -First 16) }
            $result.machine = $machine
            if ($result.probe.outcome -ceq 'certificate') {
                $served = Find-WorkerCertificate $certs $result.probe.fingerprint
                $result.served = if ($null -eq $served) { Get-WorkerLdapsAbsentLeaf $result.probe.fingerprint } else { Get-WorkerLdapsLeafFacts $served $Fqdn $Utc $Journal }
                if ($IncludeNames -and $null -ne $served) {
                    try {
                        $names = Get-WorkerLdapsServedNames $served
                        if ($names.Count) { $result.served_names = $names }
                    } catch { } # Optional display details cannot fail the read.
                }
            }
            if ($Target -cne '') {
                $leaf = Find-WorkerCertificate $certs $Target
                $result.target = if ($null -eq $leaf) { Get-WorkerLdapsAbsentLeaf $Target } else { Get-WorkerLdapsLeafFacts $leaf $Fqdn $Utc $Journal }
            }
        }
    } finally { if ($null -ne $certs) { foreach ($cert in $certs) { $cert.Dispose() } } }
    if ($null -ne $Journal['LdapsInit']) {
        # A new preflight first closes a setup that only blocks (Resolve-WorkerLdapsInitAbsence);
        # it writes only the journal. One that stays open is reported as pending.
        & $MayRead
        $null = Resolve-WorkerLdapsInitAbsence $Journal
    }
    $pending = $Journal['LdapsInit']
    if ($null -ne $pending) {
        $result.pending = [ordered]@{ mode = $pending.mode; fingerprint = $pending.written; phase = $pending.Phase }
    }
    $result.consent = Test-WorkerInitializeConsent $Directory $Utc
    # Keep first activation consent distinct from an already allowed LDAPS
    # role. A read or a failed role check never grants a host permission.
    if ($SelectServed -and $result.probe.outcome -ceq 'certificate') {
        try {
            Assert-WorkerRoleConsent $Directory 'ldaps' $ConsoleRoles
            $result.can_select_served = $true
        } catch { $result.can_select_served = $false }
    }
    return $result
}
function Get-WorkerLdapsInitializationState($Preflight, [string] $Target) {
    # The rule of workerchan.Assess, applied to one preflight. Returns state, reason, baseline.
    $out = @{ state = ''; reason = ''; baseline = '' }
    $refuse = { param($State, $Reason) $out.state = $State; $out.reason = $Reason; return $out }
    if ($Preflight.Contains('pending')) { return (& $refuse 'pending' 'binding_ldaps_initialize_pending') }
    $ntds = $Preflight.ntds
    if ($ntds.state -ceq 'unavailable') { return (& $refuse 'unknown' 'binding_ldaps_store_unavailable') }
    if ($ntds.count -gt 1) { return (& $refuse 'refused' 'binding_ldaps_store_ambiguous') }
    $probe = $Preflight.probe
    if ($ntds.count -eq 1) {
        if ($probe.outcome -ceq 'unknown') { return (& $refuse 'unknown' 'binding_ldaps_probe_unavailable') }
        if ($probe.outcome -ceq 'certificate' -and @($ntds.entries).Count -eq 1 -and $ntds.entries[0].fingerprint -ceq $probe.fingerprint) {
            $out.state = 'rotation'; $out.baseline = $probe.fingerprint; return $out
        }
        return (& $refuse 'refused' 'binding_ldaps_selection_uncertain')
    }
    if ($probe.outcome -ceq 'unknown') { return (& $refuse 'unknown' 'binding_ldaps_probe_unavailable') }
    if ($Preflight.machine.state -cne 'read') { return (& $refuse 'unknown' 'binding_ldaps_machine_store_unavailable') }
    $t = if ($Preflight.Contains('target')) { $Preflight.target } else { Get-WorkerLdapsAbsentLeaf $Target }
    if ($t.present -and ($Target -ceq '' -or $t.fingerprint -cne $Target -or !$t.managed -or !(Test-WorkerLdapsPinnable $t))) {
        if ($probe.outcome -cne 'certificate' -or $probe.fingerprint -cne $t.fingerprint) { return (& $refuse 'refused' 'binding_initialize_target_unusable') }
    }
    if ($probe.outcome -ceq 'certificate') {
        $s = $Preflight.served
        if (!$s.present) { return (& $refuse 'refused' 'binding_ldaps_served_not_local') }
        if (!$s.has_key -or !$s.key_usable) { return (& $refuse 'refused' 'binding_ldaps_served_key_unusable') }
        if (!(Test-WorkerLdapsPinnable $s)) { return (& $refuse 'refused' 'binding_ldaps_served_not_eligible') }
        # Only what is served can be adopted; moving to another leaf is an ordinary rotation later.
        if ($Target -cne '' -and $Target -cne $s.fingerprint) { return (& $refuse 'refused' 'binding_ldaps_served_not_target') }
        $out.state = 'adopt_served'; $out.baseline = $s.fingerprint; return $out
    }
    $candidates = if ($Preflight.machine.Contains('candidates')) { @($Preflight.machine.candidates) } else { @() }
    if ($Preflight.machine.count -gt $candidates.Count) { return (& $refuse 'refused' 'binding_ldaps_candidates_present') }
    foreach ($c in $candidates) {
        if (!($t.present -and $c.fingerprint -ceq $Target)) { return (& $refuse 'refused' 'binding_ldaps_candidates_present') }
    }
    if ($Target -ceq '') { $out.state = 'no_certificate'; return $out }
    $out.state = 'first_activation'
    return $out
}
function Read-WorkerNtdsFingerprints {
    # The NTDS entries, or $null when the store cannot be read. An absent store holds none.
    $store = $null; $entries = @()
    try {
        $store = Open-WorkerNtdsStore $false
        if ($null -eq $store) { return ,@() }
        $entries = @($store.Certificates)
        return ,@(foreach ($entry in $entries) { Get-WorkerSha256 $entry.RawData })
    } catch { return $null }
    finally {
        foreach ($entry in $entries) { $entry.Dispose() }
        if ($null -ne $store) { $store.Dispose() }
    }
}
function Add-WorkerNtdsInitialEntry($Certificate, [scriptblock] $MayWrite) {
    # Adds the one entry into an NTDS store that is empty right now; never touches another entry.
    & $MayWrite
    $store = Open-WorkerNtdsStore $true
    $entries = @()
    try {
        $entries = @($store.Certificates)
        if ($entries.Count -ne 0) { throw 'binding_initialize_prestate_changed' }
        & $MayWrite
        try { $store.Add($Certificate) } catch { throw 'binding_ldaps_initialize_write_failed' }
    } finally {
        foreach ($entry in $entries) { $entry.Dispose() }
        $store.Dispose()
    }
}
function Test-WorkerNtdsEntryUsable([string] $Fingerprint) {
    # The entry exists once, links a private key, and the key signs.
    $store = $null; $linked = @()
    try {
        $store = Open-WorkerNtdsStore $false
        if ($null -eq $store) { return $false }
        $linked = @($store.Certificates)
        $copy = @($linked | Where-Object { (Get-WorkerSha256 $_.RawData) -ceq $Fingerprint })
        if ($copy.Count -ne 1 -or !$copy[0].HasPrivateKey) { return $false }
        Assert-WorkerKeyMatch $copy[0]
        return $true
    } catch { return $false }
    finally {
        foreach ($entry in $linked) { $entry.Dispose() }
        if ($null -ne $store) { $store.Dispose() }
    }
}
function Remove-WorkerNtdsInitialEntry([string] $Fingerprint, [scriptblock] $MayWrite) {
    # Removes only the entry this agent added, by its fingerprint. Another entry stays.
    & $MayWrite
    $store = Open-WorkerNtdsStore $true
    $entries = @()
    try {
        $entries = @($store.Certificates)
        $mine = Find-WorkerCertificate $entries $Fingerprint
        if ($null -ne $mine) {
            & $MayWrite
            $store.Remove($mine)
        }
    } finally {
        foreach ($entry in $entries) { $entry.Dispose() }
        $store.Dispose()
    }
}
function Test-WorkerLdapsInitServed([string] $Fqdn, [string] $Fingerprint) {
    $probe = Read-WorkerLdapsProbe $Fqdn
    return ($probe.outcome -ceq 'certificate' -and $probe.fingerprint -ceq $Fingerprint)
}
function Complete-WorkerLdapsInitialization($Context, $Journal, $Intent, [scriptblock] $MayWrite) {
    # The entry is in NTDS: ask the controller to select again and look at what port 636 serves.
    $fqdn = $Intent.binding.params.dc_fqdn
    if (!(Test-WorkerLdapsInitServed $fqdn $Intent.written)) {
        $refreshed = $false
        try { & $MayWrite; Update-WorkerLdapsSelection $fqdn; $refreshed = $true } catch { if ($_.TargetObject -ceq 'lease_expired') { throw } }
        if (!$refreshed -or !(Test-WorkerLdapsInitServed $fqdn $Intent.written)) {
            Undo-WorkerLdapsInitialization $Context $Journal $Intent $MayWrite
        }
    }
    Add-WorkerLdapsInitEvent $Journal @{ phase = 'init_done'; id = $Intent.id; binding = $Intent.binding; observed = $Intent.written }
    $null = Close-WorkerInitializeConsent $Context
}
function Get-WorkerLdapsInitReturn($Intent, $Probe) {
    # Whether port 636 shows again what it showed before this setup: nothing (first_activation)
    # or the adopted leaf (adopt_served). A probe that could not tell is "unknown", never "returned".
    # A place word, not a failure code: the result is held in a variable, never thrown.
    $word = 'changed'
    if ($Probe.outcome -ceq 'unknown') { $word = 'unknown' }
    elseif ($Intent.mode -ceq 'first_activation') {
        if ($Probe.outcome -ceq 'closed_without_certificate') { $word = 'returned' }
    } elseif ($Probe.outcome -ceq 'certificate' -and $Probe.fingerprint -ceq $Intent.baseline) { $word = 'returned' }
    return $word
}
function Close-WorkerLdapsInitRecovery($Journal, $Intent, [int] $Others, [scriptblock] $MayWrite) {
    # A complete read showed the store without this agent's entry: its own selection is removed.
    # Whether the place is back where it was before the setup is a separate fact: the store empty
    # again, and port 636 showing what it showed then after the controller selected again. Entries
    # of others mean it is not, and they are not this agent's to bring into effect (no refresh then).
    # Nothing in LocalMachine\My is touched, even when a leaf there is what port 636 serves now.
    # "returned" needs the controller to have selected again from the empty store: without that
    # refresh port 636 may still show a selection the removal ended, so a failed refresh is
    # "unknown", never "returned", whatever the probe shows.
    $place = 'changed'
    if ($Others -eq 0) {
        $fqdn = $Intent.binding.params.dc_fqdn
        $refreshed = $false
        try { & $MayWrite; Update-WorkerLdapsSelection $fqdn; $refreshed = $true } catch { if ($_.TargetObject -ceq 'lease_expired') { throw } }
        $place = Get-WorkerLdapsInitReturn $Intent (Read-WorkerLdapsProbe $fqdn)
        if (!$refreshed -and $place -ceq 'returned') { $place = 'unknown' }
    }
    Add-WorkerLdapsInitEvent $Journal @{ phase = 'init_recovered'; id = $Intent.id; binding = $Intent.binding; place = $place }
    if ($place -ceq 'returned') { throw 'binding_ldaps_initialize_reverted' }
    throw ('binding_ldaps_initialize_return_unproven:' + $place)
}
function Undo-WorkerLdapsInitialization($Context, $Journal, $Intent, [scriptblock] $MayWrite) {
    # Recovery is narrow: remove the one entry this agent added, by fingerprint, nothing else.
    # The store is shown to be without it, or the intent stays open and says so.
    if ($Intent.Phase -cne 'recovering') { Add-WorkerLdapsInitEvent $Journal @{ phase = 'init_recover'; id = $Intent.id; binding = $Intent.binding } }
    try { Remove-WorkerNtdsInitialEntry $Intent.written $MayWrite }
    catch {
        if ($_.TargetObject -ceq 'lease_expired') { throw }
        throw 'binding_ldaps_initialize_recovery_unproven'
    }
    $after = Read-WorkerNtdsFingerprints
    if ($null -eq $after -or $Intent.written -cin $after) { throw 'binding_ldaps_initialize_recovery_unproven' }
    Close-WorkerLdapsInitRecovery $Journal $Intent $after.Count $MayWrite
}
function Resolve-WorkerLdapsInitAbsence($Journal) {
    # Outside the resume of the same setup: closes an unfinished first setup when a complete read
    # shows the store without its own entry and with entries of others. Its write is not in effect,
    # and no first setup can run on a store that is not empty, so the record would only block LDAPS
    # forever. Reads only and writes only this agent's journal; the other entries stay as they are.
    # With the store empty the record stays: the same approved setup can still resume, and until it
    # does no other LDAPS write may run. $true: nothing is pending now. $false: the intent stays
    # open (the entry is there, the store is empty, or it could not be read: a failed read never
    # proves absence).
    $pending = $Journal['LdapsInit']
    if ($null -eq $pending) { return $true }
    $entries = Read-WorkerNtdsFingerprints
    if ($null -eq $entries -or $entries.Count -eq 0 -or $pending.written -cin $entries) { return $false }
    if ($pending.Phase -ceq 'recovering') {
        Add-WorkerLdapsInitEvent $Journal @{ phase = 'init_recovered'; id = $pending.id; binding = $pending.binding }
    } else {
        Add-WorkerLdapsInitEvent $Journal @{ phase = 'init_abandoned'; id = $pending.id; binding = $pending.binding; others = $entries.Count }
    }
    return $true
}
function Close-WorkerLdapsInitByAdministrator($Context, [scriptblock] $Confirm) {
    # The host administrator's explicit close of an unfinished first setup that nothing else settles:
    # the NTDS Personal store is empty and the job that wrote the record will not come back (its
    # retries are spent, or it was cancelled). Clear-WorkerHold.ps1 -LdapsSetup, at the console, as
    # CLEAR is asked; no lease can. It closes only the record that was shown, under the operation
    # lock, after reading everything again: the store completely read and empty (or holding only
    # entries of others, which Resolve-WorkerLdapsInitAbsence closes by its own rule), and port 636
    # showing what it showed before that setup. It writes only this agent's journal: nothing in
    # NTDS or LocalMachine\My, no refresh of the controller's selection. The
    # journal prevents replay of this operation even after a service restart.
    # Returns $true when the record was closed, $false when there was none.
    $shown = (Open-WorkerJournal $Context.Directory)['LdapsInit']
    if ($null -eq $shown) { Write-Host 'No unfinished first LDAPS setup is recorded on this host.'; return $false }
    Write-Host ('  ' + $shown.mode + '  certificate SHA-256 ' + $shown.written + '  phase ' + $shown.Phase + '  domain controller ' + $shown.binding.params.dc_fqdn)
    if (Test-WorkerInputRedirected) { throw 'worker_ldaps_init_no_console' }
    try { $answer = & $Confirm } catch { throw 'worker_ldaps_init_no_console' }
    if ($answer -cne 'CLEAR') { throw 'worker_ldaps_init_close_cancelled' }
    try { $lock = Open-WorkerOperationLock $Context.Directory } catch { throw 'worker_ldaps_init_busy' }
    try {
        # Everything again, under the lock: only the record that was shown is closed.
        $journal = Open-WorkerJournal $Context.Directory
        $pending = $journal['LdapsInit']
        if ($null -eq $pending -or $pending.id -cne $shown.id -or $pending.written -cne $shown.written -or $pending.Phase -cne $shown.Phase) { throw 'worker_ldaps_init_changed' }
        $fqdn = $pending.binding.params.dc_fqdn
        try { Assert-WorkerLocalDc $fqdn } catch { throw 'worker_ldaps_init_unreadable' }
        $entries = Read-WorkerNtdsFingerprints
        if ($null -eq $entries) { throw 'worker_ldaps_init_unreadable' }
        # The own entry is in the store: only the same setup finishes or undoes it.
        if ($pending.written -cin $entries) { throw 'worker_ldaps_init_entry_present' }
        if ($entries.Count -gt 0) {
            if (!(Resolve-WorkerLdapsInitAbsence $journal)) { throw 'worker_ldaps_init_changed' }
        } else {
            # Read-only: no renewServerCertificate. A probe that cannot tell is never "returned".
            $place = Get-WorkerLdapsInitReturn $pending (Read-WorkerLdapsProbe $fqdn)
            if ($place -cne 'returned') { throw ('worker_ldaps_init_place_' + $place) }
            if ($pending.Phase -ceq 'recovering') {
                Add-WorkerLdapsInitEvent $journal @{ phase = 'init_recovered'; id = $pending.id; binding = $pending.binding; place = 'returned'; by = 'administrator' }
            } else {
                Add-WorkerLdapsInitEvent $journal @{ phase = 'init_abandoned'; id = $pending.id; binding = $pending.binding; others = 0; by = 'administrator' }
            }
        }
        if (!(Close-WorkerInitializeConsent $Context)) { Write-Host (Get-WorkerEventText 'worker_consent_not_withdrawn') }
        Write-WorkerLog $Context 'ldaps_init_closed'
        return $true
    } finally { $lock.Dispose() }
}
function Resume-WorkerLdapsInitialization($Context, $Journal, $Intent, [scriptblock] $MayWrite) {
    # Returns $true when the recorded initialization is finished here, $false when a complete read
    # shows the store without this agent's entry (the caller starts again from a fresh read, which
    # refuses any store that is not empty). Absence is never concluded from a failed read.
    $entries = Read-WorkerNtdsFingerprints
    if ($null -eq $entries) { throw 'binding_ldaps_store_unavailable' }
    $mine = $Intent.written -cin $entries
    if ($Intent.Phase -ceq 'recovering') {
        if (!$mine) { Close-WorkerLdapsInitRecovery $Journal $Intent $entries.Count $MayWrite }
        Undo-WorkerLdapsInitialization $Context $Journal $Intent $MayWrite
    }
    if (!$mine) {
        Add-WorkerLdapsInitEvent $Journal @{ phase = 'init_abandoned'; id = $Intent.id; binding = $Intent.binding; others = $entries.Count }
        return $false
    }
    # The own entry next to another one: neither is this agent's to remove or to bring into effect.
    if ($entries.Count -ne 1) { throw 'binding_ldaps_intent_unsettled' }
    if ($Intent.Phase -ceq 'intent') {
        if (!(Test-WorkerNtdsEntryUsable $Intent.written)) { Undo-WorkerLdapsInitialization $Context $Journal $Intent $MayWrite }
        Add-WorkerLdapsInitEvent $Journal @{ phase = 'init_written'; id = $Intent.id; binding = $Intent.binding }
    }
    Complete-WorkerLdapsInitialization $Context $Journal $Journal.LdapsInit $MayWrite
    return $true
}
function Invoke-WorkerLdapsInitialization($Context, $Op, $Journal, [string] $Id, [scriptblock] $MayWrite) {
    # The explicit first setup of the local LDAPS binding. Never part of bind, import or a read.
    if (!$Context['BindingInitialization']) { throw 'operation_refused' }
    Assert-WorkerRoleConsent $Context.Directory 'ldaps' $Context['ConsoleRoles']
    if ($Journal['ClosedLdapsOperations'] -and $Journal.ClosedLdapsOperations.ContainsKey($Id)) { throw 'binding_initialize_prestate_changed' }
    $utc = & $Context.Clock.Utc
    $fqdn = $Op.binding.params.dc_fqdn
    Assert-WorkerLocalDc $fqdn
    if ($Journal.RoleBindIntents.ContainsKey('ldaps')) { throw 'binding_ldaps_intent_unsettled' }
    $pending = $Journal['LdapsInit']
    # Only the same request resumes it. Another one waits for it to be settled, unless a complete
    # read shows the store without the recorded entry but with others' (Resolve-WorkerLdapsInitAbsence):
    # then it is closed and this one reads afresh, which refuses a store that is not empty.
    if ($null -ne $pending -and ($pending.binding.params.dc_fqdn -cne $fqdn -or $pending.mode -cne $Op.initialize -or
        $pending.written -cne $Op.fingerprint -or $pending.baseline -cne $Op.previous)) {
        if (!(Resolve-WorkerLdapsInitAbsence $Journal)) { throw 'binding_ldaps_initialize_pending' }
        $pending = $null
    }
    if ($null -ne $pending) {
        # Resuming finishes or undoes what the consent already allowed, so it does not ask for it again.
        if (Resume-WorkerLdapsInitialization $Context $Journal $pending $MayWrite) { return @{} }
    } elseif ($Journal['LdapsInitialized'] -ceq $Op.fingerprint) {
        # The answer to a completed setup was lost: report it again when the store and port 636
        # still show exactly it, without writing anything.
        $entries = Read-WorkerNtdsFingerprints
        if ($null -ne $entries -and $entries.Count -eq 1 -and $entries[0] -ceq $Op.fingerprint -and (Test-WorkerLdapsInitServed $fqdn $Op.fingerprint)) { return @{} }
    }
    # Only selecting the certificate already in use is covered by the LDAPS
    # delivery role. A first activation still needs explicit local consent.
    if ($Op.initialize -cne 'adopt_served' -or $Context['LdapsSelectServed'] -ne $true) {
        Assert-WorkerInitializeConsent $Context.Directory $utc
    }
    $mayRead = { & $MayWrite }.GetNewClosure()
    $pre = Read-WorkerLdapsPreflight $fqdn $Op.fingerprint $Journal $utc $Context.Directory $mayRead
    $state = Get-WorkerLdapsInitializationState $pre $Op.fingerprint
    if ($state.state -cne $Op.initialize -or $state.baseline -cne $Op.previous) {
        # Adopting names the served leaf, which this agent did not import: there a mismatch is a changed state.
        if ($Op.initialize -ceq 'first_activation' -and $state.reason -ceq 'binding_initialize_target_unusable') { throw 'binding_initialize_target_unusable' }
        throw 'binding_initialize_prestate_changed'
    }
    # The leaf pinned now: the served one (adopt), or the managed target (first activation).
    $facts = if ($Op.initialize -ceq 'adopt_served') { $pre.served } else { $pre.target }
    if ($null -eq $facts -or !(Test-WorkerLdapsPinnable $facts) -or ($Op.initialize -ceq 'first_activation' -and !$facts.managed)) { throw 'binding_initialize_target_unusable' }
    $certs = Get-WorkerCertificates
    try {
        $leaf = Find-WorkerCertificate $certs $Op.fingerprint
        if ($null -eq $leaf) { throw 'binding_initialize_target_unusable' }
        try { Assert-WorkerLdapsName $leaf $fqdn } catch { throw 'binding_initialize_target_unusable' }
        Assert-WorkerRoleConsent $Context.Directory 'ldaps' $Context['ConsoleRoles']
        & $MayWrite
        Add-WorkerLdapsInitEvent $Journal @{ phase = 'init_intent'; id = $Id; binding = $Op.binding; mode = $Op.initialize; written = $Op.fingerprint; baseline = $Op.previous }
        $intent = $Journal.LdapsInit
        try { Add-WorkerNtdsInitialEntry $leaf $MayWrite }
        catch {
            $why = $_.TargetObject
            if ($why -ceq 'binding_initialize_prestate_changed') {
                # Nothing was added: the store was no longer empty when it opened for writing.
                Add-WorkerLdapsInitEvent $Journal @{ phase = 'init_abandoned'; id = $intent.id; binding = $intent.binding }
                throw 'binding_initialize_prestate_changed'
            }
            if ($why -ceq 'lease_expired') { throw }
            # Whether the add happened is not known: settle by reading the store back.
            $after = Read-WorkerNtdsFingerprints
            if ($null -ne $after -and $Op.fingerprint -cnotin $after) {
                Add-WorkerLdapsInitEvent $Journal @{ phase = 'init_abandoned'; id = $intent.id; binding = $intent.binding }
                throw 'binding_ldaps_initialize_write_failed'
            }
            Undo-WorkerLdapsInitialization $Context $Journal $intent $MayWrite
        }
        if (!(Test-WorkerNtdsEntryUsable $Op.fingerprint)) { Undo-WorkerLdapsInitialization $Context $Journal $intent $MayWrite }
        Add-WorkerLdapsInitEvent $Journal @{ phase = 'init_written'; id = $intent.id; binding = $intent.binding }
    } finally { foreach ($cert in $certs) { $cert.Dispose() } }
    Complete-WorkerLdapsInitialization $Context $Journal $Journal.LdapsInit $MayWrite
    return @{}
}
