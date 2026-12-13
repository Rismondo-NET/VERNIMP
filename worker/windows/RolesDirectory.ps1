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
        $known = if ($null -ne $Intent) { @($Intent.previous, $Intent.written) } else { @($Written) }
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
