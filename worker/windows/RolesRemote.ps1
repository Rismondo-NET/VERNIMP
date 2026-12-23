function New-WorkerWinRMSessionOption { return (New-WSManSessionOption -OperationTimeout 8000) }
function Get-WorkerWinRMListener([string] $Address) {
    try {
        $rows = @(Get-WSManInstance -ResourceURI 'winrm/config/Listener' -Enumerate -SessionOption (New-WorkerWinRMSessionOption) -ErrorAction Stop |
            Where-Object { $_.Address -ceq $Address -and $_.Transport -ceq 'HTTPS' })
    } catch { throw 'binding_winrm_unavailable' }
    if ($rows.Count -ne 1) { throw 'binding_winrm_listener_missing' }
    return $rows[0]
}
function ConvertFrom-WorkerThumbprint([string] $Thumbprint) {
    if ($Thumbprint -eq '') { return ,([byte[]]@()) }
    if ($Thumbprint -notmatch '\A[0-9a-f]{40}\z') { throw 'binding_invalid_hash' }
    return ,([byte[]]@(for ($i = 0; $i -lt 40; $i += 2) { [Convert]::ToByte($Thumbprint.Substring($i, 2), 16) }))
}
function Get-WorkerWinRMHash([string] $Address) {
    return ,(Get-WorkerWinRMListenerHash (Get-WorkerWinRMListener $Address))
}
function Get-WorkerWinRMListenerHash($Listener) {
    if ($null -eq $Listener.PSObject.Properties['CertificateThumbprint']) { throw 'binding_winrm_unavailable' }
    return ,(ConvertFrom-WorkerThumbprint $Listener.CertificateThumbprint)
}
$script:WorkerWinRMAppId = 'afebb9ad-9b97-4a91-9ab5-daf4d59122f6'
function Assert-WorkerWinRMWriteScope([string] $Address, [int] $Port, [byte[]] $Hash) {
    $ip = if ($Address -ceq '*') { '*' } else { $Address.Substring(3) }
    $wildcards = @('0.0.0.0','::')
    $expectedHash = ConvertTo-WorkerHex $Hash
    foreach ($entry in @(Get-WorkerHttpSysPortEntries $Port)) {
        if ($entry.Mode -cne 'ip') { continue }
        $target = $entry.Name -ceq $ip -or ($ip -ceq '*' -and $entry.Name -cin $wildcards)
        if (!$target -and $ip -cne '*' -and $entry.Name -cnotin $wildcards) { continue }
        if (!$target -or $entry.AppId -cne $script:WorkerWinRMAppId -or $entry.Store -notin @('','My') -or
            (ConvertTo-WorkerHex $entry.Hash) -cne $expectedHash) { throw 'binding_winrm_shared_port' }
    }

    if ((Get-WorkerGatewayPortRefusal $Port) -cne '' -or (Test-WorkerHttpsEndpointShared $ip $Port)) { throw 'binding_winrm_shared_port' }
}
function Test-WorkerHttpsEndpointShared([string] $Ip, [int] $Port, [string] $HostName = '', [switch] $IncludeStoppedSstp) {
    # Whether an IIS binding, or SSTP on TCP 443, uses the HTTP.sys entry of this endpoint. With a
    # host name it is the entry of that name, which only an IIS SNI binding can share.
    # Only "no such service" counts as absent. Any other failure of the query is not an answer.
    $problems = @()
    try { $services = @(Get-Service -Name 'W3SVC','RemoteAccess' -ErrorAction SilentlyContinue -ErrorVariable problems) }
    catch { throw 'binding_http_sys_unreadable' }
    if (@($problems | Where-Object { $_.FullyQualifiedErrorId -notlike 'NoServiceFoundForGivenName,*' }).Count -ne 0) { throw 'binding_http_sys_unreadable' }
    if (@($services | Where-Object Name -EQ 'W3SVC').Count -ne 0) {
        $manager = Open-WorkerIis
        try {
            foreach ($binding in @(Get-WorkerIisHttpsBindings $manager $Port)) {
                if ($HostName) { if (Test-WorkerSharedSniEntry @{ port = $Port; hostname = $HostName } $binding.Binding) { return $true } }
                elseif (Test-WorkerSharedIisEndpoint @{ ip = $Ip; port = $Port } $binding.Binding -IncludeWildcardOverlap) { return $true }
            }
        } finally { $manager.Dispose() }
    }
    if (!$HostName -and $Port -eq 443 -and @($services | Where-Object { $_.Name -eq 'RemoteAccess' -and ($IncludeStoppedSstp -or $_.Status -eq 'Running') }).Count -ne 0) {
        $path = 'HKLM:\SYSTEM\CurrentControlSet\Services\SstpSvc\Parameters'
        $state = $null
        try {
            if (Test-Path -LiteralPath $path -ErrorAction Stop) {
                $state = Get-ItemProperty -LiteralPath $path -ErrorAction Stop
            }
        } catch { throw 'binding_http_sys_unreadable' }
        if ($null -ne $state -and (Test-WorkerSstpConfiguration $state)) { return $true }
    }
    return $false
}
function Set-WorkerWinRMCertificate([string] $Address, $Certificate, $Certificates, [string] $Previous, [scriptblock] $Prepare) {
    $listener = Get-WorkerWinRMListener $Address
    $hash = Get-WorkerWinRMListenerHash $listener
    Assert-WorkerPriorHash $Certificates $hash $Previous
    $port = 0
    $portProperty = $listener.PSObject.Properties['Port']
    if ($null -eq $portProperty -or ![int]::TryParse([string]$portProperty.Value, [ref]$port) -or $port -lt 1 -or $port -gt 65535) {
        throw 'binding_winrm_unavailable'
    }
    Assert-WorkerWinRMWriteScope $Address $port $hash
    & $Prepare
    try {
        $null = Set-WSManInstance -ResourceURI 'winrm/config/Listener' -SelectorSet @{ Address = $Address; Transport = 'HTTPS' } `
            -ValueSet @{ CertificateThumbprint = $Certificate.Thumbprint } -SessionOption (New-WorkerWinRMSessionOption) -ErrorAction Stop
    } catch { throw 'binding_winrm_set_failed' }
}

$script:WorkerSstpAppId = 'ba195980-cd49-458b-9e23-c84ee0adcd75'
function Get-WorkerHttpSysPortEntries([int] $Port) {
    try { return [Vernimp.Windows.HttpSys]::List($Port) }
    catch { throw 'binding_http_sys_unreadable' }
}
function Get-WorkerHttpsRoleScope($Entries) {
    $rows = @(foreach ($entry in $Entries) {
        [string]$entry.Mode + '|' + $entry.Name + '|' + $entry.AppId + '|' + ([string]$entry.Store).ToLowerInvariant() + '|' + $entry.Policy
    })
    return Get-WorkerSha256 ($script:WorkerUtf8.GetBytes((($rows | Sort-Object -CaseSensitive) -join "`n")))
}
function Get-WorkerIisHttpsBindings($Manager, [int] $Port) {
    foreach ($site in $Manager.Sites) {
        foreach ($binding in $site.Bindings) {
            if ($binding.Protocol -ceq 'https' -and $binding.BindingInformation -match (':' + $Port + ':[^:]*$')) {
                @{ Site = $site; Binding = $binding }
            }
        }
    }
}
function Get-WorkerGatewayPortRefusal([int] $Port) {
    try {
        $gateway = Get-WorkerGatewayState
        if ($gateway.Present) { $ports = Get-WorkerGatewayPorts; $gateway.Ports = @($ports.Http, $ports.Rpc) }
    } catch { throw 'binding_http_sys_unreadable' }
    return (Get-WorkerHttpSysRefusal @{ ip = '*'; port = $Port } @() $gateway)
}
function Assert-WorkerNoGatewayOn443 {
    $refusal = Get-WorkerGatewayPortRefusal 443
    if ($refusal -cne '') { throw $refusal }
}
function Test-WorkerSstpConfiguration($State) {
    $https = $State.PSObject.Properties['UseHTTPS']
    $hash = $State.PSObject.Properties['Sha256CertificateHash']
    return ($null -ne $https -and $https.Value -eq 1 -and $null -ne $hash -and $hash.Value -is [byte[]] -and $hash.Value.Length -eq 32)
}
function Get-WorkerSstpConfiguredFingerprint {
    try {
        if ((Get-Service -Name RemoteAccess -ErrorAction Stop).Status -ne 'Running') { throw 'not running' }
        $state = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\SstpSvc\Parameters' -ErrorAction Stop
    } catch { throw 'binding_sstp_unavailable' }
    if (!(Test-WorkerSstpConfiguration $state)) {
        throw 'binding_sstp_selection_uncertain'
    }
    return ConvertTo-WorkerHex $state.Sha256CertificateHash
}
function Get-WorkerSstpHash($Params, $Certificates) {
    $fingerprint = Get-WorkerSstpConfiguredFingerprint
    $prior = Find-WorkerCertificate $Certificates $fingerprint
    if ($null -eq $prior) { throw 'binding_sstp_selection_uncertain' }
    $entries = @(Get-WorkerSstpEntries $Params $prior)
    foreach ($entry in $entries) {
        if (!(Test-WorkerHashIsCertificate $entry.Hash $prior)) { throw 'binding_sstp_selection_uncertain' }
    }
    return ,$prior.GetCertHash()
}
function Find-WorkerSstpIisWildcard($Manager) {
    $sites = @(Get-WorkerIisHttpsBindings $Manager 443)
    if ($sites.Count -ne 1 -or $sites[0].Binding.BindingInformation -cne '*:443:' -or [int]$sites[0].Binding.SslFlags -ne 0) {
        throw 'binding_sstp_shared_port'
    }
    if ($sites[0].Binding.CertificateStoreName -ine 'My') { throw 'binding_other_store' }
    return $sites[0].Binding
}
function Get-WorkerSstpEntries($Params, $Selected = $null) {
    Assert-WorkerNoGatewayOn443
    $entries = @(Get-WorkerHttpSysPortEntries 443)
    if ($entries.Count -eq 0) { throw 'binding_sstp_selection_uncertain' }
    $chosenIis = $Params['option.sstp_owner'] -ceq 'IIS wildcard'
    foreach ($entry in $entries) {
        if ($entry.Mode -cne 'ip' -or $entry.Name -cnotin @('0.0.0.0','::')) { throw 'binding_sstp_shared_port' }
        if ($entry.Store -ine 'My') { throw 'binding_other_store' }
        if ($entry.AppId -cne $script:WorkerSstpAppId -and (!$chosenIis -or $entry.AppId -cne $script:WorkerIisAppId)) {
            throw 'binding_http_sys_foreign_owner'
        }
    }
    # IIS can use the wildcard even if the registration has SSTP's AppID.
    try { $iis = @(Get-Service -ErrorAction Stop | Where-Object Name -EQ W3SVC) } catch { throw 'binding_http_sys_unreadable' }
    $count = 0
    if ($iis.Count) {
        $manager = Open-WorkerIis
        try {
            if ($chosenIis) {
                $wildcard = Find-WorkerSstpIisWildcard $manager
                $count = 1
                if ($null -ne $Selected -and !(Test-WorkerHashIsCertificate $wildcard.CertificateHash $Selected)) { throw 'binding_sstp_selection_uncertain' }
            } else {
                $count = @(Get-WorkerIisHttpsBindings $manager 443).Count
            }
        } finally { $manager.Dispose() }
    }
    if (($chosenIis -and $count -ne 1) -or (!$chosenIis -and $count -ne 0)) { throw 'binding_sstp_shared_port' }
    return $entries
}
function Invoke-WorkerSstpCertificate([byte[]] $Hash) {
    try {
        $result = Invoke-CimMethod -Namespace 'root/Microsoft/Windows/RemoteAccess/Server' -ClassName PS_RemoteAccessLocal `
            -MethodName SetSSTPCertificate -Arguments @{ CertificateHash = $Hash; UseHttps = $true } -OperationTimeoutSec 8 -ErrorAction Stop
        if ($null -eq $result.ReturnValue -or $result.ReturnValue -ne 0) { throw 'provider refused' }
    } catch { throw 'binding_sstp_set_failed' }
}
function Assert-WorkerHttpsRoleWrite($Before, $After, [byte[]] $Hash, [string] $Reason) {
    if ($Before.Count -ne $After.Count) { throw $Reason }
    foreach ($prior in $Before) {
        $entries = @($After | Where-Object { $_.Mode -ceq $prior.Mode -and $_.Name -ceq $prior.Name })
        if ($entries.Count -ne 1 -or $entries[0].AppId -cne $prior.AppId -or $entries[0].Store -ine $prior.Store -or
            $entries[0].Policy -cne $prior.Policy -or (ConvertTo-WorkerHex $entries[0].Hash) -cne (ConvertTo-WorkerHex $Hash)) { throw $Reason }
    }
}
function Set-WorkerSstpIisCertificate($Certificate, $Prior, [scriptblock] $MayWrite) {
    $manager = Open-WorkerIis
    try {
        $wildcard = Find-WorkerSstpIisWildcard $manager
        if (Test-WorkerHashIsCertificate $wildcard.CertificateHash $Certificate) { return }
        if (!(Test-WorkerHashIsCertificate $wildcard.CertificateHash $Prior)) { throw 'binding_sstp_selection_uncertain' }
        & $MayWrite
        try {
            $wildcard.CertificateHash = $Certificate.GetCertHash()
            $manager.CommitChanges()
        } catch { throw 'binding_sstp_set_failed' }
    } finally { $manager.Dispose() }
}
function Set-WorkerSstpCertificate($Params, $Certificate, $Certificates, [string] $Previous, [scriptblock] $Prepare, [scriptblock] $MayWrite) {
    if ((Get-WorkerSstpConfiguredFingerprint) -cne $Previous) { throw 'binding_previous_mismatch' }
    $prior = Find-WorkerCertificate $Certificates $Previous
    $before = @(Get-WorkerSstpEntries $Params $prior)
    foreach ($entry in $before) {
        if ($null -eq $prior -or !(Test-WorkerHashIsCertificate $entry.Hash $prior)) { throw 'binding_sstp_selection_uncertain' }
    }
    & $Prepare (Get-WorkerHttpsRoleScope $before)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { Invoke-WorkerSstpCertificate ($sha.ComputeHash($Certificate.RawData)) } finally { $sha.Dispose() }
    if ($Params['option.sstp_owner'] -ceq 'IIS wildcard') { Set-WorkerSstpIisCertificate $Certificate $prior $MayWrite }
    $after = @(Get-WorkerHttpSysPortEntries 443)
    Assert-WorkerHttpsRoleWrite $before $after $Certificate.GetCertHash() 'binding_sstp_http_sys_changed'
}

function Import-WorkerRemoteDesktop {
    $manifest = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\Modules\RemoteDesktop\RemoteDesktop.psd1'
    try { Import-Module $manifest -ErrorAction Stop } catch { throw 'binding_rds_module_missing' }
}
function Find-WorkerRdsServers([string] $Broker) { RemoteDesktop\Get-RDServer -ConnectionBroker $Broker -ErrorAction Stop }
function Read-WorkerRdsCertificate([string] $Role, [string] $Broker) { RemoteDesktop\Get-RDCertificate -Role $Role -ConnectionBroker $Broker -ErrorAction Stop }
function Invoke-WorkerRdsCertificate([string] $Role, [string] $Broker, [string] $Thumbprint) {
    $null = RemoteDesktop\Set-RDCertificate -Role $Role -ConnectionBroker $Broker -Thumbprint $Thumbprint -Force -ErrorAction Stop
}
function Get-WorkerRdsBroker([string] $Role) {
    Import-WorkerRemoteDesktop
    $local = Get-WorkerLocalFqdn
    if (!$local) { throw 'binding_rds_role_missing' }
    try { $servers = @(Find-WorkerRdsServers $local) }
    catch { throw 'binding_rds_role_missing' }
    if ($servers.Count -eq 0) { throw 'binding_rds_role_missing' }
    # The cmdlet distributes certificates to role servers. All participants
    # must be the enrolled machine, including the Connection Broker itself.
    if ($servers.Count -ne 1 -or $servers[0].Server -ine $local) { throw 'binding_rds_deployment_not_local' }
    $roles = @($servers[0].Roles)
    if ('RDS-CONNECTION-BROKER' -notin $roles -or ($Role -ceq 'RDWebAccess' -and 'RDS-WEB-ACCESS' -notin $roles)) { throw 'binding_rds_role_missing' }
    return $local
}
function Get-WorkerRdsHash([string] $Role, [string] $Broker = '') {
    if (!$Broker) { $Broker = Get-WorkerRdsBroker $Role }
    try { $rows = @(Read-WorkerRdsCertificate $Role $Broker) }
    catch { throw 'binding_rds_role_missing' }
    if ($rows.Count -ne 1 -or [string]$rows[0].Role -cne $Role) { throw 'binding_rds_role_missing' }
    return ,(ConvertFrom-WorkerThumbprint $rows[0].Thumbprint)
}
function Get-WorkerRdWebEntries($Prior) {
    Assert-WorkerNoGatewayOn443
    $entries = @(Get-WorkerHttpSysPortEntries 443)
    if (!$entries.Count -or $null -eq $Prior) { throw 'binding_rds_web_shared_port' }
    $manager = Open-WorkerIis
    try {
        $bindings = @(Get-WorkerIisHttpsBindings $manager 443)
        if ($bindings.Count -ne 1 -or $bindings[0].Site.Name -cne 'Default Web Site' -or
            @($bindings[0].Site.Applications | Where-Object Path -IEQ '/RDWeb').Count -ne 1 -or
            $bindings[0].Binding.BindingInformation -cne '*:443:' -or [int]$bindings[0].Binding.SslFlags -ne 0 -or
            !(Test-WorkerHashIsCertificate $bindings[0].Binding.CertificateHash $Prior)) {
            throw 'binding_rds_web_shared_port'
        }
    } finally { $manager.Dispose() }
    foreach ($entry in $entries) {
        if ($entry.Mode -cne 'ip' -or $entry.Name -cnotin @('0.0.0.0','::') -or $entry.AppId -cne $script:WorkerIisAppId -or
            $entry.Store -ine 'My' -or !(Test-WorkerHashIsCertificate $entry.Hash $Prior)) { throw 'binding_rds_web_shared_port' }
    }
    return $entries
}
function Set-WorkerRdsCertificate([string] $Role, $Certificate, $Certificates, [string] $Previous, [scriptblock] $Prepare) {
    $broker = Get-WorkerRdsBroker $Role
    Assert-WorkerPriorHash $Certificates (Get-WorkerRdsHash $Role $broker) $Previous
    $scope = ''
    if ($Role -ceq 'RDWebAccess') {
        $before = @(Get-WorkerRdWebEntries (Find-WorkerCertificate $Certificates $Previous))
        $scope = Get-WorkerHttpsRoleScope $before
        if ((Get-WorkerRdsBroker $Role) -cne $broker) { throw 'binding_rds_deployment_not_local' }
    }
    & $Prepare $scope
    try {
        Invoke-WorkerRdsCertificate $Role $broker $Certificate.Thumbprint
    } catch { throw 'binding_rds_set_failed' }
    if ($Role -ceq 'RDWebAccess') {
        $after = @(Get-WorkerRdWebEntries $Certificate)
        Assert-WorkerHttpsRoleWrite $before $after $Certificate.GetCertHash() 'binding_rds_web_shared_port'
    }
}

# An application of its own on HTTP.sys, named by address or host name, port and application ID.
# Only the certificate of its existing entry changes: an entry is never created, deleted or moved.
# HTTP.sys uses the machine key itself, so the application's account needs no access to it.
function Find-WorkerHttpSysAppEntry($Params, $Entries) {
    if ($script:WorkerHttpSysOwners.ContainsKey($Params.app_id)) { throw 'binding_http_sys_app_reserved' }
    $sni = !(Test-WorkerIpSelector $Params.address)
    $found = @(foreach ($entry in $Entries) {
        if ($entry.Port -ne [int]$Params.port) { continue }
        if ($sni) { if ($entry.Mode -ceq 'sni' -and $entry.Name -ieq $Params.address) { $entry } }
        elseif ($entry.Mode -ceq 'ip' -and [Net.IPAddress]::Parse($entry.Name).Equals([Net.IPAddress]::Parse($Params.address))) { $entry }
    })
    if ($found.Count -ne 1 -or $found[0].AppId -cne $Params.app_id) { throw 'binding_http_sys_app_missing' }
    if ($found[0].Store -notin @('','My')) { throw 'binding_other_store' }
    return $found[0]
}
function Get-WorkerHttpSysAppHash($Params) {
    return ,([byte[]](Find-WorkerHttpSysAppEntry $Params (Get-WorkerHttpSysPortEntries ([int]$Params.port))).Hash)
}
function Read-WorkerHttpSysAppPort($Params) {
    # Every registration of the port with its extended settings.
    foreach ($entry in @(Get-WorkerHttpSysPortEntries ([int]$Params.port))) {
        $entry.Extended = Read-WorkerHttpSysExtended $entry.Mode $entry.Name $entry.Port
        $entry
    }
}
function Get-WorkerHttpSysAppPortState($Entries, $Target) {
    # A digest of the whole port. Only the certificate of the target is left out.
    $rows = @(foreach ($entry in $Entries) {
        $store = if ($entry.Store) { ([string]$entry.Store).ToLowerInvariant() } else { 'my' }
        $hash = if ([object]::ReferenceEquals($entry, $Target)) { 'target' } else { ConvertTo-WorkerHex $entry.Hash }
        @([string]$entry.Mode, ([string]$entry.Name).ToLowerInvariant(), $entry.AppId, $store, $entry.Policy, $entry.Extended, $hash) -join '|'
    })
    return Get-WorkerSha256 ($script:WorkerUtf8.GetBytes((($rows | Sort-Object -CaseSensitive) -join "`n")))
}
function Test-WorkerWinRMPort([string] $Ip, [int] $Port) {
    # Whether a WinRM HTTPS listener uses this address and port. A stopped service answers no query,
    # but its listeners stay in the registry.
    # There, a listener without a port value uses the documented HTTPS default, 5986.
    $service = Get-WorkerLocalService 'WinRM'
    if ($null -eq $service) { return $false }
    $listeners = @(if ($service.Status -eq 'Running') {
        foreach ($row in @(Get-WorkerLocalHttpsListeners)) { @{ Address = [string]$row.Address; Port = $row.Port } }
    } else {
        $root = 'SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener'
        foreach ($name in @(Get-WorkerRegistryNames $root)) {
            if ($name -notmatch '\A(.+)\+HTTPS\z') { continue }
            $address = $Matches[1]
            $used = Get-WorkerRegistryValue "$root\$name" 'Port'
            @{ Address = $address; Port = $(if ($null -eq $used) { 5986 } else { $used }) }
        }
    })
    foreach ($listener in $listeners) {
        $used = 0
        if (![int]::TryParse([string]$listener.Port, [ref]$used)) { throw 'binding_http_sys_unreadable' }
        if ($used -ne $Port) { continue }
        # An address other than IP:<address>, such as MAC:, is not resolved here and counts as used.
        if ($Ip -cin @('0.0.0.0','::') -or $listener.Address -inotmatch '\AIP:(.+)\z') { return $true }
        if ([Net.IPAddress]::Parse($Matches[1]).Equals([Net.IPAddress]::Parse($Ip))) { return $true }
    }
    return $false
}
function Assert-WorkerHttpSysAppScope($Params, [scriptblock] $TimeLeft) {
    # Refuse an entry that a Windows role also uses or keeps its own copy of. Such a role would
    # show the old certificate, or put it back.
    $port = [int]$Params.port
    if ((Get-WorkerGatewayPortRefusal $port) -cne '') { throw 'binding_http_sys_app_reserved' }
    $name = if (Test-WorkerIpSelector $Params.address) { '' } else { $Params.address }
    if (Test-WorkerHttpsEndpointShared $Params.address $port $name -IncludeStoppedSstp) { throw 'binding_http_sys_app_reserved' }
    try {
        # WinRM has no host name entries.
        $winrm = !$name -and (Test-WorkerWinRMPort $Params.address $port)
        $reserved = @(Get-WorkerServicePorts $TimeLeft)
    } catch { throw 'binding_http_sys_unreadable' }
    if ($winrm -or $port -in $reserved) { throw 'binding_http_sys_app_reserved' }
}
function Set-WorkerHttpSysAppEntry($Params, $Entry, [byte[]] $Hash) {
    [Vernimp.Windows.HttpSys]::SetAppCertificate($Params.app_id, $Entry.Name, $Entry.Mode -ceq 'sni', $Entry.Port, $Entry, $Hash)
}
function Get-WorkerHttpSysAppWriteProblem($Before, $After, $Target, [byte[]] $Hash) {
    # '' when the port holds the same entries with the same settings, and only the target a new hash.
    if ($Before.Count -ne $After.Count) { return 'binding_http_sys_app_not_applied' }
    $problem = ''
    foreach ($prior in $Before) {
        $now = @($After | Where-Object { $_.Mode -ceq $prior.Mode -and $_.Name -ieq $prior.Name })
        $wanted = if ([object]::ReferenceEquals($prior, $Target)) { $Hash } else { $prior.Hash }
        if ($now.Count -ne 1 -or $now[0].AppId -cne $prior.AppId -or $now[0].Policy -cne $prior.Policy -or
            ($now[0].Store -ine $prior.Store -and !($prior.Store -ceq '' -and $now[0].Store -ieq 'My')) -or
            (ConvertTo-WorkerHex $now[0].Hash) -cne (ConvertTo-WorkerHex $wanted)) { return 'binding_http_sys_app_not_applied' }
        if ($now[0].Extended -cne $prior.Extended) { $problem = 'binding_http_sys_extended_changed' }
    }
    return $problem
}
function Set-WorkerHttpSysAppCertificate($Params, $Certificate, $Certificates, [string] $Previous, [scriptblock] $Prepare, [scriptblock] $Record, [scriptblock] $TimeLeft = { 60 }) {
    # The intent holds the state of the whole port. It stays open, and holds further changes of this
    # port, until the port shows that state again or an administrator clears it.
    $before = @(Read-WorkerHttpSysAppPort $Params)
    $entry = Find-WorkerHttpSysAppEntry $Params $before
    Assert-WorkerPriorHash $Certificates $entry.Hash $Previous
    Assert-WorkerHttpSysAppScope $Params $TimeLeft
    & $Prepare (Get-WorkerHttpSysAppPortState $before $entry)
    $hash = [byte[]]$Certificate.GetCertHash()
    try { Set-WorkerHttpSysAppEntry $Params $entry $hash }
    catch {
        $failure = $_.Exception.GetBaseException()
        if ($failure -is [Vernimp.Windows.HttpSysWriteRefusedException]) { & $Record 'bind_unapplied'; throw $failure.Reason }
        $after = try { @(Read-WorkerHttpSysAppPort $Params) } catch { $null }
        if ($null -ne $after -and (Get-WorkerHttpSysAppWriteProblem $before @($after) $entry $entry.Hash) -ceq '') { & $Record 'bind_unapplied' }
        throw 'binding_http_sys_app_set_failed'
    }
    try { $after = @(Get-WorkerHttpSysPortEntries ([int]$Params.port)) } catch { throw 'binding_http_sys_app_not_applied' }
    foreach ($now in $after) {
        # Settings that cannot be read back are not shown to be unchanged.
        try { $now.Extended = Read-WorkerHttpSysExtended $now.Mode $now.Name $now.Port } catch { $now.Extended = 'unreadable' }
    }
    $problem = Get-WorkerHttpSysAppWriteProblem $before $after $entry $hash
    if ($problem -cne '') { throw $problem }
}
function Resolve-WorkerHttpSysAppIntent($Journal, $Intent, $Certificates) {
    # Settles an open change by reading the port again: every registration must be as recorded before
    # the write. Which certificate the target then has decides whether the write took effect.
    Sync-WorkerServiceIntents $Journal
    $key = Get-WorkerBindingKey $Intent.binding
    if (!$Journal.RoleBindIntents.ContainsKey($key) -or $Journal.RoleBindIntents[$key].id -cne $Intent.id) { return }
    $entries = @(Read-WorkerHttpSysAppPort $Intent.binding.params)
    try { $entry = Find-WorkerHttpSysAppEntry $Intent.binding.params $entries } catch { throw 'binding_http_sys_app_unsettled' }
    if ((Get-WorkerHttpSysAppPortState $entries $entry) -cne $Intent.scope) { throw 'binding_http_sys_app_unsettled' }
    $certificate = Find-WorkerThumbprint $Certificates $entry.Hash
    $applied = $null -ne $certificate -and (Get-WorkerSha256 $certificate.RawData) -ceq $Intent.written
    if ($applied -and (Test-WorkerHttpSysUnread $entries)) { $Journal['HttpSysUnread'] = Format-WorkerEndpoint $Intent.binding.params.address $Intent.binding.params.port }
    Add-WorkerRoleEvent $Journal @{ phase = $(if ($applied) { 'bind_effect' } else { 'bind_unapplied' }); id = $Intent.id; binding = $Intent.binding }
}

function Assert-WorkerRoleBindScope($Binding, $Prior, $Intent) {
    if ($Intent.scope -ceq '') { return }
    $entries = if ($Binding.kind -ceq 'sstp') { @(Get-WorkerSstpEntries $Intent.binding.params $Prior) }
        else { @(Get-WorkerRdWebEntries $Prior) }
    if ((Get-WorkerHttpsRoleScope @($entries)) -cne $Intent.scope) { throw 'binding_https_role_scope_changed' }
}
