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

    if ((Get-WorkerGatewayPortRefusal $Port) -cne '') { throw 'binding_winrm_shared_port' }
    try { $services = @(Get-Service -Name 'W3SVC','RemoteAccess' -ErrorAction SilentlyContinue) }
    catch { throw 'binding_http_sys_unreadable' }
    if (@($services | Where-Object Name -EQ 'W3SVC').Count -ne 0) {
        $manager = Open-WorkerIis
        try {
            foreach ($binding in @(Get-WorkerIisHttpsBindings $manager $Port)) {
                if (Test-WorkerSharedIisEndpoint @{ ip = $ip; port = $Port } $binding.Binding -IncludeWildcardOverlap) {
                    throw 'binding_winrm_shared_port'
                }
            }
        } finally { $manager.Dispose() }
    }
    if ($Port -eq 443 -and @($services | Where-Object { $_.Name -eq 'RemoteAccess' -and $_.Status -eq 'Running' }).Count -ne 0) {
        $path = 'HKLM:\SYSTEM\CurrentControlSet\Services\SstpSvc\Parameters'
        $state = $null
        try {
            if (Test-Path -LiteralPath $path -ErrorAction Stop) {
                $state = Get-ItemProperty -LiteralPath $path -ErrorAction Stop
            }
        } catch { throw 'binding_http_sys_unreadable' }
        if ($null -ne $state -and (Test-WorkerSstpConfiguration $state)) { throw 'binding_winrm_shared_port' }
    }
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

function Assert-WorkerRoleBindScope($Binding, $Prior, $Intent) {
    if ($Intent.scope -ceq '') { return }
    $entries = if ($Binding.kind -ceq 'sstp') { @(Get-WorkerSstpEntries $Intent.binding.params $Prior) }
        else { @(Get-WorkerRdWebEntries $Prior) }
    if ((Get-WorkerHttpsRoleScope @($entries)) -cne $Intent.scope) { throw 'binding_https_role_scope_changed' }
}
