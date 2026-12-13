#Requires -Version 5.1
# Administrator tool for an already authorized management session. This file
# is deliberately outside the service payload and cannot be invoked by a lease.
[CmdletBinding()]
param([ValidateSet('Exchange','RDS')][string] $Role)

function Add-RoleInventoryUse($Report, [string] $Place, [string] $Fingerprint) {
    if ($Report.uses.Count -ge 64) { $Report.coverage = 'truncated'; return }
    $valid = $Place -cmatch '\A[a-zA-Z0-9 ._:\[\]*()-]{1,320}\z'
    if ((!$valid -or !$Fingerprint) -and $Report.coverage -ne 'truncated') { $Report.coverage = 'partial' }
    if (!$valid) { return }
    $Report.uses.Add(@{place=$Place;fingerprint=$Fingerprint})
}

function Get-RoleInventoryFingerprint($Certificates, [string] $Thumbprint) {
    try {
        $leaf = Find-WorkerThumbprint $Certificates (ConvertFrom-WorkerThumbprint $Thumbprint)
        if ($null -ne $leaf) { return Get-WorkerSha256 $leaf.RawData }
    } catch { } # Missing, duplicate and foreign-store references stay unresolved.
    return ''
}

function Get-RoleInventoryExchangeRows([ValidateSet('Get-ExchangeCertificate','Get-ReceiveConnector','Get-SendConnector')][string] $Read) {
    # Exchange Management Shell can provide local cmdlets or existing proxy
    # functions. Do not autoload a module, create a session or accept a server.
    $command = Get-Command -Name $Read -ListImported -CommandType Cmdlet,Function -ErrorAction Stop
    if ($Read -ceq 'Get-SendConnector') {
        & $command -ErrorAction Stop | Select-Object -First 257
    } else {
        & $command -Server ([Environment]::MachineName) -ErrorAction Stop | Select-Object -First 257
    }
}

function Get-RoleInventoryExchange($Report, $Certificates) {
    $known = @{}
    $local = @([Environment]::MachineName, (Get-WorkerLocalFqdn)) | Where-Object { $_ }
    $assigned = @(Get-RoleInventoryExchangeRows 'Get-ExchangeCertificate')
    if (!$assigned.Count) { $Report.coverage = 'partial' }
    if ($assigned.Count -gt 256) { $Report.coverage = 'truncated'; $assigned = $assigned[0..255] }
    foreach ($cert in $assigned) {
        $fp = Get-RoleInventoryFingerprint $Certificates $cert.Thumbprint
        $selector = '<I>' + $cert.Issuer + '<S>' + $cert.Subject
        if ($cert.Issuer -and $cert.Subject) {
            if (!$known.ContainsKey($selector)) { $known[$selector] = [Collections.Generic.List[string]]::new() }
            $known[$selector].Add($fp)
        }
        foreach ($service in ([string]$cert.Services -split ',\s*')) {
            if ($service -eq 'None') { continue }
            if ($service -notin @('Federation','IIS','IMAP','POP','SMTP','UM','UMCallRouter')) {
                if ($Report.coverage -ne 'truncated') { $Report.coverage = 'partial' }
                continue
            }
            Add-RoleInventoryUse $Report "Exchange $service assigned" $fp
        }
    }
    foreach ($direction in @('Receive','Send')) {
        try {
            $connectors = @(Get-RoleInventoryExchangeRows ('Get-' + $direction + 'Connector'))
            if ($connectors.Count -gt 256) { $Report.coverage = 'truncated'; $connectors = $connectors[0..255] }
            foreach ($connector in $connectors) {
                if ($direction -ceq 'Send') {
                    $ours = $false
                    if (!$connector.SourceTransportServers -and $Report.coverage -ne 'truncated') { $Report.coverage = 'partial' }
                    foreach ($server in $connector.SourceTransportServers) {
                        $name = if ($server -is [string]) { $server } else { $server.Name }
                        if ($name -in $local) { $ours = $true; break }
                    }
                    if (!$ours) { continue }
                }
                $place = 'Exchange SMTP ' + $direction + ' ' + $connector.Name
                $name = [string]$connector.TlsCertificateName
                # The issuer/subject pair can match several renewed leaves. Show
                # every candidate, never choose a certificate on Exchange's behalf.
                if (!$name) { Add-RoleInventoryUse $Report "$place automatic" ''; continue }
                if (!$known.ContainsKey($name)) { Add-RoleInventoryUse $Report "$place unresolved" ''; continue }
                foreach ($fp in $known[$name]) { Add-RoleInventoryUse $Report "$place candidate" $fp }
                if ($known[$name].Count -gt 1 -and $Report.coverage -ne 'truncated') { $Report.coverage = 'partial' }
            }
        } catch { if ($Report.coverage -ne 'truncated') { $Report.coverage = 'partial' } }
    }
}

function Get-RoleInventoryRds($Report, $Certificates) {
    $broker = Get-WorkerLocalFqdn
    if (!$broker -or (Get-Service -Name Tssdis -ErrorAction Stop).Status -ne 'Running') { throw 'local_broker_required' }
    Import-WorkerRemoteDesktop
    foreach ($name in @('RDGateway','RDWebAccess','RDRedirector','RDPublishing')) {
        try {
            $rows = @(Read-WorkerRdsCertificate $name $broker)
            if ($rows.Count -ne 1 -or [string]$rows[0].Role -cne $name) { throw 'unavailable' }
            $fp = Get-RoleInventoryFingerprint $Certificates $rows[0].Thumbprint
            Add-RoleInventoryUse $Report "RDS $name deployment" $fp
        } catch { Add-RoleInventoryUse $Report "RDS $name unavailable" '' }
    }
}

function Protect-RoleInventoryFile([string] $Path) {
    # Interactive admins can create files owned by their account. The worker
    # accepts only SYSTEM or the local Administrators group as the owner.
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544')) {
        $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
        Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
    }
    Assert-WorkerAcl $Path
}

function Export-WorkerRoleInventory([ValidateSet('Exchange','RDS')][string] $Role) {
    Assert-WorkerAdmin
    $directory = Get-WorkerDirectory
    Assert-WorkerAcl $directory -Root
    $clock = New-WorkerClock
    $report = @{ computer = [Environment]::MachineName; captured = ConvertTo-WorkerUtc (& $clock.Utc)
        coverage = 'read'; uses = [Collections.Generic.List[object]]::new() }
    $certs = Get-WorkerCertificates
    try {
        if ($Role -eq 'Exchange') { Get-RoleInventoryExchange $report $certs }
        else { Get-RoleInventoryRds $report $certs }
    } finally { foreach ($cert in $certs) { $cert.Dispose() } }
    $report.uses = $report.uses.ToArray()
    $name = if ($Role -eq 'Exchange') { 'exchange-inventory.json' } else { 'rds-inventory.json' }
    $file = [IO.Path]::Combine($directory,$name)
    if ([IO.File]::Exists($file)) { Assert-WorkerAcl $file }
    $temp = [IO.Path]::Combine($directory,([guid]::NewGuid().ToString('N') + '.new'))
    $data = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $report -Depth 6 -Compress))
    if ($data.Length -gt 65536) { throw 'report_limit' }
    $stream = [IO.File]::Open($temp,'CreateNew','Write','None')
    try {
        try { $stream.Write($data,0,$data.Length); $stream.Flush($true) } finally { $stream.Dispose() }
        Protect-RoleInventoryFile $temp
        if ([IO.File]::Exists($file)) {
            $backup = $temp + '.old'
            [IO.File]::Replace($temp,$file,$backup)
            [IO.File]::Delete($backup)
        } else { [IO.File]::Move($temp,$file) }
    } finally { if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) } }
    [pscustomobject]@{Role=$Role; Coverage=$report.coverage; Observations=$report.uses.Count; Captured=$report.captured}
}

if ($MyInvocation.InvocationName -ne '.') {
    $ErrorActionPreference = 'Stop'
    Set-StrictMode -Version 3
    if (!$Role) { throw 'Choose -Role Exchange or -Role RDS.' }
    . "$PSScriptRoot/Clock.ps1"
    . "$PSScriptRoot/Windows.ps1"
    . "$PSScriptRoot/State.ps1"
    . "$PSScriptRoot/Wire.ps1"
    try { Export-WorkerRoleInventory $Role }
    catch { throw 'Collection failed. Check local administrative access, the management session and protected worker directory.' }
}
