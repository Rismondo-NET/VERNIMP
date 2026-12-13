# Only local, explicitly allowed DNS zones can receive a challenge operation.
function Get-WorkerDnsZones {
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\VERNIMP\DNS', $false)
        if ($null -eq $key) { return }
        try {
            if ($key.GetValueKind('AllowedZones') -eq [Microsoft.Win32.RegistryValueKind]::MultiString) {
                return $key.GetValue('AllowedZones')
            }
        } finally { $key.Dispose() }
    } catch { throw 'dns_worker_zone_refused' }
}

function Initialize-WorkerDns {
    try {
        $module = [IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell\v1.0\Modules\DnsServer\DnsServer.psd1')
        Import-Module -Name $module -ErrorAction Stop
    } catch { throw 'dns_worker_module_missing' }
}

function Assert-WorkerDnsChallenge($Dns) {
    Assert-WorkerShape $Dns @('zone','name','value','action')
    Assert-WorkerDNS $Dns.zone
    Assert-WorkerPattern $Dns.name '\A_acme-challenge(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\z'
    if ($Dns.name.Length + 1 + $Dns.zone.Length -gt 253) { throw 'protocol_value' }
    Assert-WorkerPattern $Dns.value '\A[A-Za-z0-9_-]{43}\z'
    Assert-WorkerPattern $Dns.action '\A(?:present|remove)\z'
}

function Find-WorkerDnsTxt($Dns) {
    try {
        $records = @(Get-DnsServerResourceRecord -ZoneName $Dns.zone -Name $Dns.name -Node -RRType TXT -ErrorAction Stop)
    } catch {
        # Only the Windows DNS errors for an absent node/record mean absence.
        if ($_.FullyQualifiedErrorId -match '\AWIN32 (?:9701|9714)(?:,|\z)') { return }
        throw 'dns_worker_read_failed'
    }
    foreach ($record in $records) {
        $chunks = @($record.RecordData.DescriptiveText)
        if ($chunks.Count -eq 1 -and $chunks[0] -ceq $Dns.value) { $record }
    }
}

function Assert-WorkerDnsZoneAllowed([string] $Zone) {
    if ($Zone -notin @(Get-WorkerDnsZones)) { throw 'dns_worker_zone_refused' }
}

function Invoke-WorkerDnsChallenge($Dns, [scriptblock] $MayRead, [scriptblock] $MayWrite) {
    Assert-WorkerDnsChallenge $Dns
    Assert-WorkerDnsZoneAllowed $Dns.zone
    Initialize-WorkerDns
    & $MayRead
    $records = @(Find-WorkerDnsTxt $Dns)
    $present = $Dns.action -ceq 'present'
    if (($records.Count -gt 0) -eq $present) { return @{} }
    & $MayWrite
    Assert-WorkerDnsZoneAllowed $Dns.zone
    try {
        if ($present) {
            Add-DnsServerResourceRecord -ZoneName $Dns.zone -Name $Dns.name -Txt -DescriptiveText $Dns.value -TimeToLive ([TimeSpan]::FromSeconds(60)) -ErrorAction Stop
        } else {
            # Use the exact record object and never delete by owner/type alone.
            Remove-DnsServerResourceRecord -ZoneName $Dns.zone -InputObject $records[0] -Force -ErrorAction Stop
        }
    } catch {
        # Even a failed command can have applied the write. Read back below.
    }
    try {
        & $MayRead
        $found = @(Find-WorkerDnsTxt $Dns).Count -gt 0
    } catch { throw 'dns_worker_write_unknown' }
    if ($found -ne $present) { throw 'dns_worker_write_unknown' }
    return @{}
}
