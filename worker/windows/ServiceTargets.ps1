# Services that keep their own certificate selection, and that can need a restart to use a new one.
#
# All of them share one sequence. The record of a change (service-changes.jsonl, or the file of
# $script:WorkerLaterRecords) holds the exact state of the service before and after it, as facts of the
# form "place=value":
#
#   service_intent    the change is recorded: both states, settings of its HTTP.sys registrations that
#                     must stay, new read rights, services to restart, and the stamp (service_selected)
#   service_writing   the agent is about to write the new selection
#   service_selected  the new state is in place, and the service runs in this process. "stamp" is the last
#                     write to the place of the selection: another process has read this selection only
#                     while the stamp stays the same. After another write the row is recorded again
#   service_stopping  the agent is about to stop one service
#   service_stopped   that service was seen stopped after it
#   service_started   that service runs again
#   service_back      the state from before the change is in place again. This process can have the new
#                     one. "stamp" as above
#   service_held      the agent stopped here. The reason says what an administrator has to do, and
#                     "down" names each recorded service that ran before and did not run then
#   service_closed    applied, unapplied, or cleared by an administrator
#
# service_writing to service_started exist only for a change with a restart.
# Complete-WorkerServiceChange takes every step after the write, during the operation and after an
# interruption alike. It acts only on the state before, the state after, and what the agent's own
# steps leave in between. It touches nothing else. Get-WorkerServiceVerdict alone decides whether the
# change is over or held, from what it sees at that moment. A plain read never closes one.

$script:WorkerServiceName = '[A-Za-z0-9_.$#-]{1,256}'
$script:WorkerServiceNames = $script:WorkerServiceName + '(?:\+' + $script:WorkerServiceName + '){0,31}'
# Places of AD FS, as host name and port, each with the thumbprint of its certificate and the day that
# one expires (yyyyMMdd) where both are known. Last, the port that AD FS is set to for user sign-in.
$script:WorkerPlaceName = '[a-z0-9._-]{1,253}:[0-9]{1,5}(?:=[0-9a-f]{40}(?:=[0-9]{8})?)?'
$script:WorkerPlaceNames = $script:WorkerPlaceName + '(?:\+' + $script:WorkerPlaceName + '){0,7}(?:\+clientport=[0-9]{1,5})?'
function Get-WorkerServiceRun([string] $Name) {
    # Process and account of one service. $null: not installed.
    if ($Name -cnotmatch ('\A' + $script:WorkerServiceName + '\z')) { throw 'operation_failed' }
    $row = Get-CimInstance -ClassName Win32_Service -Filter ("Name='" + $Name + "'") -OperationTimeoutSec 8 -ErrorAction Stop
    if ($null -eq $row) { return $null }
    return @{ State = [string]$row.State; Process = [int]$row.ProcessId; Account = [string]$row.StartName }
}
function Get-WorkerServiceDependents([string] $Name) {
    # Get-Service, not the .NET type: Windows PowerShell does not know that type before the first Get-Service.
    $service = Get-Service -Name $Name -ErrorAction Stop
    try { foreach ($next in $service.DependentServices) { try { if ($next.Status -ne 'Stopped') { $next.ServiceName } } finally { $next.Dispose() } } }
    finally { $service.Dispose() }
}
function Request-WorkerServiceStop([string] $Name) {
    # ServiceController.Stop would also stop every service that depends on this one. This call refuses
    # while one of them runs (3).
    if ($Name -cnotmatch ('\A' + $script:WorkerServiceName + '\z')) { throw 'operation_failed' }
    $answer = @(Invoke-CimMethod -Query ("SELECT * FROM Win32_Service WHERE Name='" + $Name + "'") -MethodName StopService -OperationTimeoutSec 35 -ErrorAction Stop)
    if ($answer.Count -ne 1 -or $answer[0].ReturnValue -ne 0) { throw 'operation_failed' }
}
function Request-WorkerServiceStart([string] $Name) {
    $service = Get-Service -Name $Name -ErrorAction Stop
    try { $service.Start() } finally { $service.Dispose() }
}
function Wait-WorkerServiceState([string] $Name, [string] $State, [int] $Seconds, $Clock) {
    for ($i = 0; $i -le $Seconds; $i++) {
        $run = try { Get-WorkerServiceRun $Name } catch { $null }
        if ($null -ne $run -and $run.State -ceq $State) { return $true }
        if ($i -lt $Seconds) { & $Clock.Wait 1 }
    }
    return $false
}
function Test-WorkerServiceStable([string] $Name, $Clock) {
    # True only when the service runs and is still the same process five seconds later. A service
    # that rejects its certificate reports a successful start and ends right after it.
    try {
        if (!(Wait-WorkerServiceState $Name 'Running' 30 $Clock)) { return $false }
        $first = Get-WorkerServiceRun $Name
        & $Clock.Wait 5
        $second = Get-WorkerServiceRun $Name
        return ($first.Process -gt 0 -and $second.State -ceq 'Running' -and $second.Process -eq $first.Process)
    } catch { return $false }
}
function Add-WorkerRestartStep([string] $Name, $Plan, $Seen) {
    if (!$Seen.Add($Name)) { return }
    if ($Seen.Count -gt 32) { throw 'binding_service_stop_refused' }
    foreach ($next in @(Get-WorkerServiceDependents $Name)) { Add-WorkerRestartStep $next $Plan $Seen }
    $run = Get-WorkerServiceRun $Name
    # A paused service, or one that is starting or stopping, would not come back as it was.
    if ($null -eq $run -or $run.State -cne 'Running' -or $run.Process -le 0) { throw 'binding_service_stop_refused' }
    $Plan.Add(@{ name = $Name; process = $run.Process })
}
function Get-WorkerRestartPlan([string] $Name) {
    # Every running service that depends on this one, at any depth, and the service itself last: the
    # order to stop them. A stopped service has process 0. It reads the new selection when it starts.
    if ((Get-WorkerServiceRun $Name).State -ceq 'Stopped') { return @{ name = $Name; process = 0 } }
    $plan = [Collections.Generic.List[object]]::new()
    Add-WorkerRestartStep $Name $plan ([Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase))
    return $plan
}
function Get-WorkerServiceNeeds([string] $Name) {
    # The services that Windows would start with this one, because it depends on them.
    $service = Get-Service -Name $Name -ErrorAction Stop
    try { foreach ($next in $service.ServicesDependedOn) { try { if ($next.Status -ne 'Running') { $next.ServiceName } } finally { $next.Dispose() } } }
    finally { $service.Dispose() }
}
function Get-WorkerServicesLeft($Intent) {
    # The recorded services that the agent stopped, or may have stopped, and has not seen running since.
    foreach ($service in @($Intent.services)) { if ($service['state'] -cin @('stopping','stopped')) { $service } }
}
function Test-WorkerServiceIdle($Intent, $Run) {
    # The service was stopped before the change, nobody was seen to start it, and it is stopped now.
    # After the return to the previous selection it does not matter whether it ran in between.
    $main = @($Intent.services)[-1]
    return ($Run.State -ceq 'Stopped' -and $main.process -eq 0 -and !$main['state'] -and ($Intent['back'] -eq $true -or $Intent['selected'] -eq 0))
}
function Test-WorkerServiceProof($Intent, $Seen) {
    # What was recorded about processes still belongs to this selection: nobody has written to its place
    # since. The same certificate can be back there after another one that the service has read.
    return ($Intent.Contains($(if ($Seen.Is -ceq 'old') { 'stale' } else { 'selected' })) -and $Intent['stamp'] -ceq [string]$Seen.State['Stamp'])
}
function Add-WorkerServiceStep($Journal, $Intent, [string] $Phase, [string] $Name) {
    Add-WorkerServiceEvent $Journal @{ phase = $Phase; id = $Intent.id; binding = $Intent.binding; name = $Name }
}
function Start-WorkerStoppedServices($Journal, $Intent, $Clock, $Asked) {
    # Starts what the agent stopped itself, in reverse order, whatever is selected now. A stop that was
    # not confirmed can be somebody else's: that service is not started, and neither is one that would
    # start it. $Asked has the services that this run asked to stop, so it can still confirm those.
    $left = @(Get-WorkerServicesLeft $Intent)
    for ($i = $left.Count - 1; $i -ge 0; $i--) {
        $service = $left[$i]
        try {
            if ((Get-WorkerServiceRun $service.name).State -ceq 'Stop Pending') { [void](Wait-WorkerServiceState $service.name 'Stopped' 30 $Clock) }
            if ((Get-WorkerServiceRun $service.name).State -ceq 'Stopped') {
                if ($service.state -ceq 'stopping') {
                    if (!$Asked.Contains($service.name)) { continue }
                    Add-WorkerServiceStep $Journal $Intent 'service_stopped' $service.name
                }
                if (@(Get-WorkerServiceNeeds $service.name | Where-Object { $_ -in @($Intent.services.name) }).Count) { continue }
                Request-WorkerServiceStart $service.name
            }
            if (Test-WorkerServiceStable $service.name $Clock) { Add-WorkerServiceStep $Journal $Intent 'service_started' $service.name }
        } catch { if ($_.TargetObject -ceq 'journal_fault') { throw } }
    }
}
function Restart-WorkerServices($Journal, $Intent, $Clock, [bool] $MayStop, $Asked, $Context) {
    # Brings the recorded services to the selection that is in place now. The answer says only whether
    # to go back to the previous one, and why. Get-WorkerServiceVerdict decides about the change.
    #   ''        nothing speaks against this selection
    #   left      the service still runs in the process that was recorded with it
    #   stopped   it is stopped, and not by the agent
    #   refused   a service did not stop
    #   down      the service does not keep running
    $services = @($Intent.services)
    if ($services.Count -eq 0) { return '' }
    $main = $services[-1]
    $back = $Intent['back'] -eq $true
    $before = if ($back) { $Intent.stale } else { $Intent.selected }
    $result = ''
    try {
        $run = Get-WorkerServiceRun $main.name
        if ($before -gt 0 -and $run.Process -eq $before) {
            # A service that started since then is not in the record, and would stay down.
            if ($MayStop) { foreach ($step in @(Get-WorkerRestartPlan $main.name)) { if ($step.name -cnotin @($services.name)) { throw 'binding_service_stop_refused' } } }
            # The local block can arrive at any time. After the first stop the services have to come back.
            if (!$MayStop -or !(Test-WorkerServiceStop $Context $Intent.binding)) { $result = 'left' }
            else {
                foreach ($service in $services) {
                    if ((Get-WorkerServiceRun $service.name).State -ceq 'Stopped') { continue }
                    Add-WorkerServiceStep $Journal $Intent 'service_stopping' $service.name
                    Request-WorkerServiceStop $service.name
                    [void]$Asked.Add($service.name)
                    if (!(Wait-WorkerServiceState $service.name 'Stopped' 30 $Clock)) { throw 'binding_service_stop_refused' }
                    Add-WorkerServiceStep $Journal $Intent 'service_stopped' $service.name
                }
            }
        } elseif (!$back -and $run.State -ceq 'Stopped' -and $main['state'] -cnotin @('stopping','stopped')) { if (!(Test-WorkerServiceIdle $Intent $run)) { $result = 'stopped' } }
        elseif (!$back -and $run.State -cne 'Stopped' -and !(Test-WorkerServiceStable $main.name $Clock)) { $result = 'down' }
    } catch {
        if ($_.TargetObject -ceq 'journal_fault') { throw }
        $result = 'refused'
    }
    # On the way forward the previous selection comes back first. On the way back nothing else follows.
    if ($result -and !$back) { return $result }
    Start-WorkerStoppedServices $Journal $Intent $Clock $Asked
    if (!$result -and $main['state'] -ceq 'stopped') { $result = 'down' }
    return $result
}

# Facts. The places in this pattern hold a certificate hash. All others have to stay as they are.
$script:WorkerCertificatePlace = '\A(?:certificate|registry|comm|(?:bound|http|tls)\|.+)\z'
function Split-WorkerServiceFact([string] $Fact) {
    $at = $Fact.LastIndexOf('=')
    return @($Fact.Substring(0, $at), $Fact.Substring($at + 1))
}
function Get-WorkerFactTable([string[]] $Facts) {
    $table = @{}
    foreach ($fact in $Facts) {
        $place, $value = Split-WorkerServiceFact $fact
        if ($table.ContainsKey($place)) { throw 'binding_service_copies_differ' }
        $table[$place] = $value
    }
    return $table
}
function ConvertTo-WorkerServiceFacts([string[]] $Facts) {
    $length = 0
    foreach ($fact in $Facts) {
        # The record is a line of JSON. Names outside this set are not written to it.
        if ($fact -cnotmatch '\A[A-Za-z0-9 _.:/+*{}()|$#=,;@%~!?\[\]-]{1,1024}\z') { throw 'binding_service_unreadable' }
        $length += $fact.Length
    }
    if (@($Facts).Count -gt 256 -or $length -gt 40000) { throw 'binding_service_too_many' }
    $null = Get-WorkerFactTable $Facts
    [Array]::Sort($Facts, [StringComparer]::OrdinalIgnoreCase)
    return ,$Facts
}
function Get-WorkerServiceGoal([string[]] $Facts, [string] $Thumbprint) {
    foreach ($fact in $Facts) {
        $place = (Split-WorkerServiceFact $fact)[0]
        if ($place -cmatch $script:WorkerCertificatePlace) { $place + '=' + $Thumbprint } else { $fact }
    }
}
function Compare-WorkerServiceState($Intent, [string[]] $Facts) {
    # old, new, parts (only the agent's own steps between the two leave this behind) or changed.
    $back = $Intent['back'] -eq $true
    if (($Facts -join "`n") -ieq ($Intent.from -join "`n")) { return 'old' }
    if ($back) { return 'changed' }
    if (($Facts -join "`n") -ieq ($Intent.to -join "`n")) { return 'new' }
    $now = Get-WorkerFactTable $Facts
    $missing = $false; $sides = @{}
    for ($i = 0; $i -lt @($Intent.from).Count; $i++) {
        $place, $before = Split-WorkerServiceFact $Intent.from[$i]
        $after = (Split-WorkerServiceFact $Intent.to[$i])[1]
        $row = $place -clike 'bound|*'
        if (!$now.ContainsKey($place)) {
            # Only a report server removes its bindings, from the end, and creates them from the start.
            # Its registration in HTTP.sys goes and comes with them.
            if ($Intent.binding.kind -cne 'reporting_services' -or $place -cnotmatch '\A(?:bound|http)\|') { return 'changed' }
            if ($row) { $missing = $true }
            continue
        }
        $value = $now[$place]
        $now.Remove($place)
        if ($value -ine $before -and $value -ine $after) { return 'changed' }
        if ($row) {
            if ($missing) { return 'changed' }
            $sides[$value -ieq $after] = $true
        }
    }
    if ($now.Count -gt 0 -or $sides.Count -gt 1) { return 'changed' }
    return 'parts'
}

function Set-WorkerRegistryValue([string] $Path, [string] $Name, $Value, [Microsoft.Win32.RegistryValueKind] $Kind) {
    # HKEY_LOCAL_MACHINE only, 64-bit view. The key must exist. $null removes the value.
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        $key = $base.OpenSubKey($Path, $true)
        if ($null -eq $key) { throw 'operation_failed' }
        try { if ($null -eq $Value) { $key.DeleteValue($Name, $false) } else { $key.SetValue($Name, $Value, $Kind) }; $key.Flush() } finally { $key.Dispose() }
    } finally { $base.Dispose() }
}

$script:WorkerSqlKey = 'SOFTWARE\Microsoft\Microsoft SQL Server'
function Read-WorkerSqlState($Params) {
    if ($Params.instance -cnotin @(Get-WorkerRegistryNames "$script:WorkerSqlKey\Instance Names\SQL" -Values)) { throw 'binding_sql_instance_missing' }
    $id = [string](Get-WorkerRegistryValue "$script:WorkerSqlKey\Instance Names\SQL" $Params.instance)
    if ($id -cnotmatch '\A[A-Za-z0-9_.$#]{1,128}\z') { throw 'binding_sql_instance_missing' }
    $path = "$script:WorkerSqlKey\$id\MSSQLServer\SuperSocketNetLib"
    # The stamp first: a write after it can only make it too old.
    $stamp = Get-WorkerRegistryStamp $path
    $value = Get-WorkerRegistryValue $path 'Certificate'
    return @{
        Id = $id; Path = $path; Stamp = $stamp; Hash = ConvertFrom-WorkerThumbprint ([string]$value).Trim()
        Service = $(if ($Params.instance -ceq 'MSSQLSERVER') { 'MSSQLSERVER' } else { 'MSSQL$' + $Params.instance })
        Facts = @(('instance=' + $id), ('certificate=' + $(if ($null -eq $value) { 'none' } else { [string]$value })))
    }
}
function Get-WorkerSqlClustered([string] $Id, [string] $Service) {
    if ($Id -cnotmatch '\AMSSQL([0-9]{2})\.') { throw 'operation_failed' }
    $rows = @(Get-CimInstance -Namespace ('root/Microsoft/SqlServer/ComputerManagement' + $Matches[1]) -ClassName SqlService -Filter ("ServiceName='" + $Service + "'") -OperationTimeoutSec 8 -ErrorAction Stop)
    if ($rows.Count -ne 1 -or $rows[0].Clustered -isnot [bool]) { throw 'operation_failed' }
    return $rows[0].Clustered
}
function Get-WorkerSqlTopology($State) {
    # single, cluster, availability (Always On availability groups are enabled) or unknown. A setting
    # that is missing or cannot be read says nothing.
    if ($null -ne (Get-WorkerRegistryValue "$script:WorkerSqlKey\$($State.Id)\Cluster" 'ClusterName')) { return 'cluster' }
    $clustered = try { Get-WorkerSqlClustered $State.Id $State.Service } catch { $null }
    if ($clustered -eq $true) { return 'cluster' }
    $groups = Get-WorkerRegistryValue "$script:WorkerSqlKey\$($State.Id)\MSSQLServer\HADR" 'HADR_Enabled'
    if ($groups -is [int] -and $groups -eq 1) { return 'availability' }
    if ($clustered -eq $false -and $groups -is [int] -and $groups -eq 0) { return 'single' }
    return 'unknown'
}
function Test-WorkerClassicKey($Certificate) { return (Test-WorkerLegacyKeyLink ([Vernimp.Windows.DeliveryKey]::ReadLink($Certificate))) }

# Services on HTTP.sys that also keep the selection themselves. Every copy has to name one certificate.
# Microsoft does not publish the two application IDs. A registration with any other ID is refused.
$script:WorkerReportServerAppId = '1d40ebc7-1983-4ac5-82aa-1e17a7ae9a0e'
# The setup of the IIS Management Service registers its port without one.
$script:WorkerManagementServiceAppIds = @('d7d72267-fcf9-4424-9eec-7e1d8dcec9a9', [guid]::Empty.ToString())
$script:WorkerManagementServiceSid = 'S-1-5-80-257763619-1023834443-750927789-3464696139-1457670516'
$script:WorkerManagementServiceKey = 'SOFTWARE\Microsoft\WebManagement\Server'
function Get-WorkerHttpSysUrls([int] $Port) {
    try { return [Vernimp.Windows.HttpSys]::ListUrls($Port) } catch { throw 'binding_http_sys_unreadable' }
}
function Get-WorkerHttpSysPlace($Entry) { return ('http|' + $Entry.Mode + '|' + $Entry.Name + '|' + $Entry.Port + '|' + $Entry.AppId) }
function Test-WorkerEndpoint($Entry, $Endpoint) {
    return ($Entry.Mode -ceq 'ip' -and [int]$Entry.Port -eq $Endpoint.Port -and [Net.IPAddress]::Parse($Entry.Name).Equals([Net.IPAddress]::Parse($Endpoint.Address)))
}
function Add-WorkerHttpSysState($State, [string[]] $Copies, [int[]] $Ports, [switch] $Local) {
    # Every registration and URL reservation of the ports, and the one certificate of the endpoints.
    $State.Ports = @($Ports | Sort-Object -Unique)
    $State.Entries = @(foreach ($port in $State.Ports) { Get-WorkerHttpSysPortEntries $port })
    $State.Urls = @(if (!$Local) { foreach ($port in $State.Ports) { Get-WorkerHttpSysUrls $port } })
    $State.Facts += @($State.Entries | ForEach-Object { (Get-WorkerHttpSysPlace $_) + '=' + (ConvertTo-WorkerHex $_.Hash) }) +
        @($State.Urls | ForEach-Object { 'url|' + $_.Url + '=' + (Get-WorkerSha256 ($script:WorkerUtf8.GetBytes($_.Sddl))) })
    if (@($State.Endpoints).Count -eq 0) { $State.Problem = 'binding_service_unbound'; return }
    foreach ($endpoint in $State.Endpoints) {
        $found = @($State.Entries | Where-Object { Test-WorkerEndpoint $_ $endpoint })
        if ($found.Count -ne 1) { $State.Problem = 'binding_service_copies_differ'; return }
        if ($found[0].Store -notin @('','My')) { throw 'binding_other_store' }
        $Copies += ConvertTo-WorkerHex $found[0].Hash
    }
    $hashes = @($Copies | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)
    if ($hashes.Count -ne 1 -or $hashes[0] -cnotmatch '\A[0-9a-f]{40}\z') { $State.Problem = 'binding_service_copies_differ'; return }
    $State.Hash = ConvertFrom-WorkerThumbprint $hashes[0]
}
function Read-WorkerReportServerState($Params, [string[]] $Recorded, [switch] $Local) {
    $budget = New-WorkerReadBudget { 60 }
    $servers = @(Get-WorkerReportServerConfigs $budget | Where-Object { $_.Instance -ceq $Params.instance })
    if ($servers.Count -ne 1) { throw 'binding_report_server_missing' }
    $rows = @(Get-WorkerReportServerBindings $budget $servers)
    # In the middle of a change its rows can be gone. The recorded ports still show the registrations.
    $ports = @($rows | ForEach-Object { $_.Port }) + @($Recorded | Where-Object { $_ -clike 'bound|*' } | ForEach-Object { [int](Split-WorkerServiceFact $_)[0].Split('|')[3] })
    $state = @{
        Server = $servers[0]; AppIds = @($script:WorkerReportServerAppId)
        Facts = @($rows | ForEach-Object { 'bound|' + $_.Application + '|' + $_.Address + '|' + $_.Port + '=' + $_.Hash.ToLowerInvariant() })
        Endpoints = @($rows | ForEach-Object { $_.Address + '|' + $_.Port } | Select-Object -Unique | ForEach-Object { $address, $port = $_.Split('|'); @{ Address = $address; Port = [int]$port } })
    }
    Add-WorkerHttpSysState $state @($rows | ForEach-Object { $_.Hash }) $ports -Local:$Local
    return $state
}
function Read-WorkerManagementServiceState([switch] $Local) {
    # The registry value is what IIS Manager shows. HTTP.sys has the certificate that clients see.
    if ($null -eq (Get-WorkerLocalService 'WMSvc')) { throw 'binding_management_service_missing' }
    $port = Get-WorkerManagementServicePort
    $address = [string](Get-WorkerRegistryValue $script:WorkerManagementServiceKey 'IPAddress')
    if (!$address) { $address = '*' }
    $value = Get-WorkerRegistryValue $script:WorkerManagementServiceKey 'SslCertificateHash'
    $selected = if ($value -is [byte[]] -and $value.Length -eq 20) { ConvertTo-WorkerHex $value } else { 'none' }
    $state = @{ AppIds = $script:WorkerManagementServiceAppIds; Facts = @(('registry=' + $selected), ('listen|' + $address + '|' + $port + '=own')) }
    $state.Endpoints = @(if ($address -cne '*') { @{ Address = $address; Port = $port } }
        else { foreach ($entry in @(Get-WorkerHttpSysPortEntries $port)) { if ($entry.Mode -ceq 'ip' -and $entry.Name -cin @('0.0.0.0','::')) { @{ Address = $entry.Name; Port = $port } } } })
    Add-WorkerHttpSysState $state @($selected) @($port) -Local:$Local
    return $state
}
function Test-WorkerReservedFor([string] $Sddl, [string[]] $Owners) {
    # Whether a URL reservation lets these accounts listen, and names nobody else. A rule that denies,
    # grants something else or cannot be understood proves nothing.
    try {
        $list = [Security.AccessControl.RawSecurityDescriptor]::new($Sddl).DiscretionaryAcl
        if ($null -eq $list -or $list.Count -eq 0) { return $false }
        foreach ($ace in $list) {
            if ($ace.AceType -ne [Security.AccessControl.AceType]::AccessAllowed -or $ace.AceFlags -ne [Security.AccessControl.AceFlags]::None -or
                !($ace.AccessMask -band 0x30000000) -or $ace.SecurityIdentifier.Value -cnotin $Owners) { return $false }
        }
        return $true
    } catch { return $false }
}
function Test-WorkerWindowsReservation([string] $Url) {
    # Reservations that Windows has on port 443 without a service behind them. SSTP itself is checked
    # with the other roles.
    if ($Url -ieq 'https://+:443/sra_{ba195980-cd49-458b-9e23-c84ee0adcd75}/') { return $true }
    if ($Url -ine 'https://+:443/C574AC30-5794-4AEE-B1BB-6651C5315029/') { return $false }
    $cache = Get-WorkerLocalService 'PeerDistSvc'
    return ($null -eq $cache -or $cache.Status -eq 'Stopped')
}
function Assert-WorkerHttpSysOwnership($State, $Binding, [scriptblock] $TimeLeft) {
    # The ports belong to this service alone: no other role uses them, every registration has its
    # application ID and one of its addresses, and every URL is reserved for its account.
    try {
        $budget = New-WorkerReadBudget $TimeLeft
        $reserved = @(if ($State.Kind -cne 'wmsvc' -and $null -ne (Get-WorkerLocalService 'WMSvc')) { Get-WorkerManagementServicePort }
            foreach ($row in @(if (Test-WorkerReportServer) { Get-WorkerReportServerBindings $budget })) {
                if ($State.Kind -cne 'reporting_services' -or $row.Instance -cne $Binding.params.instance) { [int]$row.Port }
            })
        $owners = if ($State.Kind -ceq 'wmsvc') { @($script:WorkerManagementServiceSid) }
            else { @((Invoke-WorkerReportServerMethod $State.Server 'ListReservedUrls' @{} $budget).AccountSID) }
        # An account that other software shares does not show whose URL it is.
        $owners = @($owners | Where-Object { $_ -cmatch '\AS-1-5-(?:21|80)-' })
        foreach ($entry in $State.Entries) {
            if ($entry.AppId -cnotin $State.AppIds -or !@($State.Endpoints | Where-Object { Test-WorkerEndpoint $entry $_ }).Count) { throw 'binding_service_shared_port' }
        }
        foreach ($endpoint in $State.Endpoints) {
            if ($endpoint.Port -in $reserved -or (Get-WorkerGatewayPortRefusal $endpoint.Port) -cne '' -or (Test-WorkerWinRMPort $endpoint.Address $endpoint.Port) -or
                (Test-WorkerHttpsEndpointShared $endpoint.Address $endpoint.Port -IncludeStoppedSstp)) { throw 'binding_service_shared_port' }
        }
        $own = @{}
        foreach ($url in $State.Urls) {
            if (Test-WorkerWindowsReservation $url.Url) { continue }
            if (!(Test-WorkerReservedFor $url.Sddl $owners)) { throw 'binding_service_shared_port' }
            if ($url.Url -like 'https://*') { $own[[int]$url.Port] = $true } # one for HTTP does not own the certificate
        }
        foreach ($port in $State.Ports) { if (!$own.ContainsKey([int]$port)) { throw 'binding_service_shared_port' } }
    } catch {
        if ($_.TargetObject -cin @('binding_service_shared_port','binding_service_too_many')) { throw }
        throw 'binding_http_sys_unreadable'
    }
}
function Set-WorkerServiceHttpSysEntry($Entry, [byte[]] $Hash) {
    # HTTP.sys replaces the certificate at once and keeps the settings. The setter compares the owner,
    # the certificate and the settings with this entry again.
    if ($Entry.AppId -ceq [guid]::Empty.ToString()) { [Vernimp.Windows.HttpSys]::SetUnnamedCertificate($Entry.Name, $Entry.Port, $Entry, $Hash) }
    else { [Vernimp.Windows.HttpSys]::SetAppCertificate($Entry.AppId, $Entry.Name, $false, $Entry.Port, $Entry, $Hash) }
}
function Write-WorkerHttpSysEntries($Entries, $Goal) {
    foreach ($entry in $Entries) {
        $wanted = $Goal[(Get-WorkerHttpSysPlace $entry)]
        if ($null -eq $wanted) { throw 'binding_service_changed' }
        if ((ConvertTo-WorkerHex $entry.Hash) -ieq $wanted) { continue }
        $entry.Extended = Read-WorkerHttpSysExtended $entry.Mode $entry.Name $entry.Port
        Set-WorkerServiceHttpSysEntry $entry (ConvertFrom-WorkerThumbprint $wanted)
    }
}
function Write-WorkerReportServerRows($State, [string[]] $Goal) {
    # The report server can only remove and create a binding, and creates the registration in HTTP.sys
    # only if there is none. Rows go from the end and come from the start, so that an interruption
    # leaves a state that Compare-WorkerServiceState recognizes.
    $budget = New-WorkerReadBudget { 60 }
    $arguments = { param($Fact) $place, $hash = Split-WorkerServiceFact $Fact; $null, $application, $address, $port = $place.Split('|')
        @{ Application = $application; CertificateHash = $hash; IPAddress = $address; Port = [int]$port } }
    $now = @($State.Facts | Where-Object { $_ -clike 'bound|*' })
    for ($i = $now.Count - 1; $i -ge 0; $i--) {
        if ($now[$i] -inotin $Goal) { [void](Invoke-WorkerReportServerMethod $State.Server 'RemoveSSLCertificateBindings' (& $arguments $now[$i]) $budget) }
    }
    foreach ($fact in $Goal) {
        if ($fact -clike 'bound|*' -and $fact -inotin $now) { [void](Invoke-WorkerReportServerMethod $State.Server 'CreateSSLCertificateBinding' (& $arguments $fact) $budget) }
    }
}

# AD FS and Web Application Proxy. On a proxy only the certificate for AD FS sign-in: published
# applications have their own. In AD FS the TLS certificate of every farm node, and with it the service
# communications certificate if that is the same one. The token signing and decryption certificates are
# the identity of the federation service. Nothing here reads or changes them.
$script:WorkerFederationRows = 72
function Get-WorkerFederationBindings([string] $Kind) {
    $module, $name = if ($Kind -ceq 'adfs') { 'ADFS','Get-AdfsSslCertificate' } else { 'WebApplicationProxy','Get-WebApplicationProxySslCertificate' }
    & (Get-WorkerSystemCommand $module $name) -ErrorAction Stop | Select-Object -First ($script:WorkerFederationRows + 1)
}
function Test-WorkerAdfsPrimary {
    # In a farm on SQL Server every server is a primary one.
    $role = [string](& (Get-WorkerSystemCommand 'ADFS' 'Get-AdfsSyncProperties') -ErrorAction Stop).Role
    if ($role -cnotin @('PrimaryComputer','SecondaryComputer')) { throw 'operation_failed' }
    return ($role -ceq 'PrimaryComputer')
}
function Get-WorkerAdfsFarmNodes {
    foreach ($node in @((& (Get-WorkerSystemCommand 'ADFS' 'Get-AdfsFarmInformation') -ErrorAction Stop).FarmNodes)) {
        ([string]$(if ($node.PSObject.Properties['FQDN']) { $node.FQDN } else { $node })).ToLowerInvariant()
    }
}
function Get-WorkerAdfsCommunications {
    (& (Get-WorkerSystemCommand 'ADFS' 'Get-AdfsCertificate') -CertificateType 'Service-Communications' -ErrorAction Stop | Select-Object -First 2).Thumbprint
}
$script:WorkerAdfsProbe = {
    # Runs on each node, in Windows PowerShell, and only reads. Key: the certificate is there with its
    # key. Classic: a key that the service communications certificate can use. Read: the service itself or
    # its logon account may read that key.
    param([string] $Thumbprint, [int] $Limit, [string] $Store)
    $ErrorActionPreference = 'Stop'
    $answer = @{ Key = $false; Classic = $false; Read = $false; Rows = @() }
    if ($Limit) { $answer.Rows = @(Get-AdfsSslCertificate | Select-Object -First $Limit | ForEach-Object { [string]$_.HostName + '|' + [int]$_.PortNumber + '=' + [string]$_.CertificateHash }) }
    if ($Thumbprint) {
        $leaf = @(Get-ChildItem -LiteralPath $Store | Where-Object { $_.Thumbprint -eq $Thumbprint -and $_.HasPrivateKey })
        $answer.Key = $leaf.Count -eq 1
        $info = $null
        if ($answer.Key) { try { $info = $leaf[0].PrivateKey.CspKeyContainerInfo } catch { } }
        if ($null -ne $info) {
            $answer.Classic = [string]$info.KeyNumber -eq 'Exchange'
            try {
                $service = [Security.Principal.NTAccount]::new('NT SERVICE\adfssrv').Translate([Security.Principal.SecurityIdentifier]).Value
                $readers = @($service)
                try {
                    $account = [string](Get-CimInstance -ClassName Win32_Service -Filter "Name='adfssrv'").StartName
                    $readers += [Security.Principal.NTAccount]::new($account).Translate([Security.Principal.SecurityIdentifier]).Value
                } catch { }
                $file = [IO.Path]::Combine($env:ProgramData, 'Microsoft\Crypto\RSA\MachineKeys', $info.UniqueKeyContainerName)
                $rules = @((Get-Acl -LiteralPath $file).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -in $readers })
                $read = [Security.AccessControl.FileSystemRights]::ReadData
                $answer.Read = @($rules | Where-Object { $_.AccessControlType -eq 'Allow' -and ($_.FileSystemRights -band $read) }).Count -gt 0 -and
                    @($rules | Where-Object { $_.AccessControlType -eq 'Deny' }).Count -eq 0
            } catch { }
        }
    }
    [pscustomobject]$answer
}
function Invoke-WorkerAdfsLocal([string] $Thumbprint) { & $script:WorkerAdfsProbe $Thumbprint 0 'Cert:\LocalMachine\My' }
function Invoke-WorkerAdfsNodes([string[]] $Nodes, [string] $Thumbprint) {
    # All nodes at once, over the connection that the AD FS command itself uses to change them.
    $option = New-PSSessionOption -OpenTimeout 10000 -OperationTimeout 20000 -CancelTimeout 5000 -MaxConnectionRetryCount 0
    Invoke-Command -ComputerName $Nodes -Authentication Kerberos -SessionOption $option -ArgumentList $Thumbprint, ($script:WorkerFederationRows + 1), 'Cert:\LocalMachine\My' -ErrorAction Stop -ScriptBlock $script:WorkerAdfsProbe
}
function Read-WorkerAdfsNodes([string[]] $Nodes, [string] $Thumbprint) {
    # One answer from every node, or none at all.
    if (@($Nodes).Count -eq 0) { return }
    $answers = @(Invoke-WorkerAdfsNodes $Nodes $Thumbprint)
    if ($answers.Count -ne @($Nodes).Count) { throw 'operation_failed' }
    foreach ($node in $Nodes) {
        $own = @($answers | Where-Object { [string]$_.PSComputerName -ieq $node })
        if ($own.Count -ne 1) { throw 'operation_failed' }
        @{ Node = $node; Key = $own[0].Key -eq $true; Classic = $own[0].Classic -eq $true; Read = $own[0].Read -eq $true; Rows = @($own[0].Rows) }
    }
}
function Read-WorkerFederationState([string] $Kind, $Params, [string[]] $Recorded) {
    try {
        if ($null -eq (Get-WorkerLocalService $(if ($Kind -ceq 'adfs') { 'adfssrv' } else { 'appproxysvc' }))) { throw 'operation_failed' }
        $rows = @(Get-WorkerFederationBindings $Kind | ForEach-Object { [string]$_.HostName + '|' + [int]$_.PortNumber + '=' + [string]$_.CertificateHash })
    } catch { throw 'binding_federation_unavailable' }
    if ($rows.Count -gt $script:WorkerFederationRows) { throw 'binding_service_too_many' }
    $state = @{ Facts = @() }
    $hashes = @($rows | ForEach-Object { (Split-WorkerServiceFact $_)[1].ToLowerInvariant() } | Select-Object -Unique)
    if ($rows.Count -eq 0) { $state.Problem = 'binding_service_unbound' }
    elseif ($hashes.Count -ne 1 -or !$hashes[0]) { $state.Problem = 'binding_service_copies_differ' }
    else { $state.Hash = ConvertFrom-WorkerThumbprint $hashes[0] }
    $prefix = 'tls|'
    if ($Kind -ceq 'adfs') { $prefix += Add-WorkerAdfsState $state $Params.nodes.Split(',') $rows $hashes $Recorded }
    $state.Facts = @(@($state.Facts) + @($rows | ForEach-Object { $prefix + $_ }) | ForEach-Object { $_.ToLowerInvariant() })
    $state.Places = @($rows | ForEach-Object { (Split-WorkerServiceFact $_)[0].ToLowerInvariant() } | Select-Object -Unique)
    return $state
}
function Add-WorkerAdfsState($State, [string[]] $Nodes, [string[]] $Rows, [string[]] $Hashes, [string[]] $Recorded) {
    # The primary server changes the whole farm, so the state is the one of every node, and the farm has
    # to be the one that the administrator approved. A plain read looks at every node too: this server
    # alone can have the new certificate already. Returns what the places of this server start with.
    try {
        $primary = Test-WorkerAdfsPrimary
        $name = Get-WorkerLocalFqdn
        $farm = [string[]]@(Get-WorkerAdfsFarmNodes | Select-Object -Unique)
        foreach ($node in $farm) { Assert-WorkerDNS $node }
        if (!$name -or $name -cnotin $farm) { throw 'operation_failed' }
    } catch { throw 'binding_adfs_farm_unreadable' }
    if (!$primary) { throw 'binding_adfs_not_primary' }
    [Array]::Sort($farm, [StringComparer]::Ordinal)
    if (($farm -join ',') -cne ($Nodes -join ',')) { throw $(if ($farm.Count -le 32) { 'binding_adfs_farm_differs:' + ($farm -join '+') } else { 'binding_service_too_many' }) }
    $State.Nodes = @($farm | Where-Object { $_ -cne $name })
    try {
        $answers = @(Read-WorkerAdfsNodes $State.Nodes '')
        $communications = @(Get-WorkerAdfsCommunications)
        if ($communications.Count -ne 1 -or $communications[0] -cnotmatch '\A[0-9A-Fa-f]{40}\z') { throw 'operation_failed' }
    } catch { throw 'binding_adfs_farm_unreadable' }
    # Without a TLS binding there is none, and nothing equals it.
    $hash = if ($Hashes.Count) { $Hashes[0] } else { '' }
    # A service communications certificate of its own stays. In the middle of a change the record says
    # which of the two it was.
    $own = if (@($Recorded).Count) { @($Recorded | Where-Object { $_ -clike 'comm-own=*' }).Count -gt 0 } else { $communications[0] -ine $hash }
    $State.Communications = if ($own) { '' } else { $communications[0].ToLowerInvariant() }
    $State.Facts = @(('comm' + $(if ($own) { '-own' }) + '=' + $communications[0])) + @($farm | ForEach-Object { 'node|' + $_ + '=member' })
    $differ = @()
    foreach ($answer in $answers) {
        if ($answer.Rows.Count -gt $script:WorkerFederationRows) { throw 'binding_service_too_many' }
        $State.Facts += @($answer.Rows | ForEach-Object { 'tls|' + $answer.Node + '|' + $_ })
        if ($answer.Rows.Count -eq 0 -or @($answer.Rows | Where-Object { (Split-WorkerServiceFact $_)[1] -ine $hash }).Count) { $differ += $answer.Node }
    }
    if (!$State['Problem'] -and $differ.Count) { $State.Problem = 'binding_adfs_node_differs:' + ($differ -join '+') }
    if ($Rows.Count) {
        $all = @(@($Rows) + @($answers | ForEach-Object { $_.Rows }) | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)
        $State.Command, $places = Select-WorkerAdfsCommand @($all | ForEach-Object { (Split-WorkerServiceFact $_)[0] } | Select-Object -Unique)
        # Before every other problem: the command of the present mode never updates a place of the other one.
        if (!$State.Command) { $State.Problem = 'binding_adfs_mode_unclear:' + ((Get-WorkerAdfsPlaceFacts $places $all) -join '+') }
    }
    return ($name + '|')
}
function Select-WorkerAdfsCommand([string[]] $Places) {
    # The command that keeps the way users sign in with a certificate: on certauth.<service>:443, or on
    # another port of <service>. The wrong one does not fail. It switches the whole farm to the other
    # way, restarts AD FS and leaves the old place behind. So without exactly one of the two there is no
    # command, only the places to look at. The port is 49443 unless somebody chose another one.
    $alternate = @($Places | Where-Object { $_ -cmatch '\Acertauth\.(.+)\|443\z' -and ($Matches[1] + '|443') -cin $Places })
    $standard = @($Places | Where-Object { $_ -cnotlike '*|443' -and ($_.Split('|')[0] + '|443') -cin $Places })
    if ($alternate.Count -and !$standard.Count) { return 'Set-AdfsAlternateTlsClientBinding' }
    if ($standard.Count -and !$alternate.Count) { return 'Set-AdfsSslCertificate' }
    $found = if ($alternate.Count) { $alternate + $standard } else { $Places }
    return @('', @($found | Select-Object -First 8 | ForEach-Object { $_.Replace('|', ':') }))
}
function Get-WorkerAdfsClientPort { [int](& (Get-WorkerSystemCommand 'ADFS' 'Get-AdfsProperties') -ErrorAction Stop).TlsClientPort }
function Get-WorkerAdfsPlaceFacts([string[]] $Places, [string[]] $Rows) {
    # For the person who has to find the place that is left over. It only helps to decide: what cannot be
    # read is left out, and nothing here chooses a command.
    $days = @{}
    try {
        $certs = Get-WorkerCertificates
        try { foreach ($cert in $certs) { $days[$cert.Thumbprint.ToLowerInvariant()] = $cert.NotAfter.ToUniversalTime().ToString('yyyyMMdd', [Globalization.CultureInfo]::InvariantCulture) } }
        finally { foreach ($cert in $certs) { $cert.Dispose() } }
    } catch { $days = @{} }
    foreach ($place in $Places) {
        $hashes = @($Rows | ForEach-Object { , (Split-WorkerServiceFact $_) } | Where-Object { $_[0].Replace('|', ':') -ceq $place } | ForEach-Object { $_[1] } | Select-Object -Unique)
        # Not the same certificate on every server: then there is not one to name.
        if ($hashes.Count -ne 1 -or $hashes[0] -cnotmatch '\A[0-9a-f]{40}\z') { $place; continue }
        $place + '=' + $hashes[0] + $(if ($days.ContainsKey($hashes[0])) { '=' + $days[$hashes[0]] })
    }
    try {
        $port = Get-WorkerAdfsClientPort
        if ($port -ge 1 -and $port -le 65535) { 'clientport=' + $port }
    } catch { }
}
function Assert-WorkerAdfsReady([string[]] $Nodes, [string] $Thumbprint) {
    # The command changes every node, so each one needs the certificate with its key first.
    try { $answers = @(Read-WorkerAdfsNodes $Nodes $Thumbprint) } catch { throw 'binding_adfs_farm_unreadable' }
    $missing = @($answers | Where-Object { !$_.Key } | ForEach-Object { $_.Node })
    if ($missing.Count) { throw ('binding_adfs_node_not_ready:' + ($missing -join '+')) }
    return $answers
}
function Confirm-WorkerFarmReady($Binding, [string] $Thumbprint) {
    # The server asks this before it orders the change, and waits while another node has no certificate yet.
    $name = Get-WorkerLocalFqdn
    $null = Assert-WorkerAdfsReady @($Binding.params.nodes.Split(',') | Where-Object { $_ -cne $name }) $Thumbprint
}
function Assert-WorkerAdfsCommunications($State, [string] $Thumbprint, [switch] $Read) {
    # The service communications certificate needs a classic key on every node, and with -Read one that
    # the AD FS service can read. The TLS commands give it that right on each node.
    $answers = @(Assert-WorkerAdfsReady $State.Nodes $Thumbprint)
    try { $local = Invoke-WorkerAdfsLocal $Thumbprint; $name = Get-WorkerLocalFqdn } catch { throw 'binding_adfs_farm_unreadable' }
    $answers += @{ Node = $name; Classic = $local.Classic -eq $true; Read = $local.Read -eq $true }
    if (@($answers | Where-Object { !$_.Classic }).Count) { throw 'binding_service_key_type' }
    $closed = @($answers | Where-Object { !$_.Read } | ForEach-Object { $_.Node })
    if ($Read -and $closed.Count) { throw ('binding_adfs_key_access:' + ($closed -join '+')) }
}
function Test-WorkerNameCovered([string[]] $Names, [string] $HostName) {
    $dot = $HostName.IndexOf('.')
    foreach ($name in $Names) {
        if ($name -ieq $HostName -or ($dot -gt 0 -and $name.StartsWith('*.') -and $name.Substring(1) -ieq $HostName.Substring($dot))) { return $true }
    }
    return $false
}
function Assert-WorkerFederationNames($State, $Certificate, $Certificates) {
    $names = @(Get-WorkerSanDnsNames $Certificate)
    $before = @(try { Get-WorkerSanDnsNames (Find-WorkerThumbprint $Certificates $State.Hash) } catch { })
    foreach ($place in $State.Places) {
        $name = $place.Split('|')[0]
        if ($name -ceq 'localhost' -or (Test-WorkerNameCovered $names $name)) { continue }
        # Device registration has a binding even where the certificate never had its name.
        if (!$name.StartsWith('enterpriseregistration.') -or (Test-WorkerNameCovered $before $name)) { throw 'binding_certificate_names' }
    }
}
# Network Policy Server. A place is one network policy, and its certificate is 20 bytes in the middle of the
# EAP configuration of its profile. Windows has no command for them: netsh nps set np replaces the whole
# profile without a message. So the agent exports the configuration, changes these bytes in the text and
# imports it. The export has every shared secret in clear text. It is a file only while a command or the agent
# reads it, in a folder that only SYSTEM can read. Its text is kept in a table and never handed over as a
# string, which a log could show. The service takes the new certificate by itself within seconds. It is never
# restarted: the Remote Desktop Gateway depends on it and would stop too.
$script:WorkerNpsFile = 'configuration.xml'
function Get-WorkerNpsParent { return [IO.Path]::Combine([Environment]::SystemDirectory, 'config\systemprofile') }
function Remove-WorkerNpsFiles {
    # Every folder that an agent made for an export, also one that a cut-off agent left. Only the file that
    # the agent itself names is deleted, and the folder only if it is empty then. Whatever else is there
    # stays, and so does a link: binding_nps_files says so. A virus scanner can hold a file for a moment.
    $left = $false; $parent = Get-WorkerNpsParent
    if (![IO.Directory]::Exists($parent)) { return }
    foreach ($folder in [IO.Directory]::GetDirectories($parent, 'VERNIMP-Worker-NPS-*')) {
        if ([IO.Path]::GetFileName($folder) -cnotmatch '\AVERNIMP-Worker-NPS-[0-9a-f]{32}\z') { continue }
        for ($i = 0; [IO.Directory]::Exists($folder); $i++) {
            try {
                if ([IO.File]::GetAttributes($folder) -band [IO.FileAttributes]::ReparsePoint) { $left = $true; break }
                [IO.File]::Delete([IO.Path]::Combine($folder, $script:WorkerNpsFile))
                if ([IO.Directory]::GetFileSystemEntries($folder).Length) { $left = $true; break }
                [IO.Directory]::Delete($folder)
                continue
            } catch { }
            if ($i -ge 5) { $left = $true; break }
            & (New-WorkerClock).Wait 1
        }
    }
    if ($left) { throw 'binding_nps_files' }
}
function Clear-WorkerNpsFiles([string] $Directory, $Clock) {
    # At every start, before the agent reads its identity or its journal: nothing that is wrong with those
    # keeps the shared secrets on the disk.
    try { Remove-WorkerNpsFiles } catch { try { Write-WorkerLog @{ Directory = $Directory; Clock = $Clock } 'binding_nps_files' } catch { } }
}
function New-WorkerNpsFolder {
    # Windows creates the folder with these rights at once, under a name that nobody can know before. An
    # administrator can remove it, not read the files. Nothing is written before all of that is read back.
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { $own = $identity.User } finally { $identity.Dispose() }
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($own)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($own, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'), 'ListDirectory, ReadAttributes, ReadPermissions, Delete, DeleteSubdirectoriesAndFiles, Synchronize', 'None', 'None', 'Allow'))
    $folder = [IO.DirectoryInfo]::new([IO.Path]::Combine((Get-WorkerNpsParent), 'VERNIMP-Worker-NPS-' + [Guid]::NewGuid().ToString('N')))
    if ($folder.Exists) { throw 'operation_failed' }
    if ($PSVersionTable.PSEdition -eq 'Desktop') { $folder.Create($acl) } else { [void][IO.FileSystemAclExtensions]::Create($folder, $acl) }
    Assert-WorkerNpsFolder $folder.FullName $acl
    return $folder.FullName
}
function Assert-WorkerNpsFolder([string] $Folder, $Wanted) {
    # An empty folder of its own, with this owner and these rights and no others.
    $sid = [Security.Principal.SecurityIdentifier]
    $rules = { param($acl) @($acl.GetAccessRules($true, $true, $sid) | ForEach-Object { '{0} {1} {2} {3} {4} {5}' -f $_.IdentityReference.Value, [int]$_.FileSystemRights, $_.AccessControlType, $_.InheritanceFlags, $_.PropagationFlags, $_.IsInherited } | Sort-Object -CaseSensitive) -join "`n" }
    $now = Get-Acl -LiteralPath $Folder -ErrorAction Stop
    if (([IO.File]::GetAttributes($Folder) -band [IO.FileAttributes]::ReparsePoint) -or [IO.Directory]::GetFileSystemEntries($Folder).Length -or
        !$now.AreAccessRulesProtected -or $now.GetOwner($sid).Value -cne $Wanted.GetOwner($sid).Value -or (& $rules $now) -cne (& $rules $Wanted)) { throw 'operation_failed' }
}
function Invoke-WorkerNpsCommand([ValidateSet('Export-NpsConfiguration','Import-NpsConfiguration')] [string] $Name, [string] $Path) {
    $null = & (Get-WorkerSystemCommand 'NPS' $Name) -Path $Path -ErrorAction Stop -WarningAction SilentlyContinue
}
function Use-WorkerNpsFile([scriptblock] $Work) {
    # The only place where the configuration is a file. It is gone afterwards, however the work ended.
    Remove-WorkerNpsFiles
    try {
        try { $folder = New-WorkerNpsFolder } catch { throw 'binding_nps_files' }
        try { & $Work ([IO.Path]::Combine($folder, $script:WorkerNpsFile)) } catch { throw 'binding_nps_unreadable' }
    } finally { Remove-WorkerNpsFiles }
}
function Export-WorkerNpsConfiguration {
    $read = @{}
    Use-WorkerNpsFile {
        param([string] $Path)
        Invoke-WorkerNpsCommand 'Export-NpsConfiguration' $Path
        if ([IO.FileInfo]::new($Path).Length -gt 67108864) { throw 'operation_failed' }
        $read.Config = ConvertTo-WorkerNpsConfig ([IO.File]::ReadAllBytes($Path))
    }
    return $read.Config
}
function Import-WorkerNpsConfiguration($Config) {
    Use-WorkerNpsFile {
        param([string] $Path)
        $bytes = ConvertFrom-WorkerNpsConfig $Config
        $stream = [IO.FileStream]::new($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
        Invoke-WorkerNpsCommand 'Import-NpsConfiguration' $Path
    }
}
function Get-WorkerNpsDigest($Config) { return (Get-WorkerSha256 (ConvertFrom-WorkerNpsConfig $Config)) }
function Read-WorkerNpsState($Params, [switch] $Local) {
    # -Local: from the file of the service, as the inventory reads it, so that a look writes no secrets.
    if ($null -eq (Get-WorkerLocalService 'IAS')) { throw 'binding_nps_missing' }
    $config = if ($Local) { @{} } else { Export-WorkerNpsConfiguration }
    try { $policies = @(if ($Local) { Get-WorkerNpsPolicies } else { Find-WorkerNpsPolicies $config }) } catch { throw 'binding_nps_unreadable' }
    # Character by character. -ceq takes some different names for the same one.
    $found = @($policies | Where-Object { $_.network -and [string]::Equals($_.name, $Params.policy, [StringComparison]::Ordinal) })
    if (!$found.Count) { throw 'binding_nps_policy_missing' }
    if ($found.Count -gt 1 -or !$found[0].hash) { throw 'binding_nps_unsupported' }
    return @{
        Hash = ConvertFrom-WorkerThumbprint $found[0].hash; Topology = 'single'; Config = $config; Policy = $found[0]
        Facts = @(('certificate=' + $found[0].hash.ToLowerInvariant()), ('configuration=' + $(if ($Local) { 'unread' } else { Get-WorkerNpsDigest $config })))
    }
}
function Assert-WorkerNpsCertificate($Certificate) {
    # What Microsoft asks of a server certificate for PEAP beyond the checks of every service.
    if ($null -eq $Certificate.Extensions['2.5.29.37']) { throw 'binding_certificate_usage' }
    if (!$Certificate.Subject) { throw 'binding_nps_subject' }
}
function Test-WorkerNpsRuns { $run = Get-WorkerServiceRun 'IAS'; return ($null -ne $run -and $run.State -ceq 'Running') }
function Assert-WorkerNpsChange($State, $Change) {
    $run = Get-WorkerServiceRun 'IAS'
    if ($null -eq $run -or $run.State -cne 'Running') { throw 'binding_nps_not_running' }
    $State.Goal = Get-WorkerNpsGoal $State (ConvertTo-WorkerHex $Change.Certificate.GetCertHash())
    if ($Change.Rollback) { return }
    Assert-WorkerNpsCertificate $Change.Certificate
    # Windows runs it as LocalSystem, which reads every machine key. The agent gives no rights to another account.
    if ($run.Account -inotin @('LocalSystem','NT AUTHORITY\SYSTEM')) { throw 'binding_service_key' }
}
function Get-WorkerNpsWanted($State, [string] $Hash) {
    # The configuration that was read, with only the 40 characters of the hash changed, in the case they have.
    $at = $State.Policy.at; $old = $State.Config.Text.Substring($at, 40)
    $hash = if ($old -ceq $old.ToLowerInvariant()) { $Hash.ToLowerInvariant() } else { $Hash.ToUpperInvariant() }
    return @{ Text = $State.Config.Text.Remove($at, 40).Insert($at, $hash); Encoding = $State.Config.Encoding }
}
function Get-WorkerNpsGoal($State, [string] $Hash) {
    # The digest is the one of the exact export that has to result.
    return @(('certificate=' + $Hash.ToLowerInvariant()), ('configuration=' + (Get-WorkerNpsDigest (Get-WorkerNpsWanted $State $Hash))))
}
function Write-WorkerNpsState($State, [string[]] $Goal, [scriptblock] $TimeLeft) {
    # $State was read directly before, so whatever somebody changed until then is in it. A change of
    # somebody else between that export and this import is lost: Windows has no way to exclude it.
    $table = Get-WorkerFactTable $Goal
    $wanted = Get-WorkerNpsWanted $State $table.certificate
    if ((Get-WorkerNpsDigest $wanted) -cne $table.configuration) { throw 'binding_nps_changed' }
    Assert-WorkerServiceTime $TimeLeft (Get-WorkerServiceWriteTime $State)
    try { Import-WorkerNpsConfiguration $wanted } catch { throw $(if ($_.TargetObject -ceq 'binding_nps_files') { 'binding_nps_files' } else { 'binding_nps_not_applied' }) }
}
function Read-WorkerNpsPolicy($Binding, $Clock) {
    # What the policy has now. Hash is '' if there is no such policy that the agent can change any more.
    # Fault: it could not be read, also not when it was tried again.
    for ($i = 0; ; $i++) {
        try {
            $state = Read-WorkerServiceState $Binding
            $table = Get-WorkerFactTable $state.Facts
            return @{ State = $state; Hash = $table.certificate; Digest = $table.configuration; Fault = '' }
        } catch { $fault = [string]$_.TargetObject }
        if ($fault -cin @('binding_nps_missing','binding_nps_policy_missing','binding_nps_unsupported')) { return @{ Hash = ''; Digest = ''; Fault = '' } }
        if ($i -ge 2) { return @{ Hash = ''; Digest = ''; Fault = $(if ($fault -ceq 'binding_nps_files') { $fault } else { 'binding_nps_unreadable' }) } }
        & $Clock.Wait 2
    }
}
function Test-WorkerNpsClosing($Binding, $Clock) {
    # The one closing check, before everything that ends with ok: after a change, after an interruption, and
    # for a policy that has the certificate already. The service uses a new certificate within about 15
    # seconds, and after a start of Windows it can still be starting. So all waiting comes first. Then the
    # configuration is read, and last whether the service runs, at once.
    & $Clock.Wait 20
    $run = try { Get-WorkerServiceRun 'IAS' } catch { $null }
    $null = Wait-WorkerServiceState 'IAS' 'Running' $(if ($null -ne $run -and $run.State -ceq 'Start Pending') { 60 } else { 5 }) $Clock
    $now = Read-WorkerNpsPolicy $Binding $Clock
    $now.Runs = Wait-WorkerServiceState 'IAS' 'Running' 0 $Clock
    return $now
}
function Confirm-WorkerNpsSelection($Binding, $Certificate, $Clock) {
    # The policy has this certificate and nothing is written, so only the policy counts.
    $now = Test-WorkerNpsClosing $Binding $Clock
    if ($now.Fault) { throw $now.Fault }
    if ($now.Hash -ine (ConvertTo-WorkerHex $Certificate.GetCertHash())) { throw 'binding_nps_replaced' }
    if (!$now.Runs) { throw 'binding_nps_stopped' }
}
function Complete-WorkerNpsChange($Journal, $Intent, $Clock, [bool] $Wrote) {
    # Complete-WorkerServiceChange for a network policy, with the same answers. It only reads: one change is
    # one import, and the way back is a change of its own. The agent never starts or stops the service. What
    # the journal has from before the import says how it ended:
    #   the exact result   over, also when the service does not run. That is said, and nothing is undone
    #   the exact source   nothing happened
    #   anything else      held, because more than our certificate can differ. Only when everything else is
    #                      the exact result and somebody chose another certificate, it is over as well
    # After an interruption ($Wrote is false) the first look decides whether the closing check is worth it.
    $binding = $Intent.binding; $from = Get-WorkerFactTable $Intent.from; $to = Get-WorkerFactTable $Intent.to
    $now = if ($Wrote) { $null } else { Read-WorkerNpsPolicy $binding $Clock }
    $closing = $Wrote -or $now.Digest -ceq $to.configuration
    if ($closing) { $now = Test-WorkerNpsClosing $binding $Clock }
    $reason = $(
        if ($now.Fault) { $now.Fault }
        elseif ($now.Digest -ceq $to.configuration) { if (!$now.Runs) { 'binding_nps_stopped' } }
        elseif ($now.Digest -ceq $from.configuration) { 'binding_nps_not_applied' }
        elseif ($closing -and $now.Hash -and (Get-WorkerNpsDigest (Get-WorkerNpsWanted $now.State $to.certificate)) -ceq $to.configuration) { 'binding_nps_replaced' }
        else { 'binding_nps_differs' })
    if ($reason -and $reason -cnotin @('binding_nps_stopped','binding_nps_not_applied','binding_nps_replaced')) {
        Set-WorkerServiceHold $Journal $Intent $Clock $reason @()
        return Get-WorkerServiceHoldReason $Intent
    }
    Add-WorkerServiceEvent $Journal @{ phase = 'service_closed'; id = $Intent.id; binding = $binding; outcome = $(if ($now.Digest -ceq $to.configuration) { 'applied' } else { 'unapplied' }) }
    return [string]$reason
}

# Exchange Server 2019 and Subscription Edition: the certificate of the mail services of this server.
#
# An administrator selects a certificate only at some connectors, by its issuer and subject (TlsCertificateName). For
# everything else Exchange looks through the certificate store of the computer. So one service cannot be changed alone,
# and the place of a delivery is the whole server: every service that uses the old certificate gets the new one, and every
# other one keeps what it has. Get-WorkerExchangeChoice says what Exchange takes, Get-WorkerExchangePlan whether that is
# possible, and nothing is written before the plan allows it. The steps are in Move-WorkerExchange.
#
# The agent changes three things: the new certificate comes in sight, NETWORK SERVICE may read its key, and the old one goes
# out of sight. It never writes to a connector, to IMAP or to POP. So a connector that names the old certificate can only
# get one with the same issuer and subject.
#
# The access to the key stays, also after a delivery that was taken back: that certificate is out of sight then, and its key
# goes when VERNIMP removes it. So nobody has to know who gave it.
#
# The record of a change is the only one of what each service had. Test-WorkerExchangeHolds says whether one of its two
# states is in place, for the way forward and back, after an interruption, and for one that is in use already. Only its
# "yes" ends a change. While something cannot be read the agent writes nothing, and the change stays open.
#
# A certificate is put out of sight with the mark "archived" of Windows. Exchange does not find it then. HTTP.sys and
# everything that has its thumbprint goes on using it, and it can come back.
#
# The commands come from the snap-in of Exchange on this server. Microsoft does not support that way in, but the
# remote shell refuses SYSTEM on the server itself. The snap-in runs in a process of its own, because it loads files
# of Exchange that would otherwise stay in use in the agent during an Exchange update. It lives for one operation.
$script:WorkerExchangeWait = 30  # seconds for the snap-in and an answer
$script:WorkerExchangeSize = 4MB # characters of an answer
$script:WorkerExchangeShell = $null
$script:WorkerExchangeMost = 60  # ports of connectors and send connectors, as many as the server can show before a delivery (maxPlannedServices).
function Start-WorkerExchangeHost([int] $Parent, [string] $Load = 'Add-PSSnapin', [string] $From = 'Microsoft.Exchange.Management.PowerShell.SnapIn') {
    # The other process. It only reads: it answers each line with what Exchange has set now, and ends with its input. The
    # answer is Base64, because the names of connectors and in certificates can hold any character.
    $ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
    # A command of Exchange can hang. This process ends with the agent all the same.
    $null = [PowerShell]::Create().AddScript('param($Agent) $Agent.WaitForExit(); [Diagnostics.Process]::GetCurrentProcess().Kill()').AddArgument([Diagnostics.Process]::GetProcessById($Parent)).BeginInvoke()
    $server = [Environment]::MachineName
    $run = { param([string] $Name, [hashtable] $Parameters) try { & $Name @Parameters -ErrorAction Stop -WarningAction SilentlyContinue } catch { throw ('shell:' + $Name) } }
    $answer = { param([string] $State, $Value) [Console]::Out.WriteLine('VERNIMP ' + $State + ' ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject @{ value = $Value } -Compress -Depth 6)))); [Console]::Out.Flush() }
    $connector = {
        param($Row)
        @{ id = ([Guid][string]$Row.Guid).ToString(); label = [string]$Row.Name; name = [string]$Row.TlsCertificateName; host = [string]$Row.Fqdn
            tls = [string]$Row.AuthMechanism -match '\bTls\b'; front = [string]$Row.TransportRole -match 'Frontend'; bindings = @($Row.Bindings | ForEach-Object { [string]$_ })
            # A range that is written with a mask names its two ends as well.
            ranges = @($Row.RemoteIPRanges | ForEach-Object { if ([string]$_ -match '\A[^-/(]+(?:-[^-/(]+)?\z') { [string]$_ } else { [string]$_.LowerBound + '-' + [string]$_.UpperBound } }) }
    }
    $mail = { param($Rows) @{ host = [string]$Rows[0].X509CertificateName; bindings = @($Rows[0].SSLBindings | ForEach-Object { [string]$_ }) } }
    try { & $run $Load @{ Name = $From } | Out-Null } catch { & $answer 'error' 'shell:Add-PSSnapin'; [Environment]::Exit(0) }
    & $answer 'ok' ''
    while ($null -ne [Console]::In.ReadLine()) {
        try {
            & $answer 'ok' @{ internal = [string]@(& $run 'Get-TransportService' @{ Identity = $server })[0].InternalTransportCertificateThumbprint
                imap = & $mail @(& $run 'Get-ImapSettings' @{ Server = $server })
                pop = & $mail @(& $run 'Get-PopSettings' @{ Server = $server })
                receive = @(& $run 'Get-ReceiveConnector' @{ Server = $server } | Where-Object { $_.Enabled } | ForEach-Object { & $connector $_ })
                send = @(& $run 'Get-SendConnector' @{} | Where-Object { [string]$_.TlsCertificateName -and @($_.SourceTransportServers | ForEach-Object { [string]$_.Name }) -contains $server } |
                    ForEach-Object { @{ id = ([Guid][string]$_.Guid).ToString(); label = [string]$_.Name; name = [string]$_.TlsCertificateName; host = [string]$_.Fqdn } }) }
        } catch { & $answer 'error' $(if ($_.TargetObject -is [string]) { $_.TargetObject } else { 'shell:read' }) }
    }
    # The watch above would keep the process open.
    [Environment]::Exit(0)
}
function Test-WorkerExchange {
    # A mailbox server of 2019 or Subscription Edition (15.2). An Edge server has no such service.
    $key = 'SOFTWARE\Microsoft\ExchangeServer\v15\Setup'
    return ($null -ne (Get-WorkerLocalService 'MSExchangeFrontEndTransport') -and (Get-WorkerRegistryValue $key 'MsiProductMajor') -eq 15 -and (Get-WorkerRegistryValue $key 'MsiProductMinor') -eq 2)
}
function Open-WorkerExchange {
    $start = [Diagnostics.ProcessStartInfo]::new([IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell\v1.0\powershell.exe'),
        ('-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command ". ''' + [IO.Path]::Combine($PSScriptRoot, 'ServiceTargets.ps1').Replace("'", "''") + '''; Start-WorkerExchangeHost ' + $PID + '"'))
    $start.UseShellExecute = $false; $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true; $start.RedirectStandardOutput = $true
    return [Diagnostics.Process]::Start($start)
}
function Close-WorkerExchange([int] $Wait = 2000) {
    # After an answer it ends by itself with its input. One that did not answer gets no more time.
    $shell = $script:WorkerExchangeShell; $script:WorkerExchangeShell = $null
    if ($null -eq $shell) { return }
    try { $shell.StandardInput.Close() } catch { }
    try { if (!$shell.WaitForExit($Wait)) { $shell.Kill(); [void]$shell.WaitForExit(5000) } } catch { }
    $shell.Dispose()
}
function Read-WorkerExchangeAnswer($Shell) {
    # One line, after others that do not count. All of it together has one limit of time and one of size.
    $watch = [Diagnostics.Stopwatch]::StartNew(); $text = [Text.StringBuilder]::new(); $part = [char[]]::new(65536)
    do {
        $read = $Shell.StandardOutput.ReadAsync($part, 0, $part.Length); $left = 1000 * $script:WorkerExchangeWait - $watch.ElapsedMilliseconds
        if ($left -le 0 -or !$read.Wait([int]$left) -or !$read.Result -or $text.Length + $read.Result -gt $script:WorkerExchangeSize) { throw 'binding_exchange_shell' }
        [void]$text.Append($part, 0, $read.Result)
    } until ([Array]::IndexOf($part, [char]10, 0, $read.Result) -ge 0 -and $text.ToString() -cmatch '(?m)^VERNIMP (ok|error) ([A-Za-z0-9+/=]+)\r?$')
    $state = $Matches[1]
    $value = (ConvertFrom-Json -InputObject ($script:WorkerUtf8.GetString([Convert]::FromBase64String($Matches[2])))).value
    if ($state -ceq 'ok') { return $value }
    throw $(if ($value -cmatch '\Ashell:([A-Za-z-]{1,64})\z') { 'binding_exchange_shell:' + $Matches[1] } else { 'binding_exchange_shell' })
}
function Read-WorkerExchange {
    # What Exchange has set now.
    $answered = $false
    try {
        if ($null -eq $script:WorkerExchangeShell) {
            if (!(Test-WorkerExchange)) { throw 'binding_exchange_missing' }
            $script:WorkerExchangeShell = Open-WorkerExchange
            $null = Read-WorkerExchangeAnswer $script:WorkerExchangeShell
        }
        $script:WorkerExchangeShell.StandardInput.WriteLine('read')
        $script:WorkerExchangeShell.StandardInput.Flush()
        $value = Read-WorkerExchangeAnswer $script:WorkerExchangeShell
        $answered = $true
        return $value
    } catch {
        $code = [string]$_.TargetObject
        $answered = $code -clike 'binding_exchange_shell:*' -and $code -cne 'binding_exchange_shell:Add-PSSnapin'
        throw $(if ($code -clike 'binding_*') { $code } else { 'binding_exchange_shell' })
    } finally { if (!$answered) { Close-WorkerExchange 0 } }
}
function Get-WorkerExchangeListener([string] $Binding) {
    # Where the agent reaches this binding of Exchange. All addresses: the one of this computer itself.
    if ($Binding -cnotmatch '\A\[?([0-9A-Fa-f:.%]+?)\]?:([0-9]{1,5})\z') { throw 'operation_failed' }
    $address = [Net.IPAddress]::Parse($Matches[1]); $all = $address.Equals([Net.IPAddress]::Any) -or $address.Equals([Net.IPAddress]::IPv6Any)
    if ($all) { $address = if ($address.AddressFamily -eq 'InterNetwork') { [Net.IPAddress]::Loopback } else { [Net.IPAddress]::IPv6Loopback } }
    return @{ Address = $address; Port = [int]$Matches[2]; All = $all }
}
function Test-WorkerRange([string] $Range, [Net.IPAddress] $Address) {
    # One that cannot be read may hold the address.
    try { $low, $high = $Range.Split('-') | ForEach-Object { [Net.IPAddress]::Parse($_) } } catch { return $true }
    if (!$high) { $high = $low }
    if ($low.AddressFamily -ne $Address.AddressFamily) { return $false }
    $low, $own, $high = foreach ($ip in $low, $Address, $high) { $bytes = $ip.GetAddressBytes(); [Array]::Reverse($bytes); [bigint]::new([byte[]]($bytes + [byte]0)) }
    return ($own -ge $low -and $own -le $high)
}
function Get-WorkerExchangeConnectors($Rows, [scriptblock] $Check) {
    # One row for each receive connector and each of its ports, with every address of that port.
    foreach ($row in $Rows) {
        $at = [ordered]@{}
        foreach ($binding in $row.bindings) {
            & $Check
            $one = Get-WorkerExchangeListener $binding; $number = [string]$one.Port
            if (!$at.Contains($number)) { $at[$number] = [Collections.Generic.List[object]]::new() }
            $at[$number].Add($one)
        }
        foreach ($number in @($at.Keys)) { [pscustomobject]@{ User = $row; At = $at[$number]; Port = [int]$number } }
    }
}
function Find-WorkerExchangeListener($Connectors, $Row, [scriptblock] $Check) {
    # Where only this connector can answer the agent, or nothing. Which one of several takes a call depends on the
    # address of the caller (Microsoft: Receive connectors in Exchange Server). The agent calls from the address that it
    # connects to. A connector on all addresses is a candidate at each of them.
    foreach ($at in $Row.At) {
        $able = @(foreach ($other in $Connectors) {
            & $Check
            if (!@($other.At | Where-Object { $_.Port -eq $at.Port -and ($_.All -or $_.Address.Equals($at.Address)) }).Count) { continue }
            foreach ($range in $other.User.ranges) { & $Check; if (Test-WorkerRange $range $at.Address) { $other; break } }
        })
        if ($able.Count -eq 1 -and $able[0].User.id -ceq $Row.User.id) { return @{ Address = $at.Address; Port = $at.Port; Smtp = $true } }
    }
}
function Read-WorkerMailPort($At) {
    # The certificate that this port presents now, or nothing if it does not name STARTTLS. No answer throws.
    $raw = [Vernimp.Windows.DirectoryCertificate]::ReadMailLeaf($At.Address, $At.Port, $At['Smtp'] -eq $true)
    if ($null -ne $raw) { return [Security.Cryptography.X509Certificates.X509Certificate2]::new($raw) }
}

function Get-WorkerExchangeName($Certificate) { return '<I>' + $Certificate.Issuer + '<S>' + $Certificate.Subject }
function Get-WorkerExchangeLabel([string] $Text) { return (($Text -creplace '[^A-Za-z0-9 _.,()*-]', '_') -creplace '\A(.{200}).+\z', '$1') }
function Get-WorkerExchangeTrust($Certificate) {
    # '' if this computer trusts the certificate, else the name of the authority that is missing. The dates do not count.
    $chain = [Security.Cryptography.X509Certificates.X509Chain]::new($true)
    try {
        $chain.ChainPolicy.RevocationMode = 'NoCheck'
        $chain.ChainPolicy.VerificationFlags = 'IgnoreNotTimeValid'
        $chain.ChainPolicy.UrlRetrievalTimeout = [TimeSpan]::FromSeconds(5)
        if ($chain.Build($Certificate)) { return '' }
        $last = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate
        # An incomplete chain ends below the missing one, a complete one with a root that is not trusted.
        return ($last.GetNameInfo('SimpleName', $last.Issuer -cne $last.Subject) + ' ').Trim() + $(if (!$last.Issuer) { 'unknown' })
    } finally { $chain.Dispose() }
}
function Test-WorkerNetworkServiceRead($Certificate) {
    # NETWORK SERVICE runs the transport service. It also has the rights of these groups. $null: the file cannot be read.
    try { $rules = @((Get-Acl -LiteralPath (Get-WorkerKeyFile $Certificate) -ErrorAction Stop).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) } catch { return $null }
    $rules = @($rules | Where-Object { $_.IdentityReference.Value -cin @('S-1-5-20','S-1-1-0','S-1-5-6','S-1-5-11','S-1-5-32-545') -and ($_.FileSystemRights -band 1) })
    return ($rules.Count -gt 0 -and !@($rules | Where-Object { $_.AccessControlType -eq 'Deny' }).Count)
}
function Get-WorkerExchangeLeaves($Users, [string[]] $Pair, $Clock, [hashtable] $Trust, [scriptblock] $Check = { }) {
    # The certificates that a service of this server could take, and the two of a delivery ($Pair) in any case. One that is
    # out of sight and not of the delivery does not count.
    # key: without one nobody can take it. The two of a delivery count all the same, because it can get its key again.
    try { $certificates = Get-WorkerCertificates } catch { throw 'binding_exchange_unreadable:certificate store' }
    try {
        $all = @(foreach ($cert in $certificates) {
            $fingerprint = Get-WorkerSha256 $cert.RawData; $own = $fingerprint -cin $Pair
            if (!$own -and ($cert.Archived -or !$cert.HasPrivateKey)) { continue }
            @{ id = $cert.Thumbprint.ToUpperInvariant(); fingerprint = $fingerprint; own = $own; key = $cert.HasPrivateKey; seen = !$cert.Archived; name = Get-WorkerExchangeName $cert; cert = $cert
                names = @(@(Get-WorkerSanDnsNames $cert) + $cert.GetNameInfo('SimpleName', $false) | Where-Object { $_ }) }
        })
        $wanted = @(@($Users | ForEach-Object { $_.name }) + @($all | Where-Object { $_.own } | ForEach-Object { $_.name }) | Where-Object { $_ })
        $hosts = @($Users | ForEach-Object { $_.host; if ($_.kind -ceq 'mail') { $_.host -creplace '\A[^.]+', '*' } })
        foreach ($leaf in $all) {
            if (!$leaf.own -and $leaf.name -inotin $wanted -and !@($leaf.names | Where-Object { $_ -iin $hosts }).Count) { continue }
            $cert = $leaf.cert; $leaf.Remove('cert')
            $leaf.since = $cert.NotBefore.ToUniversalTime().Ticks
            $leaf.ended = $null -ne $Clock -and ((& $Clock.Utc) -ge $cert.NotAfter.ToUniversalTime() -or (& $Clock.Utc) -lt $cert.NotBefore.ToUniversalTime())
            $leaf.self = $cert.Issuer -ceq $cert.Subject
            & $Check
            if (!$Trust.ContainsKey($leaf.id)) { $Trust[$leaf.id] = Get-WorkerExchangeTrust $cert }
            $leaf.trusted = $Trust[$leaf.id] -ceq ''
            $leaf.reads = if ($leaf.key) { Test-WorkerNetworkServiceRead $cert } else { $false }
            $leaf
        }
    } finally { foreach ($cert in $certificates) { $cert.Dispose() } }
}
function Get-WorkerExchangeUsers($Seen) {
    # Every service of this server that presents a certificate, by the settings of Exchange alone.
    #   kind     front: a receive connector of clients. hub: one between servers (as 2525 and 465). mail: IMAP and POP. send
    #   host     the name that Exchange looks for if no certificate is named. name: the TlsCertificateName
    #   title    what people call it. label: that with its port, in the characters that a reason can have
    #   stopped  IMAP or POP that does not run. Its settings count, but it presents nothing and takes a certificate only
    #            when it starts. Keep the service for its status and start type on a repeat.
    $own = Get-WorkerLocalFqdn
    $users = @(foreach ($row in $Seen.receive) {
        if (!$row.tls) { continue }
        $numbers = @($row.bindings | ForEach-Object { $_.Split(':')[-1] } | Select-Object -Unique)
        @{ id = $row.id; kind = $(if ($row.front) { 'front' } else { 'hub' }); host = $(if ($row.host) { $row.host } else { $own }); name = $row.name; title = $row.label; numbers = $numbers
            label = Get-WorkerExchangeLabel ($row.label + ' (port ' + ($numbers -join ', ') + ')'); ports = @() }
    })
    foreach ($row in $Seen.send) {
        $users += @{ id = $row.id; kind = 'send'; host = ''; name = $row.name; title = $row.label; numbers = @(); label = Get-WorkerExchangeLabel ('send connector ' + $row.label); ports = @() }
    }
    # What a person cannot see before the delivery is not changed either. So this limit is the same for both.
    $count = 0; foreach ($user in $users) { $count += [Math]::Max(1, $user.numbers.Count) }
    if ($count -gt $script:WorkerExchangeMost) { throw 'binding_service_too_many' }
    foreach ($mail in @(@('IMAP','MSExchangeIMAP4',$Seen.imap), @('POP','MSExchangePOP3',$Seen.pop))) {
        $service = Get-WorkerLocalService $mail[1]
        if ($null -eq $service) { continue }
        $users += @{ id = $mail[0]; kind = 'mail'; host = $(if ($mail[2].host) { $mail[2].host } else { $own }); name = ''; title = $mail[0]; numbers = @(); label = $mail[0]; stopped = $service.Status -eq 'Stopped'; service = $service; ports = @() }
    }
    return $users
}
function Read-WorkerExchangeState([string[]] $Pair, $Clock, [hashtable] $Trust = @{}, [switch] $Ports, [scriptblock] $TimeLeft) {
    # The services of this server and the certificates that they can choose from. With -Ports each service has its ports,
    # and at: where only this service answers the agent, if there is such an address.
    $seen = Read-WorkerExchange; $users = @(Get-WorkerExchangeUsers $seen)
    if ($Ports) {
        $check = { Assert-WorkerServiceTime $TimeLeft 20 }
        $connectors = @(Get-WorkerExchangeConnectors $seen.receive $check)
        foreach ($user in $users) {
            $user.ports = @(if ($user.kind -cne 'mail') { foreach ($one in $connectors) { if ($one.User.id -ceq $user.id) { @{ id = $user.id + '/' + $one.Port; label = Get-WorkerExchangeLabel ($user.title + ' (port ' + $one.Port + ')'); at = Find-WorkerExchangeListener $connectors $one $check } } } }
                else { foreach ($at in @($(if ($user.id -ceq 'IMAP') { $seen.imap } else { $seen.pop }).bindings | ForEach-Object { Get-WorkerExchangeListener $_ } | Group-Object { $_.Port })) { @{ id = $user.id + '/' + $at.Name; label = $user.id; at = $at.Group[0] } } })
        }
    }
    # Internal: a whole thumbprint, or '' for not known.
    return @{ Users = $users; Internal = $(if ([string]$seen.internal -match '\A[0-9A-F]{40}\z') { $seen.internal.ToUpperInvariant() } else { '' }); Leaves = @(Get-WorkerExchangeLeaves $users $Pair $Clock $Trust) }
}
function Get-WorkerExchangeChoice($User, [string] $Name, $Leaves, [bool] $Ended) {
    # The certificate that Exchange takes for this service out of $Leaves, as measured on Subscription Edition (15.2):
    # with a TlsCertificateName the highest thumbprint of that issuer and subject. Without one those that have the exact
    # name of the service, for IMAP and POP also a wildcard. One of an authority comes before a self-signed one, then
    # the latest start date. It has to be trusted, and between servers NETWORK SERVICE has to be able to read the key.
    # '' is none. Two with the same start date are 'A=B', because nobody knows which one it is. Nobody knows either if
    # Exchange takes one that has ended, so $Ended says which of the two answers is asked for.
    $wildcard = if ($User.kind -ceq 'mail') { $User.host -creplace '\A[^.]+', '*' } else { $User.host }
    $fits = @(foreach ($leaf in $Leaves) {
        if (!$leaf.key -or !$leaf.trusted -or ($leaf.ended -and !$Ended) -or ($User.kind -ceq 'hub' -and !$leaf.reads)) { continue }
        if ($Name) { if ($leaf.name -ieq $Name) { $leaf } } elseif ($User.host -iin $leaf.names -or $wildcard -iin $leaf.names) { $leaf }
    })
    if (!$fits.Count) { return '' }
    if ($Name) { return [string]($fits | ForEach-Object { $_.id } | Sort-Object | Select-Object -Last 1) }
    $issued = @($fits | Where-Object { !$_.self }); if ($issued.Count) { $fits = $issued }
    $latest = ($fits | ForEach-Object { $_.since } | Sort-Object)[-1]
    return (@($fits | Where-Object { $_.since -eq $latest } | ForEach-Object { $_.id } | Sort-Object) -join '=')
}
function Test-WorkerExchangeMoves($User, [string] $One) {
    # Whether this service may take the new certificate although it does not use the old one: it has none now, or it is a
    # connector between servers, which takes every one with its name. The review of the server lists them by this answer.
    return ($One -ceq '' -or $User.kind -ceq 'hub')
}
function Get-WorkerExchangeReport($Seen, $Clock, [scriptblock] $Check) {
    # For the server: which certificate the settings of each service mean now. No port was asked for this. Not a list that is
    # incomplete: a person decides by it what a delivery may change.
    $users = @(Get-WorkerExchangeUsers $Seen | Where-Object { !$_['stopped'] })
    $leaves = @(Get-WorkerExchangeLeaves $users @() $Clock @{} $Check)
    foreach ($user in $users) {
        $one = @(foreach ($ended in $true, $false) { Get-WorkerExchangeChoice $user $user.name $leaves $ended })
        $ids = @($one | ForEach-Object { $_.Split('=') } | Where-Object { $_ })
        $row = [ordered]@{ id = $user.id; kind = $user.kind; name = $(if (Test-WorkerPolicyName $user.title) { $user.title } else { Get-WorkerExchangeLabel $user.title }); ports = @($user.numbers | ForEach-Object { [int]$_ })
            named = [bool]$user.name; moves = [bool]@($one | Where-Object { Test-WorkerExchangeMoves $user $_ }).Count; certificates = @($leaves | Where-Object { $_.id -cin $ids } | ForEach-Object { $_.fingerprint }) }
        $row
    }
}
function Get-WorkerExchangeNamed($State, $Old, [string] $Name, [string[]] $Else = @()) {
    # A connector that names $Old by issuer and subject cannot get a certificate with another $Name, because the agent does
    # not write to it. The refusal with every such connector, or ''. $Else: services that get back another certificate.
    if ($Old.name -ieq $Name) { return '' }
    $seen = @($State.Leaves | Where-Object { $_.seen })
    $labels = @(foreach ($user in $State.Users) { if ($user.name -and $user.id -cnotin $Else -and $Old.id -cin @(foreach ($ended in $true, $false) { Get-WorkerExchangeChoice $user $user.name $seen $ended })) { $user.label } })
    if (!$labels.Count) { return '' }
    # The reason has room for 256 characters. It says how many are missing.
    $text = $labels -join ', '; for ($n = 1; $text.Length -gt 256; $n++) { $text = ($labels[0..($labels.Count - 1 - $n)] -join ', ') + " and $n more" }
    return 'binding_exchange_named:' + $text
}
function Assert-WorkerExchangeImport([string] $Replaces, $Certificate, $Clock) {
    # Before the import writes anything: what the plan would refuse because of the name of the new certificate.
    $state = Read-WorkerExchangeState @($Replaces) $Clock
    if (!$state.Internal) { throw 'binding_exchange_internal' }
    foreach ($old in @($state.Leaves | Where-Object { $_.fingerprint -ceq $Replaces })) { $refuse = Get-WorkerExchangeNamed $state $old (Get-WorkerExchangeName $Certificate); if ($refuse) { throw $refuse } }
}
function Get-WorkerExchangePlan($State, $Old, $New, $Before = $null, [bool] $Grant = $false) {
    # Whether $New can take the place of $Old. Each service that uses $Old has to get $New, and each other one keeps what
    # it has. Two may take $New as well: one that has no certificate now, and a connector between servers.
    # $Before, only to go back: what each service had before the delivery that is taken back. $Grant: NETWORK SERVICE has
    # access to the key of $New after this change. Whether it has it now is what the leaf says.
    # Refuse: why not. Now, End: what each service can present before and after. The internal certificate of the transport
    # service always stays in sight, so nothing is possible while nobody knows which one it is. A service that does not run
    # does not count: it takes a certificate when it starts.
    $plan = @{ Refuse = $(if ($State.Internal) { '' } else { 'binding_exchange_internal' }); Now = @{}; End = @{} }
    if ($plan.Refuse) { return $plan }
    $refuse = { param([string] $Why, $User) $plan.Refuse = 'binding_exchange_' + $Why + ':' + $User.label; $plan }
    $seen = @($State.Leaves | Where-Object { $_.seen })
    $after = @(foreach ($leaf in $State.Leaves) {
        if ($leaf.id -ceq $New.id) { $leaf = $leaf.Clone(); if ($Grant) { $leaf.reads = $true }; $leaf }
        elseif ($leaf.seen -and ($leaf.id -cne $Old.id -or $Old.id -ceq $State.Internal)) { $leaf }
    })
    $had = @{}; $users = @($State.Users | Where-Object { !$_['stopped'] })
    foreach ($user in $users) { $had[$user.id] = if ($null -ne $Before -and $Before.ContainsKey($user.id) -and $Before[$user.id] -cne $Old.id) { $Before[$user.id] } else { $New.id } }
    $plan.Refuse = Get-WorkerExchangeNamed $State $Old $New.name @($had.Keys | Where-Object { $had[$_] -cne $New.id })
    if ($plan.Refuse) { return $plan }
    foreach ($user in $users) { $plan.Now[$user.id] = @(); $plan.End[$user.id] = @() }
    # Both answers about one that has ended have to allow it.
    foreach ($ended in $true, $false) {
        foreach ($user in $users) {
            $one = Get-WorkerExchangeChoice $user $user.name $seen $ended; $plan.Now[$user.id] += $one.Split('=')
            $end = Get-WorkerExchangeChoice $user $user.name $after $ended; $plan.End[$user.id] += $end.Split('=')
            # Both of them are in sight and began on the same day: it has one of the two.
            if ($one.Contains('=') -and !@($one.Split('=') | Where-Object { $_ -cnotin @($Old.id, $New.id) }).Count) { $one = $Old.id }
            if ($one.Contains('=') -and $Old.id -cin $one.Split('=')) { return (& $refuse 'unclear' $user) }
            if ($null -ne $Before -and $one -ceq $Old.id) {
                if ($end -cne $had[$user.id]) { return (& $refuse 'loses' $user) }
                continue
            }
            if ($end -ceq $(if ($one -ceq $Old.id) { $New.id } else { $one })) { continue }
            if ($null -eq $Before -and $end -ceq $New.id -and (Test-WorkerExchangeMoves $user $one)) { continue }
            return (& $refuse $(if ($end -ceq $New.id) { 'moves' } elseif ($one -ceq $Old.id) { 'loses' } else { 'unclear' }) $user)
        }
    }
    return $plan
}
function Get-WorkerExchangePlace([string] $What, $User) { return ($What + ' of ' + $User.label + ' [' + $User.id + ']') }
function Read-WorkerExchangePorts($State, [hashtable] $Want, [int] $Seconds, $Clock, [scriptblock] $TimeLeft, [string[]] $Never = @()) {
    # Asks each port of $Want for its certificate. $Want: the thumbprints that it may show, '' for none. $null: every one but
    # $Never. Exchange follows within some seconds, so each port that shows another one is asked again, until the time is
    # over. That counts before every question, because one can take some seconds.
    # Shown: what they presented. One that did not answer is not there. Left: the ports that still do not show it.
    $shown = @{}
    $left = @(foreach ($user in $State.Users) { foreach ($port in $user.ports) { if ($Want.ContainsKey($port.id)) { $port } } })
    $end = (& $Clock.Elapsed) + $Seconds + $left.Count
    while ($left.Count) {
        $left = @(foreach ($port in $left) {
            if ((& $Clock.Elapsed) -lt $end) {
                Assert-WorkerServiceTime $TimeLeft 20
                $shown.Remove($port.id)
                try { $cert = Read-WorkerMailPort $port.at; try { $shown[$port.id] = $(if ($null -ne $cert) { $cert.Thumbprint.ToUpperInvariant() } else { '' }) } finally { if ($null -ne $cert) { $cert.Dispose() } } } catch { }
            }
            if (!$shown.ContainsKey($port.id) -or $(if ($null -eq $Want[$port.id]) { $shown[$port.id] -cin $Never } else { $shown[$port.id] -cnotin $Want[$port.id] })) { $port }
        })
        if (!$left.Count -or (& $Clock.Elapsed) -ge $end) { break }
        & $Clock.Wait 1
    }
    return @{ Shown = $shown; Left = $left }
}
function Read-WorkerExchangeChange($Intent, $Clock, [hashtable] $Trust, [switch] $Ports) {
    # The state of the server for an open change. Throws what cannot be read, and then the agent writes nothing.
    try { $state = Read-WorkerExchangeState @($Intent.previous, $Intent.written) $Clock $Trust -Ports:$Ports }
    catch { throw $(if ([string]$_.TargetObject -clike 'binding_exchange_unreadable:*') { $_.TargetObject } else { 'binding_exchange_unreadable:settings of Exchange' }) }
    if (!$state.Internal) { throw 'binding_exchange_unreadable:certificate between the servers' }
    $needed = @(@($Intent.from) + @($Intent.to) | Where-Object { $_ -cmatch '\Acertificate [0-9A-F]{40} read by NETWORK SERVICE=yes\z' } | ForEach-Object { $_.Substring(12, 40) })
    if (@($state.Leaves | Where-Object { $_.id -cin $needed -and $null -eq $_.reads }).Count) { throw 'binding_exchange_unreadable:access to the key' }
    return $state
}
function Test-WorkerExchangeHolds($Intent, [string[]] $Facts, $Clock, [hashtable] $Trust, [int] $Seconds = 15, [switch] $Repeat) {
    # The one question about a change: is this state of its record ($Facts) in place now? Everything is read again.
    # Is: yes, no or unknown. What: what cannot be read. Port: the service that shows a wrong certificate (no), or that runs
    # and does not answer (unknown).
    #   in sight          yes: it is there with its key. no: it is out of sight, or gone, or it stays because the transport
    #                     service uses it between the servers. any: it had no key before, so nobody used it
    #   read by NETWORK SERVICE   yes: it really can read the key. any: this state does not need it
    #   port of           the certificate that the port shows. One that only the rule says is not asked
    # A port that the record does not have, for example because its service did not run then, may show every certificate but
    # the one that has to be out of sight.
    try { $state = Read-WorkerExchangeChange $Intent $Clock $Trust -Ports } catch { return @{ Is = 'unknown'; What = ([string]$_.TargetObject).Split(':')[-1]; Port = '' } }
    $certificateMismatch = $false; $never = @(); $want = @{}; $late = @()
    foreach ($user in $state.Users) {
        if ($user.kind -ceq 'mail') {
            # Only a repeat of a finished delivery can omit a retired service. Leave the journal intact for rollback.
            if ($Repeat -and $user.service.StartType -eq 'Disabled' -and $user['stopped']) { $user.ports = @(); continue }
            if ($user.service.Status -ne 'Running') { $late += @($user.ports | ForEach-Object { $_.id }) }
        }
        if (!$user['stopped']) { foreach ($port in $user.ports) { if ($null -ne $port.at) { $want[$port.id] = $null } } }
    }
    foreach ($fact in $Facts) {
        $place, $value = Split-WorkerServiceFact $fact
        if ($place -cmatch '\Acertificate ([0-9A-F]{40}) (in sight|read by NETWORK SERVICE)\z') {
            $leaf = $state.Leaves | Where-Object { $_.id -ceq $Matches[1] }
            if ($value -ceq 'any') { continue }
            if ($value -ceq 'no') {
                $never += $Matches[1]
                if ($null -ne $leaf -and $leaf.seen -and $leaf.id -cne $state.Internal) { $certificateMismatch = $true }
            } elseif ($null -eq $leaf -or !$leaf.key -or $(if ($Matches[2] -ceq 'in sight') { !$leaf.seen } else { !$leaf.reads })) {
                # A repeat must check the recorded ports before replanning, even if key access changed.
                # An unfinished change still needs immediate rollback when its certificate is missing.
                if (!$Repeat) { return @{ Is = 'no'; What = ''; Port = '' } }
                $certificateMismatch = $true
            }
        } elseif ($place -cmatch '\Aport of (.+) \[(([^\]/]+)/[0-9-]+)\]\z' -and $value -cnotlike '* assumed') {
            # A port that its connector no longer has is gone. A connector that Exchange does not name can be there all the
            # same: it does not name everything for a while after a start of the computer.
            $user = $state.Users | Where-Object { $_.id -ceq $Matches[3] }
            if ($null -eq $user) { return @{ Is = 'unknown'; What = $Matches[1]; Port = '' } }
            if ($Matches[2] -cin @($user.ports | ForEach-Object { $_.id })) { $want[$Matches[2]] = @($value.Split('/') -creplace '\Anone\z', '') }
        }
    }
    # Wait for stopped or starting services even when both certificates are visible. A running service may be
    # silent precisely because it chose the new certificate, so it must not prevent the way back.
    $asked = Read-WorkerExchangePorts $state $want $Seconds $Clock -Never $never
    foreach ($port in $asked.Left) { if ($port.id -cin $late -and !$asked.Shown.ContainsKey($port.id)) { return @{ Is = 'unknown'; What = $port.label; Port = '' } } }
    if ($certificateMismatch) { return @{ Is = 'no'; What = ''; Port = '' } }
    foreach ($port in $asked.Left) { if ($asked.Shown.ContainsKey($port.id)) { return @{ Is = 'no'; What = ''; Port = $port.label } } }
    return $(if ($asked.Left.Count) { @{ Is = 'unknown'; What = ''; Port = $asked.Left[0].label } } else { @{ Is = 'yes'; What = ''; Port = '' } })
}
function Set-WorkerExchangeSight([string] $Thumbprint, [bool] $Seen) {
    $store = Open-WorkerStore 'My' $true
    try { (Find-WorkerThumbprint $store.Certificates (ConvertFrom-WorkerThumbprint $Thumbprint)).Archived = !$Seen } finally { $store.Dispose() }
}
function Move-WorkerExchange($Journal, $Intent, $Clock, [hashtable] $Trust, [scriptblock] $TimeLeft, $Context, [switch] $Back) {
    # To one of the two states of the record: first the certificate that is needed comes in sight, then the other one goes
    # out of sight. So at no moment a service is without a certificate. Everything is read again for each of the two, and
    # nothing goes out of sight that the plan would refuse now, or that Exchange uses between the servers meanwhile.
    $out = $Intent.previous; $in = $Intent.written; $want = Get-WorkerFactTable $Intent.to; $before = Get-WorkerExchangeBefore $Journal $out $in
    if ($Back) { $out, $in = $in, $out; $want = Get-WorkerFactTable $Intent.from; $before = Get-WorkerExchangeHad $Intent.from }
    foreach ($seen in $true, $false) {
        $state = Read-WorkerExchangeChange $Intent $Clock $Trust
        $old = $state.Leaves | Where-Object { $_.fingerprint -ceq $out }; $new = $state.Leaves | Where-Object { $_.fingerprint -ceq $in }
        if (!$Back -and ($null -eq $new -or !$new.key -or ($want['certificate ' + $new.id + ' read by NETWORK SERVICE'] -ceq 'yes' -and !$new.reads))) { throw 'binding_service_key' }
        $leaf = if ($seen) { $new } else { $old }
        if ($null -eq $leaf -or $leaf.seen -eq $seen -or $want['certificate ' + $leaf.id + ' in sight'] -cne $(if ($seen) { 'yes' } else { 'no' })) { continue }
        if (!$seen) {
            if ($leaf.id -ceq $state.Internal) { continue }
            if ($null -eq $new -or !$new.seen -or !$new.key) { throw 'binding_service_set_failed' }
            $plan = Get-WorkerExchangePlan $state $old $new $before
            if ($plan.Refuse) { throw $plan.Refuse }
        }
        # The local block can arrive at any time.
        if (!(Test-WorkerServiceWrite $Context $Intent.binding)) { throw 'worker_role_consent_required' }
        Assert-WorkerServiceTime $TimeLeft 10
        Set-WorkerExchangeSight $leaf.id $seen
    }
}
function Get-WorkerExchangeHad([string[]] $From) {
    # What each service had in this state of a record. After a / is what it may have as well.
    $had = @{}
    foreach ($fact in $From) { $place, $value = Split-WorkerServiceFact $fact; if ($place -cmatch '\Aport of .+ \[([^\]/]+)/[^\]]+\]\z') { $had[$Matches[1]] = ($value.Split(' /'.ToCharArray())[0] -creplace '\Anone\z', '') } }
    return $had
}
function Get-WorkerExchangeBefore($Journal, [string] $Previous, [string] $Written) {
    # What each service had before the last delivery, if this change takes exactly that one back. Else nothing.
    $last = $Journal['ExchangeLast']
    if ($null -ne $last -and !$last.stamp -and $last.previous -ceq $Written -and $last.written -ceq $Previous) { return (Get-WorkerExchangeHad $last.from) }
}
function Complete-WorkerExchangeChange($Journal, $Intent, $Clock, $Context) {
    # The end of a change, during the operation and after an interruption alike. '' when the new state holds. Else the agent
    # goes back, and the change is over only when the state from before holds. Until then the record stays open: what each
    # service had is in no other place.
    $trust = @{}
    $hold = { param([string] $Reason, [string[]] $Service = @()) Set-WorkerServiceHold $Journal $Intent $Clock $Reason $Service; Get-WorkerServiceHoldReason $Intent }
    $new = Test-WorkerExchangeHolds $Intent $Intent.to $Clock $trust
    if ($new.Is -ceq 'yes') {
        Add-WorkerServiceEvent $Journal @{ phase = 'service_closed'; id = $Intent.id; binding = $Intent.binding; outcome = 'applied' }
        return ''
    }
    if ($new.What) { return (& $hold 'binding_exchange_unreadable' @($new.What)) }
    try { Move-WorkerExchange $Journal $Intent $Clock $trust $null $Context -Back }
    catch {
        $why, $what = ([string]$_.TargetObject).Split(':')
        if ($why -ceq 'binding_exchange_unreadable') { return (& $hold $why @($what)) }
        return (& $hold $(if ($why -ceq 'worker_role_consent_required') { 'binding_service_blocked' } elseif ($why -clike 'binding_exchange_*') { 'binding_service_changed' } else { 'binding_service_not_restored' }))
    }
    $old = Test-WorkerExchangeHolds $Intent $Intent.from $Clock $trust
    if ($old.What) { return (& $hold 'binding_exchange_unreadable' @($old.What)) }
    if ($old.Port) { return (& $hold 'binding_exchange_not_back' @($old.Port)) }
    if ($old.Is -cne 'yes') { return (& $hold 'binding_service_not_restored') }
    Add-WorkerServiceEvent $Journal @{ phase = 'service_closed'; id = $Intent.id; binding = $Intent.binding; outcome = 'unapplied' }
    return 'binding_exchange_not_taken' + $(if ($new.Port) { ':' + $new.Port })
}
function Invoke-WorkerExchangeChange($Journal, $Change, [scriptblock] $MayWrite, [scriptblock] $TimeLeft, $Context) {
    if ((& $TimeLeft) -lt 75) { throw 'lease_expired' }
    $clock = $Context.Clock; $binding = $Change.Binding; $trust = @{}
    $state = Read-WorkerExchangeState @($Change.Previous, $Change.Written) $clock $trust -Ports -TimeLeft $TimeLeft
    $old = $state.Leaves | Where-Object { $_.fingerprint -ceq $Change.Previous }
    $new = $state.Leaves | Where-Object { $_.fingerprint -ceq $Change.Written }
    # Nobody uses the old one any more and it is gone from the store: then this only records what is in use.
    if ($null -eq $old -and $Change['Adopt']) { $old = @{ id = '-'; name = '' } }
    if ($null -eq $old -or $null -eq $new -or !$new.key -or (!$old['key'] -and !$Change['Adopt'])) { throw 'binding_exchange_not_used' }
    if (!$new.trusted) { throw ('binding_exchange_untrusted:' + (Get-WorkerExchangeLabel $trust[$new.id])) }
    # The send connectors and the ports between servers read the key as NETWORK SERVICE. The key of a certificate that
    # VERNIMP did not deliver keeps its rights.
    if (!$Change.Rollback -and $null -eq $new.reads) { throw 'binding_exchange_unreadable:access to the key' }
    $before = Get-WorkerExchangeBefore $Journal $Change.Previous $Change.Written
    $plan = Get-WorkerExchangePlan $state $old $new $before (!$Change.Rollback)
    if ($plan.Refuse) { throw $plan.Refuse }
    # Every port that the agent can ask has to show what the rule says. Else the rule does not describe this server. One
    # that does not answer now could not be checked afterwards either.
    $want = @{}; $users = @($state.Users | Where-Object { !$_['stopped'] })
    foreach ($user in $users) { foreach ($port in $user.ports) { if ($null -ne $port.at) { $want[$port.id] = $plan.Now[$user.id] } } }
    $shown = (Read-WorkerExchangePorts $state $want 8 $clock $TimeLeft).Shown
    foreach ($user in $users) {
        $asked = @($user.ports | Where-Object { $null -ne $_.at })
        foreach ($port in $asked) {
            if (!$shown.ContainsKey($port.id)) { throw ('binding_exchange_no_answer:' + $port.label) }
            # Two ports of one connector have one certificate.
            if ($shown[$port.id] -cnotin $plan.Now[$user.id] -or $shown[$port.id] -cne $shown[$asked[0].id]) { throw ('binding_exchange_unexpected:' + $port.label) }
        }
    }
    $words = { param($Values) (@($Values | Select-Object -Unique | ForEach-Object { if ($_) { $_ } else { 'none' } }) -join '/') }
    $from = [Collections.Generic.List[string]]::new(); $to = [Collections.Generic.List[string]]::new()
    foreach ($leaf in @($new, $old)) {
        if ($leaf.id -ceq '-') { continue }
        $mine = $leaf.id -ceq $new.id; $place = 'certificate ' + $leaf.id + ' '
        $from.Add($place + 'in sight=' + $(if (!$leaf.key) { 'any' } elseif ($leaf.seen) { 'yes' } else { 'no' })); $to.Add($place + 'in sight=' + $(if ($mine) { 'yes' } else { 'no' }))
        $from.Add($place + 'read by NETWORK SERVICE=' + $(if ($leaf.seen -and $leaf.reads) { 'yes' } else { 'any' })); $to.Add($place + 'read by NETWORK SERVICE=' + $(if ($mine -and (!$Change.Rollback -or $leaf.reads)) { 'yes' } else { 'any' }))
    }
    # A new one that is in sight already, for example for IIS, stays there on the way back. A connector between servers can
    # take it as soon as NETWORK SERVICE reads its key, and that access stays. So it may have either one then.
    $able = @($state.Leaves | Where-Object { $_.seen } | ForEach-Object { if ($_.id -ceq $new.id) { $_ = $_.Clone(); $_.reads = $true }; $_ })
    foreach ($user in $users) {
        $asked = @($user.ports | Where-Object { $null -ne $_.at })
        $may = @(if ($user.kind -ceq 'hub' -and !$Change.Rollback) { foreach ($ended in $true, $false) { (Get-WorkerExchangeChoice $user $user.name $able $ended).Split('=') | Where-Object { $_ -ceq $new.id } } })
        foreach ($port in $asked) {
            $from.Add((Get-WorkerExchangePlace 'port' $port) + '=' + (& $words (@($shown[$port.id]) + $may)))
            $to.Add((Get-WorkerExchangePlace 'port' $port) + '=' + (& $words $plan.End[$user.id]))
        }
        # No port on which only this service answers: it is assumed to follow the rule, and nobody asks afterwards either.
        if (!$asked.Count) {
            $place = Get-WorkerExchangePlace 'port' @{ label = $user.label; id = $user.id + '/-' }
            $from.Add($place + '=' + (& $words $plan.Now[$user.id][0]) + ' assumed'); $to.Add($place + '=' + (& $words $plan.End[$user.id]) + ' assumed')
        }
    }
    & $MayWrite
    # No service is restarted here. stamp 1: this change takes the last delivery back.
    Add-WorkerServiceEvent $Journal @{ phase = 'service_intent'; id = $Change.Id; binding = $binding; previous = $Change.Previous; written = $Change.Written
        from = ConvertTo-WorkerServiceFacts $from; to = ConvertTo-WorkerServiceFacts $to; settings = ''; grant = ''; services = @(); stamp = $(if ($null -ne $before) { '1' } else { '' }) }
    $intent = $Journal.RoleBindIntents[(Get-WorkerBindingKey $binding)]; $cause = ''
    try {
        if (!$Change.Rollback) { Grant-WorkerServiceKeyRead 'S-1-5-20' $Change.Certificate $MayWrite }
        Move-WorkerExchange $Journal $intent $clock $trust $TimeLeft $Context
    } catch { $cause = if ($_.TargetObject -is [string]) { $_.TargetObject } else { 'binding_service_set_failed' } }
    $reason = Complete-WorkerExchangeChange $Journal $intent $clock $Context
    # Taken back, and no port was the reason. A refusal of the plan in between names the service that would not follow.
    if ($reason -ceq 'binding_exchange_not_taken' -and $cause -cmatch '\Abinding_exchange_(?:loses|moves|unclear|named)(:.+)\z') { $reason += $Matches[1] }
    elseif ($reason -ceq 'binding_exchange_not_taken' -and $cause -cmatch '\A(?:binding_service_key|lease_expired|worker_role_consent_required)\z') { throw $cause }
    if ($reason) { throw $reason }
}
function Read-WorkerExchangeSelection($Binding, $Journal, [string] $Target = '') {
    # The certificate that this place has, by the rule. While a service still uses the one from before the last delivery,
    # it is that one: then the delivery did not reach everybody. 'option.replaces' is the choice of the first setup and
    # counts until VERNIMP's own certificate is in use. '' is none of these: which other one this place could mean is not
    # guessed. $Target asks only for that one: a delivery can find its own certificate in use already, for example because
    # IIS got it first.
    $order = @(if ($Target) { $Target } else { if ($null -ne $Journal) { $Journal.Previous['exchange']; $Journal.Written['exchange'] }; $Binding.params['option.replaces'] }) | Where-Object { $_ }
    if (!@($order).Count) { return '' }
    $state = Read-WorkerExchangeState @($order) $null
    $seen = @($state.Leaves | Where-Object { $_.seen })
    $used = @(foreach ($user in $state.Users) { if (!$user['stopped']) { (Get-WorkerExchangeChoice $user $user.name $seen $true).Split('=') } })
    $used = @($seen | Where-Object { $_.id -cin $used } | ForEach-Object { $_.fingerprint })
    foreach ($one in $order) { if ($one -cin $used) { return $one } }
    return ''
}
function Confirm-WorkerExchangeSelection($Journal, $Change, [scriptblock] $MayWrite, [scriptblock] $TimeLeft, $Context) {
    # The new certificate is in use already. That is all if the last delivery left it like this and it still holds. Else, for
    # example because IIS got the certificate first, it is recorded as a delivery now, and the one that it replaces goes out
    # of sight, or a later delivery would meet it.
    $last = $Journal['ExchangeLast']
    if ($null -ne $last -and $last.written -ceq $Change.Written) {
        # A missing connector or a stopped service must not prevent repair of the access already recorded
        # for this delivery. A repeated rollback never gives the administrator's key a new right.
        $cert = $Change.Certificate
        if (!$Change.Rollback -and $last.to -ccontains ('certificate ' + $cert.Thumbprint.ToUpperInvariant() + ' read by NETWORK SERVICE=yes')) {
            $reads = Test-WorkerNetworkServiceRead $cert
            if ($null -eq $reads) { throw 'binding_exchange_unreadable:access to the key' }
            if (!$reads) {
                if ((Get-WorkerSha256 $cert.RawData) -cne $last.written) { throw 'binding_certificate_not_delivered' }
                if ((& $TimeLeft) -lt 75) { throw 'lease_expired' }
                & $MayWrite
                Grant-WorkerServiceKeyRead 'S-1-5-20' $cert $MayWrite
                if (!(Test-WorkerNetworkServiceRead $cert)) { throw 'binding_service_key' }
            }
        }
        $check = Test-WorkerExchangeHolds $last $last.to $Context.Clock @{} 2 -Repeat
        if ($check.Is -ceq 'yes') { return }
        # A new plan would forget a service that is still starting. Keep the last record for the next check.
        if ($check.Is -ceq 'unknown') {
            if ($check.What) { throw ('binding_exchange_unreadable:' + $check.What) }
            throw ('binding_exchange_no_answer:' + $check.Port)
        }
    }
    $Change.Previous = '' + (@($Journal.Written['exchange'], $Journal.Previous['exchange'], $Change.Binding.params['option.replaces']) | Where-Object { $_ -and $_ -cne $Change.Written } | Select-Object -First 1)
    $Change.Adopt = $true
    Invoke-WorkerExchangeChange $Journal $Change $MayWrite $TimeLeft $Context
}

function Get-WorkerServiceWriteTime($State) {
    # The seconds that a lease must still have for the first write, so that it does not start a command
    # that ends long after it. The AD FS command took 2 seconds on one server, and 14 when it restarted
    # AD FS. It changes one server after the other. More than 60 cannot be asked of a lease of 120, so a
    # larger farm can still end later. The server then reads the result back.
    switch -CaseSensitive ($State.Kind) {
        'adfs' { return [Math]::Min(60, 15 * (1 + @($State.Nodes).Count) + $(if ($State.Communications) { 10 })) }
        { $_ -cin @('reporting_services','nps') } { return 30 }
        'wap' { return 15 }
        default { return 5 }
    }
}
function Assert-WorkerServiceTime([scriptblock] $TimeLeft, [int] $Seconds) {
    # Directly before a write that a lease asked for. Without $TimeLeft the agent settles a change that
    # was interrupted, and no lease ends that.
    if ($null -ne $TimeLeft -and (& $TimeLeft) -lt $Seconds) { throw 'lease_expired' }
}
function Set-WorkerFederationCertificate($State, [string] $Hash, [scriptblock] $TimeLeft) {
    if ($State.Kind -ceq 'adfs' -and !$State['Command']) { throw 'binding_adfs_mode_unclear' }
    $module, $name = if ($State.Kind -ceq 'wap') { 'WebApplicationProxy','Set-WebApplicationProxySslCertificate' } else { 'ADFS',$State.Command }
    $options = @{ Thumbprint = $Hash.ToUpperInvariant(); Confirm = $false; ErrorAction = 'Stop'; WarningAction = 'SilentlyContinue' }
    if ($module -ceq 'ADFS') { $options.Force = $true }
    $command = Get-WorkerSystemCommand $module $name # the first use loads the module
    Assert-WorkerServiceTime $TimeLeft (Get-WorkerServiceWriteTime $State)
    $null = & $command @options
}
function Assert-WorkerAdfsConverged($State, [string[]] $Goal) {
    # The TLS command can return without an error while a server still has another certificate. Nothing
    # further changes before every place of every server shows the goal.
    $now = Read-WorkerServiceState $State.Binding $State.Facts
    $table = Get-WorkerFactTable $now.Facts
    $rows = @($Goal | Where-Object { $_ -clike 'tls|*' })
    $left = @(foreach ($row in $rows) { $place, $hash = Split-WorkerServiceFact $row; if ($table[$place] -ine $hash) { $place.Split('|')[1] } }) | Select-Object -Unique
    if ($left) { throw ('binding_adfs_node_unchanged:' + (@($left) -join '+')) }
    if ($now.Facts.Count -ne $Goal.Count) { throw 'binding_service_changed' }
}
function Set-WorkerAdfsCommunications([string] $Hash, [scriptblock] $TimeLeft) {
    $command = Get-WorkerSystemCommand 'ADFS' 'Set-AdfsCertificate' # takes time when it reads the module
    # Not lease_expired: the farm was changed and changes back, and a repeat would do that again.
    try { Assert-WorkerServiceTime $TimeLeft 5 } catch { throw 'binding_adfs_out_of_time' }
    # AD FS warns here that it needs a restart on every server (PS0038). The agent does not restart it.
    # It writes adfs_communications_changed to its log, and the preview and the guide say what is known.
    $null = & $command -CertificateType 'Service-Communications' -Thumbprint $Hash.ToUpperInvariant() -Confirm:$false -ErrorAction Stop -WarningAction SilentlyContinue
}

function Read-WorkerServiceState($Binding, [string[]] $Recorded = @(), [switch] $Local) {
    # The complete state as facts, the certificate, and in Problem what keeps it from being one.
    # -Local: enough for a plain read, without URL reservations.
    $state = switch -CaseSensitive ($Binding.kind) {
        'reporting_services' { Read-WorkerReportServerState $Binding.params $Recorded -Local:$Local }
        'wmsvc' { Read-WorkerManagementServiceState -Local:$Local }
        'sql_server' { Read-WorkerSqlState $Binding.params }
        { $_ -cin @('adfs','wap') } { Read-WorkerFederationState $_ $Binding.params $Recorded }
        'nps' { Read-WorkerNpsState $Binding.params -Local:$Local }
        default { throw 'binding_unknown' }
    }
    $state.Kind = $Binding.kind
    $state.Binding = $Binding
    $state.Facts = ConvertTo-WorkerServiceFacts ([string[]]$state.Facts)
    return $state
}
function Get-WorkerServiceHash($Binding) {
    $state = Read-WorkerServiceState $Binding -Local
    if ($state['Problem']) { throw $state.Problem }
    return ,([byte[]]$state.Hash)
}
function Read-WorkerExpectedState($Binding, [string[]] $Expected, [string[]] $Recorded) {
    # The last look before a write. Windows has no compare-and-set for any of these places.
    $state = Read-WorkerServiceState $Binding $Recorded
    if (($state.Facts -join "`n") -ine ($Expected -join "`n")) { throw $(if ($Binding.kind -ceq 'nps') { 'binding_nps_changed' } else { 'binding_service_changed' }) }
    return $state
}
function Write-WorkerServiceState($State, [string[]] $Goal, [switch] $Return, [scriptblock] $TimeLeft) {
    # Brings every certificate place to the goal. $State was read directly before. -Return: the goal is
    # the state from before the change, which was in use. $TimeLeft: of the lease that asked for it.
    $table = Get-WorkerFactTable $Goal
    switch -CaseSensitive ($State.Kind) {
        'sql_server' { Set-WorkerRegistryValue $State.Path 'Certificate' $(if ($table.certificate -ceq 'none') { $null } else { $table.certificate }) 'String' }
        'wmsvc' {
            Write-WorkerHttpSysEntries $State.Entries $table
            # An if expression would hand the bytes over one by one, as Object[].
            [byte[]] $value = ConvertFrom-WorkerThumbprint $table.registry
            Set-WorkerRegistryValue $script:WorkerManagementServiceKey 'SslCertificateHash' $value 'Binary'
        }
        'reporting_services' {
            Write-WorkerReportServerRows $State $Goal
            Write-WorkerHttpSysEntries @(foreach ($port in $State.Ports) { Get-WorkerHttpSysPortEntries $port }) $table
        }
        { $_ -cin @('adfs','wap') } {
            $hash = @($Goal | Where-Object { $_ -clike 'tls|*' } | ForEach-Object { (Split-WorkerServiceFact $_)[1] })[0]
            Set-WorkerFederationCertificate $State $hash $TimeLeft
            if ($_ -ceq 'wap') { return }
            Assert-WorkerAdfsConverged $State $Goal
            if ($State['Communications'] -and $State.Communications -ine $table.comm) {
                # Windows does not check whether AD FS can read this key.
                if (!$Return) { Assert-WorkerAdfsCommunications $State $hash -Read }
                Set-WorkerAdfsCommunications $table.comm $TimeLeft
            }
        }
        'nps' { Write-WorkerNpsState $State $Goal $TimeLeft }
        default { throw 'binding_unknown' }
    }
}
function Read-WorkerServiceSettings($State) {
    # What a certificate change has to leave alone in HTTP.sys, as one digest. '' for a service that
    # does not use it.
    $rows = @(foreach ($entry in @($State['Entries'])) {
        if ($null -eq $entry) { continue }
        $entry.Extended = Read-WorkerHttpSysExtended $entry.Mode $entry.Name $entry.Port
        $entry.Name + '|' + $entry.Port + '|' + $entry.Policy + '|' + $entry.Extended
    })
    if ($rows.Count -eq 0) { return '' }
    return Get-WorkerSha256 ($script:WorkerUtf8.GetBytes((($rows | Sort-Object -CaseSensitive) -join "`n")))
}
function Get-WorkerServiceSettingsPath($Journal, $Binding) {
    return Join-Path $Journal.Directory ('service-settings-' + (Get-WorkerSha256 ($script:WorkerUtf8.GetBytes((Get-WorkerBindingKey $Binding)))) + '.json')
}
function Save-WorkerServiceSettings($Journal, [string] $Id, $Binding, $State) {
    # A report server cannot replace a certificate. It creates its registration again, without the
    # settings that somebody gave the old one. They are kept beside the journal, because an older agent
    # refuses a journal row it does not know. The operation ID links them to the change.
    if ($State.Kind -cne 'reporting_services') { return }
    $settings = @($State.Entries | ForEach-Object { @{ place = Get-WorkerHttpSysPlace $_; value = $_.Settings } })
    try { Write-WorkerText (Get-WorkerServiceSettingsPath $Journal $Binding) (ConvertTo-Json -Compress -Depth 4 -InputObject @{ operation = $Id; settings = $settings }) }
    catch { throw 'journal_fault' }
}
function Read-WorkerSavedSettings($Journal, $Intent) {
    # The settings from before this change by registration, or $null.
    try {
        $path = Get-WorkerServiceSettingsPath $Journal $Intent.binding
        $file = [IO.FileInfo]::new($path)
        if (!$file.Exists -or $file.Length -gt 262144) { return $null }
        $saved = ConvertFrom-WorkerJson ([IO.File]::ReadAllBytes($path))
        Assert-WorkerShape $saved @('operation','settings')
        if ($saved.operation -cne $Intent.id) { return $null }
        $table = @{}
        foreach ($row in $saved.settings) {
            Assert-WorkerShape $row @('place','value')
            Assert-WorkerPattern $row.value '\A[A-Za-z0-9+/=]{1,65536}\z'
            $table[$row.place] = $row.value
        }
        return $table
    } catch { return $null }
}
function Set-WorkerServiceHttpSysSettings($Entry, [string] $Settings) {
    [Vernimp.Windows.HttpSys]::RestoreAppSettings($Entry.AppId, $Entry.Name, $Entry.Port, $Entry, $Settings)
}
function Restore-WorkerServiceSettings($Journal, $Intent, $State, [bool] $Wrote, $Context) {
    # Puts the recorded settings back on the registrations that the report server created again. $true:
    # the agent is not allowed to write now. $Wrote: they were created in this run. After an
    # interruption only a registration without any setting is taken for one of those. Settings that
    # somebody made since then stay, and the change is held.
    try {
        if ($State.Kind -cne 'reporting_services' -or (Read-WorkerServiceSettings $State) -ceq $Intent.settings) { return $false }
        $saved = Read-WorkerSavedSettings $Journal $Intent
        if ($null -eq $saved) { return $false }
        foreach ($entry in @($State.Entries)) {
            $place = Get-WorkerHttpSysPlace $entry
            if (!$saved.ContainsKey($place) -or $saved[$place] -ceq $entry.Settings -or (!$Wrote -and !$entry.Plain)) { continue }
            if (!(Test-WorkerServiceWrite $Context $Intent.binding)) { return $true }
            # The setter compares the owner, the certificate and the settings with this entry again.
            Set-WorkerServiceHttpSysSettings $entry $saved[$place]
        }
    } catch { } # Get-WorkerServiceVerdict reads them back and holds the change if they differ.
    return $false
}

function Get-WorkerServiceIdentity([string] $Name) {
    # The identity that reads the key: the service's own (NT SERVICE\<name>), which no other service has.
    # '' for LocalSystem, which can read every machine key. Without an identity of its own the right would
    # go to an account that other services can use too, so that is refused.
    $run = Get-WorkerServiceRun $Name
    if ($null -eq $run) { throw 'binding_service_key' }
    if ($run.Account -ieq 'LocalSystem' -or $run.Account -ieq 'NT AUTHORITY\SYSTEM') { return '' }
    # Unrestricted (1) or restricted (3): Windows puts the identity into the token of the process.
    $type = Get-WorkerRegistryValue ('SYSTEM\CurrentControlSet\Services\' + $Name) 'ServiceSidType'
    if ($type -isnot [int] -or $type -notin @(1, 3)) { throw 'binding_service_identity' }
    return Get-WorkerServiceSid $Name
}
function Get-WorkerServiceSid([string] $Name) {
    # The documented form: S-1-5-80 and the SHA-1 of the name in capitals, as five numbers.
    $sha = [Security.Cryptography.SHA1]::Create()
    try { $hash = $sha.ComputeHash([Text.Encoding]::Unicode.GetBytes($Name.ToUpperInvariant())) } finally { $sha.Dispose() }
    return 'S-1-5-80-' + (@(for ($i = 0; $i -lt 20; $i += 4) { [BitConverter]::ToUInt32($hash, $i) }) -join '-')
}
function Get-WorkerKeyFileRules([string] $Path, [string] $Sid) {
    # The rights that were given to this identity itself, not inherited ones.
    (Get-Acl -LiteralPath $Path -ErrorAction Stop).GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -ceq $Sid }
}
function Get-WorkerServiceReader($State) {
    # The identity that needs a right on the key, or '' if the service reads it without one.
    if (!$State['Service']) { return '' }
    return Get-WorkerServiceIdentity $State.Service
}
function Grant-WorkerServiceKeyRead([string] $Sid, $Certificate, [scriptblock] $MayWrite) {
    if ($Sid -ceq '') { return }
    try { Grant-WorkerKeyRead $Certificate $Sid $MayWrite }
    catch {
        if ($_.TargetObject -is [string] -and $_.TargetObject -cnotlike 'binding_rdp_*') { throw }
        throw 'binding_service_key'
    }
}
function Remove-WorkerKeyFileRead([string] $Path, [string] $Sid) {
    # Takes back exactly the rule that Grant-WorkerRdpKeyFileRead adds. $false: the rule is another one now, so it is not ours.
    $rules = @(Get-WorkerKeyFileRules $Path $Sid)
    if ($rules.Count -eq 0) { return $true }
    $read = [Security.AccessControl.FileSystemRights]'Read, Synchronize'
    if ($rules.Count -ne 1 -or $rules[0].AccessControlType -ne 'Allow' -or $rules[0].FileSystemRights -ne $read) { return $false }
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    if (!$acl.RemoveAccessRule($rules[0])) { throw 'operation_failed' }
    Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
    return $true
}
function Remove-WorkerUnusedRights($Journal, $Clock) {
    # Takes back every right that the agent gave and the service no longer uses: another certificate is
    # selected, and no process is left that can have this one. A return to it gives the right again. After
    # a change with a proven process ('over' in the journal) that is known at once, else when the process
    # that was seen has ended. The local diagnostics run without a journal.
    if ($null -eq $Journal['ServiceRights'] -or $Journal.ServiceRights.Count -eq 0) { return }
    $log = { Write-WorkerLog @{ Directory = $Journal.Directory; Clock = $Clock } 'service_key_right_left' }
    $certs = @()
    try {
        $certs = @(Get-WorkerCertificates)
        foreach ($right in @($Journal.ServiceRights.Values)) {
            $key = Get-WorkerBindingKey $right.binding
            if ($Journal.RoleBindIntents.ContainsKey($key)) { continue }
            $certificate = Find-WorkerCertificate $certs $right.leaf
            $process = 0
            try {
                $state = Read-WorkerServiceState $right.binding -Local
                if ($state['Problem']) { continue }
                if ($null -ne $certificate -and (ConvertTo-WorkerHex $state.Hash) -ieq (ConvertTo-WorkerHex $certificate.GetCertHash())) {
                    if ($right['process'] -or $right['over']) { Add-WorkerServiceEvent $Journal @{ phase = 'service_right_waits'; id = $right.id; binding = $right.binding; process = 0 } }
                    continue
                }
                $run = Get-WorkerServiceRun $state.Service
                if ($null -ne $run) { $process = $run.Process }
            } catch {
                # Only a service that is gone uses nothing. After any other error it is not known.
                if ($_.TargetObject -cne 'binding_sql_instance_missing') { continue }
            }
            if ($process -ne 0 -and !$right['over']) {
                if (!$right['process']) { Add-WorkerServiceEvent $Journal @{ phase = 'service_right_waits'; id = $right.id; binding = $right.binding; process = $process } }
                if ($right.process -eq $process) { continue }
            }
            # Without the certificate its key file cannot be found, and a rule that somebody changed is not ours.
            if ($null -eq $certificate) { & $log }
            else {
                try { if (!(Remove-WorkerKeyFileRead (Get-WorkerKeyFile $certificate) $right.reader)) { & $log } }
                catch { & $log; continue }
            }
            Add-WorkerServiceEvent $Journal @{ phase = 'service_right_ended'; id = $right.id; binding = $right.binding }
        }
    } catch { if ($_.TargetObject -ceq 'journal_fault') { throw } }
    finally { foreach ($cert in $certs) { $cert.Dispose() } }
}

function Get-WorkerServiceHoldReason($Intent) {
    # Names the services that ran before the change and did not run when the agent held it.
    return $Intent.held + $(if (@($Intent.down).Count) { ':' + (@($Intent.down) -join '+') })
}
function Set-WorkerServiceHold($Journal, $Intent, $Clock, [string] $Reason, [string[]] $Down) {
    # Another selection could have been in place: what was recorded about processes is no longer proof.
    $void = $Reason -cin @('binding_service_changed','binding_service_unreadable') -and ($Intent.Contains('selected') -or $Intent.Contains('stale'))
    if ($Intent['held'] -ceq $Reason -and ($Intent['down'] -join '+') -ceq ($Down -join '+') -and !$void) { return }
    Add-WorkerServiceEvent $Journal @{ phase = 'service_held'; id = $Intent.id; binding = $Intent.binding; reason = $Reason; down = @($Down) }
    Write-WorkerLog @{ Directory = $Journal.Directory; Clock = $Clock } 'service_change_held' $Reason
}
function Test-WorkerServiceWrite($Context, $Binding) {
    # The agent is allowed to change this selection now. Without a context it is not known, because the
    # console has not said it since the agent started.
    if ($null -eq $Context -or $Context.ReadOnly) { return $false }
    try { Assert-WorkerBindingRoles $Context.Directory $Binding $Context['ConsoleRoles']; return $true } catch { return $false }
}
function Test-WorkerServiceStop($Context, $Binding) {
    # The agent is allowed to stop this service now.
    return ((Test-WorkerServiceWrite $Context $Binding) -and (Test-WorkerRestartGrant $Context.Directory $Binding.kind $Context['ConsoleRoles']))
}
function Get-WorkerServiceVerdict($Intent, $Seen, $Clock, [scriptblock] $Look, [bool] $Blocked) {
    # The one decision about a recorded change, from what the services and the selection show now and
    # what was recorded about processes. Reason '' allows the close that belongs to the selection:
    #   applied     the new selection is in place, and the service runs in a process that came after the
    #               agent saw that selection, or it was stopped before the change and still is
    #   unapplied   the previous selection is in place, and the service runs in a process that cannot
    #               have another one, or it was stopped before the change
    # and nobody has written to the place of the selection since that was recorded,
    # and in both cases every other recorded service runs. Anything else is a hold. Down has each
    # recorded service that ran before and does not run now, in the order to start them. Blocked says
    # that the previous selection or the settings had to come back and the agent is not allowed to write.
    $services = @($Intent.services)
    $verdict = @{ Is = $Seen.Is; Down = @(); Reason = ''; Idle = $false }
    $state = $Seen['State']; $unknown = $false; $mainDown = $false; $left = $false
    if ($services.Count) {
        $main = $services[-1]; $process = 0
        try {
            $run = Get-WorkerServiceRun $main.name
            $verdict.Idle = Test-WorkerServiceIdle $Intent $run
            if ($run.State -cin @('Running','Start Pending') -and (Test-WorkerServiceStable $main.name $Clock)) { $process = [int](Get-WorkerServiceRun $main.name).Process }
        } catch { $unknown = $true }
        $mainDown = !$verdict.Idle -and $process -le 0
        $verdict.Down = @(if ($mainDown) { $main.name }
            for ($i = $services.Count - 2; $i -ge 0; $i--) {
                try { if ((Get-WorkerServiceRun $services[$i].name).State -cne 'Running') { $services[$i].name } } catch { $unknown = $true; $services[$i].name }
            })
        $again = $Seen
        if ($verdict.Is -cin @('old','new')) {
            # That took time. The selection has to be the same after it.
            $again = & $Look
            if ($again.Is -cne $verdict.Is) { $verdict.Is = if ($again.Is -ceq 'unreadable') { 'unreadable' } else { 'changed' } }
            $state = $again['State']
        }
        $before = if ($verdict.Is -ceq 'old') { $Intent['stale'] } else { $Intent['selected'] }
        $left = !$verdict.Idle -and $verdict.Is -cin @('old','new') -and (!(Test-WorkerServiceProof $Intent $again) -or ($before -gt 0 -and $process -eq $before))
    }
    $stopping = @($services | Where-Object { $_['state'] -ceq 'stopping' -and $_.name -cin $verdict.Down }).Count -gt 0
    $verdict.Reason = $(
        if ($verdict.Is -ceq 'unreadable' -or ($unknown -and $verdict.Is -cne 'changed')) { 'binding_service_unreadable' }
        elseif ($verdict.Is -ceq 'changed') { 'binding_service_changed' }
        elseif ($verdict.Is -ceq 'parts') { 'binding_service_not_restored' }
        elseif ($mainDown -and $main['state'] -ceq 'stopping') { 'binding_service_stop_uncertain' }
        elseif ($mainDown) { 'binding_service_down' }
        elseif ($verdict.Down.Count) { if ($stopping) { 'binding_service_stop_uncertain' } else { 'binding_service_dependents' } }
        elseif ($left) { 'binding_service_restart_left' }
        else {
            $kept = try { (Read-WorkerServiceSettings $state) -ceq $Intent.settings } catch { $false }
            if (!$kept) { 'binding_service_settings_changed' }
        })
    $verdict.Reason = [string]$verdict.Reason
    if ($Blocked -and $verdict.Reason -and ($verdict.Is -cin @('new','parts') -or $verdict.Reason -ceq 'binding_service_settings_changed')) { $verdict.Reason = 'binding_service_blocked' }
    return $verdict
}
function Complete-WorkerServiceChange($Journal, $Intent, $Clock, [bool] $MayStop, $Context, [bool] $Wrote = $false) {
    # Takes a recorded change as far as it can. '' when it is applied, else why not. Whether it is over
    # is decided in one place at the end. Without $MayStop no running service is stopped. A selection is
    # written only if $Context allows it at that moment. Starting what the agent stopped needs no permission.
    # $Wrote: the new selection was written in this run.
    if ($Intent.binding.kind -ceq 'nps') { return (Complete-WorkerNpsChange $Journal $Intent $Clock $Wrote) }
    if ($Intent.binding.kind -ceq 'exchange') { return (Complete-WorkerExchangeChange $Journal $Intent $Clock $Context) }
    $services = @($Intent.services)
    $asked = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $look = { try { $now = Read-WorkerServiceState $Intent.binding $Intent.from; @{ Is = Compare-WorkerServiceState $Intent $now.Facts; State = $now } } catch { @{ Is = 'unreadable' } } }
    $seen = & $look
    $reason = 'binding_service_set_failed'
    $back = $seen.Is -cin @('old','parts'); $started = $false; $blocked = $false
    if ($seen.Is -ceq 'new' -and $services.Count) {
        if (!(Test-WorkerServiceProof $Intent $seen)) {
            # Only a process that comes after this one is sure to have read the new selection.
            try { $process = [int](Get-WorkerServiceRun $services[-1].name).Process } catch { $process = -1 }
            if ($process -ge 0) { Add-WorkerServiceEvent $Journal @{ phase = 'service_selected'; id = $Intent.id; binding = $Intent.binding; process = $process; stamp = [string]$seen.State['Stamp'] } }
        }
        if (Test-WorkerServiceProof $Intent $seen) {
            $result = Restart-WorkerServices $Journal $Intent $Clock $MayStop $asked $Context
            $started = !$result
            # The process from before the change has the previous selection, so that one can come back
            # without a restart. Of any other process it is not known which one it read.
            $back = $result -cin @('down','refused','stopped') -or ($result -ceq 'left' -and $Intent.selected -eq $services[-1].process)
            if ($result -ceq 'down') { $reason = 'binding_service_restored' } elseif ($result -ceq 'refused') { $reason = 'binding_service_stop_refused' }
        }
    }
    if ($back) {
        # Back to the state before the change. The service comes first here, not the lease.
        if ($seen.Is -cne 'old') {
            $blocked = !(Test-WorkerServiceWrite $Context $Intent.binding)
            if (!$blocked) {
                $Wrote = $true
                try { Write-WorkerServiceState (Read-WorkerExpectedState $Intent.binding $seen.State.Facts $Intent.from) $Intent.from -Return } catch { }
                $seen = & $look
            }
        }
        if ($seen.Is -ceq 'old') {
            if (!(Test-WorkerServiceProof $Intent $seen)) {
                # A process that started while another selection was in place can hold it.
                $stale = 0
                if ($services.Count -and ($Intent['touched'] -or $Intent.stamp -cne [string]$seen.State['Stamp'])) {
                    try { $stale = [int](Get-WorkerServiceRun $services[-1].name).Process } catch { $stale = -1 }
                    if ($stale -eq $services[-1].process) { $stale = 0 }
                }
                if ($stale -ge 0) { Add-WorkerServiceEvent $Journal @{ phase = 'service_back'; id = $Intent.id; binding = $Intent.binding; stale = $stale; stamp = [string]$seen.State['Stamp'] } }
            }
            if (Test-WorkerServiceProof $Intent $seen) { [void](Restart-WorkerServices $Journal $Intent $Clock $MayStop $asked $Context); $started = $true }
        }
    }
    # Whatever is selected, what the agent stopped itself does not stay down.
    if (!$started) { Start-WorkerStoppedServices $Journal $Intent $Clock $asked }
    if ($seen.Is -cin @('old','new') -and (Restore-WorkerServiceSettings $Journal $Intent $seen.State $Wrote $Context)) { $blocked = $true }
    # A registration has its settings only since then, so the state is read again.
    if ($Intent.binding.kind -ceq 'reporting_services') { $seen = & $look }
    $verdict = Get-WorkerServiceVerdict $Intent $seen $Clock $look $blocked
    if ($verdict.Reason) {
        Set-WorkerServiceHold $Journal $Intent $Clock $verdict.Reason $verdict.Down
        return Get-WorkerServiceHoldReason $Intent
    }
    $applied = $verdict.Is -ceq 'new'
    Add-WorkerServiceEvent $Journal @{ phase = 'service_closed'; id = $Intent.id; binding = $Intent.binding; outcome = $(if ($applied) { 'applied' } else { 'unapplied' }) }
    try { [IO.File]::Delete((Get-WorkerServiceSettingsPath $Journal $Intent.binding)) } catch { } # The operation ID makes it useless.
    Remove-WorkerUnusedRights $Journal $Clock
    if ($applied) {
        if ($verdict.Idle) { Write-WorkerLog @{ Directory = $Journal.Directory; Clock = $Clock } 'service_next_start' $services[-1].name }
        if (@($Intent.to | Where-Object { $_ -clike 'comm=*' -and $_ -cnotin $Intent.from }).Count) { Write-WorkerLog @{ Directory = $Journal.Directory; Clock = $Clock } 'adfs_communications_changed' }
        return ''
    }
    return $(if ($verdict.Idle) { 'binding_service_set_failed' } else { $reason })
}
function Repair-WorkerServiceChanges($Journal, $Clock) {
    # The start of the agent, before it has spoken to the console. It can start what the agent had
    # stopped. It never stops a service, and never writes a selection or a setting: Resume-WorkerServiceChanges does.
    try { foreach ($intent in @(Get-WorkerServiceIntents $Journal -Kind service)) { [void](Complete-WorkerServiceChange $Journal $intent $Clock $false $null) } } finally { Close-WorkerExchange }
    Remove-WorkerUnusedRights $Journal $Clock
}
function Get-WorkerBlockedChanges($Journal, $Context) {
    # Changes that were held only because the agent was not allowed to write, and now it is. Exchange starts later than
    # the agent after a restart of the computer, and its ports follow later still. So a change that waits for one of them
    # is asked again too, but not at every poll: one look takes some seconds of its server.
    $late = {
        if ($_.binding.kind -cne 'exchange' -or $_['held'] -cnotin @('binding_exchange_unreadable','binding_service_not_restored','binding_exchange_not_back') -or
            (& $Context.Clock.Elapsed) -lt [double]$Journal['ExchangeNext']) { return $false }
        try { (Get-WorkerLocalService 'MSExchangeFrontEndTransport').Status -eq 'Running' } catch { $false }
    }
    return @(Get-WorkerServiceIntents $Journal -Kind service | Where-Object { ($_['held'] -ceq 'binding_service_blocked' -or (& $late)) -and (Test-WorkerServiceWrite $Context $_.binding) })
}
function Resume-WorkerServiceChanges($Journal, $Context) {
    # After the console has said the mode and the roles. No running service is stopped here either.
    Sync-WorkerServiceIntents $Journal
    foreach ($intent in @(Get-WorkerBlockedChanges $Journal $Context)) {
        [void](Complete-WorkerServiceChange $Journal $intent $Context.Clock $false $Context)
        if ($intent.binding.kind -ceq 'exchange') { $Journal['ExchangeNext'] = (& $Context.Clock.Elapsed) + 120 }
    }
}
function Assert-WorkerServiceSettled($Journal, $Binding, [switch] $Complete, [bool] $MayStop = $false, $Context = $null) {
    # An open change of this service blocks it with its reason. Only a delivery (-Complete) tries again.
    # An import of Network Policy Server replaces the whole configuration, so there the open change of one
    # policy blocks a delivery to every other one too.
    Assert-WorkerServiceRecord $Journal $Binding
    Sync-WorkerServiceIntents $Journal
    $key = Get-WorkerBindingKey $Binding
    $nps = $Binding.kind -ceq 'nps'
    if ($Journal.RoleBindIntents.ContainsKey($key)) {
        $intent = $Journal.RoleBindIntents[$key]
        if ($Complete) { [void](Complete-WorkerServiceChange $Journal $intent $Context.Clock $MayStop $Context) }
        if ($Journal.RoleBindIntents.ContainsKey($key)) { throw $(if ($intent['held']) { Get-WorkerServiceHoldReason $intent } elseif ($nps) { 'binding_nps_held:' + $Binding.params.policy } else { 'binding_service_unfinished' }) }
    }
    if ($Complete -and $nps) {
        foreach ($open in @(Get-WorkerServiceIntents $Journal -Kind service)) { if ($open.binding.kind -ceq 'nps') { throw ('binding_nps_held:' + $open.binding.params.policy) } }
    }
}
function Get-WorkerMissingReader($State, $Certificate) {
    # The identity that has no right on this key yet, else ''. Only a right that the agent gives can be
    # taken back later, so it is recorded before it is given.
    $reader = Get-WorkerServiceReader $State
    try { if ($reader -cne '' -and @(Get-WorkerKeyFileRules (Get-WorkerKeyFile $Certificate) $reader).Count) { return '' } } catch { throw 'binding_service_key' }
    return $reader
}
function Confirm-WorkerServiceSelection($Journal, [string] $Id, $Binding, $Certificate, [string] $Fingerprint, [bool] $Rollback, [scriptblock] $MayWrite, $Clock) {
    # The certificate is selected already. All places show it, and the service can read its key. Somebody
    # else can have selected it, so it has to meet the same requirements as a new selection.
    if ($Binding.kind -ceq 'nps') {
        if (!$Rollback) { Assert-WorkerNpsCertificate $Certificate }
        Confirm-WorkerNpsSelection $Binding $Certificate $Clock
        return
    }
    $state = Read-WorkerServiceState $Binding
    if ($state['Problem']) { throw $state.Problem }
    if ($Rollback) { return }
    if ($state.Kind -ceq 'sql_server') {
        if ((Get-WorkerSqlTopology $state) -ceq 'cluster') { throw 'binding_sql_clustered' }
        Assert-WorkerSqlCertificate $Certificate
    }
    $reader = Get-WorkerMissingReader $state $Certificate
    & $MayWrite
    if ($reader -cne '') { Add-WorkerServiceEvent $Journal @{ phase = 'service_right'; id = $Id; binding = $Binding; leaf = $Fingerprint; reader = $reader } }
    Grant-WorkerServiceKeyRead $(if ($reader -cne '') { $reader } else { Get-WorkerServiceReader $state }) $Certificate $MayWrite
}
function Assert-WorkerSqlCertificate($Certificate) {
    # SQL Server does not start with a certificate that meets only some of its requirements.
    if (!(Test-WorkerClassicKey $Certificate)) { throw 'binding_service_key_type' }
    # A certificate without a list of uses is enough for other services, not for this one.
    if ($null -eq $Certificate.Extensions['2.5.29.37']) { throw 'binding_certificate_usage' }
}
function Assert-WorkerServiceChange($State, $Change, [scriptblock] $TimeLeft) {
    # Everything that can refuse the change is read here, before the first write. The certificate that
    # the service used before is not judged again.
    if ((& $TimeLeft) -lt 75) { throw 'lease_expired' }
    switch -CaseSensitive ($State.Kind) {
        'sql_server' {
            $State.Topology = Get-WorkerSqlTopology $State
            # A failover cluster keeps its own copy of the setting and moves the instance by itself.
            if ($State.Topology -ceq 'cluster') { throw 'binding_sql_clustered' }
            if ($State.Topology -ceq 'unknown' -and $Change.MayRestart) { throw 'binding_sql_topology_unknown' }
            if (!$Change.Rollback) { Assert-WorkerSqlCertificate $Change.Certificate }
        }
        { $_ -cin @('reporting_services','wmsvc') } { Assert-WorkerHttpSysOwnership $State $Change.Binding $TimeLeft }
        { $_ -cin @('adfs','wap') } {
            if (!$Change.Rollback) { Assert-WorkerFederationNames $State $Change.Certificate $Change.Certificates }
            if ($_ -ceq 'wap') { return }
            $thumbprint = ConvertTo-WorkerHex $Change.Certificate.GetCertHash()
            if ($State.Communications -and !$Change.Rollback) { Assert-WorkerAdfsCommunications $State $thumbprint }
            else { $null = Assert-WorkerAdfsReady $State.Nodes $thumbprint }
        }
        'nps' { Assert-WorkerNpsChange $State $Change }
    }
}
function Invoke-WorkerServiceChange($Journal, $Change, [scriptblock] $MayWrite, [scriptblock] $TimeLeft, $Context) {
    if ($Change.Binding.kind -ceq 'exchange') { Invoke-WorkerExchangeChange $Journal $Change $MayWrite $TimeLeft $Context; return }
    $clock = $Context.Clock; $binding = $Change.Binding; $certificate = $Change.Certificate
    $state = Read-WorkerServiceState $binding
    if ($state['Problem']) { throw $state.Problem }
    Assert-WorkerPriorHash $Change.Certificates $state.Hash $Change.Previous
    Assert-WorkerServiceChange $state $Change $TimeLeft
    $settings = Read-WorkerServiceSettings $state
    # A restart would fail an availability group over. The operator restarts its nodes in turn.
    $services = @(if ($Change.MayRestart -and $state['Service'] -and $state.Topology -ceq 'single') { Get-WorkerRestartPlan $state.Service })
    $reader = if ($Change.Rollback) { '' } else { Get-WorkerServiceReader $state }
    $grant = if ($Change.Rollback) { '' } else { Get-WorkerMissingReader $state $certificate }
    $goal = [string[]]@(if ($state['Goal']) { $state.Goal } else { Get-WorkerServiceGoal $state.Facts (ConvertTo-WorkerHex $certificate.GetCertHash()) })
    & $MayWrite
    Save-WorkerServiceSettings $Journal $Change.Id $binding $state
    Add-WorkerServiceEvent $Journal @{ phase = 'service_intent'; id = $Change.Id; binding = $binding; previous = $Change.Previous; written = $Change.Written
        from = $state.Facts; to = $goal; settings = $settings; grant = $grant; services = $services; stamp = [string]$state['Stamp'] }
    $intent = $Journal.RoleBindIntents[(Get-WorkerBindingKey $binding)]
    $failure = ''
    try {
        if (!$Change.Rollback) { Grant-WorkerServiceKeyRead $reader $certificate $MayWrite }
        & $MayWrite
        if ($services.Count) { Add-WorkerServiceEvent $Journal @{ phase = 'service_writing'; id = $intent.id; binding = $binding } }
        $state = Read-WorkerExpectedState $binding $state.Facts $state.Facts
        # The local block can arrive at any time.
        if (!(Test-WorkerServiceWrite $Context $binding)) { throw 'worker_role_consent_required' }
        # Reading every server of a farm takes time of the lease too.
        Assert-WorkerServiceTime $TimeLeft (Get-WorkerServiceWriteTime $state)
    } catch {
        # Nothing was written to the service, so whatever it shows now is not this change.
        $failure = if ($_.TargetObject -is [string]) { $_.TargetObject } else { 'binding_service_key' }
        if ($failure -ceq 'journal_fault') { throw }
        Add-WorkerServiceEvent $Journal @{ phase = 'service_closed'; id = $intent.id; binding = $binding; outcome = 'unapplied' }
        Remove-WorkerUnusedRights $Journal $clock
    }
    if ($failure) { throw $failure }
    # Only what the service shows afterwards counts, not how the call ended. A cause that the agent
    # found itself replaces the general one when nothing is left of the change.
    $cause = ''
    try { Write-WorkerServiceState $state $goal -Return:$Change.Rollback -TimeLeft $TimeLeft } catch { if ($_.TargetObject -is [string] -and $_.TargetObject -cmatch '\A(?:binding_(?:adfs|nps)_.+|binding_service_key_type|lease_expired)\z') { $cause = $_.TargetObject } }
    $reason = Complete-WorkerServiceChange $Journal $intent $clock $true $Context $true
    if ($reason -cin @('binding_service_set_failed','binding_nps_not_applied') -and $cause) { throw $cause }
    if ($reason) { throw $reason }
}
