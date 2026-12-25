BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Clock.ps1"
    . "$base/Wire.ps1"
    . "$base/State.ps1"
    . "$base/Windows.ps1"
    . "$base/Agent.ps1"
    Initialize-WorkerTls

    $script:app = '7f3c1a52-0b6e-4d18-9c47-2a5d8e6b9f10'
    $script:otherApp = '11111111-2222-4333-8444-555555555555'
    function New-AppLeaf([byte] $Number) {
        $hash = [byte[]]::new(20)
        $hash[0] = $Number
        $leaf = [pscustomobject]@{
            RawData = [byte[]]@($Number); HasPrivateKey = $true; Hash = $hash
            Thumbprint = [BitConverter]::ToString($hash).Replace('-', '')
        }
        $leaf | Add-Member ScriptMethod GetCertHash { return ,$this.Hash }
        $leaf | Add-Member ScriptMethod Dispose {}
        return $leaf
    }
    function New-AppEntry($Leaf, [string] $Name = '0.0.0.0', [int] $Port = 8443, [string] $Mode = 'ip', [string] $Owner = $script:app) {
        [pscustomobject]@{ Mode = $Mode; Name = $Name; Port = $Port; AppId = $Owner; Store = 'MY'; Policy = 'same'; Extended = $null; Settings = 'ext'; Found = $true; Hash = $Leaf.GetCertHash() }
    }
    function Invoke-AppLease([string] $Id, $Operation) {
        $json = ConvertTo-Json -Compress -Depth 8 @{ id = $Id; lease = 'lease_test'; lease_seconds = 120; operation = $Operation }
        $lease = ConvertFrom-WorkerJson ($script:WorkerUtf8.GetBytes($json))
        Assert-WorkerLease $lease
        return New-WorkerLeaseReport $ctx $journal $lease 120
    }
    function Invoke-AppBind([string] $Id, [string] $Before, [string] $After) {
        return Invoke-AppLease $Id @{ kind = 'bind'; binding = $binding; previous = $Before; fingerprint = $After }
    }
    function Read-AppBinding { return Invoke-AppLease ('op_read_' + [Guid]::NewGuid().ToString('N')) @{ kind = 'read_binding'; binding = $binding } }
    function New-AppIis([string] $Selector, [int] $Flags) {
        $manager = [pscustomobject]@{ Sites = @([pscustomobject]@{ Name = 'Site'; Bindings = @(
            [pscustomobject]@{ Protocol = 'https'; BindingInformation = $Selector; SslFlags = $Flags }) }) }
        $manager | Add-Member ScriptMethod Dispose {}
        return $manager
    }
}

Describe 'The certificate of another application on HTTP.sys' {
    BeforeEach {
        $directory = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        [void][IO.Directory]::CreateDirectory($directory)
        Save-WorkerRoleConsent $directory
        $ctx = New-WorkerContext $directory $null $null @{ Elapsed = { 0.0 }; Utc = { [datetime]'2026-12-10T00:00:00Z' } }
        $ctx.ReadOnly = $false
        $ctx.FailureReason = $true
        $journal = Open-WorkerJournal $directory
        $binding = @{ kind = 'http_sys_app'; params = @{ address = '0.0.0.0'; port = '8443'; app_id = $script:app } }
        $script:old = New-AppLeaf 1
        $script:new = New-AppLeaf 2
        $script:foreign = New-AppLeaf 3
        $oldFp = Get-WorkerSha256 $script:old.RawData
        $newFp = Get-WorkerSha256 $script:new.RawData
        $journal.Imported[$newFp] = @{ Key = 'test-key' }
        $script:entries = @(
            (New-AppEntry $script:old),
            (New-AppEntry $script:foreign '0.0.0.0' 9443),
            (New-AppEntry $script:foreign '192.0.2.9' 8443 'ip' $script:otherApp),
            (New-AppEntry $script:foreign 'other.example.test' 8443 'sni' $script:otherApp)
        )
        $script:after = {}
        $script:refusal = ''
        Mock Get-WorkerCertificates { $script:old; $script:new; $script:foreign }
        Mock Get-WorkerLoggingPolicy { @{} }
        Mock Get-WorkerLoggingRefusal { '' }
        Mock Test-WorkerDeliveryKey { $true }
        Mock Assert-WorkerServingCertificate {}
        Mock Assert-WorkerCertificateValidity {}
        Mock Assert-WorkerKeyMatch {}
        Mock Get-WorkerGatewayState { @{ Present = $false } }
        Mock Get-Service { }
        Mock Get-WorkerLocalService { $null }
        Mock Get-WorkerRegistryNames { $null }
        Mock Get-WorkerRegistryValue { $null }
        Mock Get-WorkerHttpSysPortEntries { foreach ($entry in $script:entries) { if ($entry.Port -eq $Port) { $entry.PSObject.Copy() } } }
        # Settings is what HTTP.sys would hold; the code only sees it through this reader.
        Mock Read-WorkerHttpSysExtended {
            $row = @($script:entries | Where-Object { $_.Mode -ceq $Mode -and $_.Name -ceq $Name -and $_.Port -eq $Port })
            if ($row.Count -ne 1 -or $row[0].Settings -ceq 'unreadable') { throw 'binding_http_sys_extended_unreadable' }
            return $row[0].Settings
        }
        Mock Set-WorkerHttpSysAppEntry {
            foreach ($row in $script:entries) { if ($row.Mode -ceq $Entry.Mode -and $row.Name -ceq $Entry.Name -and $row.Port -eq $Entry.Port) { $row.Hash = $Hash } }
            . $script:after
        }
    }

    It 'delivers to and restores <name> without touching another entry' -ForEach @(
        @{ name = 'an IPv4 wildcard'; mode = 'ip'; entry = '0.0.0.0'; address = '0.0.0.0' }
        @{ name = 'an IPv6 address'; mode = 'ip'; entry = '2001:db8::5'; address = '2001:db8::5' }
        @{ name = 'a host name'; mode = 'sni'; entry = 'App.Example.Test'; address = 'app.example.test' }
    ) {
        $script:entries[0] = New-AppEntry $script:old $entry 8443 $mode
        $binding.params.address = $address
        $neighbours = ConvertTo-Json -Depth 4 $script:entries[1..3]
        (Read-AppBinding).result.fingerprint | Should -BeExactly $oldFp
        (Invoke-AppBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
        (ConvertTo-WorkerHex $script:entries[0].Hash) | Should -BeExactly (ConvertTo-WorkerHex $script:new.Hash)
        # A repeated delivery proves the state again and writes nothing.
        (Invoke-AppBind 'op_again' $newFp $newFp).status | Should -BeExactly 'ok'
        Should -Invoke Set-WorkerHttpSysAppEntry -Times 1 -Exactly
        $journal = Open-WorkerJournal $directory
        $journal.RoleBindIntents.Count | Should -Be 0
        (Invoke-AppBind 'op_restore' $newFp $oldFp).status | Should -BeExactly 'ok'
        (Read-AppBinding).result.fingerprint | Should -BeExactly $oldFp
        ConvertTo-Json -Depth 4 $script:entries[1..3] | Should -BeExactly $neighbours
    }

    It 'refuses when <what>, before a write' -ForEach @(
        @{ what = 'there is no such entry'; reason = 'binding_http_sys_app_missing'; change = { $binding.params.port = '8444' } }
        @{ what = 'only a host name entry matches the port'; reason = 'binding_http_sys_app_missing'; change = { $binding.params.address = 'none.example.test' } }
        @{ what = 'another application owns the entry'; reason = 'binding_http_sys_app_missing'; change = { $script:entries[0].AppId = $script:otherApp } }
        @{ what = 'the entry uses another store'; reason = 'binding_other_store'; change = { $script:entries[0].Store = 'WebHosting' } }
        @{ what = 'the application ID is that of IIS'; reason = 'binding_http_sys_app_reserved'; change = { $binding.params.app_id = $script:WorkerIisAppId; $script:entries[0].AppId = $script:WorkerIisAppId } }
        @{ what = 'the application ID is that of AD FS'; reason = 'binding_http_sys_app_reserved'; change = { $binding.params.app_id = '5d89a20c-beab-4389-9447-324788eb944a' } }
        @{ what = 'an IIS binding uses the same endpoint'; reason = 'binding_http_sys_app_reserved'; change = {
            Mock Get-Service { [pscustomobject]@{ Name = 'W3SVC'; Status = 'Running' } }; Mock Open-WorkerIis { New-AppIis '192.0.2.4:8443:' 0 } } }
        @{ what = 'RD Gateway uses the port'; reason = 'binding_http_sys_app_reserved'; change = {
            Mock Get-WorkerGatewayState { @{ Present = $true; Configured = $true } }; Mock Get-WorkerGatewayPorts { @{ Http = 8443; Rpc = 444 } } } }
        @{ what = 'the IIS management service uses the port'; reason = 'binding_http_sys_app_reserved'; change = {
            Mock Get-WorkerLocalService { [pscustomobject]@{ Name = $Name } } -ParameterFilter { $Name -ceq 'WMSvc' }; Mock Get-WorkerRegistryValue { 8443 } } }
        @{ what = 'Reporting Services uses the port'; reason = 'binding_http_sys_app_reserved'; change = {
            Mock Get-WorkerRegistryNames { 'SSRS' }; Mock Get-WorkerReportServerBindings { @{ Port = 8443 } } } }
        @{ what = 'the Reporting Services ports cannot be read'; reason = 'binding_http_sys_unreadable'; change = {
            Mock Get-WorkerRegistryNames { 'SSRS' }; Mock Get-WorkerReportServerBindings { throw 'operation_failed' } } }
        @{ what = 'Reporting Services 2017 or later uses the port'; reason = 'binding_http_sys_app_reserved'; change = {
            Mock Get-WorkerLocalService { [pscustomobject]@{ Name = $Name; Status = 'Running' } } -ParameterFilter { $Name -ceq 'SQLServerReportingServices' }
            Mock Get-WorkerReportServerBindings { @{ Port = 8443 } } } }
        @{ what = 'Power BI Report Server uses the port'; reason = 'binding_http_sys_app_reserved'; change = {
            Mock Get-WorkerLocalService { [pscustomobject]@{ Name = $Name; Status = 'Stopped' } } -ParameterFilter { $Name -ceq 'PowerBIReportServer' }
            Mock Get-WorkerReportServerBindings { @{ Port = 8443 } } } }
        @{ what = 'the Power BI Report Server service query fails'; reason = 'binding_http_sys_unreadable'; change = {
            Mock Get-WorkerLocalService { throw 'access denied' } -ParameterFilter { $Name -ceq 'PowerBIReportServer' } } }
        @{ what = 'a WinRM listener uses the port'; reason = 'binding_http_sys_app_reserved'; change = {
            Mock Get-WorkerLocalService { [pscustomobject]@{ Name = $Name; Status = 'Running' } } -ParameterFilter { $Name -ceq 'WinRM' }
            Mock Get-WorkerLocalHttpsListeners { [pscustomobject]@{ Address = '*'; Port = '8443' } } } }
        @{ what = 'a listener of the stopped WinRM service uses the port'; reason = 'binding_http_sys_app_reserved'; change = {
            Mock Get-WorkerLocalService { [pscustomobject]@{ Name = $Name; Status = 'Stopped' } } -ParameterFilter { $Name -ceq 'WinRM' }
            Mock Get-WorkerRegistryNames { '*+HTTP'; 'IP:192.0.2.4+HTTPS' } -ParameterFilter { $Path -like '*WSMAN\Listener' }
            Mock Get-WorkerRegistryValue { 8443 } -ParameterFilter { $Path -like '*WSMAN\Listener\IP:192.0.2.4+HTTPS' -and $Name -ceq 'Port' } } }
        @{ what = 'the WinRM listeners cannot be read'; reason = 'binding_http_sys_unreadable'; change = {
            Mock Get-WorkerLocalService { [pscustomobject]@{ Name = $Name; Status = 'Running' } } -ParameterFilter { $Name -ceq 'WinRM' }
            Mock Get-WorkerLocalHttpsListeners { throw 'access denied' } } }
        @{ what = 'the IIS and remote access services cannot be queried'; reason = 'binding_http_sys_unreadable'; change = {
            Mock Get-Service { Write-Error -Message 'access denied' -ErrorId 'ServiceQueryFailed' } } }
        @{ what = 'the extended settings of the entry cannot be read'; reason = 'binding_http_sys_extended_unreadable'; change = { $script:entries[0].Settings = 'unreadable' } }
        @{ what = 'the extended settings of a neighbour cannot be read'; reason = 'binding_http_sys_extended_unreadable'; change = { $script:entries[3].Settings = 'unreadable' } }
        @{ what = 'the RD Gateway state cannot be read'; reason = 'binding_http_sys_unreadable'; change = { Mock Get-WorkerGatewayState { throw 'binding_role_state_unknown' } } }
    ) {
        . $change
        $report = Invoke-AppBind 'op_deliver' $oldFp $newFp
        $report.status | Should -BeExactly 'failed'
        $report.result.reason | Should -BeExactly $reason
        Should -Invoke Set-WorkerHttpSysAppEntry -Times 0 -Exactly
        [IO.File]::Exists($journal.ServicePath) | Should -BeFalse
    }

    It 'takes a stopped WinRM listener without a port value for the default port: <port>' -ForEach @(
        @{ port = '5986'; reason = 'binding_http_sys_app_reserved' }, @{ port = '8443'; reason = '' }
    ) {
        $script:entries[0] = New-AppEntry $script:old '192.0.2.4' ([int]$port)
        $binding.params.address = '192.0.2.4'; $binding.params.port = $port
        Mock Get-WorkerLocalService { [pscustomobject]@{ Name = $Name; Status = 'Stopped' } } -ParameterFilter { $Name -ceq 'WinRM' }
        Mock Get-WorkerRegistryNames { '*+HTTPS' } -ParameterFilter { $Path -like '*WSMAN\Listener' }
        $report = Invoke-AppBind 'op_deliver' $oldFp $newFp
        $report.status | Should -BeExactly $(if ($reason) { 'failed' } else { 'ok' })
        if ($reason) { $report.result.reason | Should -BeExactly $reason }
    }

    It 'still refuses when a stopped WinRM listener has a port value that is not a number' {
        Mock Get-WorkerLocalService { [pscustomobject]@{ Name = $Name; Status = 'Stopped' } } -ParameterFilter { $Name -ceq 'WinRM' }
        Mock Get-WorkerRegistryNames { '*+HTTPS' } -ParameterFilter { $Path -like '*WSMAN\Listener' }
        Mock Get-WorkerRegistryValue { 'x' } -ParameterFilter { $Path -like '*WSMAN\Listener\*' }
        (Invoke-AppBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_http_sys_unreadable'
    }

    It 'is refused while an IIS hold covers <held>: <blocked>' -ForEach @(
        @{ held = '*'; port = '8443'; blocked = $true }, @{ held = '198.51.100.7'; port = '8443'; blocked = $true }, @{ held = '*'; port = '443'; blocked = $false }
    ) {
        Set-WorkerIisHold $directory @{ ip = $held; port = $port } 'check_not_completed' 'op_iis' ([datetime]'2026-12-10T00:00:00Z')
        $ctx.FailureDetail = $true
        $report = Invoke-AppBind 'op_deliver' $oldFp $newFp
        Should -Invoke Set-WorkerHttpSysAppEntry -Times $(if ($blocked) { 0 } else { 1 }) -Exactly
        if (!$blocked) { $report.status | Should -BeExactly 'ok'; return }
        $report.result.reason | Should -BeExactly 'binding_iis_write_held'
        $report.result.detail | Should -BeExactly ($held + ':8443')
        # Reading stays possible, and the release on the host lets the delivery through.
        (Read-AppBinding).status | Should -BeExactly 'ok'
        Save-WorkerIisHolds $directory @()
        (Invoke-AppBind 'op_released' $oldFp $newFp).status | Should -BeExactly 'ok'
    }

    It 'is refused while the file with the IIS holds cannot be read' {
        [IO.File]::WriteAllText((Join-Path $directory 'holds.json'), '{')
        (Invoke-AppBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_iis_write_held'
        Should -Invoke Set-WorkerHttpSysAppEntry -Times 0 -Exactly
    }

    It 'stops an IIS delivery on <port> while its own change is unsettled: <blocked>' -ForEach @(@{ port = '8443'; blocked = $true }, @{ port = '9443'; blocked = $false }) {
        $script:after = { $script:entries[2].Settings = 'default' }
        (Invoke-AppBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_http_sys_extended_changed'
        Mock Set-WorkerBindingHash { throw 'binding_site_missing' }
        Mock Get-WorkerBindingHash { return ,$script:old.Hash }
        $iis = @{ kind = 'bind'; binding = @{ kind = 'iis'; params = @{ site = 'Site'; ip = '*'; port = $port; hostname = 'site.example.test' } }; previous = $oldFp; fingerprint = $newFp }
        $expected = if ($blocked) { 'binding_http_sys_app_unsettled' } else { 'binding_site_missing' }
        (Invoke-AppLease 'op_iis' $iis).result.reason | Should -BeExactly $expected
        # Once the port is as recorded, the change settles and IIS is free again.
        $script:entries[2].Settings = 'ext'
        (Invoke-AppLease 'op_iis_2' $iis).result.reason | Should -BeExactly 'binding_site_missing'
        (Open-WorkerJournal $directory).RoleBindIntents.Count | Should -Be $(if ($blocked) { 0 } else { 1 })
    }

    It 'delivers with a note on the host when Windows does not return <what>' -ForEach @(
        @{ what = 'a setting of the entry'; row = 0 }, @{ what = 'a setting of a neighbour'; row = 2 }
    ) {
        $script:entries[$row].Settings = ('a' * 64) + ':unread=5'
        (Invoke-AppBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
        $log = [IO.File]::ReadAllText((Join-Path $directory 'worker.log'))
        $log | Should -Match 'http_sys_settings_unread:0\.0\.0\.0:8443'
        Get-WorkerEventText 'http_sys_settings_unread:0.0.0.0:8443' | Should -BeLike '*is unknown*Address and port: 0.0.0.0:8443.'
        # One note for each change, none for a read.
        (Read-AppBinding).status | Should -BeExactly 'ok'
        [regex]::Matches([IO.File]::ReadAllText((Join-Path $directory 'worker.log')), 'http_sys_settings_unread').Count | Should -Be 1
    }

    It 'writes no such note when every setting was compared, or when the delivery failed' {
        (Invoke-AppBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
        $script:entries[0].Settings = ('a' * 64) + ':unread=5'
        $script:after = { $script:entries[0].Settings = ('b' * 64) + ':unread=5' }
        (Invoke-AppBind 'op_restore' $newFp $oldFp).result.reason | Should -BeExactly 'binding_http_sys_extended_changed'
        [IO.File]::ReadAllText((Join-Path $directory 'worker.log')) | Should -Not -Match 'http_sys_settings_unread'
    }

    It 'does not take a WinRM listener on <what> for a conflict' -ForEach @(
        @{ what = 'another port'; address = '192.0.2.4'; listener = '*'; used = '5986' }
        @{ what = 'another address'; address = '192.0.2.4'; listener = 'IP:192.0.2.5'; used = '8443' }
        @{ what = 'the port of a host name entry'; address = 'app.example.test'; listener = '*'; used = '8443' }
    ) {
        $script:entries[0] = New-AppEntry $script:old $address 8443 $(if ($address -clike '*.test') { 'sni' } else { 'ip' })
        $binding.params.address = $address
        Mock Get-WorkerLocalService { [pscustomobject]@{ Name = $Name; Status = 'Running' } } -ParameterFilter { $Name -ceq 'WinRM' }
        Mock Get-WorkerLocalHttpsListeners { [pscustomobject]@{ Address = $listener; Port = $used } }
        (Invoke-AppBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
    }

    It 'takes a service that is not installed for absent' {
        Mock Get-Service { Write-Error -Message 'none' -ErrorId 'NoServiceFoundForGivenName,Microsoft.PowerShell.Commands.GetServiceCommand' }
        (Invoke-AppBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
    }

    It 'refuses a wildcard on TCP 443 while SSTP is <state>, but not a host name of its own' -ForEach @(@{ state = 'Running' }, @{ state = 'Stopped' }) {
        $script:entries = @((New-AppEntry $script:old '0.0.0.0' 443), (New-AppEntry $script:old 'app.example.test' 443 'sni'))
        $binding.params.port = '443'
        Mock Get-Service { [pscustomobject]@{ Name = 'RemoteAccess'; Status = $state } }
        Mock Test-Path { $true } -ParameterFilter { $LiteralPath -like '*SstpSvc*' }
        Mock Get-ItemProperty { [pscustomobject]@{ UseHTTPS = 1; Sha256CertificateHash = [byte[]]::new(32) } } -ParameterFilter { $LiteralPath -like '*SstpSvc*' }
        (Invoke-AppBind 'op_wildcard' $oldFp $newFp).result.reason | Should -BeExactly 'binding_http_sys_app_reserved'
        $binding.params.address = 'app.example.test'
        (Invoke-AppBind 'op_name' $oldFp $newFp).status | Should -BeExactly 'ok'
    }

    It 'refuses a host name entry that an IIS SNI binding also uses' {
        $script:entries[0] = New-AppEntry $script:old 'app.example.test' 8443 'sni'
        $binding.params.address = 'app.example.test'
        Mock Get-Service { [pscustomobject]@{ Name = 'W3SVC'; Status = 'Running' } }
        Mock Open-WorkerIis { New-AppIis '*:8443:APP.example.test' 65 }
        (Invoke-AppBind 'op_shared' $oldFp $newFp).result.reason | Should -BeExactly 'binding_http_sys_app_reserved'
        Mock Open-WorkerIis { New-AppIis '*:8443:site.example.test' 1 }
        (Invoke-AppBind 'op_other_site' $oldFp $newFp).status | Should -BeExactly 'ok'
    }

    It 'refuses when the entry no longer has the expected certificate' {
        $script:entries[0].Hash = $script:foreign.Hash
        (Invoke-AppBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_previous_mismatch'
        Should -Invoke Set-WorkerHttpSysAppEntry -Times 0 -Exactly
    }

    It 'leaves no open record when <what>' -ForEach @(
        @{ what = 'the native boundary refuses'; reason = 'binding_http_sys_app_missing'; change = {
            Mock Set-WorkerHttpSysAppEntry { [Vernimp.Windows.HttpSys]::SetAppCertificate($script:app, '0.0.0.0', $false, 8443, $null, $Hash) } } }
        @{ what = 'the write fails and changed nothing'; reason = 'binding_http_sys_app_set_failed'; change = {
            Mock Set-WorkerHttpSysAppEntry { throw 'provider-message-sentinel' } } }
        @{ what = 'the lease ends after the record'; reason = 'binding_failed'; change = {
            Mock Get-WorkerHttpSysAppPortState { $ctx.Clock.Elapsed = { 500.0 }; return ('a' * 64) } } }
    ) {
        . $change
        $report = Invoke-AppBind 'op_deliver' $oldFp $newFp
        $report.status | Should -BeExactly 'failed'
        if ($reason -cne 'binding_failed') { $report.result.reason | Should -BeExactly $reason }
        (ConvertTo-WorkerHex $script:entries[0].Hash) | Should -BeExactly (ConvertTo-WorkerHex $script:old.Hash)
        (Open-WorkerJournal $directory).RoleBindIntents.Count | Should -Be 0
    }

    It 'reports <what> after the write as changed extended settings and holds the port' -ForEach @(
        @{ what = 'lost settings of the entry'; change = { $script:entries[0].Settings = 'default' }; repair = { $script:entries[0].Settings = 'ext' } }
        @{ what = 'unreadable settings of the entry'; change = { $script:entries[0].Settings = 'unreadable' }; repair = { $script:entries[0].Settings = 'ext' } }
        @{ what = 'changed settings of a neighbour'; change = { $script:entries[2].Settings = 'default' }; repair = { $script:entries[2].Settings = 'ext' } }
    ) {
        $script:after = $change
        (Invoke-AppBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_http_sys_extended_changed'
        $script:after = {}
        foreach ($retry in 'op_retry', 'op_retry_2') { (Invoke-AppBind $retry $oldFp $newFp).status | Should -BeExactly 'failed' }
        (Read-AppBinding).status | Should -BeExactly 'failed'
        (Invoke-AppBind 'op_restore' $newFp $oldFp).status | Should -BeExactly 'failed'
        Should -Invoke Set-WorkerHttpSysAppEntry -Times 1 -Exactly
        . $repair
        (Invoke-AppBind 'op_repaired' $oldFp $newFp).status | Should -BeExactly 'ok'
        Should -Invoke Set-WorkerHttpSysAppEntry -Times 1 -Exactly
        (Open-WorkerJournal $directory).RoleBindIntents.Count | Should -Be 0
    }

    It 'reports <what> after the write' -ForEach @(
        @{ what = 'a lost setting'; change = { $script:entries[0].Policy = 'different' } }
        @{ what = 'a changed certificate of another entry'; change = { $script:entries[2].Hash = [byte[]]$script:old.Hash } }
        @{ what = 'a removed entry of another application'; change = { $script:entries = @($script:entries[0..2]) } }
        @{ what = 'an additional entry'; change = { $script:entries += @(New-AppEntry $script:new '::') } }
        @{ what = 'an unchanged certificate'; change = { $script:entries[0].Hash = [byte[]]$script:old.Hash } }
        @{ what = 'a port that cannot be read'; change = { Mock Get-WorkerHttpSysPortEntries { throw 'binding_http_sys_unreadable' } } }
    ) {
        $script:after = $change
        $report = Invoke-AppBind 'op_deliver' $oldFp $newFp
        $report.status | Should -BeExactly 'failed'
        $report.result.reason | Should -BeExactly 'binding_http_sys_app_not_applied'
        # The intent stays, so the next operation decides from what the host shows.
        (Open-WorkerJournal $directory).RoleBindIntents.Count | Should -Be 1
    }

    It 'does not settle a change while <what>, in this process or the next' -ForEach @(
        @{ what = 'a neighbour has another certificate'; change = { $script:entries[2].Hash = [byte[]]$script:old.Hash } }
        @{ what = 'a neighbour is missing'; change = { $script:entries = @($script:entries[0..2]) } }
        @{ what = 'there is an additional entry'; change = { $script:entries += @(New-AppEntry $script:new '::') } }
        @{ what = 'the entry itself is missing'; change = { $script:entries = @($script:entries[1..3]) } }
        @{ what = 'the entry lost a setting'; change = { $script:entries[0].Policy = 'different' } }
    ) {
        $saved = @($script:entries | ForEach-Object { $_.PSObject.Copy() })
        $script:after = $change
        (Invoke-AppBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_http_sys_app_not_applied'
        $script:after = {}
        (Invoke-AppBind 'op_retry' $oldFp $newFp).result.reason | Should -BeExactly 'binding_http_sys_app_unsettled'
        $journal = Open-WorkerJournal $directory
        $journal.Imported[$newFp] = @{ Key = 'test-key' }
        (Invoke-AppBind 'op_retry_2' $oldFp $newFp).result.reason | Should -BeExactly 'binding_http_sys_app_unsettled'
        (Invoke-AppBind 'op_same' $newFp $newFp).result.reason | Should -BeExactly 'binding_http_sys_app_unsettled'
        (Read-AppBinding).result.reason | Should -BeExactly 'binding_http_sys_app_unsettled'
        Should -Invoke Set-WorkerHttpSysAppEntry -Times 1 -Exactly
        # Repaired by the operator: the port is as recorded, with the new certificate.
        $saved[0].Hash = [byte[]]$script:new.Hash
        $script:entries = $saved
        (Invoke-AppBind 'op_repaired' $oldFp $newFp).status | Should -BeExactly 'ok'
        (Open-WorkerJournal $directory).RoleBindIntents.Count | Should -Be 0
        (Invoke-AppBind 'op_restore' $newFp $oldFp).status | Should -BeExactly 'ok'
    }

    It 'also holds another registration of the same port, but no other port' {
        $other = @{ kind = 'http_sys_app'; params = @{ address = '192.0.2.9'; port = '8443'; app_id = $script:otherApp } }
        $foreignFp = Get-WorkerSha256 $script:foreign.RawData
        $script:after = { $script:entries[3].Hash = [byte[]]$script:old.Hash }
        (Invoke-AppBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'failed'
        $script:after = {}
        $binding = $other
        (Invoke-AppBind 'op_neighbour' $foreignFp $newFp).result.reason | Should -BeExactly 'binding_http_sys_app_unsettled'
        $binding = @{ kind = 'http_sys_app'; params = @{ address = '0.0.0.0'; port = '9443'; app_id = $script:app } }
        (Invoke-AppBind 'op_other_port' $foreignFp $newFp).status | Should -BeExactly 'ok'
    }

    It 'settles a write whose answer was lost, and only with the port as recorded' {
        $script:after = { throw 'provider-message-sentinel' }
        (Invoke-AppBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_http_sys_app_set_failed'
        [IO.File]::ReadAllText($journal.ServicePath) | Should -Not -Match 'sentinel'
        $journal = Open-WorkerJournal $directory
        $journal.Imported[$newFp] = @{ Key = 'test-key' }
        $journal.RoleBindIntents.Count | Should -Be 1
        $script:entries[0].Policy = 'different'
        (Read-AppBinding).result.reason | Should -BeExactly 'binding_http_sys_app_unsettled'
        $script:entries[0].Policy = 'same'
        (Invoke-AppBind 'op_retry' $oldFp $newFp).status | Should -BeExactly 'ok'
        Should -Invoke Set-WorkerHttpSysAppEntry -Times 1 -Exactly
        (Open-WorkerJournal $directory).RoleBindIntents.Count | Should -Be 0
    }

    It 'closes the record of a write that never happened' {
        # The process ended between the record and the write.
        $entries = @(Read-WorkerHttpSysAppPort $binding.params)
        $scope = Get-WorkerHttpSysAppPortState $entries $entries[0]
        [void]$journal.Seen.Add('op_crashed')
        Add-WorkerJournal $journal @{ phase = 'intent'; id = 'op_crashed' }
        Add-WorkerRoleEvent $journal @{ phase = 'bind_intent'; id = 'op_crashed'; binding = $binding; previous = $oldFp; written = $newFp; scope = $scope }
        (Read-AppBinding).result.fingerprint | Should -BeExactly $oldFp
        $stored = Open-WorkerJournal $directory
        $stored.RoleBindIntents.Count | Should -Be 0
        $stored.Written.Count | Should -Be 0
        (Invoke-AppBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
    }

    It 'takes over a record that the administrator cleared, without a restart' {
        $script:after = { $script:entries = @($script:entries[0..2]) }
        (Invoke-AppBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'failed'
        $script:after = {}
        Mock Write-Host { }
        Mock Test-WorkerInputRedirected { $true }
        { Clear-WorkerHttpSysAppIntents $ctx { 'CLEAR' } } | Should -Throw 'worker_hold_no_console'
        Mock Test-WorkerInputRedirected { $false }
        { Clear-WorkerHttpSysAppIntents $ctx { 'clear' } } | Should -Throw 'worker_hold_clear_cancelled'
        $held = Open-WorkerOperationLock $directory
        try { { Clear-WorkerHttpSysAppIntents $ctx { 'CLEAR' } } | Should -Throw 'worker_hold_busy' } finally { $held.Dispose() }
        (Read-AppBinding).result.reason | Should -BeExactly 'binding_http_sys_app_unsettled'
        Clear-WorkerHttpSysAppIntents $ctx { 'CLEAR' } | Should -BeExactly '0.0.0.0:8443'
        Should -Invoke Write-Host -ParameterFilter { "$Object" -clike "*$newFp*$oldFp*" }
        # Both certificates stay protected against a new key, as after a write.
        foreach ($fp in $oldFp, $newFp) { Test-WorkerRoleLeafRecorded (Open-WorkerJournal $directory) $fp | Should -BeTrue }
        $journal.RoleBindIntents.Count | Should -Be 1
        (Read-AppBinding).result.fingerprint | Should -BeExactly $newFp
        $journal.RoleBindIntents.Count | Should -Be 0
        (Invoke-AppBind 'op_restore' $newFp $oldFp).status | Should -BeExactly 'ok'
        Clear-WorkerHttpSysAppIntents $ctx { throw 'not asked' } | Should -BeNullOrEmpty
    }

    It 'fetches no new agent and accepts no older release while a change is open' {
        Test-WorkerAgentUpdateBlocked $journal | Should -BeFalse
        $script:after = { $script:entries = @($script:entries[0..2]) }
        (Invoke-AppBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'failed'
        Test-WorkerAgentUpdateBlocked $journal | Should -BeTrue
        Mock Test-WorkerInputRedirected { $false }
        Mock Write-Host { }
        $null = Clear-WorkerHttpSysAppIntents $ctx { 'CLEAR' }
        Test-WorkerAgentUpdateBlocked $journal | Should -BeFalse
    }

    It 'passes on the reason of a refusal at the native boundary' {
        Mock Set-WorkerHttpSysAppEntry { [Vernimp.Windows.HttpSys]::SetAppCertificate($script:WorkerIisAppId, '0.0.0.0', $false, 8443, $null, $Hash) }
        (Invoke-AppBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_http_sys_app_reserved'
    }

    It 'does not replace the key of a certificate that this binding holds' {
        (Invoke-AppBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
        Test-WorkerRoleLeafRecorded (Open-WorkerJournal $directory) $newFp | Should -BeTrue
        Test-WorkerRoleLeafRecorded (Open-WorkerJournal $directory) $oldFp | Should -BeTrue
    }

    It 'needs its own consent: <what>' -ForEach @(
        @{ what = 'a local consent from an earlier release'; prepare = {
            Write-WorkerText (Join-Path $directory 'delivery-consent.json') '{"version":"1.1.39","kinds":["iis","rdgw","rdp_listener","ldaps","winrm_https","sstp","rds_role"]}' } }
        @{ what = 'a console policy without this role'; prepare = { $ctx.ConsoleRoles = 'iis+winrm_https' } }
        @{ what = 'a local block'; prepare = { $ctx.ConsoleRoles = 'http_sys_app'; Write-WorkerText (Join-Path $directory 'roles-disabled') 'disabled' } }
    ) {
        . $prepare
        (Invoke-AppBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'worker_role_consent_required'
        Should -Invoke Set-WorkerHttpSysAppEntry -Times 0 -Exactly
    }

    It 'keeps its records out of the files that an earlier release reads' {
        (Invoke-AppBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
        $journal.ServicePath | Should -Exist
        $journal.RolePath | Should -Not -Exist
        if ([IO.File]::Exists($journal.Path)) { [IO.File]::ReadAllText($journal.Path) | Should -Not -Match 'http_sys_app' }
        [IO.File]::AppendAllText($journal.ServicePath, '{"phase"')
        { Open-WorkerJournal $directory } | Should -Throw '*journal_incomplete*'
    }
}

Describe 'The selector of another application on HTTP.sys' {
    It 'accepts <address>' -ForEach @(@{ address = '0.0.0.0' }, @{ address = '::' }, @{ address = '192.0.2.4' }, @{ address = '2001:db8::5' }, @{ address = 'app.example.test' }, @{ address = 'abc.de' }) {
        { Assert-WorkerBinding @{ kind = 'http_sys_app'; params = @{ address = $address; port = '8443'; app_id = $script:app } } } | Should -Not -Throw
    }
    It 'rejects <what>' -ForEach @(
        @{ what = 'an IIS wildcard'; params = @{ address = '*'; port = '8443' } }
        @{ what = 'a short IPv4 form'; params = @{ address = '192.0.2'; port = '8443' } }
        @{ what = 'a number'; params = @{ address = '8443'; port = '8443' } }
        @{ what = 'a long IPv6 form'; params = @{ address = '2001:db8:0:0:0:0:0:5'; port = '8443' } }
        @{ what = 'an upper-case name'; params = @{ address = 'App.example.test'; port = '8443' } }
        @{ what = 'text for a shell'; params = @{ address = 'a;calc'; port = '8443' } }
        @{ what = 'port zero'; params = @{ address = '0.0.0.0'; port = '0' } }
        @{ what = 'a port out of range'; params = @{ address = '0.0.0.0'; port = '65536' } }
        @{ what = 'a missing port'; params = @{ address = '0.0.0.0' } }
        @{ what = 'an application ID in braces'; params = @{ address = '0.0.0.0'; port = '8443'; app_id = '{7f3c1a52-0b6e-4d18-9c47-2a5d8e6b9f10}' } }
        @{ what = 'an additional field'; params = @{ address = '0.0.0.0'; port = '8443'; store = 'My' } }
    ) {
        $selector = @{ app_id = $script:app } + @{}
        foreach ($key in $params.Keys) { $selector[$key] = $params[$key] }
        { Assert-WorkerBinding @{ kind = 'http_sys_app'; params = $selector } } | Should -Throw
    }
    It 'refuses at the native boundary without a known owner, entry or hash' {
        $hash = [byte[]]::new(20)
        $entry = [Vernimp.Windows.HttpSysEntry]::new()
        foreach ($case in @(
            @($script:WorkerIisAppId, $entry, $hash, 'binding_http_sys_app_reserved'), @([Guid]::Empty.ToString(), $entry, $hash, 'binding_http_sys_app_reserved'),
            @('not-a-guid', $entry, $hash, 'binding_http_sys_app_reserved'), @($script:app, $null, $hash, 'binding_http_sys_app_missing'),
            @($script:app, $entry, $hash, 'binding_http_sys_app_missing'), @($script:app, $entry, [byte[]]::new(32), 'binding_invalid_hash')
        )) {
            $caught = $null
            try { [Vernimp.Windows.HttpSys]::SetAppCertificate($case[0], '0.0.0.0', $false, 8443, $case[1], $case[2]) } catch { $caught = $_.Exception.GetBaseException() }
            $caught | Should -BeOfType ([Vernimp.Windows.HttpSysWriteRefusedException])
            $caught.Reason | Should -BeExactly $case[3]
        }
    }
    It 'compares the owner again directly before the native write' {
        $check = [Vernimp.Windows.HttpSys].GetMethod('AssertRegistration', [Reflection.BindingFlags]'NonPublic,Static')
        $entry = [Vernimp.Windows.HttpSysEntry]::new()
        $entry.Found = $true; $entry.Hash = [byte[]]::new(20); $entry.Store = 'My'; $entry.AppId = $script:app
        { $check.Invoke($null, @([Guid]$script:app, $entry, $entry)) } | Should -Not -Throw
        $caught = try { $check.Invoke($null, @([Guid]$script:otherApp, $entry, $entry)) } catch { $_.Exception.GetBaseException() }
        $caught.Reason | Should -BeExactly 'binding_http_sys_app_missing'
    }
    It 'keeps the settings of a registration in a form that puts the same ones back' {
        $flags = [Reflection.BindingFlags]'NonPublic,Instance'; $static = [Reflection.BindingFlags]'NonPublic,Static'
        $type = [Vernimp.Windows.HttpSysEntry]
        $entry = [Vernimp.Windows.HttpSysEntry]::new(); $entry.Found = $true
        $entry.Plain | Should -BeTrue
        $values = [ordered]@{ CertCheckMode = [uint32]1; FreshnessTime = [uint32]60; RetrievalTimeout = [uint32]7; Flags = [uint32]4294967295; CtlIdentifier = 'example list'; CtlStoreName = 'ExampleStore' }
        foreach ($name in $values.Keys) {
            $one = [Vernimp.Windows.HttpSysEntry]::new(); $one.Found = $true
            $type.GetField($name, $flags).SetValue($one, $values[$name])
            $one.Plain | Should -BeFalse -Because $name
            $type.GetField($name, $flags).SetValue($entry, $values[$name])
        }
        $entry.Settings | Should -MatchExactly '\A[A-Za-z0-9+/=]+\z'
        $again = $type.GetMethod('FromSettings', $static).Invoke($null, @($entry.Settings))
        foreach ($name in $values.Keys) { $type.GetField($name, $flags).GetValue($again) | Should -Be $values[$name] -Because $name }
        # What HTTP.sys gets has these settings, and the owner of the registration.
        $param = [Vernimp.Windows.HttpSys].GetMethod('CertificateParameters', $static).Invoke($null, @([Guid]$script:app, $again, 20, [IntPtr]1, [IntPtr]2, [IntPtr]3, [IntPtr]4))
        $native = @{ DefaultCertCheckMode = 'CertCheckMode'; DefaultRevocationFreshnessTime = 'FreshnessTime'; DefaultRevocationUrlRetrievalTimeout = 'RetrievalTimeout'; DefaultFlags = 'Flags' }
        foreach ($name in $native.Keys) { $param.GetType().GetField($name).GetValue($param) | Should -Be $values[$native[$name]] }
        $param.AppId | Should -Be ([Guid]$script:app)
        # Refused before HTTP.sys is asked for anything.
        foreach ($case in @(
            @($script:WorkerIisAppId, $entry, $entry.Settings, 'binding_http_sys_app_reserved'), @($script:app, $null, $entry.Settings, 'binding_http_sys_app_missing'),
            @($script:app, $entry, 'AAAA', 'binding_http_sys_unreadable'), @($script:app, $entry, ($entry.Settings.Substring(0, 4) + $entry.Settings), 'binding_http_sys_unreadable'), @($script:app, $entry, 'not base64', 'binding_http_sys_unreadable')
        )) {
            $caught = $null
            try { [Vernimp.Windows.HttpSys]::RestoreAppSettings($case[0], '0.0.0.0', 8443, $case[1], $case[2]) } catch { $caught = $_.Exception.GetBaseException() }
            $caught | Should -BeOfType ([Vernimp.Windows.HttpSysWriteRefusedException])
            $caught.Reason | Should -BeExactly $case[3]
        }
    }
}

Describe 'Extended settings of an HTTP.sys registration' {
    BeforeAll {
        $flags = [Reflection.BindingFlags]'NonPublic,Static'
        $script:combine = [Vernimp.Windows.HttpSys].GetMethod('CombineExtended', $flags)
        $script:compare = [Vernimp.Windows.HttpSys].GetMethod('AssertExtended', $flags)
        function Join-Extended([int] $Build, [int[]] $Codes, [string] $Value = 'a') {
            $values = [byte[][]]::new($Codes.Length)
            for ($i = 0; $i -lt $Codes.Length; $i++) {
                $values[$i] = [byte[]]::new(0)
                if ($Codes[$i] -eq 0) { $values[$i] = [Text.Encoding]::ASCII.GetBytes($Value) }
            }
            return $script:combine.Invoke($null, @($Build, $Codes, $values))
        }
    }
    It 'reports none on a Windows version without them' {
        Join-Extended 14393 @(87, 87, 87, 87, 87, 87, 87) | Should -BeExactly ''
        Join-Extended 17763 @(50, 50, 50, 50, 50, 50, 50) | Should -BeExactly ''
    }
    It 'names the types that Windows does not return, on build <build>: <codes>' -ForEach @(
        @{ build = 26300; codes = @(0, 0, 0, 0, 0, 50, 0); unread = '5' }
        @{ build = 26100; codes = @(0, 0, 0, 0, 0, 87, 0); unread = '5' }
        @{ build = 26100; codes = @(0, 0, 0, 0, 0, 0, 0); unread = '' }
        @{ build = 26100; codes = @(1168, 1168, 1168, 1168, 1168, 1168, 1168); unread = '' }
        @{ build = 20348; codes = @(0, 0, 50, 50, 50, 50, 50); unread = '2,3,4,5,6' }
        @{ build = 20348; codes = @(0, 0, 87, 87, 87, 87, 87); unread = '' }
        @{ build = 20348; codes = @(0, 0, 1168, 1168, 1168, 1168, 1168); unread = '' }
        @{ build = 17763; codes = @(0, 50, 87, 87, 87, 87, 87); unread = '1' }
    ) {
        $text = Join-Extended $build $codes
        $text | Should -Match ('\A[0-9a-f]{64}' + $(if ($unread) { ':unread=' + $unread }) + '\z')
        Test-WorkerHttpSysUnread @([pscustomobject]@{ Extended = '' }, [pscustomobject]@{ Extended = $text }) | Should -Be ($unread -cne '')
    }
    It 'reads <layout> bytes of fields for type <type> (<mode>): <accepted>' -ForEach @(
        foreach ($case in @(@('ip', 128), @('sni', 136))) {
            foreach ($type in 0, 1) {
                foreach ($size in 24, 32) { @{ mode = $case[0]; param = $case[1]; type = $type; layout = $size; accepted = $true } }
                foreach ($size in 0, 16, 23) { @{ mode = $case[0]; param = $case[1]; type = $type; layout = $size; accepted = $false } }
            }
            foreach ($type in 2..6) {
                @{ mode = $case[0]; param = $case[1]; type = $type; layout = 32; accepted = $true }
                foreach ($size in 24, 31) { @{ mode = $case[0]; param = $case[1]; type = $type; layout = $size; accepted = $false } }
            }
        }
        # Nothing follows the fields of an address entry: 32 bytes cut short are not the 24-byte layout.
        foreach ($type in 0, 1) { foreach ($size in 25, 28, 31) { @{ mode = 'ip'; param = 128; type = $type; layout = $size; accepted = $false } } }
    ) {
        $decode = [Vernimp.Windows.HttpSys].GetMethod('DecodeExtended', [Reflection.BindingFlags]'NonPublic,Static')
        # A reply is never longer than its buffer. What lies behind it must not matter.
        $bytes = [byte[]]::new(1024)
        [Array]::Copy([BitConverter]::GetBytes([int]$type), 0, $bytes, $param, 4)
        if ($type -lt 2) {
            [Array]::Copy([BitConverter]::GetBytes([int]64), 0, $bytes, $param + 16, 4)
            for ($at = $param + 24; $at -lt 1024; $at++) { $bytes[$at] = 0xEE }
        }
        $read = { ,$decode.Invoke($null, @([byte[]]$bytes, [int]($param + $layout), [long]65536, [int]$param, [int]$type)) }
        if (!$accepted) { $read | Should -Throw; return }
        $value = & $read
        [BitConverter]::ToInt32($value, 8) | Should -Be $(if ($type -lt 2) { 64 } else { 0 })
        if ($type -lt 2) {
            # Both layouts give the same value, and a different setting gives another one.
            $value.Length | Should -Be 16
            $bytes[$param + 16] = 65
            [BitConverter]::ToString((& $read)) | Should -Not -BeExactly ([BitConverter]::ToString($value))
        }
    }
    It 'fails when a type that this Windows version has cannot be read: <codes>' -ForEach @(
        @{ build = 20348; codes = @(50, 0, 50, 50, 50, 50, 50) }
        @{ build = 20348; codes = @(0, 5, 50, 50, 50, 50, 50) }
        @{ build = 26100; codes = @(0, 0, 50, 0, 0, 50, 0) }
        @{ build = 26100; codes = @(0, 0, 0, 0, 0, 5, 0) }
    ) {
        { Join-Extended $build $codes } | Should -Throw
    }
    It 'reads one answer the same at any memory address, and refuses a pointer out of it' {
        $decode = [Vernimp.Windows.HttpSys].GetMethod('DecodeExtended', [Reflection.BindingFlags]'NonPublic,Static')
        # Performance parameters (type 2) of an ip entry: 128 bytes of key, 32 bytes of fields, 8 bytes of data.
        $answer = { param([long] $Address, [long] $Pointer, [byte] $Data = 7)
            $bytes = [byte[]]::new(256)
            foreach ($part in @(@(128, [BitConverter]::GetBytes([int]2)), @(144, [BitConverter]::GetBytes([int]1)), @(148, [BitConverter]::GetBytes([int]8)), @(152, [BitConverter]::GetBytes($Pointer)))) {
                [Array]::Copy($part[1], 0, $bytes, $part[0], $part[1].Length)
            }
            $bytes[160] = $Data
            [BitConverter]::ToString($decode.Invoke($null, @([byte[]]$bytes, [int]168, $Address, [int]128, [int]2)))
        }
        $one = & $answer 65536 (65536 + 160)
        & $answer 1048576 (1048576 + 160) | Should -BeExactly $one
        & $answer 65536 (65536 + 160) 8 | Should -Not -BeExactly $one
        { & $answer 65536 1048576 } | Should -Throw
        { & $answer 65536 (65536 + 8) } | Should -Throw
        { $decode.Invoke($null, @([byte[]]::new(256), [int]168, [long]65536, [int]128, [int]2)) } | Should -Throw
        { $decode.Invoke($null, @([byte[]]::new(256), [int]40, [long]65536, [int]128, [int]0)) } | Should -Throw
    }
    It 'distinguishes values and which types are present' {
        $one = Join-Extended 26100 @(0, 0, 0, 0, 0, 50, 0)
        $one | Should -Match '\A[0-9a-f]{64}:unread=5\z'
        Join-Extended 26100 @(0, 0, 0, 0, 0, 50, 0) | Should -BeExactly $one
        Join-Extended 26100 @(0, 0, 0, 0, 0, 50, 0) 'b' | Should -Not -BeExactly $one
        Join-Extended 26100 @(0, 0, 0, 0, 0, 0, 0) | Should -Not -BeExactly $one
    }
    It 'refuses at the native boundary when they were not read or are different' {
        $expected = [Vernimp.Windows.HttpSysEntry]::new()
        $actual = [Vernimp.Windows.HttpSysEntry]::new()
        $expected.Extended = $actual.Extended = 'a'
        { $script:compare.Invoke($null, @($expected, $actual)) } | Should -Not -Throw
        foreach ($case in @(@($null, 'a', 'binding_http_sys_extended_unreadable'), @('a', 'b', 'binding_previous_mismatch'))) {
            $expected = [Vernimp.Windows.HttpSysEntry]::new()
            if ($null -ne $case[0]) { $expected.Extended = $case[0] }
            $actual.Extended = $case[1]
            $caught = try { $script:compare.Invoke($null, @($expected, $actual)); $null } catch { $_.Exception.GetBaseException() }
            $caught | Should -BeOfType ([Vernimp.Windows.HttpSysWriteRefusedException])
            $caught.Reason | Should -BeExactly $case[2]
        }
    }
}

Describe 'Reporting the role to servers that do not know it' {
    It 'splits <report>' -ForEach @(
        @{ report = 'blocked'; roles = 'blocked'; extra = '' }
        @{ report = 'local:iis+rdgw+rdp_listener'; roles = 'local:iis+rdgw+rdp_listener'; extra = '' }
        @{ report = 'managed:http_sys_app+iis'; roles = 'managed:iis'; extra = 'http_sys_app' }
        @{ report = 'managed:http_sys_app'; roles = 'managed:-'; extra = 'http_sys_app' }
        @{ report = 'managed:-'; roles = 'managed:-'; extra = '' }
    ) {
        $split = Split-WorkerRoleReport $report
        $split.Roles | Should -BeExactly $roles
        $split.Extra | Should -BeExactly $extra
    }
    It 'reports the role only with a consent that names it' {
        $directory = Join-Path $TestDrive 'consent'
        [void][IO.Directory]::CreateDirectory($directory)
        Get-WorkerRoleReport @{ Directory = $directory } | Should -BeExactly 'local:iis+rdgw+rdp_listener'
        Save-WorkerRoleConsent $directory
        Get-WorkerRoleReport @{ Directory = $directory } | Should -BeExactly 'local:http_sys_app+iis+ldaps+rdgw+rdp_listener+rds_role+sstp+winrm_https'
    }
}
