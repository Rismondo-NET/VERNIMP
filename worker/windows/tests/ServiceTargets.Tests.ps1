BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Clock.ps1"
    . "$base/Wire.ps1"
    . "$base/State.ps1"
    . "$base/Windows.ps1"
    . "$base/Agent.ps1"
    Initialize-WorkerTls
    # A registry in memory. Like Windows it notes each write to a key, also one of the same value.
    if (!('Vernimp.Tests.FakeRegistry' -as [type])) {
        Add-Type -TypeDefinition @'
using System.Collections;
namespace Vernimp.Tests {
    public class FakeRegistry : Hashtable {
        private readonly Hashtable stamps = new Hashtable();
        private int writes = 1000;
        private void Note(object key) { stamps[((string)key).Split('|')[0]] = ++writes; }
        public override object this[object key] { get { return base[key]; } set { Note(key); base[key] = value; } }
        public override void Add(object key, object value) { Note(key); base.Add(key, value); }
        public override void Remove(object key) { Note(key); base.Remove(key); }
        public string Stamp(string path) { return stamps[path].ToString(); }
    }
}
'@
    }
    $script:realRow = ${function:Write-WorkerJournalRow}
    $script:realStop = ${function:Request-WorkerServiceStop}

    # The host answers through plain functions with the parameters of the real ones. A mock costs about
    # 65 times as much for each call, and the matrices below make very many. A test can still mock them.
    # Called with a dot: the function then belongs to the test, and other groups use the real one.
    $script:hostFunctions = @{}
    function Set-HostFunction([string] $HostFunctionName, [scriptblock] $HostFunctionBody) {
        if (!$script:hostFunctions.ContainsKey($HostFunctionName)) {
            $HostFunctionAst = (Get-Command $HostFunctionName -CommandType Function -ErrorAction Stop).ScriptBlock.Ast
            $HostFunctionParameters = @(if ($HostFunctionAst.Parameters) { $HostFunctionAst.Parameters } elseif ($HostFunctionAst.Body.ParamBlock) { $HostFunctionAst.Body.ParamBlock.Parameters })
            $script:hostFunctions[$HostFunctionName] = [scriptblock]::Create('param(' + (@($HostFunctionParameters | ForEach-Object { $_.Extent.Text }) -join ', ') + ")`n" + $HostFunctionBody.ToString())
        }
        Set-Item -LiteralPath "function:local:$HostFunctionName" -Value $script:hostFunctions[$HostFunctionName]
    }
    function New-TargetLeaf([byte] $Number) {
        $hash = [byte[]]::new(20)
        $hash[0] = $Number
        $leaf = [pscustomobject]@{
            RawData = [byte[]]@($Number); HasPrivateKey = $true; Hash = $hash; NotAfter = [DateTime]::new(2027, $Number, 15, 12, 0, 0, [DateTimeKind]::Utc)
            Thumbprint = [BitConverter]::ToString($hash).Replace('-', ''); Extensions = @{ '2.5.29.37' = 'server' }
        }
        $leaf | Add-Member ScriptMethod GetCertHash { return ,$this.Hash }
        $leaf | Add-Member ScriptMethod Dispose {}
        return $leaf
    }
    function Get-Hex($Leaf) { return $Leaf.Thumbprint.ToLowerInvariant() }
    function Get-PlaceFact($Leaf) { return (Get-Hex $Leaf) + '=' + $Leaf.NotAfter.ToUniversalTime().ToString('yyyyMMdd', [Globalization.CultureInfo]::InvariantCulture) }

    # One host in memory with every service. Each change to it is a step. The agent can end after any
    # of them ($script:dieAt): from then on nothing of the host answers until the next start.
    function Use-Host { if ($script:dead) { throw [OperationCanceledException]::new() } }
    function Stop-Agent { $script:dead = $true; throw [OperationCanceledException]::new() }
    function Add-Step([string] $Name) {
        $script:steps.Add($Name)
        if ($script:steps.Count -eq $script:dieAt -or $Name -ceq $script:dieOn) { Stop-Agent }
    }
    function Set-FakeService([string] $Name, [string] $State = 'Running', [string] $Account = 'NT Service\EXAMPLE', [string[]] $Dependents = @()) {
        $script:processes++
        $script:services[$Name] = @{ State = $State; Process = $(if ($State -ceq 'Running') { $script:processes } else { 0 }); Account = $Account; Dependents = $Dependents }
        if ($State -ceq 'Running') { Add-ReadSelection }
    }
    # What the latest process read when it started. The agent cannot see this.
    function Add-ReadSelection { if ($null -ne $script:registry) { $script:read[$script:processes] = [string]$script:registry[$script:sqlValue] } }
    function Set-FakeEntry([string] $Address, [int] $Port, [byte[]] $Hash, [string] $AppId, [string] $Mode = 'ip') {
        $script:entries["$Mode|$Address|$Port"] = @{ Mode = $Mode; Name = $Address; Port = $Port; Hash = $Hash; AppId = $AppId; Store = 'My'; Policy = 'standard'; Extended = '' }
    }
    function Copy-FakeEntry($Entry) { $copy = $Entry.Clone(); $copy.Settings = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Entry.Policy)); $copy.Plain = $Entry.Policy -ceq 'standard'; return $copy }
    function Add-FakeUrl([string] $Url, [string] $Sid) {
        $script:urls.Add(@{ Url = $Url; Port = [int]([regex]::Match($Url, ':([0-9]+)/').Groups[1].Value); Sddl = "D:(A;;GX;;;$Sid)" })
    }
    function New-FakeHost {
        $script:steps = [Collections.Generic.List[string]]::new()
        $script:dieAt = 0; $script:dieOn = ''; $script:dead = $false; $script:elapsed = 0.0; $script:processes = 100
        $script:onWait = {}; $script:beforeStart = {}; $script:onStart = {}; $script:onStop = {}; $script:onWrite = {}; $script:onIntent = {}
        $script:rights = [Collections.Generic.List[string]]::new()
        $script:link = [pscustomobject]@{ Container = 'test-key'; Provider = [Vernimp.Windows.DeliveryKey]::LegacyProvider; Type = 12; Flags = 32; KeySpec = 1 }
        # SQL Server with its agent, and a service that depends on the agent.
        $script:services = @{}; $script:read = @{}; $script:registry = $null
        Set-FakeService 'ExampleReport'
        Set-FakeService 'SQLAgent$PROD01' -Dependents 'ExampleReport'
        Set-FakeService 'MSSQL$PROD01' -Dependents 'SQLAgent$PROD01'
        $script:clustered = $false
        $script:sql = 'SOFTWARE\Microsoft\Microsoft SQL Server\MSSQL16.PROD01'
        $script:sqlValue = "$script:sql\MSSQLServer\SuperSocketNetLib|Certificate"
        $script:wmsvc = 'SOFTWARE\Microsoft\WebManagement\Server'
        $script:registry = [Vernimp.Tests.FakeRegistry]::new()
        $values = @{
            'SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL|PROD01' = 'MSSQL16.PROD01'
            "$script:sql\MSSQLServer\HADR|HADR_Enabled" = 0
            'SYSTEM\CurrentControlSet\Services\MSSQL$PROD01|ServiceSidType' = 1
            $script:sqlValue = Get-Hex $script:old
            "$script:wmsvc|SslCertificateHash" = [byte[]]$script:old.Hash
            "$script:wmsvc|Port" = 8172
            "$script:wmsvc|IPAddress" = '*'
        }
        foreach ($key in $values.Keys) { $script:registry[$key] = $values[$key] }
        $script:installed = @{ WMSvc = 'Running'; appproxysvc = 'Running'; adfssrv = 'Running' }
        # HTTP.sys, and a report server that behaves as its documentation says: it creates a registration
        # only if there is none, and removes it with its last binding.
        $script:entries = @{}; $script:urls = [Collections.Generic.List[object]]::new()
        foreach ($name in @('0.0.0.0','::')) { Set-FakeEntry $name 8172 $script:old.Hash 'd7d72267-fcf9-4424-9eec-7e1d8dcec9a9' }
        Add-FakeUrl 'https://*:8172/' 'S-1-5-80-257763619-1023834443-750927789-3464696139-1457670516'
        Set-FakeEntry '0.0.0.0' 443 $script:old.Hash '1d40ebc7-1983-4ac5-82aa-1e17a7ae9a0e'
        $script:reportSid = 'S-1-5-80-1-2-3-4-5'
        Add-FakeUrl 'https://+:443/Reports/' $script:reportSid
        Add-FakeUrl 'https://+:443/ReportServer/' $script:reportSid
        Add-FakeUrl 'https://+:443/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/' 'S-1-5-18'
        $script:rows = [Collections.Generic.List[object]]::new()
        foreach ($application in @('ReportServerWebApp','ReportServerWebService')) {
            $script:rows.Add(@{ Application = $application; Hash = Get-Hex $script:old; Address = '0.0.0.0'; Port = 443 })
        }
        # The bindings of the proxy and their certificate.
        $script:places = @('fs.example.test:443','fs.example.test:49443','localhost:443','EnterpriseRegistration.example.net:443')
        $script:clientPort = 0
        $script:oldPlaces = @{} # server and place => a certificate that no command of the present mode changes
        $script:proxy = $script:old.Thumbprint
        # An AD FS farm of two servers. The first one is this host and the primary server.
        $script:farm = [ordered]@{ 'fs1.example.test' = $script:old.Thumbprint; 'fs2.example.test' = $script:old.Thumbprint }
        $script:communications = $script:old.Thumbprint
        $script:adfsRole = 'PrimaryComputer'; $script:unreachable = $false; $script:classic = $true
        $script:farmObjects = $false; $script:nodePlaces = @{}; $script:stuck = @()
        $script:nodesWithoutKey = @(); $script:nodesWithoutRead = @(); $script:onProbe = {}
        $script:names = @{ $script:old.Thumbprint = @('fs.example.test'); $script:new.Thumbprint = @('*.example.test') }
    }
    function Get-Config {
        # Everything a certificate change can touch, without process numbers.
        $lines = @(
            foreach ($key in $script:registry.Keys) { $value = $script:registry[$key]; "registry $key=" + $(if ($value -is [byte[]]) { ConvertTo-WorkerHex $value } else { $value }) }
            foreach ($entry in $script:entries.Values) { 'http ' + $entry.Mode + ' ' + $entry.Name + ' ' + $entry.Port + ' ' + $entry.AppId + ' ' + $entry.Policy + ' ' + $entry.Extended + '=' + (ConvertTo-WorkerHex $entry.Hash) }
            foreach ($row in $script:rows) { 'row ' + $row.Application + ' ' + $row.Address + ' ' + $row.Port + '=' + $row.Hash }
            "proxy=$script:proxy"
            foreach ($node in $script:farm.Keys) { "farm $node=" + $script:farm[$node] }
            "communications=$script:communications"
            'places ' + ($script:places -join ' ')
            'rights ' + ($script:rights -join ' ')
        )
        return ($lines | Sort-Object) -join "`n"
    }
    function Get-Services { return (@($script:services.Keys | Sort-Object | ForEach-Object { $_ + '=' + $script:services[$_].State }) -join ' ') }
    function Test-Selected($Leaf, [string] $Kind = $binding.kind) {
        $hex = Get-Hex $Leaf
        $values = switch ($Kind) {
            'sql_server' { $script:registry[$script:sqlValue] }
            'wmsvc' { ConvertTo-WorkerHex $script:registry["$script:wmsvc|SslCertificateHash"]; foreach ($entry in $script:entries.Values) { if ($entry.Port -eq 8172) { ConvertTo-WorkerHex $entry.Hash } } }
            'reporting_services' { $script:rows.Hash; foreach ($entry in $script:entries.Values) { if ($entry.Port -eq 443) { ConvertTo-WorkerHex $entry.Hash } } }
            'wap' { $script:proxy }
            'adfs' { $script:farm.Values; $script:communications }
        }
        $count = @{ sql_server = 1; wmsvc = 3; reporting_services = 3; wap = 1; adfs = 3 }[$Kind]
        return (@($values).Count -eq $count -and @($values | Where-Object { $_ -ine $hex }).Count -eq 0)
    }
    function New-TargetContext([string] $Directory) {
        $ctx = New-WorkerContext $Directory $null $null (New-WorkerClock)
        $ctx.ReadOnly = $false
        $ctx.FailureReason = $true; $ctx.FailureDetail = $true
        $ctx.ConsoleRoles = 'adfs+reporting_services+sql_server+sql_server_restart+wap+wmsvc'
        return $ctx
    }
    function Invoke-TargetLease([string] $Id, $Operation) {
        $json = ConvertTo-Json -Compress -Depth 8 @{ id = $Id; lease = 'lease_test'; lease_seconds = 120; operation = $Operation }
        $lease = ConvertFrom-WorkerJson ($script:WorkerUtf8.GetBytes($json))
        Assert-WorkerLease $lease
        $script:elapsedAtLease = $script:elapsed
        return New-WorkerLeaseReport $ctx $journal $lease ($script:elapsed + 120 - $script:lost)
    }
    function Invoke-TargetBind([string] $Id, [string] $Before, [string] $After) { return Invoke-TargetLease $Id @{ kind = 'bind'; binding = $binding; previous = $Before; fingerprint = $After } }
    function Read-Target { return (Invoke-TargetLease ('op_read_' + [Guid]::NewGuid().ToString('N')) @{ kind = 'read_binding'; binding = $binding }) }
    function Get-OpenChange($From = (Open-WorkerJournal $directory)) { return @($From.RoleBindIntents.Values) }
    function Get-Selections { return (@(Get-Config) -split "`n" | Where-Object { $_ -cnotlike 'rights *' }) -join "`n" }
    function Start-NextAgent([switch] $Offline) {
        # The next start: the host answers again, the journal is read from disk and repaired first. Then
        # the console says the mode and the roles, unless it does not answer.
        $script:dead = $false; $script:dieAt = 0; $script:dieOn = ''
        $script:steps.Clear()
        $script:journalNow = Open-WorkerJournal $directory
        $before = Get-Selections
        Repair-WorkerJournal $script:journalNow
        # Before the console has answered, no start writes a selection.
        if ((Get-Selections) -cne $before) { throw 'the start of the agent wrote a selection' }
        if (!$Offline) { Resume-WorkerServiceChanges $script:journalNow $ctx }
        return $script:journalNow
    }
}

Describe 'Services with their own certificate selection' {
    BeforeEach {
        $directory = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        [void][IO.Directory]::CreateDirectory($directory)
        $script:old = New-TargetLeaf 1
        $script:new = New-TargetLeaf 2
        $script:foreign = New-TargetLeaf 3
        $oldFp = Get-WorkerSha256 $script:old.RawData
        $newFp = Get-WorkerSha256 $script:new.RawData
        $foreignFp = Get-WorkerSha256 $script:foreign.RawData
        $oldRight, $newRight, $foreignRight = foreach ($leaf in @($script:old, $script:new, $script:foreign)) { 'key-of-' + $leaf.Thumbprint + ' S-1-5-80-1' }
        $script:lost = 0
        New-FakeHost
        . Set-HostFunction New-WorkerClock { @{ Elapsed = { $script:elapsed }; Utc = { [datetime]'2026-12-10T00:00:00Z' }; Wait = { param([double] $Seconds) $script:elapsed += $Seconds; . $script:onWait } } }
        $ctx = New-TargetContext $directory
        $journal = Open-WorkerJournal $directory
        $journal.Imported[$newFp] = @{ Key = 'test-key' }
        . Set-HostFunction Write-WorkerJournalRow {
            Use-Host
            & $script:realRow $Journal $Row
            if ($Row.phase -ceq 'service_intent') { . $script:onIntent }
            if ($Row.phase -clike 'service_*') { Add-Step ($Row.phase.Substring(8) + (@($Row['outcome'], $Row['reason'], $Row['name']) | ForEach-Object { if ($_) { ' ' + $_ } })) }
        }
        . Set-HostFunction Get-WorkerCertificates { $script:old; $script:new; $script:foreign }
        . Set-HostFunction Get-WorkerLoggingPolicy { @{} }
        . Set-HostFunction Get-WorkerLoggingRefusal { '' }
        . Set-HostFunction Test-WorkerDeliveryKey { $true }
        . Set-HostFunction Assert-WorkerServingCertificate {}
        . Set-HostFunction Assert-WorkerCertificateValidity {}
        . Set-HostFunction Assert-WorkerKeyMatch {}
        . Set-HostFunction Test-WorkerClassicKey { Test-WorkerLegacyKeyLink $script:link }
        # Key rights
        . Set-HostFunction Get-WorkerServiceSid { 'S-1-5-80-1' }
        . Set-HostFunction Get-WorkerKeyFile { 'key-of-' + $Certificate.Thumbprint }
        . Set-HostFunction Get-WorkerKeyFileRules { Use-Host; if ("$Path $Sid" -cin $script:rights) { @{ Sid = $Sid } } }
        . Set-HostFunction Grant-WorkerKeyRead { Use-Host; $right = 'key-of-' + $Certificate.Thumbprint + ' ' + $Sid; if ($right -cnotin $script:rights) { $script:rights.Add($right); Add-Step 'grant' } }
        . Set-HostFunction Remove-WorkerKeyFileRead { Use-Host; if ($script:rights.Remove("$Path $Sid")) { Add-Step 'revoke' }; $true }
        # Registry
        . Set-HostFunction Get-WorkerRegistryNames { foreach ($key in $script:registry.Keys) { $p, $n = $key.Split('|'); if ($p -ceq $Path) { $n } } }
        . Set-HostFunction Get-WorkerRegistryValue { Use-Host; ,$script:registry[$Path + '|' + $Name] }
        . Set-HostFunction Get-WorkerRegistryStamp { Use-Host; $script:registry.Stamp($Path) }
        . Set-HostFunction Set-WorkerRegistryValue {
            Use-Host
            . $script:onWrite $Name
            # RegistryKey.SetValue takes only byte[] for Binary and refuses Object[].
            if ($Kind -eq 'Binary' -and $Value -isnot [byte[]]) { throw 'operation_failed' }
            if ($null -eq $Value) { $script:registry.Remove($Path + '|' + $Name) } else { $script:registry[$Path + '|' + $Name] = $Value }
            Add-Step 'registry'
        }
        . Set-HostFunction Get-WorkerSqlClustered { if ($null -eq $script:clustered) { throw 'operation_failed' }; $script:clustered }
        # Service control
        . Set-HostFunction Get-WorkerServiceRun { Use-Host; if ($script:services.ContainsKey($Name)) { $script:services[$Name].Clone() } }
        . Set-HostFunction Get-WorkerServiceDependents { foreach ($d in $script:services[$Name].Dependents) { if ($script:services[$d].State -cne 'Stopped') { $d } } }
        . Set-HostFunction Get-WorkerServiceNeeds { foreach ($next in $script:services.Keys) { if ($Name -cin $script:services[$next].Dependents -and $script:services[$next].State -cne 'Running') { $next } } }
        . Set-HostFunction Request-WorkerServiceStop {
            Use-Host
            . $script:onStop $Name
            foreach ($d in $script:services[$Name].Dependents) { if ($script:services[$d].State -ceq 'Running') { throw 'a dependent service still runs' } }
            $script:services[$Name].State = 'Stopped'; $script:services[$Name].Process = 0
            Add-Step "stop $Name"
        }
        . Set-HostFunction Request-WorkerServiceStart {
            Use-Host
            . $script:beforeStart $Name
            # Windows starts a stopped service that this one depends on.
            foreach ($next in @($script:services.Keys)) { if ($Name -cin $script:services[$next].Dependents -and $script:services[$next].State -cne 'Running') { $script:services[$next].State = 'Running'; $script:services[$next].Process = ++$script:processes; Add-ReadSelection } }
            $script:processes++
            Add-ReadSelection
            $script:services[$Name].State = 'Running'; $script:services[$Name].Process = $script:processes
            . $script:onStart $Name
            Add-Step "start $Name"
        }
        . Set-HostFunction Get-WorkerLocalService { if ($script:installed.ContainsKey($Name)) { @{ Status = $script:installed[$Name] } } }
        # HTTP.sys
        . Set-HostFunction Get-WorkerHttpSysPortEntries { Use-Host; foreach ($entry in $script:entries.Values) { if ($entry.Port -eq $Port) { Copy-FakeEntry $entry } } }
        . Set-HostFunction Get-WorkerHttpSysUrls { Use-Host; foreach ($url in $script:urls) { if ($url.Port -eq $Port) { $url } } }
        . Set-HostFunction Read-WorkerHttpSysExtended { $script:entries["$Mode|$Name|$Port"].Extended }
        . Set-HostFunction Set-WorkerServiceHttpSysEntry {
            Use-Host
            . $script:onWrite $Entry.Name
            $now = $script:entries[$Entry.Mode + '|' + $Entry.Name + '|' + $Entry.Port]
            if ((ConvertTo-WorkerHex $now.Hash) -cne (ConvertTo-WorkerHex $Entry.Hash)) { throw 'binding_previous_mismatch' }
            $now.Hash = $Hash
            Add-Step ('http ' + $Entry.Name)
        }
        . Set-HostFunction Set-WorkerServiceHttpSysSettings {
            Use-Host
            . $script:onWrite 'settings'
            $now = $script:entries[$Entry.Mode + '|' + $Entry.Name + '|' + $Entry.Port]
            if ((ConvertTo-WorkerHex $now.Hash) -cne (ConvertTo-WorkerHex $Entry.Hash) -or $now.Policy -cne $Entry.Policy) { throw 'binding_previous_mismatch' }
            $now.Policy = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Settings))
            Add-Step 'settings'
        }
        . Set-HostFunction Get-WorkerGatewayPortRefusal { '' }
        . Set-HostFunction Test-WorkerWinRMPort { $false }
        . Set-HostFunction Test-WorkerHttpsEndpointShared { $false }
        # Report server
        . Set-HostFunction Test-WorkerReportServer { $true }
        . Set-HostFunction Get-WorkerReportServerConfigs { @{ Instance = 'SSRS'; Config = 'ssrs' }; @{ Instance = 'PBIRS'; Config = 'pbirs' } }
        . Set-HostFunction Invoke-WorkerReportServerMethod {
            Use-Host
            $a = $Arguments
            $found = @($script:rows | Where-Object { $Server.Config -ceq 'ssrs' })
            if ($Method -ceq 'ListSSLCertificateBindings') { return @{ Length = $found.Count; Application = @($found | ForEach-Object { $_.Application }); CertificateHash = @($found | ForEach-Object { $_.Hash }); IPAddress = @($found | ForEach-Object { $_.Address }); Port = @($found | ForEach-Object { $_.Port }) } }
            if ($Method -ceq 'ListReservedUrls') { return @{ AccountSID = @($script:reportSid, $script:reportSid) } }
            . $script:onWrite ($Method.Substring(0, 6) + ' ' + $a.Application)
            $key = 'ip|' + $a.IPAddress + '|' + $a.Port
            if ($Method -ceq 'RemoveSSLCertificateBindings') {
                $row = @($script:rows | Where-Object { $_.Application -ceq $a.Application -and $_.Hash -ceq $a.CertificateHash -and $_.Address -ceq $a.IPAddress -and $_.Port -eq $a.Port })
                if ($row.Count -ne 1) { throw 'operation_failed' }
                [void]$script:rows.Remove($row[0])
                if ($script:rows.Count -eq 0) { $script:entries.Remove($key) }
                Add-Step ('remove ' + $a.Application)
            } elseif ($Method -ceq 'CreateSSLCertificateBinding') {
                if ($a.CertificateHash -cnotmatch '\A[0-9a-f]{40}\z') { throw 'operation_failed' }
                $script:rows.Add(@{ Application = $a.Application; Hash = $a.CertificateHash; Address = $a.IPAddress; Port = $a.Port })
                if (!$script:entries.ContainsKey($key)) { Set-FakeEntry $a.IPAddress $a.Port (ConvertFrom-WorkerThumbprint $a.CertificateHash) '1d40ebc7-1983-4ac5-82aa-1e17a7ae9a0e' }
                Add-Step ('create ' + $a.Application)
            } else { throw 'unexpected method' }
        }
        # AD FS and Web Application Proxy
        . Set-HostFunction Get-WorkerFederationBindings { Use-Host; foreach ($place in $script:places) { $name, $port = $place.Split(':'); [pscustomobject]@{ HostName = $name; PortNumber = [int]$port; CertificateHash = $(if ($Kind -ceq 'adfs' -and $script:oldPlaces.ContainsKey("fs1.example.test $place")) { $script:oldPlaces["fs1.example.test $place"] } elseif ($Kind -ceq 'adfs') { $script:farm['fs1.example.test'] } else { $script:proxy }) } } }
        . Set-HostFunction Get-WorkerLocalFqdn { 'fs1.example.test' }
        . Set-HostFunction Get-WorkerSystemCommand {
            $script:command = $Name
            # The TLS commands of AD FS change one server after the other.
            $farm = {
                param($Thumbprint, $Force, $Confirm, $ErrorAction, $WarningAction)
                Use-Host
                $script:commandArguments = "$script:command $Force $Confirm $ErrorAction"
                # A server in $script:stuck keeps its certificate, and the command still returns normally.
                foreach ($node in @($script:farm.Keys)) { . $script:onWrite $node; if ($node -cnotin $script:stuck) { $script:farm[$node] = $Thumbprint; Add-Step "farm $node" } }
            }
            switch -CaseSensitive ("$ModuleName $Name") {
                'WebApplicationProxy Set-WebApplicationProxySslCertificate' { return {
                    param($Thumbprint, $Confirm, $ErrorAction, $WarningAction)
                    Use-Host
                    $script:commandArguments = "$Confirm $ErrorAction"
                    . $script:onWrite 'proxy'
                    $script:proxy = $Thumbprint
                    Add-Step 'proxy'
                } }
                'ADFS Set-AdfsSslCertificate' { return $farm }
                'ADFS Set-AdfsAlternateTlsClientBinding' { return $farm }
                'ADFS Set-AdfsCertificate' { return {
                    param($CertificateType, $Thumbprint, [switch] $Confirm, $ErrorAction, $WarningAction)
                    Use-Host
                    if ($CertificateType -cne 'Service-Communications') { throw 'a token certificate was changed' }
                    . $script:onWrite 'communications'
                    $script:communications = $Thumbprint
                    Add-Step 'communications'
                } }
                'ADFS Get-AdfsCertificate' { return { param($CertificateType, $ErrorAction) Use-Host; if ($CertificateType -cne 'Service-Communications') { throw 'a token certificate was read' }; [pscustomobject]@{ Thumbprint = $script:communications } } }
                'ADFS Get-AdfsSyncProperties' { return { param($ErrorAction) Use-Host; [pscustomobject]@{ Role = $script:adfsRole } } }
                'ADFS Get-AdfsProperties' { return { param($ErrorAction) Use-Host; if (!$script:clientPort) { throw 'AD FS did not answer' }; [pscustomobject]@{ TlsClientPort = $script:clientPort } } }
                'ADFS Get-AdfsFarmInformation' { return { param($ErrorAction) Use-Host;
                    # A server of 2025 answers with plain strings in the case of the computer name.
                    [pscustomobject]@{ FarmNodes = @($script:farm.Keys | ForEach-Object { if ($script:farmObjects) { [pscustomobject]@{ FQDN = $_.ToUpperInvariant() } } else { $_.Replace('fs', 'FS').Replace('example', 'Example') } }) } } }
                default { throw 'unexpected command' }
            }
        }
        . Set-HostFunction Invoke-WorkerAdfsNodes {
            Use-Host
            . $script:onProbe $Thumbprint
            if ($script:unreachable) { throw 'no connection' }
            foreach ($node in $Nodes) {
                [pscustomobject]@{ PSComputerName = $node; Key = $Thumbprint -and $node -cnotin $script:nodesWithoutKey; Classic = $script:classic; Read = $node -cnotin $script:nodesWithoutRead
                    Rows = @(foreach ($place in $(if ($script:nodePlaces.ContainsKey($node)) { $script:nodePlaces[$node] } else { $script:places })) { $place.Replace(':', '|') + '=' + $(if ($script:oldPlaces.ContainsKey("$node $place")) { $script:oldPlaces["$node $place"] } else { $script:farm[$node] }) }) }
            }
        }
        . Set-HostFunction Invoke-WorkerAdfsLocal { Use-Host; [pscustomobject]@{ Key = $true; Classic = $script:classic; Read = 'fs1.example.test' -cnotin $script:nodesWithoutRead } }
        . Set-HostFunction Get-WorkerSanDnsNames { $script:names[$Certificate.Thumbprint] }
        $bindings = @{
            sql_server = @{ kind = 'sql_server'; params = @{ instance = 'PROD01' } }
            reporting_services = @{ kind = 'reporting_services'; params = @{ instance = 'SSRS' } }
            wmsvc = @{ kind = 'wmsvc'; params = @{} }
            wap = @{ kind = 'wap'; params = @{} }
            adfs = @{ kind = 'adfs'; params = @{ nodes = 'fs1.example.test,fs2.example.test' } }
        }
    }

    Context 'Delivery and return: <kind>' -ForEach @(
        @{ kind = 'sql_server'; key = 'sql_server|PROD01' }, @{ kind = 'reporting_services'; key = 'reporting_services|SSRS' }, @{ kind = 'wmsvc'; key = 'wmsvc' }, @{ kind = 'wap'; key = 'wap' }, @{ kind = 'adfs'; key = 'adfs' }
    ) {
        BeforeEach { $binding = $bindings[$kind] }

        It 'delivers, repeats without a change, and returns to the previous certificate' {
            $script:rights.Clear()
            $before = Get-Config
            (Read-Target).result.fingerprint | Should -BeExactly $oldFp
            $report = Invoke-TargetBind 'op_deliver' $oldFp $newFp
            $report.result['reason'] | Should -BeNullOrEmpty
            $report.status | Should -BeExactly 'ok'
            Test-Selected $script:new | Should -BeTrue
            Get-Services | Should -Not -Match 'Stopped'
            (Read-Target).result.fingerprint | Should -BeExactly $newFp
            $script:steps.Clear()
            (Invoke-TargetBind 'op_again' $newFp $newFp).status | Should -BeExactly 'ok'
            $script:steps.Count | Should -Be 0
            $stored = Open-WorkerJournal $directory
            @(Get-OpenChange $stored).Count | Should -Be 0
            $stored.Written[$key] | Should -BeExactly $newFp
            $stored.Previous[$key] | Should -BeExactly $oldFp
            (Invoke-TargetBind 'op_restore' $newFp $oldFp).status | Should -BeExactly 'ok'
            # The key right of the new certificate stays: this service had it.
            (Get-Config) -replace '(?m)^rights .*$','rights ' | Should -BeExactly $before
            # An older agent refuses a kind it does not know, but not a file it does not know.
            [IO.File]::Exists((Join-Path $directory 'service-changes.jsonl')) | Should -Be ($kind -cne 'adfs')
            [IO.File]::Exists((Join-Path $directory 'service-changes-2.jsonl')) | Should -Be ($kind -ceq 'adfs')
            [IO.File]::Exists((Join-Path $directory 'role-bindings.jsonl')) | Should -BeFalse
            [IO.File]::Exists((Join-Path $directory 'service-bindings.jsonl')) | Should -BeFalse
        }

        It 'refuses before the first change when <what>' -ForEach @(
            @{ what = 'somebody selected another certificate'; reason = 'binding_previous_mismatch'; change = { $script:previous = $newFp; $script:desired = Get-WorkerSha256 $script:foreign.RawData; $journal.Imported[$script:desired] = @{ Key = 'test-key' } } }
            @{ what = 'the certificate has no private key'; reason = 'binding_desired_key_missing'; change = { $script:new.HasPrivateKey = $false } }
            @{ what = 'the console did not choose the service'; reason = 'worker_role_consent_required'; change = { $ctx.ConsoleRoles = 'iis' } }
            @{ what = 'too little time is left'; reason = 'lease_expired'; change = { $script:lost = 40 } }
        ) {
            $script:previous = $oldFp; $script:desired = $newFp
            . $change
            $before = Get-Config
            (Invoke-TargetBind 'op_deliver' $script:previous $script:desired).result.reason | Should -BeExactly $reason
            Get-Config | Should -BeExactly $before
            $script:steps.Count | Should -Be 0
        }

        It 'never accepts local consent, also not from a file that names every kind' {
            $ctx.ConsoleRoles = ''
            $before = Get-Config
            foreach ($file in @(
                { Save-WorkerRoleConsent $directory }
                { Write-WorkerText (Join-Path $directory 'delivery-consent.json') (ConvertTo-Json -Compress @{ version = $script:WorkerV1.Agent; kinds = $script:WorkerRoleNames }) }
            )) {
                . $file
                (Invoke-TargetBind ('op_' + [Guid]::NewGuid().ToString('N')) $oldFp $newFp).result.reason | Should -BeExactly 'worker_role_consent_required'
                Get-WorkerRoleReport $ctx | Should -BeExactly 'local:http_sys_app+iis+ldaps+rdgw+rdp_listener+rds_role+sstp+winrm_https'
            }
            Get-Config | Should -BeExactly $before
        }

        It 'writes nothing when the service changed between the check and the write' {
            # Another administrator is faster, by exactly the time between the record and the write.
            $script:onIntent = { $script:registry[$script:sqlValue] = Get-Hex $script:foreign; $script:rows[1].Hash = Get-Hex $script:foreign
                $script:entries['ip|::|8172'].Hash = $script:foreign.Hash; $script:proxy = $script:foreign.Thumbprint; $script:farm['fs2.example.test'] = $script:foreign.Thumbprint; $script:theirs = Get-Config }
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_service_changed'
            Get-Config | Should -BeExactly $script:theirs
            $script:steps | Where-Object { $_ -cnotmatch '\A(?:intent|grant|writing|revoke|right_ended|closed unapplied)\z' } | Should -BeNullOrEmpty
            @(Get-OpenChange).Count | Should -Be 0
            $script:rights.Count | Should -Be 0
        }
    }

    # The agent ends after each step of a change. "next" is what the next start leaves when nobody
    # changed anything in between. The steps are compared with a complete run, so none is missing.
    Context 'The agent ends after a step: <title>' -ForEach @(
        @{ title = 'SQL Server'; kind = 'sql_server'; start = {}; steps = @(
            @{ step = 'intent'; next = 'old' }, @{ step = 'grant'; next = 'old' }, @{ step = 'writing'; next = 'old' }, @{ step = 'registry'; next = 'old' }
            @{ step = 'selected'; next = 'old' }, @{ step = 'stopping ExampleReport'; next = 'old' }, @{ step = 'stop ExampleReport'; next = 'old uncertain' }, @{ step = 'stopped ExampleReport'; next = 'old' }
            @{ step = 'stopping SQLAgent$PROD01'; next = 'old' }, @{ step = 'stop SQLAgent$PROD01'; next = 'old uncertain' }, @{ step = 'stopped SQLAgent$PROD01'; next = 'old' }, @{ step = 'stopping MSSQL$PROD01'; next = 'old' }
            @{ step = 'stop MSSQL$PROD01'; next = 'new uncertain' }, @{ step = 'stopped MSSQL$PROD01'; next = 'new' }, @{ step = 'start MSSQL$PROD01'; next = 'new' }, @{ step = 'started MSSQL$PROD01'; next = 'new' }
            @{ step = 'start SQLAgent$PROD01'; next = 'new' }, @{ step = 'started SQLAgent$PROD01'; next = 'new' }, @{ step = 'start ExampleReport'; next = 'new' }, @{ step = 'started ExampleReport'; next = 'new' }
            @{ step = 'closed applied'; next = 'new' }) }
        @{ title = 'SQL Server that rejects the new certificate'; kind = 'sql_server'
            start = { param($Service) if ($Service -ceq 'MSSQL$PROD01' -and (Test-Selected $script:new 'sql_server')) { $script:services[$Service].State = 'Stopped'; $script:services[$Service].Process = 0 } }; steps = @(
            @{ step = 'intent'; next = 'old' }, @{ step = 'grant'; next = 'old' }, @{ step = 'writing'; next = 'old' }, @{ step = 'registry'; next = 'old' }
            @{ step = 'selected'; next = 'old' }, @{ step = 'stopping ExampleReport'; next = 'old' }, @{ step = 'stop ExampleReport'; next = 'old uncertain' }, @{ step = 'stopped ExampleReport'; next = 'old' }
            @{ step = 'stopping SQLAgent$PROD01'; next = 'old' }, @{ step = 'stop SQLAgent$PROD01'; next = 'old uncertain' }, @{ step = 'stopped SQLAgent$PROD01'; next = 'old' }, @{ step = 'stopping MSSQL$PROD01'; next = 'old' }
            @{ step = 'stop MSSQL$PROD01'; next = 'new uncertain' }, @{ step = 'stopped MSSQL$PROD01'; next = 'old' }, @{ step = 'start MSSQL$PROD01'; next = 'old' }, @{ step = 'registry'; next = 'old' }
            @{ step = 'back'; next = 'old' }, @{ step = 'start MSSQL$PROD01'; next = 'old' }, @{ step = 'started MSSQL$PROD01'; next = 'old' }, @{ step = 'start SQLAgent$PROD01'; next = 'old' }
            @{ step = 'started SQLAgent$PROD01'; next = 'old' }, @{ step = 'start ExampleReport'; next = 'old' }, @{ step = 'started ExampleReport'; next = 'old' }, @{ step = 'closed unapplied'; next = 'old' }
            @{ step = 'revoke'; next = 'old' }, @{ step = 'right_ended'; next = 'old' }) }
        @{ title = 'Report server'; kind = 'reporting_services'; policy = 'standard'; start = {}; steps = @(
            @{ step = 'intent'; next = 'old' }, @{ step = 'remove ReportServerWebService'; next = 'old' }, @{ step = 'remove ReportServerWebApp'; next = 'old' }
            @{ step = 'create ReportServerWebApp'; next = 'old' }, @{ step = 'create ReportServerWebService'; next = 'new' }, @{ step = 'closed applied'; next = 'new' }) }
        @{ title = 'Report server with HTTP.sys settings'; kind = 'reporting_services'; policy = 'client certificates'; start = {}; steps = @(
            @{ step = 'intent'; next = 'old' }, @{ step = 'remove ReportServerWebService'; next = 'old' }, @{ step = 'remove ReportServerWebApp'; next = 'old' }
            @{ step = 'create ReportServerWebApp'; next = 'old' }, @{ step = 'create ReportServerWebService'; next = 'new' }, @{ step = 'settings'; next = 'new' }, @{ step = 'closed applied'; next = 'new' }) }
        @{ title = 'IIS Management Service'; kind = 'wmsvc'; start = {}; steps = @(
            @{ step = 'intent'; next = 'old' }, @{ step = 'http 0.0.0.0'; next = 'old' }, @{ step = 'http ::'; next = 'old' }, @{ step = 'registry'; next = 'new' }, @{ step = 'closed applied'; next = 'new' }) }
        @{ title = 'Web Application Proxy'; kind = 'wap'; start = {}; steps = @(
            @{ step = 'intent'; next = 'old' }, @{ step = 'proxy'; next = 'new' }, @{ step = 'closed applied'; next = 'new' }) }
        @{ title = 'AD FS'; kind = 'adfs'; start = {}; steps = @(
            @{ step = 'intent'; next = 'old' }, @{ step = 'farm fs1.example.test'; next = 'old' }, @{ step = 'farm fs2.example.test'; next = 'old' }, @{ step = 'communications'; next = 'new' }, @{ step = 'closed applied'; next = 'new' }) }
    ) {
        BeforeEach {
            $binding = $bindings[$kind]
            $script:onStart = $start
            if ($kind -ceq 'reporting_services') { $script:entries['ip|0.0.0.0|443'].Policy = $policy }
            # HTTP.sys lists its entries in a fixed order.
            Mock Get-WorkerHttpSysPortEntries { Use-Host; $keys = [string[]]@($script:entries.Keys); [Array]::Sort($keys, [StringComparer]::Ordinal); foreach ($name in $keys) { if ($script:entries[$name].Port -eq $Port) { Copy-FakeEntry $script:entries[$name] } } }
        }

        It 'covers every step' {
            [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp)
            $script:steps -join ', ' | Should -BeExactly (@($steps | ForEach-Object { $_.step }) -join ', ')
        }

        It 'returns to a complete state that runs, or stays there' {
            $before = Get-Config
            for ($at = 1; $at -le $steps.Count; $at++) {
                $because = "step $at, " + $steps[$at - 1].step
                $script:directory = $directory = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
                [void][IO.Directory]::CreateDirectory($directory)
                New-FakeHost
                $script:onStart = $start
                if ($kind -ceq 'reporting_services') { $script:entries['ip|0.0.0.0|443'].Policy = $policy }
                $script:dieAt = $at
                $ctx = New-TargetContext $directory
                $journal = Open-WorkerJournal $directory
                $journal.Imported[$newFp] = @{ Key = 'test-key' }
                try { [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp) } catch { }
                $script:dead | Should -BeTrue -Because $because
                $processes = @{}; foreach ($name in $script:services.Keys) { $processes[$name] = $script:services[$name].Process }

                $selected, $uncertain = $steps[$at - 1].next.Split(' ')
                $journal = Start-NextAgent
                if ($uncertain) {
                    # The agent asked this service to stop and did not see it stopped. It says so, starts
                    # neither it nor what would start it, and goes on once the service runs.
                    $service = $steps[$at - 1].step.Substring(5)
                    $down = @($script:services.Keys | Where-Object { $script:services[$_].State -ceq 'Stopped' } | Sort-Object)
                    $down | Should -Contain $service -Because $because
                    $script:steps | Where-Object { $_ -clike "start*$service" } | Should -BeNullOrEmpty -Because $because
                    $read = (Read-Target).result
                    $read.reason | Should -BeExactly 'binding_service_stop_uncertain' -Because $because
                    @($read.detail.Split('+') | Sort-Object) -join ' ' | Should -BeExactly ($down -join ' ') -Because $because
                    @(Get-OpenChange).Count | Should -Be 1 -Because $because
                    $refuses = $start.ToString().Trim() -and $selected -ceq 'new'
                    if ($refuses) { $script:registry[$script:sqlValue] = Get-Hex $script:old; $selected = 'old' }
                    $script:services[$service].State = 'Running'; $script:services[$service].Process = ++$script:processes
                    $journal = Start-NextAgent
                    if ($refuses) {
                        # Whether it started before or after the administrator selected the previous certificate is not known.
                        @(Get-OpenChange)[0].held | Should -BeExactly 'binding_service_restart_left' -Because $because
                        $script:services[$service].Process = ++$script:processes
                        $journal = Start-NextAgent
                    }
                }
                @(Get-OpenChange).Count | Should -Be 0 -Because $because
                @($script:steps | Where-Object { $_ -clike 'stop *' }).Count | Should -Be 0 -Because $because
                Get-Services | Should -BeExactly 'ExampleReport=Running MSSQL$PROD01=Running SQLAgent$PROD01=Running' -Because $because
                foreach ($name in $processes.Keys) { if ($processes[$name]) { $script:services[$name].Process | Should -Be $processes[$name] -Because "$because, $name was running" } }
                if ($selected -ceq 'old') {
                    Get-Config | Should -BeExactly $before -Because $because
                    $journal.Written.Count | Should -Be 0 -Because $because
                } else {
                    Test-Selected $script:new | Should -BeTrue -Because $because
                    @($journal.Written.Values) -join ',' | Should -BeExactly $newFp -Because $because
                    if ($kind -ceq 'reporting_services') { $script:entries['ip|0.0.0.0|443'].Policy | Should -BeExactly $policy -Because $because }
                }
                # Whatever comes next, the repair is over.
                $state = (Get-Config) + (Get-Services)
                $journal = Start-NextAgent
                $script:steps.Count | Should -Be 0 -Because $because
                (Get-Config) + (Get-Services) | Should -BeExactly $state -Because $because
                (Read-Target).result.fingerprint | Should -BeExactly $(if ($selected -ceq 'old') { $oldFp } else { $newFp }) -Because $because
            }
        }

        It 'touches nothing when an administrator <what> in between, and holds the change' -ForEach @(
            @{ what = 'selected another certificate'; change = {
                switch ($kind) {
                    'sql_server' { $script:registry[$script:sqlValue] = Get-Hex $script:foreign }
                    'wmsvc' { $script:registry["$script:wmsvc|SslCertificateHash"] = [byte[]]$script:foreign.Hash }
                    'reporting_services' { $script:entries.Remove('ip|0.0.0.0|443'); $script:rows.Clear(); $script:rows.Add(@{ Application = 'ReportServerWebApp'; Hash = Get-Hex $script:foreign; Address = '0.0.0.0'; Port = 443 })
                        Set-FakeEntry '0.0.0.0' 443 $script:foreign.Hash '1d40ebc7-1983-4ac5-82aa-1e17a7ae9a0e' }
                    'adfs' { $script:communications = $script:foreign.Thumbprint }
                    default { $script:proxy = $script:foreign.Thumbprint }
                }
            } }
            @{ what = 'changed the places'; change = {
                switch ($kind) {
                    'sql_server' { $script:registry['SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL|PROD01'] = 'MSSQL17.PROD01'; $script:registry['SOFTWARE\Microsoft\Microsoft SQL Server\MSSQL17.PROD01\MSSQLServer\SuperSocketNetLib|Certificate'] = $script:registry[$script:sqlValue] }
                    'wmsvc' { Set-FakeEntry '192.0.2.10' 8172 $script:old.Hash 'aaaaaaaa-0000-4000-8000-000000000001' }
                    'reporting_services' { $script:rows.Add(@{ Application = 'ReportServerWebApp'; Hash = Get-Hex $script:old; Address = '192.0.2.10'; Port = 443 }) }
                    { $_ -cin @('wap','adfs') } { $script:places += 'portal.example.test:443' }
                }
            } }
        ) {
            for ($at = 1; $at -le $steps.Count; $at++) {
                $because = "step $at, " + $steps[$at - 1].step
                $directory = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
                [void][IO.Directory]::CreateDirectory($directory)
                New-FakeHost
                $script:onStart = $start
                if ($kind -ceq 'reporting_services') { $script:entries['ip|0.0.0.0|443'].Policy = $policy }
                $script:dieAt = $at
                $ctx = New-TargetContext $directory
                $journal = Open-WorkerJournal $directory
                $journal.Imported[$newFp] = @{ Key = 'test-key' }
                try { [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp) } catch { }
                $script:dead = $false
                . $change
                $config = Get-Selections

                $journal = Start-NextAgent
                Get-Selections | Should -BeExactly $config -Because $because
                $open = @(Get-OpenChange)
                if ($steps[$at - 1].step -cmatch '\A(?:closed |revoke|right_ended)') { $open.Count | Should -Be 0 -Because $because; continue }
                # The agent started what it had stopped. Whatever is still down is named.
                $down = @($script:services.Keys | Where-Object { $script:services[$_].State -ceq 'Stopped' } | Sort-Object)
                if (!$start.ToString().Trim() -and $steps[$at - 1].step -cnotlike 'stop *') { $down.Count | Should -Be 0 -Because $because }
                if ($steps[$at - 1].step -clike 'stop *') { $down | Should -Contain $steps[$at - 1].step.Substring(5) -Because $because }
                $state = $config + (Get-Services)
                $open.Count | Should -Be 1 -Because $because
                $open[0].held | Should -BeExactly 'binding_service_changed' -Because $because
                # A read shows the reason and settles nothing. Neither does the next start or a delivery.
                $read = (Read-Target).result
                $read.reason | Should -BeExactly 'binding_service_changed' -Because $because
                @(([string]$read['detail']).Split('+') | Sort-Object) -join ' ' | Should -BeExactly ($down -join ' ') -Because $because
                [void](Start-NextAgent)
                (Invoke-TargetBind 'op_next' $oldFp $newFp).result.reason | Should -BeExactly 'binding_service_changed' -Because $because
                (Get-Selections) + (Get-Services) | Should -BeExactly $state -Because $because
                @(Get-OpenChange).Count | Should -Be 1 -Because $because
                foreach ($name in $down) { (Get-WorkerServiceHoldLines @(Get-OpenChange)[0]) -join '|' | Should -Match ('topped by the agent.*Check and start: .*' + [regex]::Escape($name)) -Because $because }
            }
        }
    }

    # Every place where the agent can end, times what SQL Server does then, times what is selected then.
    # The expected result comes from what is true on the host, not from the steps of the agent: $script:read
    # knows which selection each process read.
    Context 'Close or hold after an interruption: SQL Server <plan>, <selection> selected' -ForEach @(
        foreach ($plan in @('ran before','was stopped before')) { foreach ($selection in @('previous','new','third','unreadable')) { @{ plan = $plan; selection = $selection } } }
    ) {
        It 'follows one rule, at the first and the second start of the agent' {
            $binding = $bindings.sql_server
            $main = 'MSSQL$PROD01'
            $stopped = { foreach ($name in @($script:services.Keys)) { $script:services[$name].State = 'Stopped'; $script:services[$name].Process = 0 } }
            $stopMain = { $script:services['MSSQL$PROD01'].State = 'Stopped'; $script:services['MSSQL$PROD01'].Process = 0 }
            $startMain = { $script:services['MSSQL$PROD01'].State = 'Running'; $script:services['MSSQL$PROD01'].Process = ++$script:processes; Add-ReadSelection }
            $prepare = {
                $script:directory = $directory = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
                [void][IO.Directory]::CreateDirectory($directory)
                New-FakeHost
                foreach ($process in 1..200) { $script:read[$process] = Get-Hex $script:old }
                if ($plan -ceq 'was stopped before') { . $stopped }
                $script:unreadable = $false
                $ctx = New-TargetContext $directory
                $journal = Open-WorkerJournal $directory
                $journal.Imported[$newFp] = @{ Key = 'test-key' }
            }
            Mock Get-WorkerRegistryNames { if ($script:unreadable) { throw 'access denied' }; 'PROD01' }
            . $prepare
            [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp)
            $points = @($script:steps)
            $points.Count | Should -BeGreaterThan 3
            $ran = @(if ($plan -ceq 'ran before') { $main, 'SQLAgent$PROD01', 'ExampleReport' })
            for ($at = 1; $at -lt $points.Count; $at++) {
                foreach ($service in @('stays as it is','starts with this selection','started before this selection','started with a third one in between','is stopped','starts by itself later','ends by itself later')) {
                    $because = 'ended after step ' + $at + ' (' + $points[$at - 1] + '), SQL Server ' + $service
                    . $prepare
                    $script:dieAt = $at
                    try { [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp) } catch { }
                    $script:dead | Should -BeTrue -Because $because
                    if ($service -ceq 'started before this selection') { . $startMain }
                    if ($service -ceq 'started with a third one in between') { $script:registry[$script:sqlValue] = Get-Hex $script:foreign; . $startMain }
                    switch ($selection) {
                        'previous' { $script:registry[$script:sqlValue] = Get-Hex $script:old }
                        'new' { $script:registry[$script:sqlValue] = Get-Hex $script:new }
                        'third' { $script:registry[$script:sqlValue] = Get-Hex $script:foreign }
                        'unreadable' { $script:unreadable = $true }
                    }
                    $script:once = $null
                    switch ($service) {
                        'starts with this selection' { . $startMain }
                        'is stopped' { . $stopMain }
                        'starts by itself later' { . $stopMain; $script:once = $startMain }
                        'ends by itself later' { if ($script:services['MSSQL$PROD01'].State -cne 'Running') { . $startMain }; $script:once = $stopMain }
                    }
                    $script:onWait = { if ($null -ne $script:once) { $act = $script:once; $script:once = $null; . $act } }
                    foreach ($start in 1..2) {
                        $because2 = "$because, start $start"
                        [void](Start-NextAgent)
                        $now = $script:services['MSSQL$PROD01']
                        $selected = $script:registry[$script:sqlValue]
                        $down = @($ran | Where-Object { $script:services[$_].State -cne 'Running' })
                        $open = @(Get-OpenChange)
                        # The agent never stops a service at its start.
                        @($script:steps | Where-Object { $_ -clike 'stop *' }).Count | Should -Be 0 -Because $because2
                        if ($open.Count -eq 0) {
                            $script:unreadable | Should -BeFalse -Because $because2
                            $selected | Should -BeIn @((Get-Hex $script:old), (Get-Hex $script:new)) -Because $because2
                            $down.Count | Should -Be 0 -Because $because2
                            if ($now.State -ceq 'Running') { $script:read[$now.Process] | Should -BeExactly $selected -Because $because2 }
                            else { $plan | Should -BeExactly 'was stopped before' -Because $because2 }
                            $closed = @([IO.File]::ReadAllLines((Join-Path $directory 'service-changes.jsonl')) | Where-Object { $_ -like '*"service_closed"*' })[-1]
                            $closed | Should -BeLike $(if ($selected -ceq (Get-Hex $script:new)) { '*"applied"*' } else { '*"unapplied"*' }) -Because $because2
                            if ($selected -ceq (Get-Hex $script:old)) { $script:rights.Count | Should -Be 0 -Because $because2 }
                            break
                        }
                        $hold = $open[0]
                        # A service that the agent itself stopped counts too when it was stopped before the change.
                        $named = @(if (!$ran.Count -and $now.State -cne 'Running' -and ($hold.services[-1]['state'] -or $hold.down.Count)) { $main } else { $down })
                        @($hold.down) -join ' ' | Should -BeExactly ($named -join ' ') -Because $because2
                        $expected = if ($script:unreadable) { 'binding_service_unreadable' }
                            elseif ($selected -cnotin @((Get-Hex $script:old), (Get-Hex $script:new))) { 'binding_service_changed' }
                            elseif ($named.Count) {
                                $unsure = @($hold.services | Where-Object { $_['state'] -ceq 'stopping' -and $_.name -cin $named } | ForEach-Object { $_.name })
                                if ($named[0] -ceq $main -and $main -cnotin $unsure) { 'binding_service_down' }
                                elseif ($unsure.Count) { 'binding_service_stop_uncertain' }
                                else { 'binding_service_dependents' }
                            } else { 'binding_service_restart_left' }
                        $hold.held | Should -BeExactly $expected -Because $because2
                    }
                    if ($open.Count -eq 0) { continue }
                    # Every hold has a way out: a certificate of the change, and every service running with it.
                    $script:unreadable = $false; $script:onWait = {}
                    $script:registry[$script:sqlValue] = Get-Hex $script:old
                    foreach ($name in @($script:services.Keys)) { $script:services[$name].State = 'Running'; $script:services[$name].Process = ++$script:processes; Add-ReadSelection }
                    [void](Start-NextAgent)
                    $open = @(Get-OpenChange)
                    if ($open.Count) {
                        # The agent did not see this process start with the selection. One more start is proof.
                        $open[0].held | Should -BeExactly 'binding_service_restart_left' -Because $because
                        . $startMain
                        [void](Start-NextAgent)
                    }
                    @(Get-OpenChange).Count | Should -Be 0 -Because $because
                }
            }
        }
    }

    # Whatever the agent had done when it ended: a host that it may not change keeps its selection, and
    # services that the agent stopped run again.
    Context 'A host that the agent may not change: <kind>, <why>' -ForEach @(
        foreach ($kind in @('sql_server','reporting_services','adfs')) {
            @{ kind = $kind; why = 'local block'; offline = $false; forbid = { Write-WorkerText (Join-Path $directory 'roles-disabled') 'no' }; allow = { [IO.File]::Delete((Join-Path $directory 'roles-disabled')) } }
            @{ kind = $kind; why = 'read-only mode'; offline = $false; forbid = { $ctx.ReadOnly = $true }; allow = { $ctx.ReadOnly = $false } }
            @{ kind = $kind; why = 'the role was withdrawn'; offline = $false; forbid = { $ctx.ConsoleRoles = 'wmsvc' }; allow = { $ctx.ConsoleRoles = $script:allRoles } }
            @{ kind = $kind; why = 'the console sends no roles'; offline = $false; forbid = { $ctx.ConsoleRoles = '' }; allow = { $ctx.ConsoleRoles = $script:allRoles } }
            @{ kind = $kind; why = 'the console does not answer'; offline = $true; forbid = {}; allow = {} }
        }
    ) {
        It 'writes no selection after an interruption, says why, and continues when it may' {
            $binding = $bindings[$kind]
            $held = 0
            $points = 0
            for ($at = 1; $points -eq 0 -or $at -lt $points; $at++) {
                $directory = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
                [void][IO.Directory]::CreateDirectory($directory)
                New-FakeHost
                # The report server loses these when it creates its registration again.
                $script:entries['ip|0.0.0.0|443'].Policy = 'client certificates'
                $settings = $script:entries['ip|0.0.0.0|443'].Policy
                $ctx = New-TargetContext $directory
                $script:allRoles = $ctx.ConsoleRoles
                $journal = Open-WorkerJournal $directory
                $journal.Imported[$newFp] = @{ Key = 'test-key' }
                if ($points -eq 0) { [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp); $points = $script:steps.Count; $at = 0; continue }
                $script:dieAt = $at
                try { [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp) } catch { }
                $because = "ended after step $at of $points"
                $script:dead | Should -BeTrue -Because $because
                $selections = Get-Selections
                . $forbid
                foreach ($start in 1..2) { $journal = Start-NextAgent -Offline:$offline }
                Get-Selections | Should -BeExactly $selections -Because $because
                @($script:steps | Where-Object { $_ -clike 'stop *' }).Count | Should -Be 0 -Because $because
                $open = @(Get-OpenChange)
                if ($open.Count) {
                    if ($open[0].held -ceq 'binding_service_blocked') {
                        $held++
                        (Read-Target).result.reason | Should -BeExactly 'binding_service_blocked' -Because $because
                        # A delivery is refused too, and settles nothing.
                        if (!$offline) { [void](Invoke-TargetBind 'op_next' $oldFp $newFp); Get-Selections | Should -BeExactly $selections -Because $because }
                    } else { $open[0].held | Should -BeExactly 'binding_service_stop_uncertain' -Because $because }
                }
                . $allow
                [void](Start-NextAgent)
                foreach ($open in @(Get-OpenChange)) { $open.held | Should -BeExactly 'binding_service_stop_uncertain' -Because $because }
                $script:entries['ip|0.0.0.0|443'].Policy | Should -BeExactly $settings -Because $because
            }
            $held | Should -BeGreaterThan 0
        }
    }

    Context 'A block that arrives during a change' {
        BeforeEach { $binding = $bindings.sql_server; $block = { Write-WorkerText (Join-Path $script:directory 'roles-disabled') 'no' }; $script:directory = $directory }

        It 'does not select the new certificate' {
            $before = Get-Config
            $script:onIntent = $block
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'worker_role_consent_required'
            Get-Config | Should -BeExactly $before
            @(Get-OpenChange).Count | Should -Be 0
        }

        It 'stops nothing when <what> directly after the write' -ForEach @(
            @{ what = 'the block arrives'; forbid = { Write-WorkerText (Join-Path $script:directory 'roles-disabled') 'no' }; reason = 'binding_service_blocked'; selected = 'new' }
            @{ what = 'the restart is withdrawn'; forbid = { $ctx.ConsoleRoles = 'sql_server' }; reason = 'binding_service_set_failed'; selected = 'old' }
        ) {
            $processes = @($script:services.Values | ForEach-Object { $_.Process }) -join ' '
            $script:onWrite = $forbid
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly $reason
            $script:steps | Where-Object { $_ -clike 'stop*' } | Should -BeNullOrEmpty
            @($script:services.Values | ForEach-Object { $_.Process }) -join ' ' | Should -BeExactly $processes
            Test-Selected (Get-Variable $selected -ValueOnly -Scope Script) | Should -BeTrue
            # Once it may write again, the previous certificate comes back. That needs no restart.
            [IO.File]::Delete((Join-Path $directory 'roles-disabled')); $script:onWrite = {}
            [void](Start-NextAgent)
            Test-Selected $script:old | Should -BeTrue
            @(Get-OpenChange).Count | Should -Be 0
            @($script:services.Values | ForEach-Object { $_.Process }) -join ' ' | Should -BeExactly $processes
        }

        It 'does not select the previous certificate when the service does not start with the new one' {
            $script:onStop = $block
            $script:onStart = { param($Service) if ($Service -ceq 'MSSQL$PROD01' -and (Test-Selected $script:new 'sql_server')) { $script:services[$Service].State = 'Stopped'; throw 'start failed' } }
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_service_blocked'
            Test-Selected $script:new | Should -BeTrue
            (Read-Target).result.detail | Should -BeExactly 'MSSQL$PROD01+SQLAgent$PROD01+ExampleReport'
            @(Get-WorkerServiceHoldLines @(Get-OpenChange)[0]) -join "`n" | Should -Match 'not allowed to write now'
            [IO.File]::Delete((Join-Path $directory 'roles-disabled')); $script:onStop = {}
            [void](Start-NextAgent)
            Test-Selected $script:old | Should -BeTrue
            @(Get-OpenChange).Count | Should -Be 0
            Get-Services | Should -Not -Match 'Stopped'
        }
    }

    Context 'Refusals by service: <kind>' -ForEach @(
        @{ kind = 'sql_server'; cases = @(
            @{ what = 'the instance does not exist'; reason = 'binding_sql_instance_missing'; change = { $binding.params.instance = 'PROD02' } }
            @{ what = 'the name differs in case'; reason = 'binding_sql_instance_missing'; change = { $binding.params.instance = 'prod01' } }
            @{ what = 'the registry names a cluster'; reason = 'binding_sql_clustered'; change = { $script:registry["$script:sql\Cluster|ClusterName"] = 'SQLCLU01' } }
            @{ what = 'the instance is clustered'; reason = 'binding_sql_clustered'; change = { $script:clustered = $true } }
            @{ what = 'nothing says whether it is clustered'; reason = 'binding_sql_topology_unknown'; change = { $script:clustered = $null } }
            @{ what = 'nothing says whether it has availability groups'; reason = 'binding_sql_topology_unknown'; change = { $script:registry.Remove("$script:sql\MSSQLServer\HADR|HADR_Enabled") } }
            @{ what = 'the key is in a newer provider'; reason = 'binding_service_key_type'; change = { $script:link.Provider = 'Microsoft Software Key Storage Provider'; $script:link.Type = 0; $script:link.KeySpec = 0 } }
            @{ what = 'the key is a signature key'; reason = 'binding_service_key_type'; change = { $script:link.KeySpec = 2 } }
            @{ what = 'the certificate lists no uses'; reason = 'binding_certificate_usage'; change = { $script:new.Extensions = @{} } }
            @{ what = 'the instance has no identity of its own'; reason = 'binding_service_identity'; change = { $script:registry['SYSTEM\CurrentControlSet\Services\MSSQL$PROD01|ServiceSidType'] = 0 } }
            @{ what = 'nothing says whether it has an identity of its own'; reason = 'binding_service_identity'; change = { $script:registry.Remove('SYSTEM\CurrentControlSet\Services\MSSQL$PROD01|ServiceSidType') } }
            @{ what = 'a dependent service is paused'; reason = 'binding_service_stop_refused'; change = { $script:services['ExampleReport'].State = 'Paused' } }
            @{ what = 'the service is starting'; reason = 'binding_service_stop_refused'; change = { $script:services['MSSQL$PROD01'].State = 'Start Pending' } }) }
        @{ kind = 'reporting_services'; cases = @(
            @{ what = 'the report server does not exist'; reason = 'binding_report_server_missing'; change = { $binding.params.instance = 'OTHER' } }
            @{ what = 'there is no binding yet'; reason = 'binding_service_unbound'; change = { $script:rows.Clear() } }
            @{ what = 'its applications use two certificates'; reason = 'binding_service_copies_differ'; change = { $script:rows[1].Hash = $script:foreign.Thumbprint } }
            @{ what = 'HTTP.sys has another certificate'; reason = 'binding_service_copies_differ'; change = { $script:entries['ip|0.0.0.0|443'].Hash = $script:foreign.Hash } }
            @{ what = 'HTTP.sys has no registration'; reason = 'binding_service_copies_differ'; change = { $script:entries.Clear() } }
            @{ what = 'the certificate is in another store'; reason = 'binding_other_store'; change = { $script:entries['ip|0.0.0.0|443'].Store = 'WebHosting' } }
            @{ what = 'an IIS site uses the port'; reason = 'binding_service_shared_port'; change = { Mock Test-WorkerHttpsEndpointShared { $true } } }
            @{ what = 'RD Gateway uses the port'; reason = 'binding_service_shared_port'; change = { Mock Get-WorkerGatewayPortRefusal { 'binding_http_sys_rdgw' } } }
            @{ what = 'WinRM uses the port'; reason = 'binding_service_shared_port'; change = { Mock Test-WorkerWinRMPort { $true } } }
            @{ what = 'AD FS registered the port'; reason = 'binding_service_shared_port'; change = { $script:entries['ip|0.0.0.0|443'].AppId = '5d89a20c-beab-4389-9447-324788eb944a' } }
            @{ what = 'the registration has no application ID'; reason = 'binding_service_shared_port'; change = { $script:entries['ip|0.0.0.0|443'].AppId = '00000000-0000-0000-0000-000000000000' } }
            @{ what = 'the registration has the ID of IIS'; reason = 'binding_service_shared_port'; change = { $script:entries['ip|0.0.0.0|443'].AppId = $script:WorkerIisAppId } }
            @{ what = 'a name on the port belongs to another program'; reason = 'binding_service_shared_port'; change = { Set-FakeEntry 'app.example.test' 443 $script:old.Hash 'aaaaaaaa-0000-4000-8000-000000000001' 'sni' } }
            @{ what = 'another account reserved a URL on the port'; reason = 'binding_service_shared_port'; change = { Add-FakeUrl 'https://+:443/other/' 'S-1-5-80-9-9-9-9-9' } }
            @{ what = 'everybody may listen on a URL of the port'; reason = 'binding_service_shared_port'; change = { $script:urls.RemoveAt(1); Add-FakeUrl 'https://+:443/Reports/' 'S-1-1-0' } }
            @{ what = 'a reservation cannot be understood'; reason = 'binding_service_shared_port'; change = { $script:urls[1].Sddl = 'not sddl' } }
            @{ what = 'it has no reservation of its own'; reason = 'binding_service_shared_port'; change = { $script:urls.RemoveAt(1); $script:urls.RemoveAt(1) } }
            @{ what = 'its account is one that other software shares'; reason = 'binding_service_shared_port'; change = { $script:reportSid = 'S-1-5-20'; $script:urls.RemoveAt(1); $script:urls.RemoveAt(1); Add-FakeUrl 'https://+:443/Reports/' 'S-1-5-20' } }
            @{ what = 'BranchCache runs on the port'; reason = 'binding_service_shared_port'; change = { $script:installed.PeerDistSvc = 'Running'; Add-FakeUrl 'https://+:443/C574AC30-5794-4AEE-B1BB-6651C5315029/' 'S-1-5-20' } }
            @{ what = 'there are more report servers than the agent reads'; reason = 'binding_service_too_many'; change = { Mock Get-WorkerReportServerConfigs { throw 'binding_service_too_many' } } }
            @{ what = 'the other roles cannot be read'; reason = 'binding_http_sys_unreadable'; change = { Mock Test-WorkerHttpsEndpointShared { throw 'access denied' } } }) }
        @{ kind = 'wmsvc'; cases = @(
            @{ what = 'the service is not installed'; reason = 'binding_management_service_missing'; change = { $script:installed.Remove('WMSvc') } }
            @{ what = 'its port has no registration'; reason = 'binding_service_unbound'; change = { $script:registry["$script:wmsvc|Port"] = 8173 } }
            @{ what = 'the registry names another certificate'; reason = 'binding_service_copies_differ'; change = { $script:registry["$script:wmsvc|SslCertificateHash"] = [byte[]]$script:foreign.Hash } }
            @{ what = 'the registry names no certificate'; reason = 'binding_service_copies_differ'; change = { $script:registry.Remove("$script:wmsvc|SslCertificateHash") } }
            @{ what = 'IPv6 has another certificate'; reason = 'binding_service_copies_differ'; change = { $script:entries['ip|::|8172'].Hash = $script:foreign.Hash } }
            @{ what = 'another program has an address of the port with the same certificate'; reason = 'binding_service_shared_port'; change = { Set-FakeEntry '192.0.2.10' 8172 $script:old.Hash 'aaaaaaaa-0000-4000-8000-000000000001' } }
            @{ what = 'an address of the port is not the configured one'; reason = 'binding_service_shared_port'; change = { Set-FakeEntry '192.0.2.10' 8172 $script:old.Hash 'd7d72267-fcf9-4424-9eec-7e1d8dcec9a9' } }
            @{ what = 'the registration has another application ID'; reason = 'binding_service_shared_port'; change = { $script:entries['ip|0.0.0.0|8172'].AppId = 'aaaaaaaa-0000-4000-8000-000000000001' } }
            @{ what = 'another account reserved a URL on the port'; reason = 'binding_service_shared_port'; change = { Add-FakeUrl 'https://+:8172/other/' 'S-1-5-80-9-9-9-9-9' } }
            @{ what = 'an IIS site uses the port'; reason = 'binding_service_shared_port'; change = { Mock Test-WorkerHttpsEndpointShared { $true } } }
            @{ what = 'its reservation denies it the port'; reason = 'binding_service_shared_port'; change = { $script:urls[0].Sddl = $script:urls[0].Sddl.Replace('(A;', '(D;') } }
            @{ what = 'its reservation lets it only delegate'; reason = 'binding_service_shared_port'; change = { $script:urls[0].Sddl = $script:urls[0].Sddl.Replace(';GX;', ';GW;') } }
            @{ what = 'its reservation both grants and denies'; reason = 'binding_service_shared_port'; change = { $script:urls[0].Sddl += $script:urls[0].Sddl.Substring(2).Replace('(A;', '(D;') } }
            @{ what = 'its reservation is for HTTP'; reason = 'binding_service_shared_port'; change = { $script:urls[0].Url = 'http://*:8172/' } }
            @{ what = 'a report server uses the port'; reason = 'binding_service_shared_port'; change = { Mock Get-WorkerReportServerBindings { @{ Instance = 'SSRS'; Port = 8172 } } } }) }
        @{ kind = 'wap'; cases = @(
            @{ what = 'the proxy is not installed'; reason = 'binding_federation_unavailable'; change = { $script:installed.Remove('appproxysvc') } }
            @{ what = 'the certificate lacks the service name'; reason = 'binding_certificate_names'; change = { $script:names[$script:new.Thumbprint] = @('other.example.test') } }
            @{ what = 'the certificate loses the name for device registration'; reason = 'binding_certificate_names'; change = { $script:names[$script:old.Thumbprint] += 'enterpriseregistration.example.net' } }
            @{ what = 'there is no TLS binding'; reason = 'binding_service_unbound'; change = { $script:places = @() } }
            @{ what = 'it has more bindings than the agent reads'; reason = 'binding_service_too_many'; change = { $script:places += @(1..70 | ForEach-Object { "n$_.example.test:443" }) } }) }
        @{ kind = 'adfs'; cases = @(
            @{ what = 'AD FS is not installed'; reason = 'binding_federation_unavailable'; change = { $script:installed.Remove('adfssrv') } }
            @{ what = 'this is a secondary server'; reason = 'binding_adfs_not_primary'; change = { $script:adfsRole = 'SecondaryComputer' } }
            @{ what = 'the farm has another server'; reason = 'binding_adfs_farm_differs'; detail = 'fs1.example.test+fs2.example.test+fs3.example.test'; change = { $script:farm['fs3.example.test'] = $script:old.Thumbprint } }
            @{ what = 'the farm lost a server'; reason = 'binding_adfs_farm_differs'; detail = 'fs1.example.test'; change = { $script:farm.Remove('fs2.example.test') } }
            @{ what = 'AD FS does not let the agent read it'; reason = 'binding_adfs_farm_unreadable'; change = { $script:adfsRole = '' } }
            @{ what = 'another server does not answer'; reason = 'binding_adfs_farm_unreadable'; change = { $script:unreachable = $true } }
            @{ what = 'another server uses another certificate'; reason = 'binding_adfs_node_differs'; detail = 'fs2.example.test'; change = { $script:farm['fs2.example.test'] = $script:foreign.Thumbprint } }
            @{ what = 'another server does not have the new one'; reason = 'binding_adfs_node_not_ready'; detail = 'fs2.example.test'; change = { $script:nodesWithoutKey = @('fs2.example.test') } }
            @{ what = 'the service communications certificate would get a newer key'; reason = 'binding_service_key_type'; change = { $script:classic = $false } }
            @{ what = 'the certificate lacks the service name'; reason = 'binding_certificate_names'; change = { $script:names[$script:new.Thumbprint] = @('other.example.test') } }
            @{ what = 'there is no TLS binding'; reason = 'binding_service_unbound'; change = { $script:places = @() } }) }
    ) {
        It 'refuses before the first change when <_.what>' -ForEach $cases {
            $binding = $bindings[$kind]
            . $change
            $before = Get-Config
            $result = (Invoke-TargetBind 'op_deliver' $oldFp $newFp).result
            $result.reason | Should -BeExactly $reason
            [string]$result['detail'] | Should -BeExactly ([string]$_['detail'])
            Get-Config | Should -BeExactly $before
            $script:steps.Count | Should -Be 0
            @(Get-OpenChange).Count | Should -Be 0
        }
    }

    Context 'SQL Server' {
        BeforeEach { $binding = $bindings.sql_server }

        It 'selects without a restart when <what>' -ForEach @(
            @{ what = 'the console did not allow the restart'; steps = 'intent, grant, registry, closed applied'; change = { $ctx.ConsoleRoles = 'sql_server' } }
            @{ what = 'the topology is unknown and the restart not allowed'; steps = 'intent, grant, registry, closed applied'; change = { $ctx.ConsoleRoles = 'sql_server'; $script:clustered = $null } }
            @{ what = 'the instance has availability groups'; steps = 'intent, grant, registry, closed applied'; change = { $script:registry["$script:sql\MSSQLServer\HADR|HADR_Enabled"] = 1 } }
            @{ what = 'the service is stopped'; steps = 'intent, grant, writing, registry, selected, closed applied'; change = { foreach ($name in @($script:services.Keys)) { Set-FakeService $name 'Stopped' } } }
        ) {
            . $change
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
            Test-Selected $script:new | Should -BeTrue
            $script:steps -join ', ' | Should -BeExactly $steps
            # Only for the stopped service the agent knows which certificate it uses next.
            $path = Join-Path $directory 'worker.log'
            $log = if ([IO.File]::Exists($path)) { [IO.File]::ReadAllText($path) } else { '' }
            if ($what -ceq 'the service is stopped') {
                $log | Should -MatchExactly 'service_next_start:MSSQL\$PROD01'
                Get-WorkerEventText 'service_next_start:MSSQL$PROD01' | Should -BeLike '*was stopped before the change and still is*Service: MSSQL$PROD01.'
            } else { $log | Should -Not -Match 'service_next_start' }
        }

        It 'keeps the exact previous selection: <what>' -ForEach @(@{ what = 'empty'; value = '' }, @{ what = 'absent'; value = $null }) {
            if ($null -eq $value) { $script:registry.Remove($script:sqlValue) } else { $script:registry[$script:sqlValue] = $value }
            $script:onStart = { param($Service) if ($Service -ceq 'MSSQL$PROD01' -and (Test-Selected $script:new)) { $script:services[$Service].State = 'Stopped' } }
            $before = Get-Config
            (Read-Target).result.fingerprint | Should -BeExactly ''
            (Invoke-TargetBind 'op_deliver' '' $newFp).result.reason | Should -BeExactly 'binding_service_restored'
            Get-Config | Should -BeExactly $before
        }

        It 'puts the previous selection back when the service <what>' -ForEach @(
            @{ what = 'ends right after a successful start'; start = {}; wait = { if (Test-Selected $script:new 'sql_server') { $script:services['MSSQL$PROD01'].State = 'Stopped'; $script:services['MSSQL$PROD01'].Process = 0 } } }
            @{ what = 'comes back as another process'; start = {}; wait = { if (Test-Selected $script:new 'sql_server') { $script:processes++; $script:services['MSSQL$PROD01'].Process = $script:processes } } }
            @{ what = 'refuses to start'; wait = {}; start = { param($Service) if ((Test-Selected $script:new 'sql_server') -and $Service -ceq 'MSSQL$PROD01') { $script:services[$Service].State = 'Stopped'; throw 'start failed' } } }
        ) {
            $script:onStart = $start
            $script:onWait = $wait
            $before = Get-Config
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_service_restored'
            # Also the right to read the new key is gone again.
            Get-Config | Should -BeExactly $before
            Get-Services | Should -Not -Match 'Stopped'
            @(Get-OpenChange).Count | Should -Be 0
            (Read-Target).result.fingerprint | Should -BeExactly $oldFp
        }

        It 'reports a refused stop of <service>, leaves nothing stopped and does not call it a restart' -ForEach @(@{ service = 'MSSQL$PROD01' }, @{ service = 'SQLAgent$PROD01' }) {
            $script:refused = $service
            $script:onStop = { param($Service) if ($Service -ceq $script:refused) { throw 'access denied' } }
            $process = $script:services['MSSQL$PROD01'].Process
            $before = Get-Config
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_service_stop_refused'
            $script:services['MSSQL$PROD01'].Process | Should -Be $process
            Get-Config | Should -BeExactly $before
            Get-Services | Should -Not -Match 'Stopped'
            @(Get-OpenChange).Count | Should -Be 0
        }

        It 'starts a service again that stops only after the agent gave up waiting' {
            $script:asked = $null
            Mock Request-WorkerServiceStop -ParameterFilter { $Name -ceq 'SQLAgent$PROD01' } { $script:services[$Name].State = 'Stop Pending'; $script:asked = $script:elapsed }
            $script:onWait = { if ($null -ne $script:asked -and $script:elapsed -gt $script:asked + 40) { $script:asked = $null; $script:services['SQLAgent$PROD01'].State = 'Stopped'; $script:services['SQLAgent$PROD01'].Process = 0 } }
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_service_stop_refused'
            Get-Services | Should -Not -Match 'Stop'
            @(Get-OpenChange).Count | Should -Be 0
            Test-Selected $script:old | Should -BeTrue
        }

        It 'does not stop the service when another one began to depend on it' {
            $script:onWrite = { Set-FakeService 'ExampleLate'; $script:services['MSSQL$PROD01'].Dependents += 'ExampleLate' }
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_service_stop_refused'
            @($script:steps | Where-Object { $_ -clike 'stop *' }).Count | Should -Be 0
            Test-Selected $script:old | Should -BeTrue
        }

        It 'holds a service that is down also with the previous selection, until it runs' {
            $script:onStart = { param($Service) if ($Service -ceq 'MSSQL$PROD01') { $script:services[$Service].State = 'Stopped'; throw 'start failed' } }
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_service_down'
            (Read-Target).result.detail | Should -BeExactly 'MSSQL$PROD01+SQLAgent$PROD01+ExampleReport'
            Test-Selected $script:old | Should -BeTrue
            (Read-Target).result.reason | Should -BeExactly 'binding_service_down'
            (Get-Content -Raw (Join-Path $directory 'worker.log')) | Should -Match 'service_change_held:binding_service_down'
            Get-WorkerEventText 'service_change_held:binding_service_down' | Should -Match '\AHeld: the service does not run\..*select the previous one\. An unfinished certificate change'
            Get-WorkerEventText 'service_change_held:not_a_code' | Should -Not -Match 'Set on this binding'
            @(Get-WorkerServiceHoldLines @(Get-OpenChange)[0]) -join "`n" | Should -Match '(?s)SQL Server PROD01.*Held: the service does not run.*certificate  before .*Stopped by the agent and not started again\. Check and start: MSSQL\$PROD01, SQLAgent\$PROD01, ExampleReport'
            # The next start tries once more, with the previous selection, and does not repeat the row.
            $rows = [IO.File]::ReadAllLines((Join-Path $directory 'service-changes.jsonl')).Count
            [void](Start-NextAgent)
            [IO.File]::ReadAllLines((Join-Path $directory 'service-changes.jsonl')).Count | Should -Be $rows
            $script:onStart = {}
            [void](Start-NextAgent)
            @(Get-OpenChange).Count | Should -Be 0
            Get-Services | Should -Not -Match 'Stopped'
        }

        It 'holds the change when a service that depends on it does not come back, and never stops it for that' {
            $script:onStart = { param($Service) if ($Service -ceq 'ExampleReport') { $script:services[$Service].State = 'Stopped'; throw 'start failed' } }
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_service_dependents'
            Test-Selected $script:new | Should -BeTrue
            $process = $script:services['MSSQL$PROD01'].Process
            (Read-Target).result.reason | Should -BeExactly 'binding_service_dependents'
            @(Get-OpenChange).Count | Should -Be 1
            Set-FakeService 'ExampleReport'
            $journal = Start-NextAgent
            $script:services['MSSQL$PROD01'].Process | Should -Be $process
            @(Get-OpenChange).Count | Should -Be 0
            (Read-Target).result.fingerprint | Should -BeExactly $newFp
        }

        It 'does not claim the previous certificate for a process that can hold the new one' {
            # The new process does not keep its number, then refuses to stop.
            $script:onWait = { if ((Test-Selected $script:new 'sql_server') -and $script:services['MSSQL$PROD01'].Process) { $script:processes++; $script:services['MSSQL$PROD01'].Process = $script:processes
                $script:onStop = { param($Service) if ($Service -ceq 'MSSQL$PROD01') { throw 'access denied' } } } }
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_service_restart_left'
            Test-Selected $script:old | Should -BeTrue
            # The agent does not stop a service at its start. Once it runs as another process, the change is over.
            [void](Start-NextAgent)
            @(Get-OpenChange)[0].held | Should -BeExactly 'binding_service_restart_left'
            Set-FakeService 'MSSQL$PROD01' -Dependents 'SQLAgent$PROD01'
            [void](Start-NextAgent)
            @(Get-OpenChange).Count | Should -Be 0
        }

        It 'does not count a start from before the write as the restart' {
            $script:onIntent = { Set-FakeService 'MSSQL$PROD01' -Dependents 'SQLAgent$PROD01' }
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
            $script:steps | Should -Contain 'stop MSSQL$PROD01'
            Test-Selected $script:new | Should -BeTrue
        }

        It 'holds the change when it ended after the write and cannot know what the running process read' {
            $script:onIntent = { Set-FakeService 'MSSQL$PROD01' -Dependents 'SQLAgent$PROD01' }
            $script:dieOn = 'registry'
            try { [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp) } catch { }
            $process = $script:services['MSSQL$PROD01'].Process
            foreach ($again in 1..2) {
                [void](Start-NextAgent)
                @(Get-OpenChange).Count | Should -Be 1
                @(Get-OpenChange)[0].held | Should -BeExactly 'binding_service_restart_left'
                Test-Selected $script:new | Should -BeTrue
                $script:services['MSSQL$PROD01'].Process | Should -Be $process
            }
            # A process that came after the recorded one is proof.
            Set-FakeService 'MSSQL$PROD01' -Dependents 'SQLAgent$PROD01'
            $journal = Start-NextAgent
            @(Get-OpenChange).Count | Should -Be 0
            (Read-Target).result.fingerprint | Should -BeExactly $newFp
        }

        It 'does not start what somebody else stopped, and holds the change until it runs' {
            $script:onIntent = { Set-FakeService 'MSSQL$PROD01' -Dependents 'SQLAgent$PROD01' }
            $script:dieOn = 'selected'
            try { [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp) } catch { }
            foreach ($name in @($script:services.Keys)) { $script:services[$name].State = 'Stopped'; $script:services[$name].Process = 0 }
            foreach ($again in 1..2) {
                $journal = Start-NextAgent
                Test-Selected $script:old | Should -BeTrue
                Get-Services | Should -Not -Match 'Running'
                (Read-Target).result.reason | Should -BeExactly 'binding_service_down'
                (Read-Target).result.detail | Should -BeExactly 'MSSQL$PROD01+SQLAgent$PROD01+ExampleReport'
            }
            (Get-WorkerServiceHoldLines @(Get-OpenChange)[0]) -join "`n" | Should -Match 'not stopped by the agent\. Check and start: MSSQL\$PROD01, SQLAgent\$PROD01, ExampleReport'
            foreach ($name in @($script:services.Keys)) { $script:services[$name].State = 'Running'; $script:services[$name].Process = ++$script:processes }
            [void](Start-NextAgent)
            @(Get-OpenChange).Count | Should -Be 0
            Test-Selected $script:old | Should -BeTrue
        }

        It 'does not call a service that started before the write stopped' {
            # Stopped at the plan. It starts with the previous selection, right before the write.
            foreach ($name in @($script:services.Keys)) { $script:services[$name].State = 'Stopped'; $script:services[$name].Process = 0 }
            $script:onIntent = { Set-FakeService 'MSSQL$PROD01' -Dependents 'SQLAgent$PROD01' }
            $script:dieOn = 'closed applied'
            try { [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp) } catch { }
            $script:steps | Should -Contain 'start MSSQL$PROD01'
            $script:read[$script:services['MSSQL$PROD01'].Process] | Should -BeExactly (Get-Hex $script:new)
        }

        It 'names SQL Server first when it ended by itself before its dependents were started' {
            $script:dieOn = 'started MSSQL$PROD01'
            try { [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp) } catch { }
            $script:services['MSSQL$PROD01'].State = 'Stopped'; $script:services['MSSQL$PROD01'].Process = 0
            foreach ($again in 1..2) {
                $journal = Start-NextAgent
                (Read-Target).result.reason | Should -BeExactly 'binding_service_down'
                (Read-Target).result.detail | Should -BeExactly 'MSSQL$PROD01+SQLAgent$PROD01+ExampleReport'
            }
        }

        It 'does not count a process from the time of another selection' {
            # The agent stops SQL Server and ends. Another certificate is selected, so the next start
            # of the agent starts SQL Server with that one. Then the new certificate is selected again.
            $script:beforeStart = { Stop-Agent }
            try { [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp) } catch { }
            $script:beforeStart = {}
            $script:registry[$script:sqlValue] = Get-Hex $script:foreign
            [void](Start-NextAgent)
            @(Get-OpenChange)[0].held | Should -BeExactly 'binding_service_changed'
            Get-Services | Should -Not -Match 'Stopped'
            $script:registry[$script:sqlValue] = Get-Hex $script:new
            [void](Start-NextAgent)
            @(Get-OpenChange)[0].held | Should -BeExactly 'binding_service_restart_left'
        }

        It 'does not count it either when it ended before it noted the other selection again' {
            $script:onIntent = { Set-FakeService 'MSSQL$PROD01' -Dependents 'SQLAgent$PROD01' }
            $script:dieOn = 'registry'
            try { [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp) } catch { }
            $script:registry[$script:sqlValue] = Get-Hex $script:foreign
            [void](Start-NextAgent)
            $script:registry[$script:sqlValue] = Get-Hex $script:new
            $script:dieOn = 'selected'
            try { Repair-WorkerJournal (Open-WorkerJournal $directory) } catch { }
            $script:dead | Should -BeTrue
            $script:registry[$script:sqlValue] = Get-Hex $script:foreign
            [void](Start-NextAgent)
            Set-FakeService 'MSSQL$PROD01' -Dependents 'SQLAgent$PROD01'
            $script:registry[$script:sqlValue] = Get-Hex $script:new
            [void](Start-NextAgent)
            @(Get-OpenChange)[0].held | Should -BeExactly 'binding_service_restart_left'
        }

        It 'proves nothing by another process when somebody <what> since' -ForEach @(
            @{ what = 'selected a third certificate and put the new one back'; write = { $script:registry[$script:sqlValue] = Get-Hex $script:foreign; Set-FakeService 'MSSQL$PROD01' -Dependents 'SQLAgent$PROD01'; $script:registry[$script:sqlValue] = Get-Hex $script:new } }
            @{ what = 'changed another value there'; write = { Set-FakeService 'MSSQL$PROD01' -Dependents 'SQLAgent$PROD01'; $script:registry[$script:sqlValue.Replace('|Certificate', '|ForceEncryption')] = 1 } }
        ) {
            $script:dieOn = 'selected'
            try { [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp) } catch { }
            . $write
            $process = $script:services['MSSQL$PROD01'].Process
            foreach ($again in 1..2) {
                $journal = Start-NextAgent
                @(Get-OpenChange)[0].held | Should -BeExactly 'binding_service_restart_left'
                (Read-Target).result.reason | Should -BeExactly 'binding_service_restart_left'
                $script:services['MSSQL$PROD01'].Process | Should -Be $process
                Test-Selected $script:new | Should -BeTrue
            }
            (Get-WorkerServiceHoldLines @(Get-OpenChange)[0]) -join "`n" | Should -Match 'Restart the service, then the agent'
            # A delivery that may restart does it.
            [void](Invoke-TargetBind 'op_next' $newFp $newFp)
            $script:steps | Should -Contain 'stop MSSQL$PROD01'
            @(Get-OpenChange).Count | Should -Be 0
            $script:read[$script:services['MSSQL$PROD01'].Process] | Should -BeExactly (Get-Hex $script:new)
        }

        It 'accepts a restart after such a write, without another delivery' {
            $script:dieOn = 'selected'
            try { [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp) } catch { }
            $script:registry[$script:sqlValue] = Get-Hex $script:foreign
            Set-FakeService 'MSSQL$PROD01' -Dependents 'SQLAgent$PROD01'
            $script:registry[$script:sqlValue] = Get-Hex $script:new
            [void](Start-NextAgent)
            @(Get-OpenChange).Count | Should -Be 1
            Set-FakeService 'MSSQL$PROD01' -Dependents 'SQLAgent$PROD01'
            $journal = Start-NextAgent
            @(Get-OpenChange).Count | Should -Be 0
            (Read-Target).result.fingerprint | Should -BeExactly $newFp
        }

        It 'proves nothing on the way back either when a third certificate was selected in between' {
            $script:onStart = { param($Service) if ($Service -ceq 'MSSQL$PROD01' -and (Test-Selected $script:new 'sql_server')) { $script:services[$Service].State = 'Stopped'; $script:services[$Service].Process = 0 } }
            $script:dieOn = 'back'
            try { [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp) } catch { }
            $script:registry[$script:sqlValue] = Get-Hex $script:foreign
            Set-FakeService 'MSSQL$PROD01' -Dependents 'SQLAgent$PROD01'
            $script:registry[$script:sqlValue] = Get-Hex $script:old
            foreach ($again in 1..2) {
                [void](Start-NextAgent)
                @(Get-OpenChange)[0].held | Should -BeExactly 'binding_service_restart_left'
            }
            Set-FakeService 'MSSQL$PROD01' -Dependents 'SQLAgent$PROD01'
            [void](Start-NextAgent)
            @(Get-OpenChange).Count | Should -Be 0
            Get-Services | Should -Not -Match 'Stopped'
        }

        It 'needs no restart when the computer restarted before the write' {
            $script:dieOn = 'grant'
            try { [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp) } catch { }
            Set-FakeService 'MSSQL$PROD01' -Dependents 'SQLAgent$PROD01'
            [void](Start-NextAgent)
            @(Get-OpenChange).Count | Should -Be 0
            Test-Selected $script:old | Should -BeTrue
        }

        It 'accepts the stop that it saw also when the new process gets the number of the old one' {
            $script:number = $script:services['MSSQL$PROD01'].Process
            $script:beforeStart = { param($Service) if ($Service -ceq 'MSSQL$PROD01') { $script:processes = $script:number - 1 } }
            $script:dieOn = 'started MSSQL$PROD01'
            try { [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp) } catch { }
            $script:services['MSSQL$PROD01'].Process | Should -Be $script:number
            [void](Start-NextAgent)
            @(Get-OpenChange).Count | Should -Be 0
            Test-Selected $script:new | Should -BeTrue
            Get-Services | Should -Not -Match 'Stopped'
        }

        It 'starts what it had stopped and leaves the selection alone when <what>' -ForEach @(
            @{ what = 'it was changed'; reason = 'binding_service_changed'; change = { $script:registry[$script:sqlValue] = Get-Hex $script:foreign } }
            @{ what = 'it cannot be read'; reason = 'binding_service_unreadable'; change = { Mock Get-WorkerRegistryNames { throw 'access denied' } } }
        ) {
            foreach ($end in @('onStop','beforeStart')) {
                $directory = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
                [void][IO.Directory]::CreateDirectory($directory)
                New-FakeHost
                $ctx = New-TargetContext $directory
                $journal = Open-WorkerJournal $directory
                $journal.Imported[$newFp] = @{ Key = 'test-key' }
                # The agent ends before it asks SQL Server to stop, or before it starts it again.
                Set-Variable $end { param($Service) if ($Service -ceq 'MSSQL$PROD01') { Stop-Agent } } -Scope Script
                try { [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp) } catch { }
                Set-Variable $end {} -Scope Script
                Get-Services | Should -Match 'SQLAgent\$PROD01=Stopped'
                . $change
                $before = Get-Config
                [void](Start-NextAgent)
                Get-Config | Should -BeExactly $before
                @(Get-OpenChange)[0].held | Should -BeExactly $reason
                Get-Services | Should -Not -Match 'Stopped'
                $script:steps | Where-Object { $_ -clike 'start *' } | ForEach-Object { $_.Substring(6) } | Select-Object -Last 2 | Should -Be @('SQLAgent$PROD01','ExampleReport')
                Mock Get-WorkerRegistryNames { 'PROD01' }
            }
        }

        It 'does not start a service whose stop it did not see, and names it with those it cannot start, when <what>' -ForEach @(
            @{ what = 'the selection was changed'; reason = 'binding_service_changed'; change = { $script:registry[$script:sqlValue] = Get-Hex $script:foreign } }
            @{ what = 'the selection cannot be read'; reason = 'binding_service_unreadable'; change = { Mock Get-WorkerRegistryNames { throw 'access denied' } } }
            @{ what = 'nothing changed'; reason = 'binding_service_stop_uncertain'; change = {} }
        ) {
            $script:dieOn = 'stop SQLAgent$PROD01'
            try { [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp) } catch { }
            . $change
            $journal = Start-NextAgent
            Get-Services | Should -BeExactly 'ExampleReport=Stopped MSSQL$PROD01=Running SQLAgent$PROD01=Stopped'
            $read = (Read-Target).result
            $read.reason | Should -BeExactly $reason
            $read.detail | Should -BeExactly 'SQLAgent$PROD01+ExampleReport'
            $lines = @(Get-WorkerServiceHoldLines @(Get-OpenChange)[0]) -join "`n"
            $lines | Should -Match 'Stopped by the agent and not started again\. Check and start: ExampleReport\n'
            $lines | Should -Match 'Possibly stopped by the agent\. Check and start: SQLAgent\$PROD01'
            # The administrator starts the uncertain one. The agent then starts its own.
            Set-FakeService 'SQLAgent$PROD01' -Dependents 'ExampleReport'
            $journal = Start-NextAgent
            Get-Services | Should -Not -Match 'Stopped'
            (Read-Target).result['detail'] | Should -BeNullOrEmpty
        }

        It 'says possibly stopped until a stop is confirmed' {
            $script:onStop = { Stop-Agent }
            try { [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp) } catch { }
            $script:dead = $false
            Get-Services | Should -Not -Match 'Stopped'
            $lines = @(Get-WorkerServiceHoldLines @(Get-OpenChange)[0]) -join "`n"
            $lines | Should -Match 'Possibly stopped by the agent\. Check and start: ExampleReport$'
            $lines | Should -Not -MatchExactly 'Stopped by the agent|SQLAgent'
        }

        It 'refuses when a service began to depend on it after the plan, and stops nothing in its place' {
            # As Win32_Service.StopService: 3 while a dependent service runs, 0 when it accepts.
            Mock Request-WorkerServiceStop -ParameterFilter { $true } { & $script:realStop $Name }
            Mock Invoke-CimMethod {
                Use-Host
                $name = [regex]::Match($Query, "Name='(.+)'").Groups[1].Value
                if ($name -ceq 'MSSQL$PROD01') { Set-FakeService 'ExampleLate'; $script:services[$name].Dependents += 'ExampleLate' }
                if (@($script:services[$name].Dependents | Where-Object { $script:services[$_].State -ceq 'Running' }).Count) { return @{ ReturnValue = 3 } }
                $script:services[$name].State = 'Stopped'; $script:services[$name].Process = 0
                Add-Step "stop $name"
                return @{ ReturnValue = 0 }
            }
            $process = $script:services['MSSQL$PROD01'].Process
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_service_stop_refused'
            $script:steps | Should -Contain 'stop SQLAgent$PROD01'
            $script:services['MSSQL$PROD01'].Process | Should -Be $process
            Get-Services | Should -BeExactly 'ExampleLate=Running ExampleReport=Running MSSQL$PROD01=Running SQLAgent$PROD01=Running'
            Test-Selected $script:old | Should -BeTrue
        }

        It 'does not call a service restored that ended by itself and is down' {
            $script:onWait = { if (Test-Selected $script:new 'sql_server') { $script:services['MSSQL$PROD01'].State = 'Stopped'; $script:services['MSSQL$PROD01'].Process = 0 } }
            $script:dieOn = 'selected'
            try { [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp) } catch { }
            # SQL Server restarted by itself with the new certificate, and ends again.
            Set-FakeService 'MSSQL$PROD01' -Dependents 'SQLAgent$PROD01'
            $journal = Start-NextAgent
            Test-Selected $script:old | Should -BeTrue
            foreach ($again in 1..2) {
                (Read-Target).result.reason | Should -BeExactly 'binding_service_down'
                $journal = Start-NextAgent
            }
            (Read-Target).result.detail | Should -MatchExactly '\AMSSQL\$PROD01'
        }

        It 'does not take back a key right that was there before' {
            $script:rights.Add($newRight)
            $script:onWrite = { throw 'access denied' }
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_service_set_failed'
            $script:rights -join ',' | Should -BeExactly $newRight
            $script:steps | Should -Not -Contain 'revoke'
        }

        It 'keeps a key right only for the certificate that the service uses: <case>' -ForEach @(
            @{ case = 'restarted by the agent'; restart = {}; roles = 'sql_server+sql_server_restart' }
            @{ case = 'restarted by somebody else later'; restart = { Set-FakeService 'MSSQL$PROD01' -Dependents 'SQLAgent$PROD01' }; roles = 'sql_server' }
        ) {
            $ctx.ConsoleRoles = $roles
            $journal.Imported[$foreignFp] = @{ Key = 'test-key' }
            # What the running process can still read has to stay readable until it has ended.
            $sweep = {
                param($Before, $After)
                if ($roles -cnotlike '*restart') { @($script:rights) | Should -Contain $After; if ($Before -cne $oldRight) { @($script:rights) | Should -Contain $Before } }
                . $restart
                $script:journal = Start-NextAgent
                $script:journal.Imported[$newFp] = $script:journal.Imported[$foreignFp] = @{ Key = 'test-key' }
                @($script:rights) -join ',' | Should -BeExactly $After
            }
            (Invoke-TargetBind 'op_2' $oldFp $newFp).status | Should -BeExactly 'ok'
            . $sweep $oldRight $newRight
            $journal = $script:journal
            (Invoke-TargetBind 'op_3' $newFp $foreignFp).status | Should -BeExactly 'ok'
            . $sweep $newRight $foreignRight
            $journal = $script:journal
            # Back to a delivered certificate: the right is given again, and the other one ends.
            (Invoke-TargetBind 'op_4' $foreignFp $newFp).status | Should -BeExactly 'ok'
            . $sweep $foreignRight $newRight
            # Back to the certificate from before the agent, whose key it never touched.
            $journal = $script:journal
            $journal.Previous[(Get-WorkerBindingKey $binding)] = $oldFp
            (Invoke-TargetBind 'op_5' $newFp $oldFp).status | Should -BeExactly 'ok'
            if ($roles -cnotlike '*restart') { @($script:rights) -join ',' | Should -BeExactly $newRight }
            . $restart
            $journal = Start-NextAgent
            $script:rights.Count | Should -Be 0
            $journal.ServiceRights.Count | Should -Be 0
        }

        It 'records the right that it gives for a certificate that is selected already, and takes it back' {
            $script:registry[$script:sqlValue] = Get-Hex $script:new
            (Invoke-TargetBind 'op_confirm' $newFp $newFp).status | Should -BeExactly 'ok'
            @($script:rights) -join ',' | Should -BeExactly $newRight
            (Open-WorkerJournal $directory).ServiceRights['op_confirm'].leaf | Should -BeExactly $newFp
            # Somebody selects another certificate. The running process can still have this one.
            $script:registry[$script:sqlValue] = Get-Hex $script:foreign
            foreach ($again in 1..2) { $journal = Start-NextAgent; @($script:rights) -join ',' | Should -BeExactly $newRight }
            # It came back, was restarted with it, and went again: that is another process.
            $script:registry[$script:sqlValue] = Get-Hex $script:new
            $journal = Start-NextAgent
            Set-FakeService 'MSSQL$PROD01' -Dependents 'SQLAgent$PROD01'
            $script:registry[$script:sqlValue] = Get-Hex $script:foreign
            $journal = Start-NextAgent
            @($script:rights) -join ',' | Should -BeExactly $newRight
            Set-FakeService 'MSSQL$PROD01' -Dependents 'SQLAgent$PROD01'
            # An inventory is enough. It is a read, and also runs in inspect mode.
            $ctx.ReadOnly = $true
            [void](Invoke-TargetLease 'op_inventory' @{ kind = 'inventory' })
            $script:rights.Count | Should -Be 0
            (Open-WorkerJournal $directory).ServiceRights.Count | Should -Be 0
        }

        It 'leaves a right alone that <what>' -ForEach @(
            @{ what = 'it did not give'; before = $true; change = {}; left = $true }
            @{ what = 'somebody changed since'; before = $false; change = { Mock Remove-WorkerKeyFileRead { $false } }; left = $true }
        ) {
            if ($before) { $script:rights.Add($newRight) }
            $journal.Imported[$foreignFp] = @{ Key = 'test-key' }
            [void](Invoke-TargetBind 'op_2' $oldFp $newFp)
            . $change
            (Invoke-TargetBind 'op_3' $newFp $foreignFp).status | Should -BeExactly 'ok'
            @($script:rights) -join ',' | Should -BeExactly "$newRight,$foreignRight"
            $log = Get-Content -Raw (Join-Path $directory 'worker.log') -ErrorAction SilentlyContinue
            if ($before) { [string]$log | Should -Not -Match 'service_key_right_left' } else { $log | Should -Match 'service_key_right_left' }
            @((Open-WorkerJournal $directory).ServiceRights.Values.leaf) -join ',' | Should -BeExactly $foreignFp
        }

        It 'tries again when a right could not be taken back' {
            $journal.Imported[$foreignFp] = @{ Key = 'test-key' }
            [void](Invoke-TargetBind 'op_2' $oldFp $newFp)
            $script:locked = $true
            Mock Remove-WorkerKeyFileRead { if ($script:locked) { throw 'access denied' }; $script:rights.Remove("$Path $Sid") }
            (Invoke-TargetBind 'op_3' $newFp $foreignFp).status | Should -BeExactly 'ok'
            Get-Content -Raw (Join-Path $directory 'worker.log') | Should -Match 'service_key_right_left'
            $script:locked = $false
            [void](Start-NextAgent)
            @($script:rights) -join ',' | Should -BeExactly $foreignRight
        }

        It 'gives no right for a certificate that somebody else selected when <what>' -ForEach @(
            @{ what = 'its key is in a newer provider'; reason = 'binding_service_key_type'; change = { $script:link.Provider = 'Microsoft Software Key Storage Provider'; $script:link.Type = 0; $script:link.KeySpec = 0 } }
            @{ what = 'it lists no uses'; reason = 'binding_certificate_usage'; change = { $script:new.Extensions = @{} } }
            @{ what = 'the instance is clustered'; reason = 'binding_sql_clustered'; change = { $script:clustered = $true } }
        ) {
            $script:registry[$script:sqlValue] = Get-Hex $script:new
            . $change
            $before = Get-Config
            foreach ($previous in @($oldFp, $newFp)) {
                (Invoke-TargetBind ('op_' + $previous.Substring(0, 8)) $previous $newFp).result.reason | Should -BeExactly $reason
            }
            Get-Config | Should -BeExactly $before
            $script:steps.Count | Should -Be 0
            (Open-WorkerJournal $directory).ServiceRights.Count | Should -Be 0
        }

        It 'takes the key right back when the lease ends right after it was given' {
            Mock Grant-WorkerKeyRead { $script:rights.Add('key-of-' + $Certificate.Thumbprint + ' ' + $Sid); $script:elapsed += 200 }
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'lease_expired'
            $script:rights.Count | Should -Be 0
            Test-Selected $script:old | Should -BeTrue
            @(Get-OpenChange).Count | Should -Be 0
        }

        It 'leaves an installed certificate to the other services, and refuses its key only for SQL Server' {
            $ctx.LegacyKey = $true
            Mock Test-WorkerClassicKey { $false }
            Mock Invoke-WorkerRequest { throw 'must not fetch' }
            $report = Invoke-TargetLease 'op_import' @{ kind = 'import_pfx'; fingerprint = $newFp; password = 'A' * 43; artifact_token = 'B' * 42 + 'A' }
            $report.status | Should -BeExactly 'ok'
            $before = Get-Config
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_service_key_type'
            Get-Config | Should -BeExactly $before
        }
    }

    Context 'Report server and IIS Management Service' {
        It 'puts the previous certificate back when <what>' -ForEach @(
            @{ what = 'the first binding cannot be removed'; kind = 'reporting_services'; at = 'Remove ReportServerWebService' }
            @{ what = 'the last binding cannot be removed'; kind = 'reporting_services'; at = 'Remove ReportServerWebApp' }
            @{ what = 'the first binding cannot be created'; kind = 'reporting_services'; at = 'Create ReportServerWebApp' }
            @{ what = 'the last binding cannot be created'; kind = 'reporting_services'; at = 'Create ReportServerWebService' }
            @{ what = 'HTTP.sys refuses the first address'; kind = 'wmsvc'; at = '0.0.0.0' }
            @{ what = 'HTTP.sys refuses the second address'; kind = 'wmsvc'; at = '::' }
            @{ what = 'the registry refuses the value'; kind = 'wmsvc'; at = 'SslCertificateHash' }
        ) {
            $binding = $bindings[$kind]
            $script:at = $at; $script:failed = $false
            $script:onWrite = { param($Place) if ($Place -ceq $script:at -and !$script:failed) { $script:failed = $true; throw 'operation_failed' } }
            $before = Get-Config
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_service_set_failed'
            $script:failed | Should -BeTrue
            Get-Config | Should -BeExactly $before
            @(Get-OpenChange).Count | Should -Be 0
        }

        It 'holds a change that can neither be completed nor undone, and undoes it once that is possible' {
            $binding = $bindings.reporting_services
            $before = Get-Config
            $script:onWrite = { param($Place) if ($Place -ceq 'Create ReportServerWebService') { throw 'operation_failed' } }
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_service_not_restored'
            (Read-Target).result.reason | Should -BeExactly 'binding_service_not_restored'
            $script:onWrite = {}
            [void](Start-NextAgent)
            Get-Config | Should -BeExactly $before
            @(Get-OpenChange).Count | Should -Be 0
        }

        It 'changes a registration that the report server left in HTTP.sys' {
            $binding = $bindings.reporting_services
            Mock Invoke-WorkerReportServerMethod { [void]$script:rows.RemoveAt($script:rows.Count - 1) } -ParameterFilter { $Method -ceq 'RemoveSSLCertificateBindings' }
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
            Test-Selected $script:new | Should -BeTrue
        }

        It 'holds the change when its management interface does not answer, without touching anything' {
            $binding = $bindings.reporting_services
            $script:dieAt = 3
            try { [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp) } catch { }
            Mock Get-WorkerReportServerConfigs { throw 'operation_failed' }
            $before = Get-Config
            [void](Start-NextAgent)
            Get-Config | Should -BeExactly $before
            @(Get-OpenChange)[0].held | Should -BeExactly 'binding_service_unreadable'
        }

        It 'puts the settings of the registration back that the report server lost, <what>' -ForEach @(
            @{ what = 'after a complete run'; dieOn = ''; is = 'new' }
            @{ what = 'when the agent ended before it put them back'; dieOn = 'create ReportServerWebService'; is = 'new' }
            @{ what = 'when it ended with the registration removed and went back'; dieOn = 'remove ReportServerWebApp'; is = 'old' }
        ) {
            $binding = $bindings.reporting_services
            $script:entries['ip|0.0.0.0|443'].Policy = 'client certificates'
            $script:dieOn = $dieOn
            $report = try { Invoke-TargetBind 'op_deliver' $oldFp $newFp } catch { }
            if (!$dieOn) { $report.status | Should -BeExactly 'ok' }
            [void](Start-NextAgent)
            @(Get-OpenChange).Count | Should -Be 0
            Test-Selected $(if ($is -ceq 'new') { $script:new } else { $script:old }) | Should -BeTrue
            $script:entries['ip|0.0.0.0|443'].Policy | Should -BeExactly 'client certificates'
            @([IO.Directory]::GetFiles($directory, 'service-settings-*')).Count | Should -Be 0
            # The next renewal finds the settings again and keeps them too.
            $before, $after = if ($is -ceq 'new') { $newFp, $oldFp } else { $oldFp, $newFp }
            $journal = Open-WorkerJournal $directory
            $journal.Imported[$newFp] = @{ Key = 'test-key' }
            (Invoke-TargetBind 'op_next' $before $after).status | Should -BeExactly 'ok'
            $script:entries['ip|0.0.0.0|443'].Policy | Should -BeExactly 'client certificates'
        }

        It 'puts them back on every registration of the report server' {
            $binding = $bindings.reporting_services
            Set-FakeEntry '::' 443 $script:old.Hash '1d40ebc7-1983-4ac5-82aa-1e17a7ae9a0e'
            $script:rows.Add(@{ Application = 'ReportServerWebService'; Hash = Get-Hex $script:old; Address = '::'; Port = 443 })
            $script:entries['ip|0.0.0.0|443'].Policy = 'client certificates'; $script:entries['ip|::|443'].Policy = 'no TLS 1.0'
            Mock Invoke-WorkerReportServerMethod {
                [void]$script:rows.Remove(@($script:rows | Where-Object { $_.Application -ceq $Arguments.Application -and $_.Address -ceq $Arguments.IPAddress })[0])
                if (!@($script:rows | Where-Object { $_.Address -ceq $Arguments.IPAddress }).Count) { $script:entries.Remove('ip|' + $Arguments.IPAddress + '|443') }
            } -ParameterFilter { $Method -ceq 'RemoveSSLCertificateBindings' }
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
            $script:entries['ip|0.0.0.0|443'].Policy | Should -BeExactly 'client certificates'
            $script:entries['ip|::|443'].Policy | Should -BeExactly 'no TLS 1.0'
        }

        It 'holds the change while the settings are not back: <what>' -ForEach @(
            @{ what = 'HTTP.sys refuses them'; arrange = { $script:onWrite = { param($Place) if ($Place -ceq 'settings') { throw 'operation_failed' } } } }
            @{ what = 'HTTP.sys accepts them and does not keep them'; arrange = { Mock Set-WorkerServiceHttpSysSettings {} } }
            @{ what = 'a setting that can only be compared is lost'; arrange = { $script:entries['ip|0.0.0.0|443'].Extended = 'a' * 64 } }
            @{ what = 'an earlier agent began the change and did not record them'; arrange = { $script:dieOn = 'create ReportServerWebService' }; between = { [IO.Directory]::GetFiles($directory, 'service-settings-*') | ForEach-Object { [IO.File]::Delete($_) } } }
            @{ what = 'the record belongs to another change'; arrange = { $script:dieOn = 'create ReportServerWebService' }; between = { [IO.Directory]::GetFiles($directory, 'service-settings-*') | ForEach-Object { [IO.File]::WriteAllText($_, [IO.File]::ReadAllText($_).Replace('op_deliver', 'op_other')) } } }
            @{ what = 'somebody made other settings after an interruption'; arrange = { $script:dieOn = 'create ReportServerWebService' }; between = { $script:entries['ip|0.0.0.0|443'].Policy = 'their settings' }; policy = 'their settings' }
        ) {
            param($arrange, $between, $policy)
            $binding = $bindings.reporting_services
            $script:entries['ip|0.0.0.0|443'].Policy = 'client certificates'
            . $arrange
            $extended = $script:entries['ip|0.0.0.0|443'].Extended
            try { [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp) } catch { }
            if ($between) { . $between }
            $journal = Start-NextAgent
            Test-Selected $script:new | Should -BeTrue
            if ($policy) { $script:entries['ip|0.0.0.0|443'].Policy | Should -BeExactly $policy }
            (Read-Target).result.reason | Should -BeExactly 'binding_service_settings_changed'
            # A delivery does not take the selection for a result either.
            (Invoke-TargetBind 'op_next' $oldFp $newFp).result.reason | Should -BeExactly 'binding_service_settings_changed'
            (Open-WorkerJournal $directory).Written.Count | Should -Be 0
            # An administrator restores them. Settings that cannot be read are not taken for unchanged ones.
            $script:entries['ip|0.0.0.0|443'].Policy = 'client certificates'; $script:entries['ip|0.0.0.0|443'].Extended = $extended
            Mock Read-WorkerHttpSysExtended { throw 'binding_http_sys_extended_unreadable' }
            $journal = Start-NextAgent
            @(Get-OpenChange)[0].held | Should -BeExactly 'binding_service_settings_changed'
            Mock Read-WorkerHttpSysExtended { $script:entries["$Mode|$Name|$Port"].Extended }
            $journal = Start-NextAgent
            @(Get-OpenChange).Count | Should -Be 0
            (Read-Target).result.fingerprint | Should -BeExactly $newFp
        }

        It 'changes nothing when the settings cannot be recorded' {
            $binding = $bindings.reporting_services
            $before = Get-Config
            Mock Write-WorkerText { throw 'disk full' }
            { Invoke-TargetBind 'op_deliver' $oldFp $newFp } | Should -Throw 'journal_fault'
            Get-Config | Should -BeExactly $before
            $script:steps.Count | Should -Be 0
        }

        It 'changes the IIS Management Service as its setup leaves it, without an application ID' {
            $binding = $bindings.wmsvc
            $script:entries.Remove('ip|::|8172')
            $script:entries['ip|0.0.0.0|8172'].AppId = '00000000-0000-0000-0000-000000000000'
            $before = Get-Config
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
            ConvertTo-WorkerHex $script:entries['ip|0.0.0.0|8172'].Hash | Should -BeExactly (Get-Hex $script:new)
            $script:entries['ip|0.0.0.0|8172'].AppId | Should -BeExactly '00000000-0000-0000-0000-000000000000'
            (Invoke-TargetBind 'op_restore' $newFp $oldFp).status | Should -BeExactly 'ok'
            (Get-Config) -replace '(?m)^rights .*$','rights ' | Should -BeExactly ($before -replace '(?m)^rights .*$','rights ')
            # The agent ends between the port and the registry.
            $script:steps.Clear(); $script:dieOn = 'http 0.0.0.0'
            try { [void](Invoke-TargetBind 'op_again' $oldFp $newFp) } catch { }
            $script:dead | Should -BeTrue
            [void](Start-NextAgent)
            @(Get-OpenChange).Count | Should -Be 0
            $hash = ConvertTo-WorkerHex $script:entries['ip|0.0.0.0|8172'].Hash
            $hash | Should -BeExactly (ConvertTo-WorkerHex $script:registry["$script:wmsvc|SslCertificateHash"])
            $script:entries['ip|0.0.0.0|8172'].AppId | Should -BeExactly '00000000-0000-0000-0000-000000000000'
            $is, $other = if ($hash -ceq (Get-Hex $script:new)) { $newFp, $oldFp } else { $oldFp, $newFp }
            # Without the ID the reservation is what shows the owner.
            $script:urls.RemoveAt(0)
            (Read-Target).result['reason'] | Should -BeNullOrEmpty
            (Invoke-TargetBind 'op_next' $is $other).result.reason | Should -BeExactly 'binding_service_shared_port'
        }

        It 'uses the configured address of the IIS Management Service' {
            $binding = $bindings.wmsvc
            $script:entries.Remove('ip|0.0.0.0|8172'); $script:entries.Remove('ip|::|8172')
            Set-FakeEntry '192.0.2.10' 8172 $script:old.Hash 'd7d72267-fcf9-4424-9eec-7e1d8dcec9a9'
            (Read-Target).result.reason | Should -BeExactly 'binding_service_unbound'
            $script:registry["$script:wmsvc|IPAddress"] = '192.0.2.10'
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
            ConvertTo-WorkerHex $script:entries['ip|192.0.2.10|8172'].Hash | Should -BeExactly (Get-Hex $script:new)
        }
    }

    It 'changes the certificate of a Web Application Proxy without a question' {
        $binding = $bindings.wap
        (Invoke-TargetBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
        $script:commandArguments | Should -BeExactly 'False Stop'
    }

    Context 'AD FS' {
        BeforeEach { $binding = $bindings.adfs }

        # The wrong command does not fail. It switches the sign-in mode of the farm and restarts AD FS.
        It 'uses the command that keeps the sign-in mode: <what>' -ForEach @(
            @{ what = 'port 49443'; command = 'Set-AdfsSslCertificate'; places = @('fs.example.test:443','fs.example.test:49443','localhost:443','EnterpriseRegistration.example.net:443') }
            @{ what = 'another port'; command = 'Set-AdfsSslCertificate'; places = @('FS.example.test:443','fs.example.test:50443') }
            @{ what = 'a service that is called certauth'; command = 'Set-AdfsSslCertificate'; places = @('certauth.example.test:443','certauth.example.test:49443') }
            @{ what = 'certauth on port 443'; command = 'Set-AdfsAlternateTlsClientBinding'; places = @('fs.example.test:443','CertAuth.fs.example.test:443','localhost:443') }
        ) {
            $script:places = $places
            $script:names[$script:new.Thumbprint] += 'certauth.fs.example.test'
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
            $script:commandArguments | Should -BeExactly "$command True False Stop"
            (Invoke-TargetBind 'op_restore' $newFp $oldFp).status | Should -BeExactly 'ok'
            $script:commandArguments | Should -BeExactly "$command True False Stop"
        }

        It 'refuses when the sign-in mode is not certain, and names the places: <what>' -ForEach @(
            @{ what = 'both'; places = @('fs.example.test:443','fs.example.test:49443','certauth.fs.example.test:443'); detail = 'certauth.fs.example.test:443=<old>+fs.example.test:49443=<old>' }
            @{ what = 'neither'; places = @('fs.example.test:443','localhost:443'); detail = 'fs.example.test:443=<old>+localhost:443=<old>' }
            @{ what = 'certauth of another service'; places = @('fs.example.test:443','certauth.portal.example.test:443'); detail = 'fs.example.test:443=<old>+certauth.portal.example.test:443=<old>' }
            @{ what = 'a place left behind on the other server only'; places = @('fs.example.test:443','certauth.fs.example.test:443'); other = @('fs.example.test:443','certauth.fs.example.test:443','fs.example.test:49443'); detail = 'certauth.fs.example.test:443=<old>+fs.example.test:49443=<old>' }
        ) {
            $script:places = $places
            if ($_['other']) { $script:nodePlaces['fs2.example.test'] = $other }
            $before = Get-Config
            foreach ($report in @((Read-Target), (Invoke-TargetBind 'op_deliver' $oldFp $newFp))) {
                $report.status | Should -BeExactly 'failed'
                $report.result.reason | Should -BeExactly 'binding_adfs_mode_unclear'
                $report.result.detail | Should -BeExactly $detail.Replace('<old>', (Get-PlaceFact $script:old))
            }
            Get-Config | Should -BeExactly $before
            $script:steps.Count | Should -Be 0
            @(Get-OpenChange).Count | Should -Be 0
        }

        It 'sends what helps to find the place that is left over, and leaves out what it cannot read' {
            $script:places = @('fs.example.test:443','certauth.fs.example.test:443','fs.example.test:49443')
            $script:clientPort = 443
            foreach ($node in @('fs1.example.test','fs2.example.test')) { $script:oldPlaces["$node fs.example.test:49443"] = $script:foreign.Thumbprint }
            $certauth = 'certauth.fs.example.test:443=' + (Get-PlaceFact $script:old)
            (Read-Target).result.detail | Should -BeExactly ($certauth + '+fs.example.test:49443=' + (Get-PlaceFact $script:foreign) + '+clientport=443')
            # The log takes the same words.
            { Write-WorkerLog @{ Directory = $directory; Clock = @{ Utc = { [DateTime]::new(2026, 12, 23, 0, 0, 0, [DateTimeKind]::Utc) } } } 'binding_adfs_mode_unclear' (Read-Target).result.detail } | Should -Not -Throw
            # A certificate that is no longer in the store has no date here.
            foreach ($node in @('fs1.example.test','fs2.example.test')) { $script:oldPlaces["$node fs.example.test:49443"] = 'ab' * 20 }
            (Read-Target).result.detail | Should -BeExactly ($certauth + '+fs.example.test:49443=' + 'ab' * 20 + '+clientport=443')
            # AD FS does not say the port, and the servers show different certificates at one place.
            $script:clientPort = 0
            $script:oldPlaces.Remove('fs2.example.test fs.example.test:49443')
            (Read-Target).result.detail | Should -BeExactly ($certauth + '+fs.example.test:49443')
        }

        It 'names a place that an earlier mode left behind with its old certificate, before anything else' {
            # The command of the present mode never updates this place, so waiting for it would never end.
            $script:places = @('fs.example.test:443','certauth.fs.example.test:443','fs.example.test:49443')
            foreach ($node in @('fs1.example.test','fs2.example.test')) { $script:oldPlaces["$node fs.example.test:49443"] = $script:foreign.Thumbprint }
            (Read-Target).result.reason | Should -BeExactly 'binding_adfs_mode_unclear'
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_adfs_mode_unclear'
            # Removed by hand on every server: the next delivery works.
            $script:places = @('fs.example.test:443','certauth.fs.example.test:443')
            $script:names[$script:new.Thumbprint] += 'certauth.fs.example.test'
            (Invoke-TargetBind 'op_next' $oldFp $newFp).status | Should -BeExactly 'ok'
        }

        It 'reads the servers of the farm in both forms that Windows gives' {
            foreach ($objects in @($false, $true)) {
                $script:farmObjects = $objects
                (Read-Target).result.fingerprint | Should -BeExactly $oldFp
            }
        }

        It 'does not call the farm current while <what>, although this server has the new certificate' -ForEach @(
            @{ what = 'another server has the old one'; reason = 'binding_adfs_node_differs'; detail = 'fs2.example.test'; change = {} }
            @{ what = 'another server does not answer'; reason = 'binding_adfs_farm_unreadable'; detail = ''; change = { $script:unreachable = $true } }
        ) {
            $script:farm['fs1.example.test'] = $script:new.Thumbprint
            $script:communications = $script:new.Thumbprint
            . $change
            $before = Get-Config
            $reports = @(
                Read-Target
                Invoke-TargetLease 'op_ask' @{ kind = 'read_binding'; binding = $binding; fingerprint = $newFp }
                Invoke-TargetBind 'op_same' $newFp $newFp
                Invoke-TargetBind 'op_deliver' $oldFp $newFp
            )
            foreach ($report in $reports) {
                $report.status | Should -BeExactly 'failed'
                $report.result.reason | Should -BeExactly $reason
                [string]$report.result['detail'] | Should -BeExactly $detail
            }
            Get-Config | Should -BeExactly $before
            # When every server has it, there is nothing to do.
            $script:unreachable = $false
            $script:farm['fs2.example.test'] = $script:new.Thumbprint
            (Read-Target).result.fingerprint | Should -BeExactly $newFp
            (Invoke-TargetBind 'op_again' $newFp $newFp).status | Should -BeExactly 'ok'
            $script:steps.Count | Should -Be 0
        }

        It 'starts no write when reading the farm used up the time of the lease: <what>' -ForEach @(@{ what = 'delivery' }, @{ what = 'return' }) {
            $from, $to = $oldFp, $newFp
            if ($what -ceq 'return') {
                (Invoke-TargetBind 'op_first' $oldFp $newFp).status | Should -BeExactly 'ok'
                $from, $to = $newFp, $oldFp
                $script:steps.Clear()
            }
            $before = Get-Selections
            # The last check of the agent's right to write is at second 105. The read after it takes 19.
            $script:onIntent = { $script:elapsed = $script:elapsedAtLease + 105; $script:onProbe = { $script:elapsed += 19 } }
            $script:onWrite = { throw 'a write after the end of the lease' }
            (Invoke-TargetBind 'op_deliver' $from $to).result.reason | Should -BeExactly 'lease_expired'
            Get-Selections | Should -BeExactly $before
            @($script:steps | Where-Object { $_ -clike 'farm *' -or $_ -ceq 'communications' }).Count | Should -Be 0
            $script:steps | Should -Contain 'closed unapplied'
            @(Get-OpenChange).Count | Should -Be 0
            # Ordered again with a new lease, it works.
            $script:onIntent = {}; $script:onProbe = {}; $script:onWrite = {}
            (Invoke-TargetBind 'op_next' $from $to).status | Should -BeExactly 'ok'
        }

        It 'leaves room for the command, more for each server: <seconds> seconds left, <what>' -ForEach @(
            @{ seconds = 49; what = 'too little'; ok = $false }, @{ seconds = 51; what = 'enough'; ok = $true }
        ) {
            # Two servers with 15 seconds each, 10 for service communications, and 10 that every lease keeps.
            $script:onIntent = { $script:elapsed = $script:elapsedAtLease + 120 - $seconds }
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly $(if ($ok) { 'ok' } else { 'failed' })
            Test-Selected $(if ($ok) { $script:new } else { $script:old }) | Should -BeTrue
        }

        It 'asks again directly before the command, because loading its module takes time' {
            $before = Get-Selections
            Mock Get-WorkerSystemCommand { $script:elapsed += 100; { throw 'a write after the end of the lease' } } -ParameterFilter { $Name -ceq 'Set-AdfsSslCertificate' }
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'lease_expired'
            Get-Selections | Should -BeExactly $before
            @(Get-OpenChange).Count | Should -Be 0
        }

        It 'does not start the second command after the end of the lease, and goes back' {
            $before = Get-Selections
            $script:onWrite = { param($Node) if ($Node -ceq 'fs2.example.test') { $script:elapsed = $script:elapsedAtLease + 118 } }
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_adfs_out_of_time'
            $script:steps | Should -Not -Contain 'communications'
            Get-Selections | Should -BeExactly $before
            @(Get-OpenChange).Count | Should -Be 0
        }

        It 'asks for the time after it has loaded the second command, not before' {
            $before = Get-Selections
            Mock Get-WorkerSystemCommand { $script:elapsed = $script:elapsedAtLease + 121; { throw 'a write after the end of the lease' } } -ParameterFilter { $Name -ceq 'Set-AdfsCertificate' }
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_adfs_out_of_time'
            Get-Selections | Should -BeExactly $before
            @(Get-OpenChange).Count | Should -Be 0
        }

        It 'leaves service communications alone while a server still has the old certificate, although the command succeeded' {
            $before = Get-Selections
            $script:stuck = @('fs2.example.test')
            $result = (Invoke-TargetBind 'op_deliver' $oldFp $newFp).result
            $result.reason | Should -BeExactly 'binding_adfs_node_unchanged'
            $result.detail | Should -BeExactly 'fs2.example.test'
            $script:steps | Should -Not -Contain 'communications'
            Get-Selections | Should -BeExactly $before
            @(Get-OpenChange).Count | Should -Be 0
        }

        It 'leaves service communications alone on the way back too, and finishes when the server follows' {
            (Invoke-TargetBind 'op_first' $oldFp $newFp).status | Should -BeExactly 'ok'
            $script:steps.Clear()
            $script:stuck = @('fs2.example.test')
            (Invoke-TargetBind 'op_restore' $newFp $oldFp).status | Should -BeExactly 'failed'
            $script:steps | Should -Not -Contain 'communications'
            $script:communications | Should -BeExactly $script:new.Thumbprint
            Test-Selected $script:new | Should -BeTrue
            $script:stuck = @()
            (Invoke-TargetBind 'op_again' $newFp $oldFp).status | Should -BeExactly 'ok'
            Test-Selected $script:old | Should -BeTrue
        }

        It 'holds a split farm after an interruption without a change of service communications' {
            # The agent ends between the servers, and the way back does not reach the first one.
            $script:dieOn = 'farm fs1.example.test'
            try { [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp) } catch { }
            $script:stuck = @('fs1.example.test')
            $journal = Start-NextAgent
            @(Get-OpenChange).Count | Should -Be 1
            $script:communications | Should -BeExactly $script:old.Thumbprint
            $script:steps | Should -Not -Contain 'communications'
            $script:stuck = @()
            $journal = Start-NextAgent
            @(Get-OpenChange).Count | Should -Be 0
            Test-Selected $script:old | Should -BeTrue
        }

        It 'notes a change of service communications in its log' {
            Mock Write-WorkerLog { $script:logged += @($Code) }
            $script:logged = @()
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
            @($script:logged | Where-Object { $_ -ceq 'adfs_communications_changed' }).Count | Should -Be 1
            Get-WorkerEventText 'adfs_communications_changed' | Should -Match 'restart'
            $script:communications = $script:foreign.Thumbprint
            $script:logged = @()
            (Invoke-TargetBind 'op_restore' $newFp $oldFp).status | Should -BeExactly 'ok'
            $script:logged | Should -Not -Contain 'adfs_communications_changed'
        }

        It 'notices that its second journal is missing after a restore' {
            (Invoke-TargetBind 'op_first' $oldFp $newFp).status | Should -BeExactly 'ok'
            $path = Join-Path $directory 'service-changes-2.jsonl'
            [IO.File]::Delete($path)
            $journal = Open-WorkerJournal $directory
            $before = Get-Config
            (Read-Target).result.reason | Should -BeExactly 'binding_adfs_record_missing'
            foreach ($id in @('op_second','op_third')) {
                $journal.Imported[$oldFp] = @{ Key = 'test-key' }
                (Invoke-TargetBind $id $newFp $oldFp).result.reason | Should -BeExactly 'binding_adfs_record_missing'
                $journal = Start-NextAgent
            }
            [IO.File]::Exists($path) | Should -BeFalse
            Get-Config | Should -BeExactly $before
            Test-WorkerAgentUpdateBlocked $journal | Should -BeTrue
            Mock Get-WorkerCodeRelease { $script:offered }
            foreach ($case in @(@('1.1.42', $false), @('1.1.43', $true))) { $script:offered = $case[0]; Test-WorkerReadsServiceBindings 'unused' $journal | Should -Be $case[1] -Because $case[0] }
            # Other services of this host do not wait for it.
            $binding = $bindings.wap
            (Read-Target).result.fingerprint | Should -BeExactly $oldFp
            # An administrator looks at the farm and releases it.
            $binding = $bindings.adfs
            Mock Test-WorkerInputRedirected { $false }
            Mock Write-Host { $script:shown += "$Object`n" }
            $script:shown = ''
            { Clear-WorkerHttpSysAppIntents $ctx { 'no' } -Service } | Should -Throw 'worker_hold_clear_cancelled'
            [IO.File]::Exists($path) | Should -BeFalse
            Clear-WorkerHttpSysAppIntents $ctx { 'CLEAR' } -Service | Should -BeExactly 'AD FS'
            $script:shown | Should -Match 'service-changes-2\.jsonl'
            # The running agent takes the release over.
            Test-WorkerAgentUpdateBlocked $journal | Should -BeFalse
            (Read-Target).result.fingerprint | Should -BeExactly $newFp
        }

        It 'marks its second journal once, in a way that an older agent reads as an operation without a result' {
            [void](Read-Target)
            [IO.File]::Exists((Join-Path $directory 'service-changes-2.jsonl')) | Should -BeFalse
            (Invoke-TargetBind 'op_first' $oldFp $newFp).status | Should -BeExactly 'ok'
            (Invoke-TargetBind 'op_second' $newFp $oldFp).status | Should -BeExactly 'ok'
            $rows = @([IO.File]::ReadAllLines((Join-Path $directory 'journal.jsonl')) | Where-Object { $_ -cmatch 'service_changes_2_started' } | ForEach-Object { ConvertFrom-Json $_ })
            $rows.Count | Should -Be 1
            @($rows[0].PSObject.Properties.Name | Sort-Object) -join ' ' | Should -BeExactly 'id phase'
            $rows[0].phase | Should -BeExactly 'intent'
        }

        It 'leaves a service communications certificate of its own alone' {
            $script:communications = $script:foreign.Thumbprint
            # Only the service communications certificate needs a classic key.
            $script:classic = $false
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
            $script:communications | Should -BeExactly $script:foreign.Thumbprint
            @($script:farm.Values | Select-Object -Unique) | Should -BeExactly $script:new.Thumbprint
            $script:steps | Should -Not -Contain 'communications'
        }

        It 'goes back when the service cannot read the new key on <node>' -ForEach @(@{ node = 'fs1.example.test' }, @{ node = 'fs2.example.test' }) {
            $before = Get-Config
            $script:nodesWithoutRead = @($node)
            $result = (Invoke-TargetBind 'op_deliver' $oldFp $newFp).result
            $result.reason | Should -BeExactly 'binding_adfs_key_access'
            $result.detail | Should -BeExactly $node
            Get-Config | Should -BeExactly $before
            @(Get-OpenChange).Count | Should -Be 0
        }

        It 'holds the change when a server is lost during it, and finishes when it is back' {
            $script:onWrite = { param($Node) if ($Node -ceq 'fs2.example.test') { $script:unreachable = $true; throw 'no connection' } }
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).result.reason | Should -BeExactly 'binding_service_unreadable'
            @(Get-OpenChange)[0].held | Should -BeExactly 'binding_service_unreadable'
            $script:onWrite = {}; $script:unreachable = $false
            $journal = Start-NextAgent
            @(Get-OpenChange).Count | Should -Be 0
            Test-Selected $script:old | Should -BeTrue
        }

        It 'changes a farm of one server without a connection to others' {
            $binding.params.nodes = 'fs1.example.test'
            $script:farm.Remove('fs2.example.test')
            Mock Invoke-WorkerAdfsNodes { throw 'unexpected' }
            (Invoke-TargetBind 'op_deliver' $oldFp $newFp).status | Should -BeExactly 'ok'
        }

        It 'says before the change whether every server has the certificate' {
            $ask = { Invoke-TargetLease ('op_ask_' + [Guid]::NewGuid().ToString('N')) @{ kind = 'read_binding'; binding = $binding; fingerprint = $newFp } }
            (& $ask).result.fingerprint | Should -BeExactly $oldFp
            $script:nodesWithoutKey = @('fs2.example.test')
            $result = (& $ask).result
            $result.reason | Should -BeExactly 'binding_adfs_node_not_ready'
            $result.detail | Should -BeExactly 'fs2.example.test'
            # A plain read asks only which certificate they use.
            (Read-Target).result.fingerprint | Should -BeExactly $oldFp
            $script:steps.Count | Should -Be 0
        }

        It 'refuses a list of servers that is <what>' -ForEach @(
            @{ what = 'not sorted'; nodes = 'fs2.example.test,fs1.example.test' }, @{ what = 'doubled'; nodes = 'fs1.example.test,fs1.example.test' }, @{ what = 'in capitals'; nodes = 'FS1.example.test' }
            @{ what = 'without a domain'; nodes = 'fs1' }, @{ what = 'empty'; nodes = '' }, @{ what = 'too long'; nodes = ((10..42 | ForEach-Object { "fs$_.example.test" }) -join ',') }
        ) {
            { Assert-WorkerBinding @{ kind = 'adfs'; params = @{ nodes = $nodes } } } | Should -Throw
        }

        It 'keeps its open change from an agent that cannot read it, and does not disturb that one' {
            $script:dieOn = 'farm fs1.example.test'
            try { [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp) } catch { }
            $script:dead = $false; $script:dieOn = ''
            $journal = Open-WorkerJournal $directory
            [IO.File]::Exists((Join-Path $directory 'service-changes.jsonl')) | Should -BeFalse
            Mock Get-WorkerCodeRelease { $script:offered }
            foreach ($case in @(@('1.1.42', $false), @('1.1.43', $true), @('', $false))) {
                $script:offered = $case[0]
                Test-WorkerReadsServiceBindings 'unused' $journal | Should -Be $case[1] -Because $case[0]
            }
            # Another service of this host does not wait for it.
            $binding = $bindings.wmsvc
            $journal.Imported[$newFp] = @{ Key = 'test-key' }
            (Invoke-TargetBind 'op_other' $oldFp $newFp).status | Should -BeExactly 'ok'
            @(Get-OpenChange).binding.kind | Should -BeExactly 'adfs'
        }
    }

    It 'delivers to another service while a change of <held> is held' -ForEach @(@{ held = 'reporting_services' }, @{ held = 'wmsvc' }, @{ held = 'wap' }, @{ held = 'sql_server' }) {
        $binding = $bindings[$held]
        $script:onIntent = { $script:dieAt = $script:steps.Count + 2 }
        try { [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp) } catch { }
        $script:onIntent = {}
        $script:registry[$script:sqlValue] = Get-Hex $script:foreign; $script:proxy = $script:foreign.Thumbprint
        $script:registry["$script:wmsvc|SslCertificateHash"] = [byte[]]$script:foreign.Hash
        $script:rows.Add(@{ Application = 'ReportServerWebApp'; Hash = Get-Hex $script:old; Address = '192.0.2.10'; Port = 443 })
        $journal = Start-NextAgent
        $journal.Imported[$newFp] = @{ Key = 'test-key' }
        @(Get-OpenChange)[0].held | Should -BeExactly 'binding_service_changed'
        $binding = $bindings.adfs
        (Invoke-TargetBind 'op_other' $oldFp $newFp).status | Should -BeExactly 'ok'
        @(Get-OpenChange).binding.kind | Should -BeExactly $held
        $binding = $bindings[$held]
        (Read-Target).result.reason | Should -BeExactly 'binding_service_changed'
    }

    Context 'The record of an open change' {
        BeforeEach {
            $binding = $bindings.sql_server
            $script:dieOn = 'registry'
            try { [void](Invoke-TargetBind 'op_deliver' $oldFp $newFp) } catch { }
            $script:dead = $false; $script:dieOn = ''
            $journal = Open-WorkerJournal $directory
        }

        It 'survives a read, and the next delivery settles it' {
            (Read-Target).result.reason | Should -BeExactly 'binding_service_unfinished'
            @(Get-OpenChange).Count | Should -Be 1
            $journal.Imported[$newFp] = @{ Key = 'test-key' }
            # The new selection was in place, so the delivery completes it with the restart.
            (Invoke-TargetBind 'op_next' $oldFp $newFp).status | Should -BeExactly 'ok'
            $script:steps | Should -Contain 'start MSSQL$PROD01'
            Test-Selected $script:new | Should -BeTrue
            @(Get-OpenChange).Count | Should -Be 0
        }

        It 'blocks an agent update and a downgrade, and is released by an administrator' {
            Test-WorkerAgentUpdateBlocked $journal | Should -BeTrue
            Mock Get-WorkerCodeRelease { $script:offered }
            foreach ($case in @(@('1.1.40', $false), @('1.1.41', $true), @('', $false))) {
                $script:offered = $case[0]
                Test-WorkerReadsServiceBindings 'unused' $journal | Should -Be $case[1] -Because $case[0]
            }
            Mock Test-WorkerInputRedirected { $false }
            Mock Write-Host { $script:shown += "$Object`n" }
            $script:shown = ''
            { Clear-WorkerHttpSysAppIntents $ctx { 'no' } -Service } | Should -Throw 'worker_hold_clear_cancelled'
            Clear-WorkerHttpSysAppIntents $ctx { 'CLEAR' } | Should -BeNullOrEmpty
            @(Get-OpenChange).Count | Should -Be 1
            $before = Get-Config
            Clear-WorkerHttpSysAppIntents $ctx { 'CLEAR' } -Service | Should -BeExactly 'SQL Server PROD01'
            $script:shown | Should -Match ('certificate  before ' + (Get-Hex $script:old) + '  after ' + (Get-Hex $script:new))
            Get-Config | Should -BeExactly $before
            # The running agent takes the release over. Both keys stay protected.
            (Read-Target).result.fingerprint | Should -BeExactly $newFp
            Test-WorkerAgentUpdateBlocked $journal | Should -BeFalse
            foreach ($fingerprint in @($oldFp, $newFp)) { Test-WorkerRoleLeafRecorded $journal $fingerprint | Should -BeTrue }
        }

        It 'refuses a record that does not fit: <what>' -ForEach @(
            @{ what = 'a second change'; row = { @{ phase = 'service_intent'; id = 'op_deliver'; binding = $binding; previous = $oldFp; written = $newFp; from = @('certificate=a'); to = @('certificate=b'); settings = ''; grant = ''; services = @(); stamp = '' } } }
            @{ what = 'an unknown reason'; row = { @{ phase = 'service_held'; id = 'op_deliver'; binding = $binding; reason = 'other'; down = @() } } }
            @{ what = 'a hold that names another service'; row = { @{ phase = 'service_held'; id = 'op_deliver'; binding = $binding; reason = 'binding_service_down'; down = @('ExampleOther') } } }
            @{ what = 'an unknown outcome'; row = { @{ phase = 'service_closed'; id = 'op_deliver'; binding = $binding; outcome = 'other' } } }
            @{ what = 'another binding'; row = { @{ phase = 'service_stopping'; id = 'op_deliver'; binding = $bindings.wmsvc; name = 'MSSQL$PROD01' } } }
            @{ what = 'a kind with another journal'; row = { @{ phase = 'service_stopping'; id = 'op_deliver'; binding = @{ kind = 'winrm_https'; params = @{ address = '*' } }; name = 'MSSQL$PROD01' } } }
            @{ what = 'a service that is not in the record'; row = { @{ phase = 'service_stopping'; id = 'op_deliver'; binding = $binding; name = 'ExampleOther' } } }
            @{ what = 'a confirmed stop that was not begun'; row = { @{ phase = 'service_stopped'; id = 'op_deliver'; binding = $binding; name = 'MSSQL$PROD01' } } }
            @{ what = 'a start without a stop'; row = { @{ phase = 'service_started'; id = 'op_deliver'; binding = $binding; name = 'MSSQL$PROD01' } } }
        ) {
            { Set-WorkerServiceEvent $journal (& $row) } | Should -Throw 'journal_invalid'
        }
    }
}

Describe 'The request to stop a service' {
    It 'does not reach other services, and an answer other than accepted is a refusal' {
        Mock Invoke-CimMethod { if ($null -ne $script:answer) { @{ ReturnValue = $script:answer } } }
        $script:answer = 0
        Request-WorkerServiceStop 'Vernimp$NoSuch1'
        Should -Invoke Invoke-CimMethod -Times 1 -Exactly -ParameterFilter { $MethodName -ceq 'StopService' -and $Query -ceq "SELECT * FROM Win32_Service WHERE Name='Vernimp`$NoSuch1'" }
        foreach ($answer in @(3, 5, $null)) { $script:answer = $answer; { Request-WorkerServiceStop 'VernimpNoSuch1' } | Should -Throw 'operation_failed' }
        { Request-WorkerServiceStop "x' OR Name='y" } | Should -Throw 'operation_failed'
        Should -Invoke Invoke-CimMethod -Times 4 -Exactly
    }
    It 'can control services in a new process, where nothing has used the service commands yet' {
        $script = Join-Path $TestDrive 'control.ps1'
        # No service has this name, so the last call can only fail with "not found".
        [IO.File]::WriteAllText($script, @'
param([string] $Base)
$ErrorActionPreference = 'Stop'
foreach ($file in @('Clock','Wire','State','Windows')) { . "$Base/$file.ps1" }
foreach ($call in @({ Request-WorkerServiceStart 'VernimpNoSuch1' }, { Get-WorkerServiceNeeds 'VernimpNoSuch1' }, { Get-WorkerServiceDependents 'VernimpNoSuch1' })) {
    try { & $call; 'no error' } catch { $_.FullyQualifiedErrorId.Split(',')[0] }
}
'@)
        $shell = (Get-Process -Id $PID).Path
        @(1..3 | ForEach-Object { 'NoServiceFoundForGivenName' }) -join ' ' | Should -BeExactly (@(& $shell -NoProfile -ExecutionPolicy Bypass -File $script -Base $base) -join ' ')
    }
}

Describe 'What identifies a state' {
    It 'recognizes only what the steps of a report server leave: <what>' -ForEach @(
        @{ what = 'before'; rows = @('a1','b1'); http = '1'; is = 'old' }
        @{ what = 'after'; rows = @('a2','b2'); http = '2'; is = 'new' }
        @{ what = 'last row removed'; rows = @('a1'); http = '1'; is = 'parts' }
        @{ what = 'all rows removed'; rows = @(); http = ''; is = 'parts' }
        @{ what = 'first row created'; rows = @('a2'); http = '2'; is = 'parts' }
        @{ what = 'registration left behind'; rows = @('a2','b2'); http = '1'; is = 'parts' }
        @{ what = 'first row removed by somebody'; rows = @('b1'); http = '1'; is = 'changed' }
        @{ what = 'rows of both states'; rows = @('a2','b1'); http = '1'; is = 'changed' }
        @{ what = 'a third certificate'; rows = @('a3','b1'); http = '1'; is = 'changed' }
        @{ what = 'one more row'; rows = @('a1','b1','c1'); http = '1'; is = 'changed' }
        @{ what = 'a changed reservation'; rows = @('a1'); http = '1'; url = '9'; is = 'changed' }
    ) {
        $make = { param($Rows, $Http, $Url) ConvertTo-WorkerServiceFacts ([string[]]@(@($Rows | ForEach-Object { 'bound|' + $_[0] + '|0.0.0.0|443=' + $_[1] }) + @(if ($Http) { "http|ip|0.0.0.0|443|app=$Http" }) + @("url|https://+:443/=$Url"))) }
        $row = if ($_.ContainsKey('url')) { $_.url } else { '7' }
        $intent = @{ binding = @{ kind = 'reporting_services' }; from = (& $make @('a1','b1') '1' '7'); to = (& $make @('a2','b2') '2' '7') }
        Compare-WorkerServiceState $intent (& $make $rows $http $row) | Should -BeExactly $is
        # Once the state before the change was back, only that state is the agent's.
        $intent.back = $true
        Compare-WorkerServiceState $intent (& $make $rows $http $row) | Should -BeExactly $(if ($is -ceq 'old') { 'old' } else { 'changed' })
    }
    It 'refuses a state that is too large, doubled or not printable' {
        { ConvertTo-WorkerServiceFacts ([string[]]@(1..257 | ForEach-Object { "url|$_=1" })) } | Should -Throw 'binding_service_too_many'
        { ConvertTo-WorkerServiceFacts ([string[]]@(1..50 | ForEach-Object { "url|$_" + ('x' * 900) + '=1' })) } | Should -Throw 'binding_service_too_many'
        { ConvertTo-WorkerServiceFacts ([string[]]@('certificate=1','certificate=2')) } | Should -Throw 'binding_service_copies_differ'
        { ConvertTo-WorkerServiceFacts ([string[]]@("url|a`n=1")) } | Should -Throw 'binding_service_unreadable'
    }
    It 'detects a list of report servers that was cut off' {
        Mock Get-WorkerReadTimeout { 1 }
        Mock Get-CimInstance { if ($ClassName -ceq '__NAMESPACE') { if ($Namespace -clike '*/RS_*') { @{ Name = 'V15' } } else { 1..$script:count | ForEach-Object { @{ Name = "RS_I$_" } } } } else { 'config' } }
        $script:count = 8
        @(Get-WorkerReportServerConfigs @{}).Count | Should -Be 8
        $script:count = 9
        { Get-WorkerReportServerConfigs @{} } | Should -Throw 'binding_service_too_many'
    }
}

Describe 'What a farm server answers about a certificate' {
    It 'finds the certificate with its key, and tells the kinds of keys apart' {
        # Certificate objects of a made-up store. The question itself is the one that the other servers run.
        $store = Join-Path $TestDrive 'store'
        Mock Get-ChildItem { $script:leaves } -ParameterFilter { $LiteralPath -ceq $store }
        Mock Get-CimInstance { [pscustomobject]@{ StartName = 'NT AUTHORITY\SYSTEM' } }
        $thumbprint = 'A' * 40
        $classic = [pscustomobject]@{ CspKeyContainerInfo = [pscustomobject]@{ KeyNumber = 'Exchange'; UniqueKeyContainerName = 'vernimp-no-such-key' } }
        foreach ($case in @(
            @{ leaves = @(); key = $false; classic = $false }
            @{ leaves = @([pscustomobject]@{ Thumbprint = $thumbprint; HasPrivateKey = $false; PrivateKey = $null }); key = $false; classic = $false }
            @{ leaves = @([pscustomobject]@{ Thumbprint = $thumbprint; HasPrivateKey = $true; PrivateKey = $null }); key = $true; classic = $false }
            @{ leaves = @([pscustomobject]@{ Thumbprint = $thumbprint; HasPrivateKey = $true; PrivateKey = $classic }); key = $true; classic = $true }
        )) {
            $script:leaves = $case.leaves
            $answer = & $script:WorkerAdfsProbe $thumbprint 0 $store
            $answer.Key | Should -Be $case.key
            $answer.Classic | Should -Be $case.classic
            # A key file that cannot be read proves no right.
            $answer.Read | Should -BeFalse
        }
    }
}

Describe 'The account that reads the key' {
    It 'is the identity of the service, not the account that other services can share' {
        Mock Get-WorkerRegistryValue { 1 }
        foreach ($account in @('EXAMPLE\shared-sql', 'NT AUTHORITY\NetworkService', 'NT Service\MSSQL$PROD01', '.\sql')) {
            Mock Get-WorkerServiceRun { @{ State = 'Running'; Process = 7; Account = $account } }
            Get-WorkerServiceIdentity 'MSSQL$PROD01' | Should -BeExactly (Get-WorkerServiceSid 'mssql$prod01')
        }
        Mock Get-WorkerServiceRun { @{ State = 'Running'; Process = 7; Account = 'LocalSystem' } }
        Get-WorkerServiceIdentity 'MSSQL$PROD01' | Should -BeExactly ''
        Mock Get-WorkerServiceRun { $null }
        { Get-WorkerServiceIdentity 'MSSQL$PROD01' } | Should -Throw 'binding_service_key'
    }
    It 'computes the identity that Windows gives a service' {
        # A service that every Windows installation has, with an identity that Windows itself uses.
        Get-WorkerServiceSid 'TrustedInstaller' | Should -BeExactly ([Security.Principal.NTAccount]::new('NT SERVICE\TrustedInstaller')).Translate([Security.Principal.SecurityIdentifier]).Value
    }
    It 'takes back exactly the right that it added, on a file' {
        $path = Join-Path $TestDrive 'key'
        [IO.File]::WriteAllText($path, 'not a key')
        $list = { @((Get-Acl -LiteralPath $path).Access | ForEach-Object { [string]$_.IdentityReference + $_.AccessControlType + $_.FileSystemRights + $_.IsInherited }) -join "`n" }
        $before = & $list
        Grant-WorkerRdpKeyFileRead $path {} 'S-1-5-20'
        @(Get-WorkerKeyFileRules $path 'S-1-5-20').Count | Should -Be 1
        Remove-WorkerKeyFileRead $path 'S-1-5-20' | Should -BeTrue
        & $list | Should -BeExactly $before
        Remove-WorkerKeyFileRead $path 'S-1-5-20' | Should -BeTrue
        # Somebody gave the account more in between.
        $now = Get-Acl -LiteralPath $path
        $now.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-5-20'), 'Modify', 'Allow'))
        Set-Acl -LiteralPath $path -AclObject $now
        Remove-WorkerKeyFileRead $path 'S-1-5-20' | Should -BeFalse
        @(Get-WorkerKeyFileRules $path 'S-1-5-20').Count | Should -Be 1
    }
}

Describe 'Reporting the service roles' {
    It 'sends them in a header of their own' {
        $split = Split-WorkerRoleReport 'managed:http_sys_app+iis+sql_server+sql_server_restart'
        $split.Roles | Should -BeExactly 'managed:iis'
        $split.Extra | Should -BeExactly 'http_sys_app'
        $split.Services | Should -BeExactly 'sql_server+sql_server_restart'
        (Split-WorkerRoleReport 'local:iis').Services | Should -BeExactly ''
    }
    It 'takes a restart only from the console' {
        $directory = Join-Path $TestDrive 'consent'
        [void][IO.Directory]::CreateDirectory($directory)
        Save-WorkerRoleConsent $directory
        [IO.File]::ReadAllText((Join-Path $directory 'delivery-consent.json')) | Should -Not -Match 'adfs|reporting_services|sql_server|wap|wmsvc'
        Test-WorkerRestartGrant $directory 'sql_server' '' | Should -BeFalse
        Test-WorkerRestartGrant $directory 'sql_server' 'sql_server' | Should -BeFalse
        Test-WorkerRestartGrant $directory 'sql_server' 'sql_server+sql_server_restart' | Should -BeTrue
    }
}
