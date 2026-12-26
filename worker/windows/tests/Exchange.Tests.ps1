# Exchange Server. No real one exists for these tests. The first part stands in for its settings and ports, the second one
# runs the real process with a module in the place of the snap-in, the third one asks real ports of this computer.
BeforeAll {
    # As the agent runs. Without it a field that Exchange or the reader does not give is only empty here.
    Set-StrictMode -Version 3
    $base = Split-Path -Parent $PSScriptRoot
    foreach ($file in @('Clock.ps1','Wire.ps1','State.ps1','Windows.ps1','Agent.ps1')) { . "$base/$file" }
    Initialize-WorkerTls
    function New-ExchangeLeaf([byte] $Thumb, [string] $Issuer, [string] $Subject) {
        return [pscustomobject]@{ RawData = [byte[]]@($Thumb); HasPrivateKey = $true; Archived = $false; Names = '<I>CN=' + $Issuer + '<S>CN=' + $Subject
            NotAfter = [DateTime]::new(2027, 6, 15, 0, 0, 0, [DateTimeKind]::Utc) } | Add-Member ScriptMethod Dispose { } -PassThru
    }
    function New-Connector([string] $Label, [int] $Port, [string] $Name = '') {
        return @{ id = [Guid]::NewGuid().ToString(); label = $Label; name = $Name; tls = $true; front = $true
            bindings = @("[::]:$Port","0.0.0.0:$Port"); ranges = @('::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff','0.0.0.0-255.255.255.255') }
    }
    function Get-Catalogue([scriptblock] $Left = { 80 }) {
        $scan = @{ service = 'exchange'; certs = @(); stores = @{}; budget = New-WorkerReadBudget $Left; rows = [Collections.Generic.List[object]]::new(); state = 'read'; found = $false }
        Read-WorkerCatalogueService $scan
        return $scan
    }
}

Describe 'Exchange Server in the inspection' {
    BeforeEach {
        $script:own = New-ExchangeLeaf 0x20 'EX1' 'EX1'
        $script:old = New-ExchangeLeaf 0x80 'Example CA 1' 'mail.example.test'
        $script:new = New-ExchangeLeaf 0x90 'Example CA 1' 'mail.example.test'
        $script:setup = @{ MsiProductMajor = 15; MsiProductMinor = 2 }
        $script:receive = @((New-Connector 'Default Frontend EX1' 25), (New-Connector 'Client Frontend EX1' 587))
        $script:send = @(@{ id = '00000000-0000-0000-0000-000000000009'; label = 'Outbound'; name = $script:own.Names })
        $script:down = @(); $script:asked = [Collections.Generic.List[string]]::new()
        # What each port presents. One that is missing here does not answer.
        $script:ports = @{ 25 = $script:old; 587 = $script:old; 2525 = $script:own; 993 = $script:old; 995 = $null }
        Mock Get-WorkerRegistryValue { $script:setup[$Name] } -ParameterFilter { $Path -ceq 'SOFTWARE\Microsoft\ExchangeServer\v15\Setup' }
        Mock Get-WorkerLocalService { if ($Name -cnotin $script:gone) { @{ Status = $(if ($Name -cin $script:down) { 'Stopped' } else { 'Running' }) } } }
        Mock Read-WorkerExchange { ConvertFrom-Json (ConvertTo-Json -Compress -Depth 6 @{ imap = @{ bindings = @('[::]:993','0.0.0.0:993') }; pop = @{ bindings = @('0.0.0.0:995') }; receive = @($script:receive); send = @($script:send) }) }
        Mock Read-WorkerMailPort { $script:asked.Add([string]$At.Address + ':' + $At.Port + $(if ($At['Smtp']) { ' smtp' })); $port = if ($script:ports.ContainsKey("$($At.Address):$($At.Port)")) { "$($At.Address):$($At.Port)" } else { $At.Port }; if (!$script:ports.ContainsKey($port)) { throw [TimeoutException]::new() }; $script:ports[$port] }
        $script:gone = @()
    }

    It 'lists what each port presents, connectors of clients first' {
        $between = New-Connector 'Default EX1' 2525; $between.front = $false
        $scanner = New-Connector 'Scanner' 25; $scanner.ranges = @('192.0.2.0-192.0.2.255')
        $relay = New-Connector 'Relay' 25 $script:old.Names; $relay.ranges = @('192.0.2.7')
        $plain = New-Connector 'Plain' 2526; $plain.tls = $false
        $script:receive = @($between, $scanner, $relay, $plain, $script:receive[1], $script:receive[0]); $script:receive[4].label = 'B' + [char]0xfc + 'ro'
        $script:send += @{ id = '00000000-0000-0000-0000-000000000008'; label = 'Gone'; name = '<I>CN=Example CA 3<S>CN=gone.example.test' }
        $script:ports.Remove(587)
        $scan = Get-Catalogue
        $scan.found | Should -BeTrue
        # Every place is listed. The row says that a port gave no certificate.
        $scan.state | Should -BeExactly 'read'
        $names = @{ (Get-WorkerSha256 $script:own.RawData) = 'own'; (Get-WorkerSha256 $script:old.RawData) = 'old'; (Get-WorkerSha256 $script:new.RawData) = 'new' }
        @($scan.rows | ForEach-Object { $_['manual'] | Should -BeNullOrEmpty; $_.place + ' = ' + $(if ($_['fingerprint']) { $names[$_.fingerprint] } else { $_['note'] }) + $_['names'] + ' ' + $_['policy'] }) -join "`n" | Should -BeExactly (@(
            'Receive connector on port 25: Default Frontend EX1 = old Default Frontend EX1'
            # Two certificates have this name. Nobody saw which one the port presents.
            'Receive connector on port 25: Relay = <I>CN=Example CA 1<S>CN=mail.example.test Relay'
            'Receive connector on port 25: Scanner = automatic Scanner'
            'Receive connector on port 587: B_ro =  B' + [char]0xfc + 'ro'
            'Receive connector between servers on port 2525: Default EX1 = own Default EX1'
            'Send connector: Outbound = <I>CN=EX1<S>CN=EX1 Outbound'
            'Send connector: Gone = <I>CN=Example CA 3<S>CN=gone.example.test Gone'
            'IMAP = old '
            'POP = no_tls ') -join "`n")
        # As Exchange gives them. The server takes the ID of a send connector too (TestPolicyNamesInTheReport).
        @($scan.rows | Where-Object { $_.place -clike 'Send connector: *' } | ForEach-Object { $_['connector'] }) -join ', ' | Should -BeExactly '00000000-0000-0000-0000-000000000009, 00000000-0000-0000-0000-000000000008'
        $script:asked -join ', ' | Should -BeExactly '::1:25 smtp, ::1:587 smtp, ::1:2525 smtp, ::1:993, 127.0.0.1:995'
    }
    It 'leaves out a service that does not run' {
        $script:down = @('MSExchangePOP3'); $script:gone = @('MSExchangeIMAP4')
        $scan = Get-Catalogue
        $scan.rows.place -join ', ' | Should -BeExactly 'Receive connector on port 25: Default Frontend EX1, Receive connector on port 587: Client Frontend EX1, Send connector: Outbound'
    }
    It 'is not Exchange (<case>)' -ForEach @(@{ case = 'an earlier version'; minor = 1; gone = @() }, @{ case = 'an Edge server'; minor = 2; gone = @('MSExchangeFrontEndTransport') }) {
        $script:setup.MsiProductMinor = $minor; $script:gone = $gone
        (Get-Catalogue).found | Should -BeFalse
        Should -Invoke Read-WorkerExchange -Times 0
    }
    It 'does not start when the lease is almost over' {
        { Get-Catalogue { 34 } } | Should -Throw 'operation_failed'
        Should -Invoke Read-WorkerExchange -Times 0
    }
    It 'keeps the rest of the inspection when Exchange does not answer' {
        Mock Read-WorkerExchange { throw 'operation_failed' }
        Mock Read-WorkerCatalogueService { } -ParameterFilter { $Scan.service -cne 'exchange' }
        $found = Read-WorkerServiceCatalogue @() @{ Elapsed = { 0.0 } } 120 -Exchange
        @($found).Count | Should -Be 1
        $found[0].service + ' ' + $found[0].state | Should -BeExactly 'exchange unavailable'
    }
    It 'does not even look for Exchange when the server does not ask for it (<case>)' -ForEach @(@{ case = 'an Exchange server'; deadline = 120 }, @{ case = 'the lease is almost over'; deadline = 30 }) {
        # Such a server refuses the whole report with this entry.
        Mock Read-WorkerCatalogueService { } -ParameterFilter { $Scan.service -cne 'exchange' }
        $found = Read-WorkerServiceCatalogue @() @{ Elapsed = { 10.0 } } $deadline -PolicyNames
        @($found | Where-Object { $_.service -ceq 'exchange' }).Count | Should -Be 0
        Should -Invoke Read-WorkerExchange -Times 0
        Should -Invoke Get-WorkerLocalService -Times 0
    }
    It 'says that it looked and found no Exchange' {
        $script:gone = @('MSExchangeFrontEndTransport')
        Mock Read-WorkerCatalogueService { } -ParameterFilter { $Scan.service -cne 'exchange' }
        $found = Read-WorkerServiceCatalogue @() @{ Elapsed = { 0.0 } } 120 -Exchange
        ConvertTo-Json -Compress -Depth 6 -InputObject $found | Should -BeExactly '[{"service":"exchange","state":"absent","uses":[]}]'
    }
    It 'takes the wish of the server from each poll alone' {
        Mock Get-WorkerCertificates { ,@() }
        Mock Read-WorkerBindingDiscovery { @{ coverage = @{ personal_store = 'read' }; uses = @() } }
        Mock Read-WorkerServiceCatalogue { ,@() }
        $context = New-WorkerContext $TestDrive $null $null (New-WorkerClock)
        $context.Client = @{ NotAfter = (& $context.Clock.Utc).AddDays(30) }
        $script:offer = @{ Status = 204; RetryAfter = 0; BindingDiscovery = $true; CertificateDetails = $true; ServiceCatalogue = $true; PolicyNames = $true; Exchange = $true }
        Mock Invoke-WorkerRequest { $script:offer }
        foreach ($asked in $true, $false) {
            if (!$asked) { $script:offer.Remove('Exchange') }
            [void](Invoke-WorkerCycle $context @{} @{})
            [void](Invoke-WorkerOperation $context @{ id = ''; lease = ''; operation = @{ kind = 'inventory' } } 120 @{} @{})
            Should -Invoke Read-WorkerServiceCatalogue -Times 1 -Exactly -ParameterFilter { $PolicyNames -and [bool]$Exchange -eq $asked }
        }
    }
    It 'asks only ports that one connector uses when there are more than the list holds' {
        $script:receive = @(1..30 | ForEach-Object { $row = New-Connector ('Relay {0:00}' -f $_) 25; $row.ranges = @("192.0.2.$_"); $row }) + (New-Connector 'Client' 587)
        # It would answer, but alone only among those that the list still holds.
        $script:receive[0].ranges = @('::1')
        $scan = Get-Catalogue
        $scan.state | Should -BeExactly 'truncated'
        $scan.rows.Count | Should -Be 24
        $script:asked.Count | Should -Be 0
        $script:receive = @($script:receive | Select-Object -Last 26); $script:receive[0].bindings = @('0.0.0.0:26'); $script:receive[0].ranges = @('127.0.0.1'); $script:ports[26] = $script:own; $script:receive[0].name = 'x'
        foreach ($row in $script:receive[1..23]) { $row.front = $false }
        $scan = Get-Catalogue
        $scan.state | Should -BeExactly 'truncated'
        $script:asked -join ', ' | Should -BeExactly '::1:587 smtp, 127.0.0.1:26 smtp'
        ($scan.rows | Where-Object { $_['fingerprint'] }).Count | Should -Be 2
    }
    It 'stops comparing connectors when the time is over' {
        # Each look at the clock takes a second here, and there are thousands of ranges. The list stays complete.
        $script:receive = @(1..20 | ForEach-Object { $row = New-Connector "Relay $_" 25; $row.ranges = @(1..500 | ForEach-Object { '192.0.2.1' }); $row })
        $script:time = 80.0
        $scan = Get-Catalogue { $script:time--; $script:time }
        $scan.state | Should -BeExactly 'read'
        $scan.rows.Count | Should -Be 23
        $script:time | Should -BeGreaterThan -20
        $script:asked.Count | Should -Be 0
    }
    It 'reads a connector with many addresses on one port in one pass' {
        $script:receive[0].bindings = @(1..3000 | ForEach-Object { "[2001:db8::$_]:25" }) + '0.0.0.0:25'; $watch = [Diagnostics.Stopwatch]::StartNew()
        (Get-Catalogue).state | Should -BeExactly 'read'
        $watch.Elapsed.TotalSeconds | Should -BeLessThan 30
    }
    It 'stops reading the ports of one connector when the time is over' {
        $script:receive[0].bindings = @(1..5000 | ForEach-Object { '0.0.0.0:' + (10000 + $_) }); $script:time = 80.0; $script:looks = 0
        { Get-Catalogue { $script:looks++; $script:time--; $script:time } } | Should -Throw 'operation_failed'
        $script:looks | Should -BeLessThan 100
    }
    It 'gives each port of a connector a place of its own' {
        $script:receive[0].bindings = @('192.0.2.5:2000','0.0.0.0:25','[::]:25'); $script:receive[0].ranges = @('127.0.0.0-127.0.0.255')
        $scan = Get-Catalogue
        @($scan.rows | Select-Object -First 3 | ForEach-Object { $_.place + ' ' + [bool]$_['fingerprint'] + ' ' + $_['note'] }) -join ', ' | Should -BeExactly ('Receive connector on port 25: Default Frontend EX1 True , ' +
            'Receive connector on port 587: Client Frontend EX1 True , Receive connector on port 2000: Default Frontend EX1 False automatic')
        $script:asked | Where-Object { $_ -clike '*:2000 *' } | Should -BeNullOrEmpty
    }
    It 'reports what the test of the server reads (<name>)' -ForEach @(
        # TestExchangeWarningOverTwoInspections in internal/lifecycle says what each report does to a warning.
        @{ name = 'Relay'; change = { } }
        @{ name = 'a lower port'; change = { $relay.bindings += '192.0.2.5:2000' } }
        @{ name = 'a lower port, no answer'; change = { $relay.bindings += '192.0.2.5:2000'; $script:ports.Remove(2526) } }
        @{ name = 'a higher port'; change = { $relay.bindings += '0.0.0.0:2600'; $script:ports[2600] = $script:new } }
        @{ name = 'another port'; change = { $relay.bindings = @('0.0.0.0:2600'); $script:ports[2600] = $script:new } }
        @{ name = 'renamed'; change = { $relay.label = 'Relay 2' } }
        @{ name = 'renamed, no answer'; change = { $relay.label = 'Relay 2'; $script:ports.Remove(2526) } }
        @{ name = 'between servers, no answer'; change = { $relay.front = $false; $script:ports.Remove(2526) } }
        @{ name = 'another takes its name'; change = { $relay.label = 'Relay 2'; $script:ports.Remove(2526); $script:ports['192.0.2.5:2526'] = $script:new
                $script:receive += New-Connector 'Relay' 2526; $script:receive[2].bindings = @('192.0.2.5:2526'); $script:receive[2].ranges = @('192.0.2.5') } }
        @{ name = 'removed, another on its port'; change = { $script:receive = @($script:receive[0], (New-Connector 'Scanner' 2526)); $script:receive[1].ranges = @('192.0.2.0-192.0.2.255') } }
        @{ name = 'another connector on its port'; change = { $script:receive += New-Connector 'Scanner' 2526; $script:receive[2].bindings = @('0.0.0.0:2526') } }
        @{ name = 'removed, another port fails'; change = { $script:receive = @($script:receive[0]); $script:ports.Remove(25) } }
        @{ name = 'removed, list cut'; change = { $script:receive = @(1..25 | ForEach-Object { New-Connector ('Office {0:00}' -f $_) 25 }) } }
        @{ name = 'refused'; change = { $script:ports.Remove(2526) } }
        @{ name = 'no STARTTLS'; change = { $script:ports[2526] = $null } }
        @{ name = 'replaced'; change = { $script:ports[2526] = $script:new } }
        @{ name = 'IMAP'; change = { $script:ports[2526] = $script:new; $script:ports[993] = $script:old } }
        @{ name = 'IMAP stopped'; change = { $script:ports[2526] = $script:new; $script:down = @('MSExchangeIMAP4') } }
        @{ name = 'unavailable'; change = { Mock Read-WorkerExchange { throw 'operation_failed' } } }
        @{ name = 'no Exchange'; change = { $script:gone = @('MSExchangeFrontEndTransport') } }
    ) {
        $relay = New-Connector 'Relay' 2526; $relay.bindings = @('0.0.0.0:2526'); $relay.ranges = @('127.0.0.0-127.0.0.255')
        $script:receive = @($script:receive[0], $relay); $script:send = @()
        $script:ports = @{ 25 = $script:new; 2526 = $script:old; 993 = $script:new }; $script:gone = @('MSExchangePOP3')
        # The IDs of the two, and of those that a change adds.
        $script:receive[0].id = '00000000-0000-0000-0000-000000000001'; $relay.id = '00000000-0000-0000-0000-000000000002'; $id = 10
        . $change
        foreach ($row in $script:receive) { if ($row.id -cnotlike '00000000-*') { $row.id = '00000000-0000-0000-0000-{0:d12}' -f $id++ } }
        Mock Read-WorkerCatalogueService { } -ParameterFilter { $Scan.service -cne 'exchange' }
        $sent = Read-WorkerServiceCatalogue @() @{ Elapsed = { 0.0 } } 120 -Exchange
        # One report a line, compared as text: PowerShell 7 reads the times as dates.
        $saved = @([IO.File]::ReadAllLines("$PSScriptRoot/fixtures/exchange-reports.json") | Where-Object { $_.StartsWith("  ""$name"": ", [StringComparison]::Ordinal) })
        '  "' + $name + '": ' + (ConvertTo-Json -Compress -Depth 6 -InputObject $sent[0]) | Should -BeExactly $saved[0].TrimEnd(',')
    }
    It 'shortens what a connector names, and takes nothing that is hidden' {
        $script:receive = @(); $script:send = @(@{ id = '00000000-0000-0000-0000-000000000009'; label = 'Long'; name = "<I>CN=A$([char]0x202e)`n<S>CN=" + 'b' * 600 })
        $names = (Get-Catalogue).rows[0].names
        $names.Length | Should -Be 512
        $names | Should -BeLikeExactly '<I>CN=A__<S>CN=bbb*'
    }
    It 'does not ask where another connector could answer' {
        $script:receive[0].bindings = @('192.0.2.1:25'); $script:receive[0].ranges = @('192.0.2.0-192.0.2.255')
        $script:receive[1].bindings = @('0.0.0.0:25'); $script:receive[1].ranges = @('192.0.2.1')
        [void](Get-Catalogue)
        $script:asked | Where-Object { $_ -clike '*:25 *' } | Should -BeNullOrEmpty
    }
    It 'reads the bindings and ranges of a connector (<binding>, <range>)' -ForEach @(
        @{ binding = '0.0.0.0:25'; range = '0.0.0.0-255.255.255.255'; at = '127.0.0.1:25'; in = $true }
        @{ binding = '[::]:587'; range = '::1'; at = '::1:587'; in = $true }
        @{ binding = '192.0.2.5:25'; range = '192.0.2.0-192.0.2.255'; at = '192.0.2.5:25'; in = $true }
        @{ binding = '0.0.0.0:25'; range = '192.0.2.0-192.0.2.255'; at = '127.0.0.1:25'; in = $false }
        @{ binding = '0.0.0.0:25'; range = 'something new'; at = '127.0.0.1:25'; in = $true }
        @{ binding = '0.0.0.0:25'; range = '::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'; at = '127.0.0.1:25'; in = $false }
    ) {
        $found = Get-WorkerExchangeListener $binding
        [string]$found.Address + ':' + $found.Port | Should -BeExactly $at
        Test-WorkerRange $range $found.Address | Should -Be $in
    }
}

Describe 'The process that reads Exchange' {
    BeforeAll {
        $script:root = Join-Path $TestDrive 'process'; [void][IO.Directory]::CreateDirectory($script:root)
        $script:module = Join-Path $script:root 'FakeExchange.psm1'
        [IO.File]::WriteAllText($script:module, @'
$file = $env:VERNIMP_TEST_EXCHANGE
if ([IO.File]::Exists($file + '.refuse')) { throw 'no snap-in' }
Write-Output 'something else'; Write-Warning 'a warning'
function Get-State { Import-Clixml -LiteralPath $file }
function Use-Command([string] $Server) { if ($Server -and $Server -ne [Environment]::MachineName) { throw 'another server' }; $state = Get-State; if ($state.Fails -ceq (Get-PSCallStack)[1].Command) { throw 'refused' }; if ($state.Hangs) { Start-Sleep -Seconds 60 } }
function Get-ImapSettings { [CmdletBinding()] param([string] $Server) Use-Command $Server; [pscustomobject]@{ X509CertificateName = 'imap.example.test'; SSLBindings = @('[::]:993','0.0.0.0:993') } }
function Get-PopSettings { [CmdletBinding()] param([string] $Server) Use-Command $Server; [pscustomobject]@{ X509CertificateName = 'pop.example.test'; SSLBindings = @('0.0.0.0:995') } }
function Get-TransportService { [CmdletBinding()] param([string] $Identity) Use-Command $Identity; [pscustomobject]@{ InternalTransportCertificateThumbprint = 'AB' * 20 } }
function Get-ReceiveConnector { [CmdletBinding()] param([string] $Server) Use-Command $Server; (Get-State).Receive | ForEach-Object { $_.RemoteIPRanges = @($_.RemoteIPRanges | ForEach-Object { if ($_ -is [string]) { $_ } else { [pscustomobject]$_ | Add-Member ScriptMethod ToString { '192.0.2.0/24' } -Force -PassThru } }); [pscustomobject]$_ } }
function Get-SendConnector { [CmdletBinding()] param() Use-Command; (Get-State).Send | ForEach-Object { [pscustomobject]$_ } }
'@)
        function Start-Fake([int] $Parent = $PID) {
            # The real command line, but with this module in the place of the snap-in.
            $start = [Diagnostics.ProcessStartInfo]::new([IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell\v1.0\powershell.exe'),
                ('-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command ". ''' + (Join-Path $base 'ServiceTargets.ps1') + '''; Start-WorkerExchangeHost ' + $Parent + ' ''Import-Module'' ''' + $script:module + '''"'))
            $start.UseShellExecute = $false; $start.CreateNoWindow = $true; $start.RedirectStandardOutput = $true; $start.RedirectStandardInput = $true
            $start.EnvironmentVariables['PSModulePath'] = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
            return [Diagnostics.Process]::Start($start)
        }
    }
    BeforeEach {
        $script:started = 0; $script:file = Join-Path $script:root ([Guid]::NewGuid().ToString('N') + '.xml')
        $env:VERNIMP_TEST_EXCHANGE = $script:file
        $here = @{ Name = [Environment]::MachineName }
        $script:state = @{ Fails = ''; Hangs = $false
            Receive = @(@{ Guid = [Guid]'00000000-0000-0000-0000-000000000001'; Identity = 'EX1\Default Frontend'; Name = 'Default Frontend'; Fqdn = 'ex1'; TlsCertificateName = '<I>CN=Example CA<S>CN=M' + [char]0xfc + 'ller'; AuthMechanism = 'Tls, Integrated'; Enabled = $true; TransportRole = 'FrontendTransport'; Bindings = @('[::]:25','0.0.0.0:25'); RemoteIPRanges = @('::1', '0.0.0.0-255.255.255.255') }
                @{ Guid = [Guid]'00000000-0000-0000-0000-000000000002'; Identity = 'EX1\Client Proxy'; Name = 'Client Proxy'; Fqdn = 'ex1'; TlsCertificateName = $null; AuthMechanism = 'Integrated'; Enabled = $true; TransportRole = 'HubTransport'; Bindings = @('0.0.0.0:465'); RemoteIPRanges = @(@{ LowerBound = '192.0.2.0'; UpperBound = '192.0.2.255' }) }
                @{ Guid = [Guid]'00000000-0000-0000-0000-000000000006'; Identity = 'EX1\Off'; Name = 'Off'; Enabled = $false; RemoteIPRanges = @('::1') })
            Send = @(@{ Guid = [Guid]'00000000-0000-0000-0000-000000000011'; Identity = 'Outbound'; Name = 'Outbound'; TlsCertificateName = '<I>CN=Example CA<S>CN=EX1'; SourceTransportServers = @($here, @{ Name = 'EX2' }) }
                @{ Guid = [Guid]'00000000-0000-0000-0000-000000000012'; Identity = 'Relay'; Name = 'Relay'; TlsCertificateName = '<I>CN=Example CA<S>CN=EX1'; SourceTransportServers = @($here) }
                @{ Name = 'Of another server'; TlsCertificateName = '<I>CN=Example CA<S>CN=EX1'; SourceTransportServers = @(@{ Name = 'EX2' }) }
                @{ Name = 'Without a name'; TlsCertificateName = $null; SourceTransportServers = @($here) }) }
        function Save-State { $script:state | Export-Clixml -LiteralPath $script:file -Depth 6 }
        Mock Test-WorkerExchange { $true }
        Mock Open-WorkerExchange { $script:started++; $script:shell = Start-Fake; $script:number = $script:shell.Id; $script:shell }
        Save-State
    }
    AfterEach { Close-WorkerExchange; $script:WorkerExchangeWait = 30; $script:WorkerExchangeSize = 4MB; Remove-Item Env:VERNIMP_TEST_EXCHANGE }

    It 'reads the connectors of this server, and ends' {
        $read = Read-WorkerExchange
        $read.imap.host + ' ' + ($read.imap.bindings -join ' ') + ' ' + $read.pop.host + ' ' + ($read.pop.bindings -join ' ') + ' ' + $read.internal | Should -BeExactly ('imap.example.test [::]:993 0.0.0.0:993 pop.example.test 0.0.0.0:995 ' + 'AB' * 20)
        @($read.receive | ForEach-Object { $_.label + ' ' + $_.name + ' ' + $_.front + ' ' + $_.tls + ' ' + ($_.ranges -join ' ') }) -join ', ' | Should -BeExactly ('Default Frontend <I>CN=Example CA<S>CN=M' + [char]0xfc + 'ller True True ::1 0.0.0.0-255.255.255.255, Client Proxy  False False 192.0.2.0-192.0.2.255')
        @($read.send | ForEach-Object { $_.label + ' ' + $_.name }) -join ', ' | Should -BeExactly 'Outbound <I>CN=Example CA<S>CN=EX1, Relay <I>CN=Example CA<S>CN=EX1'
        # By itself, not because the agent ends it.
        $shell = Start-Fake
        $shell.StandardInput.Close()
        ($shell.StandardOutput.ReadToEnd() -split "`n")[-2] | Should -MatchExactly '\AVERNIMP ok '
        $shell.WaitForExit(5000) | Should -BeTrue
        $shell.Dispose()
    }
    It 'gives the inspection every field that it reads' {
        $script:own = New-ExchangeLeaf 0x20 'EX1' 'EX1'
        Mock Get-WorkerRegistryValue { @{ MsiProductMajor = 15; MsiProductMinor = 2 }[$Name] } -ParameterFilter { $Path -ceq 'SOFTWARE\Microsoft\ExchangeServer\v15\Setup' }
        Mock Get-WorkerLocalService { @{ Status = 'Running' } }
        Mock Read-WorkerMailPort { $script:own }
        $scan = Get-Catalogue
        # One field less, and the list ended at the send connector, without IMAP and POP.
        $scan.state | Should -BeExactly 'read'
        @($scan.rows | ForEach-Object { $_.place + ' ' + $_['connector'] }) -join ', ' | Should -BeExactly 'Receive connector on port 25: Default Frontend 00000000-0000-0000-0000-000000000001, Send connector: Outbound 00000000-0000-0000-0000-000000000011, Send connector: Relay 00000000-0000-0000-0000-000000000012, IMAP , POP '
    }
    It 'ends with the agent, also in a command that hangs' {
        $agent = [Diagnostics.Process]::Start([Diagnostics.ProcessStartInfo]@{ FileName = [IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell\v1.0\powershell.exe'); Arguments = '-NoProfile -NonInteractive -Command "[void][Console]::In.ReadLine()"'; UseShellExecute = $false; CreateNoWindow = $true; RedirectStandardInput = $true })
        $script:state.Hangs = $true; Save-State
        $shell = Start-Fake $agent.Id
        $shell.StandardInput.WriteLine('read'); $shell.StandardInput.Flush()
        $shell.WaitForExit(4000) | Should -BeFalse
        $agent.StandardInput.Close(); $agent.WaitForExit(20000) | Should -BeTrue
        $shell.WaitForExit(20000) | Should -BeTrue
        $shell.Dispose(); $agent.Dispose()
    }
    It 'fails at once when <case>' -ForEach @(@{ case = 'a command fails'; why = ':Get-SendConnector' }, @{ case = 'a connector has no ID'; why = ':read' }, @{ case = 'the snap-in does not load'; why = ':Add-PSSnapin' }) {
        if ($case -clike 'a command*') { $script:state.Fails = 'Get-SendConnector'; Save-State } elseif ($case -clike 'a connector*') { $script:state.Receive[0].Guid = $null; Save-State } else { [IO.File]::WriteAllText($script:file + '.refuse', '') }
        $watch = [Diagnostics.Stopwatch]::StartNew()
        { Read-WorkerExchange } | Should -Throw ('binding_exchange_shell' + $why)
        Close-WorkerExchange
        $watch.Elapsed.TotalSeconds | Should -BeLessThan 25
        $left = Get-Process -Id $script:number -ErrorAction SilentlyContinue
        if ($null -ne $left) { $left.WaitForExit(5000) | Should -BeTrue }
    }
    It 'gives a process that <case> no more time' -ForEach @(@{ case = 'does not answer in time' }, @{ case = 'says too much' }) {
        if ($case -clike '*in time') { $script:state.Hangs = $true; Save-State; $script:WorkerExchangeWait = 3 } else { $script:WorkerExchangeSize = 100 }
        Mock Open-WorkerExchange {
            $script:shell = Start-Fake; $script:number = $script:shell.Id; $script:waited = @()
            $script:shell | Add-Member ScriptMethod WaitForExit { param($Time) $script:waited += @($Time); $false } -Force -PassThru
        }
        { Read-WorkerExchange } | Should -Throw 'binding_exchange_shell'
        $script:waited | Should -Contain 0
        $left = Get-Process -Id $script:number -ErrorAction SilentlyContinue
        if ($null -ne $left) { $left.WaitForExit(5000) | Should -BeTrue }
    }
}

Describe 'What a mail port presents' {
    BeforeAll {
        # A server on 127.0.0.1 in a runspace of its own. Its certificate is in no store: New-SelfSignedCertificate
        # leaves a copy among the intermediate authorities of the user. TLS needs the key from a file, not from memory.
        $key = [Security.Cryptography.RSA]::Create(2048)
        try {
            $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=mail.example.test', $key, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $made = $request.CreateSelfSigned([DateTimeOffset]::new(2026, 1, 1, 0, 0, 0, [TimeSpan]::Zero), [DateTimeOffset]::new(2049, 1, 1, 0, 0, 0, [TimeSpan]::Zero))
            $script:leaf = [Security.Cryptography.X509Certificates.X509Certificate2]::new($made.Export('Pfx', 'test'), 'test', 'UserKeySet')
            $made.Dispose()
        } finally { $key.Dispose() }
        function Start-Port([string[]] $Lines, [bool] $Tls) {
            $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0); $listener.Start()
            $shell = [PowerShell]::Create()
            [void]$shell.AddScript({
                param($Listener, $Lines, $Tls, $Leaf)
                $client = $Listener.AcceptTcpClient(); $client.ReceiveTimeout = 20000
                try {
                    $stream = $client.GetStream(); $reader = [IO.StreamReader]::new($stream); $heard = @()
                    foreach ($line in $Lines) {
                        if ($line -ceq '?') { $heard += $reader.ReadLine() } elseif ($line -ceq '~') { [Threading.Thread]::Sleep(3000) } else { $bytes = [Text.Encoding]::ASCII.GetBytes($line + "`r`n"); $stream.Write($bytes, 0, $bytes.Length) }
                    }
                    if ($Tls) { $secure = [Net.Security.SslStream]::new($stream); $secure.AuthenticateAsServer($Leaf, $false, 'Tls12', $false); [void]$secure.ReadByte() }
                } finally { $client.Dispose() }
                $heard -join ', '
            }).AddArgument($listener).AddArgument($Lines).AddArgument($Tls).AddArgument($script:leaf)
            return @{ Port = $listener.LocalEndpoint.Port; Listener = $listener; Shell = $shell; Wait = $shell.BeginInvoke() }
        }
        function Stop-Port($Server) { $Server.Listener.Stop(); try { $Server.Shell.EndInvoke($Server.Wait) } catch { } finally { $Server.Shell.Dispose() } }
        function Read-Port($Server, [bool] $Smtp) { return Read-WorkerMailPort @{ Address = [Net.IPAddress]::Loopback; Port = $Server.Port; Smtp = $Smtp } }
    }
    AfterAll { $script:leaf.Dispose() }

    It 'reads the certificate behind <case>' -ForEach @(
        @{ case = 'TLS from the start'; smtp = $false; lines = @() }
        @{ case = 'STARTTLS'; smtp = $true; lines = @('220 ex1.example.test ready', '?', '250-ex1.example.test', '250-SIZE 1000', '250 STARTTLS', '?', '220 go') }
    ) {
        $server = Start-Port $lines $true
        try { (Read-Port $server $smtp).Thumbprint | Should -BeExactly $script:leaf.Thumbprint } finally { $heard = Stop-Port $server }
        if ($smtp) { [string]$heard | Should -MatchExactly '\AEHLO \S+, STARTTLS\z' }
    }
    It 'says that there is no TLS only after a complete answer without STARTTLS' {
        $server = Start-Port @('220 ready', '?', '250-ex1.example.test no STARTTLS', '250 SIZE 1000') $false
        try { Read-Port $server $true | Should -BeNullOrEmpty } finally { [void](Stop-Port $server) }
    }
    It 'does not take <case> for a port without TLS' -ForEach @(
        @{ case = 'a service that is not available'; lines = @('421 not now') }
        @{ case = 'no answer'; lines = @() }
        @{ case = 'a refused EHLO'; lines = @('220 ready', '?', '500 what') }
        @{ case = 'half of an EHLO'; lines = @('220 ready', '?', '250-SIZE 1000') }
        @{ case = 'an EHLO that ends with another code'; lines = @('220 ready', '?', '250-mail', '421 closing') }
        @{ case = 'an EHLO with a line of another code'; lines = @('220 ready', '?', '250-mail', '421-closing', '250 SIZE 1000') }
        @{ case = 'an EHLO with a line without a separator'; lines = @('220 ready', '?', '250-mail', '250STARTTLS', '250 SIZE 1000') }
        @{ case = 'STARTTLS refused for now'; lines = @('220 ready', '?', '250 STARTTLS', '?', '454 not now') }
        @{ case = 'a handshake that breaks off'; lines = @('220 ready', '?', '250 STARTTLS', '?', '220 go') }
        @{ case = 'IMAP that closes the connection'; lines = @(); smtp = $false }
    ) {
        $server = Start-Port $lines $false
        try { { Read-Port $server ($smtp -ne $false) } | Should -Throw } finally { [void](Stop-Port $server) }
    }
    It 'gives all SMTP replies of a port together five seconds' {
        # Two of them take three seconds each.
        $server = Start-Port @('~', '220 ready', '?', '~', '250 SIZE 1000') $false
        $watch = [Diagnostics.Stopwatch]::StartNew()
        try { { Read-Port $server $true } | Should -Throw } finally { $time = $watch.Elapsed.TotalSeconds; [void](Stop-Port $server) }
        $time | Should -BeLessThan 5.9
    }
    It 'asks no other computer at an address that this one no longer has' {
        # 192.0.2.0/24 belongs to nobody. Without the check the connection would be tried and time out.
        $fault = $null
        try { Read-WorkerMailPort @{ Address = [Net.IPAddress]'192.0.2.5'; Port = 25; Smtp = $true } } catch { $fault = $_.Exception.GetBaseException() }
        $fault.SocketErrorCode | Should -Be 'AddressNotAvailable'
    }
}
