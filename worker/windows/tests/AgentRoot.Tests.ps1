# The root and the identity of an agent of a tenant, over real TLS connections to the real
# server code: which root it asks for, how it changes to its tenant's root, what an ended
# identity is still good for, and a clock that is wrong.
BeforeAll {
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Clock.ps1"
    . "$base/Wire.ps1"
    . "$base/State.ps1"
    . "$base/Windows.ps1"
    . "$base/Agent.ps1"
    Assert-WorkerRuntime
    Initialize-WorkerTls
    $exe = $env:VERNIMP_WORKER_FIXTURE
    if (!$exe) {
        $repo = [IO.Path]::GetFullPath((Join-Path $base '../..'))
        $exe = Join-Path $TestDrive 'workerfixture.exe'
        Push-Location -LiteralPath $repo
        try {
            & go build -o $exe ./internal/testutil/windowsworkerfixture
            if ($LASTEXITCODE -ne 0) { throw 'could not build the loopback fixture' }
        } finally { Pop-Location }
    }
    $server = [Diagnostics.Process]::new()
    $server.StartInfo.FileName = $exe
    $server.StartInfo.Arguments = '"' + $TestDrive + '" tenants'
    $server.StartInfo.UseShellExecute = $false
    $server.StartInfo.RedirectStandardInput = $true
    $server.StartInfo.RedirectStandardOutput = $true
    $server.StartInfo.RedirectStandardError = $true
    $null = $server.Start()
    function Read-FixtureLine([int] $Milliseconds = 15000) {
        $read = $server.StandardOutput.ReadLineAsync()
        if (!$read.Wait($Milliseconds)) { throw 'loopback fixture timed out' }
        if ([string]::IsNullOrEmpty($read.Result)) { throw ('loopback fixture exited: ' + $server.StandardError.ReadToEnd()) }
        return $read.Result
    }
    function Read-Fixture([string] $Command) {
        $server.StandardInput.WriteLine($Command)
        $server.StandardInput.Flush()
        return (Read-FixtureLine)
    }
    $setup = (Read-FixtureLine 60000) | ConvertFrom-Json
    function New-TestRoot([string] $Text) { return [Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($Text)) }
    $installationRoot = New-TestRoot $setup.root
    $tenantRoot = New-TestRoot $setup.tenantroot
    # The clock of the host goes with the server's. Off is how far it is wrong.
    $time = @{ Hours = 0.0; Off = 0.0; File = (Join-Path $TestDrive 'hours') }
    function Step-TestTime([double] $Hours) {
        if ((Read-Fixture ('advance ' + $Hours.ToString([Globalization.CultureInfo]::InvariantCulture) + 'h')) -cne 'ok') { throw 'fixture time' }
        $time.Hours += $Hours
        Set-TestClockOff 0
    }
    function Set-TestClockOff([double] $Hours) {
        $time.Off = $Hours
        [IO.File]::WriteAllText($time.File, ($time.Hours + $Hours).ToString([Globalization.CultureInfo]::InvariantCulture))
    }
    Set-TestClockOff 0
    $storeName = 'VernimpTest-' + [Guid]::NewGuid().ToString('N')
    $empty = [Security.Cryptography.X509Certificates.X509Store]::new($storeName, 'CurrentUser')
    try { $empty.Open('ReadWrite') } finally { $empty.Dispose() }
    $made = [Collections.Generic.List[object]]::new()
    # An enrolled and confirmed agent that was installed with this root.
    # Waiting: only its request is sent.
    function New-TestAgent([string] $Name, $Root, [switch] $Waiting) {
        $directory = [IO.Directory]::CreateDirectory((Join-Path $TestDrive $Name)).FullName
        Step-TestTime 0.02 # each enrollment in its own window of the shared address
        $clock = New-WorkerClock
        $hours = $time
        $clock.Utc = { [DateTime]::UtcNow.AddHours($hours.Hours + $hours.Off) }.GetNewClosure()
        $context = New-WorkerContext $directory (ConvertTo-WorkerOrigin $setup.url) $Root $clock
        $agent = @{ Context = $context; Key = 'VernimpWorker-' + [Guid]::NewGuid().ToString('N') }
        $made.Add($agent)
        $key = New-WorkerKey $agent.Key $false
        try { $csr = New-WorkerCsr $key } finally { $key.Dispose() }
        $agent.State = [ordered]@{ origin = $context.Origin.AbsoluteUri; hostname = $Name; root = Get-WorkerSha256 $Root.RawData; key = $agent.Key
            public_key = $csr.Fingerprint; receipt = New-WorkerSecret; id = ''; client = '' }
        [IO.File]::WriteAllBytes((Join-Path $directory 'root.cer'), $Root.RawData)
        Save-WorkerIdentityState $context $agent.State
        $answer = Invoke-WorkerRequest $context 'enrol' @{ hostname = $Name; code = [Vernimp.Windows.Secret]::Parse((Read-Fixture ('code ' + $Name)))
            receipt = $agent.State.receipt; csr = [Convert]::ToBase64String($csr.Der) }
        $answer.Status | Should -Be 202
        Save-WorkerPending $context $agent.State $answer.Value
        if ($Waiting) { return $agent }
        Read-Fixture ('confirm ' + $agent.State.id + ' ' + $csr.Fingerprint) | Should -BeExactly 'ok'
        $answer = Invoke-WorkerRequest $context 'claim' @{ receipt = $agent.State.receipt }
        $answer.Status | Should -Be 200
        Get-WorkerClientState $context $agent.State $answer.Value $false $storeName
        return $agent
    }
    function Send-TestPoll($Agent, [string] $Root) {
        return Invoke-WorkerRequest $Agent.Context 'poll' @{ agent_version = '1.1.43' } -BinaryAgent -AgentRoot $Root
    }
    function Read-TestHost($Agent) { return (Read-Fixture ('host ' + $Agent.State.id)) | ConvertFrom-Json }
    function Get-TestIdentityFile($Agent) { return [IO.File]::ReadAllText((Join-Path $Agent.Context.Directory 'identity.json')) }
}
AfterAll {
    if ($server) {
        if (!$server.HasExited) {
            try { $server.StandardInput.WriteLine('quit'); $server.StandardInput.Flush() } catch { }
            if (!$server.WaitForExit(3000)) { $server.Kill(); $server.WaitForExit() }
        }
        $server.Dispose()
    }
    foreach ($agent in $made) {
        if ($agent.Context.Client) { $agent.Context.Client.Dispose() }
        Remove-WorkerIdentity $agent.Key $false $storeName
    }
    if ($storeName -and (Test-Path -LiteralPath "Cert:\CurrentUser\$storeName")) {
        Remove-Item -LiteralPath "HKCU:\Software\Microsoft\SystemCertificates\$storeName" -Recurse
    }
}
Describe 'The root of an agent of a tenant' {
    It 'enrols, works and renews with the setup package of the tenant' {
        $agent = New-TestAgent 'package.lab.test' $tenantRoot
        (Send-TestPoll $agent 'ready').Status | Should -Be 204
        (Read-TestHost $agent).root | Should -BeExactly 'own'
        (Invoke-WorkerRequest $agent.Context 'renew' @{}).Status | Should -Be 200
    }
    It 'asks for its root by name and for the root of the installation as before' {
        Get-WorkerAgentRootName $tenantRoot | Should -MatchExactly '\Aa[0-9a-f]{32}\.agents\.vernimp\.invalid\z'
        Get-WorkerAgentRootName $installationRoot | Should -BeExactly ''
    }
    It 'changes to the root of its tenant and starts with it again' {
        $agent = New-TestAgent 'change.lab.test' $installationRoot
        # The server offers it an hour after its start, to agents that know about it.
        Step-TestTime 2
        (Send-TestPoll $agent '')['AgentRoot'] | Should -BeNullOrEmpty
        $offer = (Send-TestPoll $agent 'ready').AgentRoot
        $offer | Should -BeExactly $setup.tenantroot
        $before = $agent.State.client
        $installed = $agent.State.root
        $result = Switch-WorkerRoot $agent.Context $agent.State $offer 10000 $false $storeName
        $result.Status | Should -Be 200
        $agent.State.client | Should -Not -BeExactly $before
        $answer = Send-TestPoll $agent 'ready'
        $answer.Status | Should -Be 204
        $answer['AgentRoot'] | Should -BeNullOrEmpty
        (Read-TestHost $agent).root | Should -BeExactly 'own'
        # Root and identity are in the one file. The installed root stays what it was.
        $state = Read-WorkerIdentityState $agent.Context.Directory
        $state.agent_root | Should -BeExactly $offer
        $state.client | Should -BeExactly $agent.State.client
        # The installer accepts the package from before the change and the current one.
        @(Get-WorkerRootFingerprints $state) | Should -Be @($installed, (Get-WorkerSha256 $tenantRoot.RawData))
        $state.root | Should -BeExactly $installed
        $pinned = Read-WorkerPinnedRoot $agent.Context.Directory $state
        [Convert]::ToBase64String($pinned.RawData) | Should -BeExactly $setup.tenantroot
        # A renewal keeps the root.
        $renewed = Invoke-WorkerRequest $agent.Context 'renew' @{}
        Get-WorkerClientState $agent.Context $agent.State $renewed.Value $false $storeName
        (Read-WorkerIdentityState $agent.Context.Directory).agent_root | Should -BeExactly $offer
    }
    It 'keeps its root and identity and says why when it cannot change: <why>' -TestCases @(
        @{ why = 'certificate'; name = 'unserved.lab.test' }
        @{ why = 'certificate'; name = 'foreign.lab.test' }
        @{ why = 'connection'; name = 'blocked.lab.test' }
        @{ why = 'clock'; name = 'behind.lab.test' }
        @{ why = 'clock'; name = 'ahead.lab.test' }
    ) {
        $agent = New-TestAgent $name $installationRoot
        $offer = $setup.tenantroot
        $file = Get-TestIdentityFile $agent
        $context = $agent.Context
        switch ($name) {
            'unserved.lab.test' {
                # A root of the right form that this server does not have.
                $rsa = [Security.Cryptography.RSA]::Create(2048)
                try {
                    $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=a' + ('0' * 32) + '.agents.vernimp.invalid', $rsa,
                        [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
                    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $true, 0, $true))
                    $now = [DateTimeOffset](& $context.Clock.Utc)
                    $offer = [Convert]::ToBase64String($request.CreateSelfSigned($now.AddDays(-1), $now.AddDays(30)).RawData)
                } finally { $rsa.Dispose() }
            }
            'foreign.lab.test' { $offer = $setup.root }
            'blocked.lab.test' {
                $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
                $listener.Start(); $port = $listener.LocalEndpoint.Port; $listener.Stop()
                $context.Origin = [Uri]::new("https://127.0.0.1:$port/")
            }
            'behind.lab.test' { Set-TestClockOff -9600 }
            'ahead.lab.test' { Set-TestClockOff 960 }
        }
        try { $result = Switch-WorkerRoot $context $agent.State $offer 10000 $false $storeName }
        finally { Set-TestClockOff 0; $context.Origin = ConvertTo-WorkerOrigin $setup.url }
        $result.Status | Should -Be 0
        $result.RootFailure | Should -BeExactly $why
        Get-TestIdentityFile $agent | Should -BeExactly $file
        [Convert]::ToBase64String($context.Root.RawData) | Should -BeExactly $setup.root
        # It works on, and the console gets the reason.
        (Send-TestPoll $agent $result.RootFailure).Status | Should -Be 204
        (Read-TestHost $agent).root | Should -BeExactly $why
    }
    It 'keeps the old pair when it cannot store the new one' {
        $agent = New-TestAgent 'interrupted.lab.test' $installationRoot
        $file = Get-TestIdentityFile $agent
        $client = $agent.Context.Client
        Mock Write-WorkerAtomic { throw 'disk full' }
        { Switch-WorkerRoot $agent.Context $agent.State $setup.tenantroot 10000 $false $storeName } | Should -Throw 'disk full'
        Get-TestIdentityFile $agent | Should -BeExactly $file
        # What the next start reads still works.
        [object]::ReferenceEquals($agent.Context.Client, $client) | Should -BeTrue
        (Send-TestPoll $agent 'ready').Status | Should -Be 204
    }
}
Describe 'The settings that the name of the setup selects' {
    BeforeAll {
        $steps = [Management.Automation.Language.Parser]::ParseFile("$base/setup/Steps.ps1", [ref]$null, [ref]$null)
        foreach ($name in @('Read-SetupName', 'Read-SetupConfiguration', 'Get-SetupSettings', 'Get-SetupKept', 'Test-SetupOtherRoot')) {
            . ([scriptblock]::Create($steps.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name}, $false).Extent.Text))
        }
        $root = Get-WorkerSha256 $tenantRoot.RawData
        $url = ([Uri]$setup.url).AbsoluteUri
        $port = ([Uri]$setup.url).Port
        $folder = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'setup')).FullName
    }
    It 'come from the server, as often as asked, and only with the root of the name' {
        $named = Read-SetupName "C:\Downloads\VERNIMP-Setup_127.0.0.1_${port}_$($root.Substring(0, 16)) (1).exe"
        foreach ($ask in @($named.Fingerprint, $root)) {
            $settings = Get-SetupSettings $named.ServerUrl $ask $folder
            $settings.ServerUrl | Should -BeExactly $url
            $settings.Fingerprint | Should -BeExactly $root
            (Read-WorkerRoot (Join-Path $folder 'vernimp-root.pem') $root).Dispose()
        }
        # Another root that starts the same, a root that is not served, and the root of the installation.
        foreach ($other in @(($root.Substring(0, 16) + '0' * 48), ('0' * 16), (Get-WorkerSha256 $installationRoot.RawData))) {
            { Get-SetupSettings $url $other $folder } | Should -Throw 'setup_unknown'
        }
    }
    It 'are refused with another address in them, and a server that is not there is no answer' {
        Read-Fixture 'port 9' | Should -BeExactly 'ok'
        try { { Get-SetupSettings $url $root $folder } | Should -Throw 'setup_unknown' }
        finally { Read-Fixture "port $port" | Should -BeExactly 'ok' }
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $listener.Start(); $closed = $listener.LocalEndpoint.Port; $listener.Stop()
        { Get-SetupSettings "https://127.0.0.1:$closed/" $root $folder } | Should -Throw 'setup_unreachable'
    }
    It 'show the setup of another customer at the same address, and the agent here works on' {
        $other = Get-WorkerSha256 ([Convert]::FromBase64String($setup.otherroot))
        $named = Read-SetupName "C:\Downloads\VERNIMP-Setup_127.0.0.1_${port}_$($other.Substring(0, 16)).exe"
        $active = New-TestAgent 'moved.lab.test' $installationRoot
        (Switch-WorkerRoot $active.Context $active.State $setup.tenantroot 10000 $false $storeName).Status | Should -Be 200
        $agents = @((New-TestAgent 'waiting.lab.test' $tenantRoot -Waiting), (New-TestAgent 'active.lab.test' $tenantRoot), $active)
        foreach ($suspended in @($false, $true)) {
            if ($suspended) {
                Read-Fixture 'suspend' | Should -BeExactly 'ok'
                { Get-SetupSettings $named.ServerUrl $named.Fingerprint $folder } | Should -Throw 'setup_unknown'
            } else {
                $settings = Get-SetupSettings $named.ServerUrl $named.Fingerprint $folder
                $settings.Fingerprint | Should -BeExactly $other
            }
            foreach ($agent in $agents) {
                $kept = Get-SetupKept $agent.Context.Directory
                $kept.Address | Should -BeExactly $named.ServerUrl
                Test-SetupOtherRoot $kept $named.Fingerprint | Should -BeTrue
                Test-SetupOtherRoot $kept (Get-SetupSettings $url $root $folder).Fingerprint | Should -BeFalse
            }
        }
        (Send-TestPoll $agents[1] 'ready').Status | Should -Be 204
        (Invoke-WorkerRequest $agents[0].Context 'claim' @{ receipt = $agents[0].State.receipt }).Status | Should -Be 202
    }
}
Describe 'An identity that has ended' {
    It 'is only good for a new one, and after 30 days only once the host is reinstated' {
        $agent = New-TestAgent 'ended.lab.test' $installationRoot
        Step-TestTime (24 * 40)
        $agent.Context.Client.NotAfter.ToUniversalTime() | Should -BeLessThan (& $agent.Context.Clock.Utc)
        (Send-TestPoll $agent 'ready').Status | Should -Be 401
        $answer = Invoke-WorkerRequest $agent.Context 'renew' @{}
        $answer.Status | Should -Be 200
        Get-WorkerClientState $agent.Context $agent.State $answer.Value $false $storeName
        (Send-TestPoll $agent 'ready').Status | Should -Be 204
        Step-TestTime (24 * 90)
        (Invoke-WorkerRequest $agent.Context 'renew' @{}).Status | Should -Be 409
        Read-Fixture ('reinstate ' + $agent.State.id + ' ' + $agent.State.public_key) | Should -BeExactly 'ok'
        $answer = Invoke-WorkerRequest $agent.Context 'renew' @{}
        $answer.Status | Should -Be 200
        Get-WorkerClientState $agent.Context $agent.State $answer.Value $false $storeName
        (Send-TestPoll $agent 'ready').Status | Should -Be 204
    }
}
Describe 'A clock that is wrong' {
    It 'reports the time of the host with every poll and learns the difference' {
        $agent = New-TestAgent 'clock.lab.test' $installationRoot
        (Send-TestPoll $agent 'ready').Status | Should -Be 204
        $agent.Context.ClockOff | Should -Be 0
        try {
            Set-TestClockOff 2
            (Send-TestPoll $agent 'ready').Status | Should -Be 204
            $agent.Context.ClockOff | Should -BeGreaterThan 7100
            $agent.Context.ClockOff | Should -BeLessThan 7300
            (Read-TestHost $agent).clock | Should -BeGreaterThan 7100
        } finally { Set-TestClockOff 0 }
        (Send-TestPoll $agent 'ready').Status | Should -Be 204
        $agent.Context.ClockOff | Should -Be 0
    }
    It 'names the clock and not the certificate when the server cannot be trusted yet' {
        $agent = New-TestAgent 'late.lab.test' $installationRoot
        try {
            Set-TestClockOff (-24 * 400)
            { Send-TestPoll $agent 'ready' } | Should -Throw 'tls_certificate_validity'
            $agent.Context.ClockOff | Should -BeLessThan (-24 * 3600)
            Get-WorkerRequestFailure $agent.Context 'tls_certificate_validity' | Should -BeExactly 'clock'
            # A server certificate that has ended is more likely just that.
            Set-TestClockOff (24 * 400)
            { Send-TestPoll $agent 'ready' } | Should -Throw 'tls_certificate_validity'
            Get-WorkerRequestFailure $agent.Context 'tls_certificate_validity' | Should -BeExactly 'certificate'
        } finally { Set-TestClockOff 0 }
    }
    It 'keeps the identity it has when a new one is not valid at its time' {
        $agent = New-TestAgent 'renew.lab.test' $installationRoot
        Step-TestTime (24 * 15)
        $file = Get-TestIdentityFile $agent
        try {
            Set-TestClockOff 1000
            $answer = Invoke-WorkerRequest $agent.Context 'renew' @{}
            $answer.Status | Should -Be 200
            { Get-WorkerClientState $agent.Context $agent.State $answer.Value $false $storeName } | Should -Throw 'identity_clock'
        } finally { Set-TestClockOff 0 }
        Get-TestIdentityFile $agent | Should -BeExactly $file
        (Send-TestPoll $agent 'ready').Status | Should -Be 204
    }
}
Describe 'The Windows service process' {
    It 'changes the root, comes back after the end of its identity and reports a wrong clock' {
        $agent = New-TestAgent 'service.lab.test' $installationRoot
        $state = $agent.Context.Directory
        $code = [IO.Directory]::CreateDirectory((Join-Path $state 'agent-code')).FullName
        foreach ($name in @('Binary-Worker.ps1','Bootstrap-Worker.ps1','Windows.ps1','RolesDirectory.ps1','RolesRemote.ps1','Services.ps1','ServiceTargets.ps1','Clock.ps1','Adcs.ps1','Dns.ps1','Wire.ps1',
            'State.ps1','Agent.ps1','HttpSys.cs','WindowsTargets.cs','Secrets.cs','TlsValidation.cs')) {
            [IO.File]::Copy((Join-Path $base $name), (Join-Path $code $name))
        }
        # Stand-ins for SYSTEM, ACLs, the machine's stores and the time.
        [IO.File]::AppendAllText((Join-Path $code 'Agent.ps1'), (@'

function Assert-WorkerSystem {}
function Assert-WorkerAcl {}
$script:realKeyOwner = ${function:Test-WorkerKeyOwner}
function Test-WorkerKeyOwner($Certificate, [string] $Name, [bool] $Machine) { & $script:realKeyOwner $Certificate $Name $false }
$script:realOpenKey = ${function:Open-WorkerKey}
function Open-WorkerKey([string] $Name, [bool] $Machine) { & $script:realOpenKey $Name $false }
$script:realOpenStore = ${function:Open-WorkerStore}
function Open-WorkerStore([string] $Name, [bool] $Write, [bool] $Machine) { & $script:realOpenStore '__STORE__' $Write $false }
$script:realClock = ${function:New-WorkerClock}
function New-WorkerClock {
    $clock = & $script:realClock
    $clock.Utc = { [DateTime]::UtcNow.AddHours([double]::Parse([IO.File]::ReadAllText('__HOURS__'), [Globalization.CultureInfo]::InvariantCulture)) }
    return $clock
}
'@).Replace('__STORE__', $storeName).Replace('__HOURS__', $time.File))
        $powershell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell/v1.0/powershell.exe'
        $info = [Diagnostics.ProcessStartInfo]::new($powershell, ('-NoLogo -NoProfile -NonInteractive -File "' + (Join-Path $code 'Binary-Worker.ps1') + '"'))
        $info.WorkingDirectory = $state
        $info.UseShellExecute = $false
        $info.RedirectStandardInput = $true
        $info.RedirectStandardOutput = $true
        $info.RedirectStandardError = $true
        $script:bridge = $null
        function Start-Bridge {
            $script:bridge = [Diagnostics.Process]::Start($info)
            $script:bridgeErrors = $script:bridge.StandardError.ReadToEndAsync()
            return Send-Bridge @{ action = 'init' }
        }
        function Stop-Bridge {
            try { $script:bridge.StandardInput.Close() } catch { }
            if (!$script:bridge.WaitForExit(30000)) { $script:bridge.Kill(); $script:bridge.WaitForExit() }
            $script:bridge.Dispose()
        }
        function Send-Bridge([hashtable] $Request) {
            $script:bridge.StandardInput.WriteLine((ConvertTo-Json -InputObject $Request -Compress))
            $script:bridge.StandardInput.Flush()
            $read = $script:bridge.StandardOutput.ReadLineAsync()
            if (!$read.Wait(90000)) { throw 'bridge timed out' }
            if ([string]::IsNullOrEmpty($read.Result)) { $null = $script:bridgeErrors.Wait(5000); throw ('bridge exited on ' + $Request.action + ': ' + $script:bridgeErrors.Result) }
            $reply = @{}
            foreach ($property in (ConvertFrom-Json -InputObject $read.Result).PSObject.Properties) { $reply[$property.Name] = $property.Value }
            return $reply
        }
        $poll = @{ action = 'poll'; version = '1.1.43'; budget_ms = 10000; agent_updates = $true; agent_root = 'ready' }
        try {
            (Start-Bridge).hostname | Should -BeExactly 'service.lab.test'
            $answer = Send-Bridge $poll
            $answer.status | Should -Be 204
            $answer.agent_root | Should -BeExactly $setup.tenantroot
            # A refused offer leaves the process and its identity as they are.
            $answer = Send-Bridge @{ action = 'root'; budget_ms = 10000; agent_root = $setup.root }
            $answer.root_failure | Should -BeExactly 'certificate'
            $answer.status | Should -Be 0
            (Send-Bridge $poll).status | Should -Be 204
            $answer = Send-Bridge @{ action = 'root'; budget_ms = 10000; agent_root = $setup.tenantroot }
            $answer.status | Should -Be 200
            $answer.expiry | Should -Not -BeNullOrEmpty
            $answer = Send-Bridge $poll
            $answer.status | Should -Be 204
            $answer['agent_root'] | Should -BeNullOrEmpty
            Stop-Bridge
            # The next start is with the new root, long after the end of the identity.
            Step-TestTime (24 * 40)
            $null = Start-Bridge
            (Send-Bridge $poll).status | Should -Be 401
            (Send-Bridge @{ action = 'renew'; budget_ms = 10000 }).status | Should -Be 200
            $answer = Send-Bridge $poll
            $answer.status | Should -Be 204
            $answer.clock_offset | Should -Be 0
            (Read-TestHost $agent).root | Should -BeExactly 'own'
            Set-TestClockOff 2
            (Send-Bridge $poll).clock_offset | Should -BeGreaterThan 7100
            Set-TestClockOff (-24 * 400)
            $answer = Send-Bridge $poll
            $answer.failure | Should -BeExactly 'clock'
            $answer.clock_offset | Should -BeLessThan 0
            Set-TestClockOff 0
            (Send-Bridge $poll).status | Should -Be 204
        } finally { Set-TestClockOff 0; Stop-Bridge }
    }
}
