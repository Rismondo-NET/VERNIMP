BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Clock.ps1"
    . "$base/Wire.ps1"
    . "$base/State.ps1"
    . "$base/Windows.ps1"
    . "$base/Agent.ps1"
    . "$PSScriptRoot/fixtures/Bridge.ps1"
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
    $server.StartInfo.Arguments = '"' + $TestDrive + '"'
    $server.StartInfo.UseShellExecute = $false
    $server.StartInfo.RedirectStandardInput = $true
    $server.StartInfo.RedirectStandardOutput = $true
    $server.StartInfo.RedirectStandardError = $true
    $null = $server.Start()
    # Read all the time, or the fixture stops at its next message once the pipe is full.
    $serverErrors = $server.StandardError.ReadToEndAsync()
    # A loaded machine can take much longer to start the process than to answer.
    function Read-FixtureLine([string] $Command = 'start') {
        $read = $server.StandardOutput.ReadLineAsync()
        if (!$read.Wait(120000)) { throw ('loopback fixture timed out on ' + $Command) }
        if ([string]::IsNullOrEmpty($read.Result)) { $null = $serverErrors.Wait(5000); throw ('loopback fixture exited on ' + $Command + ': ' + $(if ($serverErrors.IsCompleted) { $serverErrors.Result })) }
        return $read.Result
    }
    function Set-Fixture([string]$Command) {
        $server.StandardInput.WriteLine($Command)
        $server.StandardInput.Flush()
        $answer = Read-FixtureLine $Command
        if ($answer -cne 'ok') { throw "Loopback fixture rejected a test step: $answer" }
    }
    $setup = (Read-FixtureLine) | ConvertFrom-Json
    $raw = [Convert]::FromBase64String($setup.root)
    $rootFile = Join-Path $TestDrive 'root.cer'
    [IO.File]::WriteAllBytes($rootFile, $raw)
    $root = Read-WorkerRoot $rootFile (Get-WorkerSha256 $raw)
    $ctx = New-WorkerContext $TestDrive (ConvertTo-WorkerOrigin $setup.url) $root (New-WorkerClock)
    $realUtc = $ctx.Clock.Utc
    $fixtureClock = @{ Days = -11 }
    $ctx.Clock.Utc = { (& $realUtc).AddDays($fixtureClock.Days) }.GetNewClosure()
    $keyName = 'VernimpWorker-' + [Guid]::NewGuid().ToString('N')
    $storeName = 'VernimpTest-' + [Guid]::NewGuid().ToString('N')
    $empty = [Security.Cryptography.X509Certificates.X509Store]::new($storeName, 'CurrentUser')
    try { $empty.Open('ReadWrite') } finally { $empty.Dispose() }
}
AfterAll {
    if ($server) {
        if (!$server.HasExited) {
            try { $server.StandardInput.WriteLine('quit'); $server.StandardInput.Flush() } catch { }
            if (!$server.WaitForExit(3000)) { $server.Kill(); $server.WaitForExit() }
        }
        $server.Dispose()
    }
    if ($ctx -and $ctx.Client) { $ctx.Client.Dispose() }
    if ($root) { $root.Dispose() }
    if ($storeName -and (Test-Path -LiteralPath "Cert:\CurrentUser\$storeName")) {
        Remove-WorkerIdentity $keyName $false $storeName
        Remove-Item -LiteralPath "HKCU:\Software\Microsoft\SystemCertificates\$storeName" -Recurse
    }
}
Describe 'Loopback worker channel with actual Go server code' {
    BeforeAll {
        $codePattern = '\A[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{10}\z'
        # A fixture command answered with one line in place of 'ok'.
        function Read-Fixture([string] $Command) {
            $server.StandardInput.WriteLine($Command)
            $server.StandardInput.Flush()
            return (Read-FixtureLine $Command)
        }
        # The console's view of a preflight job once the engine has finished it, or the last one read.
        function Read-SettledPreflight([string] $Job) {
            for ($i = 0; $i -lt 20; $i++) {
                $view = (Read-Fixture ('preflight-view ' + $Job)) | ConvertFrom-Json
                if ($view.jobState -cin @('succeeded','failed','cancelled','needs_attention')) { break }
                Set-Fixture 'tick'
            }
            return $view
        }
        # A fixture command answered with one JSON array, as its items in both editions.
        function Read-FixtureList([string] $Command) { (ConvertFrom-Json (Read-Fixture $Command)) | ForEach-Object { $_ } }
        # Synthetic leaves, generated in memory: never imported, never in a store.
        function New-TestLeaf([string] $Subject, [string[]] $Dns, [string] $Mail) {
            $rsa = [Security.Cryptography.RSA]::Create(2048)
            try {
                $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new($Subject, $rsa,
                    [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
                $san = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
                foreach ($name in $Dns) { $san.AddDnsName($name) }
                if ($Mail) { $san.AddEmailAddress($Mail) }
                $request.CertificateExtensions.Add($san.Build($false))
                $now = [DateTimeOffset]::UtcNow
                return $request.CreateSelfSigned($now.AddDays(-1), $now.AddDays(30))
            } finally { $rsa.Dispose() }
        }
        $script:leaves = @(
            (New-TestLeaf 'CN=web.example.test, O=Example Org, E=owner@example.test' @('web.example.test', 'WWW.example.test') 'owner@example.test'),
            (New-TestLeaf 'CN=someone@example.test' @() 'someone@example.test')
        )
        $script:leafPrints = @($script:leaves | ForEach-Object { Get-WorkerSha256 $_.RawData })
        $script:realRequest = ${function:Invoke-WorkerRequest}
        # Runs the agent's own cycle on a separate state directory with the confirmed
        # client, recording every answer the real Wire code produced, until the
        # explicit inspection's inventory lease was executed and reported.
        function Invoke-TestInspectionCycle($Journal, $Directory) {
            $script:answers = [Collections.Generic.List[object]]::new()
            $cycle = New-WorkerContext $Directory $ctx.Origin $root $ctx.Clock
            $cycle.Client = $ctx.Client
            $cycle.NextRenew = [double]::MaxValue
            Mock Get-WorkerCertificates { , @(foreach ($c in $script:leaves) { [Security.Cryptography.X509Certificates.X509Certificate2]::new($c) }) }
            Mock Read-WorkerProviderUses { }
            Mock Invoke-WorkerRequest {
                $answer = & $script:realRequest @PesterBoundParameters
                $script:answers.Add(@{ Route = $Route; Answer = $answer; Details = $null })
                return $answer
            }
            $states = @()
            for ($i = 0; $i -lt 10; $i++) {
                $null = Invoke-WorkerCycle $cycle $null $Journal
                $states += $cycle.CertificateDetails
                $last = @($script:answers | Where-Object { $_.Route -ceq 'poll' })[-1]
                if ($last.Answer.Status -eq 200) { break }
                Set-Fixture 'tick'
            }
            # The next idle poll decides again, for itself.
            $null = Invoke-WorkerCycle $cycle $null $Journal
            $states += $cycle.CertificateDetails
            return @{ States = $states; Answers = $script:answers.ToArray() }
        }
        # A synthetic leaf for the LDAPS place, which names the enrolled host as its controller:
        # generated in memory with an ephemeral key, never imported, never in a store. The name
        # is not resolved anywhere.
        $script:dcName = $setup.hostname
        $script:dcLeaf = & {
            $rsa = [Security.Cryptography.RSA]::Create(2048)
            try {
                $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=' + $script:dcName, $rsa,
                    [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
                $san = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
                $san.AddDnsName($script:dcName)
                $request.CertificateExtensions.Add($san.Build($false))
                $oids = [Security.Cryptography.OidCollection]::new()
                [void]$oids.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.1'))
                $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids, $false))
                $now = [DateTimeOffset]::new((& $ctx.Clock.Utc))
                $request.CreateSelfSigned($now.AddDays(-1), $now.AddDays(30))
            } finally { $rsa.Dispose() }
        }
        $script:dcLeaf.FriendlyName = 'Directory certificate'
        $script:dcPrint = Get-WorkerSha256 $script:dcLeaf.RawData
        # Runs the agent's own cycle for a queued preflight. Every reader of the controller is a
        # test double: the probe, the NTDS store (refuses to open for writing), the service and
        # the name. Any lease other than a preflight stops the cycle before it is executed.
        function Invoke-TestPreflightCycle($Journal, $Directory) {
            $script:answers = [Collections.Generic.List[object]]::new()
            $cycle = New-WorkerContext $Directory $ctx.Origin $root $ctx.Clock
            $cycle.Client = $ctx.Client
            $cycle.NextRenew = [double]::MaxValue
            Mock Get-WorkerCertificates { , [Collections.Generic.List[object]]@([Security.Cryptography.X509Certificates.X509Certificate2]::new($script:dcLeaf)) }
            Mock Get-Service { throw 'test: no service is read' }
            Mock Get-Service { [pscustomobject]@{ Status = 'Running' } } -ParameterFilter { $Name -ceq 'NTDS' }
            Mock Get-WorkerLocalFqdn { $script:dcName }
            Mock Read-WorkerLdapsProbe { [ordered]@{ outcome = 'certificate'; fingerprint = $script:dcPrint } }
            Mock Open-WorkerNtdsStore {
                if ($Write) { throw 'test: the NTDS store is never opened for writing' }
                $store = [pscustomobject]@{ Certificates = @() }
                $store | Add-Member ScriptMethod Dispose {}
                return $store
            }
            Mock Update-WorkerLdapsSelection { throw 'test: the selection is never refreshed' }
            Mock Invoke-WorkerRequest {
                $answer = & $script:realRequest @PesterBoundParameters
                $script:answers.Add(@{ Route = $Route; Answer = $answer; Body = $ReportBody })
                if ($Route -ceq 'poll' -and $answer.Status -eq 200 -and $answer.Value.operation.kind -cne 'preflight_binding') { throw ('test: unexpected lease ' + $answer.Value.operation.kind) }
                return $answer
            }
            $states = @()
            for ($i = 0; $i -lt 10; $i++) {
                $null = Invoke-WorkerCycle $cycle $null $Journal
                $states += $cycle.BindingInitialization
                $last = @($script:answers | Where-Object { $_.Route -ceq 'poll' })[-1]
                if ($last.Answer.Status -eq 200) { break }
                Set-Fixture 'tick'
            }
            # The next idle poll decides again, for itself.
            $null = Invoke-WorkerCycle $cycle $null $Journal
            $states += $cycle.BindingInitialization
            return @{ States = $states; Answers = $script:answers.ToArray() }
        }
        # Runs the agent's own cycle, able to write, until a lease of the one expected kind was
        # executed and reported. The NTDS store is $script:ntdsDouble: an in-memory list that hands
        # out copies, as the real store does. Any other lease stops the cycle before it is executed.
        function Invoke-TestInitializeCycle($Journal, $Directory, [string] $Kind) {
            $script:answers = [Collections.Generic.List[object]]::new()
            $script:expectedKind = $Kind
            $cycle = New-WorkerContext $Directory $ctx.Origin $root $ctx.Clock
            $cycle.Client = $ctx.Client
            $cycle.NextRenew = [double]::MaxValue
            $cycle.ReadOnly = $false
            Mock Get-WorkerLoggingRefusal { '' }
            Mock Get-WorkerCertificates { , [Collections.Generic.List[object]]@([Security.Cryptography.X509Certificates.X509Certificate2]::new($script:dcLeaf)) }
            Mock Install-WorkerPfx { throw 'test: nothing is imported' }
            Mock Get-Service { throw 'test: no service is read' }
            Mock Get-Service { [pscustomobject]@{ Status = 'Running' } } -ParameterFilter { $Name -ceq 'NTDS' }
            Mock Get-WorkerLocalFqdn { $script:dcName }
            Mock Read-WorkerLdapsProbe { [ordered]@{ outcome = 'certificate'; fingerprint = $script:dcPrint } }
            Mock Open-WorkerNtdsStore {
                $held = $script:ntdsDouble
                $held.Opened++
                $store = [pscustomobject]@{ Held = $held; Certificates = @(foreach ($c in $held.Held) { [Security.Cryptography.X509Certificates.X509Certificate2]::new($c) }) }
                $store | Add-Member ScriptMethod Add { param($Certificate) $this.Held.Writes++; $this.Held.Held.Add([Security.Cryptography.X509Certificates.X509Certificate2]::new($Certificate)) }
                $store | Add-Member ScriptMethod Remove { param($Certificate) throw 'test: nothing is removed' }
                $store | Add-Member ScriptMethod Dispose {}
                return $store
            }
            Mock Update-WorkerLdapsSelection { throw 'test: the selection is never refreshed' }
            Mock Invoke-WorkerRequest {
                $answer = & $script:realRequest @PesterBoundParameters
                $script:answers.Add(@{ Route = $Route; Answer = $answer; Body = $ReportBody })
                if ($Route -ceq 'poll' -and $answer.Status -eq 200 -and $answer.Value.operation.kind -cne $script:expectedKind) {
                    throw ('test: expected ' + $script:expectedKind + ', got ' + $answer.Value.operation.kind)
                }
                return $answer
            }
            for ($i = 0; $i -lt 10; $i++) {
                $null = Invoke-WorkerCycle $cycle $null $Journal
                $last = @($script:answers | Where-Object { $_.Route -ceq 'poll' })[-1]
                if ($last.Answer.Status -eq 200) { break }
                Set-Fixture 'tick'
            }
            return @{ Answers = $script:answers.ToArray() }
        }
    }
    AfterAll {
        foreach ($leaf in $script:leaves) { if ($leaf) { $leaf.Dispose() } }
        if ($script:dcLeaf) { $script:dcLeaf.Dispose() }
    }
    It 'enrols, confirms, claims, polls and renews a non-exportable current-user identity' {
        $key = New-WorkerKey $keyName $false
        try {
            $key.ExportPolicy | Should -Be 'None'
            { $key.Export([Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob) } | Should -Throw
            $csr = New-WorkerCsr $key
            $state = [ordered]@{ origin = $setup.url; hostname = $setup.hostname; root = Get-WorkerSha256 $root.RawData; key = $keyName
                public_key = $csr.Fingerprint; receipt = New-WorkerSecret; id = ''; client = '' }
            Save-WorkerIdentityState $ctx $state
            $reply = Invoke-WorkerRequest $ctx 'enrol' @{ hostname=$setup.hostname; code=[Vernimp.Windows.Secret]::Parse($setup.code); receipt=$state.receipt; csr=[Convert]::ToBase64String($csr.Der) }
            $setup.code = $null
            $reply.Status | Should -Be 202
            Save-WorkerPending $ctx $state $reply.Value
            $pending = Invoke-WorkerRequest $ctx 'claim' @{ receipt=$state.receipt }
            $pending.Status | Should -Be 202
            Set-Fixture ('confirm ' + $state.id + ' ' + $csr.Fingerprint)
            $claim = Invoke-WorkerRequest $ctx 'claim' @{ receipt=$state.receipt }
            $claim.Status | Should -Be 200
            Get-WorkerClientState $ctx $state $claim.Value $false $storeName
            $state.receipt.IsEmpty | Should -BeTrue
            $old = $state.client
            (Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}).Status | Should -Be 204
            $early = Invoke-WorkerRequest $ctx 'renew' @{}
            $early.Status | Should -Be 200
            $early.Value.certificate | Should -BeExactly $claim.Value.certificate
            Set-Fixture 'advance'
            $fixtureClock.Days = 0
            $renew = Invoke-WorkerRequest $ctx 'renew' @{}
            $renew.Status | Should -Be 200
            Get-WorkerClientState $ctx $state $renew.Value $false $storeName
            $state.client | Should -Not -BeExactly $old
            (Test-WorkerKeyOwner $ctx.Client $keyName $false) | Should -BeTrue
            (Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}).Status | Should -Be 204
        } finally { $key.Dispose() }
    }
    It 'takes the real request code from a successful poll only, and none from a malformed or absent header' {
        $idle = Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}
        $idle.Status | Should -Be 204
        $idle.RequestCode | Should -MatchExactly $codePattern
        $idle['RequestStatus'] | Should -BeNullOrEmpty
        (Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'} -BinaryAgent).RequestStatus | Should -BeExactly 'none'
        # The same device keeps its code while it is valid.
        (Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}).RequestCode | Should -BeExactly $idle.RequestCode
        try {
            Set-Fixture 'code_all'
            (Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}).RequestCode | Should -BeExactly 'ABCDEFGHJK'
            $binary = Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'} -BinaryAgent
            $binary.RequestCode | Should -BeExactly 'ABCDEFGHJK'
            $binary.RequestDestinations | Should -BeExactly 'auto,iis,rdgw'
            $binary.RequestStatus | Should -BeExactly 'pending'
            # A simulated poll header cannot override the actual server policy.
            $offered = $ctx.Clone()
            $offered.RequestDestinations = $binary.RequestDestinations
            (Invoke-WorkerRequest $offered 'certificate-requests' 'iis').Status | Should -Be 409
            { Invoke-WorkerRequest $offered 'certificate-requests' 'sstp' } | Should -Throw -ExpectedMessage 'protocol_field'
            $renew = Invoke-WorkerRequest $ctx 'renew' @{}
            $renew.Status | Should -Be 200
            $renew.RequestCode | Should -BeExactly ''
            $renew['RequestStatus'] | Should -BeNullOrEmpty
            $claim = Invoke-WorkerRequest $ctx 'claim' @{receipt=(New-WorkerSecret)}
            $claim.Status | Should -Be 401
            $claim.RequestCode | Should -BeExactly ''
            foreach ($mode in @('code_bad','code_twice','code_none')) {
                Set-Fixture $mode
                $poll = Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}
                $poll.Status | Should -Be 204 -Because $mode
                $poll.RequestCode | Should -BeExactly '' -Because $mode
            }
            Set-Fixture 'unavailable'
            $refused = Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}
            $refused.Status | Should -Be 503
            $refused.RetryAfter | Should -Be 1
            $refused.RequestCode | Should -BeExactly ''
        } finally { Set-Fixture 'normal' }
        foreach ($name in @('worker.log')) {
            $log = Join-Path $ctx.Directory $name
            if ([IO.File]::Exists($log)) { [IO.File]::ReadAllText($log) | Should -Not -Match $idle.RequestCode }
        }
    }
    It 'requests a certificate over the enrolled channel with no destination or code' {
        { Invoke-WorkerRequest $ctx 'certificate-requests' 'iis' } | Should -Throw -ExpectedMessage 'protocol_field'
        { Invoke-WorkerRequest $ctx 'certificate-requests' 'iis,rdgw' } | Should -Throw -ExpectedMessage 'protocol_field'
        { Invoke-WorkerRequest $ctx 'certificate-requests' @{destination='iis'} } | Should -Throw -ExpectedMessage 'protocol_field'
        { Invoke-WorkerRequest $ctx 'certificate-requests' -ReportBody '{}' } | Should -Throw -ExpectedMessage 'protocol_field'
        $pending = New-WorkerContext $TestDrive $ctx.Origin $root $ctx.Clock
        { Invoke-WorkerRequest $pending 'certificate-requests' } | Should -Throw -ExpectedMessage 'identity_required'
        try {
            Set-Fixture 'code_all'
            foreach ($attempt in 1..2) {
                $reply = Invoke-WorkerRequest $ctx 'certificate-requests'
                $reply.Status | Should -Be 202
                $reply.Value | Should -BeNullOrEmpty
                $reply.RequestCode | Should -BeExactly ''
                $reply['RequestStatus'] | Should -BeNullOrEmpty
            }
            Set-Fixture 'normal'
            (Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'} -BinaryAgent).RequestStatus | Should -BeExactly 'pending'
            Set-Fixture 'unavailable'
            (Invoke-WorkerRequest $ctx 'certificate-requests').Status | Should -Be 503
        } finally { Set-Fixture 'normal' }
    }
    It 'reads the certificate-details feature from each poll for itself' {
        try {
            Set-Fixture 'details_feature'
            $offered = Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}
            $offered.CertificateDetails | Should -BeTrue
            $offered.SharedBinding | Should -BeTrue
            (Invoke-WorkerRequest $ctx 'claim' @{receipt=(New-WorkerSecret)}).CertificateDetails | Should -BeFalse
            Set-Fixture 'current'
            $current = Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}
            $current.Status | Should -Be 204
            $current.SharedBinding | Should -BeTrue
            $current.CertificateDetails | Should -BeFalse
        } finally { Set-Fixture 'normal' }
        (Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}).CertificateDetails | Should -BeFalse
    }
    It 'is offered certificate details by the real server only with an explicit inspection, and reports bounded names' {
        $dir = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'inspection-current')).FullName
        $journal = Open-WorkerJournal $dir
        try {
            Set-Fixture 'current'
            $job = Read-Fixture 'inspect'
            $job | Should -Match '\A[a-z]+_[a-z0-9]+\z'
            $run = Invoke-TestInspectionCycle $journal $dir
        } finally { Set-Fixture 'normal' }
        $polls = @($run.Answers | Where-Object { $_.Route -ceq 'poll' })
        $leased = @($polls | Where-Object { $_.Answer.Status -eq 200 })
        $leased.Count | Should -Be 1
        $leased[0].Answer.Value.operation.kind | Should -BeExactly 'inventory'
        $leased[0].Answer.RequestCode | Should -MatchExactly $codePattern
        $report = @($run.Answers | Where-Object { $_.Route -ceq 'report' })
        $report.Count | Should -Be 1
        $report[0].Answer.Status | Should -Be 204
        $idle = @($polls | Where-Object { $_.Answer.Status -eq 204 })
        $idle.Count | Should -BeGreaterThan 0
        foreach ($p in $idle) {
            $p.Answer.CertificateDetails | Should -BeFalse
            $p.Answer.CertificateLabels | Should -BeFalse
            $p.Answer.RequestCode | Should -MatchExactly $codePattern
        }
        # The real server names the feature on the inspection lease, and the agent drops it on the next poll.
        $leased[0].Answer.CertificateDetails | Should -BeTrue -Because 'the server advertises certificate-details with an explicit inspection inventory lease'
        $run.States[$run.States.Count - 2] | Should -BeTrue
        $run.States[-1] | Should -BeFalse
        $observed = (Read-Fixture 'observed') | ConvertFrom-Json
        $observed.job | Should -BeExactly $job
        $stored = @($observed.certificates)
        @($stored | ForEach-Object fingerprint | Sort-Object) | Should -Be @($script:leafPrints | Sort-Object)
        $web = @($stored | Where-Object fingerprint -CEQ $script:leafPrints[0])[0]
        $web.details.name | Should -BeExactly 'web.example.test'
        $web.details.common_name | Should -BeExactly 'web.example.test'
        @($web.details.dns_names) | Should -Be @('web.example.test', 'www.example.test')
        $person = @($stored | Where-Object fingerprint -CEQ $script:leafPrints[1])[0]
        @($person.details.PSObject.Properties).Count | Should -Be 0
        (ConvertTo-Json -InputObject $stored -Compress -Depth 6) | Should -Not -Match '@|O=|CN=|Example Org'
    }
    It 'sends no certificate details to a server that does not name the feature' {
        $dir = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'inspection-older')).FullName
        $journal = Open-WorkerJournal $dir
        # Mode normal removes the feature header: an older v1 server with the real handler.
        $job = Read-Fixture 'inspect'
        $run = Invoke-TestInspectionCycle $journal $dir
        $leased = @($run.Answers | Where-Object { $_.Route -ceq 'poll' -and $_.Answer.Status -eq 200 })
        $leased.Count | Should -Be 1
        $leased[0].Answer.CertificateDetails | Should -BeFalse
        @($run.States) -contains $true | Should -BeFalse
        @($run.Answers | Where-Object { $_.Route -ceq 'report' })[0].Answer.Status | Should -Be 204
        $observed = (Read-Fixture 'observed') | ConvertFrom-Json
        $observed.job | Should -BeExactly $job
        @($observed.certificates).Count | Should -Be 2
        foreach ($c in $observed.certificates) { $c.PSObject.Properties['details'] | Should -BeNullOrEmpty }
    }
    It 'reports its permission and the directory it reads to the real server' {
        # Active Directory is a double; the operation, the report and both checks are real.
        $dir = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'adcs-directory')).FullName
        $journal = Open-WorkerJournal $dir
        $words = { param([string] $Value) , ([object[]]@(, [Text.Encoding]::UTF8.GetBytes($Value))) }
        Mock Open-WorkerDirectory { @{ Connection = [IO.MemoryStream]::new(); Domain = 'example.test' } }
        Mock Get-WorkerDirectorySids { , @() }
        Mock Search-WorkerDirectory {
            $entry = switch -Wildcard ($Base) {
                '' { @{ configurationNamingContext = & $words 'CN=Configuration,DC=example,DC=test' } }
                'CN=Enrollment Services,*' { @{ cn = & $words 'Lab CA'; dNSHostName = & $words 'ca.example.test'; certificateTemplates = & $words 'Web' } }
                'CN=Certificate Templates,*' { @{ cn = & $words 'Web'; displayName = & $words 'Web servers'; 'msPKI-Certificate-Name-Flag' = & $words '1'; pKIExtendedKeyUsage = & $words '1.3.6.1.5.5.7.3.1' } }
            }
            @{ More = $false; Entries = [object[]]@($entry | Where-Object { $_ }) }
        }
        $cycle = New-WorkerContext $dir $ctx.Origin $root $ctx.Clock
        $cycle.Client = $ctx.Client
        # The first poll tells the server that this agent can read the directory.
        (Invoke-WorkerRequest $cycle 'poll' @{ agent_version = $script:WorkerV1.Agent }).Status | Should -Be 204
        $before = (Read-Fixture 'adcs-view') | ConvertFrom-Json
        $before.supported | Should -BeTrue
        $before.permission | Should -BeExactly 'off'
        $job = Read-Fixture 'adcs-read'
        $run = Invoke-TestInspectionCycle $journal $dir
        @($run.Answers | Where-Object { $_.Route -ceq 'poll' -and $_.Answer.Status -eq 200 })[0].Answer.Value.operation.kind | Should -BeExactly 'adcs_directory'
        @($run.Answers | Where-Object { $_.Route -ceq 'report' })[0].Answer.Status | Should -Be 204
        Save-WorkerEnrollmentConsent $dir
        (Invoke-WorkerRequest $cycle 'poll' @{ agent_version = $script:WorkerV1.Agent }).Status | Should -Be 204
        $view = (Read-Fixture 'adcs-view') | ConvertFrom-Json
        $view.permission | Should -BeExactly 'on'
        $view.jobId | Should -BeExactly $job
        @($view.directory.authorities).Count | Should -Be 1
        $view.directory.authorities[0].config | Should -BeExactly 'ca.example.test\Lab CA'
        $view.directory.authorities[0].templates[0].displayName | Should -BeExactly 'Web servers'
    }
    It 'passes the code and the per-lease feature through Binary-Worker.ps1 over the real channel' {
        $bridgeState = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'bridge')).FullName
        $bridgeCode = [IO.Directory]::CreateDirectory((Join-Path $bridgeState 'agent-code')).FullName
        foreach ($name in @('Binary-Worker.ps1','Bootstrap-Worker.ps1','Windows.ps1','RolesDirectory.ps1','RolesRemote.ps1','Services.ps1','ServiceTargets.ps1','Clock.ps1','Adcs.ps1','Dns.ps1','Wire.ps1',
            'State.ps1','Agent.ps1','HttpSys.cs','WindowsTargets.cs','Secrets.cs','TlsValidation.cs')) {
            [IO.File]::Copy((Join-Path $base $name), (Join-Path $bridgeCode $name))
        }
        # The identity confirmed above, in this test's current-user store; root as pinned.
        [IO.File]::Copy((Join-Path $ctx.Directory 'identity.json'), (Join-Path $bridgeState 'identity.json'))
        [IO.File]::WriteAllBytes((Join-Path $bridgeState 'root.cer'), $raw)
        # Stand-ins for SYSTEM, ACLs and the machine store. No provider reads the machine;
        # the leaves are synthetic and generated in the child's memory.
        [IO.File]::AppendAllText((Join-Path $bridgeCode 'Agent.ps1'), (@'

function Assert-WorkerSystem {}
function Assert-WorkerAcl {}
function Read-WorkerProviderUses($Scan) {}
$script:testKeyOwner = ${function:Test-WorkerKeyOwner}
function Test-WorkerKeyOwner($Certificate, [string] $Name, [bool] $Machine) { & $script:testKeyOwner $Certificate $Name $false }
function New-TestLeaf([string] $Subject, [string[]] $Dns) {
    $rsa = [Security.Cryptography.RSA]::Create(2048)
    try {
        $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new($Subject, $rsa,
            [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $san = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
        foreach ($name in $Dns) { $san.AddDnsName($name) }
        $request.CertificateExtensions.Add($san.Build($false))
        $now = [DateTimeOffset]::UtcNow
        return $request.CreateSelfSigned($now.AddDays(-1), $now.AddDays(30))
    } finally { $rsa.Dispose() }
}
$script:testLeaf = New-TestLeaf 'CN=bridge.example.test, O=Example Org' @('bridge.example.test')
function Get-WorkerCertificates {
    $store = Open-WorkerStore '__STORE__' $false $false
    try {
        $all = [Security.Cryptography.X509Certificates.X509Certificate2Collection]::new($store.Certificates)
        [void]$all.Add([Security.Cryptography.X509Certificates.X509Certificate2]::new($script:testLeaf))
        return ,$all
    } finally { $store.Dispose() }
}
'@).Replace('__STORE__', $storeName))
        $bridge = Start-TestBridge $bridgeCode $bridgeState
        function Send-Bridge([hashtable] $Request) {
            $reply = Send-TestBridge $bridge $Request
            if ($reply.PSObject.Properties['failure']) { throw ('bridge ' + $Request.action + ': ' + $reply.failure) }
            return $reply
        }
        function Invoke-BridgeInspection {
            $job = Read-Fixture 'inspect'
            for ($i = 0; $i -lt 10; $i++) {
                $poll = Send-Bridge @{ action = 'poll'; version = '1.0.0'; budget_ms = 10000; agent_updates = $true }
                if ($poll.status -eq 200) { break }
                Set-Fixture 'tick'
            }
            $poll.status | Should -Be 200
            $poll.PSObject.Properties['request_code'] | Should -Not -BeNullOrEmpty
            $poll.request_code | Should -MatchExactly $codePattern
            $executed = Send-Bridge @{ action = 'execute'; budget_ms = 60000; mode = 'inspect' }
            $executed.has_report | Should -BeTrue
            $executed.failed | Should -BeFalse
            (Send-Bridge @{ action = 'report'; budget_ms = 10000 }).status | Should -Be 204
            $null = Send-Bridge @{ action = 'finish'; budget_ms = 1000 }
            $observed = (Read-Fixture 'observed') | ConvertFrom-Json
            $observed.job | Should -BeExactly $job
            $leaf = @($observed.certificates)
            $leaf.Count | Should -Be 1
            return $leaf[0]
        }
        $outcome = @{}
        try {
            $init = Send-Bridge @{ action = 'init' }
            $init.hostname | Should -BeExactly $setup.hostname
            $idle = Send-Bridge @{ action = 'poll'; version = '1.0.0'; budget_ms = 10000; agent_updates = $true }
            $idle.status | Should -Be 204
            $idle.request_code | Should -MatchExactly $codePattern
            foreach ($mode in @('code_bad','code_twice','code_none','unavailable')) {
                Set-Fixture $mode
                $poll = Send-Bridge @{ action = 'poll'; version = '1.0.0'; budget_ms = 10000; agent_updates = $true }
                $poll.PSObject.Properties['request_code'] | Should -BeNullOrEmpty -Because $mode
            }
            # One long-lived bridge: a lease that names the feature, then one that does not.
            Set-Fixture 'current'
            $outcome.current = Invoke-BridgeInspection
            Set-Fixture 'normal'
            $outcome.older = Invoke-BridgeInspection
        } finally {
            Set-Fixture 'normal'
            Stop-TestBridge $bridge
        }
        $outcome.older.PSObject.Properties['details'] | Should -BeNullOrEmpty
        $outcome.current.PSObject.Properties['details'] | Should -Not -BeNullOrEmpty -Because 'the server advertises certificate-details with an explicit inspection inventory lease'
        $outcome.current.details.name | Should -BeExactly 'bridge.example.test'
        @($outcome.current.details.dns_names) | Should -Be @('bridge.example.test')
        (ConvertTo-Json -InputObject $outcome.current -Compress -Depth 6) | Should -Not -Match 'O=|CN=|Example Org'
        foreach ($name in @('worker.log','agent-update.log')) {
            $log = Join-Path $bridgeState $name
            if ([IO.File]::Exists($log)) { [IO.File]::ReadAllText($log) | Should -Not -Match $idle.request_code }
        }
    }
    It 'is refused a preflight by the real service while the host last polled with a payload older than 1.1.31' {
        Set-Fixture 'ldaps-pair'
        $current = $script:WorkerV1.Agent
        try {
            Set-Fixture 'current'
            # The payload header is what an older agent sends with every poll.
            $script:WorkerV1.Agent = '1.1.30'
            $old = Invoke-WorkerRequest $ctx 'poll' @{ agent_version = '1.1.30' }
            $old.Status | Should -Be 204
            $old.BindingInitialization | Should -BeFalse
            $old.SharedBinding | Should -BeTrue -Because 'the older agent keeps every feature it already had'
            Read-Fixture 'preflight' | Should -BeExactly 'refused binding_initialize_agent_unsupported'
        } finally {
            $script:WorkerV1.Agent = $current
            Set-Fixture 'normal'
        }
    }
    It 'carries binding-initialization on the real preflight lease through HTTP and Wire.ps1, and drops it on the next poll' {
        $dir = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'preflight-current')).FullName
        $journal = Open-WorkerJournal $dir
        try {
            Set-Fixture 'current'
            # The host's last poll names this payload, so the service queues the preflight.
            (Invoke-WorkerRequest $ctx 'poll' @{ agent_version = $script:WorkerV1.Agent }).BindingInitialization | Should -BeFalse
            $job = Read-Fixture 'preflight'
            $job | Should -Match '\A[a-z]+_[a-z0-9]+\z'
            $run = Invoke-TestPreflightCycle $journal $dir
        } finally { Set-Fixture 'normal' }
        $polls = @($run.Answers | Where-Object { $_.Route -ceq 'poll' })
        $leased = @($polls | Where-Object { $_.Answer.Status -eq 200 })
        $leased.Count | Should -Be 1
        $leased[0].Answer.Value.operation.kind | Should -BeExactly 'preflight_binding'
        $leased[0].Answer.Value.operation.binding.params.dc_fqdn | Should -BeExactly $script:dcName
        $leased[0].Answer.BindingInitialization | Should -BeTrue -Because 'the real server names binding-initialization on the lease of a preflight'
        $leased[0].Answer.CertificateDetails | Should -BeFalse
        foreach ($p in @($polls | Where-Object { $_.Answer.Status -eq 204 })) { $p.Answer.BindingInitialization | Should -BeFalse }
        $polls[-1].Answer.Status | Should -Be 204 -Because 'the next poll is idle and does not hang on the finished lease'
        $run.States[$run.States.Count - 2] | Should -BeTrue
        $run.States[-1] | Should -BeFalse
        $report = @($run.Answers | Where-Object { $_.Route -ceq 'report' })
        $report.Count | Should -Be 1
        $report[0].Answer.Status | Should -Be 204
        # Read only: no write was attempted and nothing was journaled for a first setup.
        Should -Invoke Open-WorkerNtdsStore -Times 0 -Exactly -ParameterFilter { $Write }
        Should -Invoke Update-WorkerLdapsSelection -Times 0 -Exactly
        [IO.File]::Exists((Open-WorkerJournal $dir).InitPath) | Should -BeFalse
        # The console's view of the job holds what the agent observed, and nothing more.
        $view = Read-SettledPreflight $job
        $view.status | Should -BeExactly 'observed'
        $view.jobState | Should -BeExactly 'succeeded'
        $view.facts.probe.outcome | Should -BeExactly 'certificate'
        $view.facts.probe.fingerprint | Should -BeExactly $script:dcPrint
        $view.facts.ntds.state | Should -BeExactly 'read'
        $view.facts.ntds.count | Should -Be 0
        $view.facts.machine.count | Should -Be 1
        $view.facts.served.fingerprint | Should -BeExactly $script:dcPrint
        $view.facts.served_names.friendly_name | Should -BeExactly 'Directory certificate'
        $view.facts.served_names.windows_thumbprint | Should -BeExactly $script:dcLeaf.Thumbprint
        $view.facts.served_names.common_name | Should -BeExactly $script:dcName
        @($view.facts.served_names.dns_names) | Should -Contain $script:dcName
        $view.facts.consent | Should -BeFalse -Because 'no local consent was given in this test'
        $view.assessment.state | Should -BeExactly 'adopt_served'
        $view.PSObject.Properties['offer'] | Should -BeNullOrEmpty -Because 'the served leaf is no version VERNIMP knows'
    }
    It 'refuses a preflight lease whose poll named every feature but binding-initialization' {
        $dir = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'preflight-unnamed')).FullName
        $journal = Open-WorkerJournal $dir
        try {
            # The real handler's answer with every feature but binding-initialization.
            Set-Fixture 'without_initialization'
            $job = Read-Fixture 'preflight'
            $job | Should -Match '\A[a-z]+_[a-z0-9]+\z'
            $run = Invoke-TestPreflightCycle $journal $dir
        } finally { Set-Fixture 'normal' }
        $leased = @($run.Answers | Where-Object { $_.Route -ceq 'poll' -and $_.Answer.Status -eq 200 })
        $leased.Count | Should -Be 1
        $leased[0].Answer.Value.operation.kind | Should -BeExactly 'preflight_binding'
        $leased[0].Answer.BindingInitialization | Should -BeFalse
        $leased[0].Answer.FailureReason | Should -BeTrue
        @($run.States) -contains $true | Should -BeFalse
        $report = @($run.Answers | Where-Object { $_.Route -ceq 'report' })
        $report.Count | Should -Be 1
        $report[0].Answer.Status | Should -Be 204
        (ConvertFrom-Json $report[0].Body).result.reason | Should -BeExactly 'operation_refused' -Because $report[0].Body
        Should -Invoke Read-WorkerLdapsProbe -Times 0 -Exactly
        Should -Invoke Open-WorkerNtdsStore -Times 0 -Exactly
        # Read before the engine runs again: the job would retry the refused read.
        $view = (Read-Fixture ('preflight-view ' + $job)) | ConvertFrom-Json
        $view.status | Should -BeExactly 'failed'
        $view.failure.reason | Should -BeExactly 'operation_refused'
        Read-Fixture ('cancel ' + $job) | Should -BeIn @('succeeded','failed','cancelled')
        @(Read-FixtureList ('operations ' + $job) | Where-Object state -CEQ 'offered').Count | Should -Be 0
    }
    It 'passes the per-lease binding-initialization feature through Binary-Worker.ps1 over the real channel, and does not keep it' {
        $bridgeState = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'bridge-preflight')).FullName
        $bridgeCode = [IO.Directory]::CreateDirectory((Join-Path $bridgeState 'agent-code')).FullName
        foreach ($name in @('Binary-Worker.ps1','Bootstrap-Worker.ps1','Windows.ps1','RolesDirectory.ps1','RolesRemote.ps1','Services.ps1','ServiceTargets.ps1','Clock.ps1','Adcs.ps1','Dns.ps1','Wire.ps1',
            'State.ps1','Agent.ps1','HttpSys.cs','WindowsTargets.cs','Secrets.cs','TlsValidation.cs')) {
            [IO.File]::Copy((Join-Path $base $name), (Join-Path $bridgeCode $name))
        }
        [IO.File]::Copy((Join-Path $ctx.Directory 'identity.json'), (Join-Path $bridgeState 'identity.json'))
        [IO.File]::WriteAllBytes((Join-Path $bridgeState 'root.cer'), $raw)
        # Stand-ins for SYSTEM, ACLs and every reader of the controller. The probe sees a port that
        # closes without a certificate and the NTDS store is empty and refuses to open for writing.
        # The machine store is this test's current-user store, which holds only the confirmed
        # client identity: nothing on this machine is read or changed.
        [IO.File]::AppendAllText((Join-Path $bridgeCode 'Agent.ps1'), (@'

function Assert-WorkerSystem {}
function Assert-WorkerAcl {}
function Read-WorkerProviderUses($Scan) {}
$script:testKeyOwner = ${function:Test-WorkerKeyOwner}
function Test-WorkerKeyOwner($Certificate, [string] $Name, [bool] $Machine) { & $script:testKeyOwner $Certificate $Name $false }
function Assert-WorkerLocalDc([string] $Fqdn) { if ($Fqdn -cne '__HOST__') { throw 'binding_ldaps_dc_unavailable' } }
function Read-WorkerLdapsProbe([string] $Fqdn) { return [ordered]@{ outcome = 'closed_without_certificate' } }
function Open-WorkerNtdsStore([bool] $Write) {
    if ($Write) { throw 'test: the NTDS store is never opened for writing' }
    $store = [pscustomobject]@{ Certificates = @() }
    $store | Add-Member ScriptMethod Dispose {}
    return $store
}
function Update-WorkerLdapsSelection([string] $Fqdn) { throw 'test: the selection is never refreshed' }
function Get-WorkerCertificates {
    $store = Open-WorkerStore '__STORE__' $false $false
    try { return ,[Security.Cryptography.X509Certificates.X509Certificate2Collection]::new($store.Certificates) } finally { $store.Dispose() }
}
'@).Replace('__HOST__', $setup.hostname).Replace('__STORE__', $storeName))
        $bridge = Start-TestBridge $bridgeCode $bridgeState
        function Send-Bridge([hashtable] $Request) {
            $reply = Send-TestBridge $bridge $Request
            if ($reply.PSObject.Properties['failure']) { throw ('bridge ' + $Request.action + ': ' + $reply.failure) }
            return $reply
        }
        # One preflight from the real service, leased, executed and reported by the bridge.
        function Invoke-BridgePreflight([string] $Mode) {
            Set-Fixture $Mode
            $job = Read-Fixture 'preflight'
            $job | Should -Match '\A[a-z]+_[a-z0-9]+\z'
            for ($i = 0; $i -lt 10; $i++) {
                $poll = Send-Bridge @{ action = 'poll'; version = '1.0.0'; budget_ms = 10000; agent_updates = $true }
                if ($poll.status -eq 200) { break }
                Set-Fixture 'tick'
            }
            $poll.status | Should -Be 200
            $executed = Send-Bridge @{ action = 'execute'; budget_ms = 60000; mode = 'inspect' }
            $executed.has_report | Should -BeTrue
            (Send-Bridge @{ action = 'report'; budget_ms = 10000 }).status | Should -Be 204
            $null = Send-Bridge @{ action = 'finish'; budget_ms = 1000 }
            $idle = Send-Bridge @{ action = 'poll'; version = '1.0.0'; budget_ms = 10000; agent_updates = $true }
            $idle.status | Should -Be 204 -Because 'the next poll is idle and does not hang on the finished lease'
            if ($executed.failed) {
                # Read and settle before the engine runs again: it would retry the refused read.
                $view = (Read-Fixture ('preflight-view ' + $job)) | ConvertFrom-Json
                $settled = Read-Fixture ('cancel ' + $job)
            } else {
                $view = Read-SettledPreflight $job
                $settled = $view.jobState
            }
            return @{ Job = $job; Failed = $executed.failed; View = $view; Settled = $settled }
        }
        $outcome = @{}
        try {
            $init = Send-Bridge @{ action = 'init' }
            $init.hostname | Should -BeExactly $setup.hostname
            (Send-Bridge @{ action = 'poll'; version = '1.0.0'; budget_ms = 10000; agent_updates = $true }).status | Should -Be 204
            # One long-lived bridge: a lease without the feature, one with it, then one without again.
            $outcome.before = Invoke-BridgePreflight 'without_initialization'
            $outcome.named = Invoke-BridgePreflight 'current'
            $outcome.after = Invoke-BridgePreflight 'without_initialization'
        } finally {
            Set-Fixture 'normal'
            Stop-TestBridge $bridge
        }
        $outcome.named.Failed | Should -BeFalse
        $outcome.named.View.status | Should -BeExactly 'observed'
        $outcome.named.View.jobState | Should -BeExactly 'succeeded'
        $outcome.named.View.facts.probe.outcome | Should -BeExactly 'closed_without_certificate'
        $outcome.named.View.facts.ntds.count | Should -Be 0
        $outcome.named.View.facts.machine.count | Should -Be 0
        $outcome.named.View.assessment.state | Should -BeExactly 'no_certificate'
        foreach ($unnamed in @($outcome.before, $outcome.after)) {
            $unnamed.Failed | Should -BeTrue
            $unnamed.View.status | Should -BeExactly 'failed'
            $unnamed.View.failure.reason | Should -BeExactly 'operation_refused'
            $unnamed.Settled | Should -BeIn @('failed','cancelled')
            @(Read-FixtureList ('operations ' + $unnamed.Job) | Where-Object state -CEQ 'offered').Count | Should -Be 0
        }
        [IO.File]::Exists((Join-Path $bridgeState 'ldaps-initialize.jsonl')) | Should -BeFalse
    }
    It 'withdraws an offered preflight when the host polls with an older payload, and an older agent keeps polling' {
        $current = $script:WorkerV1.Agent
        try {
            Set-Fixture 'current'
            $null = Invoke-WorkerRequest $ctx 'poll' @{ agent_version = $current }
            $job = Read-Fixture 'preflight'
            $job | Should -Match '\A[a-z]+_[a-z0-9]+\z'
            # The agent was replaced by an older one after the offer.
            $script:WorkerV1.Agent = '1.1.30'
            for ($i = 0; $i -lt 3; $i++) {
                $old = Invoke-WorkerRequest $ctx 'poll' @{ agent_version = '1.1.30' }
                $old.Status | Should -Be 204 -Because 'an older agent is never leased a preflight'
                $old.BindingInitialization | Should -BeFalse
                $old.RequestCode | Should -MatchExactly $codePattern
                Set-Fixture 'tick'
            }
        } finally {
            $script:WorkerV1.Agent = $current
            Set-Fixture 'normal'
        }
        $ops = @(Read-FixtureList ('operations ' + $job))
        $ops.Count | Should -BeGreaterThan 0
        foreach ($op in $ops) {
            $op.kind | Should -BeExactly 'preflight_binding'
            $op.leased | Should -BeFalse
            $op.state | Should -Not -BeExactly 'offered' -Because 'the offer is withdrawn, not left for the next poll'
        }
        Read-Fixture ('cancel ' + $job) | Should -BeIn @('succeeded','failed','cancelled')
        @(Read-FixtureList ('operations ' + $job) | Where-Object state -CEQ 'offered').Count | Should -Be 0
    }
    It 'accepts the IP-only server profile and refuses a different address' {
        { Read-WorkerRoot $rootFile ('0' * 64) } | Should -Throw
        { ConvertTo-WorkerOrigin 'http://127.0.0.1' } | Should -Throw
        (Invoke-WorkerRequest $ctx 'claim' @{receipt=(New-WorkerSecret)}).Status | Should -Be 401
        $bad = New-WorkerContext $TestDrive (ConvertTo-WorkerOrigin $setup.wrongname) $root $ctx.Clock
        { Invoke-WorkerRequest $bad 'claim' @{receipt=(New-WorkerSecret)} } | Should -Throw -ExpectedMessage 'tls_certificate_name'
    }
    It 'refuses expired, wrong-usage and intermediate server certificates even under the supplied pin' {
        foreach ($case in @(@('expired','validity'), @('usage','usage'), @('intermediate','root'))) {
            $pin = [Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($setup.($case[0] + 'root')))
            try {
                $bad = New-WorkerContext $TestDrive (ConvertTo-WorkerOrigin $setup.($case[0])) $pin $ctx.Clock
                { Invoke-WorkerRequest $bad 'claim' @{receipt=(New-WorkerSecret)} } | Should -Throw -ExpectedMessage ('tls_certificate_' + $case[1])
            } finally { $pin.Dispose() }
        }
    }
    It 'refuses an unpinned root even when the TLS callback is given a locally accepted chain' {
        $other = [Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($setup.otherroot))
        $leaf = [Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($setup.otherleaf))
        $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
        try {
            $chain.ChainPolicy.ExtraStore.Add($other) | Out-Null
            $chain.ChainPolicy.RevocationMode = 'NoCheck'
            # Framework has no CustomRootTrust. Model the default TLS result
            # with a per-chain override; this does not modify Windows trust.
            $chain.ChainPolicy.VerificationFlags = 'AllowUnknownCertificateAuthority'
            $chain.ChainPolicy.VerificationTime = & $ctx.Clock.Utc
            $chain.Build($leaf) | Should -BeTrue
            $chain.ChainElements.Count | Should -Be 2
            $chain.ChainElements[1].Certificate.Thumbprint | Should -BeExactly $other.Thumbprint
            $good = [Vernimp.Windows.TlsValidation]::new($other, (& $ctx.Clock.Utc))
            $good.Callback.Invoke($null, $leaf, $chain, [Net.Security.SslPolicyErrors]::None) | Should -BeTrue
            $bad = [Vernimp.Windows.TlsValidation]::new($root, (& $ctx.Clock.Utc))
            $bad.Callback.Invoke($null, $leaf, $chain, [Net.Security.SslPolicyErrors]::None) | Should -BeFalse
            $bad.Refusal | Should -BeExactly 'tls_certificate_root'
            # Given up before the check: a late check refuses the server. After the check it is too late to say so.
            $good.Abandon() | Should -BeFalse
            $late = [Vernimp.Windows.TlsValidation]::new($other, (& $ctx.Clock.Utc))
            $late.Abandon() | Should -BeTrue
            $late.Callback.Invoke($null, $leaf, $chain, [Net.Security.SslPolicyErrors]::None) | Should -BeFalse
            $badContext = New-WorkerContext $TestDrive (ConvertTo-WorkerOrigin $setup.wrongroot) $root $ctx.Clock
            { Invoke-WorkerRequest $badContext 'claim' @{receipt=(New-WorkerSecret)} } | Should -Throw -ExpectedMessage 'tls_certificate_root'
        } finally { $chain.Dispose(); $leaf.Dispose(); $other.Dispose() }
    }
    It 'knows that nothing was sent when the time is over before the server is checked' {
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $listener.Start()
        try {
            $silent = New-WorkerContext $TestDrive (ConvertTo-WorkerOrigin "https://127.0.0.1:$($listener.LocalEndpoint.Port)/") $root $ctx.Clock
            { Invoke-WorkerRequest $silent 'claim' @{receipt=(New-WorkerSecret)} -BudgetMs 700 } | Should -Throw -ExpectedMessage 'transport_timeout'
            $silent.NotSent | Should -BeTrue
        } finally { $listener.Stop() }
        [void](Invoke-WorkerRequest $ctx 'claim' @{receipt=(New-WorkerSecret)})
        $ctx.NotSent | Should -BeFalse
    }
    It 'never asks again when the server has the request but does not answer' {
        # The connection before makes sure that this one gets as far as the request.
        [void](Invoke-WorkerRequest $ctx 'claim' @{receipt=(New-WorkerSecret)})
        try {
            Set-Fixture 'unanswered'
            $ctx.NotSent = $true
            { Invoke-WorkerFirstRequest $ctx 'claim' @{receipt=(New-WorkerSecret)} } | Should -Throw -ExpectedMessage 'transport_timeout'
            $ctx.NotSent | Should -BeFalse
            Set-Fixture 'unanswered-once'
        } finally { Set-Fixture 'normal' }
    }
    It 'keeps a refusal in a session that loaded the code of an earlier version' {
        $old = [IO.File]::ReadAllText("$base/TlsValidation.cs")
        $start = $old.IndexOf('        public bool Abandon()')
        $start | Should -BeGreaterThan 0
        $folder = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'earlier')).FullName
        [IO.File]::WriteAllText("$folder/TlsValidation.cs", $old.Remove($start, $old.IndexOf("`n", $start) - $start))
        Get-ChildItem -LiteralPath $base -File | Where-Object { $_.Extension -in @('.ps1','.cs') -and $_.Name -cne 'TlsValidation.cs' } | Copy-Item -Destination $folder
        [IO.File]::WriteAllText("$folder/ask.ps1", @'
param($Url, $RootFile, $Sha256)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
foreach ($name in 'Clock','Wire','State','Windows','Agent') { . "$PSScriptRoot/$name.ps1" }
Initialize-WorkerTls
$context = New-WorkerContext $PSScriptRoot (ConvertTo-WorkerOrigin $Url) (Read-WorkerRoot $RootFile $Sha256) (New-WorkerClock)
try { [void](Invoke-WorkerFirstRequest $context 'claim' @{receipt=(New-WorkerSecret)}); 'answered' } catch { "$($_.Exception.Message) $($context.NotSent)" }
'@)
        $shell = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        & $shell -NoProfile -ExecutionPolicy Bypass -File "$folder/ask.ps1" $setup.wrongroot $rootFile (Get-WorkerSha256 $raw) | Should -BeExactly 'tls_certificate_root False'
    }
    It 'honors the shared-binding, failure-reason and service-exchange features only on the poll that advertises them' {
        (Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}).SharedBinding | Should -BeFalse
        (Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}).FailureReason | Should -BeFalse
        (Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}).FailureDetail | Should -BeFalse
        (Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}).Exchange | Should -BeFalse
        (Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}).ExchangePlan | Should -BeFalse
        Set-Fixture 'shared'
        try {
            (Invoke-WorkerRequest $ctx 'claim' @{receipt=(New-WorkerSecret)}).SharedBinding | Should -BeFalse
            (Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}).SharedBinding | Should -BeTrue
            (Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}).FailureReason | Should -BeTrue
            (Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}).FailureDetail | Should -BeTrue
            (Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}).Exchange | Should -BeTrue
            (Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}).ExchangePlan | Should -BeTrue
        } finally { Set-Fixture 'normal' }
        (Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}).SharedBinding | Should -BeFalse
    }
    It 'fetches and imports the production AES PFX from the real one-use artifact route' {
        $name = 'VernimpTest-' + [Guid]::NewGuid().ToString('N')
        $ca = 'VernimpTest-' + [Guid]::NewGuid().ToString('N')
        $testStores = @($name,$ca)
        foreach ($n in $testStores) {
            $store = [Security.Cryptography.X509Certificates.X509Store]::new($n, 'CurrentUser')
            try { $store.Open('ReadWrite') } finally { $store.Dispose() }
        }
        $journal = Open-WorkerJournal $ctx.Directory
        $ctx.ReadOnly = $false
        Mock Get-WorkerCertificates {
            $store = Open-WorkerStore $name $false $false
            try { return ,$store.Certificates } finally { $store.Dispose() }
        }
        Mock Get-WorkerBindingHash { ,([byte[]]@()) }
        $script:installIntoTestStore = ${function:Install-WorkerPfx}
        Mock Install-WorkerPfx { & $script:installIntoTestStore $Bytes $Password $Fingerprint $MayWrite $Journal $Id $false $name $ca }
        try {
            Set-Fixture 'deliver'
            $found = $false
            for ($i = 0; $i -lt 10; $i++) {
                $sent = & $ctx.Clock.Elapsed
                $poll = Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}
                if ($poll.Status -eq 200) {
                    $lease = $poll.Value
                    if ($lease.operation.kind -ceq 'import_pfx') {
                        $token = $lease.operation.artifact_token.Copy(); $fp = $lease.operation.fingerprint
                        Invoke-WorkerLease $ctx $journal $lease $sent
                        $second = Invoke-WorkerRequest $ctx 'artifact' @{id=$lease.id;lease=$lease.lease;token=$token}
                        $second.Status | Should -Be 409
                        $journal.Imported.ContainsKey($fp) | Should -BeTrue
                        $found = $true
                        break
                    }
                    $lease.operation.kind | Should -BeIn @('inventory','read_binding')
                    Invoke-WorkerLease $ctx $journal $lease $sent
                } else { $poll.Status | Should -Be 204 }
                Set-Fixture 'tick'
            }
            $found | Should -BeTrue
            Should -Invoke Install-WorkerPfx -Exactly -Times 1
            Set-Fixture 'finish-import-test'
        } finally {
            foreach ($n in $testStores) {
                $store = Open-WorkerStore $n $true $false
                try {
                    foreach ($entry in $store.Certificates) {
                        try { if ($entry.HasPrivateKey) { Remove-WorkerPfxKey $entry }; $store.Remove($entry) } finally { $entry.Dispose() }
                    }
                } finally { $store.Dispose() }
                Remove-Item -LiteralPath "HKCU:\Software\Microsoft\SystemCertificates\$n" -Recurse
            }
        }
    }
    It 'accepts a versions list that includes 1 and refuses one that does not' {
        try {
            Set-Fixture 'versions'
            (Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}).Status | Should -Be 204
            Set-Fixture 'versions_bad'
            { Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'} } | Should -Throw -ExpectedMessage 'protocol_version'
        } finally { Set-Fixture 'normal' }
    }
    It 'blocks redirects, content-type confusion and a chunked body above the negotiated limit' {
        # Use a valid client so the fault responses, not auth, are being tested.
        $ctx.Client.HasPrivateKey | Should -BeTrue
        try {
            foreach ($mode in @('redirect','content','large')) {
                Set-Fixture $mode
                $err = switch ($mode) { 'redirect' {'transport_redirect'}; 'content' {'protocol_content_type'}; 'large' {'protocol_size'} }
                { Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'} } | Should -Throw -ExpectedMessage $err
            }
        } finally { Set-Fixture 'normal' }
    }
    It 'keeps <method> pending until approval, then accepts the new client certificate' -ForEach @(
        @{ method = 'adoption' }
        @{ method = 'bulk' }
    ) {
        Set-Fixture 'new-enrollment'
        $dir = [IO.Directory]::CreateDirectory((Join-Path $TestDrive $method))
        $client = New-WorkerContext $dir.FullName (ConvertTo-WorkerOrigin $setup.url) $root $ctx.Clock
        $name = 'VernimpWorker-' + [Guid]::NewGuid().ToString('N')
        $key = New-WorkerKey $name $false
        $code = $null
        $receipt = New-WorkerSecret
        try {
            $csr = New-WorkerCsr $key
            $state = [ordered]@{ origin = $setup.url; hostname = "$method.lab.test"; root = Get-WorkerSha256 $root.RawData
                key = $name; public_key = $csr.Fingerprint; receipt = $receipt; id = ''; client = '' }
            Save-WorkerIdentityState $client $state
            $body = @{ hostname = $state.hostname; receipt = $receipt; csr = [Convert]::ToBase64String($csr.Der) }
            if ($method -eq 'bulk') {
                $server.StandardInput.WriteLine('bulk-code')
                $server.StandardInput.Flush()
                $code = [Vernimp.Windows.Secret]::Parse((Read-FixtureLine))
                $body.code = $code
            } else { $body.adoption = $true }
            $reply = Invoke-WorkerRequest $client 'enrol' $body
            $reply.Status | Should -Be 202
            Save-WorkerPending $client $state $reply.Value
            $pending = Invoke-WorkerRequest $client 'claim' @{ receipt = $receipt }
            $pending.Status | Should -Be 202
            Save-WorkerPending $client $state $pending.Value
            Set-Fixture ("approve-enrollment $method " + $state.id + ' ' + $csr.Fingerprint)
            $claim = Invoke-WorkerRequest $client 'claim' @{ receipt = $receipt }
            $claim.Status | Should -Be 200
            Get-WorkerClientState $client $state $claim.Value $false $storeName
            $state.receipt.IsEmpty | Should -BeTrue
            (Test-WorkerKeyOwner $client.Client $name $false) | Should -BeTrue
            # Any agent of this computer when that is asked, but never another one by its name, and a name is no pattern.
            (Test-WorkerKeyOwner $client.Client '' $false -AnyAgent) | Should -BeTrue
            (Test-WorkerKeyOwner $client.Client 'VernimpWorker-*' $false) | Should -BeFalse
            (Test-WorkerKeyOwner $client.Client ('VernimpWorker-' + '0' * 32) $false) | Should -BeFalse
            (Invoke-WorkerRequest $client 'poll' @{agent_version='1.0.0'}).Status | Should -Be 204
        } finally {
            if ($null -ne $code) { $code.Dispose() }
            $receipt.Dispose()
            if ($client.Client) { $client.Client.Dispose() }
            $key.Dispose()
            Remove-WorkerIdentity $name $false $storeName
        }
    }
    It 'carries an adopt_served first setup of the served leaf over the real channel, writes only NTDS, and imports nothing' {
        # The served leaf is a version VERNIMP knows (X = X), so the real preflight offers its adoption.
        # Every reader and writer of the controller is a test double: the probe, the NTDS store (an
        # in-memory list), the service and the name. LocalMachine\My is never opened.
        $dir = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'initialize-adopt')).FullName
        $journal = Open-WorkerJournal $dir
        Save-WorkerRoleConsent $dir
        $script:ntdsDouble = [pscustomobject]@{ Held = [Collections.Generic.List[object]]::new(); Opened = 0; Writes = 0 }
        Set-Fixture 'ldaps-pair'
        $version = Read-Fixture ('ldaps-adopt-version ' + [Convert]::ToBase64String($script:dcLeaf.RawData))
        $version | Should -Match '\Aver_[a-z0-9]+\z'
        Set-Fixture 'deliver-only'
        $run = @{}
        try {
            Set-Fixture 'current'
            (Invoke-WorkerRequest $ctx 'poll' @{ agent_version = $script:WorkerV1.Agent }).Status | Should -Be 204
            $preflight = Read-Fixture ('preflight-version ' + $version)
            $preflight | Should -Match '\A[a-z]+_[a-z0-9]+\z'
            $run.Preflight = Invoke-TestInitializeCycle $journal $dir 'preflight_binding'
            $view = Read-SettledPreflight $preflight
            $view.assessment.state | Should -BeExactly 'adopt_served'
            $view.facts.consent | Should -BeFalse
            $view.facts.can_select_served | Should -BeTrue
            $view.offer.mode | Should -BeExactly 'adopt_served'
            $view.offer.baseline | Should -BeExactly $script:dcPrint
            $job = Read-Fixture ('initialize ' + $preflight)
            $job | Should -Match '\A[a-z]+_[a-z0-9]+\z' -Because $job
            # The job checks the reviewed place and reads it again immediately before writing.
            $run.Plan = Invoke-TestInitializeCycle $journal $dir 'preflight_binding'
            $run.BeforeWrite = Invoke-TestInitializeCycle $journal $dir 'preflight_binding'
            $script:ntdsDouble.Writes | Should -Be 0
            $run.Initialize = Invoke-TestInitializeCycle $journal $dir 'initialize_binding'
            $run.ReadBack = Invoke-TestInitializeCycle $journal $dir 'preflight_binding'
            Set-Fixture 'tick'
        } finally { Set-Fixture 'normal' }
        # The lease carried exactly the reviewed choice, and nothing else was leased.
        $leased = @($run.Initialize.Answers | Where-Object { $_.Route -ceq 'poll' -and $_.Answer.Status -eq 200 })
        $leased.Count | Should -Be 1
        $op = $leased[0].Answer.Value.operation
        $op.kind | Should -BeExactly 'initialize_binding'
        $op.initialize | Should -BeExactly 'adopt_served'
        $op.fingerprint | Should -BeExactly $script:dcPrint
        $op.previous | Should -BeExactly $script:dcPrint
        $op.PSObject.Properties['artifact_token'] | Should -BeNullOrEmpty -Because 'an adoption transfers no key'
        $leased[0].Answer.BindingInitialization | Should -BeTrue
        $report = @($run.Initialize.Answers | Where-Object { $_.Route -ceq 'report' })
        $report.Count | Should -Be 1
        $report[0].Answer.Status | Should -Be 204
        (ConvertFrom-Json $report[0].Body).status | Should -BeExactly 'ok' -Because $report[0].Body
        @($run.Initialize.Answers | Where-Object { $_.Route -ceq 'artifact' }).Count | Should -Be 0
        # The one write: the served leaf added once to the empty NTDS store; the selection was not refreshed.
        $script:ntdsDouble.Writes | Should -Be 1
        @($script:ntdsDouble.Held | ForEach-Object { Get-WorkerSha256 $_.RawData }) | Should -Be @($script:dcPrint)
        Should -Invoke Update-WorkerLdapsSelection -Times 0 -Exactly
        Should -Invoke Install-WorkerPfx -Times 0 -Exactly
        $rows = @([IO.File]::ReadAllLines((Open-WorkerJournal $dir).InitPath) | ForEach-Object { (ConvertFrom-Json $_).phase })
        $rows | Should -Be @('init_intent','init_written','init_done')
        Test-WorkerInitializeConsent $dir (& $ctx.Clock.Utc) | Should -BeFalse -Because 'selection does not grant activation consent'
        # Every operation of the job is one of the two the approval names; no import, read or bind.
        $kinds = @(Read-FixtureList ('operations ' + $job) | ForEach-Object { $_.kind })
        $kinds | Should -Be @('preflight_binding','preflight_binding','initialize_binding','preflight_binding')
        # The server recorded the place as configured with the served leaf, and claims no verification:
        # the fixture's private loopback listener closes the probe without serving a certificate.
        $state = (Read-Fixture ('job ' + $job)) | ConvertFrom-Json
        @($state.places).Count | Should -Be 1
        $state.places[0].configured | Should -BeExactly $script:dcPrint
        $state.stage | Should -BeExactly 'bound'
        $state.state | Should -Not -BeExactly 'succeeded'
        Read-Fixture ('cancel ' + $job) | Should -BeIn @('succeeded','failed','cancelled','needs_attention')
        @(Read-FixtureList ('operations ' + $job) | Where-Object state -CEQ 'offered').Count | Should -Be 0
        foreach ($c in $script:ntdsDouble.Held) { $c.Dispose() }
    }
}
