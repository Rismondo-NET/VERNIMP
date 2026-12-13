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
    $server.StartInfo.Arguments = '"' + $TestDrive + '"'
    $server.StartInfo.UseShellExecute = $false
    $server.StartInfo.RedirectStandardInput = $true
    $server.StartInfo.RedirectStandardOutput = $true
    $server.StartInfo.RedirectStandardError = $true
    $null = $server.Start()
    function Read-FixtureLine {
        $read = $server.StandardOutput.ReadLineAsync()
        if (!$read.Wait(15000)) { throw 'loopback fixture timed out' }
        if ([string]::IsNullOrEmpty($read.Result)) { throw ('loopback fixture exited: ' + $server.StandardError.ReadToEnd()) }
        return $read.Result
    }
    function Set-Fixture([string]$Command) {
        $server.StandardInput.WriteLine($Command)
        $server.StandardInput.Flush()
        $answer = Read-FixtureLine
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
            $badContext = New-WorkerContext $TestDrive (ConvertTo-WorkerOrigin $setup.wrongroot) $root $ctx.Clock
            { Invoke-WorkerRequest $badContext 'claim' @{receipt=(New-WorkerSecret)} } | Should -Throw -ExpectedMessage 'tls_certificate_root'
        } finally { $chain.Dispose(); $leaf.Dispose(); $other.Dispose() }
    }
    It 'honors the shared-binding and failure-reason features only on the poll that advertises them' {
        (Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}).SharedBinding | Should -BeFalse
        (Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}).FailureReason | Should -BeFalse
        (Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}).FailureDetail | Should -BeFalse
        Set-Fixture 'shared'
        try {
            (Invoke-WorkerRequest $ctx 'claim' @{receipt=(New-WorkerSecret)}).SharedBinding | Should -BeFalse
            (Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}).SharedBinding | Should -BeTrue
            (Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}).FailureReason | Should -BeTrue
            (Invoke-WorkerRequest $ctx 'poll' @{agent_version='1.0.0'}).FailureDetail | Should -BeTrue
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
            Set-Fixture 'check'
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
            (Invoke-WorkerRequest $client 'poll' @{agent_version='1.0.0'}).Status | Should -Be 204
        } finally {
            if ($null -ne $code) { $code.Dispose() }
            $receipt.Dispose()
            if ($client.Client) { $client.Client.Dispose() }
            $key.Dispose()
            Remove-WorkerIdentity $name $false $storeName
        }
    }
}
