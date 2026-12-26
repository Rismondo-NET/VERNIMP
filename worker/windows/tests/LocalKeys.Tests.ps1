# No machine key, installed store, service or network. Register each unique
# CurrentUser name for cleanup before the first operation that can create it.
BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Clock.ps1"
    . "$base/Wire.ps1"
    . "$base/State.ps1"
    . "$base/Windows.ps1"
    . "$base/Agent.ps1"
    . "$base/Adcs.ps1"
    Initialize-WorkerTls
    function New-TestRequest([string] $Policy = 'rsa-2048') {
        $id = 'job_test_' + [Guid]::NewGuid().ToString('N')
        $script:names.Add((Get-WorkerLocalKeyName $id))
        $subject = [Security.Cryptography.X509Certificates.X500DistinguishedName]::new('CN=app.example.test')
        $san = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
        $san.AddDnsName('app.example.test')
        return @{ job = $id; key = $Policy; subject = [Convert]::ToBase64String($subject.RawData)
            extensions = @(@{ id = '2.5.29.17'; value = [Convert]::ToBase64String($san.Build().RawData) }) }
    }
    function New-TestLeaf([string] $Name) {
        $key = Open-WorkerKey $Name $false
        $issuer = [Security.Cryptography.RSACng]::new(2048)
        $signer = $null
        try {
            $sha = [Security.Cryptography.HashAlgorithmName]::SHA256
            $padding = [Security.Cryptography.RSASignaturePadding]::Pkcs1
            if ($key.AlgorithmGroup -eq [Security.Cryptography.CngAlgorithmGroup]::Rsa) {
                $signer = [Security.Cryptography.RSACng]::new($key)
                $req = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=app.example.test', $signer, $sha, $padding)
            } else {
                $signer = [Security.Cryptography.ECDsaCng]::new($key)
                $req = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=app.example.test', $signer, $sha)
            }
            $dn = [Security.Cryptography.X509Certificates.X500DistinguishedName]::new('CN=Example issuer')
            $generator = [Security.Cryptography.X509Certificates.X509SignatureGenerator]::CreateForRSA($issuer, $padding)
            $cert = $req.Create($dn, $generator, $utc.AddHours(-1), $utc.AddDays(100), [byte[]](9,1))
            try {
                $pem = '-----BEGIN CERTIFICATE-----' + [Environment]::NewLine + [Convert]::ToBase64String($cert.RawData) + [Environment]::NewLine + '-----END CERTIFICATE-----'
                return @{ fingerprint = Get-WorkerSha256 $cert.RawData; bytes = [Text.Encoding]::ASCII.GetBytes($pem) }
            } finally { $cert.Dispose() }
        } finally {
            if ($signer) { $signer.Dispose() }
            $key.Dispose(); $issuer.Dispose()
        }
    }
    function New-TestStores {
        foreach ($name in @($personal,$intermediate)) {
            $store = [Security.Cryptography.X509Certificates.X509Store]::new($name, 'CurrentUser')
            try { $store.Open('ReadWrite') } finally { $store.Dispose() }
        }
    }
    function Add-TestImport($Journal, $Leaf, [string] $Id, [scriptblock] $MayWrite = {}) {
        Add-WorkerJournal $Journal @{ phase = 'intent'; id = $Id }
        Install-WorkerPfx $Leaf.bytes $null $Leaf.fingerprint $MayWrite $Journal $Id $false $personal $intermediate -LocalKey
    }
    function New-TestWaitingKey([datetime] $Local = $utc, $Server = $utc) {
        New-TestStores
        Add-WorkerJournal $j @{ phase = 'intent'; id = 'making_key' }
        $answer = New-WorkerLocalRequest $j $r $Local {} $false $Server
        Add-WorkerJournal $j @{ phase = 'result'; id = 'making_key'; report = @{ id = 'making_key'; status = 'ok'; result = $answer } }
        return Open-WorkerJournal $dir
    }
}
Describe 'Keys made on the Windows computer' {
    BeforeEach {
        $script:names = [Collections.Generic.List[string]]::new()
        $personal = 'VernimpTest-' + [Guid]::NewGuid().ToString('N')
        $intermediate = 'VernimpTest-' + [Guid]::NewGuid().ToString('N')
        $dir = [IO.Directory]::CreateDirectory((Join-Path $TestDrive ([Guid]::NewGuid().ToString('N')))).FullName
        $utc = & (New-WorkerClock).Utc
        $j = Open-WorkerJournal $dir
        $r = New-TestRequest
        $path = Join-Path $dir ('local-key-' + $r.job + '.json')
        $name = $script:names[0]
    }
    AfterEach {
        foreach ($keyName in $script:names) {
            if (Test-WorkerLocalKeyExists $keyName $false) {
                $key = Open-WorkerKey $keyName $false
                try { $key.Delete() } finally { $key.Dispose() }
            }
            Test-WorkerLocalKeyExists $keyName $false | Should -BeFalse
        }
        foreach ($storeName in @($personal,$intermediate)) {
            if ($storeName -cnotmatch '\AVernimpTest-[0-9a-f]{32}\z') { throw 'unexpected test store name' }
            [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree("Software\Microsoft\SystemCertificates\$storeName", $false)
        }
    }
    It 'validates requests and refuses a password or Exchange selector on a public import' {
        $lease = @{ id = 'op_test'; lease = 'lease_test'; lease_seconds = [long]120; operation = @{ kind = 'create_request'; request = $r } }
        Assert-WorkerLease $lease
        $r.extensions[0].id = '2.5.29.19'
        { Assert-WorkerLease $lease } | Should -Throw
        $r.extensions[0].id = '2.5.29.17'
        $r.job = '../bad'
        { Assert-WorkerLease $lease } | Should -Throw
        $token = [Vernimp.Windows.Secret]::Parse([Convert]::ToBase64String([byte[]]::new(32)).TrimEnd('='))
        try {
            $op = @{ kind = 'import_pfx'; local_key = $true; artifact_token = $token; fingerprint = 'a' * 64 }
            $lease.operation = $op
            Assert-WorkerLease $lease
            $op.password = $token
            { Assert-WorkerLease $lease } | Should -Throw
            $op.Remove('password'); $op.replaces = ''
            { Assert-WorkerLease $lease } | Should -Throw
            $op.Remove('replaces'); $op.local_key = 'true'
            { Assert-WorkerLease $lease } | Should -Throw
        } finally { $token.Dispose() }
    }
    It 'waits for the server rules and refuses local operations again after a server rollback' {
        $headers = @{}
        $ctx = @{}
        Add-WorkerLocalKeyOffer $ctx $headers
        $headers.Count | Should -Be 0
        $ctx.WindowsKeyRules = $true
        Add-WorkerLocalKeyOffer $ctx $headers
        $headers['Vernimp-Local-Keys'] | Should -BeExactly 'windows-1'
        Assert-WorkerLocalKeyRules $ctx @{ kind = 'create_request' }
        $ctx.WindowsKeyRules = $false
        { Assert-WorkerLocalKeyRules $ctx @{ kind = 'create_request' } } | Should -Throw 'protocol_value'
        { Assert-WorkerLocalKeyRules $ctx @{ kind = 'import_pfx'; local_key = $true } } | Should -Throw 'protocol_value'
        Assert-WorkerLocalKeyRules $ctx @{ kind = 'import_pfx' }
    }
    It 'refuses a read-only request before touching CNG' {
        $ctx = New-WorkerContext $dir $null $null (New-WorkerClock)
        $lease = @{ operation = @{ kind = 'create_request'; request = $r } }
        Mock New-WorkerLocalRequest { throw 'unexpected key' }
        { Invoke-WorkerOperation $ctx $lease 120 $j @{} } | Should -Throw 'worker_read_only'
        $ctx.ReadOnly = $false
        Mock Get-WorkerLoggingPolicy { @{ ModuleLogging = $false; Transcription = $false } }
        [IO.File]::WriteAllText((Join-Path $dir 'roles-disabled'), 'disabled')
        { Invoke-WorkerOperation $ctx $lease 120 $j @{} } | Should -Throw 'worker_role_consent_required'
        Should -Invoke New-WorkerLocalRequest -Exactly -Times 0
    }
    It 'resumes between key and request and never replaces an unreadable or missing key' {
        $break = @{ n = 0 }
        { New-WorkerLocalRequest $j $r $utc { if (++$break.n -eq 2) { throw 'lease_expired' } } $false } | Should -Throw 'lease_expired'
        $key = New-WorkerKey $name $false $r.key
        try { $unique = $key.UniqueName } finally { $key.Dispose() }
        $answer = New-WorkerLocalRequest (Open-WorkerJournal $dir) $r $utc {} $false
        $answer.Keys.Count | Should -Be 1
        $answer.csr | Should -Not -BeNullOrEmpty
        $original = [IO.File]::ReadAllBytes($path)
        [IO.File]::WriteAllText($path, '{')
        { New-WorkerLocalRequest $j $r $utc {} $false } | Should -Throw 'local_key_unreadable'
        [IO.File]::WriteAllBytes($path, $original)
        $r.extensions[0].critical = $true
        { New-WorkerLocalRequest $j $r $utc {} $false } | Should -Throw 'local_key_unreadable'
        $r.extensions[0].Remove('critical')
        $key = Open-WorkerKey $name $false
        try {
            $key.UniqueName | Should -BeExactly $unique
            $key.ExportPolicy | Should -Be ([Security.Cryptography.CngExportPolicies]::None)
            $key.Delete()
        } finally { $key.Dispose() }
        { New-WorkerLocalRequest $j $r $utc {} $false } | Should -Throw 'local_key_missing'
        Test-WorkerLocalKeyExists $name $false | Should -BeFalse
    }
    It 'preserves a waiting <policy> key on failure, interrupted import, successful replay and expiry' -ForEach @(
        @{ policy = 'rsa-3072' }, @{ policy = 'ecdsa-p384' }
    ) {
        New-TestStores
        $r.key = $policy
        $answer = New-WorkerLocalRequest $j $r $utc {} $false
        Test-WorkerAgentUpdateBlocked $j | Should -BeFalse
        $leaf = New-TestLeaf $name
        $counter = @{ n = 0 }
        { Add-TestImport $j $leaf 'interrupted' { if (++$counter.n -eq 2) { throw 'lease_expired' } } } | Should -Throw 'lease_expired'
        Test-WorkerLocalKeyExists $name $false | Should -BeTrue
        Repair-WorkerJournal (Open-WorkerJournal $dir) $false $personal $intermediate
        Add-TestImport (Open-WorkerJournal $dir) $leaf 'lost'
        Repair-WorkerJournal (Open-WorkerJournal $dir) $false $personal $intermediate
        $my = Open-WorkerStore $personal $false $false
        try { $my.Certificates.Count | Should -Be 0 } finally { $my.Dispose() }
        $j = Open-WorkerJournal $dir
        Add-TestImport $j $leaf 'finished'
        Add-WorkerJournal $j @{ phase = 'result'; id = 'finished'; report = @{ id = 'finished'; status = 'ok'; result = @{} }
            effect = @{ kind = 'import_pfx'; fingerprint = $leaf.fingerprint; at = ConvertTo-WorkerUtc $utc } }
        $j = Open-WorkerJournal $dir
        Test-WorkerAgentUpdateBlocked $j | Should -BeFalse
        (Read-WorkerLocalKey $path).linked | Should -BeTrue
        Remove-WorkerExpiredLocalKeys $j $utc.AddDays(91) $false $personal $utc.AddDays(91)
        (New-WorkerLocalRequest $j $r $utc.AddDays(91) {} $false).csr | Should -BeExactly $answer.csr
        $j.Imported[$leaf.fingerprint].Key | Should -BeExactly $name
        $stale = Open-WorkerJournal $dir
        $stale.Imported.Clear()
        Remove-WorkerExpiredLocalKeys $stale $utc.AddDays(91) $false $personal $utc.AddDays(91)
        Test-WorkerLocalKeyExists $name $false | Should -BeTrue
        $first = Get-WorkerImportMarker @{ key = $name; id = 'finished' }
        Get-WorkerImportMarker @{ key = $name; id = 'another' } | Should -Not -BeExactly $first
        $my = Open-WorkerStore $personal $false $false
        try {
            $item = Find-WorkerInStore $my $leaf.fingerprint
            try {
                Test-WorkerDeliveryKey $item $name $false | Should -BeTrue
                Assert-WorkerKeyMatch $item
                Mock Get-WorkerRdpKeyPath { $Name }
                $key = Open-WorkerKey $name $false
                try { Get-WorkerKeyFile $item $false | Should -BeExactly $key.UniqueName } finally { $key.Dispose() }
            } finally { $item.Dispose() }
        } finally { $my.Dispose() }
    }
    It 'rejects a different leaf before writing and keeps looking past unrelated bad records' {
        $null = New-WorkerLocalRequest $j $r $utc {} $false
        $another = New-TestRequest
        $other = New-WorkerKey $script:names[1] $false $another.key
        $other.Dispose()
        $leaf = New-TestLeaf $script:names[1]
        Mock Open-WorkerStore { throw 'unexpected store access' }
        { Add-TestImport $j $leaf 'wrong' } | Should -Throw 'local_key_missing'
        [IO.File]::WriteAllText((Join-Path $dir 'local-key-broken.json'), '{')
        { Add-TestImport $j $leaf 'bad' } | Should -Throw 'local_key_unreadable'
        $right = New-TestLeaf $name
        $bundle = Open-WorkerPublicBundle $right.bytes
        try { Find-WorkerLocalKey $bundle[0] $j $false | Should -BeExactly $name } finally { $bundle[0].Dispose() }
        $right.fingerprint = $leaf.fingerprint
        { Add-TestImport $j $right 'wrong_fp' } | Should -Throw 'pfx_unexpected_leaf'
        Should -Invoke Open-WorkerStore -Times 0 -Exactly
    }
    It 'allows an update in the middle of an order and completes it with the original key' {
        New-TestStores
        $release = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'new-agent')).FullName
        foreach ($file in (Get-WorkerReleaseFiles $base)) {
            [IO.File]::Copy((Join-Path $base $file), (Join-Path $dir $file))
            [IO.File]::Copy((Join-Path $base $file), (Join-Path $release $file))
        }
        $wire = Join-Path $release 'Wire.ps1'
        [IO.File]::WriteAllText($wire, ([IO.File]::ReadAllText($wire).Replace("Agent = '$($script:WorkerV1.Agent)'", "Agent = '1.2.0'")))
        $answer = New-WorkerLocalRequest $j $r $utc {} $false
        Test-WorkerWaitingKey $j | Should -BeTrue
        Test-WorkerAgentUpdateBlocked $j | Should -BeFalse
        $null = Update-WorkerInstallation $release $dir (New-WorkerClock) 'keep' $false {} {} 6>&1
        Get-WorkerCodeRelease $dir | Should -Be '1.2.0'
        . "$dir/Windows.ps1"
        . "$dir/State.ps1"
        $j = Open-WorkerJournal $dir
        (New-WorkerLocalRequest $j $r $utc {} $false).csr | Should -BeExactly $answer.csr
        $leaf = New-TestLeaf $name
        Add-TestImport $j $leaf 'updated'
        Add-WorkerJournal $j @{ phase = 'result'; id = 'updated'; report = @{ id = 'updated'; status = 'ok'; result = @{} }
            effect = @{ kind = 'import_pfx'; fingerprint = $leaf.fingerprint; at = ConvertTo-WorkerUtc $utc } }
        Test-WorkerWaitingKey (Open-WorkerJournal $dir) | Should -BeFalse
        [IO.File]::WriteAllText($path, '{')
        Test-WorkerAgentUpdateBlocked (Open-WorkerJournal $dir) | Should -BeFalse
    }
    It 'blocks even an allowed downgrade while waiting and retires only an abandoned key' {
        $j = New-TestWaitingKey
        Mock Get-WorkerCodeChanges { 'Wire.ps1' }
        Mock Get-WorkerCodeRelease { '1.1.52' }
        { Update-WorkerInstallation $base $dir (New-WorkerClock) 'keep' $true { throw 'unexpected stop' } {} } | Should -Throw 'worker_local_key_open'
        Remove-WorkerExpiredLocalKeys $j $utc.AddDays(89) $false $personal $utc.AddDays(89)
        Test-WorkerWaitingKey $j | Should -BeTrue
        Remove-WorkerExpiredLocalKeys $j $utc.AddDays(91) $false $personal $utc.AddDays(91)
        Test-WorkerWaitingKey $j | Should -BeFalse
        Test-WorkerLocalKeyExists $name $false | Should -BeFalse
        { New-WorkerLocalRequest $j $r $utc.AddDays(91) {} $false } | Should -Throw 'local_key_missing'
        [IO.File]::WriteAllText($path, '{')
        Test-WorkerWaitingKey $j | Should -BeTrue
        Test-WorkerAgentUpdateBlocked $j | Should -BeFalse
    }
    It 'finishes retirement after a stop between deleting the key and recording expiry' {
        $j = New-TestWaitingKey
        $late = $utc.AddDays(91)
        $script:stopAtExpiry = $true
        Mock Write-WorkerText { throw 'stop_after_delete' } -ParameterFilter { $script:stopAtExpiry -and $Text -match '"expired":true' }
        { Remove-WorkerExpiredLocalKeys $j $late $false $personal $late } | Should -Throw 'local_key_unreadable'
        Test-WorkerLocalKeyExists $name $false | Should -BeFalse
        (Read-WorkerLocalKey $path).retiring | Should -Not -BeNullOrEmpty
        $j = Open-WorkerJournal $dir
        Get-WorkerLocalKeyStatus $dir $j | Should -Match 'Cleanup of a private key was interrupted'
        $script:stopAtExpiry = $false
        Remove-WorkerExpiredLocalKeys $j $late $false $personal $late
        (Read-WorkerLocalKey $path).expired | Should -BeTrue
        Test-WorkerWaitingKey $j | Should -BeFalse
        { New-WorkerLocalRequest $j $r $late {} $false } | Should -Throw 'local_key_missing'
    }
    It 'checks the journal and stores again if the stop was before key deletion' {
        $j = New-TestWaitingKey
        $late = $utc.AddDays(91)
        Mock Write-WorkerText {
            Write-WorkerAtomic $Path ([Text.Encoding]::UTF8.GetBytes($Text))
            throw 'stop_before_delete'
        } -ParameterFilter { $Text -match '"retiring":' }
        { Remove-WorkerExpiredLocalKeys $j $late $false $personal $late } | Should -Throw 'local_key_unreadable'
        (Read-WorkerLocalKey $path).retiring | Should -Not -BeNullOrEmpty
        $j = Open-WorkerJournal $dir
        $stamp = [IO.File]::GetLastWriteTimeUtc($j.Path)
        [IO.File]::SetLastWriteTimeUtc($j.Path, $stamp.AddDays(-1))
        { Remove-WorkerExpiredLocalKeys $j $late $false $personal $late } | Should -Throw 'local_key_unreadable'
        [IO.File]::SetLastWriteTimeUtc($j.Path, $stamp)
        { Remove-WorkerExpiredLocalKeys $j $late $false ($personal + 'missing') $late } | Should -Throw 'local_key_unreadable'
        Test-WorkerLocalKeyExists $name $false | Should -BeTrue
        Remove-WorkerExpiredLocalKeys $j $late $false $personal $late
        Test-WorkerLocalKeyExists $name $false | Should -BeFalse
        Test-WorkerWaitingKey $j | Should -BeFalse
    }
    It 'keeps keys linked only in another store and keeps them when any store is unreadable' {
        $j = New-TestWaitingKey
        $late = $utc.AddDays(100)
        { Remove-WorkerExpiredLocalKeys $j $late $false @($personal,($intermediate + 'missing')) $late } | Should -Throw 'local_key_unreadable'
        $leaf = New-TestLeaf $name
        $bundle = Open-WorkerPublicBundle $leaf.bytes
        $other = Open-WorkerStore $intermediate $true $false
        try {
            $other.Add($bundle[0])
            $saved = Find-WorkerInStore $other $leaf.fingerprint
            try {
                [Vernimp.Windows.DeliveryKey]::WriteLink($saved, $name, 'Microsoft Software Key Storage Provider', 0, 0, 0)
                $saved.Archived = $true
            } finally { $saved.Dispose() }
        } finally { $bundle[0].Dispose(); $other.Dispose() }
        Test-WorkerKeyStillLinked $name $false @($personal,$intermediate) | Should -BeTrue
        { Remove-WorkerExpiredLocalKeys $j $late $false @($personal,$intermediate) $late } | Should -Throw 'local_key_unreadable'
        Test-WorkerLocalKeyExists $name $false | Should -BeTrue
    }
    It 'keeps the key and logs the store and fingerprint of an unreadable foreign link' {
        $j = New-TestWaitingKey
        $foreign = Get-WorkerLocalKeyName (New-TestRequest).job
        (New-WorkerKey $foreign $false).Dispose()
        $leaf = New-TestLeaf $foreign
        $bundle = Open-WorkerPublicBundle $leaf.bytes
        $other = Open-WorkerStore $intermediate $true $false
        try {
            $other.Add($bundle[0])
            $saved = Find-WorkerInStore $other $leaf.fingerprint
            try { [Vernimp.Windows.DeliveryKey]::WriteLink($saved, '', 'Example provider', 0, 0, 0) }
            finally { $saved.Dispose() }
        } finally { $bundle[0].Dispose(); $other.Dispose() }
        $late = $utc.AddDays(100)
        $ctx = New-WorkerContext $dir $null $null @{ Utc = { $late }; Elapsed = { 123 } }
        $ctx.PollDate = $late
        Invoke-WorkerKeyMaintenance $ctx $j $false @($personal,$intermediate)
        Test-WorkerLocalKeyExists $name $false | Should -BeTrue
        $detail = 'store=CurrentUser\' + $intermediate + ',sha256=' + $leaf.fingerprint
        $line = [IO.File]::ReadAllText((Join-Path $dir 'worker.log')).Trim()
        $line | Should -BeExactly ($late.ToString('o') + ' local_key_link_unreadable:' + $detail)
        Get-WorkerEventText ('local_key_link_unreadable:' + $detail) | Should -Match 'kept the private key'
        { Write-WorkerLog $ctx 'local_key_link_unreadable' ($detail + "`nother") } | Should -Throw
    }
    It 'requires an intact job record and a current journal with the same signed request' {
        $j = New-TestWaitingKey
        $late = $utc.AddDays(100)
        $raw = [IO.File]::ReadAllBytes($path)
        [IO.File]::Delete($path)
        Get-WorkerLocalKeyStatus $dir $j | Should -Match 'missing'
        { Remove-WorkerExpiredLocalKeys $j $late $false $personal $late } | Should -Throw 'local_key_unreadable'
        [IO.File]::WriteAllText($path,'{')
        { Remove-WorkerExpiredLocalKeys $j $late $false $personal $late } | Should -Throw 'local_key_unreadable'
        [IO.File]::WriteAllBytes($path,$raw)
        [IO.File]::SetLastWriteTimeUtc($j.Path, $utc.AddDays(-1))
        { Remove-WorkerExpiredLocalKeys $j $late $false $personal $late } | Should -Throw 'local_key_unreadable'
        [IO.File]::Delete($j.Path)
        { Remove-WorkerExpiredLocalKeys $j $late $false $personal $late } | Should -Throw 'local_key_unreadable'
        Test-WorkerLocalKeyExists $name $false | Should -BeTrue
    }
    It 'requires a fresh server date and checks again on idle polls without a restart' {
        $j = New-TestWaitingKey $utc.AddYears(2)
        (Read-WorkerLocalKey $path).at | Should -BeExactly (ConvertTo-WorkerUtc $utc)
        Remove-WorkerExpiredLocalKeys $j $utc.AddDays(100) $false $personal
        Remove-WorkerExpiredLocalKeys $j $utc.AddDays(100) $false $personal $utc
        Remove-WorkerExpiredLocalKeys $j $utc $false $personal $utc.AddDays(100)
        Test-WorkerLocalKeyExists $name $false | Should -BeTrue
        $now = @{ utc = $utc.AddDays(89); elapsed = 123 }
        $ctx = New-WorkerContext $dir $null $null @{ Utc = { $now.utc }; Elapsed = { $now.elapsed } }
        $ctx.PollDate = $now.utc
        Invoke-WorkerKeyMaintenance $ctx $j $false @($personal,$intermediate)
        Test-WorkerLocalKeyExists $name $false | Should -BeTrue
        $now.elapsed += 200000
        $ctx.PollDate = $now.utc = $utc.AddDays(92)
        Invoke-WorkerKeyMaintenance $ctx $j $false @($personal,$intermediate)
        Test-WorkerLocalKeyExists $name $false | Should -BeFalse
    }
    It 'reports the waiting key to status and uninstall, without holding the next update' {
        $j = New-TestWaitingKey
        $notice = Get-WorkerLocalKeyStatus $dir $j
        $notice | Should -Match 'waiting for its certificate since'
        $notice | Should -Match 'leaves the key on this computer'
        $notice | Should -Match (Read-WorkerLocalKey $path).public
        @(Get-WorkerUnsettled $dir $j) | Should -Contain $notice
        [IO.File]::WriteAllText($path,'{')
        (Get-WorkerLocalKeyStatus $dir $j) -join ' ' | Should -Match 'cannot be read'
        Test-WorkerAgentUpdateBlocked $j | Should -BeFalse
    }
}
