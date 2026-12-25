BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Windows.ps1"
    . "$base/Clock.ps1"
    . "$base/Wire.ps1"
    . "$base/State.ps1"
    . "$base/Agent.ps1"
    Initialize-WorkerTls
    # Stores of the user who runs the test, with names that nothing else uses. The trusted roots of the computer
    # are never opened for writing here.
    $trusted = 'VernimpTest-' + [Guid]::NewGuid().ToString('N')
    $distrusted = 'VernimpTest-' + [Guid]::NewGuid().ToString('N')
    foreach ($name in @($trusted,$distrusted)) {
        $store = [Security.Cryptography.X509Certificates.X509Store]::new($name, 'CurrentUser')
        try { $store.Open('ReadWrite') } finally { $store.Dispose() }
    }
    $utc = & (New-WorkerClock).Utc
    function New-TestRoot([bool] $Ca = $true, [datetime] $From = $utc.AddDays(-1), [datetime] $To = $utc.AddDays(30)) {
        $key = [Security.Cryptography.RSACng]::new(2048)
        try {
            $csr = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Example Root', $key, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $csr.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($Ca, $false, 0, $true))
            $made = $csr.CreateSelfSigned($From, $To)
            try { return ,$made.RawData } finally { $made.Dispose() }
        } finally { $key.Dispose() }
    }
    function New-TestOrder([byte[]] $Raw, [string] $Action = 'install') {
        $order = @{ action = $Action; fingerprint = (Get-WorkerSha256 $Raw) }
        if ($Action -ceq 'install') { $order.certificate = [Convert]::ToBase64String($Raw) }
        return $order
    }
    function Invoke-TestTrust($Order, [scriptblock] $MayWrite = { $script:writes++ }) {
        return (Invoke-WorkerRootTrust $Order $utc $state $MayWrite $false $trusted $distrusted)
    }
    function Read-TestTrust([byte[]] $Raw) { return (Read-WorkerRootTrust (Get-WorkerSha256 $Raw) $state $false $trusted $distrusted) }
    function Get-TestReceipts { return @((Read-WorkerRootReceipts $state).Values) }
    function Complete-TestTrust { Complete-WorkerRootTrust $state { } $false $trusted }
    function Add-TestEntry([string] $Store, [byte[]] $Raw, [string] $Label) {
        $entry = [Security.Cryptography.X509Certificates.X509Certificate2]::new($Raw)
        $open = Open-WorkerStore $Store $true $false
        try { if ($Label) { $entry.FriendlyName = $Label }; $open.Add($entry) } finally { $open.Dispose(); $entry.Dispose() }
    }
    function Get-TestLabels([string] $Store = $trusted) {
        $open = Open-WorkerStore $Store $false $false
        try { foreach ($entry in $open.Certificates) { $entry.FriendlyName; $entry.Dispose() } } finally { $open.Dispose() }
    }
    $raw = New-TestRoot
}
AfterAll {
    foreach ($name in @($trusted,$distrusted)) {
        if ($name -and (Test-Path -LiteralPath "Cert:\CurrentUser\$name")) {
            Remove-Item -LiteralPath "HKCU:\Software\Microsoft\SystemCertificates\$name" -Recurse
        }
    }
}
Describe 'Trusted root certificates' {
    BeforeEach {
        $script:writes = 0
        $state = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        $null = [IO.Directory]::CreateDirectory($state)
        foreach ($name in @($trusted,$distrusted)) {
            $open = Open-WorkerStore $name $true $false
            try { foreach ($entry in $open.Certificates) { $open.Remove($entry); $entry.Dispose() } } finally { $open.Dispose() }
        }
    }
    It 'adds a root once, keeps a receipt and removes it again' {
        $seen = Invoke-TestTrust (New-TestOrder $raw)
        $seen.trusted | Should -BeTrue
        $seen.added | Should -BeTrue
        $receipt = @(Get-TestReceipts)
        $receipt.Count | Should -Be 1
        $receipt[0].state | Should -Be 'added'
        $receipt[0].fingerprint | Should -Be (Get-WorkerSha256 $raw)
        @(Get-TestLabels) | Should -Be @($receipt[0].mark)
        (Invoke-TestTrust (New-TestOrder $raw)).added | Should -BeTrue
        $script:writes | Should -Be 1
        $seen = Invoke-TestTrust (New-TestOrder $raw 'remove')
        $seen.trusted | Should -BeFalse
        $seen.added | Should -BeFalse
        @(Get-TestLabels).Count | Should -Be 0
        @(Get-TestReceipts).Count | Should -Be 0
        $before = $script:writes
        (Invoke-TestTrust (New-TestOrder $raw 'remove')).trusted | Should -BeFalse
        $script:writes | Should -Be $before
    }
    It 'leaves a root alone that was there before' -ForEach @(
        @{ label = '' }, @{ label = 'Example' }, @{ label = 'Added by VERNIMP' }, @{ label = 'Added by VERNIMP 0123456789abcdef' }) {
        Add-TestEntry $trusted $raw $label
        foreach ($action in 'install','remove') {
            $seen = Invoke-TestTrust (New-TestOrder $raw $action)
            $seen.trusted | Should -BeTrue
            $seen.added | Should -BeFalse
        }
        $script:writes | Should -Be 0
        @(Get-TestLabels).Count | Should -Be 1
        [string]@(Get-TestLabels)[0] | Should -BeExactly $label
    }
    It 'removes only the named root' {
        $other = New-TestRoot
        $null = Invoke-TestTrust (New-TestOrder $raw)
        $null = Invoke-TestTrust (New-TestOrder $other)
        $null = Invoke-TestTrust (New-TestOrder $raw 'remove')
        (Read-TestTrust $raw).trusted | Should -BeFalse
        (Read-TestTrust $other).added | Should -BeTrue
    }
    It 'refuses a certificate that is not the approved root: <name>' -ForEach @(
        @{ name = 'another fingerprint'; make = { $o = New-TestOrder $raw; $o.fingerprint = 'a' * 64; $o } }
        @{ name = 'not a CA'; make = { New-TestOrder (New-TestRoot $false) } }
        @{ name = 'expired'; make = { New-TestOrder (New-TestRoot $true $utc.AddDays(-9) $utc.AddDays(-1)) } }
        @{ name = 'not valid yet'; make = { New-TestOrder (New-TestRoot $true $utc.AddDays(1) $utc.AddDays(9)) } }
        @{ name = 'a broken signature'; make = { $bad = [byte[]]$raw.Clone(); $bad[$bad.Length - 5] = $bad[$bad.Length - 5] -bxor 1; New-TestOrder $bad } }
        @{ name = 'not a certificate'; make = { New-TestOrder ([byte[]](1..40)) } }
    ) {
        $order = & $make
        { Invoke-TestTrust $order } | Should -Throw 'trust_root_invalid'
        $script:writes | Should -Be 0
        @(Get-TestLabels).Count | Should -Be 0
    }
    It 'does not add a root that the computer distrusts' {
        Add-TestEntry $distrusted $raw
        { Invoke-TestTrust (New-TestOrder $raw) } | Should -Throw 'trust_root_distrusted'
        $script:writes | Should -Be 0
        @(Get-TestLabels).Count | Should -Be 0
    }
    It 'takes its entry back if Windows does not use it' {
        Mock Test-WorkerStoreHas { $false }
        { Invoke-TestTrust (New-TestOrder $raw) } | Should -Throw 'trust_root_not_used'
        @(Get-TestLabels).Count | Should -Be 0
        @(Get-TestReceipts).Count | Should -Be 0
    }
    It 'does not claim an entry that somebody added at the same moment' {
        $script:open = ${function:Set-WorkerRootReceipt}
        Mock Set-WorkerRootReceipt {
            & $script:open $Directory $Fingerprint $Mark $State
            if ($State -ceq 'adding') { Add-TestEntry $trusted $raw 'Example' }
        }
        $seen = Invoke-TestTrust (New-TestOrder $raw)
        $seen.trusted | Should -BeTrue
        $seen.added | Should -BeFalse
        @(Get-TestLabels) | Should -Be @('Example')
        @(Get-TestReceipts).Count | Should -Be 0
    }
    It 'no longer removes an entry that somebody replaced: <label>' -ForEach @(@{ label = 'Example' }, @{ label = '' }) {
        $null = Invoke-TestTrust (New-TestOrder $raw)
        Remove-WorkerRootEntry (Get-WorkerSha256 $raw) @(Get-TestReceipts)[0].mark $false $trusted
        @(Get-TestLabels).Count | Should -Be 0
        Add-TestEntry $trusted $raw $label
        (Read-TestTrust $raw).added | Should -BeFalse
        $seen = Invoke-TestTrust (New-TestOrder $raw 'remove')
        $seen.trusted | Should -BeTrue
        $seen.added | Should -BeFalse
        @(Get-TestLabels).Count | Should -Be 1
        [string]@(Get-TestLabels)[0] | Should -BeExactly $label
    }
    It 'finishes a change that was interrupted: <state>, written: <written>' -ForEach @(
        @{ state = 'adding'; written = $false }, @{ state = 'adding'; written = $true }
        @{ state = 'removing'; written = $false }, @{ state = 'removing'; written = $true }
    ) {
        $mark = 'Added by VERNIMP 0123456789abcdef'
        Set-WorkerRootReceipt $state $(Get-WorkerSha256 $raw) $mark $_.state
        if ($written) { Add-TestEntry $trusted $raw $mark }
        { Read-TestTrust $raw } | Should -Throw 'trust_root_unfinished'
        Complete-TestTrust
        $seen = Read-TestTrust $raw
        $seen.trusted | Should -BeFalse
        $seen.added | Should -BeFalse
        @(Get-TestReceipts).Count | Should -Be 0
        (Invoke-TestTrust (New-TestOrder $raw)).added | Should -BeTrue
    }
    It 'finishes an interrupted change before it changes another root' {
        $other = New-TestRoot
        $mark = 'Added by VERNIMP 0123456789abcdef'
        Set-WorkerRootReceipt $state (Get-WorkerSha256 $other) $mark 'removing'
        Add-TestEntry $trusted $other $mark
        (Invoke-TestTrust (New-TestOrder $raw)).added | Should -BeTrue
        (Read-TestTrust $other).trusted | Should -BeFalse
        @(Get-TestLabels).Count | Should -Be 1
    }
    It 'changes nothing without readable receipts' {
        [IO.File]::WriteAllText((Join-Path $state 'roots.json'), '{"roots":[{"fingerprint":"x"}]}')
        { Invoke-TestTrust (New-TestOrder $raw) } | Should -Throw 'trust_root_write_failed'
        @(Get-TestLabels).Count | Should -Be 0
    }
    It 'does not replace an unused entry of somebody else' {
        Add-TestEntry $trusted $raw 'Example'
        Mock Test-WorkerStoreHas { $false }
        { Invoke-TestTrust (New-TestOrder $raw) } | Should -Throw 'trust_root_not_used'
        $script:writes | Should -Be 0
        @(Get-TestLabels) | Should -Be @('Example')
    }
    It 'takes a root back later whose receipt it could not finish' {
        $script:write = ${function:Set-WorkerRootReceipt}
        Mock Set-WorkerRootReceipt {
            if ($State -ceq 'added') { throw 'trust_root_write_failed' }
            & $script:write $Directory $Fingerprint $Mark $State
        }
        { Invoke-TestTrust (New-TestOrder $raw) } | Should -Throw 'trust_root_unfinished'
        Complete-TestTrust
        @(Get-TestLabels).Count | Should -Be 0
        (Read-TestTrust $raw).trusted | Should -BeFalse
    }
    It 'does not report a removal that did not work' {
        $null = Invoke-TestTrust (New-TestOrder $raw)
        Mock Remove-WorkerRootEntry { throw 'access denied' }
        { Invoke-TestTrust (New-TestOrder $raw 'remove') } | Should -Throw 'trust_root_unfinished'
        { Read-TestTrust $raw } | Should -Throw 'trust_root_unfinished'
        @(Get-TestLabels).Count | Should -Be 1
    }
    It 'writes nothing once the lease is over' {
        { Invoke-TestTrust (New-TestOrder $raw) { throw 'lease_expired' } } | Should -Throw 'lease_expired'
        @(Get-TestLabels).Count | Should -Be 0
        @(Get-TestReceipts).Count | Should -Be 0
    }
}
Describe 'Trusted root operations of the agent' {
    BeforeEach {
        $directory = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        $null = [IO.Directory]::CreateDirectory($directory)
        $context = @{ Directory = $directory; ReadOnly = $false; Clock = @{ Elapsed = { 0.0 }; Utc = { [DateTime]::new(2026, 1, 1) } } }
        $change = @{ operation = @{ kind = 'trust_root'; root = (New-TestOrder $raw) } }
        $read = @{ operation = @{ kind = 'read_root'; root = @{ fingerprint = (Get-WorkerSha256 $raw) } } }
        Mock Invoke-WorkerRootTrust { @{ trusted = $true; added = $true } }
        Mock Read-WorkerRootTrust { @{ trusted = $false; added = $false } }
    }
    It 'changes nothing while the agent only inspects, but still looks' {
        $context.ReadOnly = $true
        { Invoke-WorkerOperation $context $change 100 @{} @{} } | Should -Throw 'worker_read_only'
        (Invoke-WorkerOperation $context $read 100 @{} @{}).trusted | Should -BeFalse
        Should -Invoke Invoke-WorkerRootTrust -Times 0 -Exactly
    }
    It 'changes nothing after a local administrator stopped the changes' {
        [IO.File]::WriteAllText((Join-Path $directory 'roles-disabled'), '')
        { Invoke-WorkerOperation $context $change 100 @{} @{} } | Should -Throw 'trust_blocked'
        Should -Invoke Invoke-WorkerRootTrust -Times 0 -Exactly
    }
    It 'finishes an interrupted change only when it may change something' {
        Set-WorkerRootReceipt $directory (Get-WorkerSha256 $raw) 'Added by VERNIMP 0123456789abcdef' 'removing'
        Mock Complete-WorkerRootTrust { }
        $context.ReadOnly = $true
        $null = Invoke-WorkerOperation $context $read 100 @{} @{}
        Resume-WorkerRootTrust $context
        $context.ReadOnly = $false
        [IO.File]::WriteAllText((Join-Path $directory 'roles-disabled'), '')
        Resume-WorkerRootTrust $context
        Should -Invoke Complete-WorkerRootTrust -Times 0 -Exactly
        [IO.File]::Delete((Join-Path $directory 'roles-disabled'))
        $null = Invoke-WorkerOperation $context $read 100 @{} @{}
        Resume-WorkerRootTrust $context
        Should -Invoke Complete-WorkerRootTrust -Times 2 -Exactly
        Mock Complete-WorkerRootTrust { throw 'trust_root_unfinished' }
        Resume-WorkerRootTrust $context
        [IO.File]::ReadAllText((Join-Path $directory 'worker.log')) | Should -Match 'trust_root_unfinished'
    }
    It 'changes the roots in deliver mode' {
        (Invoke-WorkerOperation $context $change 100 @{} @{}).added | Should -BeTrue
        Should -Invoke Invoke-WorkerRootTrust -Times 1 -Exactly
    }
    It 'reads only the exact fields of a lease' {
        function New-TestLease($Operation) { @{ id = 'wop_1'; lease = ('l' * 43); lease_seconds = [long]120; operation = $Operation } }
        $order = New-TestOrder $raw
        { Assert-WorkerLease (New-TestLease @{ kind = 'trust_root'; root = $order }) } | Should -Not -Throw
        { Assert-WorkerLease (New-TestLease @{ kind = 'trust_root'; root = (New-TestOrder $raw 'remove') }) } | Should -Not -Throw
        { Assert-WorkerLease (New-TestLease $read.operation) } | Should -Not -Throw
        foreach ($bad in @(
            @{ kind = 'trust_root' }
            @{ kind = 'trust_root'; root = @{ action = 'install'; fingerprint = $order.fingerprint } }
            @{ kind = 'trust_root'; root = @{ action = 'remove'; fingerprint = $order.fingerprint; certificate = $order.certificate } }
            @{ kind = 'trust_root'; root = @{ action = 'Install'; fingerprint = $order.fingerprint; certificate = $order.certificate } }
            @{ kind = 'trust_root'; root = @{ action = 'install'; fingerprint = $order.fingerprint; certificate = 'not base64' } }
            @{ kind = 'trust_root'; root = @{ action = 'install'; fingerprint = $order.fingerprint; certificate = $order.certificate; store = 'My' } }
            @{ kind = 'read_root'; root = $order }
        )) { { Assert-WorkerLease (New-TestLease $bad) } | Should -Throw 'protocol_*' }
    }
}
