BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Clock.ps1"
    . "$base/Wire.ps1"
    . "$base/Windows.ps1"
    . "$base/State.ps1"
    Initialize-WorkerTls
    if (!('PfxTestStore' -as [type])) { Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

public static class PfxTestStore {
    // A real CurrentUser system store without asynchronous auto-resync.
    // Keep an open handle's snapshot until the caller opens the store again.
    public static X509Store OpenSnapshot(string name) {
        const int SystemStoreUnicode = 10;
        const uint CurrentUser = 0x10000, OpenExisting = 0x4000;
        IntPtr handle = CertOpenStore((IntPtr)SystemStoreUnicode, 0, IntPtr.Zero, CurrentUser | OpenExisting, name);
        if (handle == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try { return new X509Store(handle); }
        finally { CertCloseStore(handle, 0); }
    }

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CertOpenStore(IntPtr provider, uint encoding, IntPtr crypt, uint flags, string name);
    [DllImport("crypt32.dll")]
    private static extern bool CertCloseStore(IntPtr store, uint flags);
}
'@
    }
    function New-ImportJournal([string] $Id) {
        $path = Join-Path $TestDrive $Id
        $null = [IO.Directory]::CreateDirectory($path)
        $j = Open-WorkerJournal $path
        Add-WorkerJournal $j @{ phase='intent'; id=$Id }
        return $j
    }
    $personal = 'VernimpTest-' + [Guid]::NewGuid().ToString('N')
    $intermediate = 'VernimpTest-' + [Guid]::NewGuid().ToString('N')
    foreach ($name in @($personal,$intermediate)) {
        $store = [Security.Cryptography.X509Certificates.X509Store]::new($name, 'CurrentUser')
        try { $store.Open('ReadWrite') } finally { $store.Dispose() }
    }
    $rsa = [Security.Cryptography.RSACng]::new(2048)
    $csr = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=localhost', $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $utc = & (New-WorkerClock).Utc
    $cert = $csr.CreateSelfSigned($utc.AddMinutes(-5), $utc.AddDays(1))
    $fp = Get-WorkerSha256 $cert.RawData
    $bytes = [byte[]]::new(32)
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $passwordText = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+','-').Replace('/','_')
    $password = [Vernimp.Windows.Secret]::Parse($passwordText)
    $pfx = $cert.Export('Pfx', $passwordText)
}
AfterAll {
    if ($pfx) { [Array]::Clear($pfx, 0, $pfx.Length) }
    if ($cert) { $cert.Dispose() }
    if ($rsa) { $rsa.Dispose() }
    foreach ($name in @($personal,$intermediate)) {
        if (!$name -or !(Test-Path -LiteralPath "Cert:\CurrentUser\$name")) { continue }
        $store = Open-WorkerStore $name $false $false
        try {
            foreach ($item in $store.Certificates) {
                if ($item.HasPrivateKey) {
                    Remove-WorkerPfxKey $item
                    Remove-Item -LiteralPath ("Cert:\CurrentUser\$name\" + $item.Thumbprint)
                }
                $item.Dispose()
            }
        } finally { $store.Dispose() }
        Remove-Item -LiteralPath "HKCU:\Software\Microsoft\SystemCertificates\$name" -Recurse
    }
}
Describe 'Worker memory-only import against disposable CurrentUser stores' {
    It 'checks fingerprint before a persistent import and does not admit a wrong leaf' {
        $j = New-ImportJournal 'wrong_leaf'
        { Install-WorkerPfx $pfx $password ('0' * 64) { throw 'must not persist' } $j 'wrong_leaf' $false $personal $intermediate } | Should -Throw -ExpectedMessage 'pfx_unexpected_leaf'
        $store = Open-WorkerStore $personal $false $false
        try { $store.Certificates.Count | Should -Be 0 } finally { $store.Dispose() }
    }
    It 'removes the exact persisted key and leaf if the lease expires after key creation' {
        $j = New-ImportJournal 'late_import'
        $calls = @{Count=0;Found=$false}
        $mayWrite = {
            if (++$calls.Count -eq 3) {
                $calls.Found = [Security.Cryptography.CngKey]::Exists($j.Import.key)
                throw 'lease_expired'
            }
        }.GetNewClosure()
        { Install-WorkerPfx $pfx $password $fp $mayWrite $j 'late_import' $false $personal $intermediate } | Should -Throw -ExpectedMessage 'lease_expired'
        $calls.Found | Should -BeTrue
        [Security.Cryptography.CngKey]::Exists($j.Import.key) | Should -BeFalse
        $store = Open-WorkerStore $personal $false $false
        try { $store.Certificates.Count | Should -Be 0 } finally { $store.Dispose() }
    }
    It 'detects a private key mismatch with a fresh signature and undoes a failed proof' {
        $wrong = [Security.Cryptography.RSACng]::new(2048)
        try { (Test-WorkerKeySignature $wrong $rsa) | Should -BeFalse }
        finally { $wrong.Dispose() }
        $j = New-ImportJournal 'bad_proof'
        Mock Test-WorkerKeySignature { $false }
        try {
            { Install-WorkerPfx $pfx $password $fp {} $j 'bad_proof' $false $personal $intermediate } | Should -Throw -ExpectedMessage 'pfx_key_mismatch'
            Should -Invoke Test-WorkerKeySignature -Exactly -Times 1
            [Security.Cryptography.CngKey]::Exists($j.Import.key) | Should -BeFalse
            $store = Open-WorkerStore $personal $false $false
            try { $store.Certificates.Count | Should -Be 0 } finally { $store.Dispose() }
        } finally { if ($j.Import) { Undo-WorkerPfx $j.Import $false $personal $intermediate } }
    }
    It 'repairs an interrupted import by its journal without replaying the lease' {
        $j = New-ImportJournal 'interrupted'
        try {
            Install-WorkerPfx $pfx $password $fp {} $j 'interrupted' $false $personal $intermediate
            [Security.Cryptography.CngKey]::Exists($j.Import.key) | Should -BeTrue
            $j2 = Open-WorkerJournal $j.Directory
            $j2.Import.key | Should -BeExactly $j.Import.key
            Repair-WorkerJournal $j2 $false $personal $intermediate
            [Security.Cryptography.CngKey]::Exists($j.Import.key) | Should -BeFalse
            $after = Open-WorkerJournal $j.Directory
            $after.Import | Should -BeNullOrEmpty
            $after.Seen.Contains('interrupted') | Should -BeTrue
            $store = Open-WorkerStore $personal $false $false
            try { $store.Certificates.Count | Should -Be 0 } finally { $store.Dispose() }
        } finally { if ($j.Import) { Undo-WorkerPfx $j.Import $false $personal $intermediate } }
    }
    It 'imports a certificate out of sight, finds it by its thumbprint, and brings it in sight and back' {
        $j = New-ImportJournal 'aside'
        $plain = { $store = [Security.Cryptography.X509Certificates.X509Store]::new($personal, 'CurrentUser'); $store.Open('OpenExistingOnly'); try { $store.Certificates.Count } finally { $store.Dispose() } }
        # The store of the computer needs an administrator, so this one stands in for it.
        Mock Open-WorkerStore { $store = [Security.Cryptography.X509Certificates.X509Store]::new($personal, 'CurrentUser'); $store.Open('OpenExistingOnly, ReadWrite, IncludeArchived'); $store } -ParameterFilter { $Name -ceq 'My' }
        try {
            Install-WorkerPfx $pfx $password $fp {} $j 'aside' $false $personal $intermediate -Aside { param($Leaf) $script:asked = $Leaf.Thumbprint }
            $script:asked | Should -BeExactly $cert.Thumbprint
            & $plain | Should -Be 0 -Because 'other programs do not see it'
            $hash = $cert.Thumbprint
            # What the rule of Exchange needs of it. The names come from the certificate itself.
            $users = @(@{ kind = 'front'; host = 'LOCALHOST'; name = '' })
            @(Get-WorkerExchangeLeaves $users @() (New-WorkerClock) @{}).Count | Should -Be 0 -Because 'it is out of sight and of no delivery'
            $leaf = @(Get-WorkerExchangeLeaves $users @($fp) (New-WorkerClock) @{})[0]
            ($leaf.id, $leaf.seen, $leaf.self, $leaf.trusted, $leaf.ended, $leaf.name -join ' ') | Should -BeExactly "$hash False True False False <I>$($cert.Issuer)<S>$($cert.Subject)"
            $leaf.since | Should -Be $cert.NotBefore.ToUniversalTime().Ticks
            $leaf.names | Should -Contain 'localhost'
            $store = Open-WorkerStore 'My' $false
            try { (Find-WorkerThumbprint $store.Certificates $cert.GetCertHash()).Archived | Should -BeTrue } finally { $store.Dispose() }
            Set-WorkerExchangeSight $hash $true
            & $plain | Should -Be 1
            Set-WorkerExchangeSight $hash $false
            & $plain | Should -Be 0
            $store = Open-WorkerStore $personal $false $false
            try { (Find-WorkerInStore $store $fp).HasPrivateKey | Should -BeTrue } finally { $store.Dispose() }
        } finally { if ($j.Import) { Undo-WorkerPfx $j.Import $false $personal $intermediate } }
        $store = Open-WorkerStore $personal $false $false
        try { $store.Certificates.Count | Should -Be 0 } finally { $store.Dispose() }
    }
    It 'writes nothing when Exchange speaks against the certificate' {
        $j = New-ImportJournal 'refused'
        { Install-WorkerPfx $pfx $password $fp {} $j 'refused' $false $personal $intermediate -Aside { throw 'binding_exchange_named:Frontend' } } | Should -Throw -ExpectedMessage 'binding_exchange_named:Frontend'
        $j.Import | Should -BeNullOrEmpty
        $store = Open-WorkerStore $personal $false $false
        try { $store.Certificates.Count | Should -Be 0 } finally { $store.Dispose() }
    }
    It 'gives no key to a certificate that is in the store without one, where Exchange would use it at once' {
        $j = New-ImportJournal 'keyless'
        $store = [Security.Cryptography.X509Certificates.X509Store]::new($personal, 'CurrentUser'); $store.Open('ReadWrite')
        $public = [Security.Cryptography.X509Certificates.X509Certificate2]::new($cert.RawData)
        try {
            $store.Add($public)
            { Install-WorkerPfx $pfx $password $fp {} $j 'keyless' $false $personal $intermediate -Aside {} } | Should -Throw -ExpectedMessage 'import_exchange_leaf'
            $look = Open-WorkerStore $personal $false $false
            try { (Find-WorkerInStore $look $fp).HasPrivateKey | Should -BeFalse } finally { $look.Dispose() }
            [Security.Cryptography.CngKey]::Exists($j.Import.key) | Should -BeFalse
        } finally { $store.Remove($public); $public.Dispose(); $store.Dispose() }
    }
    It 'names the certificate that keeps this computer from trusting another one' {
        $key = [Security.Cryptography.RSACng]::new(2048); $root = $null; $leaf = $null
        try {
            $request = { param($Name) [Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=$Name", $key, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1) }
            $ask = & $request 'VERNIMP test root'
            $ask.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
            $root = $ask.CreateSelfSigned($utc.AddDays(-1), $utc.AddDays(2))
            $leaf = (& $request 'mail.example.test').Create($root, $utc.AddMinutes(-5), $utc.AddDays(1), [byte[]]@(1, 2, 3))
            Get-WorkerExchangeTrust $leaf | Should -BeExactly 'VERNIMP test root'
            Get-WorkerExchangeTrust $cert | Should -BeExactly 'localhost'
        } finally { foreach ($item in @($leaf, $root, $key)) { if ($null -ne $item) { $item.Dispose() } } }
    }
    It 'restores the earlier delivered key link on rollback and leaves its container alone after replacement' {
        $j = New-ImportJournal 'refetch'
        $first = New-ImportJournal 'first_copy'
        $store = $null; $saved = $null; $done = $null
        try {
            Install-WorkerPfx $pfx $password $fp {} $first 'first_copy' $false $personal $intermediate
            $earlierName = $first.Import.key
            $store = Open-WorkerStore $personal $true $false
            $saved = Find-WorkerInStore $store $fp
            (Test-WorkerDeliveryKey $saved $earlierName $false) | Should -BeTrue
            $saved.Dispose(); $saved = $null
            $j.Imported[$fp] = @{ Key = $earlierName } # this journal delivered that key
            $calls = @{Count=0}
            $fail = { if (++$calls.Count -eq 3) { throw 'lease_expired' } }.GetNewClosure()
            { Install-WorkerPfx $pfx $password $fp $fail $j 'refetch' $false $personal $intermediate } | Should -Throw -ExpectedMessage 'lease_expired'
            $saved = Find-WorkerInStore $store $fp
            (Test-WorkerDeliveryKey $saved $earlierName $false) | Should -BeTrue
            Assert-WorkerKeyMatch $saved
            $saved.Dispose(); $saved = $null
            $done = New-ImportJournal 'replacement'
            $done.Imported[$fp] = @{ Key = $earlierName }
            Install-WorkerPfx $pfx $password $fp {} $done 'replacement' $false $personal $intermediate
            $saved = Find-WorkerInStore $store $fp
            (Test-WorkerDeliveryKey $saved $done.Import.key $false) | Should -BeTrue
            [Security.Cryptography.CngKey]::Exists($earlierName) | Should -BeTrue
        } finally {
            if ($saved) { $saved.Dispose() }
            if ($store) { $store.Dispose() }
            if ($done -and $done.Import) { Undo-WorkerPfx $done.Import $false $personal $intermediate }
            if ($first.Import) { Undo-WorkerPfx $first.Import $false $personal $intermediate }
        }
    }
    It 'refuses to link over a key it did not deliver, and changes nothing' {
        $first = New-ImportJournal 'owner_copy'
        $store = $null; $saved = $null; $j = $null
        try {
            Install-WorkerPfx $pfx $password $fp {} $first 'owner_copy' $false $personal $intermediate
            $ownerName = $first.Import.key # to every journal below, somebody else's key
            foreach ($case in @('unknown_leaf', 'other_key')) {
                $j = New-ImportJournal $case
                if ($case -eq 'other_key') { $j.Imported[$fp] = @{ Key = 'VernimpDelivery-' + ('0' * 32) } }
                { Install-WorkerPfx $pfx $password $fp {} $j $case $false $personal $intermediate } | Should -Throw -ExpectedMessage 'import_leaf_foreign_key' -Because $case
                [Security.Cryptography.CngKey]::Exists($j.Import.key) | Should -BeFalse
                $store = Open-WorkerStore $personal $false $false
                $store.Certificates.Count | Should -Be 1
                $saved = Find-WorkerInStore $store $fp
                (Test-WorkerDeliveryKey $saved $ownerName $false) | Should -BeTrue
                Assert-WorkerKeyMatch $saved
                $saved.Dispose(); $saved = $null; $store.Dispose(); $store = $null
            }
        } finally {
            if ($saved) { $saved.Dispose() }
            if ($store) { $store.Dispose() }
            if ($j -and $j.Import) { Undo-WorkerPfx $j.Import $false $personal $intermediate }
            if ($first.Import) { Undo-WorkerPfx $first.Import $false $personal $intermediate }
        }
    }
    It 'preserves a key installed by another writer: <name>' -TestCases @(
        @{ name = 'the leaf was present without a key'; keyless = $true; process = $false; snapshot = $false; readBack = $false }
        @{ name = 'the leaf was not installed'; keyless = $false; process = $false; snapshot = $false; readBack = $false }
        @{ name = 'another process added the key to a present leaf'; keyless = $true; process = $true; snapshot = $false; readBack = $false }
        @{ name = 'another process installed the leaf'; keyless = $false; process = $true; snapshot = $false; readBack = $false }
        @{ name = 'another process added a link during a store snapshot'; keyless = $true; process = $true; snapshot = $true; readBack = $false }
        @{ name = 'another process installed a leaf during a store snapshot'; keyless = $false; process = $true; snapshot = $true; readBack = $false }
        @{ name = 'another process replaced the link before read-back'; keyless = $true; process = $true; snapshot = $true; readBack = $true }
    ) {
        $suffix = [string][int]$keyless + [int]$process + [int]$snapshot + [int]$readBack
        $ownerId = 'late_owner_' + $suffix; $agentId = 'late_agent_' + $suffix
        if ($snapshot) {
            Mock Open-WorkerStore { [PfxTestStore]::OpenSnapshot($Name) } -ParameterFilter { $Name -ceq $personal -and $Write -and !$Machine }
        }
        $first = New-ImportJournal $ownerId
        $j = New-ImportJournal $agentId
        $store = $null; $saved = $null
        try {
            # Somebody else's key and its link, taken out of the store until the import is under way.
            Install-WorkerPfx $pfx $password $fp {} $first $ownerId $false $personal $intermediate
            $store = Open-WorkerStore $personal $true $false
            $saved = Find-WorkerInStore $store $fp
            $link = [Vernimp.Windows.DeliveryKey]::ReadLink($saved)
            if ($keyless) { [Vernimp.Windows.DeliveryKey]::ClearLink($saved) } else { $store.Remove($saved) }
            $saved.Dispose(); $saved = $null; $store.Dispose(); $store = $null
            $late = @{ Count = 0 }
            $atWrite = if ($readBack) { 3 } else { 1 }
            $arrive = {
                if (++$late.Count -ne $atWrite) { return }
                if ($process) {
                    # An administrator's import happens in another process, after this one opened the store.
                    $script = Join-Path $TestDrive 'arrive.ps1'
                    [IO.File]::WriteAllText($script, @'
param($Base, $Store, $Leaf, $Fingerprint, $Container, $Provider, [int] $Type, [int] $Flags, [int] $KeySpec, [int] $Keyless)
$ErrorActionPreference = 'Stop'
. "$Base/Clock.ps1"; . "$Base/Wire.ps1"; . "$Base/Windows.ps1"
Initialize-WorkerTls
$other = Open-WorkerStore $Store $true $false
try {
    $copy = if ($Keyless) { Find-WorkerInStore $other $Fingerprint } else { [Security.Cryptography.X509Certificates.X509Certificate2]::new([IO.File]::ReadAllBytes($Leaf)) }
    [Vernimp.Windows.DeliveryKey]::WriteLink($copy, $Container, $Provider, $Type, $Flags, $KeySpec)
    if (!$Keyless) { $null = [Vernimp.Windows.DeliveryKey]::AddNew($other, $copy, $null) }
    $copy.Dispose()
} finally { $other.Dispose() }
'@)
                    $leafFile = Join-Path $TestDrive 'arrive.cer'
                    [IO.File]::WriteAllBytes($leafFile, $cert.RawData)
                    $shell = (Get-Process -Id $PID).Path
                    & $shell -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $script $base $personal $leafFile $fp $link.Container $link.Provider $link.Type $link.Flags $link.KeySpec ([int]$keyless)
                    if ($LASTEXITCODE -ne 0) { throw 'arrive_failed' }
                    return
                }
                $other = Open-WorkerStore $personal $true $false
                try {
                    $copy = if ($keyless) { Find-WorkerInStore $other $fp } else { [Security.Cryptography.X509Certificates.X509Certificate2]::new($cert.RawData) }
                    [Vernimp.Windows.DeliveryKey]::WriteLink($copy, $link.Container, $link.Provider, $link.Type, $link.Flags, $link.KeySpec)
                    if (!$keyless) { $null = [Vernimp.Windows.DeliveryKey]::AddNew($other, $copy, $null) }
                    $copy.Dispose()
                } finally { $other.Dispose() }
            }
            $expected = if ($readBack) { 'pfx_store_readback' } else { 'import_leaf_foreign_key' }
            { Install-WorkerPfx $pfx $password $fp $arrive $j $agentId $false $personal $intermediate } | Should -Throw -ExpectedMessage $expected
            $j.Import.had_leaf | Should -Be $keyless
            [Security.Cryptography.CngKey]::Exists($j.Import.key) | Should -BeFalse
            $store = Open-WorkerStore $personal $false $false
            $saved = Find-WorkerInStore $store $fp
            (Test-WorkerDeliveryKey $saved $link.Container $false) | Should -BeTrue
            Assert-WorkerKeyMatch $saved
        } finally {
            if ($saved) { $saved.Dispose() }
            if ($store) { $store.Dispose() }
            if ($j.Import) { Undo-WorkerPfx $j.Import $false $personal $intermediate }
            if ($first.Import) { Undo-WorkerPfx $first.Import $false $personal $intermediate }
        }
    }
    It 'does not put back a leaf that was removed after the first look: <view>' -TestCases @(
        @{ view = 'ordinary store'; snapshot = $false }
        @{ view = 'store snapshot'; snapshot = $true }
    ) {
        $first = New-ImportJournal ('removed_first_' + [int]$snapshot)
        $j = New-ImportJournal ('removed_second_' + [int]$snapshot)
        if ($snapshot) {
            Mock Open-WorkerStore { [PfxTestStore]::OpenSnapshot($Name) } -ParameterFilter { $Name -ceq $personal -and $Write -and !$Machine }
        }
        $store = $null
        try {
            Install-WorkerPfx $pfx $password $fp {} $first ('removed_first_' + [int]$snapshot) $false $personal $intermediate
            $j.Imported[$fp] = @{ Key = $first.Import.key }
            $removed = @{ Count = 0 }
            $remove = {
                if (++$removed.Count -ne 1) { return }
                $other = Open-WorkerStore $personal $true $false
                try { $copy = Find-WorkerInStore $other $fp; $other.Remove($copy); $copy.Dispose() } finally { $other.Dispose() }
            }
            { Install-WorkerPfx $pfx $password $fp $remove $j ('removed_second_' + [int]$snapshot) $false $personal $intermediate } | Should -Throw -ExpectedMessage 'pfx_concurrent_leaf'
            [Security.Cryptography.CngKey]::Exists($j.Import.key) | Should -BeFalse
            $store = Open-WorkerStore $personal $false $false
            $store.Certificates.Count | Should -Be 0
        } finally {
            if ($store) { $store.Dispose() }
            if ($j.Import) { Undo-WorkerPfx $j.Import $false $personal $intermediate }
            if ($first.Import) { Undo-WorkerPfx $first.Import $false $personal $intermediate }
            # The removed certificate no longer points at the first key, so delete it by its name.
            if ($first.Import -and [Security.Cryptography.CngKey]::Exists($first.Import.key)) { $left = Open-WorkerKey $first.Import.key $false; try { $left.Delete() } finally { $left.Dispose() } }
        }
    }
    It 'removes only the intermediate marked by the interrupted attempt' {
        $rootKey = [Security.Cryptography.RSACng]::new(2048)
        $issuerKey = [Security.Cryptography.RSACng]::new(2048)
        $rootReq = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Test root', $rootKey, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $rootReq.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true,$false,0,$true))
        $rootCert = $rootReq.CreateSelfSigned($utc.AddDays(-1),$utc.AddDays(2))
        $issuerReq = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Test intermediate', $issuerKey, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $issuerReq.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true,$false,0,$true))
        $issuer = $issuerReq.Create($rootCert,$utc.AddHours(-1),$utc.AddDays(1),[byte[]]@(2))
        $rootPublic = [Security.Cryptography.X509Certificates.X509Certificate2]::new($rootCert.RawData)
        $collection = [Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
        $collection.AddRange([Security.Cryptography.X509Certificates.X509Certificate2[]]@($cert,$issuer,$rootPublic))
        $bundle = $collection.Export('Pfx',$passwordText)
        $j = New-ImportJournal 'with_intermediate'
        $store = $null; $record = $null
        try {
            Install-WorkerPfx $bundle $password $fp {} $j 'with_intermediate' $false $personal $intermediate
            $store = Open-WorkerStore $intermediate $true $false
            $store.Certificates.Count | Should -Be 1
            $record = Find-WorkerInStore $store (Get-WorkerSha256 $issuer.RawData)
            [Vernimp.Windows.DeliveryKey]::HasMarker($record,$j.Import.key) | Should -BeTrue
            $record.Dispose(); $record = $null
            Repair-WorkerJournal (Open-WorkerJournal $j.Directory) $false $personal $intermediate
            $store.Certificates.Count | Should -Be 0
        } finally {
            if ($record) { $record.Dispose() }
            if ($store) { $store.Dispose() }
            if ($j.Import) { Undo-WorkerPfx $j.Import $false $personal $intermediate }
            [Array]::Clear($bundle,0,$bundle.Length)
            $issuer.Dispose(); $rootPublic.Dispose(); $rootCert.Dispose(); $issuerKey.Dispose(); $rootKey.Dispose()
        }
    }
    It 'stores the key as a classic exchange key when a service needs one, and undoes it from the journal' {
        $j = New-ImportJournal 'legacy_key'
        $store = $null; $leaf = $null; $private = $null
        try {
            Install-WorkerPfx $pfx $password $fp {} $j 'legacy_key' $false $personal $intermediate $true
            $store = Open-WorkerStore $personal $false $false
            $leaf = Find-WorkerInStore $store $fp
            $link = [Vernimp.Windows.DeliveryKey]::ReadLink($leaf)
            $link.Provider | Should -BeExactly 'Microsoft RSA SChannel Cryptographic Provider'
            $link.KeySpec | Should -Be 1
            Test-WorkerLegacyKeyLink $link | Should -BeTrue
            # Windows can hand out this key as a CNG key. Its file is still the one of a classic key.
            $opened = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($leaf)
            try { $name = if ($opened -is [Security.Cryptography.RSACng]) { $opened.Key.UniqueName } else { $opened.CspKeyContainerInfo.UniqueKeyContainerName } } finally { $opened.Dispose() }
            Get-WorkerKeyFile $leaf $false | Should -BeLike "*\Microsoft\Crypto\RSA\MachineKeys\$name"
            # The agent gives a right only on a key of the computer.
            { Get-WorkerKeyFile $leaf } | Should -Throw 'binding_rdp_key_provider'
            Get-WorkerKeyFolder 'Microsoft Software Key Storage Provider' | Should -BeExactly 'Microsoft\Crypto\Keys'
            { Get-WorkerKeyFolder 'Microsoft Platform Crypto Provider' } | Should -Throw 'binding_rdp_key_provider'
            Test-WorkerDeliveryKey $leaf $j.Import.key $false | Should -BeTrue
            Test-WorkerDeliveryKey $leaf 'VernimpDelivery-other' $false | Should -BeFalse
            Assert-WorkerKeyMatch $leaf
            $parameters = [Security.Cryptography.CspParameters]::new(12, $link.Provider, $j.Import.key)
            $parameters.Flags = 'UseExistingKey'; $parameters.KeyNumber = 1
            $private = [Security.Cryptography.RSACryptoServiceProvider]::new($parameters)
            $private.CspKeyContainerInfo.KeyNumber | Should -Be 'Exchange'
            { $private.ExportParameters($true) } | Should -Throw
            $private.Dispose(); $private = $null
            # The journal row has no field for the provider, so an older agent still reads it.
            $again = Open-WorkerJournal $j.Directory
            Repair-WorkerJournal $again $false $personal $intermediate
            [Vernimp.Windows.DeliveryKey]::DeleteLegacy($j.Import.key, $false) | Should -BeFalse
            $j.Import = $null
        } finally {
            foreach ($item in @($private, $leaf, $store)) { if ($null -ne $item) { $item.Dispose() } }
            if ($j.Import) { Undo-WorkerPfx $j.Import $false $personal $intermediate }
        }
    }
    It 'sets the permissions of a classic key container before the key is in it' {
        $name = 'VernimpDelivery-' + [Guid]::NewGuid().ToString('N')
        $flags = [Security.Cryptography.X509Certificates.X509KeyStorageFlags]'EphemeralKeySet, Exportable'
        $ephemeral = Open-WorkerPfx $pfx $password $flags
        $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $sd = [Security.AccessControl.RawSecurityDescriptor]::new("D:P(A;;GA;;;$me)")
        $dacl = [byte[]]::new($sd.BinaryLength); $sd.GetBinaryForm($dacl, 0)
        try {
            [Vernimp.Windows.DeliveryKey]::PersistLegacy($ephemeral[0], $name, $false, $dacl)
            { [Vernimp.Windows.DeliveryKey]::PersistLegacy($ephemeral[0], $name, $false, $dacl) } | Should -Throw
            $parameters = [Security.Cryptography.CspParameters]::new(12, [Vernimp.Windows.DeliveryKey]::LegacyProvider, $name)
            $parameters.Flags = 'UseExistingKey'
            $private = [Security.Cryptography.RSACryptoServiceProvider]::new($parameters)
            $file = Join-Path $env:APPDATA ('Microsoft\Crypto\RSA\' + $me + '\' + $private.CspKeyContainerInfo.UniqueKeyContainerName)
            $private.Dispose()
            @((Get-Acl -LiteralPath $file).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value }) | Should -Be @($me)
        } finally {
            foreach ($item in $ephemeral) { $item.Dispose() }
            [Vernimp.Windows.DeliveryKey]::DeleteLegacy($name, $false) | Should -BeTrue
        }
    }
    It 'imports a certificate without an RSA key for the other services when one of them needs a classic key' {
        $ec = [Security.Cryptography.ECDsaCng]::new(256); $ecCert = $null; $ecBytes = $null; $store = $null; $leaf = $null
        $j = New-ImportJournal 'legacy_ec'
        try {
            $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=localhost', $ec, [Security.Cryptography.HashAlgorithmName]::SHA256)
            $ecCert = $request.CreateSelfSigned($utc.AddMinutes(-5), $utc.AddDays(1))
            $ecBytes = $ecCert.Export('Pfx', $passwordText)
            Install-WorkerPfx $ecBytes $password (Get-WorkerSha256 $ecCert.RawData) {} $j 'legacy_ec' $false $personal $intermediate $true
            $store = Open-WorkerStore $personal $false $false
            $leaf = Find-WorkerInStore $store (Get-WorkerSha256 $ecCert.RawData)
            [Vernimp.Windows.DeliveryKey]::ReadLink($leaf).Provider | Should -BeExactly 'Microsoft Software Key Storage Provider'
            Test-WorkerClassicKey $leaf | Should -BeFalse
            Assert-WorkerKeyMatch $leaf
        } finally {
            foreach ($item in @($leaf, $store)) { if ($null -ne $item) { $item.Dispose() } }
            if ($j.Import) { Undo-WorkerPfx $j.Import $false $personal $intermediate }
            if ($ecBytes) { [Array]::Clear($ecBytes, 0, $ecBytes.Length) }
            if ($ecCert) { $ecCert.Dispose() }
            $ec.Dispose()
        }
    }
    It 'stores the matching private key without granting export permission' {
        $j = New-ImportJournal 'installed'
        Install-WorkerPfx $pfx $password $fp {} $j 'installed' $false $personal $intermediate
        $store = Open-WorkerStore $personal $false $false
        try {
            $leaf = Find-WorkerCertificate $store.Certificates $fp
            try {
                $leaf.HasPrivateKey | Should -BeTrue
                { Assert-WorkerPriorHash @($leaf) $leaf.GetCertHash() $fp } | Should -Not -Throw
                { Assert-WorkerPriorHash @($leaf) $leaf.GetCertHash() ('0' * 64) } | Should -Throw -ExpectedMessage 'binding_previous_mismatch'
                $privateKey = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($leaf)
                try { { $privateKey.ExportParameters($true) } | Should -Throw } finally { $privateKey.Dispose() }
            } finally { $leaf.Dispose() }
        } finally { $store.Dispose() }
    }
}
