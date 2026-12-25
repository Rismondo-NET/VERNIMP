BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Wire.ps1"
    . "$base/State.ps1"
    . "$base/Windows.ps1"
    Initialize-WorkerTls
    $privateStatic = [Reflection.BindingFlags]'Static, NonPublic'
    function New-WorkerNameTestCertificate([string] $Cn, [string[]] $San = @()) {
        $key = [Security.Cryptography.RSA]::Create(2048)
        try {
            $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
                "CN=$Cn", $key, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
            if ($San.Count) {
                $names = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
                foreach ($name in $San) { $names.AddDnsName($name) }
                $request.CertificateExtensions.Add($names.Build())
            }
            return $request.CreateSelfSigned([DateTimeOffset]'2020-01-01', [DateTimeOffset]'2050-01-01')
        } finally { $key.Dispose() }
    }
}

Describe 'Windows target native readers' {
    It 'reads when a registry key was last written, and never takes a missing key for an old one' {
        # Read only. Windows itself writes this key at each installation, so its time is known roughly.
        $path = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $stamp = Get-WorkerRegistryStamp $path
        $stamp | Should -BeOfType [string]
        $stamp | Should -MatchExactly '\A[1-9][0-9]{17}\z'
        [DateTime]::FromFileTimeUtc([long]$stamp).Year | Should -BeGreaterThan 2014
        { Get-WorkerRegistryStamp 'SOFTWARE\Vernimp-Test-Missing-Key' } | Should -Throw 'operation_failed'
    }

    It 'requires an exact DC DNS SAN if a DNS SAN is present and accepts any matching SAN' {
        $leaf = New-WorkerNameTestCertificate 'cn.lab.example' @('*.wild.lab.example', 'DC.lab.example', 'second.lab.example')
        try {
            [Vernimp.Windows.DirectoryCertificate]::NamesDomainController($leaf, 'dc.lab.example') | Should -BeTrue
            [Vernimp.Windows.DirectoryCertificate]::NamesDomainController($leaf, 'second.lab.example') | Should -BeTrue
            [Vernimp.Windows.DirectoryCertificate]::NamesDomainController($leaf, 'cn.lab.example') | Should -BeFalse
            [Vernimp.Windows.DirectoryCertificate]::NamesDomainController($leaf, 'dc.wild.lab.example') | Should -BeFalse
        } finally { $leaf.Dispose() }
    }

    It 'allows the previous LDAPS leaf by its exact common name without an EKU only on rollback' {
        $leaf = New-WorkerNameTestCertificate 'dc.lab.example'
        try {
            [Vernimp.Windows.DirectoryCertificate]::NamesDomainController($leaf, 'dc.lab.example') | Should -BeTrue
            { Assert-WorkerLdapsName $leaf 'dc.lab.example' $true } | Should -Not -Throw
            { Assert-WorkerLdapsName $leaf 'dc.lab.example' } | Should -Throw '*binding_certificate_usage*'
        } finally { $leaf.Dispose() }
    }

    It 'opens the fixed local NTDS service store with the <access> flags and duplicates the native handle' -ForEach @(
        @{ access = 'read-only existing'; write = $false; flags = 0x5c000 }
        @{ access = 'write'; write = $true; flags = 0x50000 }
    ) {
        if (!('Vernimp.Test.NtdsStoreOpen' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace Vernimp.Test {
    public static class NtdsStoreOpen {
        [DllImport("crypt32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern IntPtr CertOpenStore(IntPtr provider, uint encoding, IntPtr crypt, uint flags, string name);

        public static X509Store Open(Type directoryCertificate, bool write, uint expectedFlags) {
            Func<IntPtr, uint, IntPtr, uint, string, IntPtr> open = (provider, encoding, crypt, flags, name) => {
                if (provider.ToInt64() != 10 || encoding != 0 || crypt != IntPtr.Zero || flags != expectedFlags || name != @"NTDS\My")
                    throw new InvalidOperationException("unexpected NTDS store name or flags");
                // Return a disposable real CryptoAPI handle without accessing a Windows service store.
                return CertOpenStore(new IntPtr(2), 0, IntPtr.Zero, 0, null); // CERT_STORE_PROV_MEMORY
            };
            MethodInfo method = directoryCertificate.GetMethod("OpenNtdsPersonalWith", BindingFlags.Static | BindingFlags.NonPublic);
            return (X509Store)method.Invoke(null, new object[] { write, open });
        }
    }
}
'@
        }
        $store = [Vernimp.Test.NtdsStoreOpen]::Open([Vernimp.Windows.DirectoryCertificate], $write, $flags)
        try { $store.Certificates.Count | Should -Be 0 } finally { $store.Dispose() }
    }

    It 'decodes the <mode> enumeration buffer without querying the host HTTP.sys registrations' -ForEach @(
        @{ mode = 'sni'; kind = 5; layout = 'SniSet'; name = 'SNI.lab.example'; port = 1443 }
        @{ mode = 'ccs'; kind = 6; layout = 'CcsSet'; name = ''; port = 2443 }
    ) {
        $marshal = [Runtime.InteropServices.Marshal]
        $native = [Vernimp.Windows.HttpSys]
        $record = $native.GetNestedType($layout, [Reflection.BindingFlags]::NonPublic)
        $inlineSize = $marshal::SizeOf([type]$record)
        $nameBytes = [Text.Encoding]::Unicode.GetBytes($name + [char]0)
        $size = $inlineSize + $nameBytes.Length
        $data = $marshal::AllocHGlobal($size)
        try {
            $marshal::Copy([byte[]]::new($size), 0, $data, $size)
            $marshal::WriteInt16($data, 0, 2)
            $marshal::WriteByte($data, 2, [byte]($port -shr 8))
            $marshal::WriteByte($data, 3, [byte]($port -band 255))
            if ($mode -ceq 'sni') {
                $key = $native.GetNestedType('SniKey', [Reflection.BindingFlags]::NonPublic)
                $hostOffset = $marshal::OffsetOf($key, 'Host').ToInt32()
                $trailing = [IntPtr]::Add($data, $inlineSize)
                $marshal::Copy($nameBytes, 0, $trailing, $nameBytes.Length)
                $marshal::WriteIntPtr($data, $hostOffset, $trailing)
            }
            $read = $native.GetMethod('DecodeEndpoint', $privateStatic)
            $entry = $read.Invoke($null, @([int]$kind, $data, [int]$size))
            $entry.Found | Should -BeTrue
            $entry.Mode | Should -BeExactly $mode
            $entry.Name | Should -BeExactly $name
            $entry.Port | Should -Be $port
        } finally { $marshal::FreeHGlobal($data) }
    }

    It 'decodes the URL reservation <url> without querying the reservations of this computer' -ForEach @(
        @{ url = 'https://+:8172/'; port = 8172 }
        @{ url = 'https://*:443/ReportServer/'; port = 443 }
        @{ url = 'http://reports.example.test:80/Reports/'; port = 80 }
        @{ url = 'https://[2001:db8::7]:8443/a:9/'; port = 8443 }
        @{ url = 'https://+/'; port = 0 }
        @{ url = 'https://+:70000/'; port = 0 }
        @{ url = 'not a url'; port = 0 }
    ) {
        $marshal = [Runtime.InteropServices.Marshal]
        $native = [Vernimp.Windows.HttpSys]
        $record = $native.GetNestedType('UrlSet', [Reflection.BindingFlags]::NonPublic)
        $inline = $marshal::SizeOf([type]$record)
        $sddl = 'D:(A;;GX;;;S-1-5-80-1-2-3-4-5)'
        $first = [Text.Encoding]::Unicode.GetBytes($url + [char]0); $second = [Text.Encoding]::Unicode.GetBytes($sddl + [char]0)
        $size = $inline + $first.Length + $second.Length
        $data = $marshal::AllocHGlobal($size)
        try {
            $marshal::Copy([byte[]]::new($size), 0, $data, $size)
            $marshal::Copy($first, 0, [IntPtr]::Add($data, $inline), $first.Length)
            $marshal::Copy($second, 0, [IntPtr]::Add($data, $inline + $first.Length), $second.Length)
            $marshal::WriteIntPtr($data, $marshal::OffsetOf($record, 'Prefix').ToInt32(), [IntPtr]::Add($data, $inline))
            $marshal::WriteIntPtr($data, $marshal::OffsetOf($record, 'Sddl').ToInt32(), [IntPtr]::Add($data, $inline + $first.Length))
            $read = $native.GetMethod('DecodeUrl', $privateStatic)
            if ($port -eq 0) { { $read.Invoke($null, @($data, [int]$size)) } | Should -Throw; return }
            $found = $read.Invoke($null, @($data, [int]$size))
            $found.Url | Should -BeExactly $url
            $found.Port | Should -Be $port
            $found.Sddl | Should -BeExactly $sddl
            # A string that does not end inside the buffer is refused, not read past it.
            { $read.Invoke($null, @($data, [int]($size - 2))) } | Should -Throw
        } finally { $marshal::FreeHGlobal($data) }
    }
}
