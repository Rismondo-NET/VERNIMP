#Requires -Version 5.1
# The optional display names of an explicit inspection fill exactly what both fixed limits leave
# free: the report body (131072 UTF-8 bytes, Wire.ps1 and the server) and the journal row that holds
# it (131072 characters a line, Open-WorkerJournal, envelope included). Only names are shed, and only
# as many as needed. In memory only: no store, journal file,
# network or clock is touched.
BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Clock.ps1"
    . "$base/Wire.ps1"
    . "$base/Windows.ps1"
    . "$base/Agent.ps1"
    . "$base/State.ps1"
    $script:Clock = @{ Elapsed = { 0.0 }; Utc = { throw 'unexpected_utc' }; Wait = { throw 'unexpected_wait' } }
    $script:Lease = @{ id = 'op_' + ('x' * 77); lease = 'l' * 80 }

    # 40 leaves and one discovery use whose place is sized so that $Room bytes stay free in the body.
    function New-FitResult([int] $Room) {
        $certificates = @(for ($i = 0; $i -lt 40; $i++) { @{ fingerprint = ('{0:x64}' -f $i).Substring(0, 64); not_after = '2027-03-01T12:00:00.0000000Z' } })
        $result = @{ certificates = $certificates; bindings = @(); discovery = @{ coverage = @{ personal_store = 'read' }; uses = @(@{ provider = 'iis'; place = '' }) } }
        $free = Get-WorkerReportSize $script:Lease $result
        $result.discovery.uses[0].place = 'p' * ($free.Bytes - $Room)
        return $result
    }
    function Get-Leaves($Result) {
        $leaves = @{}
        foreach ($entry in $Result.certificates) { $leaves[$entry.fingerprint] = $entry.fingerprint }
        return $leaves
    }
    function Get-Added($Result) { return @($Result.certificates | Where-Object { $_.ContainsKey('details') }) }
    function Get-DetailText($Details) { return ',"details":' + (ConvertTo-Json -InputObject $Details -Compress) }
}

Describe 'Inventory details within the report and journal limits' {
    It 'stops at the journal line when the names are ASCII: the row carries the envelope' {
        Mock Get-WorkerCertificateDetails { [ordered]@{ name = 'web.example.test ' + $Certificate.Substring(0, 40) } }
        $result = New-FitResult 2000
        Add-WorkerInventoryDetails $script:Lease $result (Get-Leaves $result) $script:Clock 1000
        $added = @(Get-Added $result)
        $added.Count | Should -BeGreaterThan 0
        $added.Count | Should -BeLessThan 40
        $free = Get-WorkerReportSize $script:Lease $result
        $free.Bytes | Should -BeGreaterOrEqual 0
        $free.Chars | Should -BeGreaterOrEqual 0
        # The next name would have fitted the body, but not the journal line: nothing more was shed.
        $next = Get-DetailText (Get-WorkerCertificateDetails $result.certificates[$added.Count].fingerprint)
        $script:WorkerUtf8.GetByteCount($next) | Should -BeLessOrEqual $free.Bytes
        $next.Length | Should -BeGreaterThan $free.Chars
        # Required content stays: every leaf with fingerprint and expiry, and the discovery use.
        @($result.certificates).Count | Should -Be 40
        foreach ($entry in $result.certificates) { $entry.fingerprint.Length | Should -Be 64; $entry.not_after | Should -Not -BeNullOrEmpty }
        @($result.discovery.uses).Count | Should -Be 1
    }

    It 'stops at the body when the names take two bytes a letter' {
        Mock Get-WorkerCertificateDetails { [ordered]@{ name = [regex]::Unescape('\u00e4' * 60); issuer = [regex]::Unescape('\u0151' * 60) } }
        $result = New-FitResult 3000
        Add-WorkerInventoryDetails $script:Lease $result (Get-Leaves $result) $script:Clock 1000
        $added = @(Get-Added $result)
        $added.Count | Should -BeGreaterThan 0
        $added.Count | Should -BeLessThan 40
        $free = Get-WorkerReportSize $script:Lease $result
        $free.Bytes | Should -BeGreaterOrEqual 0
        $free.Chars | Should -BeGreaterOrEqual 0
        $next = Get-DetailText (Get-WorkerCertificateDetails $result.certificates[$added.Count].fingerprint)
        $next.Length | Should -BeLessOrEqual $free.Chars
        $script:WorkerUtf8.GetByteCount($next) | Should -BeGreaterThan $free.Bytes
    }

    It 'adds every name when both limits leave room, within the 32768-byte budget' {
        Mock Get-WorkerCertificateDetails { [ordered]@{ name = 'a' } }
        $result = New-FitResult 60000
        Add-WorkerInventoryDetails $script:Lease $result (Get-Leaves $result) $script:Clock 1000
        @(Get-Added $result).Count | Should -Be 40
    }

    It 'takes names off from the end when the measured sum disagrees, and keeps the rest' {
        Mock Get-WorkerCertificateDetails { [ordered]@{ name = 'n' } }
        $result = New-FitResult 60000
        $script:Reads = 0
        Mock Get-WorkerReportSize {
            $script:Reads++
            # First: the free space; second: a read-back that is one byte over; then within.
            if ($script:Reads -eq 1) { return @{ Bytes = 60000; Chars = 60000 } }
            if ($script:Reads -eq 2) { return @{ Bytes = -1; Chars = 10 } }
            if ($script:Reads -gt 4) { throw 'too_many_reads' }
            return @{ Bytes = 5; Chars = 5 }
        }
        Add-WorkerInventoryDetails $script:Lease $result (Get-Leaves $result) $script:Clock 1000
        $added = @(Get-Added $result)
        $added.Count | Should -Be 39
        $result.certificates[39].ContainsKey('details') | Should -BeFalse
        $script:Reads | Should -Be 3
    }

    It 'adds no names when the lease is about to end' {
        Mock Get-WorkerCertificateDetails { throw 'must not read details' }
        $result = New-FitResult 60000
        $late = @{ Elapsed = { 990.0 }; Utc = { throw 'unexpected_utc' }; Wait = { throw 'unexpected_wait' } }
        Add-WorkerInventoryDetails $script:Lease $result (Get-Leaves $result) $late 1000
        @(Get-Added $result).Count | Should -Be 0
    }
}
