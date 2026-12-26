#Requires -Version 5.1
# The worker's one clock waits in bounded chunks, also for fractional seconds, and the report
# retry loop that waits on it ends before the lease does. Start-Sleep is mocked and every
# clock here is a counter: nothing sleeps, nothing spins. Each mock fails fast after a fixed
# number of calls, so a regression that would hang fails within milliseconds instead.

BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Clock.ps1"
    . "$base/Wire.ps1"
    . "$base/Windows.ps1"
    . "$base/Agent.ps1"
    . "$base/State.ps1"
    Initialize-WorkerTls
    $script:FixedUtc = [datetime]::new(2026, 12, 14, 0, 0, 0, [DateTimeKind]::Utc)
    # A clock whose time moves only when the code under test waits on it.
    function New-CountingClock([double] $Start, [int] $Cap = 200) {
        $state = @{ Now = $Start; Waits = [Collections.Generic.List[double]]::new(); Cap = $Cap }
        return @{
            State = $state
            Elapsed = { $state.Now }.GetNewClosure()
            Utc = { $script:FixedUtc }
            Wait = {
                param([double] $Seconds)
                $state.Waits.Add($Seconds)
                if ($state.Waits.Count -gt $state.Cap) { throw 'wait_cap_exceeded' }
                $state.Now += $Seconds
            }.GetNewClosure()
        }
    }
}

Describe 'Clock.Wait with fractional seconds' {
    BeforeEach {
        $script:slept = [Collections.Generic.List[int]]::new()
        Mock Start-Sleep {
            $script:slept.Add($Milliseconds)
            if ($script:slept.Count -gt 64) { throw 'wait_cap_exceeded' }
        }
    }
    It 'waits <Seconds> s as chunks of at most 60 s, each rounded up to a whole millisecond' -ForEach @(
        @{ Seconds = 0.0004; Expected = @(1) }
        @{ Seconds = 0.1; Expected = @(100) }
        @{ Seconds = 0.5; Expected = @(500) }
        @{ Seconds = 1.25; Expected = @(1250) }
        @{ Seconds = 2.0000001; Expected = @(2001) }
        @{ Seconds = 59.9999; Expected = @(60000) }
        @{ Seconds = 60.0; Expected = @(60000) }
        @{ Seconds = 60.0001; Expected = @(60000, 1) }
        @{ Seconds = 120.5; Expected = @(60000, 60000, 500) }
        @{ Seconds = 3599.75; Expected = @(@(60000) * 59 + @(59750)) }
    ) {
        & (New-WorkerClock).Wait $Seconds
        @($script:slept) | Should -Be $Expected
        ($script:slept | Measure-Object -Sum).Sum | Should -BeGreaterOrEqual (1000 * $Seconds)
        ($script:slept | Measure-Object -Sum).Sum | Should -BeLessThan (1000 * $Seconds + $Expected.Count)
        Should -Invoke Start-Sleep -Times $Expected.Count -Exactly
    }
    It 'does not wait for <Seconds> s' -ForEach @(
        @{ Seconds = 0.0 }, @{ Seconds = -0.5 }, @{ Seconds = -60.0 }, @{ Seconds = [double]::NaN }
    ) {
        & (New-WorkerClock).Wait $Seconds
        Should -Invoke Start-Sleep -Times 0 -Exactly
    }
}

Describe 'Report retries on a counting clock' {
    BeforeEach {
        Mock Write-WorkerLog {}
        Mock Start-Sleep { throw 'real sleep reached' }
        # Larger than any report the worker or the server accepts (131072 bytes).
        $script:oversized = '{"id":"op_x","lease":"l","status":"ok","result":{"x":"' + ('a' * 131072) + '"}}'
    }
    It 'never waits less than 2 s between attempts, whatever the failure count and Retry-After' {
        Mock Get-Random { $Minimum }
        foreach ($failures in 0..12) {
            foreach ($retryAfter in @(0, 1, 2, 7)) {
                Get-WorkerRetryDelay $failures $retryAfter | Should -BeGreaterOrEqual 2
            }
        }
        Mock Get-Random { $Maximum - 1 }
        $longest = foreach ($failures in 1..12) { Get-WorkerRetryDelay $failures 0 }
        $longest | Should -Be @(4, 8, 16, 32, 64, 128, 256, 290, 290, 290, 290, 290)
        Get-WorkerRetryDelay 1 45 | Should -Be 45
    }
    It 'waits longer after each poll that the server is too busy for, and as long as it says' {
        Mock Get-Random { $Maximum - 1 }
        Mock Invoke-WorkerRequest { @{ Status = 429; RetryAfter = $script:retryAfter } }
        $context = New-WorkerContext $TestDrive $null $null (New-CountingClock 0)
        $context.Client = @{ NotAfter = [DateTime]::MaxValue }
        $loop = @{ Failures = 0; Auth = 0; Suspended = $false; ModeInvalid = $false }
        $waits = foreach ($script:retryAfter in @(1, 1, 60, 1, 1)) {
            try { Invoke-WorkerCycle $context $null $null; throw 'a refused poll was accepted' }
            catch { Get-WorkerFailureDelay $context $loop $_.Exception.Message }
        }
        $waits | Should -Be @(4, 8, 60, 32, 64)
        Should -Invoke Write-WorkerLog -Times 0 -Exactly
    }
    It 'asks a server that does not answer again within 16 seconds, and one that fails later each time' {
        Mock Get-Random { $Maximum - 1 }
        Mock Invoke-WorkerRequest { if ($null -eq $script:status) { throw 'transport' }; @{ Status = $script:status; RetryAfter = 60 } }
        $context = New-WorkerContext $TestDrive $null $null (New-CountingClock 0)
        $context.Client = @{ NotAfter = [DateTime]::MaxValue }
        $loop = @{ Failures = 0; Auth = 0; Suspended = $false; ModeInvalid = $false }
        $waits = foreach ($script:status in @($null, $null, $null, $null, $null, 503, 503, 503, 503, $null)) {
            try { Invoke-WorkerCycle $context $null $null; throw 'a failed poll was accepted' }
            catch { Get-WorkerFailureDelay $context $loop $_.Exception.Message }
        }
        $waits | Should -Be @(4, 8, 16, 16, 16, 60, 64, 128, 256, 16)
    }
    It 'gives up on a body the size gate refuses before the deadline at <Deadline> s, starting at <Start> s' -ForEach @(
        @{ Start = 0.0; Deadline = 118.0 }
        @{ Start = 0.3; Deadline = 117.85 }
        @{ Start = 5.05; Deadline = 6.1 }
        @{ Start = 0.0; Deadline = 0.15 }
        @{ Start = 10.0; Deadline = 10.1 }
    ) {
        $clock = New-CountingClock $Start
        $context = New-WorkerContext $TestDrive $null $null $clock
        # No client identity: the request is refused locally and never reaches a connection.
        Send-WorkerReport $context $script:oversized $Deadline | Should -BeFalse
        $clock.State.Now | Should -BeLessThan $Deadline
        foreach ($w in $clock.State.Waits) { $w | Should -BeGreaterOrEqual 2 }
        # Each attempt is followed by at most one wait, and the waits fit the lease.
        $clock.State.Waits.Count | Should -BeLessOrEqual ([Math]::Ceiling(($Deadline - $Start) / 2))
        Should -Invoke Write-WorkerLog -Times 1 -Exactly -ParameterFilter { $Code -ceq 'report_unknown' }
        Should -Invoke Start-Sleep -Times 0 -Exactly
    }
    It 'ends with fractional retry delays of <Delay> s before the deadline' -ForEach @(
        @{ Delay = 0.25 }, @{ Delay = 0.1 }, @{ Delay = 0.3333 }
    ) {
        $script:delay = $Delay
        Mock Get-WorkerRetryDelay { $script:delay }
        $clock = New-CountingClock 0.3
        $context = New-WorkerContext $TestDrive $null $null $clock
        Send-WorkerReport $context $script:oversized 6.85 | Should -BeFalse
        $clock.State.Now | Should -BeLessThan 6.85
        $clock.State.Waits.Count | Should -BeGreaterThan 0
        $clock.State.Waits.Count | Should -BeLessOrEqual ([Math]::Ceiling((6.85 - 0.3) / $Delay))
        Should -Invoke Start-Sleep -Times 0 -Exactly
    }
}
