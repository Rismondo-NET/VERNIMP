#Requires -Version 7.0
# Exercise the real Go filters and exit propagation in an isolated tiny module.
$ErrorActionPreference = 'Stop'
$root = [IO.Directory]::CreateTempSubdirectory('vernimp-shards-').FullName
try {
    $pkg = (New-Item -ItemType Directory -Path "$root/internal/e2e" -Force).FullName
    $tools = (New-Item -ItemType Directory -Path "$root/tools").FullName
    $script = Join-Path $tools 'e2e-shards.ps1'
    Copy-Item -LiteralPath "$PSScriptRoot/e2e-shards.ps1" -Destination $script
    Set-Content -LiteralPath "$root/go.mod" -Value "module example.test/shards`ngo 1.24"
    $tests = 1..13 | ForEach-Object { "func TestCase$_(t *testing.T) { mark(t) }" }
    $source = @'
package e2e
import ("fmt"; "os"; "testing"; "strings")
func TestMain(m *testing.M) {
    if _, err := os.Stat("empty-run"); err == nil {
        for _, arg := range os.Args {
            if strings.HasPrefix(arg, "-test.run") { os.Exit(0) }
        }
    }
    code := m.Run()
    fmt.Println("E2E peak RSS: 1234 KiB")
    os.Exit(code)
}
func mark(t *testing.T) {
    if err := os.Mkdir(t.Name(), 0700); err != nil { t.Fatal(err) }
}
'@
    Set-Content -LiteralPath "$pkg/shards_test.go" -Value (@($source) + $tests)
    $log = Join-Path $root 'timings.log'
    $lines = 1..13 | ForEach-Object { "--- PASS: TestCase$_ (1.00s)" }
    $lines[0] = '--- PASS: TestCase1 (100.00s)'
    $lines[1] = '--- PASS: TestCase2 (4.00s)'
    Set-Content -LiteralPath $log -Value $lines
    $weights = & $script -TimingLog $log | ConvertFrom-Json -AsHashtable
    if ($weights.Count -ne 2 -or $weights.TestCase1 -ne 100 -or $weights.TestCase2 -ne 4) {
        throw 'Unexpected timing weights.'
    }
    # Two runs, each on a slow and a fast machine. TestCase13 came after both of
    # them and TestCase12 after the first. None of this must show in the weights.
    $jobs = foreach ($run in 1, 2) {
        foreach ($job in @{ Speed = 1; Cases = 1, 3, 4, 5, 6, 7 }, @{ Speed = 10; Cases = 2, 8, 9, 10, 11, 12, 13 }) {
            $file = Join-Path $root "run$run-$($job.Speed).log"
            Set-Content -LiteralPath $file -Value ($job.Cases | Where-Object { $_ -le 10 + $run } | ForEach-Object {
                '--- PASS: TestCase{0} ({1}.00s)' -f $_, ($job.Speed * ($_ -eq 1 ? 100 : $_ -eq 2 ? 4 : 1))
            })
            $file
        }
    }
    $combined = & $script -TimingLog $jobs -WarningVariable untimed -WarningAction SilentlyContinue | ConvertFrom-Json -AsHashtable
    if ($combined.Count -ne 2 -or $combined.TestCase1 -ne 100 -or $combined.TestCase2 -ne 4) {
        throw 'The speed of a machine changed the weights.'
    }
    if ("$untimed" -cne 'No time for 1 of 13 tests: TestCase13') { throw 'A test without a time was not named.' }
    $empty = Join-Path $root 'empty.log'
    Set-Content -LiteralPath $empty -Value 'no test ran'
    foreach ($case in @{ Logs = $jobs[0, 2]; Error = 'No time for * Pass the logs of all jobs.' }, @{ Logs = @($jobs) + $empty; Error = 'No timings in *' }) {
        $caught = ''
        try { $null = & $script -TimingLog $case.Logs } catch { $caught = $_.Exception.Message }
        if ($caught -cnotlike $case.Error) { throw "Incomplete logs gave '$caught'." }
    }
    $weights.TestRemoved = 200
    $weights | ConvertTo-Json | Set-Content -LiteralPath "$tools/e2e-weights.json"
    $argsForPlan = @{ ShardCount = 3; WorkersPerShard = 2 }
    # The validation sample must change the reported time without moving
    # TestCase1 from its position in the plan or counting subtests twice.
    $secondLog = Join-Path $root 'validation.log'
    Set-Content -LiteralPath $log -Value $lines[1..12]
    Set-Content -LiteralPath $secondLog -Value @(
        '--- PASS: TestCase1 (3.25s)'
        '    --- PASS: TestCase1/subtest (1.00s)'
    )
    $replay = @(& $script -ReplayLog $log,$secondLog @argsForPlan)
    if (($replay.Shard -join ',') -ne '1,2,3,1,2,3' -or
        ($replay.Worker -join ',') -ne '1,2,3,4,5,6' -or
        ($replay | Measure-Object Tests -Sum).Sum -ne 13 -or
        ($replay | Measure-Object RecordedSeconds -Sum).Sum -ne 18.25 -or
        $replay[0].RecordedSeconds -ne 3.25 -or (Test-Path -LiteralPath "$pkg/TestCase1")) {
        throw 'Unexpected timing replay or replay ran a test.'
    }
    $badLogs = @{
        'Incomplete e2e timings.' = $lines[1..12]
        'Duplicate timing for TestCase1.' = $lines + $lines[0]
        'Unexpected timing for TestRemoved.' = $lines + '--- PASS: TestRemoved (2.00s)'
        'Failed or skipped e2e timings.' = $lines + '    --- SKIP: TestCase1/subtest (0.00s)'
    }
    foreach ($message in $badLogs.Keys) {
        Set-Content -LiteralPath $log -Value $badLogs[$message]
        try {
            & $script -ReplayLog $log @argsForPlan
            throw 'Invalid replay log accepted.'
        }
        catch {
            if ($_.Exception.Message -cne $message) { throw }
        }
    }
    $plan = & $script -Plan @argsForPlan | ConvertFrom-Json
    if (($plan.shard -join ',') -ne '1,2,3' -or ($plan.count -join ',') -ne '3' -or
        ($plan.workers -join ',') -ne '2') { throw 'Unexpected e2e matrix.' }
    foreach ($index in $plan.shard) {
        & $script -ShardIndex $index @argsForPlan
        if ($index -eq 1 -and !(Test-Path -LiteralPath "$pkg/TestCase1")) {
            throw 'The longest test was not assigned first.'
        }
    }
    function Assert-WorkerCoverage([hashtable] $Run) {
        # A duplicate fails Mkdir. A missing test leaves no marker.
        foreach ($i in 1..13) {
            if (!(Test-Path -LiteralPath "$pkg/TestCase$i" -PathType Container)) {
                throw "TestCase$i was not run."
            }
        }
        # Leave one marker and verify that one failed worker fails the run.
        foreach ($i in 2..13) { [IO.Directory]::Delete("$pkg/TestCase$i") }
        $failed = $false
        try { & $script @Run 6>$null }
        catch {
            if ($_.Exception.Message -ne 'One or more e2e shards failed.') { throw }
            $failed = $true
        }
        if (!$failed) { throw 'An e2e worker failure was ignored.' }
        foreach ($i in 1..13) { [IO.Directory]::Delete("$pkg/TestCase$i") }
    }
    Assert-WorkerCoverage @{ ShardCount = 1; ShardIndex = 1; WorkersPerShard = 2 }
    $diagnostics = @(& $script -Parallel @argsForPlan 6>&1)
    if ($env:VERNIMP_LOCAL_QA_FAST -ceq '1') {
        if (@($diagnostics -match 'E2E compile: [0-9]+ ms').Count -ne 1 -or
            @($diagnostics -match 'peak RSS: 1234 KiB').Count -ne 6 -or
            @($diagnostics -match 'slow test: TestCase').Count -lt 6) {
            throw 'Missing E2E timing or memory evidence.'
        }
    }
    if ($env:VERNIMP_LOCAL_QA_FAST -ceq '1') {
        # The log of a CI run gives the same weights, with its time stamps.
        $printed = @("$($diagnostics -join "`n")" -split "`n" -cmatch '^--- PASS: TestCase')
        if ($printed.Count -ne 13) { throw 'Missing the time of a test.' }
        Set-Content -LiteralPath $log -Value ($lines | ForEach-Object { "2026-01-02T03:04:05.1234567Z $_" })
        $again = & $script -TimingLog $log | ConvertFrom-Json -AsHashtable
        if ($again.Count -ne 2 -or $again.TestCase1 -ne 100) { throw 'Unexpected weights from a CI log.' }
    }
    Assert-WorkerCoverage ($argsForPlan + @{ Parallel = $true })
    # A filter from outside or a listing with foreign lines must stop every run.
    $flags = $env:GOFLAGS
    foreach ($filter in '-run=TestCase1', '-short', '"-test.skip=TestCase1"') {
        $env:GOFLAGS = $filter
        try { & $script -Parallel @argsForPlan 6>$null 2>$null; $message = 'accepted' }
        catch { $message = $_.Exception.Message }
        finally { $env:GOFLAGS = $flags }
        if ($message -cne 'Full QA requires unfiltered Go test selection.') { throw "Filter ${filter}: $message" }
    }
    $main = Get-Content -Raw -LiteralPath "$pkg/shards_test.go"
    # The two walks share a fixture when possible. A missing third member
    # must not be invented, and a matrix with one test per worker still fits.
    $pair = $main.Replace('TestCase2(', 'TestTenantWalkBothInSecond(').Replace('TestCase3(', 'TestTenantWalkTools(')
    Set-Content -LiteralPath "$pkg/shards_test.go" -Value $pair
    Set-Content -LiteralPath $log -Value ($lines -replace 'TestCase2 ', 'TestTenantWalkBothInSecond ' -replace 'TestCase3 ', 'TestTenantWalkTools ')
    $paired = @(& $script -ReplayLog $log -ShardCount 12)
    $separate = @(& $script -ReplayLog $log -ShardCount 13)
    if (@($paired | Where-Object { $_.Tests -eq 2 -and $_.RecordedSeconds -eq 5 }).Count -ne 1 -or
        @($separate | Where-Object { $_.Tests -ne 1 }).Count) {
        throw 'Unexpected assignment of tenant walks.'
    }
    foreach ($fault in @{ 'fmt.Println("stray output")' = 'Unexpected line in the e2e test list: stray output'; 'os.Exit(3)' = 'Could not list e2e tests*' }.GetEnumerator()) {
        Set-Content -LiteralPath "$pkg/shards_test.go" -Value $main.Replace('code := m.Run()', "$($fault.Key); code := m.Run()")
        try { & $script -Parallel @argsForPlan 6>$null 2>$null; $message = 'accepted' }
        catch { $message = $_.Exception.Message }
        if ($message -cnotlike $fault.Value) { throw "Faulty test list: $message" }
    }
    Set-Content -LiteralPath "$pkg/shards_test.go" -Value $main
    if ($env:VERNIMP_LOCAL_QA_FAST -ceq '1') {
        # A zero exit without pass events must not count as coverage.
        Set-Content -LiteralPath "$pkg/empty-run" -Value 'test'
        $rejected = $false
        try { & $script -Parallel @argsForPlan 6>$null }
        catch {
            if ($_.Exception.Message -ne 'One or more e2e shards failed.') { throw }
            $rejected = $true
        }
        if (!$rejected) { throw 'An empty test run was accepted.' }
    }
}
finally {
    [IO.Directory]::Delete($root, $true)
}
