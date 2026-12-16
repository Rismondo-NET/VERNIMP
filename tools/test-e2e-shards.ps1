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
    Assert-WorkerCoverage ($argsForPlan + @{ Parallel = $true })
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
