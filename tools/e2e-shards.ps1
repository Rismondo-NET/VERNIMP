#Requires -Version 7.0
<#
.SYNOPSIS
  Discover and verify the e2e test shards, then run all or one of them.
.DESCRIPTION
  -Plan writes the shard matrix for GitHub Actions without running tests.
  -ShardIndex runs one shard (one-based). -Parallel runs the shards in
  separate Go processes. -WorkersPerShard splits each CI job into independent
  Go processes. Linux runs with the race detector.
  -TimingLog reads verbose Go logs, or the logs of all E2E jobs of one or more
  CI runs, one file per job, and prints new weights.
  -ReplayLog sums recorded durations per planned worker without running tests.
#>
[CmdletBinding(DefaultParameterSetName = 'All')]
param(
    [ValidateRange(1, 256)]
    [int] $ShardCount = 4,
    [ValidateRange(1, 3)]
    [int] $WorkersPerShard = 1,
    [Parameter(Mandatory, ParameterSetName = 'Plan')]
    [switch] $Plan,
    [Parameter(Mandatory, ParameterSetName = 'Timings')]
    [string[]] $TimingLog,
    [Parameter(Mandatory, ParameterSetName = 'Replay')]
    [string[]] $ReplayLog,
    [Parameter(Mandatory, ParameterSetName = 'One')]
    [ValidateRange(1, 256)]
    [int] $ShardIndex,
    [Parameter(ParameterSetName = 'All')]
    [switch] $Parallel
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$root = Split-Path -Parent $PSScriptRoot
$package = './internal/e2e'
# All checkouts share the compiled packages: see tools/check.ps1.
$goFlags = @('-trimpath')
# Budgets per shard. The suite grows with every package; at 517 tests one race
# shard of three needed just over 20 minutes on the shared runner host, and at
# about 670 tests (2026-12-11) two of three race shards ran past 35 minutes.
$timeout = '20m'
if ($IsLinux) {
    $env:CGO_ENABLED = '1'
    # Keep these flags equal to tools/check.ps1, which explains the second one.
    $goFlags += '-race', '-gcflags=modernc.org/...=-d=checkptr=0'
    $timeout = '60m'
}

if ($ShardIndex -gt $ShardCount) {
    throw "Shard $ShardIndex is outside the configured range 1..$ShardCount."
}

# A filter inherited via go env can silently omit tests. tools/check.ps1 has the
# same check, but CI calls this script directly.
$effective = go env GOFLAGS 2>$null
if ($LASTEXITCODE -ne 0 -or "$effective" -cmatch '(?:^|[\s"''])--?(?:test\.)?(?:skip|run|list|short|failfast|bench|fuzz)(?:=|[\s"'']|$)') {
    throw 'Full QA requires unfiltered Go test selection.'
}

# One fresh binary per invocation. Compiling separately in every worker
# needlessly competes with the running tests for memory and CPU. The tests are
# listed from the binary that runs.
$runs = !$Plan -and !$TimingLog -and !$ReplayLog
$buildDir = $null
$binary = $null
trap {
    if ($buildDir -and (Test-Path -LiteralPath $buildDir.FullName)) { $buildDir.Delete($true) }
    break
}
$phase = [Diagnostics.Stopwatch]::StartNew()
if ($runs -and $env:VERNIMP_LOCAL_QA_FAST -ceq '1') {
    $buildDir = [IO.Directory]::CreateTempSubdirectory('vernimp-e2e-')
    $binary = Join-Path $buildDir.FullName 'e2e.test.exe'
    go -C $root test -c @goFlags -o $binary $package
    if ($LASTEXITCODE -ne 0) { throw 'Could not build the e2e test binary.' }
    Write-Host "E2E compile: $($phase.ElapsedMilliseconds) ms"
}
Push-Location -LiteralPath $root
try {
    $listing = if ($binary) { @(& $binary '-test.list=.*') } else { @(go test @goFlags -count=1 -list '.*' $package) }
    if ($LASTEXITCODE -ne 0) {
        throw "Could not list e2e tests (exit $LASTEXITCODE)."
    }
}
finally {
    Pop-Location
}

# Include examples with output and fuzz seed tests, which also run in go test.
# Benchmarks require -bench and are outside the regular test suite. Anything else
# in the list is an error, and so is a list without the line that ends it. The
# binary has no such line and reports by its exit code.
$tests = [Collections.Generic.List[string]]::new()
$complete = [bool]$binary
foreach ($line in $listing) {
    if ($line -cmatch '^(Benchmark\w*|E2E peak RSS: [0-9]+ KiB)$') { continue }
    if (!$complete -and $line -cmatch '^ok\s+\S+/internal/e2e\s+[0-9.]+s$') { $complete = $true; continue }
    if ($line -cnotmatch '^(Test|Example|Fuzz)\w*$' -or ($complete -and !$binary)) { throw "Unexpected line in the e2e test list: $line" }
    $tests.Add($line)
}
if (!$complete) { throw 'Incomplete list of e2e tests.' }
$workerCount = $ShardCount * $WorkersPerShard
if ($tests.Count -lt $workerCount) {
    throw "Discovered $($tests.Count) e2e tests for $workerCount workers. Each worker needs at least one test."
}
$unique = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($test in $tests) {
    if (!$unique.Add($test)) { throw "Go listed e2e test '$test' more than once." }
}

if ($TimingLog -or $ReplayLog) {
    # Never use log text to select tests. Accept one top-level pass per name
    # in the current inventory, including the time spent in its subtests.
    $elapsed = [Collections.Generic.Dictionary[string,double]]::new([StringComparer]::Ordinal)
    $times = [Collections.Generic.Dictionary[string,Collections.Generic.List[double]]]::new([StringComparer]::Ordinal)
    foreach ($file in ($TimingLog ?? $ReplayLog)) {
        $seconds = [Collections.Generic.Dictionary[string,double]]::new([StringComparer]::Ordinal)
        foreach ($line in (Get-Content -LiteralPath $file)) {
            # GitHub puts the time before each line.
            $line = $line -creplace '^\d{4}-\d\d-\d\dT[\d:.]+Z '
            if ($line -cmatch '^\s*--- (FAIL|SKIP): |^FAIL(?:\s|$)') { throw 'Failed or skipped e2e timings.' }
            if ($line -cmatch '^--- PASS: (\w+) \(([0-9.]+)s\)$') {
                $name = $Matches[1]
                if (!$unique.Contains($name)) { throw "Unexpected timing for $name." }
                if ($seconds.ContainsKey($name) -or ($ReplayLog -and $times.ContainsKey($name))) { throw "Duplicate timing for $name." }
                $seconds[$name] = [double]$Matches[2]
            }
        }
        if (!$seconds.Count) { throw "No timings in $file." }
        # One CI machine can take twice as long as another. For weights, count
        # in typical tests of the same machine instead of seconds.
        $unit = 1.0
        if ($TimingLog) { $unit = @($seconds.Values | Sort-Object)[[Math]::Floor($seconds.Count / 2)] }
        if (!$unit) { throw 'Cannot estimate the typical test duration.' }
        foreach ($name in $seconds.Keys) {
            if (!$times.ContainsKey($name)) { $times[$name] = [Collections.Generic.List[double]]::new() }
            $times[$name].Add($seconds[$name] / $unit)
        }
    }
    foreach ($name in $times.Keys) { $elapsed.Add($name, ($times[$name] | Measure-Object -Average).Average) }
    $untimed = @($tests | Where-Object { !$elapsed.ContainsKey($_) })
    if ($untimed -and $ReplayLog) { throw 'Incomplete e2e timings.' }
    # A test that is newer than the runs still runs. It counts as a typical one.
    # So many of them mean that the log of a job is missing.
    if ($untimed.Count -gt $tests.Count / 10) { throw "No time for $($untimed.Count) of $($tests.Count) tests. Pass the logs of all jobs." }
    if ($untimed) { Write-Warning "No time for $($untimed.Count) of $($tests.Count) tests: $($untimed -join ', ')" }
}
if ($TimingLog) {
    $long = [Math]::Ceiling($tests.Count / 10)
    $ranked = @($elapsed.GetEnumerator() | Sort-Object -Descending -Property Value,Key)
    $typical = ($ranked[$long..($ranked.Count - 1)] | Measure-Object Value -Average).Average
    if (!$typical) { throw 'Cannot estimate the typical test duration.' }
    $updated = [ordered]@{}
    foreach ($entry in ($ranked[0..($long - 1)] | Sort-Object Key)) {
        $updated[$entry.Key] = [Math]::Clamp([int]($entry.Value / $typical), 2, 1000)
    }
    $updated | ConvertTo-Json
    return
}

# Schedule the long cases first. Timings are hints only: stale entries cannot
# add a test, and every new test has weight one. Hash order breaks ties so
# related cases still spread across processes.
$weights = Get-Content -Raw -LiteralPath "$PSScriptRoot/e2e-weights.json" | ConvertFrom-Json -AsHashtable
foreach ($weight in $weights.Values) {
    if ($weight -isnot [long] -or $weight -lt 1 -or $weight -gt 1000) {
        throw 'E2E weights must be integers between 1 and 1000.'
    }
}
$sha = [Security.Cryptography.SHA256]::Create()
$ordered = [string[]] $tests.Clone()
try {
    $hashes = [string[]] @($ordered | ForEach-Object {
        [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($_)))
    })
}
finally {
    $sha.Dispose()
}
[Array]::Sort($hashes, $ordered, [StringComparer]::Ordinal)
$ordered = @($ordered | Sort-Object -Stable -Descending -Property { $weights[$_] ?? 1L })
$workers = @(1..$workerCount | ForEach-Object {
    [pscustomobject]@{
        Index = (($_ - 1) % $ShardCount) + 1
        Worker = $_
        Cost = 0
        Names = [Collections.Generic.List[string]]::new()
    }
})
# newWalkSite builds eight installations once per process. Keep related
# walks in one process so they reuse those closed source files. Each walk
# still populates and opens its own two tenants. Only group discovered tests,
# and leave enough independent assignments for even a very large matrix.
$walks = @(
    ,@('TestTenantWalkAdministratorInFirst', 'TestTenantWalkBothInFirst', 'TestTenantWalkReachesEveryRoute')
    ,@('TestTenantWalkAdministratorInSecond', 'TestTenantWalkBothInSecond', 'TestTenantWalkTools')
    ,@('TestTenantWalkMembersInFirst', 'TestTenantWalkMembersInSecond')
)
$batches = [hashtable]::new([StringComparer]::Ordinal)
$remaining = $tests.Count
foreach ($group in $walks) {
    $present = @($ordered | Where-Object { $_ -cin $group })
    if ($present.Count -lt 2 -or $remaining - $present.Count + 1 -lt $workerCount) { continue }
    $remaining -= $present.Count - 1
    # Assign all members when the heaviest one comes up.
    foreach ($name in $present) { $batches[$name] = @() }
    $batches[$present[0]] = $present
}
foreach ($test in $ordered) {
    $next = $workers[0]
    foreach ($worker in $workers) {
        if ($worker.Cost -lt $next.Cost) { $next = $worker }
    }
    foreach ($name in ($batches[$test] ?? @($test))) {
        $next.Names.Add($name)
        $next.Cost += $weights[$name] ?? 1L
    }
}
# Check the assignments against the original listing before making the Go
# filters. This also catches repeats within one shard and extraneous tests.
$assigned = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($shard in $workers) {
    foreach ($test in $shard.Names) {
        if (!$unique.Contains($test)) { throw "E2E shard coverage: unexpected test '$test'." }
        if (!$assigned.Add($test)) { throw "E2E shard coverage: '$test' is assigned more than once." }
    }
}
$missing = @($tests | Where-Object { !$assigned.Contains($_) })
if ($missing.Count -gt 0) {
    throw "E2E shard coverage: unassigned tests: $($missing -join ', ')."
}
Write-Host "E2E shard coverage: all $($tests.Count) tests assigned exactly once across $ShardCount shards ($workerCount workers)."
if ($Plan) {
    @{ shard = @(1..$ShardCount); count = @($ShardCount); workers = @($WorkersPerShard) } | ConvertTo-Json -Compress
    return
}
if ($ReplayLog) {
    foreach ($worker in $workers) {
        $seconds = 0.0
        foreach ($name in $worker.Names) { $seconds += $elapsed[$name] }
        [pscustomobject]@{
            Shard = $worker.Index
            Worker = $worker.Worker
            Tests = $worker.Names.Count
            RecordedSeconds = [Math]::Round($seconds, 3)
        }
    }
    return
}

$selected = @($workers | Where-Object { !$ShardIndex -or $_.Index -eq $ShardIndex })
$expected = if ($ShardIndex) { $WorkersPerShard } else { $workerCount }
if ($selected.Count -ne $expected) { throw "Expected $expected workers, selected $($selected.Count)." }
$throttle = if ($Parallel) { $workerCount } else { $WorkersPerShard }
if ($IsLinux) {
    $cpuStart = [long[]]((Get-Content -LiteralPath /proc/stat -TotalCount 1) -split '\s+' | Select-Object -Skip 1 -First 8)
}
Write-Host ('Phase compile and list: {0:n0} s' -f $phase.Elapsed.TotalSeconds)
$phase.Restart()
try {
    $results = @($selected | ForEach-Object -ThrottleLimit $throttle -Parallel {
        $ErrorActionPreference = 'Stop'
        $PSNativeCommandUseErrorActionPreference = $false
        Set-Location -LiteralPath $using:root
        $shard = $_
        $totalShards = $using:ShardCount
        $flags = $using:goFlags
        $label = "E2E shard $($shard.Index)/$totalShards, worker $($shard.Worker) ($($shard.Names.Count) tests)"
        $names = $shard.Names | ForEach-Object { [regex]::Escape($_) }
        $pattern = '^(' + ($names -join '|') + ')$'
        Write-Host "== $label"
        $watch = [Diagnostics.Stopwatch]::StartNew()
        if ($using:binary) {
            # Match go test's working directory. Count top-level pass events from
            # the Go test protocol, including examples and fuzz seed tests.
            Set-Location -LiteralPath (Join-Path $using:root 'internal/e2e')
            $pending = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            foreach ($name in $shard.Names) { $null = $pending.Add($name) }
            $invalid = $false
            $passed = $false
            $diagnostics = [Collections.Generic.Queue[string]]::new()
            $durations = @{}
            go tool test2json -t $using:binary '-test.v=test2json' '-test.paniconexit0' '-test.count=1' "-test.timeout=$using:timeout" "-test.run=$pattern" |
                ForEach-Object {
                    $event = $_ | ConvertFrom-Json -AsHashtable
                    if ($event.Action -in 'fail', 'skip') { $invalid = $true }
                    if ($event.Action -eq 'pass') {
                        if (!$event.Test) { $passed = $true }
                        elseif ($event.Test -notlike '*/*' -and !$pending.Remove($event.Test)) {
                            Write-Host "Unexpected or repeated test: $($event.Test)"
                            $invalid = $true
                        }
                        elseif ($event.Test -notlike '*/*') {
                            $durations[$event.Test] = [double]$event.Elapsed
                        }
                    }
                    if (!$event.Test -and $event.Output -cmatch '^E2E peak RSS: ([0-9]+) KiB\s*$') {
                        Write-Host "$label peak RSS: $($Matches[1]) KiB"
                    }
                    if ($event.Output -and $event.Output -cnotmatch '^(=== |\s*--- PASS:|PASS$)') {
                        if ($diagnostics.Count -ge 200) { $null = $diagnostics.Dequeue() }
                        $diagnostics.Enqueue($event.Output.TrimEnd())
                    }
                }
            $code = $LASTEXITCODE
            $slowest = @($durations.GetEnumerator() | Sort-Object Value -Descending)
            foreach ($slow in ($slowest | Select-Object -First 3)) {
                Write-Host "$label slow test: $($slow.Key) $($slow.Value) s"
            }
            # For -TimingLog: the time of every test, as go test -v prints it.
            Write-Host (($slowest | ForEach-Object {
                [string]::Format([Globalization.CultureInfo]::InvariantCulture, '--- PASS: {0} ({1:0.00}s)', $_.Key, $_.Value)
            }) -join "`n")
            if ($code -ne 0 -or !$passed -or $invalid -or $pending.Count) {
                foreach ($line in $diagnostics) { Write-Host $line }
                Write-Host "$label incomplete or invalid. Missing: $($pending -join ', ')"
                $code = 1
            }
        }
        else {
            go test @flags -count=1 -timeout $using:timeout -run $pattern $using:package 2>&1 |
                ForEach-Object { Write-Host $_ }
            $code = $LASTEXITCODE
        }
        Write-Host ('   {0} finished in {1:n1} s (exit {2})' -f $label, $watch.Elapsed.TotalSeconds, $code)
        $code
    })
    Write-Host ('Phase tests: {0:n0} s' -f $phase.Elapsed.TotalSeconds)
    if ($IsLinux) {
        # Show whether a runner has room for another worker.
        $ticks = [long[]]((Get-Content -LiteralPath /proc/stat -TotalCount 1) -split '\s+' | Select-Object -Skip 1 -First 8)
        $busy = 1 - ($ticks[3] + $ticks[4] - $cpuStart[3] - $cpuStart[4]) / [Math]::Max(1, ($ticks | Measure-Object -Sum).Sum - ($cpuStart | Measure-Object -Sum).Sum)
        Write-Host ('CPU busy: {0:p0} of {1} processors' -f $busy, [Environment]::ProcessorCount)
    }
}
finally {
    if ($buildDir) { $buildDir.Delete($true) }
}
if ($results.Count -ne @($selected).Count -or @($results | Where-Object { $_ -ne 0 }).Count -gt 0) {
    throw 'One or more e2e shards failed.'
}
