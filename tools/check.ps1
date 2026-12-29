#Requires -Version 7.0
<#
.SYNOPSIS
  The one check entry point, used locally and in CI.
.DESCRIPTION
  Formatting, module tidiness, build, vet, the repository rules (one clock, no
  skipped tests, architecture), then the Go suite with its duration. Locally,
  this runs all end-to-end shards (use -E2EParallel to run them concurrently).
  The race detector needs cgo and runs on Linux (CI, or this script under WSL).
  CI splits this script into jobs. -Preflight runs what needs no package suite,
  once. The jobs of -PackageSuite only test: "other" takes every package without
  groups, "grouped" takes one part of the groups.
#>
[CmdletBinding(DefaultParameterSetName = 'Local')]
param(
    [Parameter(ParameterSetName = 'Local')]
    [ValidateRange(1, 256)]
    [int] $E2EShardCount,
    [Parameter(ParameterSetName = 'Local')]
    [switch] $E2EParallel,
    [Parameter(Mandatory, ParameterSetName = 'Matrix')]
    [switch] $E2EInMatrix,
    [Parameter(Mandatory, ParameterSetName = 'Hosted')]
    [ValidateSet('other', 'grouped')]
    [string] $PackageSuite,
    [Parameter(ParameterSetName = 'Hosted')]
    [int] $PackageJob,
    [Parameter(ParameterSetName = 'Hosted')]
    [int] $PackageJobs,
    [Parameter(Mandatory, ParameterSetName = 'Preflight')]
    [switch] $Preflight
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$bundled = Join-Path $root '.tools/go/bin'
if ($IsWindows -and (Test-Path (Join-Path $bundled 'go.exe'))) {
    $env:PATH = $bundled + [System.IO.Path]::PathSeparator + $env:PATH
}

$total = [System.Diagnostics.Stopwatch]::StartNew()

# Show whether a runner has room for more tests at once.
function Get-CpuTicks {
    if (!$IsLinux) { return }
    $ticks = [long[]]((Get-Content -LiteralPath /proc/stat -TotalCount 1) -split '\s+' | Select-Object -Skip 1 -First 8)
    return @{ Total = ($ticks | Measure-Object -Sum).Sum; Idle = $ticks[3] + $ticks[4] }
}
$cpuStart = Get-CpuTicks
function Write-CpuUse {
    if (!$IsLinux) { return }
    $now = Get-CpuTicks
    $busy = 1 - ($now.Idle - $cpuStart.Idle) / [Math]::Max(1, $now.Total - $cpuStart.Total)
    Write-Host ('CPU busy: {0:p0} of {1} processors' -f $busy, [Environment]::ProcessorCount)
}

function Invoke-Step {
    param([string] $Name, [scriptblock] $Command)
    Write-Host "== $Name"
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    & $Command
    if ($LASTEXITCODE -ne 0) {
        Write-Host "FAILED: $Name (exit $LASTEXITCODE)"
        exit 1
    }
    Write-Host ('   ok in {0:n1} s' -f $watch.Elapsed.TotalSeconds)
}

Invoke-Step 'go version' { go version }

# A filter inherited via go env can silently omit a child while the
# containing test passes. Check the effective setting before any test.
Invoke-Step 'unfiltered Go tests' {
    $script:effective = go env GOFLAGS 2>$null
    if ($LASTEXITCODE -ne 0 -or "$effective" -cmatch '(?:^|[\s"''])--?(?:test\.)?(?:skip|run|list|short|failfast|bench|fuzz)(?:=|[\s"'']|$)') {
        throw 'Full QA requires unfiltered Go test selection.'
    }
}

# Without -trimpath, the folder of the checkout is part of every compiled
# package, and a new worktree compiles all of them again. With it, all checkouts
# share the build cache. The scripts and tests started from here inherit it.
$previousGoFlags = $env:GOFLAGS
try {
$env:GOFLAGS = "$effective -trimpath".Trim()

# In CI these steps run once, in a job of their own beside the tests.
$hosted = $PSCmdlet.ParameterSetName -eq 'Hosted'
if (!$hosted) {
Invoke-Step 'format' {
    $unformatted = @(gofmt -l cmd internal worker tools/winres)
    if ($LASTEXITCODE -eq 0 -and $unformatted.Count -gt 0) {
        $unformatted | ForEach-Object { Write-Host "not gofmt-formatted: $_" }
        $global:LASTEXITCODE = 1
    }
}

Invoke-Step 'modules are tidy' { go mod tidy -diff }
Invoke-Step 'build' { go build ./... }
Invoke-Step 'vet' { go vet ./... }
if (!$Preflight) {
    # In CI the rules run once, with the race detector, among the other packages.
    Invoke-Step 'repository rules (clock, no-skip, architecture)' { go test ./internal/archtest/ -count=1 }
}
Invoke-Step 'release packager bridge argument' {
    & (Join-Path $PSScriptRoot 'test-package-bridge.ps1')
    $global:LASTEXITCODE = 0
}
Invoke-Step 'e2e worker coverage and failure propagation' {
    & (Join-Path $PSScriptRoot 'test-e2e-shards.ps1')
    $global:LASTEXITCODE = 0
}
Invoke-Step 'CI change classification' { node tools/test-ci-changes.mjs }
Invoke-Step 'CI gate checks every job result' {
    & (Join-Path $PSScriptRoot 'test-ci-gate.ps1')
    $global:LASTEXITCODE = 0
}
if ($IsLinux) {
    Invoke-Step 'release check refuses a commit without a full run' { bash tools/test-release-check.sh }
}
Invoke-Step 'check restores Go flags' {
    & (Join-Path $PSScriptRoot 'test-check-goflags.ps1')
    $global:LASTEXITCODE = 0
}
}

# Split only at top-level names. Every listed test must run exactly once.
# Go discovers subtests dynamically, so validate all observed run/pass pairs.
$testGroups = [ordered]@{
    app = @(
        # Each migration scenario starts real child processes. Bound the work
        # per race run even while the end-to-end workers share the host.
        '^TestSplitFlipWorker$'
        '^TestSplitFlipRefusals$'
        '^TestSplit(OriginalProcessExit|ConfirmInterruption)$'
        '^TestSplitCoordinatorRestart$'
        '^Test(SplitTerminalProcessExit|PrepareLocalConversion|PrepareTenantSource)$'
        '^TestSplit'
        # These kill, recover or convert whole installations.
        '^TestConvertedErasure$'
        '^Test(AdminRecovery|Crash)'
        '^Test(Convert|Conversion|EveryConversion)'
        '^TestRestore'
        '^Test(InstallationBackup|InstallationCopy|TenantErasure)'
        '^Test(Tenant|Supervised)'
    )
    splitrecovery = @('^Test\w*(Projection|Flip)')
    authn = @('^TestSplitSAMLGuestViewerSession', '^TestSplitSAMLGuestViewer', '^TestSplitSAMLGuest')
    store = @('^Test\w*Split\w*SAML', '^Test\w*Split\w*(Projection|Inactive|Access|Authority|Inventory|Users)', '^Test\w*Split')
    # One group each. They are here because one of them alone would hold up the
    # job of the other packages.
    backup = @()
    updater = @()
    customer = @()
    lifecycle = @()
    notify = @()
    vernimpd = @('^TestServe', '^Test(Supervisor|Daemon|Settings)')
}
$packagePaths = @{ vernimpd = 'cmd/vernimpd'; customer = 'internal/reports/customer' } # all others are in internal

# Seconds of each group in a Linux race run, the mean of green CI runs. They
# decide the order and the split over the CI jobs, never which tests run. Every
# group prints its time and its slowest tests. CONTRIBUTING.md says how to renew
# the numbers. Two lanes take the next group whenever one finishes.
$groupSeconds = [ordered]@{
    'app/1' = 194; 'app/2' = 424; 'app/3' = 284; 'app/4' = 275; 'app/5' = 400; 'app/6' = 786; 'app/7' = 338; 'app/8' = 486; 'app/9' = 421; 'app/10' = 450; 'app/11' = 473; 'app/12' = 376; 'app/13' = 617
    'splitrecovery/1' = 24; 'splitrecovery/2' = 61
    'authn/1' = 271; 'authn/2' = 265; 'authn/3' = 182; 'authn/4' = 209
    'store/1' = 221; 'store/2' = 99; 'store/3' = 311; 'store/4' = 476
    'backup/1' = 632; 'updater/1' = 434
    'customer/1' = 403; 'lifecycle/1' = 369; 'notify/1' = 360
    'vernimpd/1' = 172; 'vernimpd/2' = 134; 'vernimpd/3' = 91
}
$groupQueue = [string[]]@($groupSeconds.Keys | Sort-Object -Stable -Descending { $groupSeconds[$_] })

# Only report a top-level name from the selected inventory. Subtest names,
# assertion text and child output can contain private fixture values.
function Get-GroupFailure([string] $Package, [string[]] $Names, [string[]] $Lines) {
    $reason = 'command'
    $failed = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($line in $Lines) {
        try { $item = ConvertFrom-Json -AsHashtable -InputObject $line -ErrorAction Stop }
        catch { continue }
        if ($item -isnot [Collections.IDictionary] -or $item.Package -cne $Package) { continue }
        if ($item.Action -ceq 'fail' -and $item.Test -is [string]) {
            $null = $failed.Add($item.Test.Split('/')[0])
        }
        if ($item.Action -cne 'output' -or $item.Output -isnot [string]) { continue }
        if ($item.Output -cmatch 'WARNING:\s+DATA RACE') { $reason = 'race' }
        elseif ($reason -eq 'command' -and $item.Output -cmatch 'context deadline exceeded') { $reason = 'deadline' }
        elseif ($reason -eq 'command' -and $item.Output -cmatch 'writer missed boundary') { $reason = 'child exchange' }
    }
    $known = @($Names | Where-Object { $failed.Contains($_) })
    if (!$known.Count) { return $reason }
    return "$reason ($($known -join ', '))"
}

# Enumerate a package once. Every listed name belongs to exactly one group.
function Get-GoTestPlan([string] $Component) {
    $flags = @('-count=1', '-timeout=20m')
    if ($IsLinux) {
        # -race also turns on Go's unsafe-pointer checks. In the SQLite driver and
        # its C runtime (all modernc.org modules) they cost more than half of a
        # migration test's CPU time. Turn them off there. Keep the whole pattern:
        # the driver spans several modules. Race detection stays on everywhere.
        $flags += '-race', '-gcflags=modernc.org/...=-d=checkptr=0'
        # Two groups run at once. Two tests each load a runner with four CPUs.
        if ($env:VERNIMP_LOCAL_QA_FAST -ceq '1') { $flags += '-parallel=2' }
    }
    $path = $packagePaths[$Component] ?? "internal/$Component"
    $package = "./$path"
    $name = go list $package 2>$null
    if ($LASTEXITCODE -ne 0 -or @($name).Count -ne 1 -or $name -cnotlike "*/$path") { throw 'Cannot identify the Go package.' }
    $listing = @(go test @flags -list '.*' $package 2>$null)
    if ($LASTEXITCODE -ne 0) { throw 'Cannot enumerate Go tests.' }
    $all = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    # First match wins. Always include a final group for the remaining tests.
    $rules = $testGroups[$Component]
    $groups = [Collections.Generic.List[object]]::new()
    for ($i = 0; $i -le $rules.Count; $i++) {
        $groups.Add([Collections.Generic.List[string]]::new())
    }
    $footer = '^ok\s+' + [regex]::Escape($name) + '\s+\d+(?:\.\d+)?s$'
    $complete = $false
    foreach ($test in $listing) {
        if ($complete) { throw 'Trailing Go inventory entry.' }
        if ($test -cmatch $footer) { $complete = $true; continue }
        if ($test -cmatch '^Benchmark\w*$') { continue }
        if ($test -cnotmatch '^(Test|Example|Fuzz)\w*$' -or !$all.Add($test)) {
            throw 'Unexpected or duplicate entry in the Go inventory.'
        }
        $i = 0
        while ($i -lt $rules.Count -and $test -cnotmatch $rules[$i]) { $i++ }
        $groups[$i].Add($test)
    }
    if (!$complete) { throw 'Incomplete Go inventory.' }
    $sets = [Collections.Generic.List[string[]]]::new()
    foreach ($group in $groups) {
        if (!$group.Count) { throw 'Empty Go test group.' }
        $sets.Add($group.ToArray())
    }
    return @{ Component = $Component; Package = $package; Name = "$name"; Flags = $flags; Groups = $sets.ToArray() }
}

# Run one group of a plan. Output: every name that passed, subtests included.
function Invoke-GoTestGroup([hashtable] $Plan, [int] $Ordinal) {
    $Component = $Plan.Component
    $name = $Plan.Name
    $flags = $Plan.Flags
    $count = $Plan.Groups.Count
    if ($Ordinal -lt 1 -or $Ordinal -gt $count) { throw 'Unknown Go test group.' }
    $group = $Plan.Groups[$Ordinal - 1]
    Write-Host "$Component group $Ordinal/$count starting ($($group.Count) tests)."
    $pattern = '^(' + ($group -join '|') + ')$'
    $pending = [Collections.Generic.HashSet[string]]::new([string[]]$group, [StringComparer]::Ordinal)
    $running = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $paused = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $passed = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $finished = $false
    $events = 0
    $times = [Collections.Generic.List[object]]::new()
    $started = $false
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    $lines = @(go test @flags -json -run $pattern $Plan.Package 2>$null)
    $timer.Stop()
    if ($LASTEXITCODE -ne 0) {
        # Never print arbitrary test output from the event stream.
        $failure = Get-GroupFailure $name $group $lines
        Write-Host "$Component group $Ordinal/$count failed after $($timer.ElapsedMilliseconds) ms: $failure"
        if ($lines -cmatch '"Output"\s*:\s*"panic: test timed out after ') {
            throw 'Go test group reached its time limit.'
        }
        throw 'Go test command failed.'
    }
    foreach ($line in $lines) {
        try { $item = ConvertFrom-Json -AsHashtable -InputObject $line -ErrorAction Stop }
        catch { throw 'Malformed Go test event.' }
        $id = $item.Test
        if ($item.Package -cne $name -or $finished -or $item.Action -cnotin 'start','run','pause','cont','output','pass','attr' -or
            $item.Output -cmatch 'WARNING:\s+DATA RACE') {
            throw 'Unexpected Go event or test failure.'
        }
        if ($item.Action -ceq 'start') {
            if ($started -or $id) { throw 'Invalid Go package start.' }
            $started = $true
        } elseif (!$started) {
            throw 'Missing Go package start.'
        } elseif ($id) {
            if ($item.Action -ceq 'run' -and (!$pending.Contains($id.Split('/')[0]) -or !$running.Add($id) -or $passed.Contains($id))) {
                throw 'Unexpected Go test.'
            }
            if (($item.Action -ceq 'pause' -and (!$running.Contains($id) -or !$paused.Add($id))) -or
                ($item.Action -ceq 'cont' -and !$paused.Remove($id)) -or
                ($item.Action -ceq 'pass' -and $paused.Contains($id))) {
                throw 'Invalid Go test pause or continuation.'
            }
            if ($item.Action -ceq 'pass') {
                if (!$running.Remove($id) -or !$passed.Add($id)) { throw 'Unexpected Go PASS.' }
                if (!$id.Contains('/')) {
                    if (!$pending.Remove($id)) { throw 'Unassigned Go test.' }
                    $times.Add([pscustomobject]@{ Name = $id; Seconds = [double]$item.Elapsed })
                }
                $events++
            }
        } elseif ($item.Action -ceq 'pass') {
            $finished = $true
        } elseif ($item.Action -cne 'output') {
            throw 'Go test name missing.'
        }
    }
    if (!$finished -or $pending.Count -or $running.Count) { throw 'Incomplete Go test group.' }
    Write-Host "$Component group $Ordinal/$count passed, $events including subtests in $($timer.ElapsedMilliseconds) ms."
    foreach ($time in ($times | Sort-Object -Descending Seconds | Select-Object -First 20 | Where-Object Seconds -GE 2)) {
        Write-Host ('   {0} {1:n1} s' -f $time.Name, $time.Seconds)
    }
    $passed
}

function Assert-CompletedPackages([string[]] $Expected, [object[]] $Completed) {
    $pending = [Collections.Generic.HashSet[string]]::new($Expected, [StringComparer]::Ordinal)
    if (!$pending.Count -or $pending.Count -ne $Expected.Count) { throw 'Invalid package plan.' }
    foreach ($item in $Completed) {
        if ($item -isnot [string] -or !$pending.Remove($item)) { throw 'Unexpected package result.' }
    }
    if ($pending.Count) { throw 'Incomplete package results.' }
}

# Each group of each package ran once, and every listed name passed in it.
# A terminated runspace can leave its peers running, so a missing result fails.
# -Keys limits this to the groups of one CI job.
function Assert-GroupedCoverage([object[]] $Plans, [object[]] $Results, [string[]] $Keys) {
    if (!$Keys) {
        $Keys = @(foreach ($plan in $Plans) {
            for ($i = 1; $i -le $plan.Groups.Count; $i++) { "$($plan.Component)/$i" }
        })
    }
    $done = [Collections.Generic.List[object]]::new()
    foreach ($result in $Results) { $done.Add($result.Key) }
    Assert-CompletedPackages $Keys $done.ToArray()
    foreach ($plan in $Plans) {
        $prefix = "$($plan.Component)/"
        $all = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        for ($i = 1; $i -le $plan.Groups.Count; $i++) {
            if ("$prefix$i" -cin $Keys) { foreach ($test in $plan.Groups[$i - 1]) { $null = $all.Add($test) } }
        }
        $passed = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($result in $Results) {
            if (!$result.Key.StartsWith($prefix, [StringComparison]::Ordinal)) { continue }
            foreach ($id in $result.Passed) {
                if ($id -isnot [string] -or !$all.Contains($id.Split('/')[0]) -or !$passed.Add($id)) {
                    throw 'Unexpected Go PASS.'
                }
            }
        }
        if (!$passed.IsSupersetOf($all)) { throw 'Incomplete Go test coverage.' }
        $names = [string[]]@($passed)
        [Array]::Sort($names, [StringComparer]::Ordinal)
        $bytes = [Text.Encoding]::UTF8.GetBytes(($names -join "`n") + "`n")
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $hash = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '') }
        finally { $sha.Dispose() }
        Write-Host "$($plan.Component) coverage verified for $($all.Count) tests, $($passed.Count) including subtests. SHA256 $hash"
    }
}

# The queue names every group of every package once, and nothing else.
function Assert-GroupQueue {
    $keys = [Collections.Generic.List[string]]::new()
    foreach ($component in $testGroups.Keys) {
        for ($i = 1; $i -le $testGroups[$component].Count + 1; $i++) { $keys.Add("$component/$i") }
    }
    try { Assert-CompletedPackages $keys.ToArray() ([object[]]$groupQueue) }
    catch { throw 'Invalid group queue.' }
}

# Spread the groups over the CI jobs, longest first, each to the job with the
# least work so far. Every group belongs to exactly one job.
function Get-HostedGroups([int] $Jobs) {
    Assert-GroupQueue
    if ($Jobs -lt 1 -or $Jobs -gt $groupQueue.Count) { throw 'Unexpected Go package matrix.' }
    $parts = @(1..$Jobs | ForEach-Object { [pscustomobject]@{ Seconds = 0; Keys = [Collections.Generic.List[string]]::new() } })
    foreach ($key in $groupQueue) {
        $next = $parts[0]
        foreach ($part in $parts) { if ($part.Seconds -lt $next.Seconds) { $next = $part } }
        $next.Keys.Add($key)
        $next.Seconds += $groupSeconds[$key]
    }
    Assert-CompletedPackages $groupQueue @(foreach ($part in $parts) { $part.Keys })
    return $parts
}

# Run the groups of one package in order, for the synthetic checks.
function Invoke-GroupedGoTests([string] $Component) {
    $plan = Get-GoTestPlan $Component
    $results = @(for ($i = 1; $i -le $plan.Groups.Count; $i++) {
        [pscustomobject]@{ Key = "$Component/$i"; Passed = [string[]]@(Invoke-GoTestGroup $plan $i) }
    })
    Assert-GroupedCoverage @($plan) $results
}

# -Queue selects the groups of one CI job.
function Invoke-GoGroupBatch([string] $Root, [int] $PackageLimit, [string[]] $Queue = $groupQueue) {
    Assert-GroupQueue
    $components = [string[]]@($testGroups.Keys | Where-Object { $Queue -clike "$_/*" })
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $limit = [Math]::Min(2, $PackageLimit)
    # Each worker gets its own functions from this script. Only these fixed
    # function bodies are parsed, never test output or package names.
    $failureBody = ${function:Get-GroupFailure}.ToString()
    $planBody = ${function:Get-GoTestPlan}.ToString()
    $groupBody = ${function:Invoke-GoTestGroup}.ToString()
    # Build and enumerate each package once.
    $plans = @($components | ForEach-Object -ThrottleLimit $limit -Parallel {
        $ErrorActionPreference = 'Stop'
        $PSNativeCommandUseErrorActionPreference = $false
        Set-Location -LiteralPath $using:Root
        $testGroups = $using:testGroups
        $packagePaths = $using:packagePaths
        ${function:Get-GoTestPlan} = [scriptblock]::Create($using:planBody)
        $plan = Get-GoTestPlan $_
        Write-Host "== $_ (race detector, $($plan.Groups.Count) groups)"
        $plan
    })
    $byComponent = [Collections.Generic.Dictionary[string, hashtable]]::new([StringComparer]::Ordinal)
    foreach ($plan in $plans) {
        if ($plan -isnot [hashtable] -or $plan.Component -cnotin $components -or $byComponent.ContainsKey($plan.Component)) {
            throw 'Unexpected package plan.'
        }
        $byComponent[$plan.Component] = $plan
    }
    if ($byComponent.Count -ne $components.Count) { throw 'Incomplete package plans.' }
    Write-Host ('Phase compile and list: {0:n0} s' -f $watch.Elapsed.TotalSeconds)
    $watch.Restart()
    # Then run the groups in queue order. A lane takes the next group as soon
    # as its previous one finishes, so both stay busy until the end.
    $results = @($Queue | ForEach-Object -ThrottleLimit $limit -Parallel {
        $ErrorActionPreference = 'Stop'
        $PSNativeCommandUseErrorActionPreference = $false
        Set-Location -LiteralPath $using:Root
        ${function:Get-GroupFailure} = [scriptblock]::Create($using:failureBody)
        ${function:Invoke-GoTestGroup} = [scriptblock]::Create($using:groupBody)
        $key = $_
        $component, $ordinal = $key.Split('/')
        $plan = ($using:byComponent)[$component]
        [pscustomobject]@{ Key = $key; Passed = [string[]]@(Invoke-GoTestGroup $plan ([int]$ordinal)) }
    })
    Write-Host ('Phase tests: {0:n0} s' -f $watch.Elapsed.TotalSeconds)
    Assert-GroupedCoverage ([object[]]$plans) $results $Queue
}

# Exercise the real parallel wrapper with local stand-ins for the Go runner.
# The workers must receive the plans, the queue and the diagnostic helper.
function Test-GoGroupBatch {
    function Get-GoTestPlan([string] $Component) {
        if ($testGroups[$Component].Count -ne 1) { throw 'Missing parallel worker dependency.' }
        return @{ Component = $Component; Package = "./internal/$Component"; Name = "example.invalid/internal/$Component"; Flags = @()
            Groups = [string[][]]@([string[]]@("Test${Component}A", "Test${Component}B"), [string[]]@("Test${Component}C")) }
    }
    function Invoke-GoTestGroup([hashtable] $Plan, [int] $Ordinal) {
        if ((Get-GroupFailure 'synthetic' @() @()) -cne 'command') { throw 'Missing parallel worker dependency.' }
        $names = $Plan.Groups[$Ordinal - 1]
        switch -CaseSensitive ($Plan.Component) {
            'broken' { if ($Ordinal -eq 2) { throw 'Synthetic package failure.' } }
            'twice' { if ($Ordinal -eq 2) { $Plan.Groups[0][0] } }
            'short' { if ($Ordinal -eq 1) { $names = $names[0] } }
            'unlisted' { if ($Ordinal -eq 1) { 'TestOther' } }
        }
        $names
        foreach ($test in $names) { "$test/child" }
    }
    $testGroups = [ordered]@{ first = @('a'); second = @('b') }
    $groupQueue = @('second/2', 'first/1', 'second/1', 'first/2')
    Invoke-GoGroupBatch $root 2 6>$null
    Invoke-GoGroupBatch $root 1 6>$null
    # One CI job runs its own groups, all of them and no others.
    Invoke-GoGroupBatch $root 2 @('second/2', 'first/1') 6>$null
    foreach ($bad in @(, @('first/1', 'first/1')), @('first/1', 'second/3')) {
        try { Invoke-GoGroupBatch $root 1 $bad 6>$null } catch { continue }
        throw 'Accepted an invalid part of the queue.'
    }
    $expected = [ordered]@{
        'first/1 first/2 second/1' = 'Invalid group queue.'
        'first/1 first/2 second/1 second/2 first/1' = 'Invalid group queue.'
        'first/1 first/2 second/1 second/3' = 'Invalid group queue.'
        'first/1 first/2 second/1 Second/2' = 'Invalid group queue.'
        'first/1 first/2 broken/1 broken/2' = 'Synthetic package failure.'
        'first/1 first/2 twice/1 twice/2' = 'Unexpected Go PASS.'
        'first/1 first/2 unlisted/1 unlisted/2' = 'Unexpected Go PASS.'
        'first/1 first/2 short/1 short/2' = 'Incomplete Go test coverage.'
    }
    foreach ($case in $expected.Keys) {
        $groupQueue = $case -split ' '
        $other = $groupQueue[2].Split('/')[0]
        $testGroups = [ordered]@{ first = @('a'); ($other.ToLowerInvariant()) = @('b') }
        try { Invoke-GoGroupBatch $root 2 6>$null } catch {
            if ($_.Exception.Message -ceq $expected[$case] -or
                ($other -ceq 'broken' -and $_.Exception.Message -ceq 'Incomplete package results.')) { continue }
            throw "Unexpected rejection of the synthetic batch ($case): $($_.Exception.Message)"
        }
        throw "Accepted an invalid synthetic batch ($case)."
    }
    $plan = @{ Component = 'first'; Groups = [string[][]]@([string[]]@('TestA'), [string[]]@('TestB')) }
    $one = [pscustomobject]@{ Key = 'first/1'; Passed = [string[]]@('TestA') }
    $two = [pscustomobject]@{ Key = 'first/2'; Passed = [string[]]@('TestB') }
    Assert-GroupedCoverage @($plan) @($two, $one) 6>$null
    foreach ($bad in @(, @($one)), @($one, $two, [pscustomobject]@{ Key = 'first/3'; Passed = [string[]]@() }), @($one, 'first/2')) {
        try { Assert-GroupedCoverage @($plan) $bad 6>$null } catch {
            if ($_.Exception.Message -in 'Incomplete package results.', 'Unexpected package result.') { continue }
            throw
        }
        throw 'Accepted an invalid group result.'
    }
    Assert-GroupedCoverage @($plan) @($two) @('first/2') 6>$null
    try { Assert-GroupedCoverage @($plan) @($one) @('first/2') 6>$null; $accepted = $true }
    catch { $accepted = $false }
    if ($accepted) { throw 'Accepted the group of another job.' }
}

# For any number of CI jobs every group runs once, and long work is spread.
function Test-HostedGroups {
    foreach ($jobs in 1..$groupQueue.Count) {
        $parts = @(Get-HostedGroups $jobs)
        $keys = @(foreach ($part in $parts) { $part.Keys })
        if ($parts.Count -ne $jobs -or $keys.Count -ne $groupQueue.Count -or
            @($keys | Select-Object -Unique).Count -ne $keys.Count) { throw "Incomplete split over $jobs jobs." }
    }
    $testGroups = [ordered]@{ first = @('a', 'b') }
    $groupSeconds = @{ 'first/1' = 5; 'first/2' = 4; 'first/3' = 3 }
    $groupQueue = [string[]]@('first/1', 'first/2', 'first/3')
    $parts = @(Get-HostedGroups 2)
    if (($parts[0].Keys -join ' ') -cne 'first/1' -or ($parts[1].Keys -join ' ') -cne 'first/2 first/3') { throw 'Unbalanced split.' }
    $groupQueue = [string[]]@('first/1', 'first/3')
    try { $null = Get-HostedGroups 2 } catch { return }
    throw 'Accepted a split without a group.'
}

# Test the inventory and the event checks with a synthetic Go command.
function Invoke-GroupCoverageCase([string] $Fault, [string] $Target = 'app') {
    $stubPackage = "example.invalid/" + ($packagePaths[$Target] ?? "internal/$Target")
    $local:LASTEXITCODE = 0
    $patterns = [Collections.Generic.List[string]]::new()
    $inventory = @(
        'TestSplitFlipWorker'
        if ($Target -eq 'app') {
            'TestSplitFlipRefusals'
            'TestSplitOriginalProcessExit'
            'TestSplitConfirmInterruption'
            'TestSplitCoordinatorRestart'
            'TestSplitTerminalProcessExit'
            'TestPrepareLocalConversion'
            'TestPrepareTenantSource'
            'TestConvertedErasure'
            'TestCrashSample'
            'TestConvertSample'
            'TestRestoredSample'
            'TestInstallationBackupSample'
            'TestTenantSample'
        }
        'TestSplitFlipWorkerExtra'
        'TestSplitSAMLGuestSample'
        'TestSplitSAMLGuestViewerSample'
        if ($Target -eq 'authn') { 'TestSplitSAMLGuestViewerSessionSample' }
        if ($Target -eq 'store') { 'TestCheckSplitInactiveSample' }
        if ($Target -eq 'vernimpd') { 'TestServeSample'; 'TestSupervisorSample' }
        'TestOrdinary'
        'ExampleServer'
        'FuzzReader'
    )
    function go {
        if ($args[0] -ceq 'list') { return $stubPackage }
        if ($args[0] -cne 'test' -or $args -cnotcontains '-count=1' -or
            $args -cnotcontains '-timeout=20m' -or ($IsLinux -and ($args -cnotcontains '-race' -or
                $args -cnotcontains '-gcflags=modernc.org/...=-d=checkptr=0'))) {
            throw 'Unexpected Go test flags.'
        }
        if ($args -ccontains '-list') {
            $inventory
            'BenchmarkRead'
            if ($Fault -eq 'duplicateListing') { 'TestOrdinary' }
            if ($Fault -eq 'noFooter') { return }
            if ($Fault -eq 'wrongFooter') { "ok example.invalid/internal/other 0.001s"; return }
            "ok $stubPackage 0.001s"
            if ($Fault -eq 'twoFooters') { "ok $stubPackage 0.001s" }
            return
        }
        function Send-Event([string] $Action, [string] $Test) {
            @{ Package = $stubPackage; Action = $Action; Test = $Test } | ConvertTo-Json -Compress
        }
        $pattern = $args[1 + [Array]::IndexOf($args, '-run')]
        $patterns.Add($pattern)
        if ($Fault -eq 'package') { $stubPackage = 'example.invalid/internal/other' }
        if ($Fault -eq 'malformed') { '{untrusted-marker' }
        if ($Fault -ne 'noStart') { Send-Event start }
        if ($Fault -eq 'unknown') { Send-Event 'untrusted-marker' }
        if ($Fault -eq 'race') { @{ Package = $stubPackage; Action = 'output'; Output = 'WARNING: DATA RACE' } | ConvertTo-Json -Compress }
        if ($Fault -eq 'timeout') {
            '{"Output":"panic: test timed out after 10m0s"}'
            Set-Variable -Scope 1 -Name LASTEXITCODE -Value 1
            return
        }
        foreach ($test in $inventory) {
            if ($test -cnotmatch $pattern) { continue }
            if ($test -eq 'TestOrdinary') {
                if ($Fault -eq 'missing') { continue }
                if ($Fault -eq 'unexpected') { Send-Event run TestExtra }
                if ($Fault -eq 'failed') { Send-Event fail $test }
                if ($Fault -eq 'skipped') { Send-Event skip 'untrusted-marker' }
            }
            Send-Event run $test
            Send-Event run "$test/child"
            if ($Fault -eq 'unknownPause') { Send-Event pause TestOther }
            if ($Fault -eq 'notPaused') { Send-Event cont "$test/child" }
            Send-Event pause "$test/child"
            Send-Event run "$test/sibling"
            Send-Event pause "$test/sibling"
            Send-Event cont "$test/sibling"
            Send-Event pass "$test/sibling"
            if ($Fault -ne 'noResume') { Send-Event cont "$test/child" }
            if ($Fault -ne 'unfinished') { Send-Event pass "$test/child" }
            Send-Event pass $test
            if ($Fault -eq 'duplicate') { Send-Event pass $test }
        }
        if ($Fault -ne 'truncated') { Send-Event pass }
        if ($Fault -eq 'trailing') { Send-Event start }
        if ($Fault -eq 'exit') { Set-Variable -Scope 1 -Name LASTEXITCODE -Value 1 }
    }
    Invoke-GroupedGoTests $Target 6>$null
    if ($Target -eq 'app') {
        if ($patterns.Count -ne 13 -or
            $patterns[0] -cne '^(TestSplitFlipWorker)$' -or
            $patterns[1] -cne '^(TestSplitFlipRefusals)$' -or
            $patterns[2] -cne '^(TestSplitOriginalProcessExit|TestSplitConfirmInterruption)$' -or
            $patterns[3] -cne '^(TestSplitCoordinatorRestart)$' -or
            $patterns[4] -cne '^(TestSplitTerminalProcessExit|TestPrepareLocalConversion|TestPrepareTenantSource)$' -or
            $patterns[5] -cne '^(TestSplitFlipWorkerExtra|TestSplitSAMLGuestSample|TestSplitSAMLGuestViewerSample)$' -or
            $patterns[6] -cne '^(TestConvertedErasure)$' -or
            $patterns[7] -cne '^(TestCrashSample)$' -or
            $patterns[8] -cne '^(TestConvertSample)$' -or
            $patterns[9] -cne '^(TestRestoredSample)$' -or
            $patterns[10] -cne '^(TestInstallationBackupSample)$' -or
            $patterns[11] -cne '^(TestTenantSample)$' -or
            $patterns[12] -cne '^(TestOrdinary|ExampleServer|FuzzReader)$') {
            throw 'Incorrect group selection.'
        }
    } elseif ($Target -eq 'store') {
        if ($patterns.Count -ne 4 -or
            $patterns[0] -cne '^(TestSplitSAMLGuestSample|TestSplitSAMLGuestViewerSample)$' -or
            $patterns[1] -cne '^(TestCheckSplitInactiveSample)$' -or
            $patterns[2] -cne '^(TestSplitFlipWorker|TestSplitFlipWorkerExtra)$' -or
            $patterns[3] -cne '^(TestOrdinary|ExampleServer|FuzzReader)$') {
            throw 'Incorrect group selection.'
        }
    } elseif ($Target -eq 'splitrecovery') {
        if ($patterns.Count -ne 2 -or
            $patterns[0] -cne '^(TestSplitFlipWorker|TestSplitFlipWorkerExtra)$' -or
            $patterns[1] -cne '^(TestSplitSAMLGuestSample|TestSplitSAMLGuestViewerSample|TestOrdinary|ExampleServer|FuzzReader)$') {
            throw 'Incorrect group selection.'
        }
    } elseif ($Target -in 'backup', 'updater', 'customer', 'lifecycle', 'notify') {
        if ($patterns.Count -ne 1 -or
            $patterns[0] -cne '^(TestSplitFlipWorker|TestSplitFlipWorkerExtra|TestSplitSAMLGuestSample|TestSplitSAMLGuestViewerSample|TestOrdinary|ExampleServer|FuzzReader)$') {
            throw 'Incorrect group selection.'
        }
    } elseif ($Target -eq 'vernimpd') {
        if ($patterns.Count -ne 3 -or
            $patterns[0] -cne '^(TestServeSample)$' -or
            $patterns[1] -cne '^(TestSupervisorSample)$' -or
            $patterns[2] -cne '^(TestSplitFlipWorker|TestSplitFlipWorkerExtra|TestSplitSAMLGuestSample|TestSplitSAMLGuestViewerSample|TestOrdinary|ExampleServer|FuzzReader)$') {
            throw 'Incorrect group selection.'
        }
    } elseif ($patterns.Count -ne 4 -or
        $patterns[0] -cne '^(TestSplitSAMLGuestViewerSessionSample)$' -or
        $patterns[1] -cne '^(TestSplitSAMLGuestViewerSample)$' -or
        $patterns[2] -cne '^(TestSplitSAMLGuestSample)$' -or
        $patterns[3] -cne '^(TestSplitFlipWorker|TestSplitFlipWorkerExtra|TestOrdinary|ExampleServer|FuzzReader)$') {
        throw 'Incorrect group selection.'
    }
}

if (!$hosted) {
Invoke-Step 'Go test coverage and failure propagation' {
    Assert-GroupQueue
    Test-GoGroupBatch
    Test-HostedGroups
    $plan = @('app','authn')
    Assert-CompletedPackages $plan @('authn','app')
    foreach ($bad in @(), @('app'), @('app','app'), @('app','unknown'), @('APP','authn'), @('app','authn',1)) {
        try { Assert-CompletedPackages $plan $bad } catch {
            if ($_.Exception.Message -in 'Incomplete package results.','Unexpected package result.') { continue }
            throw
        }
        throw 'Accepted an invalid package result.'
    }
    $sample = @(
        'not-json'
        '{"Package":"other","Action":"fail","Test":"TestOther"}'
        '{"Package":"p","Action":"fail","Test":"TestUnknown"}'
        '{"Package":"p","Action":"fail","Test":"TestKnown/private-marker"}'
        '{"Package":"p","Action":"fail","Test":"TestKnown"}'
        '{"Package":"p","Action":"output","Output":"private-marker: writer missed boundary"}'
    )
    $names = @('TestKnown','TestOther')
    if ((Get-GroupFailure 'p' $names $sample) -cne 'child exchange (TestKnown)' -or
        (Get-GroupFailure 'p' $names @()) -cne 'command') {
        throw 'Unexpected failure summary.'
    }
    # A child stopped by its time limit is not a protocol failure. A cancelled
    # one is, and a data race outranks both.
    $expired = '{"Package":"p","Action":"output","Output":"writer missed boundary: pin=false, result=signal: killed, context=context deadline exceeded"}'
    $race = '{"Package":"p","Action":"output","Output":"WARNING: DATA RACE"}'
    if ((Get-GroupFailure 'p' $names @($expired)) -cne 'deadline' -or
        (Get-GroupFailure 'p' $names @($expired.Replace('deadline exceeded', 'canceled'))) -cne 'child exchange' -or
        (Get-GroupFailure 'p' $names @($expired, $race)) -cne 'race' -or
        (Get-GroupFailure 'p' $names @($race, $expired)) -cne 'race') {
        throw 'Unexpected failure summary.'
    }
    foreach ($target in $testGroups.Keys) { Invoke-GroupCoverageCase '' $target }
    $expected = @{
        noFooter = 'Incomplete Go inventory.'
        twoFooters = 'Trailing Go inventory entry.'
        wrongFooter = 'Unexpected or duplicate entry in the Go inventory.'
        duplicateListing = 'Unexpected or duplicate entry in the Go inventory.'
        missing = 'Incomplete Go test group.'
        unexpected = 'Unexpected Go test.'
        unfinished = 'Incomplete Go test group.'
        duplicate = 'Unexpected Go PASS.'
        truncated = 'Incomplete Go test group.'
        exit = 'Go test command failed.'
        timeout = 'Go test group reached its time limit.'
        malformed = 'Malformed Go test event.'
        noStart = 'Missing Go package start.'
    }
    foreach ($case in 'failed','skipped','trailing','package','unknown','race') {
        $expected[$case] = 'Unexpected Go event or test failure.'
    }
    foreach ($case in 'unknownPause','notPaused','noResume') {
        $expected[$case] = 'Invalid Go test pause or continuation.'
    }
    foreach ($target in $testGroups.Keys) {
        foreach ($case in $expected.Keys) {
            try { Invoke-GroupCoverageCase $case $target } catch {
                if ($_.Exception.Message -ceq $expected[$case]) { continue }
                throw "Unexpected rejection for $target control $case."
            }
            throw "Accepted an invalid $target run ($case)."
        }
    }
    $global:LASTEXITCODE = 0
}
}
if ($Preflight) {
    Write-Host ('Total: {0:n1} s.' -f $total.Elapsed.TotalSeconds)
    return
}

if ($hosted) {
    $E2EInMatrix = $true
    if (!$IsLinux) { throw 'CI runs the Go packages on Linux.' }
    $parts = @()
    if ($PackageSuite -ceq 'grouped') {
        $parts = @(Get-HostedGroups $PackageJobs)
        if ($PackageJob -lt 1 -or $PackageJob -gt $parts.Count) { throw 'Unexpected Go package matrix.' }
    }
}

$goFlags = @()
$suiteFlags = @()
if ($IsLinux) {
    $env:CGO_ENABLED = '1'
    $goFlags += '-race', '-gcflags=modernc.org/...=-d=checkptr=0'
    # Under the race detector, long sequential packages share the CPUs with every
    # other test binary, and the time limit is per package. Run at most six
    # package binaries at once. Tests inside a package keep their own parallelism.
    # A smaller machine or a lower -p in GOFLAGS keeps its lower limit.
    $packageLimit = [Math]::Min(6, [Environment]::ProcessorCount)
    if ("$env:GOFLAGS" -match '(?:^|\s)-p=(\d+)(?:\s|$)') {
        $packageLimit = [Math]::Min($packageLimit, [int]$Matches[1])
    }
    $packageLimit = [Math]::Max(1, $packageLimit)
    $suiteFlags += "-p=$packageLimit"
    $suite = "Go packages outside e2e (race detector enabled, $packageLimit packages at a time)"
}
else {
    $suite = 'Go packages outside e2e (race detector runs on Linux: CI or WSL)'
}
$packages = @(go list @goFlags ./...)
if ($LASTEXITCODE -ne 0) { throw "Could not list Go packages (exit $LASTEXITCODE)." }
if (@($packages -clike '*/internal/e2e').Count -ne 1) {
    throw 'Expected exactly one internal/e2e package.'
}
if ($IsLinux -and $env:VERNIMP_LOCAL_QA_FAST -ceq '1') {
    # Six package processes share one host. Bound concurrent fixtures per
    # process without changing the Go scheduler or the package time limit.
    $goFlags += '-parallel=3'
}
$suiteWatch = [System.Diagnostics.Stopwatch]::StartNew()
if ($IsLinux) {
    foreach ($component in $testGroups.Keys) {
        $path = $packagePaths[$component] ?? "internal/$component"
        $suffix = "*/$path"
        if (@($packages -clike $suffix).Count -ne 1) { throw "Expected exactly one $path package." }
        $packages = @($packages -cnotlike $suffix)
    }
    if ($parts) {
        $queue = [string[]]@($parts[$PackageJob - 1].Keys)
        Write-Host "Groups of this job: $($queue -join ', ')"
        Invoke-Step "Go groups, part $PackageJob of $($parts.Count) (race detector)" { Invoke-GoGroupBatch $root $packageLimit $queue }
        Write-CpuUse
        return
    }
    if (!$hosted) {
        Invoke-Step 'grouped Go packages (race detector)' {
            Invoke-GoGroupBatch $root $packageLimit
        }
    }
}
$testArgs = @('test', '-count=1', '-timeout', '20m') + $goFlags + $suiteFlags + ($packages -cnotlike '*/internal/e2e')
Invoke-Step $suite { go @testArgs }
Write-CpuUse
if (!$E2EInMatrix) {
    $shardArgs = @{ Parallel = $E2EParallel }
    if ($PSBoundParameters.ContainsKey('E2EShardCount')) {
        $shardArgs.ShardCount = $E2EShardCount
    }
    Invoke-Step 'e2e shards' { & (Join-Path $PSScriptRoot 'e2e-shards.ps1') @shardArgs }
}
$suiteSeconds = $suiteWatch.Elapsed.TotalSeconds

if ($IsWindows) {
    Invoke-Step 'console (Node and local Edge)' {
        & (Join-Path $PSScriptRoot 'check-console.ps1')
    }
}

$workerTests = @()
if (Test-Path 'worker') {
    $workerTests = @(Get-ChildItem 'worker' -Recurse -Filter '*.Tests.ps1')
}
if ($IsWindows -and $workerTests.Count -gt 0) {
    Invoke-Step 'worker suite (Windows PowerShell 5.1 and PowerShell 7)' {
        & (Join-Path $root 'worker/windows/Test-Worker.ps1')
    }
}
else {
    Write-Host ('== worker suite: {0} test file(s); not run here' -f $workerTests.Count)
}

Write-Host ('Test suite: {0:n1} s. Total: {1:n1} s.' -f $suiteSeconds, $total.Elapsed.TotalSeconds)
}
finally {
    if ($null -eq $previousGoFlags) { Remove-Item Env:GOFLAGS -ErrorAction SilentlyContinue }
    else { $env:GOFLAGS = $previousGoFlags }
}
