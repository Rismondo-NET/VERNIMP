#Requires -Version 7.0
<#
.SYNOPSIS
  The one check entry point, used locally and in CI.
.DESCRIPTION
  Formatting, module tidiness, build, vet, the repository rules (one clock, no
  skipped tests, architecture), then the Go suite with its duration. Locally,
  this runs all end-to-end shards (use -E2EParallel to run them concurrently).
  CI uses -E2EInMatrix because its separate matrix runs all shards. The race
  detector needs cgo and runs on Linux (CI, or this script under WSL).
#>
[CmdletBinding(DefaultParameterSetName = 'Local')]
param(
    [Parameter(ParameterSetName = 'Local')]
    [ValidateRange(1, 256)]
    [int] $E2EShardCount,
    [Parameter(ParameterSetName = 'Local')]
    [switch] $E2EParallel,
    [Parameter(Mandatory, ParameterSetName = 'Matrix')]
    [switch] $E2EInMatrix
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
    $effective = go env GOFLAGS 2>$null
    if ($LASTEXITCODE -ne 0 -or "$effective" -cmatch '(?:^|[\s"''])--?(?:test\.)?(?:skip|run|list|short|failfast|bench|fuzz)(?:=|[\s"'']|$)') {
        throw 'Full QA requires unfiltered Go test selection.'
    }
}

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
Invoke-Step 'repository rules (clock, no-skip, architecture)' { go test ./internal/archtest/ -count=1 }
Invoke-Step 'release packager bridge argument' {
    & (Join-Path $PSScriptRoot 'test-package-bridge.ps1')
    $global:LASTEXITCODE = 0
}
Invoke-Step 'e2e worker coverage and failure propagation' {
    & (Join-Path $PSScriptRoot 'test-e2e-shards.ps1')
    $global:LASTEXITCODE = 0
}

# Split only at top-level names. Every listed test must run exactly once.
# Go discovers subtests dynamically, so validate all observed run/pass pairs.
$testGroups = [ordered]@{
    # Start the longest suite alongside the mostly serial recovery package.
    app = @(
        # Each migration scenario starts real child processes. Bound the work
        # per race run even while the end-to-end workers share the host.
        '^TestSplitFlipWorker$'
        '^TestSplitFlipRefusals$'
        '^TestSplit(OriginalProcessExit|ConfirmInterruption)$'
        '^TestSplitCoordinatorRestart$'
        '^Test(SplitTerminalProcessExit|PrepareLocalConversion|PrepareTenantSource)$'
        '^TestSplit'
    )
    splitrecovery = @('^Test\w*(Projection|Flip)')
    authn = @('^TestSplitSAMLGuestViewerSession', '^TestSplitSAMLGuestViewer', '^TestSplitSAMLGuest')
    store = @('^Test\w*Split\w*SAML', '^Test\w*Split\w*(Projection|Inactive|Access|Authority|Inventory|Users)', '^Test\w*Split')
}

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

function Invoke-GroupedGoTests([string] $Component) {
    $flags = @('-count=1', '-timeout=10m')
    if ($IsLinux) {
        $flags += '-race'
        if ($env:VERNIMP_LOCAL_QA_FAST -ceq '1') { $flags += '-parallel=3' }
    }
    $package = "./internal/$Component"
    $name = go list $package 2>$null
    if ($LASTEXITCODE -ne 0 -or @($name).Count -ne 1 -or $name -cnotlike "*/internal/$Component") { throw 'Cannot identify the Go package.' }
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
    $passed = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $ordinal = 0
    foreach ($group in $groups) {
        if (!$group.Count) { throw 'Empty Go test group.' }
        $ordinal++
        Write-Host "$Component group $ordinal/$($groups.Count) starting ($($group.Count) tests)."
        $pattern = '^(' + ($group -join '|') + ')$'
        $pending = [Collections.Generic.HashSet[string]]::new($group, [StringComparer]::Ordinal)
        $running = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $paused = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $finished = $false
        $events = 0
        $started = $false
        $timer = [System.Diagnostics.Stopwatch]::StartNew()
        $lines = @(go test @flags -json -run $pattern $package 2>$null)
        $timer.Stop()
        if ($LASTEXITCODE -ne 0) {
            # Never print arbitrary test output from the event stream.
            $failure = Get-GroupFailure $name $group $lines
            Write-Host "$Component group $ordinal/$($groups.Count) failed after $($timer.ElapsedMilliseconds) ms: $failure"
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
                    if (!$id.Contains('/') -and !$pending.Remove($id)) { throw 'Unassigned Go test.' }
                    $events++
                }
            } elseif ($item.Action -ceq 'pass') {
                $finished = $true
            } elseif ($item.Action -cne 'output') {
                throw 'Go test name missing.'
            }
        }
        if (!$finished -or $pending.Count -or $running.Count) { throw 'Incomplete Go test group.' }
        Write-Host "$Component group $ordinal/$($groups.Count) passed, $events including subtests in $($timer.ElapsedMilliseconds) ms."
    }
    if (!$passed.IsSupersetOf($all)) { throw 'Incomplete Go test coverage.' }
    $names = [string[]]@($passed)
    [Array]::Sort($names, [StringComparer]::Ordinal)
    $bytes = [Text.Encoding]::UTF8.GetBytes(($names -join "`n") + "`n")
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '') }
    finally { $sha.Dispose() }
    Write-Host "$Component coverage verified for $($all.Count) tests, $($passed.Count) including subtests. SHA256 $hash"
}

function Assert-CompletedPackages([string[]] $Expected, [object[]] $Completed) {
    $pending = [Collections.Generic.HashSet[string]]::new($Expected, [StringComparer]::Ordinal)
    if (!$pending.Count -or $pending.Count -ne $Expected.Count) { throw 'Invalid package plan.' }
    foreach ($item in $Completed) {
        if ($item -isnot [string] -or !$pending.Remove($item)) { throw 'Unexpected package result.' }
    }
    if ($pending.Count) { throw 'Incomplete package results.' }
}

function Invoke-GoGroupBatch([string] $Root, [int] $PackageLimit) {
    $components = [string[]]@($testGroups.Keys)
    $limit = [Math]::Min(2, $PackageLimit)
    # Each worker gets its own functions from this script. Only the two
    # fixed function bodies are parsed, never test output or package names.
    $failureBody = ${function:Get-GroupFailure}.ToString()
    $runnerBody = ${function:Invoke-GroupedGoTests}.ToString()
    $completed = @($components | ForEach-Object -ThrottleLimit $limit -Parallel {
        $ErrorActionPreference = 'Stop'
        $PSNativeCommandUseErrorActionPreference = $false
        $component = $_
        Set-Location -LiteralPath $using:Root
        $testGroups = $using:testGroups
        ${function:Get-GroupFailure} = [scriptblock]::Create($using:failureBody)
        ${function:Invoke-GroupedGoTests} = [scriptblock]::Create($using:runnerBody)
        Write-Host "== $component (race detector, $($testGroups[$component].Count+1) groups)"
        $watch = [Diagnostics.Stopwatch]::StartNew()
        Invoke-GroupedGoTests $component
        Write-Host "$component completed in $($watch.ElapsedMilliseconds) ms."
        # A terminated runspace can leave its peers running. Require a
        # completion from each package after its coverage checks succeeded.
        $component
    })
    Assert-CompletedPackages $components $completed
}

# Exercise the real parallel wrapper with a local stand-in for the Go runner.
# The two workers must receive both the package plan and the diagnostic helper.
function Test-GoGroupBatch {
    function Invoke-GroupedGoTests([string] $Component) {
        if ($testGroups[$Component].Count -ne 1 -or
            (Get-GroupFailure 'synthetic' @() @()) -cne 'command') {
            throw 'Missing parallel worker dependency.'
        }
        if ($Component -ceq 'broken') { throw 'Synthetic package failure.' }
    }
    $testGroups = [ordered]@{ first = @('a'); second = @('b') }
    Invoke-GoGroupBatch $root 2 6>$null
    $testGroups = [ordered]@{ first = @('a'); broken = @('b') }
    try { Invoke-GoGroupBatch $root 2 6>$null } catch {
        if ($_.Exception.Message -in 'Synthetic package failure.', 'Incomplete package results.') { return }
        throw
    }
    throw 'Accepted a failed parallel package.'
}

# Test the inventory and the event checks with a synthetic Go command.
function Invoke-GroupCoverageCase([string] $Fault, [string] $Target = 'app') {
    $stubPackage = "example.invalid/internal/$Target"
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
        }
        'TestSplitFlipWorkerExtra'
        'TestSplitSAMLGuestSample'
        'TestSplitSAMLGuestViewerSample'
        if ($Target -eq 'authn') { 'TestSplitSAMLGuestViewerSessionSample' }
        if ($Target -eq 'store') { 'TestCheckSplitInactiveSample' }
        'TestOrdinary'
        'ExampleServer'
        'FuzzReader'
    )
    function go {
        if ($args[0] -ceq 'list') { return $stubPackage }
        if ($args[0] -cne 'test' -or $args -cnotcontains '-count=1' -or
            $args -cnotcontains '-timeout=10m' -or ($IsLinux -and $args -cnotcontains '-race')) {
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
        if ($patterns.Count -ne 7 -or
            $patterns[0] -cne '^(TestSplitFlipWorker)$' -or
            $patterns[1] -cne '^(TestSplitFlipRefusals)$' -or
            $patterns[2] -cne '^(TestSplitOriginalProcessExit|TestSplitConfirmInterruption)$' -or
            $patterns[3] -cne '^(TestSplitCoordinatorRestart)$' -or
            $patterns[4] -cne '^(TestSplitTerminalProcessExit|TestPrepareLocalConversion|TestPrepareTenantSource)$' -or
            $patterns[5] -cne '^(TestSplitFlipWorkerExtra|TestSplitSAMLGuestSample|TestSplitSAMLGuestViewerSample)$' -or
            $patterns[6] -cne '^(TestOrdinary|ExampleServer|FuzzReader)$') {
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
    } elseif ($patterns.Count -ne 4 -or
        $patterns[0] -cne '^(TestSplitSAMLGuestViewerSessionSample)$' -or
        $patterns[1] -cne '^(TestSplitSAMLGuestViewerSample)$' -or
        $patterns[2] -cne '^(TestSplitSAMLGuestSample)$' -or
        $patterns[3] -cne '^(TestSplitFlipWorker|TestSplitFlipWorkerExtra|TestOrdinary|ExampleServer|FuzzReader)$') {
        throw 'Incorrect group selection.'
    }
}

Invoke-Step 'Go test coverage and failure propagation' {
    Test-GoGroupBatch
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

$goFlags = @()
$suiteFlags = @()
if ($IsLinux) {
    $env:CGO_ENABLED = '1'
    $goFlags += '-race'
    # Under the race detector, long sequential packages share the CPUs with every
    # other test binary, and the 10-minute limit is per package. Run at most six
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
        $suffix = "*/internal/$component"
        if (@($packages -clike $suffix).Count -ne 1) {
            throw "Expected exactly one internal/$component package."
        }
        $packages = @($packages -cnotlike $suffix)
    }
    Invoke-Step 'grouped Go packages (race detector)' {
        Invoke-GoGroupBatch $root $packageLimit
    }
}
$testArgs = @('test', '-count=1', '-timeout', '10m') + $goFlags + $suiteFlags + ($packages -cnotlike '*/internal/e2e')
Invoke-Step $suite { go @testArgs }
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
