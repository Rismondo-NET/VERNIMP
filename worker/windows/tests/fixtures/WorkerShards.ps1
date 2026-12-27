#Requires -Version 5.1
# Deterministic shard planning and strict result aggregation for opt-in parallel
# execution of the Windows worker Pester suite (VERNIMP_LOCAL_QA_FAST=1).

# Seconds under Windows PowerShell 5.1 and PowerShell 7 on the four cores of a CI
# machine, from two green runs of 2026-12-27. The suite prints the seconds of every
# file, so a later run can replace these.
function Get-WorkerTestShardWeights([string] $Shell = 'powershell.exe') {
    $seconds = @{
        'ServiceTargets'        = @(324, 91)
        'Binary-Takeover'       = @(247, 0)
        'Binary-Journal'        = @(222, 214)
        'SetupAside'            = @(214, 126)
        'ExchangeDelivery'      = @(156, 48)
        'SetupLook'             = @(124, 130)
        'Exchange'              = @(39, 32)
        'Upgrade'               = @(38, 24)
        'SetupWizard'           = @(36, 14)
        'Nps'                   = @(29, 11)
        'HoldTools'             = @(28, 25)
        'InventoryCapacity'     = @(26, 8)
        'AgentRoot'             = @(25, 20)
        'SystemPaths'           = @(25, 13)
        'Transport'             = @(21, 18)
        'HttpSysApp'            = @(20, 7)
        'LdapsRecovery'         = @(18, 14)
        'AdcsDevices'           = @(16, 11)
        'LdapsInitialization'   = @(16, 10)
        'WindowsTargets'        = @(16, 5)
        'Guards'                = @(12, 10)
        'Discovery'             = @(11, 4)
        'SetupLdapsConsent'     = @(10, 4)
        'Services'              = @(9, 4)
        'Safety'                = @(8, 6)
        'Roles'                 = @(8, 4)
        'SetupAdcsConsent'      = @(8, 3)
        'IisWrites'             = @(8, 2)
        'Adcs'                  = @(7, 6)
        'Pfx'                   = @(6, 9)
        'ClockWait'             = @(6, 5)
        'AdcsDirectory'         = @(5, 6)
        'LocalKeys'             = @(4, 3)
        'Operations'            = @(4, 2)
        'FailureReasons'        = @(3, 4)
        'CertificateDetails'    = @(2, 2)
        'Bindings'              = @(2, 1)
        'Dns'                   = @(2, 1)
        'LoadedFunctions'       = @(2, 1)
        'Roots'                 = @(2, 1)
        'UnattendedSetup'       = @(2, 1)
        'WorkerShards'          = @(2, 1)
        'HeldBindings'          = @(1, 1)
        'InventoryDetailsFit'   = @(1, 1)
        'SetupAgent'            = @(1, 1)
        'WindowsTargetsNative'  = @(1, 1)
    }
    $weights = @{}
    foreach ($name in $seconds.Keys) { $weights[$name + '.Tests.ps1'] = [double]$seconds[$name][[int]($Shell -ceq 'pwsh.exe')] }
    return $weights
}

function Get-WorkerOneShellTestNames {
    # What is under test here runs in Windows PowerShell 5.1 in every case. The cases in
    # which the shell of the test writes or reads the state itself are in Binary-Journal,
    # which both shells run.
    return @('Binary-Takeover.Tests.ps1')
}

function Get-WorkerHostStateTestNames {
    # Tests that create/remove per-run HKCU registry keys, CurrentUser certificate stores,
    # or start the loopback Go fixture are conservatively kept in one serial shard per shell.
    # The second line has files that nobody has reviewed for that yet.
    return @('Transport.Tests.ps1', 'AgentRoot.Tests.ps1', 'Pfx.Tests.ps1', 'LocalKeys.Tests.ps1', 'Roots.Tests.ps1', 'Safety.Tests.ps1',
        'Exchange.Tests.ps1', 'ExchangeDelivery.Tests.ps1', 'HoldTools.Tests.ps1', 'LoadedFunctions.Tests.ps1', 'Nps.Tests.ps1', 'SetupAside.Tests.ps1', 'SetupLook.Tests.ps1')
}

function Split-WorkerTestShards {
    param(
        [Parameter(Mandatory)] [string[]] $TestFiles,
        [int] $PureShardCount = 4,
        [hashtable] $Weights = $null,
        [string[]] $SerialGroupNames = $null
    )
    if ($null -eq $Weights) { $Weights = Get-WorkerTestShardWeights }
    if ($null -eq $SerialGroupNames) { $SerialGroupNames = Get-WorkerHostStateTestNames }
    if ($PureShardCount -lt 1) { $PureShardCount = 1 }

    $normalized = @($TestFiles | ForEach-Object { [IO.Path]::GetFullPath($_) } | Sort-Object -Unique)
    if ($normalized.Count -eq 0) { throw 'No worker test files were discovered.' }
    if ($normalized.Count -ne $TestFiles.Count) { throw 'Duplicate test file paths passed to shard planner.' }

    $serialLookup = @{}
    foreach ($name in $SerialGroupNames) { $serialLookup[$name.ToLowerInvariant()] = $true }

    $serialFiles = [Collections.Generic.List[string]]::new()
    $pureEntries = [Collections.Generic.List[object]]::new()
    foreach ($path in $normalized) {
        $leaf = [IO.Path]::GetFileName($path)
        # Until a new test file has been reviewed for host-state writes,
        # run it alongside the serial group within each edition.
        if ($serialLookup.ContainsKey($leaf.ToLowerInvariant()) -or !$Weights.ContainsKey($leaf)) {
            $serialFiles.Add($path)
        } else {
            $w = [double]$Weights[$leaf]
            $pureEntries.Add([PSCustomObject]@{ Path = $path; Leaf = $leaf; Weight = $w })
        }
    }

    $shards = [Collections.Generic.List[object]]::new()
    if ($serialFiles.Count -gt 0) {
        $serialWeight = 0.0
        foreach ($p in $serialFiles) {
            $leaf = [IO.Path]::GetFileName($p)
            $serialWeight += if ($Weights.ContainsKey($leaf)) { [double]$Weights[$leaf] } else { 5.0 }
        }
        $shards.Add([PSCustomObject]@{
            Index  = $shards.Count
            Kind   = 'host-state-serial'
            Weight = [Math]::Round($serialWeight, 2)
            Files  = @($serialFiles | Sort-Object)
        })
    }

    if ($pureEntries.Count -gt 0) {
        $bucketCount = [Math]::Min($PureShardCount, $pureEntries.Count)
        $buckets = @()
        for ($i = 0; $i -lt $bucketCount; $i++) {
            $buckets += [PSCustomObject]@{
                Weight = 0.0
                Files  = [Collections.Generic.List[string]]::new()
            }
        }
        $ordered = @($pureEntries | Sort-Object @{ Expression = { $_.Weight }; Descending = $true }, @{ Expression = { $_.Leaf }; Descending = $false })
        foreach ($entry in $ordered) {
            $target = $buckets[0]
            for ($i = 1; $i -lt $buckets.Count; $i++) {
                if ($buckets[$i].Weight -lt $target.Weight) { $target = $buckets[$i] }
            }
            $target.Files.Add($entry.Path)
            $target.Weight += $entry.Weight
        }
        foreach ($bucket in $buckets) {
            if ($bucket.Files.Count -gt 0) {
                $shards.Add([PSCustomObject]@{
                    Index  = $shards.Count
                    Kind   = 'isolated'
                    Weight = [Math]::Round($bucket.Weight, 2)
                    Files  = @($bucket.Files | Sort-Object)
                })
            }
        }
    }

    # Verify exact-once partition invariant before returning.
    $assigned = @($shards | ForEach-Object { $_.Files })
    $uniqueAssigned = @($assigned | Sort-Object -Unique)
    if ($assigned.Count -ne $normalized.Count -or $uniqueAssigned.Count -ne $normalized.Count) {
        throw "Shard partition invariant violated: expected $($normalized.Count), got $($assigned.Count) ($($uniqueAssigned.Count) unique)."
    }
    $diff = @(Compare-Object -ReferenceObject $normalized -DifferenceObject $uniqueAssigned)
    if ($diff.Count -ne 0) {
        throw 'Shard partition does not match discovered test files.'
    }
    return @($shards)
}

function Get-WorkerTestPlan {
    # The shards of both shells, the longest first. With parts, each machine makes the
    # same division of the files and takes its own. Tests on different machines cannot
    # disturb each other, so the files of the serial group are divided as well.
    # Nothing here may sort text by the culture of the machine: two machines with a
    # different order would divide the files differently and lose one.
    param(
        [Parameter(Mandatory)] [string[]] $TestFiles,
        [string] $Part = '1/1'
    )
    $number, $parts = $Part.Split('/') | ForEach-Object { [int]$_ }
    if ($number -lt 1 -or $number -gt $parts) { throw "There is no part $Part." }
    $oneShell = Get-WorkerOneShellTestNames
    $serialNames = Get-WorkerHostStateTestNames
    $total = [double[]]::new($parts)
    $sorted = [string[]]@($TestFiles)
    [Array]::Sort($sorted, [StringComparer]::Ordinal)
    $order = 0
    $entries = @(foreach ($shell in @(
        @{ Name = 'powershell.exe'; Label = 'ps51'; Shards = 5; Files = $sorted },
        @{ Name = 'pwsh.exe'; Label = 'ps7'; Shards = 3; Files = @($sorted | Where-Object { $oneShell -notcontains [IO.Path]::GetFileName($_) }) }
    )) {
        $weights = Get-WorkerTestShardWeights $shell.Name
        foreach ($file in $shell.Files) {
            $leaf = [IO.Path]::GetFileName($file)
            $known = $weights.ContainsKey($leaf)
            [PSCustomObject]@{ Order = $order++; Shell = $shell; File = $file; Weight = $(if ($known) { $weights[$leaf] } else { 5.0 }); Serial = !$known -or $serialNames -contains $leaf }
        }
    })
    # The serial files of a shell are one shard on each machine and have to be even among
    # themselves. The other files then even out what the machines have to do in all.
    $serial = @{ 'ps51' = [double[]]::new($parts); 'ps7' = [double[]]::new($parts) }
    $own = @(foreach ($entry in @($entries | Sort-Object @{ Expression = 'Serial'; Descending = $true }, @{ Expression = 'Weight'; Descending = $true }, @{ Expression = 'Order' })) {
        $load = $total
        if ($entry.Serial) { $load = $serial[$entry.Shell.Label] }
        $least = 0
        for ($i = 1; $i -lt $parts; $i++) { if ($load[$i] -lt $load[$least]) { $least = $i } }
        $total[$least] += $entry.Weight
        if ($entry.Serial) { $load[$least] += $entry.Weight }
        if ($least -eq $number - 1) { $entry }
    })
    $shards = @(foreach ($group in @($own | Group-Object { $_.Shell.Label })) {
        $shell = $group.Group[0].Shell
        foreach ($shard in @(Split-WorkerTestShards -TestFiles @($group.Group.File) -PureShardCount $shell.Shards -Weights (Get-WorkerTestShardWeights $shell.Name))) {
            [PSCustomObject]@{ Shell = $shell.Name; ShardId = '{0}-s{1}' -f $shell.Label, $shard.Index; Kind = $shard.Kind; Weight = $shard.Weight; Files = $shard.Files }
        }
    })
    return @($shards | Sort-Object @{ Expression = 'Weight'; Descending = $true }, @{ Expression = 'ShardId' })
}

function Format-WorkerTestFiles([string[]] $Files) {
    return (@($Files | ForEach-Object { [IO.Path]::GetFileName($_) -replace '\.Tests\.ps1\z' }) -join ', ')
}

function Get-WorkerTestProgress([string[]] $Files, [string] $Output) {
    # Pester runs the files in the given order and names each one when it is done.
    $done = @($Files | Where-Object { $Output -match ('(?m)\[[+-]\] ' + [regex]::Escape($_)) })
    $left = @($Files | Where-Object { $done -notcontains $_ })
    $text = 'Done: ' + $(if ($done.Count -gt 0) { Format-WorkerTestFiles $done } else { 'none' })
    if ($left.Count -gt 0) { $text += '. Running: ' + (Format-WorkerTestFiles $left[0]) }
    if ($left.Count -gt 1) { $text += '. Not reached: ' + (Format-WorkerTestFiles $left[1..($left.Count - 1)]) }
    return $text
}

function Merge-WorkerShardResults {
    param(
        [Parameter(Mandatory)] [string[]] $ExpectedFiles,
        [Parameter(Mandatory)] [object[]] $ShardOutcomes
    )
    $expectedNormalized = @($ExpectedFiles | ForEach-Object { [IO.Path]::GetFullPath($_).ToLowerInvariant() } | Sort-Object -Unique)
    $errors = [Collections.Generic.List[string]]::new()
    $seenFiles = @{}
    $totals = [ordered]@{
        Passed       = 0
        Failed       = 0
        Skipped      = 0
        Inconclusive = 0
        NotRun       = 0
        Total        = 0
    }

    foreach ($outcome in $ShardOutcomes) {
        $id = [string]$outcome.ShardId
        if ($outcome.ExitCode -ne 0) {
            $errors.Add("Shard ${id}: exited with code $($outcome.ExitCode)")
        }
        if ($null -eq $outcome.Summary) {
            $errors.Add("Shard ${id}: missing or unreadable result summary")
            continue
        }
        $s = $outcome.Summary
        if ([string]$s.Result -cne 'Passed') {
            $errors.Add("Shard ${id}: Pester result was '$($s.Result)'")
        }
        if ([int]$s.TotalCount -le 0) {
            $errors.Add("Shard ${id}: executed 0 tests")
        }
        if ([int]$s.PassedCount -ne [int]$s.TotalCount) {
            $errors.Add("Shard ${id}: the passed count does not match the discovered test count")
        }
        if ([int]$s.FailedCount -ne 0) {
            $errors.Add("Shard ${id}: $($s.FailedCount) failed test(s)")
        }
        if ([int]$s.SkippedCount -ne 0) {
            $errors.Add("Shard ${id}: $($s.SkippedCount) skipped test(s)")
        }
        if ([int]$s.InconclusiveCount -ne 0) {
            $errors.Add("Shard ${id}: $($s.InconclusiveCount) inconclusive test(s)")
        }
        if ([int]$s.NotRunCount -ne 0) {
            $errors.Add("Shard ${id}: $($s.NotRunCount) not-run test(s)")
        }

        $totals.Passed += [int]$s.PassedCount
        $totals.Failed += [int]$s.FailedCount
        $totals.Skipped += [int]$s.SkippedCount
        $totals.Inconclusive += [int]$s.InconclusiveCount
        $totals.NotRun += [int]$s.NotRunCount
        $totals.Total += [int]$s.TotalCount

        $assigned = @($outcome.AssignedFiles | ForEach-Object { [IO.Path]::GetFullPath($_).ToLowerInvariant() } | Sort-Object)
        $executed = @($s.ExecutedFiles | Where-Object { $_ } | ForEach-Object { [IO.Path]::GetFullPath($_).ToLowerInvariant() } | Sort-Object)
        $uniqueExec = @($executed | Sort-Object -Unique)
        if ($executed.Count -ne $uniqueExec.Count) {
            $errors.Add("Shard ${id}: duplicate file execution detected")
        }
        if (@(Compare-Object -ReferenceObject $assigned -DifferenceObject $uniqueExec).Count -ne 0) {
            $errors.Add("Shard ${id}: executed files did not match assigned files (assigned=$($assigned.Count), executed=$($uniqueExec.Count))")
        }
        foreach ($f in $uniqueExec) {
            if ($seenFiles.ContainsKey($f)) {
                $errors.Add("Shard ${id}: file executed more than once across shards: $f")
            } else {
                $seenFiles[$f] = $id
            }
        }
    }

    $seenList = @($seenFiles.Keys | Sort-Object)
    $missing = @($expectedNormalized | Where-Object { !$seenFiles.ContainsKey($_) })
    $extra = @($seenList | Where-Object { $expectedNormalized -notcontains $_ })
    if ($missing.Count -gt 0) {
        $errors.Add("Missing executed test file(s): $($missing -join ', ')")
    }
    if ($extra.Count -gt 0) {
        $errors.Add("Unexpected executed test file(s): $($extra -join ', ')")
    }
    if ($totals.Total -le 0) {
        $errors.Add('Total executed test count is zero')
    }

    return [PSCustomObject]@{
        Ok            = ($errors.Count -eq 0)
        Errors        = @($errors)
        Passed        = $totals.Passed
        Failed        = $totals.Failed
        Skipped       = $totals.Skipped
        Inconclusive  = $totals.Inconclusive
        NotRun        = $totals.NotRun
        Total         = $totals.Total
        ExecutedCount = $seenList.Count
    }
}
