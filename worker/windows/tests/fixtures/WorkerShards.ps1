#Requires -Version 5.1
# Deterministic shard planning and strict result aggregation for opt-in parallel
# execution of the Windows worker Pester suite (VERNIMP_LOCAL_QA_FAST=1).

function Get-WorkerTestShardWeights {
    return @{
        'Upgrade.Tests.ps1'              = 25.1
        'Binary-Takeover.Tests.ps1'      = 16.2
        'Transport.Tests.ps1'            = 16.0
        'LdapsRecovery.Tests.ps1'        = 13.5
        'InventoryCapacity.Tests.ps1'    = 13.2
        'LdapsInitialization.Tests.ps1'  = 12.0
        'AgentRoot.Tests.ps1'            = 13.0
        'SetupWizard.Tests.ps1'          = 10.6
        'Safety.Tests.ps1'               = 9.4
        'Pfx.Tests.ps1'                  = 8.2
        'WindowsTargets.Tests.ps1'       = 8.1
        'Guards.Tests.ps1'               = 6.6
        'ServiceTargets.Tests.ps1'       = 150.0
        'HttpSysApp.Tests.ps1'           = 6.0
        'Discovery.Tests.ps1'            = 4.9
        'Roles.Tests.ps1'                = 3.6
        'ClockWait.Tests.ps1'            = 3.2
        'Services.Tests.ps1'             = 2.9
        'HeldBindings.Tests.ps1'         = 1.2
        'Operations.Tests.ps1'           = 2.4
        'IisWrites.Tests.ps1'            = 2.2
        'Adcs.Tests.ps1'                 = 1.9
        'SystemPaths.Tests.ps1'          = 1.5
        'SetupLdapsConsent.Tests.ps1'    = 1.5
        'Dns.Tests.ps1'                  = 1.1
        'FailureReasons.Tests.ps1'       = 0.9
        'Bindings.Tests.ps1'             = 0.7
        'CertificateDetails.Tests.ps1'   = 0.6
        'UnattendedSetup.Tests.ps1'      = 0.5
        'InventoryDetailsFit.Tests.ps1'  = 0.4
        'WindowsTargetsNative.Tests.ps1' = 0.2
        'SetupAgent.Tests.ps1'           = 0.1
        'WorkerShards.Tests.ps1'         = 0.2
    }
}

function Get-WorkerHostStateTestNames {
    # Tests that create/remove per-run HKCU registry keys, CurrentUser certificate stores,
    # or start the loopback Go fixture are conservatively kept in one serial shard per shell.
    return @('Transport.Tests.ps1', 'AgentRoot.Tests.ps1', 'Pfx.Tests.ps1', 'Safety.Tests.ps1')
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
