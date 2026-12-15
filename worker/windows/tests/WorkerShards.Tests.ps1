BeforeAll {
    . (Join-Path $PSScriptRoot 'fixtures/WorkerShards.ps1')
}

Describe 'Worker test shard planner and result aggregator' {
    It 'partitions all discovered worker test files exactly once and keeps host-state files in one serial shard' {
        $testFiles = @(Get-ChildItem -LiteralPath $PSScriptRoot -Recurse -File -Filter '*.Tests.ps1' | Sort-Object FullName | ForEach-Object FullName)
        $shards = Split-WorkerTestShards -TestFiles $testFiles -PureShardCount 4
        $shards.Count | Should -Be 5
        $shards[0].Kind | Should -BeExactly 'host-state-serial'
        $serialLeaves = @($shards[0].Files | ForEach-Object { [IO.Path]::GetFileName($_) } | Sort-Object)
        foreach ($name in 'Pfx.Tests.ps1', 'Safety.Tests.ps1', 'Transport.Tests.ps1') {
            $serialLeaves | Should -Contain $name
        }

        $allAssigned = @($shards | ForEach-Object { $_.Files } | Sort-Object)
        $allAssigned.Count | Should -Be $testFiles.Count
        @($allAssigned | Sort-Object -Unique).Count | Should -Be $testFiles.Count
        @(Compare-Object -ReferenceObject $testFiles -DifferenceObject $allAssigned).Count | Should -Be 0
    }

    It 'assigns newly added unknown test files deterministically without dropping them' {
        $root = Join-Path $TestDrive 'synthetic'
        $files = @(
            (Join-Path $root 'Adcs.Tests.ps1'),
            (Join-Path $root 'Bindings.Tests.ps1'),
            (Join-Path $root 'Safety.Tests.ps1'),
            (Join-Path $root 'UnlistedFuture.Tests.ps1')
        )
        $first = Split-WorkerTestShards -TestFiles $files -PureShardCount 2
        $second = Split-WorkerTestShards -TestFiles $files -PureShardCount 2
        @($first | ForEach-Object { $_.Files -join '|' }) | Should -Be @($second | ForEach-Object { $_.Files -join '|' })
        @($first | ForEach-Object { $_.Files }) | Should -Contain ([IO.Path]::GetFullPath((Join-Path $root 'UnlistedFuture.Tests.ps1')))
        $first[0].Kind | Should -BeExactly 'host-state-serial'
        $first[0].Files | Should -Contain $files[3]
        $first[0].Files | Should -Not -Contain $files[0]
    }

    It 'accepts a complete, passing shard set and rejects crashes, missing summaries, skips, failures, and missing files' {
        $root = Join-Path $TestDrive 'merge'
        $f1 = [IO.Path]::GetFullPath((Join-Path $root 'One.Tests.ps1'))
        $f2 = [IO.Path]::GetFullPath((Join-Path $root 'Two.Tests.ps1'))
        $good = @(
            [PSCustomObject]@{
                ShardId = 's0'; ExitCode = 0; AssignedFiles = @($f1)
                Summary = [PSCustomObject]@{ Result = 'Passed'; TotalCount = 10; PassedCount = 10; FailedCount = 0; SkippedCount = 0; InconclusiveCount = 0; NotRunCount = 0; ExecutedFiles = @($f1) }
            },
            [PSCustomObject]@{
                ShardId = 's1'; ExitCode = 0; AssignedFiles = @($f2)
                Summary = [PSCustomObject]@{ Result = 'Passed'; TotalCount = 15; PassedCount = 15; FailedCount = 0; SkippedCount = 0; InconclusiveCount = 0; NotRunCount = 0; ExecutedFiles = @($f2) }
            }
        )
        $ok = Merge-WorkerShardResults -ExpectedFiles @($f1, $f2) -ShardOutcomes $good
        $ok.Ok | Should -BeTrue
        $ok.Total | Should -Be 25
        $ok.Passed | Should -Be 25
        $ok.ExecutedCount | Should -Be 2

        # A partial report cannot prove that every discovered test passed.
        $incomplete = $good[1].Summary.PSObject.Copy()
        $incomplete.PassedCount--
        $short = @($good[0], [PSCustomObject]@{
            ShardId = 's1'; ExitCode = 0; AssignedFiles = @($f2); Summary = $incomplete
        })
        (Merge-WorkerShardResults -ExpectedFiles @($f1, $f2) -ShardOutcomes $short).Ok | Should -BeFalse

        # Missing summary (e.g. process crashed before writing JSON)
        $crashed = @($good[0], [PSCustomObject]@{ ShardId = 's1'; ExitCode = 1; AssignedFiles = @($f2); Summary = $null })
        (Merge-WorkerShardResults -ExpectedFiles @($f1, $f2) -ShardOutcomes $crashed).Ok | Should -BeFalse

        # Non-zero exit code even if summary looked green
        $badExit = @($good[0], [PSCustomObject]@{ ShardId = 's1'; ExitCode = 1; AssignedFiles = @($f2); Summary = $good[1].Summary })
        (Merge-WorkerShardResults -ExpectedFiles @($f1, $f2) -ShardOutcomes $badExit).Ok | Should -BeFalse

        # Skipped test in a shard
        $skipped = @($good[0], [PSCustomObject]@{
            ShardId = 's1'; ExitCode = 0; AssignedFiles = @($f2)
            Summary = [PSCustomObject]@{ Result = 'Passed'; TotalCount = 15; PassedCount = 14; FailedCount = 0; SkippedCount = 1; InconclusiveCount = 0; NotRunCount = 0; ExecutedFiles = @($f2) }
        })
        (Merge-WorkerShardResults -ExpectedFiles @($f1, $f2) -ShardOutcomes $skipped).Ok | Should -BeFalse

        # NotRun test in a shard
        $notRun = @($good[0], [PSCustomObject]@{
            ShardId = 's1'; ExitCode = 0; AssignedFiles = @($f2)
            Summary = [PSCustomObject]@{ Result = 'Passed'; TotalCount = 15; PassedCount = 14; FailedCount = 0; SkippedCount = 0; InconclusiveCount = 0; NotRunCount = 1; ExecutedFiles = @($f2) }
        })
        (Merge-WorkerShardResults -ExpectedFiles @($f1, $f2) -ShardOutcomes $notRun).Ok | Should -BeFalse

        # Missing file execution
        $missingFile = @($good[0], [PSCustomObject]@{
            ShardId = 's1'; ExitCode = 0; AssignedFiles = @($f2)
            Summary = [PSCustomObject]@{ Result = 'Passed'; TotalCount = 15; PassedCount = 15; FailedCount = 0; SkippedCount = 0; InconclusiveCount = 0; NotRunCount = 0; ExecutedFiles = @() }
        })
        (Merge-WorkerShardResults -ExpectedFiles @($f1, $f2) -ShardOutcomes $missingFile).Ok | Should -BeFalse

        # Duplicate file execution across shards
        $dupFile = @($good[0], [PSCustomObject]@{
            ShardId = 's1'; ExitCode = 0; AssignedFiles = @($f1)
            Summary = [PSCustomObject]@{ Result = 'Passed'; TotalCount = 10; PassedCount = 10; FailedCount = 0; SkippedCount = 0; InconclusiveCount = 0; NotRunCount = 0; ExecutedFiles = @($f1) }
        })
        (Merge-WorkerShardResults -ExpectedFiles @($f1, $f2) -ShardOutcomes $dupFile).Ok | Should -BeFalse
    }
}
