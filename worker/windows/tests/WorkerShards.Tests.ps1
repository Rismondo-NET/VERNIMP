BeforeAll {
    Set-StrictMode -Version 3
    . (Join-Path $PSScriptRoot 'fixtures/WorkerShards.ps1')
}

Describe 'Worker test files' {
    BeforeAll {
        # The test files below a folder that do not start strict or that change it later.
        function Get-LooseTest([string] $Folder) {
            foreach ($file in Get-ChildItem -LiteralPath $Folder -Recurse -File -Filter '*.Tests.ps1') {
                $code = [Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$null)
                $first = @($code.EndBlock.Statements | Where-Object { $_.Extent.Text -cmatch '\ABeforeAll \{\s+(?:#.*\s+)*Set-StrictMode -Version 3\b' })
                $other = @($code.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -match '(?:\A|\\)Set-StrictMode\z' }, $true) |
                    Where-Object { $_.Extent.Text -cne 'Set-StrictMode -Version 3' })
                if (!$first.Count -or $other.Count) { $file.Name }
            }
        }
    }
    It 'run as strict as the agent itself' {
        # Without it a test passes where the agent stops: at a missing property, a missing variable or an index beyond the end.
        Get-LooseTest $PSScriptRoot | Should -BeNullOrEmpty
    }
    It 'are found in every folder, also when they are strict only at first' {
        $below = (New-Item -ItemType Directory (Join-Path $TestDrive 'loose/below') -Force).FullName
        $strict = "BeforeAll {`n    Set-StrictMode -Version 3`n"
        foreach ($case in @(@('Good', "$strict}"), @('None', 'BeforeAll { }'), @('Off', "$strict    Set-StrictMode -Off`n}"),
            @('Lower', "$strict}`nDescribe 'x' { It 'y' { Set-StrictMode -Version 2 } }"))) { [IO.File]::WriteAllText("$below/$($case[0]).Tests.ps1", $case[1]) }
        @(Get-LooseTest (Split-Path -Parent $below) | Sort-Object) | Should -Be @('Lower.Tests.ps1', 'None.Tests.ps1', 'Off.Tests.ps1')
    }
}

Describe 'Worker test shard planner and result aggregator' {
    It 'partitions all discovered worker test files exactly once and keeps host-state files in one serial shard' {
        $testFiles = @(Get-ChildItem -LiteralPath $PSScriptRoot -Recurse -File -Filter '*.Tests.ps1' | Sort-Object FullName | ForEach-Object FullName)
        $shards = Split-WorkerTestShards -TestFiles $testFiles -PureShardCount 4
        $shards.Count | Should -Be 5
        $shards[0].Kind | Should -BeExactly 'host-state-serial'
        $serialLeaves = @($shards[0].Files | ForEach-Object { [IO.Path]::GetFileName($_) } | Sort-Object)
        # A file leaves this list only after a review of what it writes on the computer.
        $serialLeaves | Should -Be @('AgentRoot', 'Exchange', 'ExchangeDelivery', 'HoldTools', 'LoadedFunctions', 'LocalKeys', 'Nps', 'Pfx', 'Roots',
            'Safety', 'SetupAside', 'SetupLook', 'Transport' | ForEach-Object { "$_.Tests.ps1" })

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

    It 'gives every file to both shells once over all parts, and what tests only Windows PowerShell to that one' {
        $testFiles = @(Get-ChildItem -LiteralPath $PSScriptRoot -Recurse -File -Filter '*.Tests.ps1' | ForEach-Object FullName)
        $oneShell = @($testFiles | Where-Object { (Get-WorkerOneShellTestNames) -contains [IO.Path]::GetFileName($_) })
        $oneShell.Count | Should -Be @(Get-WorkerOneShellTestNames).Count
        # The state that one shell writes and the other reads needs both of them as the writer.
        $testFiles | Should -Contain (Join-Path $PSScriptRoot 'Binary-Journal.Tests.ps1')
        $oneShell | Should -Not -Contain (Join-Path $PSScriptRoot 'Binary-Journal.Tests.ps1')
        (Get-WorkerTestShardWeights 'pwsh.exe')['Binary-Journal.Tests.ps1'] | Should -BeGreaterThan 0
        foreach ($parts in 1, 2, 3) {
            $shards = @(foreach ($number in 1..$parts) {
                $own = @(Get-WorkerTestPlan $testFiles "$number/$parts")
                @($own.ShardId | Sort-Object -Unique).Count | Should -Be $own.Count
                # On one machine, what changes the computer runs one after another in each shell.
                @($own | Where-Object Kind -CEQ 'host-state-serial' | ForEach-Object Shell | Sort-Object) | Should -Be @('powershell.exe', 'pwsh.exe')
                $own
            })
            @($shards | Where-Object Shell -CEQ 'powershell.exe' | ForEach-Object Files | Sort-Object) | Should -Be @($testFiles | Sort-Object)
            @($shards | Where-Object Shell -CEQ 'pwsh.exe' | ForEach-Object Files | Sort-Object) | Should -Be @($testFiles | Where-Object { $oneShell -notcontains $_ } | Sort-Object)
        }
        $first = @(Get-WorkerTestPlan $testFiles)
        @($first.Weight) | Should -Be @($first.Weight | Sort-Object -Descending)
        { Get-WorkerTestPlan $testFiles '3/2' } | Should -Throw 'There is no part 3/2.'
    }

    It 'gives two machines about the same work, also in the group that runs one after another' {
        $testFiles = @(Get-ChildItem -LiteralPath $PSScriptRoot -Recurse -File -Filter '*.Tests.ps1' | ForEach-Object FullName)
        $whole = @(Get-WorkerTestPlan $testFiles)
        $half = @(foreach ($number in 1, 2) { , @(Get-WorkerTestPlan $testFiles "$number/2") })
        $all = ($whole | Measure-Object Weight -Sum).Sum
        foreach ($shell in 'powershell.exe', 'pwsh.exe') {
            $serial = ($whole | Where-Object { $_.Shell -ceq $shell -and $_.Kind -ceq 'host-state-serial' }).Weight
            foreach ($part in $half) { ($part | Where-Object { $_.Shell -ceq $shell -and $_.Kind -ceq 'host-state-serial' }).Weight | Should -BeLessThan (0.6 * $serial) }
        }
        foreach ($part in $half) { ($part | Measure-Object Weight -Sum).Sum | Should -BeLessThan (0.55 * $all) }
    }

    It 'divides the files alike on machines with another culture, order of files or folder' {
        $here = @(Get-ChildItem -LiteralPath $PSScriptRoot -Recurse -File -Filter '*.Tests.ps1' | ForEach-Object { $_.FullName.Substring($PSScriptRoot.Length) })
        $before = [Threading.Thread]::CurrentThread.CurrentCulture
        try {
            $plans = @(foreach ($machine in @('en-US', 'one'), @('th-TH', 'two/below'), @('da-DK', 'Three')) {
                [Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::GetCultureInfo($machine[0])
                $root = [IO.Path]::GetFullPath((Join-Path $TestDrive $machine[1]))
                $files = @($here | ForEach-Object { $root + $_ })
                [Array]::Reverse($here)
                $lines = @(foreach ($number in 1, 2) {
                    foreach ($shard in Get-WorkerTestPlan $files "$number/2") { foreach ($file in $shard.Files) { "$number $($shard.Shell) $($file.Substring($root.Length))" } }
                })
                [Array]::Sort($lines, [StringComparer]::Ordinal)
                $lines -join "`n"
            })
        } finally { [Threading.Thread]::CurrentThread.CurrentCulture = $before }
        $plans[1] | Should -BeExactly $plans[0]
        $plans[2] | Should -BeExactly $plans[0]
    }

    It 'names the file that a stopped shard was in' {
        $files = 'C:\a b\One.Tests.ps1', 'C:\a b\Two.Tests.ps1', 'C:\a b\Three.Tests.ps1', 'C:\a b\Four.Tests.ps1'
        $esc = [string][char]27
        $output = "Running tests.`n$esc[32m[+] C:\a b\One.Tests.ps1$esc[0m 38s`n$esc[91m[-] C:\a b\Two.Tests.ps1 failed with:$esc[0m`n"
        Get-WorkerTestProgress $files $output | Should -BeExactly 'Done: One, Two. Running: Three. Not reached: Four'
        Get-WorkerTestProgress $files '' | Should -BeExactly 'Done: none. Running: One. Not reached: Two, Three, Four'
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
