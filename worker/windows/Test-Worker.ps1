#Requires -Version 5.1
# Tests must never write to Root, CA, AuthRoot, TrustedPublisher or TrustedPeople
# under CurrentUser or LocalMachine, and must never trigger a Windows dialog.
# All persistent certificate tests create and delete their own per-run unique
# CurrentUser stores. Never run the install, start or uninstall scripts here.
[CmdletBinding()]
param(
    [switch] $InChild,
    [string] $ShardSpec = '',
    # '1/2' runs the first half of the parallel suite and '2/2' the rest, for two machines as in CI.
    [ValidatePattern('\A[1-9]/[1-9]\z')] [string] $Part = '1/1',
    # Below the limit of the workflow, so that the suite can still say what it stopped.
    [ValidateRange(1, 240)] [int] $LimitMinutes = 20
)
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'The worker suite requires Windows.' }

function Get-WorkerTestTrustSnapshot {
    foreach ($scope in @('CurrentUser','LocalMachine')) {
        foreach ($name in @('Root','CA','AuthRoot','TrustedPublisher','TrustedPeople')) {
            $path = "Cert:\$scope\$name"
            "$scope/$name" # an empty store has a line as well
            if (Test-Path -LiteralPath $path) { Get-ChildItem -LiteralPath $path | ForEach-Object { "$scope/$name $($_.Thumbprint) $($_.Subject)" } }
        }
    }
}

function Assert-WorkerTestTrustUnchanged([string[]] $Before) {
    $changed = @(Compare-Object $Before @(Get-WorkerTestTrustSnapshot) | ForEach-Object { $_.SideIndicator + ' ' + $_.InputObject })
    if ($changed.Count -ne 0) {
        throw "The trusted certificates of Windows changed during the worker suite, by a test or by Windows (=> new, <= gone):`n" + ($changed -join "`n")
    }
}

function Stop-WorkerTestShard([Diagnostics.Process] $Process) {
    # CI runs the parent in PowerShell 7. Include the shard's own fixture
    # and compiler children when cancelling, even if they hold pipes open.
    if ($PSVersionTable.PSVersion.Major -ge 7) { $Process.Kill($true) }
    else { $Process.Kill() }
}

function Start-WorkerTestShard($Shard, [string] $Name, [string] $RunRoot, [string] $ScriptPath, [hashtable] $Modules) {
    $temp = (New-Item -ItemType Directory -Path (Join-Path $RunRoot $Name) -ErrorAction Stop).FullName
    $specPath = Join-Path $RunRoot ('s-' + $Shard.ShardId + '.json')
    $resultPath = Join-Path $RunRoot ('r-' + $Shard.ShardId + '.json')
    $specJson = ConvertTo-Json -Depth 4 -InputObject ([ordered]@{
        Shell      = $Shard.Shell
        ShardId    = $Shard.ShardId
        Kind       = $Shard.Kind
        Files      = @($Shard.Files)
        ResultPath = $resultPath
    })
    [IO.File]::WriteAllText($specPath, $specJson, [Text.UTF8Encoding]::new($false))

    $psi = [Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $Shard.Shell
    $psi.Arguments = ('-NoLogo -NoProfile -NonInteractive -File "{0}" -InChild -ShardSpec "{1}"' -f $ScriptPath, $specPath)
    $psi.WorkingDirectory = Split-Path -Parent $ScriptPath
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.WindowStyle = [Diagnostics.ProcessWindowStyle]::Hidden
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.EnvironmentVariables['TEMP'] = $temp
    $psi.EnvironmentVariables['TMP'] = $temp
    $psi.EnvironmentVariables['PSModulePath'] = $Modules[$Shard.Shell]
    $psi.EnvironmentVariables['POWERSHELL_TELEMETRY_OPTOUT'] = '1'
    $psi.EnvironmentVariables['POWERSHELL_UPDATECHECK'] = 'Off'

    $watch = [Diagnostics.Stopwatch]::StartNew()
    $process = [Diagnostics.Process]::Start($psi)
    return [PSCustomObject]@{
        Shell         = $Shard.Shell
        ShardId       = $Shard.ShardId
        Kind          = $Shard.Kind
        AssignedFiles = @($Shard.Files)
        ResultPath    = $resultPath
        Process       = $process
        StdoutTask    = $process.StandardOutput.ReadToEndAsync()
        StderrTask    = $process.StandardError.ReadToEndAsync()
        Stopwatch     = $watch
        Stopped       = $false
    }
}

function Write-WorkerTestStartTime([string] $ModulePath) {
    # Many tests start a Windows PowerShell of their own. On a CI machine one such
    # start has taken a minute, here it takes a second. What it costs before the
    # tests compete for the processor tells whether the machine or the load is slow.
    $psi = [Diagnostics.ProcessStartInfo]::new((Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'))
    $psi.Arguments = '-NoLogo -NoProfile -NonInteractive -File "{0}"' -f (Join-Path $PSScriptRoot 'Windows.ps1')
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.EnvironmentVariables['PSModulePath'] = $ModulePath
    foreach ($start in 'first', 'second') {
        $watch = [Diagnostics.Stopwatch]::StartNew()
        $process = [Diagnostics.Process]::Start($psi)
        try {
            if (!$process.WaitForExit(120000)) { $process.Kill(); $null = $process.WaitForExit(5000) }
            Write-Host ('== {0} start of Windows PowerShell with the worker: {1:N1}s, exit={2}' -f $start, $watch.Elapsed.TotalSeconds, $process.ExitCode)
        } finally { $process.Dispose() }
    }
}

function Invoke-WorkerFastParallelSuite {
    param(
        [Parameter(Mandatory)] [string] $ScriptPath,
        [Parameter(Mandatory)] [string] $TestsDir,
        [Parameter(Mandatory)] [string] $Part,
        [Parameter(Mandatory)] [int] $LimitMinutes
    )
    . (Join-Path $TestsDir 'fixtures/WorkerShards.ps1')
    $testFiles = @(Get-ChildItem -LiteralPath $TestsDir -Recurse -File -Filter '*.Tests.ps1' | Sort-Object FullName | ForEach-Object FullName)
    if ($testFiles.Count -eq 0) { throw "No worker test files found under $TestsDir." }

    # Give the shards and the processes they start only Pester and the modules of
    # the shell itself. A build host can have hundreds of other modules, and every
    # new PowerShell process would search them all.
    $pester = @(Get-Module -ListAvailable -Name Pester | Where-Object { $_.Version -eq [version]'5.9.1' })
    if ($pester.Count -eq 0) { throw 'Pester 5.9.1 was not found.' }
    $pesterRoot = Split-Path -Parent (Split-Path -Parent $pester[0].ModuleBase)
    $windowsModules = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\Modules'
    $modules = @{
        'powershell.exe' = @($pesterRoot, $windowsModules) -join [IO.Path]::PathSeparator
        'pwsh.exe'       = @($pesterRoot, (Join-Path (Split-Path -Parent (Get-Command pwsh.exe -CommandType Application | Select-Object -First 1).Source) 'Modules'), $windowsModules) -join [IO.Path]::PathSeparator
    }
    $plan = @(Get-WorkerTestPlan -TestFiles $testFiles -Part $Part)
    # Every test process keeps about one core busy, and starts others.
    $slots = [Math]::Max(1, [Math]::Min(4, [Environment]::ProcessorCount))

    # Keep per-shard TEMP paths short so legacy Windows PowerShell 5.1 / csc.exe
    # callers (e.g. Binary-Takeover) stay well below the 260-character MAX_PATH limit.
    $runRoot = Join-Path ([IO.Path]::GetTempPath()) ('vw-' + [IO.Path]::GetRandomFileName())
    $runRoot = (New-Item -ItemType Directory -Path $runRoot -ErrorAction Stop).FullName
    $jobs = [Collections.Generic.List[object]]::new()
    $trustBefore = @(Get-WorkerTestTrustSnapshot)
    $suiteWatch = [Diagnostics.Stopwatch]::StartNew()
    $limitMs = $LimitMinutes * 60000
    $suiteExit = 0
    try {
        Write-WorkerTestStartTime $modules['powershell.exe']
        Write-Host ('== Worker tests, part {0}: {1} shards, at most {2} at a time, limit {3} minutes' -f $Part, $plan.Count, $slots, $LimitMinutes)
        $waiting = [Collections.Generic.Queue[object]]::new()
        foreach ($shard in $plan) { $waiting.Enqueue($shard) }
        $running = [Collections.Generic.List[object]]::new()
        while ($waiting.Count + $running.Count -gt 0) {
            while ($waiting.Count -gt 0 -and $running.Count -lt $slots) {
                $job = Start-WorkerTestShard $waiting.Dequeue() ('t' + $jobs.Count) $runRoot $ScriptPath $modules
                $jobs.Add($job); $running.Add($job)
            }
            $null = $running[0].Process.WaitForExit(200)
            foreach ($job in @($running)) {
                if ($job.Process.HasExited) { $job.Stopwatch.Stop(); $null = $running.Remove($job) }
            }
            if ($suiteWatch.ElapsedMilliseconds -lt $limitMs) { continue }
            foreach ($job in $running) {
                $job.Stopwatch.Stop()
                $job.Stopped = $true
                try { Stop-WorkerTestShard $job.Process; $null = $job.Process.WaitForExit(5000) } catch { }
            }
            break
        }

        foreach ($shell in @('powershell.exe','pwsh.exe')) {
            $expected = @($plan | Where-Object { $_.Shell -ceq $shell } | ForEach-Object { $_.Files })
            if ($expected.Count -eq 0) { continue }
            $outcomes = [Collections.Generic.List[object]]::new()
            $failedLogs = [Collections.Generic.List[string]]::new()
            foreach ($shard in @($waiting | Where-Object { $_.Shell -ceq $shell })) {
                Write-Host ('  [{0}] NOT STARTED within the {1} minutes for the whole suite: {2}' -f $shard.ShardId, $LimitMinutes, (Format-WorkerTestFiles $shard.Files))
            }

            foreach ($job in @($jobs | Where-Object { $_.Shell -ceq $shell })) {
                $exitVal = if ($job.Process.HasExited) { $job.Process.ExitCode } else { 124 }
                $stdoutText = ''
                $stderrText = ''
                try { if ($job.StdoutTask.Wait(5000)) { $stdoutText = $job.StdoutTask.Result } } catch { }
                try { if ($job.StderrTask.Wait(5000)) { $stderrText = $job.StderrTask.Result } } catch { }
                $summary = $null
                if (Test-Path -LiteralPath $job.ResultPath) {
                    try { $summary = [IO.File]::ReadAllText($job.ResultPath) | ConvertFrom-Json } catch { $summary = $null }
                }
                $outcomes.Add([PSCustomObject]@{
                    ShardId       = $job.ShardId
                    ExitCode      = $exitVal
                    AssignedFiles = @($job.AssignedFiles)
                    Summary       = $summary
                })
                if ($job.Stopped) {
                    Write-Host ('  [{0}] STOPPED after {1:N0}s by the limit of {2} minutes for the whole suite. {3}' -f $job.ShardId, $job.Stopwatch.Elapsed.TotalSeconds, $LimitMinutes, (Get-WorkerTestProgress $job.AssignedFiles $stdoutText))
                }
                $passedText = if ($null -ne $summary) { "$($summary.PassedCount)/$($summary.TotalCount)" } else { 'no-summary' }
                Write-Host ("  [{0}] {1} ({2}): exit={3} tests={4} files={5} in {6:N0}s" -f $job.ShardId, $job.Kind, $job.Shell, $exitVal, $passedText, $job.AssignedFiles.Count, $job.Stopwatch.Elapsed.TotalSeconds)
                if ($null -ne $summary) {
                    Write-Host ('      seconds: ' + $summary.FileSeconds)
                    foreach ($slow in @($summary.SlowTests)) { if ($slow) { Write-Host "      $slow" } }
                }
                if ($exitVal -ne 0 -or $null -eq $summary -or $summary.Result -cne 'Passed' -or [int]$summary.FailedCount -ne 0 -or [int]$summary.SkippedCount -ne 0 -or [int]$summary.NotRunCount -ne 0) {
                    $failedLogs.Add("--- shard $($job.ShardId) ($($job.Shell)) exit=$exitVal ---`n$stdoutText`n$stderrText")
                }
            }

            $merged = Merge-WorkerShardResults -ExpectedFiles $expected -ShardOutcomes @($outcomes)
            Write-Host ("== Worker tests ({0}) summary: Tests Passed: {1}, Failed: {2}, Skipped: {3}, Inconclusive: {4}, NotRun: {5} (files: {6}/{7})" -f `
                $shell, $merged.Passed, $merged.Failed, $merged.Skipped, $merged.Inconclusive, $merged.NotRun, $merged.ExecutedCount, $expected.Count)
            if (!$merged.Ok) {
                $suiteExit = 1
                foreach ($errLine in $merged.Errors) { Write-Host "FAILED ($shell): $errLine" }
                foreach ($logChunk in $failedLogs) { Write-Host $logChunk }
            }
        }
        Write-Host ("== Worker fast parallel suite completed in {0:N2}s" -f $suiteWatch.Elapsed.TotalSeconds)
    } finally {
        foreach ($job in $jobs) {
            if ($null -ne $job.Process) {
                try {
                    if (!$job.Process.HasExited) {
                        Stop-WorkerTestShard $job.Process
                        $null = $job.Process.WaitForExit(3000)
                    }
                } catch { }
                try { $job.Process.Dispose() } catch { }
            }
        }
        try {
            if (Test-Path -LiteralPath $runRoot) { Remove-Item -LiteralPath $runRoot -Recurse -Force }
        } catch { }
        Assert-WorkerTestTrustUnchanged $trustBefore
    }
    return $suiteExit
}

if (!$InChild) {
    $repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
    $moduleDirs = @((Join-Path $repo '.tools/psmodules'))
    foreach ($dir in $moduleDirs) {
        if (Test-Path -LiteralPath $dir) { $env:PSModulePath = $dir + [IO.Path]::PathSeparator + $env:PSModulePath }
    }
    if ($env:VERNIMP_LOCAL_QA_FAST -ceq '1') {
        $suiteExit = Invoke-WorkerFastParallelSuite -ScriptPath $PSCommandPath -TestsDir (Join-Path $PSScriptRoot 'tests') -Part $Part -LimitMinutes $LimitMinutes
        $global:LASTEXITCODE = $suiteExit
        if ($suiteExit -ne 0) { exit $suiteExit }
        return
    }
    if ($Part -cne '1/1') { throw 'Only the parallel suite (VERNIMP_LOCAL_QA_FAST=1) has parts.' }
    $suiteExit = 0
    foreach ($shell in @('powershell.exe','pwsh.exe')) {
        Write-Host "== Worker tests ($shell)"
        & $shell -NoLogo -NoProfile -NonInteractive -File $PSCommandPath -InChild
        if ($LASTEXITCODE -ne 0) { $suiteExit = 1 }
    }
    $global:LASTEXITCODE = $suiteExit
    if ($suiteExit -ne 0) { exit $suiteExit }
    return
}

Import-Module Pester -RequiredVersion 5.9.1 -ErrorAction Stop
if ($ShardSpec) {
    $spec = [IO.File]::ReadAllText($ShardSpec) | ConvertFrom-Json
    $files = @($spec.Files)
    if ($files.Count -eq 0) { throw "Shard spec $ShardSpec contained no test files." }
    $config = New-PesterConfiguration
    # Pester 5.9.1 probes the same HKCU parent in every process. On Windows
    # PowerShell that probe can fail before the first test runs. No worker
    # tests use TestRegistry:. Keep TestDrive and the host-state checks.
    $config.TestRegistry.Enabled = $false
    $config.Run.Path = $files
    $config.Run.PassThru = $true
    $config.Output.Verbosity = 'Normal'
    $result = Invoke-Pester -Configuration $config
    $executed = @(foreach ($container in @($result.Containers)) {
        if ([int]$container.TotalCount -le 0) { throw "No tests discovered in $($container.Item)." }
        if ($container.Item -is [IO.FileInfo]) { $container.Item.FullName }
        elseif ($container.Item) { [string]$container.Item }
    })
    $summaryObj = [ordered]@{
        Shell             = [string]$spec.Shell
        ShardId           = [string]$spec.ShardId
        Result            = [string]$result.Result
        TotalCount        = [int]$result.TotalCount
        PassedCount       = [int]$result.PassedCount
        FailedCount       = [int]$result.FailedCount
        SkippedCount      = [int]$result.SkippedCount
        InconclusiveCount = [int]$result.InconclusiveCount
        NotRunCount       = [int]$result.NotRunCount
        DurationSeconds   = [Math]::Round($result.Duration.TotalSeconds, 3)
        ExecutedFiles     = @($executed)
        FileSeconds       = @($result.Containers | Sort-Object Duration -Descending |
            ForEach-Object { '{0} {1:N0}' -f ([string]$_.Item -replace '\A.*[\\/]|\.Tests\.ps1\z'), $_.Duration.TotalSeconds }) -join ', '
        SlowTests         = @($result.Tests | Where-Object { $_.Duration.TotalSeconds -ge 10 } | Sort-Object Duration -Descending | Select-Object -First 5 |
            ForEach-Object { '{0:N0}s {1}' -f $_.Duration.TotalSeconds, $_.ExpandedPath })
    }
    [IO.File]::WriteAllText([string]$spec.ResultPath, (ConvertTo-Json -Depth 4 -InputObject $summaryObj), [Text.UTF8Encoding]::new($false))
    exit ([int]($result.Result -ne 'Passed' -or $result.TotalCount -eq 0 -or $result.FailedCount -ne 0 -or $result.SkippedCount -ne 0 -or $result.InconclusiveCount -ne 0 -or $result.NotRunCount -ne 0))
}

$config = New-PesterConfiguration
$config.Run.Path = Join-Path $PSScriptRoot 'tests'
$config.Run.PassThru = $true
$config.Output.Verbosity = 'Detailed'
$trustBefore = @(Get-WorkerTestTrustSnapshot)
try { $result = Invoke-Pester -Configuration $config }
finally {
    Assert-WorkerTestTrustUnchanged $trustBefore
}
exit ([int]($result.Result -ne 'Passed' -or $result.TotalCount -eq 0 -or $result.SkippedCount -ne 0 -or $result.NotRunCount -ne 0))
