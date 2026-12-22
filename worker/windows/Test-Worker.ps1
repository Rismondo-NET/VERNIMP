#Requires -Version 5.1
# Tests must never write to Root, CA, AuthRoot, TrustedPublisher or TrustedPeople
# under CurrentUser or LocalMachine, and must never trigger a Windows dialog.
# All persistent certificate tests create and delete their own per-run unique
# CurrentUser stores. Never run the install, start or uninstall scripts here.
[CmdletBinding()]
param(
    [switch] $InChild,
    [string] $ShardSpec = ''
)
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'The worker suite requires Windows.' }

function Get-WorkerTestTrustSnapshot {
    foreach ($scope in @('CurrentUser','LocalMachine')) {
        foreach ($name in @('Root','CA','AuthRoot','TrustedPublisher','TrustedPeople')) {
            $path = "Cert:\$scope\$name"
            $thumbprints = @(if (Test-Path -LiteralPath $path) { Get-ChildItem -LiteralPath $path | ForEach-Object Thumbprint | Sort-Object })
            $scope + '/' + $name + ':' + $thumbprints.Count + ':' + ($thumbprints -join ',')
        }
    }
}

function Stop-WorkerTestShard([Diagnostics.Process] $Process) {
    # CI runs the parent in PowerShell 7. Include the shard's own fixture
    # and compiler children when cancelling, even if they hold pipes open.
    if ($PSVersionTable.PSVersion.Major -ge 7) { $Process.Kill($true) }
    else { $Process.Kill() }
}

function Invoke-WorkerFastParallelSuite {
    param(
        [Parameter(Mandatory)] [string] $ScriptPath,
        [Parameter(Mandatory)] [string] $TestsDir
    )
    . (Join-Path $TestsDir 'fixtures/WorkerShards.ps1')
    $testFiles = @(Get-ChildItem -LiteralPath $TestsDir -Recurse -File -Filter '*.Tests.ps1' | Sort-Object FullName | ForEach-Object FullName)
    if ($testFiles.Count -eq 0) { throw "No worker test files found under $TestsDir." }

    $cpuCount = [Math]::Max(1, [Environment]::ProcessorCount)
    $shellPlans = @(
        @{ Shell = 'powershell.exe'; Label = 'ps51'; PureShards = [Math]::Max(1, [Math]::Min(4, [int][Math]::Floor($cpuCount / 4))) },
        @{ Shell = 'pwsh.exe';       Label = 'ps7';  PureShards = [Math]::Max(1, [Math]::Min(3, [int][Math]::Floor($cpuCount / 6))) }
    )

    # Give the shards and the processes they start only Pester and the modules of
    # the shell itself. A build host can have hundreds of other modules, and every
    # new PowerShell process would search them all.
    $pester = @(Get-Module -ListAvailable -Name Pester | Where-Object { $_.Version -eq [version]'5.9.1' })
    if ($pester.Count -eq 0) { throw 'Pester 5.9.1 was not found.' }
    $pesterRoot = Split-Path -Parent (Split-Path -Parent $pester[0].ModuleBase)
    $windowsModules = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\Modules'
    $shellPlans[0].Modules = @($pesterRoot, $windowsModules)
    $shellPlans[1].Modules = @($pesterRoot, (Join-Path (Split-Path -Parent (Get-Command pwsh.exe -CommandType Application | Select-Object -First 1).Source) 'Modules'), $windowsModules)

    # Binary takeover starts a fresh Windows PowerShell for each scenario.
    # On a four-core runner it can take longer than all other files combined.
    # The third shard keeps the matrices of ServiceTargets apart from the rest.
    $weights = Get-WorkerTestShardWeights
    if ($cpuCount -ge 4) {
        $weights['Binary-Takeover.Tests.ps1'] = ($weights.Values | Measure-Object -Sum).Sum
        foreach ($plan in $shellPlans) { $plan.PureShards = [Math]::Max(3, $plan.PureShards) }
    }

    # Keep per-shard TEMP paths short so legacy Windows PowerShell 5.1 / csc.exe
    # callers (e.g. Binary-Takeover) stay well below the 260-character MAX_PATH limit.
    $runRoot = Join-Path ([IO.Path]::GetTempPath()) ('vw-' + [IO.Path]::GetRandomFileName())
    $runRoot = (New-Item -ItemType Directory -Path $runRoot -ErrorAction Stop).FullName
    $jobs = [Collections.Generic.List[object]]::new()
    $trustBefore = @(Get-WorkerTestTrustSnapshot)
    $suiteWatch = [Diagnostics.Stopwatch]::StartNew()
    $suiteExit = 0
    $shardSeq = 0
    try {
        foreach ($plan in $shellPlans) {
            $shards = @(Split-WorkerTestShards -TestFiles $testFiles -PureShardCount $plan.PureShards -Weights $weights)
            Write-Host ("== Worker tests ({0}, fast parallel: {1} shards, {2} files)" -f $plan.Shell, $shards.Count, $testFiles.Count)
            foreach ($shard in $shards) {
                $shardId = '{0}-s{1}' -f $plan.Label, $shard.Index
                $shardTemp = Join-Path $runRoot ('t' + $shardSeq)
                $shardSeq++
                $null = [IO.Directory]::CreateDirectory($shardTemp)
                $specPath = Join-Path $runRoot ('s-' + $shardId + '.json')
                $resultPath = Join-Path $runRoot ('r-' + $shardId + '.json')
                $specJson = ConvertTo-Json -Depth 4 -InputObject ([ordered]@{
                    Shell      = $plan.Shell
                    ShardId    = $shardId
                    Kind       = $shard.Kind
                    Files      = @($shard.Files)
                    ResultPath = $resultPath
                })
                [IO.File]::WriteAllText($specPath, $specJson, [Text.UTF8Encoding]::new($false))

                $psi = [Diagnostics.ProcessStartInfo]::new()
                $psi.FileName = $plan.Shell
                $psi.Arguments = ('-NoLogo -NoProfile -NonInteractive -File "{0}" -InChild -ShardSpec "{1}"' -f $ScriptPath, $specPath)
                $psi.WorkingDirectory = Split-Path -Parent $ScriptPath
                $psi.UseShellExecute = $false
                $psi.CreateNoWindow = $true
                $psi.WindowStyle = [Diagnostics.ProcessWindowStyle]::Hidden
                $psi.RedirectStandardOutput = $true
                $psi.RedirectStandardError = $true
                $childPsModulePath = $plan.Modules -join [IO.Path]::PathSeparator
                $psi.EnvironmentVariables['TEMP'] = $shardTemp
                $psi.EnvironmentVariables['TMP'] = $shardTemp
                $psi.EnvironmentVariables['PSModulePath'] = $childPsModulePath
                $psi.EnvironmentVariables['POWERSHELL_TELEMETRY_OPTOUT'] = '1'
                $psi.EnvironmentVariables['POWERSHELL_UPDATECHECK'] = 'Off'

                $proc = [Diagnostics.Process]::new()
                $proc.StartInfo = $psi
                $sw = [Diagnostics.Stopwatch]::StartNew()
                $null = $proc.Start()
                $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
                $stderrTask = $proc.StandardError.ReadToEndAsync()
                $jobs.Add([PSCustomObject]@{
                    Shell         = $plan.Shell
                    ShardId       = $shardId
                    Kind          = $shard.Kind
                    AssignedFiles = @($shard.Files)
                    ResultPath    = $resultPath
                    Process       = $proc
                    StdoutTask    = $stdoutTask
                    StderrTask    = $stderrTask
                    Stopwatch     = $sw
                })
            }
        }

        # A hang guard only. GitHub runs all shards of both shells on four cores.
        $deadlineMs = 1260000
        foreach ($job in $jobs) {
            $remaining = [Math]::Max(1, $deadlineMs - [int]$suiteWatch.ElapsedMilliseconds)
            if (!$job.Process.WaitForExit($remaining)) {
                try { Stop-WorkerTestShard $job.Process } catch { }
                try { $job.Process.WaitForExit(5000) | Out-Null } catch { }
            }
            $job.Stopwatch.Stop()
        }

        foreach ($plan in $shellPlans) {
            $shellJobs = @($jobs | Where-Object { $_.Shell -ceq $plan.Shell })
            $outcomes = [Collections.Generic.List[object]]::new()
            $failedLogs = [Collections.Generic.List[string]]::new()

            foreach ($job in $shellJobs) {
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
                $dur = if ($null -ne $summary -and $null -ne $summary.DurationSeconds) { [double]$summary.DurationSeconds } else { $job.Stopwatch.Elapsed.TotalSeconds }
                $passedText = if ($null -ne $summary) { "$($summary.PassedCount)/$($summary.TotalCount)" } else { 'no-summary' }
                Write-Host ("  [{0}] {1} ({2}): exit={3} tests={4} files={5} in {6:N2}s" -f $job.ShardId, $job.Kind, $job.Shell, $exitVal, $passedText, $job.AssignedFiles.Count, $dur)
                if ($null -ne $summary) { foreach ($slow in @($summary.SlowTests)) { if ($slow) { Write-Host "      $slow" } } }
                if ($exitVal -ne 0 -or $null -eq $summary -or $summary.Result -cne 'Passed' -or [int]$summary.FailedCount -ne 0 -or [int]$summary.SkippedCount -ne 0 -or [int]$summary.NotRunCount -ne 0) {
                    $failedLogs.Add("--- shard $($job.ShardId) ($($job.Shell)) exit=$exitVal ---`n$stdoutText`n$stderrText")
                }
            }

            $merged = Merge-WorkerShardResults -ExpectedFiles $testFiles -ShardOutcomes @($outcomes)
            Write-Host ("== Worker tests ({0}) summary: Tests Passed: {1}, Failed: {2}, Skipped: {3}, Inconclusive: {4}, NotRun: {5} (files: {6}/{7})" -f `
                $plan.Shell, $merged.Passed, $merged.Failed, $merged.Skipped, $merged.Inconclusive, $merged.NotRun, $merged.ExecutedCount, $testFiles.Count)
            if (!$merged.Ok) {
                $suiteExit = 1
                foreach ($errLine in $merged.Errors) { Write-Host "FAILED ($($plan.Shell)): $errLine" }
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
        if (@(Compare-Object $trustBefore @(Get-WorkerTestTrustSnapshot)).Count -ne 0) {
            throw 'Windows trust-store snapshot changed during the worker suite.'
        }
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
        $suiteExit = Invoke-WorkerFastParallelSuite -ScriptPath $PSCommandPath -TestsDir (Join-Path $PSScriptRoot 'tests')
        $global:LASTEXITCODE = $suiteExit
        if ($suiteExit -ne 0) { exit $suiteExit }
        return
    }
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
    if (@(Compare-Object $trustBefore @(Get-WorkerTestTrustSnapshot)).Count -ne 0) { throw 'Windows trust-store snapshot changed during the worker suite.' }
}
exit ([int]($result.Result -ne 'Passed' -or $result.TotalCount -eq 0 -or $result.SkippedCount -ne 0 -or $result.NotRunCount -ne 0))
