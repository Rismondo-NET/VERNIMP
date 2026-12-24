# The bridge of Binary-Worker.ps1 over a disposable legacy tree with a Scheduler stand-in, for Binary-Takeover and
# Binary-Journal. Both dot-source it once and call New-TestTakeover before each test. The shell of the test writes the
# journal and the holds with the functions of the product; the bridge always runs in Windows PowerShell 5.1.
$base = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
. "$base/Clock.ps1"
. "$base/Wire.ps1"
. "$base/State.ps1"
. "$base/Windows.ps1"
Initialize-WorkerTls
$powershell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell/v1.0/powershell.exe'
function Invoke-TestBridge([string] $Action, [switch] $BridgeEnvironment, [hashtable[]] $Requests) {
    if ($null -eq $Requests) { $Requests = @(@{ action = $Action }) }
    $commands = @($Requests | ForEach-Object { ConvertTo-Json -Compress $_ })
    $entry = Join-Path $code 'Binary-Worker.ps1'
    if ($BridgeEnvironment) {
        # Use the original bridge's minimal environment to exercise its
        # paths without the new Windows location variables. Scheduler is a stand-in.
        $system = [Environment]::SystemDirectory
        $info = [Diagnostics.ProcessStartInfo]::new($powershell, ('-NoLogo -NoProfile -NonInteractive -File "' + $entry + '"'))
        $info.WorkingDirectory = $state
        $info.UseShellExecute = $false
        $info.RedirectStandardInput = $true
        $info.RedirectStandardOutput = $true
        $info.EnvironmentVariables.Clear()
        $info.EnvironmentVariables['SystemRoot'] = Split-Path -Parent $system
        $info.EnvironmentVariables['windir'] = Split-Path -Parent $system
        $info.EnvironmentVariables['COMSPEC'] = Join-Path $system 'cmd.exe'
        $info.EnvironmentVariables['PATH'] = $system + ';' + (Split-Path -Parent $powershell)
        $info.EnvironmentVariables['PSModulePath'] = Join-Path (Split-Path -Parent $powershell) 'Modules'
        $info.EnvironmentVariables['OS'] = 'Windows_NT'
        $info.EnvironmentVariables['TEMP'] = $code
        $info.EnvironmentVariables['TMP'] = $code
        $child = [Diagnostics.Process]::Start($info)
        try {
            foreach ($command in $commands) { $child.StandardInput.WriteLine($command) }
            $child.StandardInput.Close()
            $output = $child.StandardOutput.ReadToEnd()
            $child.WaitForExit()
        } finally { $child.Dispose() }
    } else {
        $output = $commands | & $powershell -NoLogo -NoProfile -NonInteractive -File $entry
    }
    $i = 0
    foreach ($line in ($output -split '\r?\n')) {
        if ($line -eq '') { continue }
        $reply = ConvertFrom-Json -InputObject $line
        if ($reply.PSObject.Properties['failure']) { throw ('bridge ' + $Requests[$i].action + ': ' + $reply.failure) }
        $reply
        $i++
    }
}

function New-TestTakeover([string] $state) {
    $code = Join-Path $state 'agent-code'
    $null = [IO.Directory]::CreateDirectory($code)
    foreach ($name in @('Binary-Worker.ps1','Bootstrap-Worker.ps1','Windows.ps1','RolesDirectory.ps1','RolesRemote.ps1','Services.ps1','ServiceTargets.ps1',
        'Clock.ps1','Adcs.ps1','Dns.ps1','Wire.ps1','State.ps1','Agent.ps1','HttpSys.cs','WindowsTargets.cs','Secrets.cs','TlsValidation.cs')) {
        [IO.File]::Copy((Join-Path $base $name), (Join-Path $code $name))
    }
    Write-WorkerText (Join-Path $state 'Wire.ps1') "`$script:WorkerV1 = @{ Version = '1'; Agent = '1.1.0' }"
    Write-WorkerText (Join-Path $state 'identity.json') (ConvertTo-Json -Compress @{
        origin = 'https://worker.lab:8444/'; hostname = 'win.lab'; root = ('a' * 64); public_key = ('a' * 64)
        id = 'worker_1'; client = ('b' * 64); receipt = ''; key = ('VernimpWorker-' + ('a' * 32))
    })
    $journal = Open-WorkerJournal $state
    $binding = @{ kind = 'iis'; params = @{ site = 'Default Web Site'; ip = '*'; port = '443'; hostname = '' } }
    foreach ($op in @(
        @{ id = 'op_completed'; written = ('c' * 64); previous = ('d' * 64); status = 'ok'; result = @{} },
        @{ id = 'op_held'; written = ('e' * 64); previous = ('c' * 64); status = 'failed'; result = @{ reason = 'binding_iis_other_changed'; held = $true } },
        @{ id = 'op_rollback'; written = ('c' * 64); previous = ('e' * 64); status = 'ok'; result = @{} }
    )) {
        Add-WorkerJournal $journal @{ phase = 'intent'; id = $op.id }
        Add-WorkerJournal $journal @{ phase = 'effect'; id = $op.id; effect = @{kind = 'bind'; binding = $binding; previous = $op.previous; written = $op.written} }
        Add-WorkerJournal $journal @{ phase = 'result'; id = $op.id; report = @{ id = $op.id; lease = 'lease'; status = $op.status; result = $op.result } }
    }
    Save-WorkerIisHolds $state @(@{ ip = '*'; port = '443'; since = '2026-12-10T05:00:00Z'; reason = 'binding_iis_other_changed'; operation = 'op_held' })
    [IO.File]::AppendAllText((Join-Path $code 'Wire.ps1'), @'

function Read-WorkerRoot { return $null }
'@)
    [IO.File]::AppendAllText((Join-Path $code 'Windows.ps1'), @'

$script:fixtureState = Split-Path -Parent $PSScriptRoot
$script:fixtureLog = Join-Path $script:fixtureState 'scheduler.log'
$script:fixtureIsRestore = [IO.File]::Exists((Join-Path $script:fixtureState 'task.suspended'))
$folder = [Security.SecurityElement]::Escape($script:fixtureState)
$windowsPowerShell = [Security.SecurityElement]::Escape([IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell\v1.0\powershell.exe'))
# Synthetic XML of the 1.1.0 registration. Only absolute paths and dates are
# substituted for the fixture. The ScheduledTasks module returns the alias SYSTEM.
[xml]$definition = @"
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task" version="1.4">
  <RegistrationInfo><URI>\VERNIMP Worker</URI></RegistrationInfo>
  <Triggers><BootTrigger/><TimeTrigger><Repetition><Interval>PT5M</Interval></Repetition><StartBoundary>2026-12-09T18:05:46+01:00</StartBoundary></TimeTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><StartWhenAvailable>true</StartWhenAvailable><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><IdleSettings><Duration>PT10M</Duration><WaitTimeout>PT1H</WaitTimeout><StopOnIdleEnd>true</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings><UseUnifiedSchedulingEngine>true</UseUnifiedSchedulingEngine></Settings>
  <Actions Context="Author"><Exec><Command>$windowsPowerShell</Command><Arguments>-NoLogo -NoProfile -NonInteractive -File "$folder\Bootstrap-Worker.ps1"</Arguments><WorkingDirectory>$folder</WorkingDirectory></Exec></Actions>
</Task>
"@
$script:fixtureTask = [pscustomobject]@{
    TaskName = 'VERNIMP Worker'; TaskPath = '\'; State = 'Running'; Settings = [pscustomobject]@{ Enabled = $true }
    Actions = @([pscustomobject]@{
        Arguments = $definition.Task.Actions.Exec.Arguments
        Execute = $definition.Task.Actions.Exec.Command
        WorkingDirectory = $definition.Task.Actions.Exec.WorkingDirectory
    })
    Principal = [pscustomobject]@{
        UserId = if ([IO.File]::Exists((Join-Path $script:fixtureState 'foreign-task'))) { 'different-user' }
                 elseif ([IO.File]::Exists((Join-Path $script:fixtureState 'use-sid'))) { $definition.Task.Principals.Principal.UserId }
                 else { 'SYSTEM' }
    }
}
$script:fixtureLock = $null
if ($script:fixtureIsRestore) {
    $script:fixtureTask.Settings.Enabled = $false
    $script:fixtureTask.State = 'Disabled'
} elseif (![IO.File]::Exists((Join-Path $script:fixtureState 'binary-mode-test'))) {
    $script:fixtureLock = [IO.File]::Open((Join-Path $script:fixtureState 'instance.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
}
function Get-WorkerDirectory { return $script:fixtureState }
function Assert-WorkerRuntime {}
function Assert-WorkerAdmin {}
function Assert-WorkerSystem {}
function Assert-WorkerAcl {}
function Get-ScheduledTask {
    [CmdletBinding()]param([string]$TaskName, [string]$TaskPath)
    return $script:fixtureTask
}
function Disable-ScheduledTask($InputObject) {
    [IO.File]::AppendAllText($script:fixtureLog, ('disabled' + [Environment]::NewLine))
    $script:fixtureTask.Settings.Enabled = $false
}
function Stop-ScheduledTask($InputObject) {
    [IO.File]::AppendAllText($script:fixtureLog, ('stopped' + [Environment]::NewLine))
    $script:fixtureTask.State = 'Disabled'
}
function Enable-ScheduledTask($InputObject) {
    [IO.File]::AppendAllText($script:fixtureLog, ('enabled' + [Environment]::NewLine))
    $script:fixtureTask.Settings.Enabled = $true
}
function Start-ScheduledTask($TaskName,$TaskPath) {
    [IO.File]::AppendAllText($script:fixtureLog, ('started' + [Environment]::NewLine))
    $script:fixtureTask.State = 'Running'
    throw 'simulated Scheduler reply lost after start'
}
'@)
    [IO.File]::AppendAllText((Join-Path $code 'Clock.ps1'), @'

function New-WorkerClock {
    return @{
        Elapsed = { 0.0 }
        Utc = { [datetime]'2026-12-10T05:00:00Z' }
        Wait = {
            param($Seconds)
            if ($null -ne $script:fixtureLock) {
                $script:fixtureLock.Dispose(); $script:fixtureLock = $null
                [IO.File]::AppendAllText($script:fixtureLog, ('lock released' + [Environment]::NewLine))
            }
        }
    }
}
'@)
}
