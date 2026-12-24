#Requires -Version 5.1
# A Binary-Worker.ps1 of its own process for the tests that speak to it over its
# pipe. A request is sent once. When no answer comes, the error names the
# request, the time, the process and how far the script had come.

# Only a guard against a hang. A start takes a second on a quiet machine and
# took more than a minute on a busy runner.
$script:testBridgeLimit = 300000

function Start-TestBridge([string] $Code, [string] $State) {
    $steps = $State.TrimEnd('\', '/') + '.steps'
    if (![IO.File]::Exists($steps)) {
        # The scripts are copies made for this test. Each one notes that it is loaded.
        [IO.File]::WriteAllText($steps, '')
        $note = "`n[IO.File]::AppendAllText('" + $steps.Replace("'", "''") + "', ([DateTime]::UtcNow - [Diagnostics.Process]::GetCurrentProcess().StartTime.ToUniversalTime()).TotalSeconds.ToString('0.0') + ' s {0}; ')`n"
        foreach ($name in 'Windows.ps1','Clock.ps1','Wire.ps1','State.ps1','Agent.ps1') { [IO.File]::AppendAllText((Join-Path $Code $name), $note.Replace('{0}', $name)) }
        $wire = Join-Path $Code 'Wire.ps1'
        [IO.File]::AppendAllText($wire, "`$script:bridgeTls = `${function:Initialize-WorkerTls}`nfunction Initialize-WorkerTls { & `$script:bridgeTls" + $note.Replace('{0}', 'compiled') + "}`n")
    }
    [IO.File]::WriteAllText($steps, '')
    $powershell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell/v1.0/powershell.exe'
    $info = [Diagnostics.ProcessStartInfo]::new($powershell, ('-NoLogo -NoProfile -NonInteractive -File "' + (Join-Path $Code 'Binary-Worker.ps1') + '"'))
    $info.WorkingDirectory = $State
    $info.UseShellExecute = $false
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($info)
    return @{ Process = $process; Errors = $process.StandardError.ReadToEndAsync(); Steps = $steps }
}

function Send-TestBridge($Bridge, [hashtable] $Request) {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $process = $Bridge.Process
    $answer = ''
    $problem = 'ended'
    try {
        $process.StandardInput.WriteLine((ConvertTo-Json -InputObject $Request -Compress))
        $process.StandardInput.Flush()
        $read = $process.StandardOutput.ReadLineAsync()
        if ($read.Wait($script:testBridgeLimit)) { $answer = $read.Result } else { $problem = 'timed out' }
    } catch { $problem = 'closed its pipe' }
    if (![string]::IsNullOrEmpty($answer)) { return ConvertFrom-Json -InputObject $answer }

    # The process may still be on its way out, or hang. Nothing here waits for long.
    $state = if ($process.WaitForExit(5000)) { 'exit code ' + $process.ExitCode }
        else { 'still running after ' + $process.TotalProcessorTime.TotalSeconds.ToString('0.0') + ' s of processor time' }
    if (!$process.HasExited) { $process.Kill(); $null = $process.WaitForExit(5000) }
    $errors = if ($Bridge.Errors.Wait(5000)) { $Bridge.Errors.Result.Trim() } else { 'not readable' }
    throw ('bridge {0} on {1} after {2:0.0} s, {3}. Steps: {4} Errors: {5}' -f $problem, $Request.action, $watch.Elapsed.TotalSeconds, $state, [IO.File]::ReadAllText($Bridge.Steps), $errors)
}

function Stop-TestBridge($Bridge) {
    if ($null -eq $Bridge) { return }
    try { $Bridge.Process.StandardInput.Close() } catch { }
    if (!$Bridge.Process.WaitForExit(90000)) { $Bridge.Process.Kill(); $null = $Bridge.Process.WaitForExit(5000) }
    $Bridge.Process.Dispose()
}
