BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Windows.ps1"

    function Invoke-WorkerPathProbe([string] $Probe) {
        # Reproduce the original bridge's eight-entry environment. The child
        # must resolve Windows folders even before the expanded allowlist exists.
        $system = [Environment]::SystemDirectory
        $windows = [IO.Path]::GetDirectoryName($system)
        $homePath = Join-Path $system 'WindowsPowerShell/v1.0'
        $exe = Join-Path $homePath 'powershell.exe'
        $info = [Diagnostics.ProcessStartInfo]::new($exe, ('-NoLogo -NoProfile -NonInteractive -File "' + $Probe + '" -Base "' + $base + '"'))
        $info.UseShellExecute = $false
        $info.RedirectStandardOutput = $true
        $info.RedirectStandardError = $true
        $info.WorkingDirectory = $system
        $info.EnvironmentVariables.Clear()
        foreach ($item in @{
            SystemRoot = $windows; windir = $windows; COMSPEC = (Join-Path $system 'cmd.exe')
            PATH = ($system + ';' + $homePath); PSModulePath = (Join-Path $homePath 'Modules')
            OS = 'Windows_NT'; TEMP = $TestDrive; TMP = $TestDrive
        }.GetEnumerator()) {
            $info.EnvironmentVariables[$item.Key] = $item.Value
        }
        $child = [Diagnostics.Process]::Start($info)
        try {
            $stdout = $child.StandardOutput.ReadToEndAsync()
            $stderr = $child.StandardError.ReadToEndAsync()
            # Allow for cold Windows PowerShell startup with the minimal environment on hosted runners.
            if (!$child.WaitForExit(300000)) {
                $child.Kill() # Only the probe process created above.
                $child.WaitForExit()
                throw 'System path probe did not exit'
            }
            $errors = $stderr.GetAwaiter().GetResult()
            if ($child.ExitCode -ne 0) { throw $errors }
            return ConvertFrom-Json -InputObject ($stdout.GetAwaiter().GetResult())
        } finally { $child.Dispose() }
    }
}

Describe 'Worker system paths under the binary environment' {
    It 'finds absolute ProgramData state even without the inherited location variables' {
        $probe = Join-Path $TestDrive 'worker-paths.ps1'
        [IO.File]::WriteAllText($probe, @'
param([string] $Base)
$ErrorActionPreference = 'Stop'
. "$Base/Windows.ps1"
$name = ('a' * 32) + '_11111111-2222-3333-4444-555555555555'
ConvertTo-Json -Compress @{
    hasLocationVariables = ($null -ne $env:SystemDrive -or $null -ne $env:ProgramData -or $null -ne $env:USERPROFILE)
    state = Get-WorkerDirectory
    cng = Get-WorkerRdpKeyPath 'Microsoft\Crypto\Keys' $name
    capi = Get-WorkerRdpKeyPath 'Microsoft\Crypto\RSA\MachineKeys' $name
    programFiles = Get-WorkerSystemFolder ProgramFiles
    documents = Get-WorkerSystemFolder Documents
}
'@)
        $programData = [Environment]::GetFolderPath('CommonApplicationData')
        $name = ('a' * 32) + '_11111111-2222-3333-4444-555555555555'
        $paths = Invoke-WorkerPathProbe $probe
        $paths.hasLocationVariables | Should -BeFalse
        $paths.state | Should -Be (Join-Path $programData 'VERNIMP-Worker')
        $paths.cng | Should -Be (Join-Path $programData ('Microsoft\Crypto\Keys\' + $name))
        $paths.capi | Should -Be (Join-Path $programData ('Microsoft\Crypto\RSA\MachineKeys\' + $name))
        $paths.programFiles | Should -Be ([Environment]::GetFolderPath('ProgramFiles', 'DoNotVerify'))
        $paths.documents | Should -Be ([Environment]::GetFolderPath('MyDocuments', 'DoNotVerify'))
    }

    It 'rejects unsafe ProgramData before returning a state path or key path' {
        $directory = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'locations'))
        $file = Join-Path $directory.FullName 'not-a-directory'
        [IO.File]::WriteAllText($file, '')
        $junction = Join-Path $TestDrive 'junction'
        $null = New-Item -ItemType Junction -Path $junction -Target $directory.FullName
        try {
            Mock Get-WorkerFolderRegistryValue { $script:programData } -ParameterFilter { $Name -eq 'ProgramData' }
            $name = ('a' * 32) + '_11111111-2222-3333-4444-555555555555'
            foreach ($script:programData in @('', 'relative', '\current-drive', 'C:drive-relative', '%UNTRUSTED%\path', (Join-Path $TestDrive 'missing'), $file, $junction)) {
                { Get-WorkerDirectory } | Should -Throw -ExpectedMessage 'worker_system_path_unavailable' -Because $script:programData
                { Get-WorkerRdpKeyPath 'Microsoft\Crypto\Keys' $name } | Should -Throw -ExpectedMessage 'binding_rdp_key_file' -Because $script:programData
            }
        } finally { [IO.Directory]::Delete($junction) }
    }

    It 'uses the registered profile for a Documents path containing a profile variable' {
        Mock Get-WorkerFolderRegistryValue { '%uSeRpRoFiLe%\Redirected Documents' } -ParameterFilter { $Name -eq 'Personal' }
        Mock Get-WorkerFolderRegistryValue { $TestDrive } -ParameterFilter { $Name -eq 'ProfileImagePath' }
        (Get-WorkerSystemFolder Documents) | Should -Be (Join-Path $TestDrive 'Redirected Documents')
    }

    It 'treats an unresolved user config path as unsafe once PowerShell 7 is found' {
        Mock Get-WorkerSystemFolder { throw 'worker_system_path_unavailable' } -ParameterFilter { $Folder -eq 'Documents' }
        Mock Get-WorkerLoggingPolicy { @{ Hives = @{ ModuleLogging = @(); ScriptBlockLogging = @(); Transcription = @() } } }
        $policy = Get-WorkerCoreLoggingPolicy -Homes @($TestDrive)
        $policy.ModuleLogging | Should -BeTrue
        $policy.Transcription | Should -BeTrue
        $policy.Hives.ModuleLogging | Should -Contain 'the user PowerShell configuration path (unreadable)'
    }
}
