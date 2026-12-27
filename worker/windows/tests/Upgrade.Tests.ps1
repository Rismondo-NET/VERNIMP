#Requires -Version 5.1
# The in-place upgrade and the agent version, on throwaway directories under TestDrive. No task,
# no real installation directory and no certificate store is touched.
BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Windows.ps1"
    . "$base/Clock.ps1"
    . "$base/Wire.ps1"
    . "$base/State.ps1"
    . "$base/Agent.ps1"
    . "$base/Bootstrap-Worker.ps1" -DefineOnly
    Initialize-WorkerTls
    function New-Directory {
        $path = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N'))
        $null = [IO.Directory]::CreateDirectory($path)
        return $path
    }
    function Get-Tree([string] $Path) {
        # Every file but the locks, with its content hash.
        return @(Get-ChildItem -LiteralPath $Path -Force | Where-Object Name -notlike '*.lock' | Sort-Object Name | ForEach-Object { $_.Name + ':' + (Get-WorkerFileHash $_.FullName) }) -join ';'
    }
    function New-Release([string] $Number = '1.1.0') {
        $path = New-Directory
        $wire = Join-Path $path 'Wire.ps1'
        [IO.File]::WriteAllText($wire, ([IO.File]::ReadAllText((Join-Path $base 'Wire.ps1')) -creplace "Agent = '[0-9]+\.[0-9]+\.[0-9]+'", "Agent = '$Number'"))
        foreach ($name in (Get-WorkerReleaseFiles $path)) {
            if ($name -cne 'Wire.ps1') { [IO.File]::Copy((Join-Path $base $name), (Join-Path $path $name)) }
        }
        return $path
    }
    $key = [Security.Cryptography.RSA]::Create(2048)
    $script:rootFile = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=installation', $key, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1).CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(1)).RawData
    $script:identityFile = [ordered]@{ origin = 'https://worker.lab.example/'; hostname = 'host.lab.example'; root = Get-WorkerSha256 $script:rootFile; key = 'VernimpWorker-' + ('a' * 32); public_key = ''; receipt = ''; id = 'wrk_test'; client = '' } | ConvertTo-Json -Compress
    function Add-Identity([string] $Directory) {
        [IO.File]::WriteAllText((Join-Path $Directory 'identity.json'), $script:identityFile)
        [IO.File]::WriteAllBytes((Join-Path $Directory 'root.cer'), $script:rootFile)
    }
    function New-Installed([string] $Number = '1.0.0') {
        # An older installation: other bytes in most files, files that did not exist yet, and
        # the state an upgrade must keep.
        $path = New-Directory
        [IO.File]::WriteAllText((Join-Path $path 'Wire.ps1'), "`$script:WorkerV1 = @{ Version = '1'; Agent = '$Number' }`r`n")
        foreach ($name in (Get-WorkerReleaseFiles $path)) {
            if ($name -cin @('Clear-WorkerHold.ps1','HttpSys.cs','Wire.ps1')) { continue }
            [IO.File]::WriteAllText((Join-Path $path $name), "# old $name`r`n")
        }
        Add-Identity $path
        [IO.File]::WriteAllText((Join-Path $path 'holds.json'), '{"holds":[]}')
        [IO.File]::WriteAllText((Join-Path $path 'worker.log'), "line`r`n")
        Set-WorkerMode $path $true
        return $path
    }
    function Add-Row([string] $Directory, $Row) { Add-WorkerJournal (Open-WorkerJournal $Directory) $Row }
}
Describe 'The installer checks its installation path before opening state' {
    It 'stops when Bootstrap refuses an unsafe ancestor' {
        # Run the entry points from TestDrive. Stubs supply the unsafe ancestor and stop
        # the caller before it can touch installation state even if the check is ignored.
        $fixture = New-Directory
        foreach ($scriptName in @('Install-Worker.ps1','Bootstrap-Worker.ps1')) {
            [IO.File]::Copy((Join-Path $base $scriptName), (Join-Path $fixture $scriptName))
        }
        foreach ($scriptName in @('Clock.ps1','Wire.ps1','State.ps1','Agent.ps1')) {
            [IO.File]::WriteAllText((Join-Path $fixture $scriptName), '# Test fixture')
        }
        [IO.File]::WriteAllText((Join-Path $fixture 'Windows.ps1'), @'
function Assert-WorkerInstallationPolicy {}
function Assert-WorkerRuntime {}
function Assert-WorkerAdmin {}
function Get-Item {
    [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'ancestor-checked'), '')
    [pscustomobject]@{ PSIsContainer = $true; Attributes = [IO.FileAttributes]::ReparsePoint }
}
function Get-WorkerDirectory {
    [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'installer-reached-state'), '')
    throw 'test must stop before opening installer state'
}
'@)
        $shell = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        $installer = Join-Path $fixture 'Install-Worker.ps1'
        $output = & $shell -NoLogo -NoProfile -NonInteractive -File $installer -ServerUrl 'https://test.invalid' -HostName 'test.invalid' -RootFile 'unused' -RootFingerprint 'unused' 2>&1
        $result = $LASTEXITCODE
        [IO.File]::Exists((Join-Path $fixture 'ancestor-checked')) | Should -BeTrue
        [IO.File]::Exists((Join-Path $fixture 'installer-reached-state')) | Should -BeFalse
        ($output | Out-String) | Should -Match 'non-reparse-point installation path'
        $result | Should -Be 1
    }
    It 'handles a service installation with <scenario>' -TestCases @(
        @{ scenario = 'a retired task'; taskPresent = $false; options = @('-ReadOnly'); refusal = '' }
        @{ scenario = 'a leftover task'; taskPresent = $true; options = @('-ReadOnly'); refusal = '' }
        @{ scenario = 'fresh setup rerun by mistake'; taskPresent = $true; options = @('-ReadOnly','-FreshInstallOnly'); refusal = 'existing worker' }
        @{ scenario = 'a different host name'; taskPresent = $true; options = @('-ReadOnly'); refusal = 'another server URL, host name or root' }
        @{ scenario = 'an attempted script upgrade'; taskPresent = $true; options = @(); refusal = 'Update the Windows service from Hosts' }
        @{ scenario = 'an attempted script downgrade'; taskPresent = $true; options = @('-AllowDowngrade','-ReadOnly'); refusal = 'Update the Windows service from Hosts' }
    ) {
        param($scenario, $taskPresent, $options, $refusal)
        $fixture = New-Directory
        foreach ($scriptName in @('Install-Worker.ps1','State.ps1','Wire.ps1','Clock.ps1','Windows.ps1','Dns.ps1','RolesDirectory.ps1','RolesRemote.ps1','Services.ps1','ServiceTargets.ps1')) {
            [IO.File]::Copy((Join-Path $base $scriptName), (Join-Path $fixture $scriptName))
        }
        # Exercise the actual bootstrap and tree checks with in-memory ACLs.
        $bootstrap = [IO.File]::ReadAllText((Join-Path $base 'Bootstrap-Worker.ps1'))
        $overrides = @'
function Get-WorkerDirectory { return $PSScriptRoot }
function Get-Acl {
    [CmdletBinding()]param([string]$LiteralPath)
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
    return $acl
}
'@
        Write-WorkerText (Join-Path $fixture 'Bootstrap-Worker.ps1') ($bootstrap.Replace('if ($DefineOnly)', $overrides + "`r`n" + 'if ($DefineOnly)'))
        [IO.File]::AppendAllText((Join-Path $fixture 'Windows.ps1'), @'

function Assert-WorkerInstallationPolicy {}
function Assert-WorkerRuntime {}
function Assert-WorkerAdmin {}
function Get-WorkerInstallerLoggingPolicy { return @{ Desktop = @{}; Core = $null } }
function Format-WorkerLoggingPolicy {}
function Get-Service { param($Name) if ($Name -ceq 'VERNIMPAgent') { [pscustomobject]@{ Name = $Name } } }
function Get-OwnedWorkerTask {
    if ([IO.File]::Exists((Join-Path $PSScriptRoot 'leftover-task'))) { return @{ Name = 'owned worker task' } }
}
'@)
        Write-WorkerText (Join-Path $fixture 'Agent.ps1') @'
function ConvertTo-WorkerOrigin { param([uri] $Url) return $Url }
function Read-WorkerRoot {}
function Initialize-WorkerTls {}
function New-WorkerContext { return @{} }
function Read-WorkerIdentityState { return @{ origin = 'https://test.invalid/'; hostname = 'test.invalid'; root = 'test-root' } }
'@
        Write-WorkerText (Join-Path $fixture 'identity.json') 'existing identity'
        $code = [IO.Directory]::CreateDirectory((Join-Path $fixture 'agent-code'))
        Write-WorkerText (Join-Path $code.FullName 'Binary-Worker.ps1') "throw 'never load service code'"
        if ($taskPresent) { Write-WorkerText (Join-Path $fixture 'leftover-task') 'fixture flag' }
        Set-WorkerMode $fixture $false
        Save-WorkerRoleConsent $fixture
        Save-WorkerInitializeConsent $fixture ([datetime]::UtcNow) 24
        Save-WorkerEnrollmentConsent $fixture
        $withConsent = Get-Tree $fixture
        $shell = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        $installer = Join-Path $fixture 'Install-Worker.ps1'
        $name = if ($scenario -eq 'a different host name') { 'renamed.invalid' } else { 'test.invalid' }
        $output = & $shell -NoLogo -NoProfile -NonInteractive -File $installer -ServerUrl 'https://test.invalid' -HostName $name -RootFile 'unused' -RootFingerprint 'test-root' @options 2>&1
        if ($refusal) {
            $LASTEXITCODE | Should -Be 1
            ($output | Out-String) | Should -Match $refusal
            Get-Tree $fixture | Should -BeExactly $withConsent
            return
        }
        $LASTEXITCODE | Should -Be 0 -Because ($output | Out-String)
        ($output | Out-String) | Should -Match 'consent revoked'
        { Assert-WorkerRoleConsent $fixture 'ldaps' } | Should -Throw '*worker_role_consent_required*'
        Read-WorkerMode $fixture | Should -Be $taskPresent
        $expected = $withConsent -replace '(^|;)(?:delivery|initialize|enrollment)-consent\.json:[a-f0-9]{64}(?=;|$)', '' -replace '^;', ''
        $disabledHash = Get-WorkerSha256 ([Text.Encoding]::UTF8.GetBytes('disabled'))
        $expected = (@($expected.Split(';')) + @('roles-disabled:' + $disabledHash) | Sort-Object) -join ';'
        Get-WorkerRoleReport @{ Directory = $fixture; ConsoleRoles = 'ldaps' } | Should -BeExactly 'blocked'
        if ($taskPresent) {
            # Compare the rest of the state separately from the changed local task mode.
            $mode = ';mode\.json:[a-f0-9]{64}'
            ((Get-Tree $fixture) -replace $mode) | Should -BeExactly ($expected -replace $mode)
        } else { Get-Tree $fixture | Should -BeExactly $expected }
    }
    It 'limits service consent checks to the protected flat agent-code directory' {
        $state = New-Directory
        $code = [IO.Directory]::CreateDirectory((Join-Path $state 'agent-code')).FullName
        Write-WorkerText (Join-Path $code 'Binary-Worker.ps1') '# fixture'
        Mock Assert-WorkerAcl {}
        { Assert-WorkerStateTree $state } | Should -Throw '*state_subdirectory*'
        Assert-WorkerStateTree $state -ServiceInstalled
        Should -Invoke Assert-WorkerAcl -Times 1 -Exactly -ParameterFilter { $Root -and $Path -eq $code }
        Should -Invoke Assert-WorkerAcl -Times 1 -Exactly -ParameterFilter { !$Root -and $Path -like '*Binary-Worker.ps1' }
        Mock Assert-WorkerAcl { throw 'state_acl' } -ParameterFilter { $Path -like '*Binary-Worker.ps1' }
        { Assert-WorkerStateTree $state -ServiceInstalled } | Should -Throw '*state_acl*'
        Mock Assert-WorkerAcl { throw 'state_reparse_point' } -ParameterFilter { $Path -eq $code }
        { Assert-WorkerStateTree $state -ServiceInstalled } | Should -Throw '*state_reparse_point*'
    }
    It 'checks for an existing task or service before inspect-only setup with <scenario>' -TestCases @(
        @{ scenario='clean'; expected='fixture reached read-only mode' }
        @{ scenario='service'; expected='existing worker' }
        @{ scenario='task'; expected='existing worker' }
        @{ scenario='unknown'; expected='Could not confirm a clean installation' }
    ) {
        param($scenario,$expected)
        $fixture = New-Directory
        foreach ($scriptName in @('Install-Worker.ps1','State.ps1','Clock.ps1','Wire.ps1')) {
            [IO.File]::Copy((Join-Path $base $scriptName), (Join-Path $fixture $scriptName))
        }
        Write-WorkerText (Join-Path $fixture 'Bootstrap-Worker.ps1') 'exit 0'
        Write-WorkerText (Join-Path $fixture 'scenario') $scenario
        Write-WorkerText (Join-Path $fixture 'Windows.ps1') @'
function Assert-WorkerInstallationPolicy {}
function Assert-WorkerRuntime {}
function Assert-WorkerAdmin {}
function Get-WorkerDirectory { Join-Path $PSScriptRoot 'empty' }
function Get-WorkerLocalService {
    if ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'scenario')) -eq 'service') { return @{Status='Running'} }
}
function Get-OwnedWorkerTask {
    switch ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'scenario'))) {
        'task' { return @{State='Disabled'} }
        'unknown' { throw 'private scheduler detail' }
    }
}
function Get-WorkerInstallerLoggingPolicy { return @{ Desktop = @{}; Core = $null } }
function Format-WorkerLoggingPolicy {}
function Initialize-WorkerDirectory {
    if ($mode -eq 'read-only') { Write-Host 'fixture reached read-only mode' }
    throw 'stop before creating anything'
}
'@
        Write-WorkerText (Join-Path $fixture 'Agent.ps1') @'
function Read-WorkerRoot {}
function Initialize-WorkerTls {}
function New-WorkerContext { return @{} }
'@
        $shell = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        $installer = Join-Path $fixture 'Install-Worker.ps1'
        $output = & $shell -NoLogo -NoProfile -NonInteractive -File $installer -ServerUrl 'https://test.invalid' -HostName 'test.invalid' -RootFile 'unused' -RootFingerprint 'test-root' -ReadOnly -FreshInstallOnly 2>&1
        $LASTEXITCODE | Should -Be 1
        ($output | Out-String) | Should -Match $expected
        ($output | Out-String) | Should -Not -Match 'private scheduler detail|One-use enrollment code'
        [IO.Directory]::Exists((Join-Path $fixture 'empty')) | Should -BeFalse
    }
    It '<operator> handles a history rename during the ACL check' -TestCases @(
        @{ operator = 'Status-Worker.ps1' }, @{ operator = 'Clear-WorkerHold.ps1' }
    ) {
        param($operator)
        $fixture = New-Directory
        $state = [IO.Directory]::CreateDirectory((Join-Path $fixture 'state')).FullName
        foreach ($file in (Get-WorkerReleaseFiles $base)) {
            [IO.File]::Copy((Join-Path $base $file), (Join-Path $fixture $file))
        }
        # Run the real entry point and tree walk. Simulate the rename between
        # Get-Item and Get-Acl. Stop at the first call after the walk.
        [IO.File]::AppendAllText((Join-Path $fixture 'Windows.ps1'), @'

function Assert-WorkerRuntime {}
function Assert-WorkerAdmin {}
function Get-WorkerDirectory { Join-Path $PSScriptRoot 'state' }
function Get-WorkerLocalService { @{ Status = 'Running' } }
function Get-Acl([string] $LiteralPath) {
    if ([IO.Directory]::Exists($LiteralPath)) {
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
        return $acl
    }
    [IO.File]::Move($LiteralPath, (Join-Path $PSScriptRoot 'committed'))
    Microsoft.PowerShell.Security\Get-Acl -LiteralPath $LiteralPath -ErrorAction Stop
}
'@)
        [IO.File]::AppendAllText((Join-Path $fixture 'Wire.ps1'), "`r`nfunction Initialize-WorkerTls { Write-Host 'tree checked'; exit 0 }`r`n")
        $shell = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        foreach ($name in @('.agent-update-123456','agent-request-history.json.tmp.other','agent-request-history.json','agent-request-history.json.tmp')) {
            $path = Join-Path $state $name
            [IO.File]::WriteAllText($path, 'fixture')
            $output = & $shell -NoLogo -NoProfile -NonInteractive -File (Join-Path $fixture $operator) 2>&1
            $expected = if ($name -ceq 'agent-request-history.json.tmp') { 0 } else { 1 }
            $LASTEXITCODE | Should -Be $expected -Because ($name + ': ' + ($output | Out-String))
            if (!$expected) { ($output | Out-String) | Should -Match 'tree checked' }
            $committed = Join-Path $fixture 'committed'
            [IO.File]::Exists($committed) | Should -BeTrue
            [IO.File]::Delete($committed)
        }
    }
    It 'rechecks the next save after a missing item and does not relax other state walks' {
        $state = New-Directory
        $temp = Join-Path $state 'agent-request-history.json.tmp'
        [IO.File]::WriteAllText($temp, 'new save')
        $script:historyChecks = 0
        Mock Assert-WorkerAcl {
            if ($Root) { return }
            $script:historyChecks++
            if ($script:historyChecks -le 2) { throw [IO.FileNotFoundException]::new('renamed') }
            throw 'state_acl'
        }
        { Assert-WorkerStateTree $state } | Should -Throw '*renamed*'
        { Assert-WorkerStateTree $state -AllowHistoryRename } | Should -Throw '*state_acl*'
        $script:historyChecks | Should -Be 3
    }
    It 'checks a present history temp and refuses unsafe ACLs, links, directories and access errors' {
        $state = New-Directory
        $temp = Join-Path $state 'agent-request-history.json.tmp'
        [IO.File]::WriteAllText($temp, 'partial')
        Mock Assert-WorkerAcl {} -ParameterFilter { $Root }
        $script:historyAcl = [Security.AccessControl.FileSecurity]::new()
        $script:historyAcl.SetSecurityDescriptorSddlForm('O:SYD:(A;;FA;;;SY)(A;;FA;;;BA)')
        Mock Get-Acl { $script:historyAcl } -ParameterFilter { $LiteralPath -ceq $temp }
        Assert-WorkerStateTree $state -AllowHistoryRename
        Should -Invoke Get-Acl -Exactly -Times 1 -ParameterFilter { $LiteralPath -ceq $temp }
        foreach ($descriptor in @('O:WDD:(A;;FA;;;SY)(A;;FA;;;BA)', 'O:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;WD)')) {
            $script:historyAcl.SetSecurityDescriptorSddlForm($descriptor)
            { Assert-WorkerStateTree $state -AllowHistoryRename } | Should -Throw '*state_acl*'
        }
        Mock Get-Acl { throw [UnauthorizedAccessException]::new('denied') } -ParameterFilter { $LiteralPath -ceq $temp }
        { Assert-WorkerStateTree $state -AllowHistoryRename } | Should -Throw '*denied*'
        Mock Get-Item { [pscustomobject]@{ Attributes = [IO.FileAttributes]::ReparsePoint } } -ParameterFilter { $LiteralPath -ceq $temp }
        { Assert-WorkerStateTree $state -AllowHistoryRename } | Should -Throw '*state_reparse_point*'
        [IO.File]::Delete($temp)
        $null = [IO.Directory]::CreateDirectory($temp)
        { Assert-WorkerStateTree $state -AllowHistoryRename -ServiceInstalled } | Should -Throw '*state_subdirectory*'
    }
    It 'checks the Windows service before allowing its code folder for local hold inspection (<scenario>)' -TestCases @(
        @{ scenario = 'service'; expected = 0 }
        @{ scenario = 'task'; expected = 1 }
        @{ scenario = 'unknown'; expected = 1 }
    ) {
        param($scenario,$expected)
        $fixture = New-Directory
        $state = [IO.Directory]::CreateDirectory((Join-Path $fixture 'state')).FullName
        $null = [IO.Directory]::CreateDirectory((Join-Path $state 'agent-code'))
        foreach ($file in (Get-WorkerReleaseFiles $base)) {
            [IO.File]::Copy((Join-Path $base $file), (Join-Path $fixture $file))
        }
        Write-WorkerText (Join-Path $fixture 'scenario') $scenario
        [IO.File]::AppendAllText((Join-Path $fixture 'Windows.ps1'), @'

function Assert-WorkerRuntime {}
function Assert-WorkerAdmin {}
function Assert-WorkerAcl {}
function Get-WorkerDirectory { Join-Path $PSScriptRoot 'state' }
function Get-WorkerLocalService([string] $Name) {
    if ($Name -cne 'VERNIMPAgent') { throw 'incorrect service' }
    switch ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'scenario'))) {
        'service' { return @{Status='Running'} }
        'unknown' { throw 'unavailable service details' }
    }
}
'@)
        [IO.File]::AppendAllText((Join-Path $fixture 'Wire.ps1'), "`r`nfunction Initialize-WorkerTls {}`r`n")
        $shell = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        $output = & $shell -NoLogo -NoProfile -NonInteractive -File (Join-Path $fixture 'Clear-WorkerHold.ps1') 2>&1
        $LASTEXITCODE | Should -Be $expected -Because ($output | Out-String)
        if (!$expected) { ($output | Out-String) | Should -Match 'No IIS write is held' }
        ($output | Out-String) | Should -Not -Match 'unavailable service details'
        [IO.File]::Exists((Join-Path $state 'holds.json')) | Should -BeFalse
    }
    It 'reports worker status only after service and code checks (<scenario>)' -TestCases @(
        @{ scenario = 'service'; expected = 0 }
        @{ scenario = 'task with code'; expected = 1 }
        @{ scenario = 'task without code'; expected = 0 }
        @{ scenario = 'query error'; expected = 1 }
        @{ scenario = 'unsafe code ACL'; expected = 1 }
        @{ scenario = 'nested directory'; expected = 1 }
    ) {
        param($scenario,$expected)
        $fixture = New-Directory
        $state = [IO.Directory]::CreateDirectory((Join-Path $fixture 'state')).FullName
        # No directory in the query-error case: treating failure as absence
        # would otherwise look like a correct refusal of the code directory.
        if ($scenario -notin @('task without code','query error')) {
            $code = [IO.Directory]::CreateDirectory((Join-Path $state 'agent-code')).FullName
            Write-WorkerText (Join-Path $code 'Binary-Worker.ps1') "throw 'never load service code'"
            if ($scenario -eq 'nested directory') { $null = [IO.Directory]::CreateDirectory((Join-Path $code 'nested')) }
        }
        foreach ($file in (Get-WorkerReleaseFiles $base)) {
            [IO.File]::Copy((Join-Path $base $file), (Join-Path $fixture $file))
        }
        Write-WorkerText (Join-Path $fixture 'scenario') $scenario
        # Keep the real service lookup, tree walk, ACL validation and Status
        # formatting. Supply synthetic host state and security descriptors.
        [IO.File]::AppendAllText((Join-Path $fixture 'State.ps1'), @'

$script:scenario = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'scenario'))
function Assert-WorkerRuntime {}
function Assert-WorkerAdmin {}
function Get-WorkerDirectory { Join-Path $PSScriptRoot 'state' }
function Get-Service([string] $Name) {
    if ($Name -cne 'VERNIMPAgent') { throw 'incorrect service' }
    if ($script:scenario -eq 'query error') { throw 'unavailable service details' }
    if ($script:scenario -notlike 'task *') { return @{ Status = 'Stopped' } }
}
function Get-Item([string] $LiteralPath, [switch] $Force) {
    if ($LiteralPath -like 'Registry::*') { return }
    Microsoft.PowerShell.Management\Get-Item -LiteralPath $LiteralPath -Force:$Force -ErrorAction Stop
}
function Get-Acl([string] $LiteralPath) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $sddl = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
    if ($script:scenario -eq 'unsafe code ACL' -and [IO.Path]::GetFileName($LiteralPath) -ceq 'agent-code') {
        $sddl += '(A;OICI;FR;;;WD)'
    }
    $acl.SetSecurityDescriptorSddlForm($sddl)
    return $acl
}
function Initialize-WorkerTls {}
function Read-WorkerIdentityState { @{ client = 'enrolled'; public_key = 'fixture' } }
function Get-WorkerAgentVersion { 'fixture' }
function Read-WorkerMode { $true }
function Get-WorkerSystemLoggingPolicy { @{ ModuleLogging = $false; ScriptBlockLogging = $false; Transcription = $false } }
function Read-WorkerIisHolds { @{ ip = '127.0.0.1'; port = '443'; since = 'fixture'; reason = 'check_not_completed' } }
# The script says only that the state is unreadable. The test wants to know why.
function Write-Host($Object) {
    if ($Error.Count) { [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'reason'), ($Error | Out-String)) }
    Microsoft.PowerShell.Utility\Write-Host $Object
}
function Open-WorkerJournal {}
function Get-WorkerLdapsInitStatus {}
'@)
        $shell = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        $output = & $shell -NoLogo -NoProfile -NonInteractive -File (Join-Path $fixture 'Status-Worker.ps1') 2>&1
        $text = $output | Out-String
        $code = $LASTEXITCODE
        $reason = Join-Path $fixture 'reason'
        $code | Should -Be $expected -Because ($text + $(if ([IO.File]::Exists($reason)) { [IO.File]::ReadAllText($reason) }))
        $text | Should -Not -Match 'unavailable service details'
        if ($expected) {
            $text.Trim() | Should -BeExactly 'Worker state is missing or unreadable, or directory permissions are unsafe.'
        } else {
            $text | Should -Match 'Local state: enrolled'
            $text | Should -Match $(if ($scenario -ceq 'service') { 'Local mode: set in VERNIMP' } else { 'Local mode: read-only' })
            $text | Should -Match ('Certificate requests to AD CS: not allowed\. ' + $(if ($scenario -ceq 'service') { 'VERNIMP-Setup\.exe allows them' } else { 'Install-Worker\.ps1' }))
            $text | Should -Match 'IIS writes held: 127\.0\.0\.1:443'
            $text | Should -Match 'Public key SHA-256: fixture'
            $text | Should -Not -Match 'directory permissions are unsafe'
        }
    }
    It 'still rejects <subdir> even during a service consent change' -TestCases @(
        @{ subdir = 'foreign' }, @{ subdir = 'agent-code\nested' }
    ) {
        param($subdir)
        $state = New-Directory
        $null = [IO.Directory]::CreateDirectory((Join-Path $state $subdir))
        Mock Assert-WorkerAcl {}
        { Assert-WorkerStateTree $state -ServiceInstalled } | Should -Throw '*state_subdirectory*'
    }
}
Describe 'The installer accepts an alternate release only for an explicit downgrade' {
    It 'handles ReleaseDirectory with AllowDowngrade set to <allow> and removal pending <pending>' -TestCases @(
        @{ allow = $true; pending = $false }
        @{ allow = $false; pending = $false }
        @{ allow = $true; pending = $true }
    ) {
        param($allow, $pending)
        $fixture = New-Directory
        $installer = Join-Path $fixture 'Install-Worker.ps1'
        [IO.File]::Copy((Join-Path $base 'Install-Worker.ps1'), $installer)
        $installed = Join-Path $fixture 'installed'
        $source = Join-Path $fixture 'previous'
        $null = [IO.Directory]::CreateDirectory($installed)
        if ($pending) { $null = [IO.Directory]::CreateDirectory($installed + '.removing') }
        $null = [IO.Directory]::CreateDirectory($source)
        [IO.File]::WriteAllText((Join-Path $installed 'identity.json'), '{}')
        [IO.File]::WriteAllText((Join-Path $installed 'Bootstrap-Worker.ps1'), '# fixture')
        foreach ($scriptName in @('Clock.ps1','Wire.ps1','State.ps1','Agent.ps1')) {
            [IO.File]::WriteAllText((Join-Path $fixture $scriptName), '# fixture')
        }
        [IO.File]::WriteAllText((Join-Path $fixture 'Bootstrap-Worker.ps1'), 'exit 0')
        [IO.File]::WriteAllText((Join-Path $fixture 'Windows.ps1'), @'
function Assert-WorkerInstallationPolicy {}
function Assert-WorkerRuntime {}
function Assert-WorkerAdmin {}
function Get-WorkerDirectory { Join-Path $PSScriptRoot 'installed' }
function Get-WorkerLocalService {}
function Assert-WorkerDNS {}
function ConvertTo-WorkerOrigin { [uri]'https://test.invalid/' }
function Read-WorkerRoot { $null }
function Initialize-WorkerTls {}
function New-WorkerClock { @{} }
function New-WorkerContext { @{ Clock = @{} } }
function Get-WorkerInstallerLoggingPolicy { @{ Desktop = @{}; Core = $null } }
function Format-WorkerLoggingPolicy {}
function Resolve-WorkerInstallMode { 'keep' }
function Assert-WorkerStateTree {}
function Read-WorkerIdentityState { @{ origin = 'https://test.invalid/'; hostname = 'test.invalid'; root = 'unused' } }
function Get-WorkerRootFingerprints($State) { $State.root }
function Get-OwnedWorkerTask { @{ Actions = @(@{ Arguments = '-File "fixture\Bootstrap-Worker.ps1"' }) } }
function Get-WorkerUpgradeAdvice($Reason) { $Reason }
function Get-WorkerModeName { 'read-only' }
function Update-WorkerInstallation($Source, $Directory, $Clock, $Mode, $Downgrade) {
    [IO.File]::WriteAllLines((Join-Path $PSScriptRoot 'update-call'), @($Source, $Directory, [string]$Downgrade, $Mode))
}
'@)
        $shell = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        $command = @('-NoLogo','-NoProfile','-NonInteractive','-File',$installer,'-ServerUrl','https://test.invalid',
            '-HostName','test.invalid','-RootFile','unused','-RootFingerprint','unused','-ReleaseDirectory','.\previous')
        if ($allow) { $command += '-AllowDowngrade' }
        Push-Location -LiteralPath $fixture
        try {
            $output = & $shell @command 2>&1
            $code = $LASTEXITCODE
        } finally { Pop-Location }
        $call = Join-Path $fixture 'update-call'
        if ($pending) {
            $code | Should -Be 1
            ($output | Out-String) | Should -Match 'removal.*\.removing'
            [IO.File]::Exists($call) | Should -BeFalse
        } elseif ($allow) {
            $code | Should -Be 0 -Because ($output | Out-String)
            [IO.File]::ReadAllLines($call) | Should -Be @($source, $installed, 'True', 'keep')
        } else {
            $code | Should -Be 1
            ($output | Out-String) | Should -Match 'worker_downgrade_refused'
            [IO.File]::Exists($call) | Should -BeFalse
        }
    }
}
Describe 'The installer replaces the code of an existing installation' {
    BeforeEach {
        $release = New-Release
        $installed = New-Installed
        $script:task = [Collections.Generic.List[string]]::new()
        # An hour from now: the journal rows a test writes are not recent.
        $clock = @{ Wait = { param($seconds) }; Utc = { [DateTime]::UtcNow.AddHours(1) } }
        function Invoke-Upgrade([string] $Mode = 'keep', [bool] $AllowDowngrade = $false) {
            Update-WorkerInstallation $release $installed $clock $Mode $AllowDowngrade { $script:task.Add('stop') } { $script:task.Add('start') }
        }
        function Get-State { return @(foreach ($name in @('identity.json','holds.json','worker.log')) { Get-WorkerFileHash (Join-Path $installed $name) }) -join ';' }
    }
    It 'replaces every differing file, adds the new ones and keeps the state' {
        $kept = Get-State
        Add-Row $installed @{ phase = 'intent'; id = 'op_1' }
        Add-Row $installed @{ phase = 'result'; id = 'op_1'; report = @{ id = 'op_1'; lease = 'l'; status = 'failed'; result = @{} } }
        $journal = Get-WorkerFileHash (Join-Path $installed 'journal.jsonl')
        $before = Get-WorkerCodeDigest $installed
        $said = (Invoke-Upgrade) 6>&1 | Out-String -Width 4096
        Get-WorkerCodeDigest $installed | Should -BeExactly (Get-WorkerCodeDigest $release)
        $said | Should -Match $before
        $said | Should -Match (Get-WorkerCodeDigest $release)
        Get-State | Should -BeExactly $kept
        Get-WorkerFileHash (Join-Path $installed 'journal.jsonl') | Should -BeExactly $journal
        Read-WorkerMode $installed | Should -BeTrue
        $said | Should -Match 'before this run: read-only\. Local mode now: read-only\. The mode did not change\.'
        @(Get-ChildItem -LiteralPath $installed | Where-Object { $_.Name -like '*.old' -or $_.Name -like '*.new' -or $_.Name -eq 'upgrade.pending' }).Count | Should -Be 0
        @($script:task) | Should -Be @('stop','start')
    }
    It 'only sets the mode when the code is the same, and does not stop the task' {
        $installed = New-Release
        $said = (Invoke-Upgrade 'read-only') 6>&1 | Out-String -Width 4096
        $said | Should -Match 'unchanged'
        Read-WorkerMode $installed | Should -BeTrue
        @($script:task) | Should -Be @('start')
    }
    It 'records current role consent on ENABLE and removes it when returning to read-only' {
        { Assert-WorkerRoleConsent $installed 'ldaps' } | Should -Throw '*worker_role_consent_required*'
        Invoke-Upgrade 'delivery'
        $path = Join-Path $installed 'delivery-consent.json'
        $consent = ConvertFrom-WorkerJson ([IO.File]::ReadAllBytes($path))
        $consent.version | Should -BeExactly $script:WorkerV1.Agent
        foreach ($kind in @('ldaps', 'winrm_https', 'sstp', 'rds_role')) {
            { Assert-WorkerRoleConsent $installed $kind } | Should -Not -Throw
        }
        Invoke-Upgrade 'read-only'
        [IO.File]::Exists($path) | Should -BeFalse
        { Assert-WorkerRoleConsent $installed 'ldaps' } | Should -Throw '*worker_role_consent_required*'
    }
    It 'turns <before> into <after> with <mode> and says whether it changed' -TestCases @(
        @{ before = 'delivery'; mode = 'keep'; after = 'delivery'; says = 'The mode did not change\.' }
        @{ before = 'read-only'; mode = 'keep'; after = 'read-only'; says = 'The mode did not change\.' }
        @{ before = 'delivery'; mode = 'read-only'; after = 'read-only'; says = 'THE MODE CHANGED: delivery is off' }
        @{ before = 'read-only'; mode = 'delivery'; after = 'delivery'; says = 'THE MODE CHANGED: delivery is on' }
        @{ before = 'unreadable'; mode = 'keep'; after = 'read-only'; says = 'THE MODE CHANGED' }
    ) {
        # With and without new code: the mode is kept either way.
        foreach ($present in @((New-Installed), (New-Release))) {
            $installed = $present
            if ($before -ceq 'unreadable') { [IO.File]::WriteAllText((Join-Path $installed 'mode.json'), 'x') }
            else { Set-WorkerMode $installed ($before -ceq 'read-only') }
            $said = (Invoke-Upgrade $mode) 6>&1 | Out-String -Width 4096
            Get-WorkerModeName $installed | Should -BeExactly $after
            $said | Should -Match ('Local mode before this run: ' + $before + '\. Local mode now: ' + $after + '\. ')
            $said | Should -Match $says
        }
    }
    It 'refuses while an operation holds the lock, and changes nothing' {
        $tree = Get-Tree $installed
        $lock = Open-WorkerOperationLock $installed
        try { { Invoke-Upgrade } | Should -Throw -ExpectedMessage 'worker_operation_running' } finally { $lock.Dispose() }
        Get-Tree $installed | Should -BeExactly $tree
        $script:task.Count | Should -Be 0
    }
    It 'upgrades past an intent without a result, says so and keeps it in the journal' {
        Add-Row $installed @{ phase = 'intent'; id = 'op_dead' }
        $journal = Get-WorkerFileHash (Join-Path $installed 'journal.jsonl')
        $said = (Invoke-Upgrade) 6>&1 | Out-String -Width 4096
        Get-WorkerCodeDigest $installed | Should -BeExactly (Get-WorkerCodeDigest $release)
        $said | Should -Match 'without a result was found\..* Operation: op_dead\.'
        [IO.File]::ReadAllText((Join-Path $installed 'worker.log')) | Should -Match 'upgrade_dead_intent:op_dead'
        Get-WorkerFileHash (Join-Path $installed 'journal.jsonl') | Should -BeExactly $journal
        $after = Open-WorkerJournal $installed
        $after.Pending | Should -BeExactly 'op_dead'
        $after.Seen.Contains('op_dead') | Should -BeTrue -Because 'it is never run again'
    }
    It 'refuses with an interrupted import in the journal, and changes nothing' {
        Add-Row $installed @{ phase = 'intent'; id = 'op_1' }
        Add-Row $installed @{ phase = 'import_intent'; id = 'op_1'; fingerprint = ('a' * 64); key = 'VernimpDelivery-' + ('b' * 32); had_leaf = $false; prior_key = $null; intermediates = @() }
        $tree = Get-Tree $installed
        { Invoke-Upgrade } | Should -Throw -ExpectedMessage 'worker_operation_unresolved'
        Get-Tree $installed | Should -BeExactly $tree
        $script:task.Count | Should -Be 0
    }
    It 'refuses to put <offered> over <present> unless the administrator allows the downgrade' -TestCases @(
        @{ present = '1.2.0'; offered = '1.1.0' }
        @{ present = '1.10.0'; offered = '1.9.0' }
        @{ present = 'unknown'; offered = '1.1.0' }
    ) {
        $release = New-Release $offered
        $installed = New-Installed $present
        $tree = Get-Tree $installed
        { Invoke-Upgrade } | Should -Throw -ExpectedMessage 'worker_downgrade_refused'
        Get-Tree $installed | Should -BeExactly $tree
        $script:task.Count | Should -Be 0
        Invoke-Upgrade 'keep' $true
        Get-WorkerCodeDigest $installed | Should -BeExactly (Get-WorkerCodeDigest $release)
    }
    It 'refuses a release with a file missing, and changes nothing' {
        [IO.File]::Delete((Join-Path $release 'HttpSys.cs'))
        $tree = Get-Tree $installed
        { Invoke-Upgrade } | Should -Throw -ExpectedMessage 'worker_release_incomplete'
        Get-Tree $installed | Should -BeExactly $tree
    }
    It 'checks downgrade permission against the restored release after an interrupted swap' {
        $installed = New-Installed '1.1.23'
        $release = New-Release '1.1.14'
        $tree = Get-Tree $installed
        $wire = Join-Path $installed 'Wire.ps1'
        Write-WorkerText (Join-Path $installed 'upgrade.pending') "replace Wire.ps1`r`n"
        [IO.File]::Move($wire, $wire + '.old')
        [IO.File]::Copy((Join-Path $release 'Wire.ps1'), $wire)
        { Invoke-Upgrade 'delivery' } | Should -Throw '*worker_downgrade_refused*'
        Get-Tree $installed | Should -BeExactly $tree
        @($script:task) | Should -Be @('stop','start')
        Invoke-Upgrade 'keep' $true
        Get-WorkerCodeDigest $installed | Should -BeExactly (Get-WorkerCodeDigest $release)
    }
    It 'can restore a failed newer upgrade without authorizing a downgrade of the installed release' {
        $installed = New-Release '1.1.23'
        Add-Identity $installed
        $release = New-Release '1.1.23'
        $wire = Join-Path $installed 'Wire.ps1'
        Write-WorkerText (Join-Path $installed 'upgrade.pending') "replace Wire.ps1`r`n"
        [IO.File]::Move($wire, $wire + '.old')
        Write-WorkerText $wire "Agent = '1.1.24'"
        Invoke-Upgrade
        Get-WorkerCodeDigest $installed | Should -BeExactly (Get-WorkerCodeDigest $release)
        [IO.File]::Exists((Join-Path $installed 'upgrade.pending')) | Should -BeFalse
    }

    It 'removes the DNS module on an approved downgrade to a release before DNS support' {
        $installed = New-Release '1.1.15'
        Add-Identity $installed
        $release = New-Release '1.1.14'
        $operatorFile = Join-Path $installed 'operator.ps1'
        [IO.File]::WriteAllText($operatorFile, '# operator-owned file')
        (Get-WorkerCodeChanges $release $installed) | Should -Contain 'Dns.ps1'
        { Invoke-Upgrade } | Should -Throw '*worker_downgrade_refused*'
        [IO.File]::Exists((Join-Path $installed 'Dns.ps1')) | Should -BeTrue
        $expected = Get-WorkerCodeDigest $release
        (Invoke-Upgrade 'keep' $true) 6>&1 | Out-String | Should -Match $expected
        [IO.File]::Exists((Join-Path $installed 'Dns.ps1')) | Should -BeFalse
        [IO.File]::Exists((Join-Path $installed 'Dns.ps1.old')) | Should -BeFalse
        [IO.File]::ReadAllText($operatorFile) | Should -BeExactly '# operator-owned file'
        Get-WorkerAgentVersion $installed | Should -BeExactly ('1.1.14+' + $expected.Substring(0,8))
    }

    It 'keeps the AD CS choice when upgrading from 1.1.52 and going back' {
        $installed = New-Release '1.1.52'
        Add-Identity $installed
        $file = Join-Path $installed 'enrollment-consent.json'
        Write-WorkerText $file '{"version":"1.1.52","kinds":["adcs"]}'
        $before = Get-WorkerFileHash $file
        $release = New-Release (Get-WorkerCodeRelease $base)
        Invoke-Upgrade
        Get-WorkerFileHash $file | Should -BeExactly $before
        Test-WorkerEnrollmentConsent $installed | Should -BeTrue
        Remove-WorkerEnrollmentConsent $installed
        Test-WorkerEnrollmentConsent $installed | Should -BeFalse
        Save-WorkerEnrollmentConsent $installed
        $after = Get-WorkerFileHash $file
        $release = New-Release '1.1.52'
        Invoke-Upgrade 'keep' $true
        Get-WorkerCodeRelease $installed | Should -BeExactly '1.1.52'
        Get-WorkerFileHash $file | Should -BeExactly $after
        Test-WorkerEnrollmentConsent $installed | Should -BeTrue
    }

    It 'supports a downgrade to the Windows role development payload without DNS' {
        $installed = New-Release (Get-WorkerCodeRelease $base)
        Add-Identity $installed
        $release = New-Release '1.1.20'
        [IO.File]::Exists((Join-Path $installed 'Dns.ps1')) | Should -BeTrue
        [IO.File]::Exists((Join-Path $release 'Dns.ps1')) | Should -BeFalse
        [IO.File]::Exists((Join-Path $release 'RolesDirectory.ps1')) | Should -BeTrue
        [IO.File]::Exists((Join-Path (New-Release '1.1.16') 'RolesDirectory.ps1')) | Should -BeFalse
        Invoke-Upgrade 'keep' $true
        [IO.File]::Exists((Join-Path $installed 'Dns.ps1')) | Should -BeFalse
        [IO.File]::Exists((Join-Path $installed 'RolesDirectory.ps1')) | Should -BeTrue
        Get-WorkerCodeDigest $installed | Should -BeExactly (Get-WorkerCodeDigest $release)
    }
    It 'refuses a missing DNS module in a release that lists it' {
        $release = New-Release '1.1.15'
        [IO.File]::Delete((Join-Path $release 'Dns.ps1'))
        { Get-WorkerCodeChanges $release $installed } | Should -Throw '*worker_release_incomplete*'
    }

    It 'upgrades from DNS only and restores each earlier file set on downgrade' {
        $combined = Get-WorkerCodeRelease $base
        $installed = New-Release '1.1.16'
        Add-Identity $installed
        $release = New-Release $combined
        (Get-WorkerCodeChanges $release $installed) | Should -Contain 'Adcs.ps1'
        Invoke-Upgrade
        (Get-WorkerCodeRelease $installed) | Should -BeExactly $combined
        [IO.File]::Exists((Join-Path $installed 'Dns.ps1')) | Should -BeTrue
        [IO.File]::Exists((Join-Path $installed 'Adcs.ps1')) | Should -BeTrue
        $roleFiles = @('RolesDirectory.ps1','RolesRemote.ps1','WindowsTargets.cs')
        foreach ($file in $roleFiles) { [IO.File]::Exists((Join-Path $installed $file)) | Should -BeTrue }

        $release = New-Release '1.1.22'
        Invoke-Upgrade 'keep' $true
        Get-WorkerCodeRelease $installed | Should -BeExactly '1.1.22'
        [IO.File]::Exists((Join-Path $installed 'Dns.ps1')) | Should -BeTrue
        [IO.File]::Exists((Join-Path $installed 'Adcs.ps1')) | Should -BeTrue
        foreach ($file in $roleFiles) { [IO.File]::Exists((Join-Path $installed $file)) | Should -BeFalse }
        Get-WorkerCodeDigest $installed | Should -BeExactly (Get-WorkerCodeDigest $release)

        $release = New-Release '1.1.16'
        Invoke-Upgrade 'keep' $true
        (Get-WorkerCodeRelease $installed) | Should -BeExactly '1.1.16'
        [IO.File]::Exists((Join-Path $installed 'Dns.ps1')) | Should -BeTrue
        [IO.File]::Exists((Join-Path $installed 'Adcs.ps1')) | Should -BeFalse
    }

    It 'restores a removed module from an interrupted downgrade' {
        $installed = New-Release '1.1.15'
        Add-Identity $installed
        $file = Join-Path $installed 'Dns.ps1'
        $digest = Get-WorkerFileHash $file
        Write-WorkerText (Join-Path $installed 'upgrade.pending') "replace Dns.ps1`r`n"
        [IO.File]::Move($file, $file + '.old')
        Restore-WorkerCode $installed | Should -BeTrue
        Get-WorkerFileHash $file | Should -BeExactly $digest
    }

    It 'journals and restores the DNS module when the downgrade cannot delete its marker' {
        $installed = New-Release '1.1.16'
        Add-Identity $installed
        $release = New-Release '1.1.14'
        $tree = Get-Tree $installed
        $names = @(Get-WorkerCodeChanges $release $installed)
        $marker = Join-Path $installed 'upgrade.pending'
        $file = Join-Path $installed 'Dns.ps1'
        $digest = Get-WorkerFileHash $file
        $script:heldUpgradeMarker = $null
        Mock Write-WorkerText {
            [IO.File]::WriteAllText($Path, $Text)
            $script:heldUpgradeMarker = [IO.File]::Open($Path, 'Open', 'Read', 'Read')
        } -ParameterFilter { $Path -like '*upgrade.pending' }
        try {
            { Install-WorkerCode $release $installed $names } | Should -Throw '*worker_upgrade_restore_failed*'
            [IO.File]::ReadAllLines($marker) | Should -Contain 'replace Dns.ps1'
            Get-WorkerFileHash $file | Should -BeExactly $digest
            [IO.File]::Exists($file + '.old') | Should -BeFalse
        } finally {
            if ($null -ne $script:heldUpgradeMarker) { $script:heldUpgradeMarker.Dispose() }
        }
        Restore-WorkerCode $installed | Should -BeTrue
        Get-Tree $installed | Should -BeExactly $tree
    }

    It 'refuses a source whose release number cannot be read' {
        $release = New-Release '1.1.14'
        [IO.File]::WriteAllText((Join-Path $release 'Wire.ps1'), '# release number absent')
        { Get-WorkerCodeChanges $release $installed } | Should -Throw '*worker_release_incomplete*'
    }

    It 'refuses to stage removal of a file absent from the installed release manifest' {
        $name = 'operator.ps1'
        $path = Join-Path $installed $name
        [IO.File]::WriteAllText($path,'# operator-owned file')
        { Install-WorkerCode $release $installed @($name) } | Should -Throw
        [IO.File]::ReadAllText($path) | Should -BeExactly '# operator-owned file'
    }
    It 'puts the previous set back when a file cannot be replaced part way' {
        $tree = Get-Tree $installed
        # A leftover from an earlier run must not be taken for the previous version of a file.
        [IO.File]::WriteAllText((Join-Path $installed 'Agent.ps1.old'), 'stale')
        $script:moves = 0
        Mock Move-WorkerCodeFile {
            if (++$script:moves -eq 4) { throw 'disk full' }
            if ([IO.File]::Exists($Target)) { [IO.File]::Replace($New, $Target, $Old) } else { [IO.File]::Move($New, $Target) }
        }
        { Invoke-Upgrade } | Should -Throw -ExpectedMessage 'worker_upgrade_failed'
        $script:moves | Should -Be 4
        Get-Tree $installed | Should -BeExactly $tree
        Read-WorkerMode $installed | Should -BeTrue -Because 'a failed upgrade does not change the mode either'
        @($script:task) | Should -Be @('stop','start')
    }
    It 'can undo an upgrade that died before replacing file <at>' -TestCases @(@{ at = 1 }, @{ at = 2 }, @{ at = 5 }, @{ at = 9 }, @{ at = 13 }) {
        $tree = Get-Tree $installed
        $script:moves = 0; $script:at = $at; $script:dead = New-Directory
        Mock Move-WorkerCodeFile {
            if (++$script:moves -eq $script:at) {
                # What the directory holds if the process dies here.
                foreach ($file in Get-ChildItem -LiteralPath (Split-Path -Parent $Target) -Force | Where-Object Name -notlike '*.lock') { [IO.File]::Copy($file.FullName, (Join-Path $script:dead $file.Name)) }
                throw 'killed'
            }
            if ([IO.File]::Exists($Target)) { [IO.File]::Replace($New, $Target, $Old) } else { [IO.File]::Move($New, $Target) }
        }
        { Invoke-Upgrade } | Should -Throw
        [IO.File]::Exists((Join-Path $script:dead 'upgrade.pending')) | Should -BeTrue
        Resume-WorkerCode $script:dead | Should -BeTrue
        Get-Tree $script:dead | Should -BeExactly $tree
    }
    It 'keeps the previous copy when a rerun over a half-done upgrade dies as well' {
        $tree = Get-Tree $installed
        # What a first run that died leaves: one file replaced, its previous copy beside it.
        Write-WorkerText (Join-Path $installed 'upgrade.pending') "replace Windows.ps1`r`n"
        [IO.File]::Move((Join-Path $installed 'Windows.ps1'), (Join-Path $installed 'Windows.ps1.old'))
        [IO.File]::Copy((Join-Path $release 'Windows.ps1'), (Join-Path $installed 'Windows.ps1'))
        $script:moves = 0; $script:dead = New-Directory
        Mock Move-WorkerCodeFile {
            if (++$script:moves -eq 3) {
                foreach ($file in Get-ChildItem -LiteralPath (Split-Path -Parent $Target) -Force | Where-Object Name -notlike '*.lock') { [IO.File]::Copy($file.FullName, (Join-Path $script:dead $file.Name)) }
                throw 'killed'
            }
            if ([IO.File]::Exists($Target)) { [IO.File]::Replace($New, $Target, $Old) } else { [IO.File]::Move($New, $Target) }
        }
        { Invoke-Upgrade } | Should -Throw
        Resume-WorkerCode $script:dead | Should -BeTrue
        Get-Tree $script:dead | Should -BeExactly $tree
    }
    It 'replaces Bootstrap-Worker.ps1 before anything else, since only it can undo a swap' {
        $script:WorkerCodeFiles[0] | Should -BeExactly 'Bootstrap-Worker.ps1'
        $script:first = $null
        Mock Move-WorkerCodeFile {
            if ($null -eq $script:first) {
                $script:first = @{ File = Split-Path -Leaf $Target; Marker = [IO.File]::ReadAllLines((Join-Path (Split-Path -Parent $Target) 'upgrade.pending'))[0] }
            }
            if ([IO.File]::Exists($Target)) { [IO.File]::Replace($New, $Target, $Old) } else { [IO.File]::Move($New, $Target) }
        }
        Invoke-Upgrade
        $script:first.File | Should -BeExactly 'Bootstrap-Worker.ps1'
        $script:first.Marker | Should -BeExactly 'replace Bootstrap-Worker.ps1'
    }
    It 'refuses while an installed release before 1.1.0 can still be sending its last report' {
        Add-Row $installed @{ phase = 'intent'; id = 'op_1' }
        Add-Row $installed @{ phase = 'result'; id = 'op_1'; report = @{ id = 'op_1'; lease = 'l'; status = 'ok'; result = @{} } }
        $written = [IO.File]::GetLastWriteTimeUtc((Join-Path $installed 'journal.jsonl'))
        $script:now = $written
        $clock = @{ Wait = { param($seconds) }; Utc = { $script:now } }
        $tree = Get-Tree $installed
        foreach ($age in @(0, 119, -60)) {
            $script:now = $written.AddSeconds($age)
            { Invoke-Upgrade } | Should -Throw -ExpectedMessage 'worker_report_may_be_pending' -Because "age $age"
        }
        Get-Tree $installed | Should -BeExactly $tree
        $script:task.Count | Should -Be 0
        $script:now = $written.AddSeconds(121)
        Invoke-Upgrade
        Get-WorkerCodeDigest $installed | Should -BeExactly (Get-WorkerCodeDigest $release)
    }
    It 'does not wait on the clock for a release that holds the lock until its report is sent' {
        $release = New-Release '1.2.0'
        $installed = New-Installed '1.1.0'
        Add-Row $installed @{ phase = 'intent'; id = 'op_1' }
        Add-Row $installed @{ phase = 'result'; id = 'op_1'; report = @{ id = 'op_1'; lease = 'l'; status = 'ok'; result = @{} } }
        $clock = @{ Wait = { param($seconds) }; Utc = { [DateTime]::UtcNow } }
        Invoke-Upgrade
        Get-WorkerCodeDigest $installed | Should -BeExactly (Get-WorkerCodeDigest $release)
    }
    It 'reports a failed restart of the task, without hiding an earlier failure' {
        $tree = Get-Tree $installed
        $script:said = $null
        { $script:said = Update-WorkerInstallation $release $installed $clock 'keep' $false {} { throw 'no scheduler' } 6>&1 } | Should -Throw -ExpectedMessage 'worker_task_restart_failed'
        Get-WorkerCodeDigest $installed | Should -BeExactly (Get-WorkerCodeDigest $release)
        $installed = New-Installed
        Mock Move-WorkerCodeFile { throw 'disk full' }
        { Update-WorkerInstallation $release $installed $clock 'keep' $false {} { throw 'no scheduler' } } | Should -Throw -ExpectedMessage 'worker_upgrade_failed'
    }
    It 'gives advice for an existing installation, not for a new one, after a failed upgrade' {
        $advice = @(Get-WorkerUpgradeAdvice 'worker_upgrade_failed' $installed) -join "`n"
        $advice | Should -Match 'The upgrade did not finish\. The code could not be replaced\. The previous set is back in place\.'
        $advice | Should -Match 'do not uninstall it'
        $advice | Should -Not -Match 'enrolment|code and permissions|upgrade\.pending is present'
        Write-WorkerText (Join-Path $installed 'upgrade.pending') "replace Windows.ps1`r`n"
        $advice = @(Get-WorkerUpgradeAdvice 'Access to the path is denied.' $installed) -join "`n"
        $advice | Should -Match 'did not finish\. Access to the path is denied\.'
        $advice | Should -Match 'upgrade\.pending is present'
        @(Get-WorkerUpgradeAdvice 'worker_task_restart_failed' $installed)[0] | Should -Not -Match 'did not finish'
        foreach ($code in @('worker_upgrade_restore_failed','worker_upgrade_marker','worker_task_still_running','worker_task_restart_failed','worker_exists_different_identity','worker_installation_needs_recovery','journal_incomplete','journal_invalid','worker_report_may_be_pending','worker_operation_unresolved','worker_mode_switches_conflict')) {
            Get-WorkerEventText $code | Should -Not -BeNullOrEmpty -Because $code
        }
        # The installer uses it whenever the host already has a worker.
        $installer = [IO.File]::ReadAllText((Join-Path $base 'Install-Worker.ps1'))
        $installer | Should -Match '(?s)if \(\$existing\) \{\s+foreach \(\$line in \(Get-WorkerUpgradeAdvice \$_\.Exception\.Message \$directory\)\)'
        $installer.IndexOf('Get-WorkerUpgradeAdvice') | Should -BeLessThan $installer.IndexOf('Installation did not finish')
    }
    It 'finishes an upgrade that was left half done when the installer is run again' {
        Write-WorkerText (Join-Path $installed 'upgrade.pending') "replace Windows.ps1`r`n"
        [IO.File]::Move((Join-Path $installed 'Windows.ps1'), (Join-Path $installed 'Windows.ps1.old'))
        [IO.File]::WriteAllText((Join-Path $installed 'Windows.ps1'), 'half')
        Invoke-Upgrade
        Get-WorkerCodeDigest $installed | Should -BeExactly (Get-WorkerCodeDigest $release)
        [IO.File]::Exists((Join-Path $installed 'upgrade.pending')) | Should -BeFalse
    }
    It 'does not touch a half-done upgrade that an installer is still working on' {
        Write-WorkerText (Join-Path $installed 'upgrade.pending') "replace Windows.ps1`r`n"
        $tree = Get-Tree $installed
        $lock = Open-WorkerLock $installed
        try { Resume-WorkerCode $installed | Should -BeFalse } finally { $lock.Dispose() }
        Get-Tree $installed | Should -BeExactly $tree
    }
    It 'does not load code over a marker it does not understand' {
        Write-WorkerText (Join-Path $installed 'upgrade.pending') "replace ..\Windows.ps1`r`n"
        $tree = Get-Tree $installed
        Resume-WorkerCode $installed | Should -BeFalse
        Get-Tree $installed | Should -BeExactly $tree
    }
    It 'refuses a recovery marker naming unrelated files or conflicting actions before any deletion' {
        $owned = @(Get-WorkerRecoveryFiles)
        foreach ($file in $script:WorkerCodeFiles) { $owned | Should -Contain $file }
        Write-WorkerText (Join-Path $installed 'operator.ps1') '# retained by administrator'
        foreach ($marker in @('add operator.ps1', "replace Wire.ps1`r`nadd Wire.ps1", '')) {
            Write-WorkerText (Join-Path $installed 'upgrade.pending') $marker
            $tree = Get-Tree $installed
            Resume-WorkerCode $installed | Should -BeFalse
            Get-Tree $installed | Should -BeExactly $tree
        }
    }
    It 'checks for an unfinished upgrade before the task loads any release file' {
        $text = [IO.File]::ReadAllText((Join-Path $base 'Bootstrap-Worker.ps1'))
        $main = $text.Substring($text.IndexOf('if ($DefineOnly) { return }'))
        $main.IndexOf('Resume-WorkerCode $expected') | Should -BeGreaterThan 0
        $main.IndexOf('Resume-WorkerCode $expected') | Should -BeLessThan $main.IndexOf('Start-Worker.ps1')
        $text | Should -Not -Match '(?m)^\s*\. '
    }
}
Describe 'The agent version names the release and the installed bytes' {
    It 'changes with any code file and not with state' {
        $installed = New-Release
        $first = Get-WorkerAgentVersion $installed
        $first | Should -Match '\A1\.1\.0\+[0-9a-f]{8}\z'
        $first | Should -Match '\A[A-Za-z0-9.+-]{1,32}\z'
        [IO.File]::WriteAllText((Join-Path $installed 'worker.log'), 'x')
        Get-WorkerAgentVersion $installed | Should -BeExactly $first
        [IO.File]::AppendAllText((Join-Path $installed 'HttpSys.cs'), "`r`n")
        Get-WorkerAgentVersion $installed | Should -Not -BeExactly $first
    }
    It 'is what the worker takes at start and sends on every poll' {
        $start = [IO.File]::ReadAllText((Join-Path $base 'Start-Worker.ps1'))
        $start | Should -Match '\$agentVersion = Get-WorkerAgentVersion \$directory'
        $start | Should -Match '\$context\.AgentVersion = \$agentVersion'
        $context = New-WorkerContext (New-Directory) $null $null (New-WorkerClock)
        $context.AgentVersion = '1.1.0+0123abcd'
        $context.Client = [pscustomobject]@{ NotAfter = [datetime]'2100-01-01T00:00:00Z' }
        $script:polled = $null
        Mock Invoke-WorkerRequest { $script:polled = $Body.agent_version; @{ Status = 204; RetryAfter = 0 } }
        $null = Invoke-WorkerCycle $context @{} @{}
        $script:polled | Should -BeExactly '1.1.0+0123abcd'
    }
}
Describe 'The task cannot start while the code is swapped' {
    BeforeAll {
        # Stand-ins for the ScheduledTasks module: they take the fake task, and are always mocked.
        function Disable-ScheduledTask($InputObject) { throw 'not mocked' }
        function Stop-ScheduledTask($InputObject) { throw 'not mocked' }
        function Enable-ScheduledTask($InputObject) { throw 'not mocked' }
        function Start-ScheduledTask($TaskName, $TaskPath) { throw 'not mocked' }
    }
    BeforeEach {
        $release = New-Release
        $installed = New-Installed
        $script:order = [Collections.Generic.List[string]]::new()
        $script:fake = [pscustomobject]@{ Settings = [pscustomobject]@{ Enabled = $true }; State = 'Running' }
        $script:held = Open-WorkerLock $installed # the running worker
        $clock = @{ Wait = { param($seconds) }; Utc = { [DateTime]::UtcNow.AddHours(1) } }
        Mock Get-OwnedWorkerTask { $script:fake }
        Mock Disable-ScheduledTask { $script:order.Add('disable'); $script:fake.Settings.Enabled = $false }
        Mock Stop-ScheduledTask {
            $script:order.Add('stop'); $script:fake.State = 'Ready'
            if ($null -ne $script:held) { $script:held.Dispose(); $script:held = $null }
        }
        Mock Enable-ScheduledTask { $script:order.Add('enable'); $script:fake.Settings.Enabled = $true }
        Mock Start-ScheduledTask { $script:order.Add('start') }
        Mock Move-WorkerCodeFile {
            if ($script:order[$script:order.Count - 1] -cne 'move') { $script:order.Add('move') }
            if ($script:fake.Settings.Enabled -or $null -ne $script:held) { $script:order.Add('MOVED WHILE IT COULD RUN') }
            if ([IO.File]::Exists($Target)) { [IO.File]::Replace($New, $Target, $Old) } else { [IO.File]::Move($New, $Target) }
        }
        function Invoke-Upgrade { Update-WorkerInstallation $release $installed $clock 'keep' $false { Suspend-WorkerTask $installed $clock } { Resume-WorkerTask $installed } }
    }
    AfterEach { if ($null -ne $script:held) { $script:held.Dispose() } }
    It 'disables, stops, swaps, enables and starts, in that order' {
        Invoke-Upgrade
        @($script:order) | Should -Be @('disable','stop','move','enable','start')
        [IO.File]::Exists((Join-Path $installed 'task.suspended')) | Should -BeFalse
    }
    It 'enables and starts the task again when the swap fails' {
        Mock Move-WorkerCodeFile { $script:order.Add('move'); throw 'disk full' }
        { Invoke-Upgrade } | Should -Throw -ExpectedMessage 'worker_upgrade_failed'
        @($script:order) | Should -Be @('disable','stop','move','enable','start')
        $script:fake.Settings.Enabled | Should -BeTrue
    }
    It 'replaces no file while <name>, and enables the task again' -TestCases @(
        @{ name = 'the task still reports that it is running'; running = $true; error = 'worker_task_still_running' }
        @{ name = 'a worker still holds its lock'; running = $false; error = 'The worker is still running*' }
    ) {
        $script:running = $running
        Mock Stop-ScheduledTask { $script:order.Add('stop'); if (!$script:running) { $script:fake.State = 'Ready' } }
        $tree = Get-Tree $installed
        { Invoke-Upgrade } | Should -Throw -ExpectedMessage $error
        Should -Invoke Move-WorkerCodeFile -Times 0 -Exactly
        Get-Tree $installed | Should -BeExactly $tree
        $script:fake.Settings.Enabled | Should -BeTrue
        $script:order | Should -Contain 'enable'
    }
    It 'leaves a task an administrator disabled, disabled' {
        $script:fake.Settings.Enabled = $false
        $said = (Invoke-Upgrade) 6>&1 | Out-String -Width 4096
        @($script:order) | Should -Be @('stop','move')
        $script:fake.Settings.Enabled | Should -BeFalse
        $said | Should -Match 'stays disabled'
    }
    It 'enables the task a run that died had disabled, even when no code is left to replace' {
        $installed = New-Release
        $script:held.Dispose(); $script:held = $null
        Write-WorkerText (Join-Path $installed 'task.suspended') 'x'
        $script:fake.Settings.Enabled = $false; $script:fake.State = 'Disabled'
        Invoke-Upgrade
        @($script:order) | Should -Be @('enable','start')
        [IO.File]::Exists((Join-Path $installed 'task.suspended')) | Should -BeFalse
        [IO.File]::ReadAllText((Join-Path $base 'Status-Worker.ps1')) | Should -Match 'task\.suspended.*Run the installer again'

    }
}
Describe 'No upgrade between an operation and its report' {
    It 'holds the operation lock until the server has the report, through a retry' {
        $directory = New-Release
        $release = New-Release '1.2.0'
        $clock = @{ Elapsed = { 0.0 }; Utc = { [DateTime]::UtcNow }; Wait = { param($seconds) } }
        $context = New-WorkerContext $directory $null $null $clock
        $journal = Open-WorkerJournal $directory
        $script:answers = @(500, 204); $script:seen = @()
        $script:release = $release; $script:directory = $directory; $script:clock = $clock
        Mock Invoke-WorkerOperation { @{} }
        Mock Invoke-WorkerRequest {
            $refused = try { Update-WorkerInstallation $script:release $script:directory $script:clock 'keep' $false {} {}; 'upgraded' } catch { $_.Exception.Message }
            $script:seen += $refused
            @{ Status = $script:answers[$script:seen.Count - 1]; RetryAfter = 0 }
        }
        $tree = Get-Tree $directory
        Invoke-WorkerLease $context $journal @{ id = 'op_1'; lease = ('l' * 43); lease_seconds = [long]120; operation = @{ kind = 'inventory'; bindings = @() } } 0
        $script:seen | Should -Be @('worker_operation_running','worker_operation_running')
        # Only the journal was written.
        (Get-Tree $directory) -replace ';journal\.jsonl:[0-9a-f]{64}' | Should -BeExactly $tree
        (Open-WorkerOperationLock $directory).Dispose()
    }
}
Describe 'A release number stands for one set of code' {
    It 'is the digest releases.txt records for the number in Wire.ps1' -Tag 'ReleaseRecord' {
        $lines = @([IO.File]::ReadAllLines((Join-Path $base 'releases.txt')) | Where-Object { $_ -ne '' -and !$_.StartsWith('#') })
        $numbers = @($lines | ForEach-Object { $_ | Should -Match '\A[0-9]+\.[0-9]+\.[0-9]+ [0-9a-f]{64}\z'; [version]($_.Split(' ')[0]) })
        for ($i = 1; $i -lt $numbers.Count; $i++) { $numbers[$i] | Should -BeGreaterThan $numbers[$i - 1] }
        $lines[-1] | Should -BeExactly ((Get-WorkerCodeRelease $base) + ' ' + (Get-WorkerCodeDigest $base)) -Because 'worker code that changed needs a higher Agent in Wire.ps1 and its own line in releases.txt'
    }
    It 'has one digest for one release, whatever its line endings' {
        $number = Get-WorkerCodeRelease $base
        $windows = New-Release $number; $unix = New-Release $number
        foreach ($name in (Get-WorkerReleaseFiles $unix)) {
            $path = Join-Path $unix $name
            $text = [IO.File]::ReadAllText($path).Replace("`r`n", "`n")
            [IO.File]::WriteAllText($path, $text)
            [IO.File]::WriteAllText((Join-Path $windows $name), $text.Replace("`n", "`r`n"))
        }
        Get-WorkerCodeDigest $unix | Should -BeExactly (Get-WorkerCodeDigest $windows)
        @(Get-WorkerCodeChanges $unix $windows).Count | Should -Be 0
        # Nothing but the line ending is forgiven.
        [IO.File]::AppendAllText((Join-Path $unix 'Agent.ps1'), "`r")
        Get-WorkerCodeDigest $unix | Should -Not -BeExactly (Get-WorkerCodeDigest $windows)
    }
}
