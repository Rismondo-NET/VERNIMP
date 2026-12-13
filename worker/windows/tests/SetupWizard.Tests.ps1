# No real enrolment, task, registry, service, network or visible window.
Describe 'Windows setup wizard' {
    BeforeAll {
        $worker = [IO.Path]::GetFullPath("$PSScriptRoot/..")
        $setup = Join-Path $worker 'setup'
        . "$worker/Wire.ps1"
        $tokens = $null; $errors = $null
        $steps = [Management.Automation.Language.Parser]::ParseFile("$setup/Steps.ps1", [ref]$tokens, [ref]$errors)
        if ($errors) { throw 'Malformed wizard steps' }
        foreach ($fn in $steps.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst]}, $false)) {
            . ([scriptblock]::Create($fn.Extent.Text))
        }
        $gui = [IO.File]::ReadAllText("$setup/Wizard.ps1")
        [void][Management.Automation.Language.Parser]::ParseInput($gui, [ref]$tokens, [ref]$errors)
        if ($errors) { throw 'Malformed wizard' }
    }

    It 'validates the HTTPS origin, DNS name and independent fingerprint before sending' {
        function Read-WorkerRoot([string] $File, [string] $Fingerprint) {
            if ($File -cne 'C:\CA.pem' -or $Fingerprint -cne ('a' * 64)) { throw 'untrusted' }
            return [IO.MemoryStream]::new()
        }
        $fields = @{ Name = 'Worker.Example.test'; Address = 'https://worker.example.test:8444'; File = 'C:\CA.pem'; Fingerprint = 'AA:' * 31 + 'AA' }
        $result = Get-SetupInput $fields
        $result.ServerUrl | Should -BeExactly 'https://worker.example.test:8444/'
        $result.HostName | Should -BeExactly 'worker.example.test'
        foreach ($bad in @(@{ Address = 'http://worker.example.test' }, @{ Address = 'https://worker.example.test/?a' },
            @{ Name = 'wrong..example' }, @{ File = '\\server\root.pem' }, @{ Fingerprint = '0' * 64 })) {
            $values = $fields.Clone()
            foreach ($key in $bad.Keys) { $values[$key] = $bad[$key] }
            { Get-SetupInput $values } | Should -Throw
        }
    }

    It 'accepts only an exact, bounded package file and confirms its root through Read-WorkerRoot' {
        $key = [Security.Cryptography.RSA]::Create(2048)
        $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=VERNIMP test root', $key,
            [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $now = [DateTimeOffset]::new(2026, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
        $cert = $request.CreateSelfSigned($now, $now.AddYears(1))
        $pem = "-----BEGIN CERTIFICATE-----`n" + [Convert]::ToBase64String($cert.RawData, 'InsertLineBreaks').Replace("`r`n", "`n") + "`n-----END CERTIFICATE-----`n"
        $sha = Get-WorkerSha256 $cert.RawData
        $cert.Dispose(); $key.Dispose()
        $good = [ordered]@{ version = 1; serverUrl = 'https://worker.example.test:8444'; rootPem = $pem; rootSha256 = $sha }
        $script:case = 0
        function Test-Package($Content, [string] $Name = 'vernimp-setup.json') {
            $script:case++
            $source = Join-Path $TestDrive "in$script:case"; $folder = Join-Path $TestDrive "out$script:case"
            [void](New-Item -ItemType Directory $source, $folder)
            $path = Join-Path $source $Name
            $bytes = if ($Content -is [byte[]]) { $Content } else { [Text.UTF8Encoding]::new($false).GetBytes([string]$Content) }
            [IO.File]::WriteAllBytes($path, $bytes)
            return @{ Path = $path; Folder = $folder; Bytes = $bytes }
        }
        function Get-Json($Values) { return ($Values | ConvertTo-Json -Compress) }

        $run = Test-Package (Get-Json $good)
        $result = Read-SetupConfiguration $run.Path $run.Folder
        $result.ServerUrl | Should -BeExactly 'https://worker.example.test:8444/'
        $result.Fingerprint | Should -BeExactly $sha
        [IO.File]::ReadAllText((Join-Path $run.Folder 'vernimp-root.pem')) | Should -BeExactly $pem
        [IO.File]::ReadAllBytes($run.Path) | Should -Be $run.Bytes
        @(Get-ChildItem -LiteralPath (Split-Path $run.Path)).Count | Should -Be 1
        # A second read never overwrites the root already written.
        { Read-SetupConfiguration $run.Path $run.Folder } | Should -Throw

        $bad = [Collections.Generic.List[string]]::new()
        foreach ($change in @(
            @{ extra = 'x' }, @{ version = '1' }, @{ version = 2 }, @{ version = 1.5 }, @{ version = $true },
            @{ serverUrl = 'http://worker.example.test:8444' }, @{ serverUrl = 'https://worker.example.test:8444/path' },
            @{ serverUrl = 'https://WORKER.example.test:8444' }, @{ serverUrl = 'https://user@worker.example.test' },
            @{ rootSha256 = $sha.ToUpperInvariant() }, @{ rootSha256 = 'a' * 64 }, @{ rootSha256 = $sha + ' ' },
            @{ rootPem = $pem + 'trailing' }, @{ rootPem = $pem.Replace('CERTIFICATE', 'PRIVATE KEY') }, @{ rootPem = @($pem) },
            @{ serverUrl = $null })) {
            $values = [ordered]@{}
            foreach ($k in $good.Keys) { $values[$k] = $good[$k] }
            foreach ($k in $change.Keys) { $values[$k] = $change[$k] }
            $bad.Add((Get-Json $values))
        }
        $bad.Add((Get-Json $good).Replace('"version"', '"Version"'))
        $bad.Add((Get-Json ([ordered]@{ version = 1; serverUrl = $good.serverUrl; rootPem = $pem })))
        $bad.Add('[' + (Get-Json $good) + ']')
        $bad.Add((Get-Json $good) + ' {')
        $bad.Add((Get-Json $good).TrimEnd('}') + ',"serverUrl":"https://other.example.test"}')
        $bad.Add((Get-Json $good).TrimEnd('}') + ',"pad":"' + ('a' * 33000) + '"}')
        $bad.Add((Get-Json $good).TrimEnd('}') + ',"\u0076ersion":1}')
        foreach ($content in $bad) {
            $run = Test-Package $content
            { Read-SetupConfiguration $run.Path $run.Folder } | Should -Throw
            Test-Path -LiteralPath (Join-Path $run.Folder 'vernimp-root.pem') | Should -BeFalse
            [IO.File]::ReadAllBytes($run.Path) | Should -Be $run.Bytes
        }
        $run = Test-Package ([byte[]](0x7B, 0x22, 0xC3, 0x28, 0x22, 0x7D))
        { Read-SetupConfiguration $run.Path $run.Folder } | Should -Throw
        $run = Test-Package (Get-Json $good) 'other.json'
        { Read-SetupConfiguration $run.Path $run.Folder } | Should -Throw
        { Read-SetupConfiguration '\\server\share\vernimp-setup.json' $run.Folder } | Should -Throw
        { Read-SetupConfiguration 'vernimp-setup.json' $run.Folder } | Should -Throw
        { Read-SetupConfiguration (Join-Path $TestDrive 'absent\vernimp-setup.json') $run.Folder } | Should -Throw
        Test-Path -LiteralPath (Join-Path $run.Folder 'vernimp-root.pem') | Should -BeFalse
    }

    It 'keeps configured package failures visible instead of switching to manual entry' {
        $text = $steps.Extent.Text
        $text.IndexOf("if (`$WizardData['SetupFile'])") | Should -BeGreaterThan 0
        $text.IndexOf('$failure = ''The setup file next to the installer') | Should -BeLessThan $text.IndexOf('Read-SetupConfiguration $WizardData.SetupFile')
        $text.IndexOf("`$WizardData.File = Join-Path `$PSScriptRoot 'vernimp-root.pem'") | Should -BeGreaterThan 0
        $text.IndexOf("`$WizardData['RootConfirmed'] -ne `$true") | Should -BeGreaterThan 0
    }

    It 'requires the reviewed wizard identity and waits for the claimed certificate' {
        $identity = @{ Key = 'a' * 64; Ready = $false }
        Test-SetupTransition $identity $identity.Key $identity.Key | Should -BeFalse
        $identity.Ready = $true
        Test-SetupTransition $identity $identity.Key $identity.Key | Should -BeTrue
        { Test-SetupTransition $identity '' $identity.Key } | Should -Throw
        { Test-SetupTransition $identity ('b' * 64) $identity.Key } | Should -Throw
        { Test-SetupTransition $identity $identity.Key ('b' * 64) } | Should -Throw
    }

    It 'keeps one-use input in secure controls and only forwards the expected prompt' {
        $gui | Should -Match '\$controls.Code.SecurePassword'
        $gui | Should -Not -Match '\$controls.Code.Password'
        $steps.Extent.Text | Should -Match '-ReadOnly -FreshInstallOnly'
        $prompt = $steps.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Read-Host'}, $true)
        . ([scriptblock]::Create($prompt.Extent.Text))
        $fields = @{ Code = [Security.SecureString]::new() }
        { Read-Host 'Unexpected' -AsSecureString } | Should -Throw
        { Read-Host 'One-use enrollment code' -AsSecureString } | Should -Throw
        { Read-Host 'Enrollment code (leave blank to request adoption)' } | Should -Throw
        $value = Read-Host 'Enrollment code (leave blank to request adoption)' -AsSecureString
        try { $value | Should -BeOfType ([Security.SecureString]) } finally { $value.Dispose() }
        { Read-Host 'Enrollment code (leave blank to request adoption)' -AsSecureString } | Should -Throw
        # The installer asks with exactly the text the override accepts.
        [IO.File]::ReadAllText("$worker/Install-Worker.ps1").Contains("Read-Host 'Enrollment code (leave blank to request adoption)' -AsSecureString") | Should -BeTrue
    }

    It 'passes a single secure input to the nested script and propagates installation failure' {
        $submit = $steps.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Submit-SetupEnrolment'}, $false)
        $body = @'
param([string] $ServerUrl, [switch] $ReadOnly, [switch] $FreshInstallOnly, [switch] $RequestAdoption)
if (!$ReadOnly -or !$FreshInstallOnly -or $args.Count -ne 0) { throw 'unexpected_arguments' }
if ($RequestAdoption) {
    if ($ServerUrl -cne 'adopt') { throw 'unexpected_adoption' }
    exit 0
}
$secure = Read-Host 'Enrollment code (leave blank to request adoption)' -AsSecureString
if ($secure -isnot [Security.SecureString] -or $secure.Length -eq 0) { throw 'missing_secret' }
$secure.Dispose()
# A typed code is never sent as an adoption request.
if ($ServerUrl -ceq 'fail' -or $ServerUrl -ceq 'adopt') { exit 1 }
exit 0
'@
        [IO.File]::WriteAllText("$TestDrive/Install-Worker.ps1", $body)
        [IO.File]::WriteAllText("$TestDrive/Submit.ps1", $submit.Extent.Text)
        . "$TestDrive/Submit.ps1"
        function New-Code {
            $secure = [Security.SecureString]::new()
            foreach ($c in ('A' * 43).ToCharArray()) { $secure.AppendChar($c) }
            return $secure
        }
        $payload = @{ Code = New-Code }
        Submit-SetupEnrolment $payload @{ ServerUrl = 'good' }
        $payload.Code | Should -BeNullOrEmpty
        $payload = @{ Code = New-Code }
        { Submit-SetupEnrolment $payload @{ ServerUrl = 'fail' } } | Should -Throw '*enrolment_incomplete*'
        $payload.Code | Should -BeNullOrEmpty
        # A blank code is an adoption request: no prompt, and the empty holder is disposed.
        $payload = @{ Code = [Security.SecureString]::new() }
        Submit-SetupEnrolment $payload @{ ServerUrl = 'adopt' }
        $payload.Code | Should -BeNullOrEmpty
        $payload = @{ Code = New-Code }
        { Submit-SetupEnrolment $payload @{ ServerUrl = 'adopt' } } | Should -Throw '*enrolment_incomplete*'
    }

    It 'drives the real off-screen WPF form through an isolated runspace without installing' {
        Copy-Item -LiteralPath "$setup/Wizard.xaml" -Destination $TestDrive
        Copy-Item -LiteralPath "$worker/../../web/brand/icon-192.png" -Destination $TestDrive
        $fake = @'
param($Phase)
switch ($Phase) {
    'Check' { return @{ Step = 'Connect'; Name = 'server.example.test' } }
    'Enrol' {
        if ($WizardData.Code -isnot [Security.SecureString]) { throw 'expected_secure' }
        return @{ Step = 'Review'; Key = ('a' * 64); Name = $WizardData.Name; Address = $WizardData.Address }
    }
    'Install' {
        if ($WizardData.Key -cne ('a' * 64)) { throw 'missing_key' }
        return @{ Step = 'Done' }
    }
}
'@
        [IO.File]::WriteAllText("$TestDrive/Steps.ps1", $fake)
        $exercises = @'
Add-Type -Namespace Vernimp.Test -Name SetupTaskbar -MemberDefinition @"
[System.Runtime.InteropServices.DllImport("shell32.dll", ExactSpelling = true)]
public static extern int GetCurrentProcessExplicitAppUserModelID(out System.IntPtr id);
"@
$id = [IntPtr]::Zero
[Runtime.InteropServices.Marshal]::ThrowExceptionForHR([Vernimp.Test.SetupTaskbar]::GetCurrentProcessExplicitAppUserModelID([ref]$id))
try {
    if ([Runtime.InteropServices.Marshal]::PtrToStringUni($id) -cne 'Rismondo.VERNIMP.Agent.Setup' -or !$window.Icon) { throw 'wizard taskbar identity' }
} finally { [Runtime.InteropServices.Marshal]::FreeCoTaskMem($id) }
function Invoke-Stage($phase) {
    Start-SetupStep $phase
    if (!$state.Handle.AsyncWaitHandle.WaitOne(15000)) { throw 'runspace timeout' }
    Complete-SetupStep
}
try {
    Invoke-Stage 'Check'
    if ($controls.ServerName.Text -cne 'server.example.test') { throw 'incorrect prefill' }
    if ($controls.Manual.Visibility -ne 'Visible' -or $controls.Configured.Visibility -ne 'Collapsed') { throw 'manual mode' }
    Invoke-Stage 'Enrol'
    if ($controls.Action.IsEnabled -or $controls.Review.Visibility -ne 'Visible') { throw 'review gate' }
    $controls.Checked.IsChecked = $true
    if (!$controls.Action.IsEnabled) { throw 'service action unavailable' }
    Invoke-Stage 'Install'
    if ($state.ExitCode -ne 0) { throw 'setup failure' }
    'success'
} finally { $window.Close() }
'@
        $start = $gui.IndexOf('$ErrorActionPreference')
        $end = $gui.IndexOf('[void]$window.ShowDialog()')
        [IO.File]::WriteAllText("$TestDrive/UI.ps1", '$SetupFile = $null' + [Environment]::NewLine + $gui.Substring($start, $end - $start) + $exercises)
        $rs = [RunspaceFactory]::CreateRunspace()
        $ps = [PowerShell]::Create()
        try {
            $rs.ApartmentState = 'STA'
            $rs.Open()
            $ps.Runspace = $rs
            [void]$ps.AddCommand("$TestDrive/UI.ps1")
            $ps.Invoke() | Should -BeExactly 'success'
            $ps.HadErrors | Should -BeFalse
        } finally { $ps.Dispose(); $rs.Dispose() }
    }

    It 'shows a configured package read-only and requires root confirmation before enrolling' {
        $folder = Join-Path $TestDrive 'configured'
        [void](New-Item -ItemType Directory $folder)
        Copy-Item -LiteralPath "$setup/Wizard.xaml" -Destination $folder
        Copy-Item -LiteralPath "$worker/../../web/brand/icon-192.png" -Destination $folder
        $fake = @'
param($Phase)
switch ($Phase) {
    'Check' {
        if ($WizardData.SetupFile -cne 'C:\Setup\vernimp-setup.json') { throw 'missing_setup_file' }
        return @{ Step = 'Connect'; Name = 'server.example.test'; Configured = @{ ServerUrl = 'https://worker.example.test:8444/'; Fingerprint = ('b' * 64) } }
    }
    'Enrol' {
        if (!$WizardData.Configured -or $WizardData.RootConfirmed -ne $true -or $WizardData.ContainsKey('File')) { throw 'configured_fields' }
        if ($WizardData.Address -cne 'https://worker.example.test:8444/' -or $WizardData.Fingerprint -cne ('b' * 64)) { throw 'configured_values' }
        if ($WizardData.Code -isnot [Security.SecureString]) { throw 'expected_secure' }
        return @{ Step = 'Review'; Key = ('a' * 64); Name = $WizardData.Name; Address = $WizardData.Address }
    }
}
'@
        [IO.File]::WriteAllText("$folder/Steps.ps1", $fake)
        $exercises = @'
function Invoke-Stage($phase) {
    Start-SetupStep $phase
    if (!$state.Handle.AsyncWaitHandle.WaitOne(15000)) { throw 'runspace timeout' }
    Complete-SetupStep
}
try {
    Invoke-Stage 'Check'
    if ($controls.Configured.Visibility -ne 'Visible' -or $controls.Manual.Visibility -ne 'Collapsed' -or $controls.ManualRoot.Visibility -ne 'Collapsed') { throw 'configured layout' }
    if (!$controls.ConfiguredUrl.IsReadOnly -or !$controls.ConfiguredRoot.IsReadOnly) { throw 'editable configuration' }
    if ($controls.ConfiguredUrl.Text -cne 'https://worker.example.test:8444/' -or $controls.ConfiguredRoot.Text -cne ('b' * 64)) { throw 'configured values' }
    if ($controls.Action.IsEnabled) { throw 'enroll before confirmation' }
    $controls.RootConfirmed.IsChecked = $true
    if (!$controls.Action.IsEnabled) { throw 'confirmation ignored' }
    $controls.RootConfirmed.IsChecked = $false
    if ($controls.Action.IsEnabled) { throw 'unconfirmed enroll' }
    $controls.RootConfirmed.IsChecked = $true
    $controls.Address.Text = 'https://attacker.example.test'
    Invoke-Stage 'Enrol'
    if ($controls.Review.Visibility -ne 'Visible' -or $controls.Action.IsEnabled) { throw 'host review gate' }
    'success'
} finally { $window.Close() }
'@
        $start = $gui.IndexOf('$ErrorActionPreference')
        $end = $gui.IndexOf('[void]$window.ShowDialog()')
        $prefix = '$SetupFile = ''C:\Setup\vernimp-setup.json''' + [Environment]::NewLine
        [IO.File]::WriteAllText("$folder/UI.ps1", $prefix + $gui.Substring($start, $end - $start) + $exercises)
        $rs = [RunspaceFactory]::CreateRunspace()
        $ps = [PowerShell]::Create()
        try {
            $rs.ApartmentState = 'STA'
            $rs.Open()
            $ps.Runspace = $rs
            [void]$ps.AddCommand("$folder/UI.ps1")
            $ps.Invoke() | Should -BeExactly 'success'
            $ps.HadErrors | Should -BeFalse
        } finally { $ps.Dispose(); $rs.Dispose() }
    }

    It 'names the action after the code field, sends a blank field as adoption and shows the fingerprint' {
        $folder = Join-Path $TestDrive 'adoption'
        [void](New-Item -ItemType Directory $folder)
        Copy-Item -LiteralPath "$setup/Wizard.xaml" -Destination $folder
        Copy-Item -LiteralPath "$worker/../../web/brand/icon-192.png" -Destination $folder
        $fake = @'
param($Phase)
switch ($Phase) {
    'Check' { return @{ Step = 'Connect'; Name = 'server.example.test' } }
    'Enrol' {
        if ($WizardData.Code -isnot [Security.SecureString] -or $WizardData.Code.Length -ne 0) { throw 'expected_blank' }
        return @{ Step = 'Review'; Key = ('a' * 64); Name = $WizardData.Name; Address = $WizardData.Address; Adoption = $true }
    }
}
'@
        [IO.File]::WriteAllText("$folder/Steps.ps1", $fake)
        $exercises = @'
function Invoke-Stage($phase) {
    Start-SetupStep $phase
    if (!$state.Handle.AsyncWaitHandle.WaitOne(15000)) { throw 'runspace timeout' }
    Complete-SetupStep
}
try {
    Invoke-Stage 'Check'
    if ($controls.Action.Content -cne 'Request adoption') { throw 'blank label' }
    $controls.Code.Password = 'x'
    if ($controls.Action.Content -cne 'Enroll host') { throw 'code label' }
    $controls.Code.Clear()
    if ($controls.Action.Content -cne 'Request adoption') { throw 'cleared label' }
    $controls.Address.Text = 'https://worker.example.test:8444'
    Invoke-Stage 'Enrol'
    if ($controls.Heading.Text -cne 'Adopt this computer' -or $controls.Key.Text -cne ('a' * 64)) { throw 'adoption review' }
    if ($controls.Mode.Text -notlike 'Inspect only.*' -or $controls.ServiceStep.Visibility -ne 'Visible' -or $controls.Action.IsEnabled) { throw 'adoption gate' }
    if ($controls.Action.Content -cne 'Install service') { throw 'service label' }
    'success'
} finally { $window.Close() }
'@
        $start = $gui.IndexOf('$ErrorActionPreference')
        $end = $gui.IndexOf('[void]$window.ShowDialog()')
        [IO.File]::WriteAllText("$folder/UI.ps1", '$SetupFile = $null' + [Environment]::NewLine + $gui.Substring($start, $end - $start) + $exercises)
        $rs = [RunspaceFactory]::CreateRunspace()
        $ps = [PowerShell]::Create()
        try {
            $rs.ApartmentState = 'STA'
            $rs.Open()
            $ps.Runspace = $rs
            [void]$ps.AddCommand("$folder/UI.ps1")
            $ps.Invoke() | Should -BeExactly 'success'
            $ps.HadErrors | Should -BeFalse
        } finally { $ps.Dispose(); $rs.Dispose() }
    }

    It 'shows a service waiting for approval read-only, with its fingerprint and mode' {
        $folder = Join-Path $TestDrive 'waiting'
        [void](New-Item -ItemType Directory $folder)
        Copy-Item -LiteralPath "$setup/Wizard.xaml" -Destination $folder
        Copy-Item -LiteralPath "$worker/../../web/brand/icon-192.png" -Destination $folder
        [IO.File]::WriteAllText("$folder/Steps.ps1", @'
param($Phase)
if ($Phase -ne 'Check') { throw 'unexpected_phase' }
return @{ Step = 'Waiting'; Key = ('b' * 64); Name = 'server.example.test'; Address = 'https://worker.example.test:8444/'; Adoption = $true }
'@)
        $exercises = @'
try {
    Start-SetupStep 'Check'
    if (!$state.Handle.AsyncWaitHandle.WaitOne(15000)) { throw 'runspace timeout' }
    Complete-SetupStep
    if ($controls.Heading.Text -cne 'Waiting for approval in Hosts' -or $controls.Key.Text -cne ('b' * 64)) { throw 'waiting view' }
    if ($controls.Action.Visibility -ne 'Collapsed' -or $controls.ServiceStep.Visibility -ne 'Collapsed' -or $controls.Connect.Visibility -ne 'Collapsed') { throw 'waiting actions' }
    if ($controls.Review.Visibility -ne 'Visible' -or $controls.Mode.Text -notlike 'Inspect only.*' -or !$controls.Key.IsReadOnly) { throw 'waiting details' }
    if ($state.ExitCode -ne 0 -or $controls.CloseSetup.Content -cne 'Close') { throw 'waiting close' }
    'success'
} finally { $window.Close() }
'@
        $start = $gui.IndexOf('$ErrorActionPreference')
        $end = $gui.IndexOf('[void]$window.ShowDialog()')
        [IO.File]::WriteAllText("$folder/UI.ps1", '$SetupFile = $null' + [Environment]::NewLine + $gui.Substring($start, $end - $start) + $exercises)
        $rs = [RunspaceFactory]::CreateRunspace()
        $ps = [PowerShell]::Create()
        try {
            $rs.ApartmentState = 'STA'
            $rs.Open()
            $ps.Runspace = $rs
            [void]$ps.AddCommand("$folder/UI.ps1")
            $ps.Invoke() | Should -BeExactly 'success'
            $ps.HadErrors | Should -BeFalse
        } finally { $ps.Dispose(); $rs.Dispose() }
    }

    It 'offers adoption only through a blank code and stays out of a running service' {
        $text = $steps.Extent.Text
        $text | Should -Match ([regex]::Escape('$adoption = $WizardData.Code.Length -eq 0'))
        $text | Should -Match ([regex]::Escape('Set-SetupMarker $identity.Key $adoption'))
        # The waiting view only reads; any other service state keeps the existing failure.
        $waiting = $steps.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-SetupServiceIdentity'}, $false).Extent.Text
        $waiting | Should -Match 'Assert-WorkerStateTree \$Directory -ServiceInstalled'
        $waiting | Should -Not -Match 'Save-|Set-|Remove-|Delete|Install-|Start-'
        $waiting | Should -Match "throw 'service_identity_active'"
    }

    It 'forwards only the fixed package path from the NSIS bootstrap' {
        $nsi = [IO.File]::ReadAllText("$setup/setup.nsi")
        $nsi.Contains('Icon "installer.ico"') | Should -BeTrue
        Test-Path -LiteralPath "$setup/installer.ico" -PathType Leaf | Should -BeTrue
        $nsi.Contains('IfFileExists "$EXEDIR\vernimp-setup.json"') | Should -BeTrue
        $nsi.Contains('StrCpy $R1 '' -SetupFile "$EXEDIR\vernimp-setup.json"''') | Should -BeTrue
        $nsi.Contains('-File "$INSTDIR\Wizard.ps1"$R1''') | Should -BeTrue
        $nsi | Should -Not -Match '\$CMDLINE'
        # The caller's parameters are read once and only written to a file as data.
        @([regex]::Matches($nsi, '\$Arguments')).Count | Should -Be 4
        foreach ($line in ($nsi -split "`n" | Where-Object { $_ -match 'ExecWait|nsExec::' })) { $line | Should -Not -Match '\$Arguments' }
        $nsi.Contains('-File "$INSTDIR\Unattended.ps1" -ArgumentFile "$INSTDIR\arguments.txt"$R1''') | Should -BeTrue
        $gui.Contains('param([string] $SetupFile)') | Should -BeTrue
    }

    It 'keeps every NSIS message box off the unattended path' {
        $lines = [IO.File]::ReadAllLines("$setup/setup.nsi")
        for ($i = 0; $i -lt $lines.Count; $i++) {
            if ($lines[$i] -notmatch '^\s*MessageBox ') { continue }
            # Either skipped for unattended runs, or inside a block reached only by the wizard path.
            $guarded = $lines[$i - 1].Trim() -ceq 'StrCmp $Unattended 1 +2' -or
                ($lines[$i - 1].Trim() -ceq '${AndIf} $Arguments != ""' -and $lines[$i - 2].Trim() -ceq '${If} $Unattended == 0') -or
                ($lines[$i - 2].Trim() -ceq 'Quit' -and $lines[$i - 4].Trim() -ceq '${If} $Unattended == 1')
            $guarded | Should -BeTrue -Because $lines[$i]
        }
    }
}
