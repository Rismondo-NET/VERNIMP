#Requires -Version 5.1
# The local consent to certificate requests in the interactive setup and in Install-Worker.
# No enrolment, task, registry, service, network or visible window; state only in TestDrive.
BeforeAll { Set-StrictMode -Version 3 }
Describe 'Setup: consent to certificate requests' {
    BeforeAll {
        $worker = [IO.Path]::GetFullPath("$PSScriptRoot/..")
        $setup = Join-Path $worker 'setup'
        . "$worker/Windows.ps1"
        . "$worker/Wire.ps1"
        . "$worker/Clock.ps1"
        . "$worker/State.ps1"
        Initialize-WorkerTls
        $tokens = $null; $errors = $null
        $steps = [Management.Automation.Language.Parser]::ParseFile("$setup/Steps.ps1", [ref]$tokens, [ref]$errors)
        if ($errors) { throw 'Malformed wizard steps' }
        foreach ($fn in $steps.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst]}, $false)) {
            . ([scriptblock]::Create($fn.Extent.Text))
        }
        $gui = [IO.File]::ReadAllText("$setup/Wizard.ps1")
        $script:Client = 'c' * 64
        function Assert-WorkerStateTree { param([string] $Directory, [switch] $ServiceInstalled) if (!$ServiceInstalled) { throw 'service_expected' } }
        function Read-WorkerIdentityState([string] $Directory) {
            return @{ origin = 'https://worker.example.test:8444/'; hostname = 'app01.example.test'; root = ('d' * 64)
                public_key = ('a' * 64); client = $script:Client; id = 'host_1'; receipt = [Vernimp.Windows.Secret]::None() }
        }
    }
    BeforeEach {
        $script:Client = 'c' * 64
        $shown = @{ Key = 'a' * 64 } # the agent on the page
        $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = [IO.Directory]::CreateDirectory($dir)
    }
    It 'allows and revokes only this consent, for an active agent' {
        $state = Get-SetupAdcsConsent $dir
        $state.Step | Should -BeExactly 'Adcs'
        $state.Allowed | Should -BeFalse
        $state.LocalFile | Should -BeFalse
        Save-WorkerRoleConsent $dir
        $after = Set-SetupAdcsConsent $dir $true $shown
        $after.Changed | Should -BeExactly 'Allowed'
        $after.Allowed | Should -BeTrue
        Test-WorkerInitializeConsent $dir ([datetime]'2026-12-14T09:00:00Z') | Should -BeFalse
        Write-WorkerText (Join-Path $dir 'adcs-operations.json') '{"enrollment":[]}'
        (Get-SetupAdcsConsent $dir).LocalFile | Should -BeTrue
        $after = Set-SetupAdcsConsent $dir $false $shown
        $after.Changed | Should -BeExactly 'Revoked'
        $after.Allowed | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $dir 'delivery-consent.json') | Should -BeTrue
        $script:Client = ''
        Set-SetupAdcsConsent $dir $true $shown | Should -BeNullOrEmpty
        Test-WorkerEnrollmentConsent $dir | Should -BeFalse
    }
    It 'changes nothing while the agent holds the operation lock' {
        $held = Open-WorkerOperationLock $dir
        try { (Set-SetupAdcsConsent $dir $true $shown).Message | Should -Match 'Nothing was changed' } finally { $held.Dispose() }
        Test-WorkerEnrollmentConsent $dir | Should -BeFalse
    }
    It 'passes the choice of a new installation on, and only when it was made' {
        $folder = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = [IO.Directory]::CreateDirectory($folder)
        [IO.File]::WriteAllText("$folder/Install-Worker.ps1", 'param([switch] $ReadOnly, [switch] $FreshInstallOnly, [switch] $RequestAdoption, [switch] $AllowCertificateRequests, [hashtable] $SetupProgress) $SetupProgress.Seen = [bool]$AllowCertificateRequests; $global:LASTEXITCODE = 0')
        $submit = $steps.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Submit-SetupEnrolment'}, $false).Extent.Text
        . ([scriptblock]::Create($submit.Replace('$PSScriptRoot', $folder)))
        foreach ($choice in @($true, $false, $null)) {
            $progress = @{}
            Submit-SetupEnrolment @{ Code = [Security.SecureString]::new(); CertificateRequests = $choice } @{} $progress
            $progress.Seen | Should -Be ($choice -eq $true)
        }
        [IO.File]::ReadAllText("$setup/Unattended.ps1") | Should -Not -Match 'CertificateRequests' -Because 'unattended setup never enables it'
    }
    It 'shows the state, offers the opposite and starts with the choice off' {
        $folder = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = [IO.Directory]::CreateDirectory($folder)
        Copy-Item -LiteralPath "$setup/Wizard.xaml" -Destination $folder
        Copy-Item -LiteralPath "$worker/../../web/brand/icon-192.png" -Destination $folder
        [IO.File]::WriteAllText("$folder/Steps.ps1", @'
param($Phase)
$base = @{ Step = 'Adcs'; Name = 'app01.example.test'; Address = 'https://worker.example.test:8444/'; Allowed = $false; LocalFile = $false; Warning = 'WARNING TEXT' }
switch ($Phase) {
    'Check' { return $base }
    'AllowAdcs' { $base.Allowed = $true; $base.Changed = 'Allowed'; return $base }
    'RevokeAdcs' { $base.Changed = 'Revoked'; return $base }
}
'@)
        $start = $gui.IndexOf('$ErrorActionPreference'); $end = $gui.IndexOf('[void]$window.ShowDialog()')
        [IO.File]::WriteAllText("$folder/UI.ps1", '$Program = $null; $SetupFile = $null' + [Environment]::NewLine + $gui.Substring($start, $end - $start) + @'
function Invoke-Stage($phase) {
    Start-SetupStep $phase
    if (!$state.Handle.AsyncWaitHandle.WaitOne(120000)) { throw 'runspace timeout' }
    Complete-SetupStep
}
try {
    if ($controls.CertificateRequests.IsChecked) { throw 'preselected' }
    Invoke-Stage 'Check'
    if ($controls.Adcs.Visibility -ne 'Visible' -or $controls.Connect.Visibility -ne 'Collapsed' -or $controls.Ldaps.Visibility -ne 'Collapsed') { throw 'view' }
    if ($controls.Heading.Text -cne 'Certificate requests on this computer' -or $controls.FactComputer.Text -cne 'app01.example.test' -or $controls.FactAddress.Text -cne 'https://worker.example.test:8444') { throw 'facts' }
    if ($controls.State.Text -cne 'Not allowed' -or $controls.StateShape.Tag -cne 'Off' -or $controls.AdcsWhat.Text -cne 'WARNING TEXT') { throw 'text' }
    if ($state.Permission -cne 'AllowAdcs' -or $controls.AllowAdcs.Content -cne 'Allow requests' -or $controls.AllowAdcs.IsDefault -or !$controls.AllowAdcs.IsEnabled -or $state.ExitCode -ne 0) { throw 'action' }
    # One button for the permission, and nothing for LDAPS on a computer that is no domain controller.
    foreach ($name in 'Action', 'Other', 'RevokeAdcs', 'AllowLdaps', 'RevokeLdaps', 'AllowDelivery', 'RevokeDelivery', 'DeliveryRow') { if ($controls[$name].Visibility -ne 'Collapsed') { throw "also offers $name" } }
    Invoke-Stage $state.Permission
    if ($controls.State.Text -cne 'Allowed' -or $controls.StateShape.Tag -cne 'Ok' -or $controls.RevokeAdcs.Content -cne 'Stop allowing' -or $controls.Status.Text -notlike 'Certificate requests allowed.*') { throw 'allowed' }
    if ($state.Permission -cne 'RevokeAdcs' -or $controls.RevokeAdcs.Visibility -ne 'Visible' -or $controls.AllowAdcs.Visibility -ne 'Collapsed' -or $controls.AllowAdcs.IsEnabled) { throw 'withdraw' }
    Invoke-Stage $state.Permission
    if ($controls.State.Text -cne 'Not allowed' -or $controls.Status.Text -cne 'Certificate requests are no longer allowed.') { throw 'revoked' }
    Set-SetupResult @{ Step = 'Adcs'; Name = 'a'; Address = 'b'; Allowed = $false; LocalFile = $true; Warning = 'W' }
    if ($controls.State.Text -cne 'Limited by a local file' -or $controls.AdcsFile.Visibility -ne 'Visible' -or $controls.AdcsFile.Text -notlike 'Only the CAs and templates in adcs-operations.json*: not allowed.') { throw 'file' }
    Set-SetupResult @{ Step = 'Adcs'; Name = 'a'; Address = 'b'; Allowed = $false; LocalFile = $false; Warning = 'W'; Message = 'The agent is busy. Nothing was changed.' }
    if ($controls.Status.Text -cne 'The agent is busy. Nothing was changed.' -or $controls.StatusShape.Tag -cne 'Error' -or $controls.AdcsFile.Visibility -ne 'Collapsed') { throw 'refused' }
    Set-SetupResult @{ Step = 'Failure'; Message = 'no' }
    if ($controls.Adcs.Visibility -ne 'Collapsed' -or $state.Permission -or $controls.AllowAdcs.IsEnabled) { throw 'failure view' }
    'success'
} finally { $window.Close() }
'@)
        $rs = [RunspaceFactory]::CreateRunspace(); $ps = [PowerShell]::Create()
        try {
            $rs.ApartmentState = 'STA'; $rs.Open(); $ps.Runspace = $rs
            [void]$ps.AddCommand("$folder/UI.ps1")
            $out = $ps.Invoke()
            if ($ps.HadErrors) { throw ([string]$ps.Streams.Error[0]) }
            $out | Should -BeExactly 'success'
        } finally { $ps.Dispose(); $rs.Dispose() }
    }
}
Describe 'Install-Worker: consent to certificate requests' {
    BeforeAll {
        $base = [IO.Path]::GetFullPath("$PSScriptRoot/..")
        . "$base/Clock.ps1"; . "$base/Wire.ps1"; . "$base/State.ps1"; . "$base/Windows.ps1"
        Initialize-WorkerTls
        # The part of the installer that changes only this consent, with a state directory in TestDrive.
        $text = [IO.File]::ReadAllText("$base/Install-Worker.ps1")
        $from = $text.IndexOf('if ($RevokeCertificateRequests -or'); $to = $text.IndexOf('$compiled = $false')
        $script:block = $text.Substring($from, $to - $from)
        function Invoke-Consent([string] $directory, [hashtable] $Switches, [bool] $existing = $true) {
            foreach ($name in @('AllowCertificateRequests','RevokeCertificateRequests','EnableDelivery','ReadOnly','AllowDowngrade','ReleaseDirectory','FreshInstallOnly','CodeFile','RequestAdoption')) { Set-Variable $name ($Switches[$name]) }
            function Assert-WorkerStateTree { param($Directory, [switch] $ServiceInstalled) }
            function Get-WorkerLocalService { return $null }
            return (& ([scriptblock]::Create($script:block.Replace('exit 1', "return 'failed'").Replace('exit 0', "return 'done'"))) 6>&1 | Out-String)
        }
    }
    It 'allows, revokes and refuses a mix with other switches' {
        $dir = Join-Path $TestDrive 'installed'; $null = [IO.Directory]::CreateDirectory($dir)
        Invoke-Consent $dir @{ AllowCertificateRequests = $true; ReadOnly = $true } | Should -Match 'No changes were made'
        Invoke-Consent $dir @{ AllowCertificateRequests = $true; RevokeCertificateRequests = $true } | Should -Match 'No changes were made'
        Invoke-Consent $dir @{ RevokeCertificateRequests = $true } $false | Should -Match 'No changes were made'
        Test-WorkerEnrollmentConsent $dir | Should -BeFalse
        Invoke-Consent $dir @{ AllowCertificateRequests = $true } | Should -Match 'done'
        Test-WorkerEnrollmentConsent $dir | Should -BeTrue
        Write-WorkerText (Join-Path $dir 'adcs-operations.json') '{"enrollment":[]}'
        # Another program reads the file: nothing is called withdrawn, and the message says what to do.
        $reader = [IO.File]::Open((Join-Path $dir 'enrollment-consent.json'), 'Open', 'Read', 'Read')
        try { $said = Invoke-Consent $dir @{ RevokeCertificateRequests = $true } } finally { $reader.Dispose() }
        $said | Should -Match 'could not be withdrawn[\s\S]*failed'
        $said | Should -Not -Match 'no longer allowed'
        Invoke-Consent $dir @{ RevokeCertificateRequests = $true } | Should -Match 'Remove the file to stop them too'
        Test-WorkerEnrollmentConsent $dir | Should -BeFalse
    }
    It 'allows the first LDAPS setup unless delivery is stopped here, and withdraws it truthfully' {
        $from = $text.IndexOf('if ($AllowLdapsInitialization -or'); $to = $text.IndexOf('if ($RevokeCertificateRequests -or')
        $ldaps = [scriptblock]::Create($text.Substring($from, $to - $from).Replace('exit 1', "return 'failed'").Replace('exit 0', "return 'done'"))
        $directory = Join-Path $TestDrive 'controller'; $null = [IO.Directory]::CreateDirectory($directory)
        $file = Join-Path $directory 'initialize-consent.json'
        $existing = $true
        foreach ($name in 'EnableDelivery','ReadOnly','AllowDowngrade','ReleaseDirectory','FreshInstallOnly','CodeFile','RequestAdoption') { Set-Variable $name $null }
        function Assert-WorkerStateTree { param($Directory, [switch] $ServiceInstalled) }
        function Get-WorkerLocalService { return $null }
        function Test-WorkerInputRedirected { return $false }
        function Read-Host { return 'INITIALIZE' }
        $AllowLdapsInitialization = $true; $RevokeLdapsInitialization = $false
        Write-WorkerText (Join-Path $directory 'roles-disabled') 'disabled'
        & $ldaps 6>&1 | Out-String | Should -Match 'stopped on this computer[\s\S]*failed'
        Test-Path -LiteralPath $file | Should -BeFalse
        # Nothing is set on this computer: LDAPS can be selected in VERNIMP, as on the page of setup.
        [IO.File]::Delete((Join-Path $directory 'roles-disabled'))
        & $ldaps 6>&1 | Out-String | Should -Match 'allowed until[\s\S]*done'
        Test-Path -LiteralPath $file | Should -BeTrue
        # What has no words of its own is still said.
        function Save-WorkerInitializeConsent { throw 'the disk is full' }
        & $ldaps 6>&1 | Out-String | Should -Match 'the disk is full[\s\S]*failed'
        $AllowLdapsInitialization = $false; $RevokeLdapsInitialization = $true
        $reader = [IO.File]::Open($file, 'Open', 'Read', 'Read')
        try { $said = & $ldaps 6>&1 | Out-String } finally { $reader.Dispose() }
        $said | Should -Match 'could not be withdrawn[\s\S]*failed'
        $said | Should -Not -Match 'setup revoked'
        & $ldaps 6>&1 | Out-String | Should -Match 'setup revoked[\s\S]*done'
        Test-Path -LiteralPath $file | Should -BeFalse
    }
    It 'withdraws the consent when the host returns to read-only' {
        $text | Should -Match "roles-disabled'\) 'disabled'[\s\S]{0,300}Remove-WorkerHostConsent \`$directory \}"
        [IO.File]::ReadAllText("$base/State.ps1") | Should -Match "Mode -ceq 'read-only'\)[^\r\n]*Remove-WorkerHostConsent \`$Directory \}"
    }
}
