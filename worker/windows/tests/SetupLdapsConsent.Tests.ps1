#Requires -Version 5.1
# The interactive setup's separate local consent to the first LDAPS setup of a domain controller.
# No real enrolment, task, registry, service, network, consent
# outside TestDrive, or visible window. The clock is fixed; the domain-controller check is replaced.
Describe 'Setup wizard: first LDAPS setup consent' {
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
        [void][Management.Automation.Language.Parser]::ParseInput($gui, [ref]$tokens, [ref]$errors)
        if ($errors) { throw 'Malformed wizard' }

        $script:Now = [datetime]::new(2026, 12, 14, 9, 0, 0, [DateTimeKind]::Utc)
        function New-WorkerClock { @{ Elapsed = { 0.0 }; Utc = { $script:Now }; Wait = { throw 'unexpected_wait' } } }
        $script:Dc = $true
        function Test-SetupDomainController { return $script:Dc }
        function Assert-WorkerStateTree { param([string] $Directory, [switch] $ServiceInstalled) if (!$ServiceInstalled) { throw 'service_expected' } }
        $script:Client = 'c' * 64
        function Read-WorkerIdentityState([string] $Directory) {
            return @{ origin = 'https://worker.example.test:8444/'; hostname = 'dc01.example.test'; root = ('d' * 64)
                public_key = ('a' * 64); client = $script:Client; id = 'host_1'; receipt = [Vernimp.Windows.Secret]::None() }
        }
        $script:Case = 0
        function New-Directory {
            $path = Join-Path $TestDrive ('state' + (++$script:Case))
            [void][IO.Directory]::CreateDirectory($path)
            return $path
        }
        function Invoke-WizardUi([string] $Fake, [string] $Exercises) {
            $folder = Join-Path $TestDrive ('ui' + (++$script:Case))
            [void](New-Item -ItemType Directory $folder)
            Copy-Item -LiteralPath "$setup/Wizard.xaml" -Destination $folder
            Copy-Item -LiteralPath "$worker/../../web/brand/icon-192.png" -Destination $folder
            [IO.File]::WriteAllText("$folder/Steps.ps1", $Fake)
            $start = $gui.IndexOf('$ErrorActionPreference')
            $end = $gui.IndexOf('[void]$window.ShowDialog()')
            $helpers = @'
function Invoke-Stage($phase) {
    Start-SetupStep $phase
    if (!$state.Handle.AsyncWaitHandle.WaitOne(120000)) { throw 'runspace timeout' }
    Complete-SetupStep
}
'@
            [IO.File]::WriteAllText("$folder/UI.ps1", '$Program = $null; $SetupFile = $null' + [Environment]::NewLine + $gui.Substring($start, $end - $start) + $helpers + $Exercises)
            $rs = [RunspaceFactory]::CreateRunspace()
            $ps = [PowerShell]::Create()
            try {
                $rs.ApartmentState = 'STA'
                $rs.Open()
                $ps.Runspace = $rs
                [void]$ps.AddCommand("$folder/UI.ps1")
                $out = $ps.Invoke()
                if ($ps.HadErrors) { throw ([string]$ps.Streams.Error[0]) }
                return $out
            } finally { $ps.Dispose(); $rs.Dispose() }
        }
    }
    BeforeEach { $script:Dc = $true; $script:Client = 'c' * 64 }

    Context 'state and changes (Steps.ps1)' {
        It 'applies only to an active agent service on a domain controller' {
            $dir = New-Directory
            $script:Dc = $false
            Get-SetupLdapsConsent $dir | Should -BeNullOrEmpty
            $script:Dc = $true
            $script:Client = ''
            Get-SetupLdapsConsent $dir | Should -BeNullOrEmpty -Because 'a service still waiting for approval cannot use a consent yet'
            $script:Client = 'c' * 64
            $state = Get-SetupLdapsConsent $dir
            $state.Step | Should -BeExactly 'Ldaps'
            $state.Name | Should -BeExactly 'dc01.example.test'
            $state.Warning | Should -BeExactly (Get-WorkerInitializeWarning)
        }

        It 'without local LDAPS delivery offers no consent and shows the exact installer command for that separate consent' {
            $dir = New-Directory
            $state = Get-SetupLdapsConsent $dir
            $state.RoleConsent | Should -BeFalse
            $state.Until | Should -BeExactly ''
            $after = Set-SetupLdapsConsent $dir $true @{ Confirmation = 'INITIALIZE' }
            $after.Message | Should -BeExactly 'Delivery to LDAPS is not allowed on this computer. Nothing was changed.'
            Test-Path -LiteralPath (Join-Path $dir 'initialize-consent.json') | Should -BeFalse
            # The command parses as one call of Install-Worker.ps1 with exactly these parameters and values.
            $parsed = [Management.Automation.Language.Parser]::ParseInput($state.DeliveryCommand, [ref]$tokens, [ref]$errors)
            $errors | Should -BeNullOrEmpty
            $calls = @($parsed.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst]}, $true))
            $calls.Count | Should -Be 1
            $calls[0].GetCommandName() | Should -BeExactly '.\Install-Worker.ps1'
            $names = @($calls[0].CommandElements | Where-Object { $_ -is [Management.Automation.Language.CommandParameterAst] } | ForEach-Object ParameterName)
            ($names -join ',') | Should -BeExactly 'ServerUrl,HostName,RootFile,RootFingerprint,EnableDelivery'
            $values = @($calls[0].CommandElements | Where-Object { $_ -is [Management.Automation.Language.StringConstantExpressionAst] -and $_.StringConstantType -eq 'SingleQuoted' } | ForEach-Object Value)
            ($values -join '|') | Should -BeExactly ('https://worker.example.test:8444/|dc01.example.test|' + (Join-Path $dir 'root.cer') + '|' + ('d' * 64))
            $installer = (Get-Command "$worker/Install-Worker.ps1").Parameters
            foreach ($n in $names) { $installer.ContainsKey($n) | Should -BeTrue }
            (ConvertTo-WorkerOrigin $values[0]).AbsoluteUri | Should -BeExactly $values[0] -Because 'Install-Worker compares the origin of the installed identity'
        }

        It 'allows only after the exact word, for 24 hours, and never extends a consent in force' {
            $dir = New-Directory
            Save-WorkerRoleConsent $dir
            $state = Get-SetupLdapsConsent $dir
            $state.RoleConsent | Should -BeTrue
            $state.Until | Should -BeExactly ''
            foreach ($typed in @('', 'initialize', 'INITIALIZE ', 'ENABLE', $null)) {
                $after = Set-SetupLdapsConsent $dir $true @{ Confirmation = $typed }
                $after.Message | Should -BeExactly 'Type INITIALIZE in capital letters to allow the first LDAPS setup. Nothing was changed.'
                Test-Path -LiteralPath (Join-Path $dir 'initialize-consent.json') | Should -BeFalse
            }
            $after = Set-SetupLdapsConsent $dir $true @{ Confirmation = 'INITIALIZE' }
            $after.Changed | Should -BeExactly 'Allowed'
            $after.Until | Should -BeExactly (ConvertTo-WorkerUtc $script:Now.AddHours(24))
            Test-WorkerInitializeConsent $dir $script:Now | Should -BeTrue
            Test-WorkerInitializeConsent $dir $script:Now.AddHours(24) | Should -BeFalse
            $bytes = [IO.File]::ReadAllBytes((Join-Path $dir 'initialize-consent.json'))
            $script:Now = $script:Now.AddHours(3)
            try {
                $again = Set-SetupLdapsConsent $dir $true @{ Confirmation = 'INITIALIZE' }
                $again.Message | Should -BeExactly 'The first LDAPS setup is already allowed. Nothing was changed.'
                [IO.File]::ReadAllBytes((Join-Path $dir 'initialize-consent.json')) | Should -Be $bytes
            } finally { $script:Now = $script:Now.AddHours(-3) }
            # Delivery consent alone never implies it: revoking removes only this consent.
            $revoked = Set-SetupLdapsConsent $dir $false @{}
            $revoked.Changed | Should -BeExactly 'Revoked'
            $revoked.Until | Should -BeExactly ''
            Test-Path -LiteralPath (Join-Path $dir 'initialize-consent.json') | Should -BeFalse
            Test-Path -LiteralPath (Join-Path $dir 'delivery-consent.json') | Should -BeTrue
        }

        It 'shows an ended consent as not allowed' {
            $dir = New-Directory
            Save-WorkerRoleConsent $dir
            Save-WorkerInitializeConsent $dir $script:Now.AddHours(-25) 24
            (Get-SetupLdapsConsent $dir).Until | Should -BeExactly ''
        }

        It 'changes nothing while the agent holds the operation lock' {
            $dir = New-Directory
            Save-WorkerRoleConsent $dir
            $held = Open-WorkerOperationLock $dir
            try {
                $after = Set-SetupLdapsConsent $dir $true @{ Confirmation = 'INITIALIZE' }
                $after.Message | Should -BeExactly 'The agent is running an operation. Nothing was changed. Try again in a minute.'
                Test-Path -LiteralPath (Join-Path $dir 'initialize-consent.json') | Should -BeFalse
            } finally { $held.Dispose() }
        }

        It 'reaches the consent only from an active service and leaves every other path unchanged' {
            $text = $steps.Extent.Text
            $body = $text.Substring($text.IndexOf("if (`$Phase -eq 'Define') { return }"))
            $body | Should -Match ([regex]::Escape("if ([string]`$_.Exception.Message -cne 'service_identity_active') { throw }"))
            $body | Should -Match ([regex]::Escape("if (`$Phase -cnotin @('Check', 'Enrol', 'Install', 'Return')) { throw 'unexpected_phase' }"))
            $service = $body.Substring(0, $body.IndexOf("throw 'existing_service'"))
            $service | Should -Match "Phase -cin @\('AllowLdaps', 'RevokeLdaps'\)"
            # Unattended setup asks nothing and never touches this consent.
            [IO.File]::ReadAllText("$setup/Unattended.ps1") | Should -Not -MatchExactly 'Ldaps|INITIALIZE|InitializeConsent'
            # Enrolment stays read-only and fresh; no consent switch is forwarded.
            $text | Should -Match '-ReadOnly -FreshInstallOnly'
            $submit = $steps.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Submit-SetupEnrolment'}, $false).Extent.Text
            $submit | Should -Not -MatchExactly 'AllowLdapsInitialization|InitializeConsent'
        }
    }

    Context 'off-screen wizard' {
        It 'asks for the typed word, allows, then offers only revocation, with the outcome in the status line' {
            $fake = @'
param($Phase)
$base = @{ Step = 'Ldaps'; Other = 'ShowAdcs'; Key = ('a' * 64); Name = 'dc01.example.test'; Address = 'https://worker.example.test:8444/'; RoleConsent = $true; Until = ''; Warning = 'WARNING TEXT'; DeliveryCommand = 'unused' }
switch ($Phase) {
    'Check' { return $base }
    'ShowLdaps' { return $base }
    'ShowAdcs' { return @{ Step = 'Adcs'; Other = 'ShowLdaps'; Name = $base.Name; Address = $base.Address; Allowed = $false; LocalFile = $false; Warning = 'ADCS TEXT' } }
    'AllowLdaps' {
        if ($WizardData.Confirmation -cne 'INITIALIZE') { throw 'expected_word' }
        $base.Until = '2026-12-15T09:00:00.0000000Z'; $base.Changed = 'Allowed'; return $base
    }
    'RevokeLdaps' { $base.Changed = 'Revoked'; return $base }
}
'@
            $exercises = @'
try {
    Invoke-Stage 'Check'
    if ($controls.Heading.Text -cne 'First LDAPS setup on this domain controller' -or $controls.Ldaps.Visibility -ne 'Visible') { throw 'ldaps view' }
    if ($controls.Connect.Visibility -ne 'Collapsed' -or $controls.Review.Visibility -ne 'Collapsed') { throw 'other views' }
    if ($controls.State.Text -cne 'Not allowed' -or $controls.StateShape.Tag -cne 'Off' -or $controls.LdapsWhat.Text -cne 'WARNING TEXT') { throw 'state text' }
    if ($controls.LdapsWhen.Text -notmatch 'ready for approval in the VERNIMP console' -or $controls.LdapsWhen.Text -notmatch '24 hours') { throw 'when text' }
    if ($state.Permission -cne 'AllowLdaps' -or $controls.AllowLdaps.Content -cne 'Allow for 24 hours' -or $controls.AllowLdaps.IsEnabled -or $controls.AllowLdaps.IsDefault -or $controls.Reason.Text -cne 'Type INITIALIZE first.') { throw 'allow gate' }
    if ($controls.LdapsConfirm.Visibility -ne 'Visible' -or $controls.LdapsDelivery.Visibility -ne 'Collapsed') { throw 'confirm field' }
    foreach ($typed in @('initialize', 'INITIALIZ', 'INITIALIZE ', 'ENABLE')) {
        $controls.LdapsConfirmation.Text = $typed
        if ($controls.AllowLdaps.IsEnabled) { throw "accepted: $typed" }
    }
    $controls.LdapsConfirmation.Text = 'INITIALIZE'
    if (!$controls.AllowLdaps.IsEnabled -or $controls.Reason.Text) { throw 'exact word refused' }
    if ($state.ExitCode -ne 0 -or $controls.CloseSetup.Content -cne 'Close') { throw 'close' }
    Invoke-Stage 'AllowLdaps'
    if ($controls.LdapsConfirmation.Text -cne '') { throw 'word kept' }
    if ($controls.State.Text -notlike 'Allowed until * (2026-12-15 09:00 UTC)') { throw "allowed state: $($controls.State.Text)" }
    if ($controls.Status.Text -cne 'It still needs its approval in the VERNIMP console.') { throw 'allowed status' }
    if ($state.Permission -cne 'RevokeLdaps' -or $controls.RevokeLdaps.Content -cne 'Revoke consent' -or !$controls.RevokeLdaps.IsEnabled -or $controls.LdapsConfirm.Visibility -ne 'Collapsed') { throw 'revoke offer' }
    # While it is in force the word opens nothing: it is never extended.
    $controls.LdapsConfirmation.Text = 'INITIALIZE'
    if ($controls.AllowLdaps.IsEnabled -or $controls.AllowLdaps.Visibility -ne 'Collapsed') { throw 'extended' }
    Invoke-Stage 'RevokeLdaps'
    if ($controls.State.Text -cne 'Not allowed' -or $controls.Status.Text -cne 'Consent revoked. A first LDAPS setup is refused until you allow it again.') { throw 'revoked' }
    if ($state.Permission -cne 'AllowLdaps' -or $controls.LdapsConfirmation.Text -cne '' -or $controls.AllowLdaps.IsEnabled) { throw 'allow again gate' }
    # A domain controller that is also the CA: each page leads to the other one.
    if ($controls.Other.Visibility -ne 'Visible' -or $controls.Other.Content -cne 'Certificate requests...' -or $state.Other -cne 'ShowAdcs') { throw 'way to requests' }
    Invoke-Stage $state.Other
    if ($controls.Adcs.Visibility -ne 'Visible' -or $controls.Ldaps.Visibility -ne 'Collapsed' -or $controls.AdcsWhat.Text -cne 'ADCS TEXT' -or $controls.AllowAdcs.Visibility -ne 'Visible' -or $controls.AllowLdaps.Visibility -ne 'Collapsed') { throw 'requests page' }
    if ($controls.Other.Content -cne 'First LDAPS setup...' -or $state.Permission -cne 'AllowAdcs' -or !$controls.Other.IsEnabled) { throw 'way back' }
    Invoke-Stage $state.Other
    if ($controls.Ldaps.Visibility -ne 'Visible' -or $controls.Adcs.Visibility -ne 'Collapsed' -or $state.Permission -cne 'AllowLdaps') { throw 'back' }
    Set-SetupResult @{ Step = 'Failure'; Message = 'no' }
    if ($controls.Other.Visibility -ne 'Collapsed' -or $state.Other -or $state.Permission) { throw 'way kept on a failure' }
    'success'
} finally { $window.Close() }
'@
            Invoke-WizardUi $fake $exercises | Should -BeExactly 'success'
        }

        It 'without local LDAPS delivery shows why and the command, and offers no action' {
            $fake = @'
param($Phase)
if ($Phase -ne 'Check') { throw 'unexpected_phase' }
return @{ Step = 'Ldaps'; Key = ('a' * 64); Name = 'dc01.example.test'; Address = 'https://worker.example.test:8444/'; RoleConsent = $false; Until = ''; Warning = 'W'; DeliveryCommand = ".\Install-Worker.ps1 -EnableDelivery" }
'@
            $exercises = @'
try {
    Invoke-Stage 'Check'
    if ($controls.State.Text -cne 'Not available' -or $controls.StateShape.Tag -cne 'Off') { throw 'state' }
    if ($controls.LdapsDelivery.Visibility -ne 'Visible' -or $controls.LdapsDeliveryCommand.Text -cne '.\Install-Worker.ps1 -EnableDelivery' -or !$controls.LdapsDeliveryCommand.IsReadOnly) { throw 'command' }
    $note = [Windows.Documents.TextRange]::new($controls.LdapsDeliveryNote.ContentStart, $controls.LdapsDeliveryNote.ContentEnd).Text
    if ($note -notmatch 'Delivery to LDAPS is not allowed on this computer' -or $note -notmatch 'Windows agent ZIP from Agents' -or $note -notmatch 'type ENABLE') { throw 'note' }
    if ($state.Permission -or $controls.AllowLdaps.Visibility -ne 'Collapsed' -or $controls.RevokeLdaps.Visibility -ne 'Collapsed' -or $controls.LdapsConfirm.Visibility -ne 'Collapsed') { throw 'no action' }
    if ($state.ExitCode -ne 0) { throw 'exit' }
    'success'
} finally { $window.Close() }
'@
            Invoke-WizardUi $fake $exercises | Should -BeExactly 'success'
        }

        It 'keeps a failed change out of the consent view' {
            $fake = @'
param($Phase)
if ($Phase -eq 'Check') { return @{ Step = 'Ldaps'; Key = ('a' * 64); Name = 'dc01.example.test'; Address = 'https://worker.example.test:8444/'; RoleConsent = $true; Until = '2026-12-15T09:00:00.0000000Z'; Warning = 'W'; DeliveryCommand = 'x' } }
return @{ Step = 'Failure'; Message = 'Setup could not change the local consent to the first LDAPS setup.' }
'@
            $exercises = @'
try {
    Invoke-Stage 'Check'
    Invoke-Stage 'RevokeLdaps'
    if ($controls.Heading.Text -cne 'Setup needs attention' -or $controls.Ldaps.Visibility -ne 'Collapsed' -or $controls.Action.Visibility -ne 'Collapsed') { throw 'failure view' }
    if ($state.ExitCode -ne 2) { throw 'exit' }
    'success'
} finally { $window.Close() }
'@
            Invoke-WizardUi $fake $exercises | Should -BeExactly 'success'
        }

        It 'explains on a domain controller''s completion screens why the consent comes later, and only there' {
            $exercises = @'
try {
    Set-SetupResult @{ Step = 'Done'; DomainController = $true }
    if ($controls.DcNote.Visibility -ne 'Visible' -or $controls.DcNoteText.Text -notmatch 'run this setup again as an administrator' -or $controls.DcNoteText.Text -notmatch 'already in use') { throw 'done note' }
    if ($controls.Action.Visibility -ne 'Collapsed') { throw 'no action on done' }
    Set-SetupResult @{ Step = 'Done'; DomainController = $false }
    if ($controls.DcNote.Visibility -ne 'Collapsed') { throw 'note on member server' }
    Set-SetupResult @{ Step = 'Waiting'; Key = ('b' * 64); Name = 'dc01.example.test'; Address = 'https://worker.example.test:8444/'; DomainController = $true }
    if ($controls.DcNote.Visibility -ne 'Visible' -or $controls.Heading.Text -cne 'Confirm this computer in VERNIMP') { throw 'waiting note' }
    Set-SetupResult @{ Step = 'Submitted'; Key = ('e' * 64); Name = 'dc01.example.test'; Address = 'https://worker.example.test:8444/'; Adoption = $true; Sent = $true }
    if ($controls.DcNote.Visibility -ne 'Collapsed') { throw 'note without flag' }
    'success'
} finally { $window.Close() }
'@
            Invoke-WizardUi "param(`$Phase)`nthrow 'not_used'" $exercises | Should -BeExactly 'success'
        }
    }
}
