#Requires -Version 5.1
# The interactive setup's separate local consent to the first LDAPS setup of a domain controller.
# No real enrolment, task, registry, service, network, consent
# outside TestDrive, or visible window. The clock is fixed; the domain-controller check is replaced.
BeforeAll { Set-StrictMode -Version 3 }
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
        # What the page sends: the word, and the agent it shows.
        function New-Fields($Word = '', [string] $Key = ('a' * 64)) { return @{ Confirmation = $Word; Key = $Key } }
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
            Save-WorkerRoleConsent $dir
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

        It 'while delivery is stopped leads to that decision first, and allows no first LDAPS setup' {
            $dir = New-Directory
            Write-WorkerText (Join-Path $dir 'roles-disabled') 'disabled'
            foreach ($page in @((Get-SetupLdapsConsent $dir), (Get-SetupDeliveryConsent $dir))) {
                $page.Step | Should -BeExactly 'Delivery'
                "$($page.Stopped) $($page.Allowed)" | Should -BeExactly 'True False'
                $page.Other | Should -BeExactly 'ShowAdcs' -Because 'there is no first LDAPS setup to show yet'
            }
            $after = Set-SetupLdapsConsent $dir $true (New-Fields 'INITIALIZE')
            $after.Step | Should -BeExactly 'Delivery'
            $after.Message | Should -BeExactly 'Delivery is stopped on this computer. Nothing was changed.'
            Test-Path -LiteralPath (Join-Path $dir 'initialize-consent.json') | Should -BeFalse
            # Withdrawing works all the same, and says nothing about a permission that this page is not about.
            (Set-SetupLdapsConsent $dir $false (New-Fields)).Contains('Changed') | Should -BeFalse
            # Nothing set on this computer: VERNIMP can have selected LDAPS. Setup can't see that, so it is no obstacle and is not called allowed.
            [IO.File]::Delete((Join-Path $dir 'roles-disabled'))
            $page = Get-SetupDeliveryConsent $dir
            "$($page.Step) $($page.Stopped) $($page.Allowed) $($page.Other)" | Should -BeExactly 'Delivery False False ShowLdaps'
            (Get-SetupLdapsConsent $dir).Step | Should -BeExactly 'Ldaps'
            (Set-SetupLdapsConsent $dir $true (New-Fields 'INITIALIZE')).Changed | Should -BeExactly 'Allowed'
            Save-WorkerRoleConsent $dir
            $page = Get-SetupDeliveryConsent $dir
            "$($page.Step) $($page.Stopped) $($page.Allowed) $($page.Other)" | Should -BeExactly 'Delivery False True ShowLdaps'
            # The same refusals hold for both pages.
            $script:Client = ''
            Get-SetupDeliveryConsent $dir | Should -BeNullOrEmpty
        }

        It 'lifts a stop on every computer, and offers the first LDAPS setup only on a domain controller' {
            $dir = New-Directory
            $script:Dc = $false
            function Get-WorkerInstallerLoggingPolicy { return @{} }
            function Get-WorkerLoggingRefusal { return '' }
            function Get-OwnedWorkerTask { return $null }
            $say = { param($page) "$($page.Step) $($page.Stopped) $($page.Allowed) $($page.Other) $($page['Changed'])" }
            # Nothing set here: no obstacle, so setup opens with the page for certificate requests. Delivery is one button away.
            Get-SetupLdapsConsent $dir | Should -BeNullOrEmpty
            (Get-SetupAdcsConsent $dir).Other | Should -BeExactly 'ShowDelivery'
            & $say (Get-SetupDeliveryConsent $dir) | Should -BeExactly 'Delivery False False ShowAdcs '
            & $say (Set-SetupDeliveryConsent $dir $false (New-Fields)) | Should -BeExactly 'Delivery True False ShowAdcs Revoked'
            # Setup now opens with this page, and there is no first LDAPS setup to allow.
            & $say (Get-SetupLdapsConsent $dir) | Should -BeExactly 'Delivery True False ShowAdcs '
            & $say (Set-SetupLdapsConsent $dir $true (New-Fields 'INITIALIZE')) | Should -BeExactly 'Delivery True False ShowAdcs '
            & $say (Set-SetupDeliveryConsent $dir $true (New-Fields 'ENABLE')) | Should -BeExactly 'Delivery False True ShowAdcs Allowed'
            Test-WorkerRoleBlock $dir | Should -BeFalse
            Set-SetupLdapsConsent $dir $true (New-Fields 'INITIALIZE') | Should -BeNullOrEmpty
            Test-Path -LiteralPath (Join-Path $dir 'initialize-consent.json') | Should -BeFalse
            (Set-SetupUnfinished ($page = @{ DomainController = $false })); $page.Message | Should -Not -Match 'LDAPS'
        }

        It 'ends with what is known: the server only by its own word, and what this computer says about delivery' {
            $script:Answer = 'Known'
            function Get-SetupKeyAnswer { return $script:Answer }
            $dir = New-Directory
            $done = { $page = Get-SetupDone $dir; "$($page.Step) $($page.Known) $($page.Delivery)" }
            & $done | Should -BeExactly 'Done True Console'
            foreach ($script:Answer in 'Refused', '') { & $done | Should -BeExactly 'Done False Console' }
            Write-WorkerText (Join-Path $dir 'roles-disabled') 'disabled'
            & $done | Should -BeExactly 'Done False Stopped'
            [IO.File]::Delete((Join-Path $dir 'roles-disabled'))
            $script:Dc = $false
            & $done | Should -BeExactly 'Done False '
            $script:Dc = $true
            Save-WorkerRoleConsent $dir
            & $done | Should -BeExactly 'Done False '
            # What can't be read does not take back that the agent is installed.
            function Read-WorkerIdentityState { throw 'state_acl' }
            & $done | Should -BeExactly 'Done False '
        }

        It 'allows only after the exact word, for 24 hours, and never extends a consent in force' {
            $dir = New-Directory
            Save-WorkerRoleConsent $dir
            $state = Get-SetupLdapsConsent $dir
            $state.Step | Should -BeExactly 'Ldaps'
            $state.Until | Should -BeExactly ''
            foreach ($typed in @('', 'initialize', 'INITIALIZE ', 'ENABLE', $null)) {
                $after = Set-SetupLdapsConsent $dir $true (New-Fields $typed)
                $after.Message | Should -BeExactly 'Type INITIALIZE in capital letters to allow the first LDAPS setup. Nothing was changed.'
                Test-Path -LiteralPath (Join-Path $dir 'initialize-consent.json') | Should -BeFalse
            }
            $after = Set-SetupLdapsConsent $dir $true (New-Fields 'INITIALIZE')
            $after.Changed | Should -BeExactly 'Allowed'
            $after.Until | Should -BeExactly (ConvertTo-WorkerUtc $script:Now.AddHours(24))
            Test-WorkerInitializeConsent $dir $script:Now | Should -BeTrue
            Test-WorkerInitializeConsent $dir $script:Now.AddHours(24) | Should -BeFalse
            $bytes = [IO.File]::ReadAllBytes((Join-Path $dir 'initialize-consent.json'))
            $script:Now = $script:Now.AddHours(3)
            try {
                $again = Set-SetupLdapsConsent $dir $true (New-Fields 'INITIALIZE')
                $again.Message | Should -BeExactly 'The first LDAPS setup is already allowed. Nothing was changed.'
                [IO.File]::ReadAllBytes((Join-Path $dir 'initialize-consent.json')) | Should -Be $bytes
            } finally { $script:Now = $script:Now.AddHours(-3) }
            # Delivery consent alone never implies it: revoking removes only this consent.
            $revoked = Set-SetupLdapsConsent $dir $false (New-Fields)
            $revoked.Changed | Should -BeExactly 'Revoked'
            $revoked.Until | Should -BeExactly ''
            Test-Path -LiteralPath (Join-Path $dir 'initialize-consent.json') | Should -BeFalse
            Test-Path -LiteralPath (Join-Path $dir 'delivery-consent.json') | Should -BeTrue
        }

        It 'decides only about the agent that the page showed' {
            $dir = New-Directory
            foreach ($change in @({ Set-SetupLdapsConsent $dir $true $fields }, { Set-SetupLdapsConsent $dir $false $fields }, { Set-SetupAdcsConsent $dir $true $fields }, { Set-SetupAdcsConsent $dir $false $fields })) {
                Save-WorkerInitializeConsent $dir $script:Now 24; Save-WorkerEnrollmentConsent $dir
                foreach ($fields in (New-Fields 'INITIALIZE' ('b' * 64)), @{ Confirmation = 'INITIALIZE' }) {
                    $page = & $change
                    $page.Message | Should -BeLike 'The agent of this computer is no longer the one that this page showed.*Nothing was changed.'
                    $page.Key | Should -BeExactly ('a' * 64) -Because 'the page then shows the agent of now'
                    "$(Test-WorkerInitializeConsent $dir $script:Now) $(Test-WorkerEnrollmentConsent $dir)" | Should -BeExactly 'True True'
                }
            }
        }

        It 'calls a permission withdrawn only when it is gone, and never not allowed while nobody can read it' {
            $dir = New-Directory
            Save-WorkerRoleConsent $dir
            $cases = @(
                @{ File = 'initialize-consent.json'; Get = { Get-SetupLdapsConsent $dir }; Revoke = { Set-SetupLdapsConsent $dir $false (New-Fields) }; Save = { Save-WorkerInitializeConsent $dir $script:Now 24 }; Is = { param($p) $p.Until -cne '' } }
                @{ File = 'enrollment-consent.json'; Get = { Get-SetupAdcsConsent $dir }; Revoke = { Set-SetupAdcsConsent $dir $false (New-Fields) }; Save = { Save-WorkerEnrollmentConsent $dir }; Is = { param($p) $p.Allowed } }
            )
            foreach ($case in $cases) {
                & $case.Save
                $path = Join-Path $dir $case.File
                # One program only reads along, the other keeps everybody out.
                foreach ($share in 'Read', 'None') {
                    $reader = [IO.File]::Open($path, 'Open', 'Read', $share)
                    try {
                        $page = & $case.Revoke
                        "$($page['Changed']) $(& $case.Is $page) $($page.Unread)" | Should -BeExactly " $($share -ceq 'Read') $($share -ceq 'None')" -Because "$($case.File) $share"
                        $page.Message | Should -BeLike '*could not be * because another program uses its file. It may still count. Try again in a minute.'
                        # The same after another page or a new start of setup.
                        $page = & $case.Get
                        "$(& $case.Is $page) $($page.Unread)" | Should -BeExactly "$($share -ceq 'Read') $($share -ceq 'None')"
                    } finally { $reader.Dispose() }
                }
                $page = & $case.Revoke
                "$($page.Changed) $(& $case.Is $page) $($page.Unread)$($page['Message'])" | Should -BeExactly 'Revoked False False'
                Test-Path -LiteralPath $path | Should -BeFalse
            }
        }

        It 'shows a stop that did not finish on every later start as well' {
            foreach ($file in 'initialize-consent.json', 'delivery-consent.json') {
                $dir = New-Directory
                Write-WorkerText (Join-Path $dir 'roles-disabled') 'disabled'
                Write-WorkerText (Join-Path $dir $file) '{}'
                $page = Get-SetupLdapsConsent $dir
                "$($page.Step) $($page.Stopped) $($page.Unfinished)" | Should -BeExactly 'Delivery True True'
                $page.Message | Should -BeLike 'Delivery is stopped, but a permission of this computer could not be withdrawn yet*'
            }
            # Certificate requests can be allowed again beside a stop. That is no unfinished one.
            $dir = New-Directory
            Write-WorkerText (Join-Path $dir 'roles-disabled') 'disabled'
            Save-WorkerEnrollmentConsent $dir
            (Get-SetupDeliveryConsent $dir).Contains('Unfinished') | Should -BeFalse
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
                $after = Set-SetupLdapsConsent $dir $true (New-Fields 'INITIALIZE')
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
            $service | Should -Match "Phase -cin @\('AllowDelivery', 'RevokeDelivery'\)"
            # Unattended setup asks nothing and never touches this consent.
            [IO.File]::ReadAllText("$setup/Unattended.ps1") | Should -Not -MatchExactly 'Ldaps|INITIALIZE|InitializeConsent|EnableDelivery|SetupDelivery'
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
$base = @{ Step = 'Ldaps'; Other = 'ShowAdcs'; Key = ('a' * 64); Name = 'dc01.example.test'; Address = 'https://worker.example.test:8444/'; Until = ''; Warning = 'WARNING TEXT' }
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
    if ($controls.LdapsConfirm.Visibility -ne 'Visible' -or $controls.Delivery.Visibility -ne 'Collapsed') { throw 'confirm field' }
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

        It 'allows delivery on its own page after the typed word, goes on to the first LDAPS setup, and has the way back to stop it' {
            $fake = @'
param($Phase)
$who = @{ Name = 'dc01.example.test'; Address = 'https://worker.example.test:8444/'; Key = ('a' * 64); DomainController = $true }
$no = @{ Step = 'Delivery'; Other = 'ShowAdcs'; Allowed = $false; Stopped = $true } + $who
switch ($Phase) {
    'Check' { return $no }
    'AllowDelivery' {
        if (@($WizardData.Keys | Where-Object { $_ -cnotin 'Server', 'Confirmation', 'Key' }).Count) { throw 'too much sent' }
        if ($WizardData.Key -cne $who.Key) { throw 'agent of the page' }
        if ($WizardData.Confirmation -cne 'ENABLE') { throw 'expected_word' }
        return @{ Step = 'Ldaps'; Other = 'ShowAdcs'; Until = ''; Warning = 'WARNING TEXT'; Changed = 'Delivery' } + $who
    }
    'ShowDelivery' { return @{ Step = 'Delivery'; Other = 'ShowLdaps'; Allowed = $true } + $who }
    'RevokeDelivery' { if ($WizardData.Key -cne $who.Key) { throw 'agent of the page' }; $no.Changed = 'Revoked'; return $no }
}
'@
            $exercises = @'
function Read-Text($Block) { return [Windows.Documents.TextRange]::new($Block.ContentStart, $Block.ContentEnd).Text }
function Read-Box($Panel) { return (@($Panel.Children | ForEach-Object { [Windows.Documents.TextRange]::new($_.ContentStart, $_.ContentEnd).Text }) -join "`n") }
try {
    Invoke-Stage 'Check'
    if ($controls.Heading.Text -cne 'Delivery to services on this computer' -or $controls.State.Text -cne 'Stopped' -or $controls.StateShape.Tag -cne 'Off' -or $state.ExitCode -ne 0) { throw 'page' }
    # One permission on the page, and nothing of another one.
    foreach ($name in 'Ldaps', 'Adcs', 'DeliveryRow', 'DeliveryStop', 'Action', 'AllowLdaps', 'RevokeLdaps', 'AllowAdcs', 'RevokeAdcs', 'RevokeDelivery') { if ($controls[$name].Visibility -ne 'Collapsed') { throw "also shows $name" } }
    if ($controls.DeliveryConfirm.Visibility -ne 'Visible' -or $controls.AllowDelivery.IsDefault -or $controls.AllowDelivery.IsEnabled -or $controls.Reason.Text -cne 'Type ENABLE first.') { throw 'gate' }
    foreach ($typed in 'enable', 'ENABL', 'ENABLE ', 'INITIALIZE') { $controls.DeliveryConfirmation.Text = $typed; if ($controls.AllowDelivery.IsEnabled) { throw "accepted: $typed" } }
    # What the agent may do afterwards, before the word is asked for: every service that this allows, and each that it doesn't.
    $said = Read-Box $controls.DeliveryWhat
    foreach ($words in '^Allowing it here allows more than LDAPS\.', 'approved in VERNIMP', 'delivery mode', 'may restart', 'private keys', 'NETWORK SERVICE', 'NTDS store') { if ($said -cnotmatch $words) { throw "not said: $words" } }
    $lists = $said -split "`n"
    $included = $lists[1]; $excluded = @($lists | Where-Object { $_ -cmatch 'are not included' })[0]
    $names = @{ http_sys_app = 'HTTP\.sys'; iis = 'IIS'; ldaps = 'LDAPS'; rdgw = 'Remote Desktop Gateway'; rdp_listener = 'Remote Desktop listener'; rds_role = 'Remote Desktop deployment'; sstp = 'SSTP'; winrm_https = 'WinRM over HTTPS' }
    foreach ($kind in $given) { if (!$names[$kind] -or $included -cnotmatch $names[$kind]) { throw "allowed, but not said: $kind" } }
    foreach ($service in 'SQL Server', 'report servers', 'IIS Management Service', 'AD FS', 'Web Application Proxy') { if (!$excluded.Contains($service)) { throw "not said as excluded: $service" } }
    if ((Read-Text $controls.DeliveryNarrow) -notmatch 'counts again as soon as you allow delivery.*restart SQL Server') { throw 'an earlier selection' }
    $controls.DeliveryConfirmation.Text = 'ENABLE'
    if (!$controls.AllowDelivery.IsEnabled -or $controls.Reason.Text) { throw 'exact word refused' }
    Invoke-Stage $state.Permission
    if ($controls.DeliveryConfirmation.Text -cne '') { throw 'word kept' }
    if ($controls.Heading.Text -cne 'First LDAPS setup on this domain controller' -or $controls.Status.Text -notlike 'Delivery is now allowed on this computer.*' -or $controls.StatusShape.Tag -cne 'Ok') { throw 'next page' }
    if ($state.Permission -cne 'AllowLdaps' -or $controls.State.Text -cne 'Not allowed' -or $controls.AllowLdaps.IsEnabled -or $controls.Delivery.Visibility -ne 'Collapsed') { throw 'one permission gave another' }
    # The way to withdraw is one button away.
    if (!$controls.DeliveryRow.IsEnabled -or $controls.DeliveryRow.Visibility -ne 'Visible' -or $state.Delivery -cne 'ShowDelivery' -or $controls.DeliveryRule.Text -cne 'Set in VERNIMP') { throw 'way back' }
    Invoke-Stage $state.Delivery
    if ($controls.State.Text -cne 'Allowed on this computer' -or $controls.DeliveryStop.Visibility -ne 'Visible' -or $controls.DeliveryConfirm.Visibility -ne 'Collapsed' -or $controls.DeliveryRow.Visibility -ne 'Collapsed') { throw 'allowed page' }
    if ($state.Permission -cne 'RevokeDelivery' -or $controls.RevokeDelivery.Content -cne 'Stop delivery' -or !$controls.RevokeDelivery.IsEnabled -or $controls.AllowDelivery.Visibility -ne 'Collapsed' -or $controls.Other.Content -cne 'First LDAPS setup...') { throw 'stop' }
    $stop = Read-Text $controls.DeliveryStop
    if ($stop -notmatch 'also withdraws the permissions for the first LDAPS setup and for certificate requests' -or $stop -notmatch 'Inspect only' -or $stop -match 'adcs-operations') { throw 'not said what stopping ends' }
    Invoke-Stage $state.Permission
    if ($controls.State.Text -cne 'Stopped' -or $controls.Status.Text -notlike 'Delivery stopped.*certificate requests are no longer allowed*' -or $state.Permission -cne 'AllowDelivery' -or $controls.AllowDelivery.IsEnabled) { throw 'stopped' }
    # Nothing set on this computer: the selection in VERNIMP counts. Stopping needs no permission first, and no word.
    $page = @{ Step = 'Delivery'; Key = ('a' * 64); Name = 'a'; Address = 'b'; Allowed = $false; Stopped = $false; Other = 'ShowLdaps'; DomainController = $true }
    Set-SetupResult $page
    if ($controls.State.Text -cne 'Set in VERNIMP' -or $controls.StateShape.Tag -cne 'Off' -or (Read-Text $controls.Intro) -notmatch 'the selection in VERNIMP counts') { throw 'console rule' }
    if ((Read-Text $controls.DeliveryNarrow) -notmatch "To renew only LDAPS, don't allow it here.*Edit service roles") { throw 'the narrow way' }
    if ($controls.RevokeDelivery.Visibility -ne 'Visible' -or !$controls.RevokeDelivery.IsEnabled -or $controls.AllowDelivery.Visibility -ne 'Visible' -or $controls.AllowDelivery.IsEnabled -or $controls.DeliveryStop.Visibility -ne 'Visible') { throw 'both ways' }
    if ($controls.Other.Content -cne 'First LDAPS setup...') { throw 'way on' }
    $controls.DeliveryConfirmation.Text = 'ENABLE'
    if (!$controls.AllowDelivery.IsEnabled) { throw 'allow beside stop' }
    # What a stop does not end is said before and after it.
    $page.LocalFile = $true
    Set-SetupResult $page
    if ((Read-Text $controls.DeliveryStop) -notmatch 'adcs-operations\.json on this computer stay allowed') { throw 'file before' }
    $page.Stopped = $true; $page.Changed = 'Revoked'
    Set-SetupResult $page
    if ($controls.Status.Text -notmatch 'adcs-operations\.json on this computer stay allowed' -or $controls.Status.Text -match 'certificate requests are no longer' -or $state.Stop -or $controls.RevokeDelivery.Visibility -ne 'Collapsed') { throw 'file after' }
    # A permission that can't be read is neither absent nor allowed. It can be ended, not given.
    Set-SetupResult @{ Step = 'Delivery'; Key = ('a' * 64); Name = 'a'; Address = 'b'; Allowed = $false; Stopped = $false; Held = $true; Other = 'ShowLdaps'; DomainController = $true }
    if ($controls.State.Text -cne "Can't be read" -or $controls.StateShape.Tag -cne 'Wait' -or $controls.Status.Text -notmatch 'may still count' -or (Read-Text $controls.Intro) -match 'Nothing is set here') { throw 'held' }
    if ($state.Permission -cne 'RevokeDelivery' -or $state.Stop -or !$controls.RevokeDelivery.IsEnabled -or $controls.AllowDelivery.Visibility -ne 'Collapsed' -or $controls.DeliveryConfirm.Visibility -ne 'Collapsed') { throw 'held: buttons' }
    Set-SetupResult @{ Step = 'Ldaps'; Key = ('a' * 64); Name = 'a'; Address = 'b'; Until = ''; Warning = 'W'; Other = 'ShowAdcs'; Allowed = $false; Held = $true }
    if ($controls.DeliveryRule.Text -cne "Can't be read") { throw 'held: row' }
    # A computer that is no domain controller: the same decision, without a word about a first LDAPS setup.
    foreach ($file in $false, $true) { foreach ($case in @(@{ Stopped = $false }, @{ Stopped = $true; Changed = 'Revoked' }, @{ Stopped = $false; Allowed = $true; Changed = 'Allowed' })) {
        $page = @{ Step = 'Delivery'; Key = ('a' * 64); Name = 'a'; Address = 'b'; Allowed = $false; Other = 'ShowAdcs'; DomainController = $false; LocalFile = $file }
        foreach ($key in $case.Keys) { $page[$key] = $case[$key] }
        Set-SetupResult $page
        $text = (Read-Text $controls.Intro) + (Read-Text $controls.DeliveryNarrow) + (Read-Text $controls.DeliveryStop) + $controls.DeliveryWider.Text + $controls.Status.Text
        if ($text -match 'LDAPS') { throw "speaks of LDAPS: $text" }
        if ($controls.Other.Content -cne 'Certificate requests...' -or $controls.DeliveryWider.Text -cne 'Allowing it here allows all of this.') { throw 'member server' }
        if ($page['Changed'] -and $controls.StatusShape.Tag -cne 'Ok') { throw 'member server: not confirmed' }
        if (($controls.Status.Text -match 'Certificate requests are no longer allowed') -ne ($page.Stopped -and !$file)) { throw 'member server: requests' }
    } }
    # A stop that left something is finished by stopping again. Nothing is to be allowed for that.
    Set-SetupResult @{ Step = 'Delivery'; Key = ('a' * 64); Name = 'a'; Address = 'b'; Allowed = $false; Stopped = $true; Unfinished = $true; Other = 'ShowAdcs'; Message = 'Not all.' }
    if ($state.Permission -cne 'RevokeDelivery' -or !$controls.RevokeDelivery.IsEnabled -or $controls.AllowDelivery.Visibility -ne 'Collapsed' -or $controls.DeliveryConfirm.Visibility -ne 'Collapsed' -or $controls.Status.Text -cne 'Not all.') { throw 'unfinished' }
    Set-SetupResult @{ Step = 'Delivery'; Name = 'a'; Address = 'b'; Allowed = $false; Stopped = $true; Other = 'ShowAdcs'; Message = 'Not changed.' }
    if ($controls.Status.Text -cne 'Not changed.' -or $controls.StatusShape.Tag -cne 'Error') { throw 'refused' }
    Set-SetupResult @{ Step = 'Failure'; Message = 'no' }
    if ($controls.Delivery.Visibility -ne 'Collapsed' -or $state.Permission -or $state.Delivery -or $controls.AllowDelivery.IsEnabled) { throw 'kept on a failure' }
    'success'
} finally { $window.Close() }
'@
            # The names of the services come from what the installer really writes.
            $dir = New-Directory
            Save-WorkerRoleConsent $dir
            $kinds = @((ConvertFrom-Json ([IO.File]::ReadAllText((Join-Path $dir 'delivery-consent.json')))).kinds)
            $kinds.Count | Should -Be 8
            Invoke-WizardUi $fake ("`$given = @('" + ($kinds -join "','") + "')`n" + $exercises) | Should -BeExactly 'success'
        }

        It 'keeps a failed change out of the consent view' {
            $fake = @'
param($Phase)
if ($Phase -eq 'Check') { return @{ Step = 'Ldaps'; Key = ('a' * 64); Name = 'dc01.example.test'; Address = 'https://worker.example.test:8444/'; Until = '2026-12-15T09:00:00.0000000Z'; Warning = 'W' } }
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

        It 'says on the last page that the agent is installed, and what is left only on a domain controller without delivery' {
            $exercises = @'
function Read-Block($Block) { return [Windows.Documents.TextRange]::new($Block.ContentStart, $Block.ContentEnd).Text }
try {
    foreach ($known in $true, $false) { foreach ($rule in 'Stopped', 'Console', '') {
        $where = "known $known, delivery $rule"; $left = $rule -cne ''
        Set-SetupResult @{ Step = 'Done'; Known = $known; Delivery = $rule; DomainController = $true }
        if ($controls.Heading.Text -cne 'The agent is installed' -or $controls.StateShape.Tag -cne 'Ok' -or $state.ExitCode -ne 0) { throw "heading: $where" }
        # Only what was found out: the answer of the server does not say that the agent can work.
        if ($controls.State.Text -cne 'Installed' -or ((Read-Block $controls.Intro) -match 'server answered and knows this computer') -ne $known -or ((Read-Block $controls.Intro) -match 'could not confirm the connection') -eq $known) { throw "state: $where" }
        if (($controls.DcNote.Visibility -eq 'Visible') -ne $left -or ($controls.Other.Visibility -eq 'Visible') -ne $left -or ($state.Other -ceq 'ShowDelivery') -ne $left) { throw "what is left: $where" }
        if ($left -and ((Read-Block $controls.DcNoteText) -notmatch 'choose Delivery\.\.\.' -or $controls.Other.Content -cne 'Delivery...')) { throw "how: $where" }
        if ($left -and ((Read-Block $controls.DcNoteText) -match 'is stopped') -ne ($rule -ceq 'Stopped')) { throw "said: $where" }
        if ($controls.Action.Visibility -ne 'Collapsed' -or $state.Permission -or $state.Next -or !$controls.CloseSetup.IsDefault) { throw "actions: $where" }
    } }
    # Before the confirmation nothing can be allowed yet.
    foreach ($step in 'Waiting', 'Submitted') { foreach ($dc in $true, $false) {
        Set-SetupResult @{ Step = $step; Key = ('b' * 64); Name = 'dc01.example.test'; Address = 'https://worker.example.test:8444/'; Adoption = $true; Sent = $true; DomainController = $dc }
        $other = if ($step -ceq 'Waiting') { 'ShowRelease' } else { '' }
        if (($controls.DcNote.Visibility -eq 'Visible') -ne $dc -or $controls.Heading.Text -cne 'Confirm this computer in VERNIMP' -or $state.Other -cne $other -or $state.Permission -or $state.Stop -or $controls.CloseSetup.IsDefault) { throw "$step $dc" }
        if ($dc -and (Read-Block $controls.DcNoteText) -notmatch 'run this setup again as an administrator once the computer is confirmed') { throw "$step text" }
    } }
    'success'
} finally { $window.Close() }
'@
            Invoke-WizardUi "param(`$Phase)`nthrow 'not_used'" $exercises | Should -BeExactly 'success'
        }
    }

    # The real steps, the real files of the setting and the real installer to compare with, in the folder layout of the setup
    # program. Only what belongs to this computer is replaced: its folder, administrator, service, identity and PowerShell policy.
    Context 'delivery, as the installer allows and stops it' {
        BeforeAll {
            $package = Join-Path $TestDrive 'package'
            [void](New-Item -ItemType Directory $package)
            Copy-Item -Path "$worker/*.ps1" -Destination $package
            Copy-Item -LiteralPath "$setup/Steps.ps1" -Destination $package
            [IO.File]::WriteAllText("$package/Bootstrap-Worker.ps1", 'exit 0')
            [IO.File]::AppendAllText("$package/State.ps1", [Environment]::NewLine + @'
function Get-WorkerDirectory { return (Join-Path $PSScriptRoot 'state') }
function Assert-WorkerAdmin {}
function Assert-WorkerRuntime {}
function Assert-WorkerInstallationPolicy {}
function Assert-WorkerStateTree { param([string] $Directory, [switch] $ServiceInstalled) if (!$ServiceInstalled) { throw 'service_expected' } }
function Get-WorkerLocalService { return @{} }
function Get-OwnedWorkerTask { if ([IO.File]::Exists((Join-Path $PSScriptRoot 'foreign'))) { throw 'worker_task_not_owned' }; if ([IO.File]::Exists((Join-Path $PSScriptRoot 'task'))) { return @{} } }
function Get-WorkerRootFingerprints($Identity) { return @($Identity.root) }
function Read-WorkerRoot([string] $File, [string] $Fingerprint) { if ($File -cne (Join-Path $PSScriptRoot 'state\root.cer') -or $Fingerprint -cne ('d' * 64)) { throw 'root' }; return [IO.MemoryStream]::new() }
function New-WorkerContext($Directory, $Origin, $Root, $Clock) { return @{ Clock = $Clock } }
function Read-WorkerIdentityState([string] $Directory) {
    return @{ origin = 'https://worker.example.test:8444/'; hostname = 'dc01.example.test'; root = ('d' * 64); public_key = ('a' * 64); client = ('c' * 64); id = 'host_1'; receipt = [Vernimp.Windows.Secret]::None() }
}
function Get-WorkerInstallerLoggingPolicy {
    $on = [IO.File]::Exists((Join-Path $PSScriptRoot 'logging'))
    $policy = @{ ModuleLogging = $on; ScriptBlockLogging = $false; Transcription = $false; Hives = @{ ModuleLogging = @(); ScriptBlockLogging = @(); Transcription = @() } }
    return $policy + @{ Desktop = $policy; Core = $null }
}
# What Windows says when NSIS has started the setup, and at a console.
function Test-WorkerInputRedirected { return ![IO.File]::Exists((Join-Path $PSScriptRoot 'console')) }
if ([IO.File]::Exists((Join-Path $PSScriptRoot 'broken'))) { function Save-WorkerRoleConsent { throw 'disk_full' } }
'@)
            $statedir = Join-Path $package 'state'
            function Set-Case([string[]] $Files) {
                if ([IO.Directory]::Exists($statedir)) { [IO.Directory]::Delete($statedir, $true) }
                [void][IO.Directory]::CreateDirectory($statedir)
                foreach ($flag in 'logging', 'broken', 'task', 'foreign', 'console') { [IO.File]::Delete((Join-Path $package $flag)) }
                [IO.File]::WriteAllText((Join-Path $statedir 'identity.json'), 'the identity')
                foreach ($file in $Files) { [IO.File]::WriteAllText($(if ($file -cin 'logging', 'broken', 'task', 'foreign', 'console') { Join-Path $package $file } else { Join-Path $statedir $file }), 'x') }
            }
            # What is in the folder of the agent, with the identity as it was.
            function Get-Files { return (@(Get-ChildItem -LiteralPath $statedir -File | Where-Object { $_.Name -cne 'operation.lock' } | ForEach-Object Name | Sort-Object) -join ' ') }
            function Invoke-Delivery([bool] $Allow, $Word, [switch] $Busy, [string] $Key = ('a' * 64), [string] $Hold = '') {
                & {
                    param($Allow, $Word, $Busy, $Key, $Hold)
                    . "$package/Steps.ps1" -Phase Define
                    function Test-SetupDomainController { return $true }
                    Initialize-WorkerTls
                    $lock = if ($Busy) { Open-WorkerOperationLock $statedir }
                    # Another program reads this file, and it can't be deleted meanwhile.
                    $reader = if ($Hold) { [IO.File]::Open((Join-Path $statedir $Hold), 'Open', 'Read', 'Read') }
                    try { $page = Set-SetupDeliveryConsent $statedir $Allow @{ Confirmation = $Word; Key = $Key } } finally { foreach ($open in $lock, $reader) { if ($open) { $open.Dispose() } } }
                    return $page
                } $Allow $Word $Busy $Key $Hold
            }
            # The same change by an administrator at a console.
            function Invoke-Installer([hashtable] $Change) {
                & {
                    param($Change)
                    function Read-Host([string] $Prompt) { return 'ENABLE' }
                    & "$package/Install-Worker.ps1" -ServerUrl 'https://worker.example.test:8444/' -HostName 'dc01.example.test' -RootFile (Join-Path $statedir 'root.cer') -RootFingerprint ('d' * 64) @Change *>&1 | Out-String
                } $Change
            }
            function Get-Contents { return (@(Get-ChildItem -LiteralPath $statedir -File | Where-Object { $_.Name -cne 'operation.lock' } | Sort-Object Name | ForEach-Object { $_.Name + '=' + [IO.File]::ReadAllText($_.FullName) }) -join "`n") }
        }

        It 'allows exactly the services of the installer, lifts a local stop, and keeps everything else' {
            foreach ($before in @(@(), @('roles-disabled'))) {
                Set-Case $before
                $page = Invoke-Delivery $true 'ENABLE'
                "$($page.Step) $($page.Changed) $($page.Until)$($page['Message'])" | Should -BeExactly 'Ldaps Delivery '
                Get-Files | Should -BeExactly 'delivery-consent.json identity.json'
                [IO.File]::ReadAllText((Join-Path $statedir 'identity.json')) | Should -BeExactly 'the identity'
                (@((ConvertFrom-Json ([IO.File]::ReadAllText((Join-Path $statedir 'delivery-consent.json')))).kinds) -join ' ') | Should -BeExactly 'http_sys_app iis ldaps rdgw rdp_listener rds_role sstp winrm_https'
            }
        }

        It 'leaves the same files as the installer at a console' {
            foreach ($case in @(
                @{ Before = @('roles-disabled', 'console'); Allow = $true; Switch = @{ EnableDelivery = $true } },
                @{ Before = @('delivery-consent.json', 'initialize-consent.json', 'enrollment-consent.json', 'task', 'console'); Allow = $false; Switch = @{ ReadOnly = $true } })) {
                Set-Case $case.Before
                $before = Get-Contents
                $null = Invoke-Installer $case.Switch
                $installer = Get-Contents
                $installer | Should -Not -BeExactly $before -Because 'the installer has to have run'
                Set-Case $case.Before
                [void](Invoke-Delivery $case.Allow 'ENABLE')
                Get-Contents | Should -BeExactly $installer
            }
            $installer | Should -Match 'mode\.json=\{"read_only":true\}' -Because 'a leftover task stops writing as well'
        }

        It 'stops delivery, and with it the two other permissions of this computer' {
            Set-Case @('initialize-consent.json', 'enrollment-consent.json')
            Save-WorkerRoleConsent $statedir
            $page = Invoke-Delivery $false ''
            "$($page.Step) $($page.Changed) $($page.Allowed) $($page.Other)$($page['Message'])" | Should -BeExactly 'Delivery Revoked False ShowAdcs'
            Get-Files | Should -BeExactly 'identity.json roles-disabled'
            [IO.File]::ReadAllText((Join-Path $statedir 'identity.json')) | Should -BeExactly 'the identity'
        }

        It 'changes nothing without the exact word, while the agent works, while PowerShell records, or when writing fails' {
            $tryAgain = 'Setup could not finish the change. This page shows what is allowed now. Try again.'
            foreach ($word in '', 'enable', 'ENABLE ', 'INITIALIZE', $null) {
                Set-Case @('roles-disabled')
                (Invoke-Delivery $true $word).Message | Should -BeExactly 'Type ENABLE in capital letters to allow delivery. Nothing was changed.'
                Get-Files | Should -BeExactly 'identity.json roles-disabled'
            }
            foreach ($allow in $true, $false) {
                Set-Case @('roles-disabled')
                (Invoke-Delivery $allow 'ENABLE' -Busy).Message | Should -BeExactly 'The agent is running an operation. Nothing was changed. Try again in a minute.'
                Get-Files | Should -BeExactly 'identity.json roles-disabled'
            }
            Set-Case @('roles-disabled', 'logging')
            (Invoke-Delivery $true 'ENABLE').Message | Should -BeLike 'Delivery can''t be allowed while Module Logging or Transcription of PowerShell is on*Nothing was changed.'
            Get-Files | Should -BeExactly 'identity.json roles-disabled'
            Set-Case @('roles-disabled', 'broken')
            $page = Invoke-Delivery $true 'ENABLE'
            "$($page.Step) $($page.Allowed) $($page.Message)" | Should -BeExactly "Delivery False $tryAgain"
            Get-Files | Should -BeExactly 'identity.json roles-disabled'
            foreach ($allow in $true, $false) {
                Set-Case @('roles-disabled')
                $page = Invoke-Delivery $allow 'ENABLE' -Key ('b' * 64)
                $page.Message | Should -BeLike 'The agent of this computer is no longer the one that this page showed.*Nothing was changed.'
                Get-Files | Should -BeExactly 'identity.json roles-disabled'
            }
            # Stopping must work while PowerShell records: it only takes away.
            Set-Case @('logging')
            Save-WorkerRoleConsent $statedir
            (Invoke-Delivery $false '').Changed | Should -BeExactly 'Revoked'
        }

        It 'withdraws every permission also when the scheduled task is not its own' {
            $files = 'delivery-consent.json', 'initialize-consent.json', 'enrollment-consent.json'
            Set-Case ($files + 'foreign')
            (Invoke-Delivery $false '').Message | Should -BeLike '*permissions of this computer are withdrawn, but an old scheduled task*Choose Stop delivery again in a minute.'
            Get-Files | Should -BeExactly 'identity.json roles-disabled'
            Set-Case ($files + 'foreign' + 'console')
            $null = Invoke-Installer @{ ReadOnly = $true }
            Get-Files | Should -BeExactly 'identity.json roles-disabled'
            # Both fail: the permission that stays is named beside the task.
            Set-Case ($files + 'foreign' + 'console')
            $reader = [IO.File]::Open((Join-Path $statedir 'enrollment-consent.json'), 'Open', 'Read', 'Read')
            try { $said = Invoke-Installer @{ ReadOnly = $true } } finally { $reader.Dispose() }
            $said | Should -Match 'could not be withdrawn[\s\S]*worker_task_not_owned'
            Get-Files | Should -BeExactly 'enrollment-consent.json identity.json roles-disabled'
        }

        It 'never calls a permission withdrawn that is still there, and never brings one back' {
            foreach ($file in 'initialize-consent.json', 'enrollment-consent.json', 'delivery-consent.json') {
                Set-Case @()
                Save-WorkerRoleConsent $statedir; Save-WorkerEnrollmentConsent $statedir
                Save-WorkerInitializeConsent $statedir ([datetime]::UtcNow) 24
                $page = Invoke-Delivery $false '' -Hold $file
                "$($page.Step) $($page.Stopped) $($page['Unfinished']) $($page['Changed'])" | Should -BeExactly 'Delivery True True ' -Because $file
                $page.Message | Should -BeLike 'Delivery is stopped, but a permission of this computer could not be withdrawn yet*'
                Get-Files | Should -Match ([regex]::Escape($file))
                $page = Invoke-Delivery $false ''
                "$($page.Changed) $(Get-Files)" | Should -BeExactly 'Revoked identity.json roles-disabled'
            }
            # A permission for the first LDAPS setup from before the stop.
            Set-Case @('roles-disabled')
            Save-WorkerInitializeConsent $statedir ([datetime]::UtcNow) 24
            (Invoke-Delivery $true 'ENABLE' -Hold 'initialize-consent.json').Message | Should -BeLike 'An earlier permission for the first LDAPS setup could not be withdrawn*Delivery stays stopped.*'
            Get-Files | Should -BeExactly 'identity.json initialize-consent.json roles-disabled'
            $page = Invoke-Delivery $true 'ENABLE'
            "$($page.Step) $($page.Changed) '$($page.Until)' $(Get-Files)" | Should -BeExactly "Ldaps Delivery '' delivery-consent.json identity.json"
            # The installer keeps the same rule.
            Set-Case @('roles-disabled', 'console')
            Save-WorkerInitializeConsent $statedir ([datetime]::UtcNow) 24
            $reader = [IO.File]::Open((Join-Path $statedir 'initialize-consent.json'), 'Open', 'Read', 'Read')
            try { Invoke-Installer @{ EnableDelivery = $true } | Should -Match 'could not be withdrawn' } finally { $reader.Dispose() }
            Get-Files | Should -BeExactly 'identity.json initialize-consent.json roles-disabled'
            $null = Invoke-Installer @{ EnableDelivery = $true }
            Get-Files | Should -BeExactly 'delivery-consent.json identity.json'
            # Stopping again needs nothing but the permission that was left, also while the file of the stop is held.
            foreach ($stop in { (Invoke-Delivery $false '' -Hold 'roles-disabled').Changed | Should -BeExactly 'Revoked' }, {
                    $reader = [IO.File]::Open((Join-Path $statedir 'roles-disabled'), 'Open', 'Read', 'Read')
                    try { $null = Invoke-Installer @{ ReadOnly = $true } } finally { $reader.Dispose() }
                }) {
                Set-Case @('roles-disabled', 'initialize-consent.json', 'console')
                & $stop
                Get-Files | Should -BeExactly 'identity.json roles-disabled'
            }
        }

        It 'does not call a permission absent that it cannot read' {
            Set-Case @()
            Save-WorkerRoleConsent $statedir
            $read = { param($hold)
                . "$package/Steps.ps1" -Phase Define
                function Test-SetupDomainController { return $true }
                Initialize-WorkerTls
                $reader = if ($hold) { [IO.File]::Open((Join-Path $statedir 'delivery-consent.json'), 'Open', 'Read', 'None') }
                try { foreach ($page in (Get-SetupDeliveryConsent $statedir), (Get-SetupLdapsConsent $statedir)) { "$($page.Step) $($page.Allowed) $($page.Held)" } }
                finally { if ($reader) { $reader.Dispose() } }
            }
            (& $read $true) -join ', ' | Should -BeExactly 'Delivery False True, Ldaps False True'
            (& $read $false) -join ', ' | Should -BeExactly 'Delivery True False, Ldaps True False'
        }
    }
}
