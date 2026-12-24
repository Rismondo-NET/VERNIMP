#Requires -Version 5.1
#Requires -RunAsAdministrator
# NSIS passes only its own path, whose name says where the settings are, and that of vernimp-setup.json if it is beside it.
param([string] $SetupFile, [string] $Program)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
# Use the wizard's own taskbar group and WPF icon before creating any windows.
if (!('Vernimp.Setup.Taskbar' -as [type])) {
    Add-Type -Namespace Vernimp.Setup -Name Taskbar -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("shell32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, ExactSpelling = true)]
public static extern int SetCurrentProcessExplicitAppUserModelID(string appId);
'@
}
[Runtime.InteropServices.Marshal]::ThrowExceptionForHR(
    [Vernimp.Setup.Taskbar]::SetCurrentProcessExplicitAppUserModelID('Rismondo.VERNIMP.Agent.Setup'))
Add-Type -AssemblyName PresentationFramework

function New-SetupWindow([string] $Folder) {
    $form = [Windows.Markup.XamlReader]::Parse([IO.File]::ReadAllText((Join-Path $Folder 'Wizard.xaml')))
    $form.MaxHeight = [Windows.SystemParameters]::WorkArea.Height
    $form.MaxWidth = [Windows.SystemParameters]::WorkArea.Width
    $icon = [Windows.Media.Imaging.BitmapImage]::new()
    $icon.BeginInit()
    $icon.CacheOption = 'OnLoad'
    $icon.UriSource = [Uri]::new((Join-Path $Folder 'icon-192.png'))
    $icon.EndInit()
    $form.Icon = $icon
    $form.FindName('Mark').Source = $icon
    return $form
}

$window = New-SetupWindow $PSScriptRoot
$controls = @{}
foreach ($name in @('Heading','Intro','Ask','Connect','ConfiguredUrl','ConfiguredRoot','RootConfirmed','Address','ServerName','Fingerprint','Code',
    'Review','HostDetails','MatchCode','Key','Mode','ServiceStep','Checked','CheckedText','Status','Action','CloseSetup','Other','Tray','TrayNote','TrayCommand',
    'Ldaps','LdapsHost','LdapsState','LdapsWhen','LdapsWhat','LdapsConfirm','LdapsConfirmation','LdapsDelivery','LdapsDeliveryNote','LdapsDeliveryCommand','DcNote','DcNoteText',
    'CertificateRequests','Adcs','AdcsHost','AdcsState','AdcsWhat')) {
    $controls[$name] = $window.FindName($name)
}
$panels = @('Ask','Connect','Review','Ldaps','Adcs')
$state = @{ ExitCode = 1602; Busy = $false; Next = 'Server'; Other = ''; Server = $null }
$timer = [Windows.Threading.DispatcherTimer]::new()
$timer.Interval = [TimeSpan]::FromMilliseconds(250)

# The primary action names what it sends: a code, or a request that an administrator confirms.
function Update-SetupAction {
    if ($state.Next -ne 'Enrol') { return }
    $controls.Action.Content = if ($controls.Code.SecurePassword.Length -gt 0) { 'Connect with code' } else { 'Ask to join' }
}

# The short form of the key fingerprint that Agents shows beside the request: four groups of four.
function Get-SetupMatchCode([string] $Key) {
    if ($Key -cnotmatch '\A[0-9a-f]{64}\z') { return '' }
    return $Key.Substring(0, 16).ToUpperInvariant() -replace '(.{4})(?=.)', '$1 '
}

function Show-SetupIdentity($Result) {
    $controls.Review.Visibility = 'Visible'
    $controls.HostDetails.Text = $Result.Name + [Environment]::NewLine + $Result.Address
    $controls.MatchCode.Text = Get-SetupMatchCode $Result.Key
    $controls.Key.Text = $Result.Key
}

# States only what setup observed about the first tray start. The command is the fixed sign-in command:
# run from Windows+R it starts the installed tray as the signed-in user, without administrator rights.
function Show-SetupTray($Result) {
    $icon = 'Its icon is in the notification area, or under Show hidden icons.'
    $later = 'The tray starts at the next Windows sign-in.'
    $command = [string]$Result['TrayCommand']
    $controls.TrayNote.Text = switch -CaseSensitive ([string]$Result['Tray']) {
        'Started' { "Setup started the VERNIMP tray. $icon" }
        'Running' { "The VERNIMP tray is already running. $icon" }
        'NoDesktop' { 'Setup did not start the VERNIMP tray, because this session has no Windows desktop that runs without administrator rights. The tray starts when a user signs in to Windows.' }
        'Unconfirmed' { "Setup asked Windows to start the VERNIMP tray but could not confirm that it is running. If its icon doesn't appear, the tray starts at the next Windows sign-in." }
        'Failed' { "Setup could not start the VERNIMP tray. $later" }
        default { $later }
    }
    $offer = $command -and $Result['Tray'] -cin @('Unconfirmed', 'Failed')
    if ($offer) { $controls.TrayNote.Text += ' To start it now, press Windows+R, enter this command and choose OK.' }
    $controls.TrayCommand.Text = if ($offer) { $command } else { '' }
    $controls.TrayCommand.Visibility = if ($offer) { 'Visible' } else { 'Collapsed' }
    $controls.Tray.Visibility = 'Visible'
}

# First activation needs local consent. Selecting the certificate in use can use the LDAPS role.
function Show-SetupDcNote($Result) {
    if ($Result['DomainController'] -ne $true) { $controls.DcNote.Visibility = 'Collapsed'; return }
    $controls.DcNoteText.Text = 'Once this computer is confirmed and delivery to LDAPS is allowed, select the certificate already in use from the VERNIMP console. For first activation, or if an older server asks for local consent, run this setup again as an administrator. Consent lasts up to 24 hours. Renewals don''t need it.'
    $controls.DcNote.Visibility = 'Visible'
}

function Format-SetupUntil([string] $Until) {
    $at = [DateTimeOffset]::Parse($Until, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal)
    return $at.ToLocalTime().ToString('f') + ' (' + $at.UtcDateTime.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) + ' UTC)'
}

# The separate, explicit consent to the first LDAPS setup of this domain controller. Offered only
# where it can take effect; never preselected, never extended while one is in force.
function Show-SetupLdaps($Result) {
    $state.ExitCode = 0
    $controls.Heading.Text = 'First LDAPS setup on this domain controller'
    $controls.Intro.Text = 'The agent service is active. VERNIMP sets up this domain controller''s LDAPS certificate for the first time only with a separate consent on this computer and a single-use approval in the VERNIMP console. Renewals don''t need it.'
    $controls.Ldaps.Visibility = 'Visible'
    $controls.LdapsHost.Text = $Result.Name + [Environment]::NewLine + $Result.Address
    $controls.LdapsWhat.Text = $Result.Warning
    $controls.LdapsWhen.Text = 'Allow it only when the first LDAPS setup is ready for approval in the VERNIMP console and this computer is in delivery mode in Agents. In inspection mode the agent writes nothing. The consent ends 24 hours after you allow it, or after the first setup that completes, whichever comes first.'
    $controls.LdapsConfirmation.Clear()
    $controls.Action.IsDefault = $false
    $controls.CloseSetup.Content = 'Close'
    $controls.LdapsConfirm.Visibility = 'Collapsed'
    $controls.LdapsDelivery.Visibility = 'Collapsed'
    if (!$Result.RoleConsent) {
        $state.Next = ''
        $controls.LdapsState.Text = 'Not available: delivery to LDAPS is not allowed on this computer, so a consent could not take effect.'
        $controls.LdapsDeliveryNote.Text = 'To allow delivery, extract the Windows agent ZIP from Agents, open Windows PowerShell as administrator in that folder and run this command. It asks you to type ENABLE. Then run this setup again.'
        $controls.LdapsDeliveryCommand.Text = $Result.DeliveryCommand
        $controls.LdapsDelivery.Visibility = 'Visible'
        $controls.Action.Visibility = 'Collapsed'
        [void]$controls.LdapsDeliveryCommand.Focus()
    } elseif ($Result.Until -cne '') {
        $state.Next = 'RevokeLdaps'
        $controls.LdapsState.Text = 'Allowed until ' + (Format-SetupUntil $Result.Until) + '.'
        $controls.Action.Content = 'Revoke consent'
        [void]$controls.LdapsState.Focus()
    } else {
        $state.Next = 'AllowLdaps'
        $controls.LdapsState.Text = 'Not allowed.'
        $controls.LdapsConfirm.Visibility = 'Visible'
        $controls.Action.Content = 'Allow for 24 hours'
        $controls.Action.IsEnabled = $false
        [void]$controls.LdapsConfirmation.Focus()
    }
    if ($Result['Message']) { $controls.Status.Text = $Result.Message }
    elseif ($Result['Changed'] -ceq 'Allowed' -and $Result.Until -cne '') { $controls.Status.Text = 'First LDAPS setup allowed until ' + (Format-SetupUntil $Result.Until) + '. It still needs its approval in the VERNIMP console.' }
    elseif ($Result['Changed'] -ceq 'Revoked') { $controls.Status.Text = 'Consent revoked. A first LDAPS setup is refused until you allow it again.' }
}

# Whether this computer may request certificates from AD CS. Shown when setup runs again.
function Show-SetupAdcs($Result) {
    $state.ExitCode = 0
    $controls.Heading.Text = 'Certificate requests on this computer'
    $controls.Intro.Text = 'The agent service is installed and active. Here you decide whether VERNIMP may request certificates from Microsoft AD CS through this computer.'
    $controls.Adcs.Visibility = 'Visible'
    $controls.AdcsHost.Text = $Result.Name + [Environment]::NewLine + $Result.Address
    $controls.AdcsWhat.Text = $Result.Warning
    $controls.Action.IsDefault = $false
    $controls.CloseSetup.Content = 'Close'
    if ($Result.Allowed) {
        $state.Next = 'RevokeAdcs'
        $controls.Action.Content = 'Stop allowing'
        $controls.AdcsState.Text = 'Allowed.'
    } else {
        $state.Next = 'AllowAdcs'
        $controls.Action.Content = 'Allow requests'
        $controls.AdcsState.Text = 'Not allowed.'
    }
    # The file decides on its own, with or without this consent.
    if ($Result.LocalFile) { $controls.AdcsState.Text = 'Limited to the CAs and templates in adcs-operations.json on this computer. The setting here counts once that file is removed: ' + $(if ($Result.Allowed) { 'allowed.' } else { 'not allowed.' }) }
    if ($Result['Message']) { $controls.Status.Text = $Result.Message }
    elseif ($Result['Changed'] -ceq 'Allowed') { $controls.Status.Text = 'Certificate requests allowed. The console shows it after the next contact with the agent.' }
    elseif ($Result['Changed'] -ceq 'Revoked') { $controls.Status.Text = 'Certificate requests are no longer allowed.' }
    [void]$controls.AdcsState.Focus()
}

# On a domain controller setup has two pages about what is allowed here. Each leads to the other one.
function Show-SetupOther($Result) {
    $state.Other = [string]$Result['Other']
    if ($state.Other -ceq '') { return }
    $controls.Other.Content = if ($state.Other -ceq 'ShowAdcs') { 'Certificate requests...' } else { 'First LDAPS setup...' }
    $controls.Other.Visibility = 'Visible'
}

function Set-SetupResult($Result) {
    $state.Busy = $false
    $controls.CloseSetup.IsEnabled = $true
    $controls.Other.IsEnabled = $true
    foreach ($name in $panels) { $controls[$name].IsEnabled = $true }
    $controls.Status.Text = ''
    if ($Result.Step -notin @('Server', 'Correct', 'Pending')) {
        # Every page starts from the same state. These three stay on the page that is open.
        foreach ($name in $panels) { $controls[$name].Visibility = 'Collapsed' }
        $state.ExitCode = 1602
        $controls.Other.Visibility = 'Collapsed'
        $controls.Action.Visibility = 'Visible'
        $controls.Action.IsDefault = $true
        $controls.Action.IsEnabled = $true
        $controls.CloseSetup.Content = 'Cancel'
    }
    switch ($Result.Step) {
        'Server' {
            $state.Server = $Result.Server
            Start-SetupStep 'Check'
            return
        }
        'Ask' {
            $state.Next = 'Server'
            $controls.Heading.Text = 'Which server is this setup for?'
            $controls.Intro.Text = 'The name of this file doesn''t say which server it belongs to. In VERNIMP, open Systems, Agents and choose Install an agent. It shows both values.'
            $controls.Ask.Visibility = 'Visible'
            $controls.Action.Content = 'Continue'
            if ($Result['Message']) { $controls.Status.Text = $Result.Message }
            [void]$controls.Address.Focus()
        }
        'Connect' {
            $state.Next = 'Enrol'
            $state.Server = $Result.Server
            $controls.Heading.Text = 'Connect this computer'
            $controls.Intro.Text = 'This setup belongs to the VERNIMP server below. Compare the fingerprint with the one in VERNIMP under Systems, Agents, Install an agent. The agent only reads certificates until you allow delivery there.'
            $controls.Connect.Visibility = 'Visible'
            $controls.ServerName.Text = $Result.Name
            $controls.ConfiguredUrl.Text = $Result.Server.ServerUrl
            $controls.ConfiguredRoot.Text = $Result.Server.Fingerprint
            $controls.Action.IsEnabled = [bool]$controls.RootConfirmed.IsChecked
            [void]$controls.ServerName.Focus()
            Update-SetupAction
            if ($Result['Message']) { $controls.Status.Text = $Result.Message }
        }
        'Unreachable' {
            $state.Next = 'Check'
            $controls.Heading.Text = 'No settings from the VERNIMP server'
            $controls.Intro.Text = $Result.Message
            $controls.Action.Content = 'Try again'
            [void]$controls.Action.Focus()
        }
        'Again' {
            $state.Next = 'Remove'
            $state.Key = $Result.Key
            $controls.Heading.Text = 'Connect this computer again?'
            $controls.Intro.Text = 'The server at ' + $Result.Address + ' no longer accepts ' + $Result.Name + '. The computer was removed there, or its request was rejected or expired. Setup can delete the old key and connect the computer as a new one. An administrator then confirms it under Agents. Certificates in use stay as they are.' + [Environment]::NewLine + [Environment]::NewLine + 'If only its customer is suspended in VERNIMP, choose Cancel. The agent continues by itself when the customer is active again.'
            $controls.Action.Content = 'Connect again'
            $controls.Action.IsDefault = $false
            [void]$controls.CloseSetup.Focus()
        }
        { $_ -cin @('Other', 'Unreadable') } {
            # Whose agent this is, setup can't know. It removes nothing.
            $state.Next = 'Check'
            $state.ExitCode = 2
            if ($Result.Step -ceq 'Unreadable') {
                $controls.Heading.Text = 'The identity of the agent can''t be read'
                $controls.Intro.Text = @(
                    'Setup can''t tell which server the agent on this computer belongs to. Nothing was changed. The file is:'
                    $Result.File
                    'It can be in use for a moment, so choose Check again first. If that doesn''t help, restore the file from a backup of this computer.'
                    'The agent guide (docs/agents/README.md) says more under "Troubleshooting".'
                ) -join ([Environment]::NewLine + [Environment]::NewLine)
            } else {
                $controls.Heading.Text = 'The agent trusts another root certificate'
                $controls.Intro.Text = @(
                    'The agent on this computer trusts another root certificate than this setup. Nothing was changed.'
                    'The agent: ' + $Result.Address + ', root certificate SHA-256 ' + $Result.Root
                    'This setup: ' + $Result.Server.ServerUrl + ', root certificate SHA-256 ' + $(if ($Result.Server.Fingerprint.Length -lt 64) { 'starting with ' }) + $Result.Server.Fingerprint
                    $(switch ($Result.Agent) {
                        'Service' { 'If the agent belongs to the server or customer of this setup, it takes the new root by itself while it runs and has contact. Check in Windows Services that VERNIMP Agent runs, and in VERNIMP under Systems, Agents that this computer has contact. Run this setup again later.' }
                        'Task' { 'The agent has asked its server to join, but its Windows service isn''t installed yet. To finish, confirm this computer there under Agents, then open the setup of that server again and choose Install service. To cancel, reject the request there.' }
                        default { 'The agent was uninstalled. Only an agent that runs can take a new root, so what is left of it can''t be used with the server of this setup.' }
                    })
                    'To use the server of this setup, this computer first has to be released from the other server. The agent guide (docs/agents/README.md) says how under "Windows: remove the agent completely". Then choose Check again.'
                ) -join ([Environment]::NewLine + [Environment]::NewLine)
            }
            $controls.Action.Content = 'Check again'
            $controls.Action.IsDefault = $false
            $controls.CloseSetup.Content = 'Close'
            [void]$controls.CloseSetup.Focus()
        }
        'Return' {
            $state.Next = 'Return'
            $controls.Heading.Text = 'Install the agent again'
            $controls.Intro.Text = 'The agent was uninstalled, but ' + $Result.Name + ' kept its access to ' + $Result.Address + '. Setup installs the agent with that access. To use another server, download the agent there and run that setup.'
            $controls.Action.Content = 'Install agent'
            [void]$controls.Action.Focus()
        }
        'Correct' {
            $controls.Status.Text = $Result.Message
            $controls.Action.IsEnabled = [bool]$controls.RootConfirmed.IsChecked
        }
        'Review' {
            $state.Next = 'Install'
            if ($Result['Adoption']) {
                # Reached when the request was sent but the service did not install, or when setup
                # is reopened for such a request. No second request is sent from here.
                $controls.Heading.Text = 'Request sent'
                $controls.Intro.Text = 'The request reached the server, but the Windows service is not installed yet. Install it now. It finishes setup in the background once an administrator confirms this computer in Agents.'
                $controls.Checked.Visibility = 'Collapsed'
                if ($Result['ServiceFailed']) { $controls.Status.Text = $Result.ServiceFailed }
            } else {
                $controls.Heading.Text = 'Confirm this computer'
                $controls.Intro.Text = 'In VERNIMP under Agents, open the pending computer. Check its DNS name and source IP. Compare the public key fingerprint below before you confirm.'
                $controls.Action.IsEnabled = [bool]$controls.Checked.IsChecked
            }
            Show-SetupIdentity $Result
            $controls.Action.Content = 'Install service'
            $controls.CloseSetup.Content = 'Finish later'
            [void]$controls.Key.Focus()
        }
        'Submitted' {
            # Like unattended setup: the service is installed and claims in the background.
            $state.ExitCode = 0
            if ($Result['Sent']) {
                $controls.Heading.Text = 'Request sent'
                $controls.Intro.Text = 'You can close setup now. In VERNIMP, open Agents and confirm this computer: its name and match code there must equal the values below. The agent finishes in the background.'
            } else {
                $controls.Heading.Text = 'The request may have been sent'
                $controls.Intro.Text = 'Setup did not receive the server''s answer. The Windows service is installed and keeps trying with the saved request. Check Agents for this computer. Do not run setup again or send a second request.'
            }
            Show-SetupIdentity $Result
            Show-SetupTray $Result
            Show-SetupDcNote $Result
            $controls.ServiceStep.Visibility = 'Collapsed'
            $controls.Action.Visibility = 'Collapsed'
            $controls.CloseSetup.Content = 'Close'
            [void]$controls.CloseSetup.Focus()
        }
        'Pending' {
            $controls.Status.Text = 'The agent is still waiting for its identity. Check approval in Agents and try Install service again in a few seconds. No new code is needed.'
            $controls.Action.IsEnabled = $true
        }
        'Waiting' {
            # Unattended setup installed the service. Nothing to do here except compare.
            $state.ExitCode = 0
            $controls.Heading.Text = 'Waiting for approval in Agents'
            $controls.Intro.Text = 'The Windows service is installed and waits until an administrator confirms this computer in Agents. Compare the DNS name, source IP and match code there with the values below.'
            Show-SetupIdentity $Result
            Show-SetupDcNote $Result
            $controls.ServiceStep.Visibility = 'Collapsed'
            $controls.Action.Visibility = 'Collapsed'
            $controls.CloseSetup.Content = 'Close'
            [void]$controls.Key.Focus()
        }
        'Update' {
            $state.Next = 'Update'
            $controls.Heading.Text = 'Update the agent on this computer'
            # The first agents carry no version in the file.
            $installed = if ($Result.From) { 'Version ' + $Result.From } else { 'An older version' }
            $controls.Intro.Text = $installed + ' of the VERNIMP Agent is installed. This setup has version ' + $Result.To + '. The agent stops for a moment. This computer keeps its identity and what VERNIMP may do on it.'
            $controls.Action.Content = 'Update agent'
            [void]$controls.Action.Focus()
        }
        'Ldaps' { Show-SetupLdaps $Result; Show-SetupOther $Result }
        'Adcs' { Show-SetupAdcs $Result; Show-SetupOther $Result }
        default {
            $controls.Action.Visibility = 'Collapsed'
            $controls.CloseSetup.Content = 'Close'
            if ($Result.Step -eq 'Done') {
                $state.ExitCode = 0
                $controls.Heading.Text = 'Windows service installed'
                $controls.Intro.Text = 'Check the latest contact in Agents. The agent changes a certificate only where delivery is allowed.'
                Show-SetupTray $Result
                Show-SetupDcNote $Result
            } else {
                $state.ExitCode = 2
                $controls.Heading.Text = 'Setup needs attention'
                $controls.Intro.Text = $Result.Message
            }
            [void]$controls.CloseSetup.Focus()
        }
    }
    if ($Result['Updated']) { $controls.Status.Text = 'The agent was updated to version ' + $Result.Updated + '.' }
}

function Close-SetupStep {
    $timer.Stop()
    if ($state['Pipeline']) { $state.Pipeline.Dispose(); $state.Pipeline = $null }
    if ($state['Runspace']) { $state.Runspace.Dispose(); $state.Runspace = $null }
    if ($state.Fields['Code']) { $state.Fields.Code.Dispose() }
    $state.Fields.Clear()
}

function Start-SetupStep([string] $Phase) {
    if ($state.Busy) { return }
    $state.Busy = $true
    $controls.Action.IsEnabled = $false
    $controls.CloseSetup.IsEnabled = $false
    $controls.Other.IsEnabled = $false
    foreach ($name in $panels) { $controls[$name].IsEnabled = $false }
    # Every phase gets the server that the first one found, and compares it with the agent again.
    $state.Fields = @{ Server = $state.Server }
    if ($Phase -in @('ShowLdaps', 'ShowAdcs')) {
        $controls.Status.Text = 'Reading what is allowed on this computer...'
    } elseif ($Phase -eq 'Server') {
        if ($controls.Ask.Visibility -eq 'Visible') { $state.Fields.Address = $controls.Address.Text; $state.Fields.Fingerprint = $controls.Fingerprint.Text }
        if ($Program) { $state.Fields.Program = $Program }
        if ($SetupFile) { $state.Fields.SetupFile = $SetupFile }
    } elseif ($Phase -eq 'Check') {
        $controls.Status.Text = 'Checking this computer...'
    } elseif ($Phase -eq 'Enrol') {
        $controls.Status.Text = if ($controls.Code.SecurePassword.Length -gt 0) { 'Checking the root certificate and connecting...' } else { 'Checking the root certificate and sending the request...' }
        # The server shown read-only. Steps uses only the root it wrote.
        $state.Fields.RootConfirmed = [bool]$controls.RootConfirmed.IsChecked
        $state.Fields.Name = $controls.ServerName.Text
        $state.Fields.Code = $controls.Code.SecurePassword
        $state.Fields.CertificateRequests = [bool]$controls.CertificateRequests.IsChecked
        $controls.Code.Clear()
    } elseif ($Phase -eq 'Install') {
        $controls.Status.Text = 'Checking activation before installing the Windows service...'
        $state.Fields.Key = $controls.Key.Text
    } elseif ($Phase -eq 'Remove') {
        $controls.Status.Text = 'Removing the former agent. This can take a minute...'
        $state.Fields.Key = $state.Key # of the agent on the page
    } elseif ($Phase -eq 'Return') {
        $controls.Status.Text = 'Installing the agent...'
    } elseif ($Phase -eq 'Update') {
        $controls.Status.Text = 'Updating the agent. This can take two minutes...'
    } elseif ($Phase -eq 'AllowLdaps') {
        $controls.Status.Text = 'Saving the local consent...'
        $state.Fields.Confirmation = $controls.LdapsConfirmation.Text
        $controls.LdapsConfirmation.Clear()
    } elseif ($Phase -eq 'RevokeLdaps') {
        $controls.Status.Text = 'Revoking the local consent...'
    } elseif ($Phase -in @('AllowAdcs', 'RevokeAdcs')) {
        $controls.Status.Text = 'Saving the setting...'
    }
    try {
        $state.Runspace = [RunspaceFactory]::CreateRunspace()
        $state.Runspace.Open()
        $state.Runspace.SessionStateProxy.SetVariable('WizardData', $state.Fields)
        $state.Pipeline = [PowerShell]::Create()
        $state.Pipeline.Runspace = $state.Runspace
        [void]$state.Pipeline.AddCommand((Join-Path $PSScriptRoot 'Steps.ps1')).AddParameter('Phase', $Phase)
        $state.Handle = $state.Pipeline.BeginInvoke()
        $timer.Start()
    } catch {
        Close-SetupStep
        Set-SetupResult $unexpected
    }
}

$unexpected = @{ Step = 'Failure'; Message = 'Setup could not verify the outcome. Review the agent status in Agents and Windows Services before trying again.' }
function Complete-SetupStep {
    if (!$state.Handle.IsCompleted) { return }
    try {
        $all = $state.Pipeline.EndInvoke($state.Handle)
        $result = if ($all.Count -eq 1 -and $all[0] -is [hashtable]) { $all[0] } else { $unexpected }
    } catch { $result = $unexpected }
    finally { Close-SetupStep }
    Set-SetupResult $result
}
$timer.Add_Tick({ Complete-SetupStep })
$controls.Code.Add_PasswordChanged({ Update-SetupAction })
$controls.Checked.Add_Checked({ $controls.Action.IsEnabled = $true })
# Only the exact word enables the consent; nothing is preselected or remembered.
$controls.LdapsConfirmation.Add_TextChanged({ if (!$state.Busy -and $state.Next -eq 'AllowLdaps') { $controls.Action.IsEnabled = $controls.LdapsConfirmation.Text -ceq 'INITIALIZE' } })
$controls.Checked.Add_Unchecked({ $controls.Action.IsEnabled = $false })
$controls.RootConfirmed.Add_Checked({ if (!$state.Busy) { $controls.Action.IsEnabled = $true } })
$controls.RootConfirmed.Add_Unchecked({ $controls.Action.IsEnabled = $false })
$controls.Action.Add_Click({ Start-SetupStep $state.Next })
$controls.Other.Add_Click({ Start-SetupStep $state.Other })
$window.Add_Closing({ param($sender, $eventArgs) $eventArgs.Cancel = $state.Busy })
$window.Add_ContentRendered({ Start-SetupStep 'Server' })
[void]$window.ShowDialog()
$controls.Code.Clear()
exit $state.ExitCode
