#Requires -Version 5.1
#Requires -RunAsAdministrator
# NSIS passes only its fixed path to vernimp-setup.json beside the installer, and only when that file exists.
param([string] $SetupFile)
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
foreach ($name in @('Heading','Intro','Connect','Manual','ManualRoot','Configured','ConfiguredUrl','ConfiguredRoot','RootConfirmed','Address','ServerName','RootFile','Browse','Fingerprint','Code',
    'Review','HostDetails','Key','Mode','ServiceStep','Checked','CheckedText','Status','Action','CloseSetup')) {
    $controls[$name] = $window.FindName($name)
}
$state = @{ ExitCode = 1602; Busy = $false; Next = 'Enrol'; Configured = $null }
$timer = [Windows.Threading.DispatcherTimer]::new()
$timer.Interval = [TimeSpan]::FromMilliseconds(250)

# The primary action names what it sends: a code enrolls, a blank field requests adoption.
function Update-SetupAction {
    if ($state.Next -ne 'Enrol') { return }
    $controls.Action.Content = if ($controls.Code.SecurePassword.Length -gt 0) { 'Enroll host' } else { 'Request adoption' }
}

function Show-SetupIdentity($Result) {
    $controls.Connect.Visibility = 'Collapsed'
    $controls.Review.Visibility = 'Visible'
    $controls.HostDetails.Text = $Result.Name + [Environment]::NewLine + $Result.Address
    $controls.Key.Text = $Result.Key
}

function Set-SetupResult($Result) {
    $state.Busy = $false
    $controls.CloseSetup.IsEnabled = $true
    $controls.Connect.IsEnabled = $true
    $controls.Review.IsEnabled = $true
    $controls.Status.Text = ''
    switch ($Result.Step) {
        'Connect' {
            $controls.Heading.Text = 'Connect this computer'
            $controls.Intro.Text = 'In VERNIMP, open Hosts and choose Add a host. Check that the DNS names match. Setup starts in inspection mode with delivery off.'
            $controls.Connect.Visibility = 'Visible'
            $controls.ServerName.Text = $Result.Name
            if ($Result['Configured']) {
                $state.Configured = $Result.Configured
                $controls.Intro.Text = 'This package names the worker and its root certificate. In VERNIMP, open Hosts and choose Add a host. Check that the DNS names match. Setup starts in inspection mode with delivery off.'
                $controls.Manual.Visibility = 'Collapsed'
                $controls.ManualRoot.Visibility = 'Collapsed'
                $controls.Configured.Visibility = 'Visible'
                $controls.ConfiguredUrl.Text = $Result.Configured.ServerUrl
                $controls.ConfiguredRoot.Text = $Result.Configured.Fingerprint
                $controls.Action.IsEnabled = [bool]$controls.RootConfirmed.IsChecked
                [void]$controls.ServerName.Focus()
            } else {
                $controls.Action.IsEnabled = $true
                [void]$controls.Address.Focus()
            }
            Update-SetupAction
        }
        'Correct' {
            $controls.Status.Text = $Result.Message
            $controls.Action.IsEnabled = !$state.Configured -or [bool]$controls.RootConfirmed.IsChecked
        }
        'Review' {
            $state.Next = 'Install'
            if ($Result['Adoption']) {
                $controls.Heading.Text = 'Adopt this computer'
                $controls.Intro.Text = 'An administrator adopts this computer in Hosts. Check the DNS name and source IP of the adoption request there, and compare the public key fingerprint below before choosing Adopt.'
                $controls.CheckedText.Text = 'I checked this fingerprint and this host was adopted in VERNIMP.'
            } else {
                $controls.Heading.Text = 'Confirm this computer'
                $controls.Intro.Text = 'In Hosts, open the pending enrollment. Check its DNS name and source IP. Compare the public key fingerprint below before you confirm.'
            }
            Show-SetupIdentity $Result
            $controls.Action.Content = 'Install service'
            $controls.CloseSetup.Content = 'Finish later'
            [void]$controls.Key.Focus()
        }
        'Pending' {
            $controls.Status.Text = 'The agent is still waiting for its identity. Check approval in Hosts and try Install service again in a few seconds. No new code is needed.'
            $controls.Action.IsEnabled = $true
        }
        'Waiting' {
            # Unattended setup installed the service. Nothing to do here except compare.
            $state.ExitCode = 0
            $controls.Heading.Text = 'Waiting for approval in Hosts'
            $controls.Intro.Text = 'The Windows service is installed and waits until an administrator confirms or adopts this computer in Hosts. Compare the DNS name, source IP and public key fingerprint there with the values below.'
            Show-SetupIdentity $Result
            $controls.ServiceStep.Visibility = 'Collapsed'
            $controls.Action.Visibility = 'Collapsed'
            $controls.CloseSetup.Content = 'Close'
            [void]$controls.Key.Focus()
        }
        default {
            $controls.Action.Visibility = 'Collapsed'
            $controls.CloseSetup.Content = 'Close'
            $controls.Connect.Visibility = 'Collapsed'
            $controls.Review.Visibility = 'Collapsed'
            if ($Result.Step -eq 'Done') {
                $state.ExitCode = 0
                $controls.Heading.Text = 'Windows service installed'
                $controls.Intro.Text = 'Check the latest contact in Hosts. The tray icon appears at the next Windows sign-in. Delivery remains subject to your host policy and local permissions.'
            } else {
                $state.ExitCode = 2
                $controls.Heading.Text = 'Setup needs attention'
                $controls.Intro.Text = $Result.Message
            }
            [void]$controls.CloseSetup.Focus()
        }
    }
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
    $controls.Connect.IsEnabled = $false
    $controls.Review.IsEnabled = $false
    $state.Fields = @{}
    if ($Phase -eq 'Check' -and $SetupFile) {
        $state.Fields.SetupFile = $SetupFile
    } elseif ($Phase -eq 'Enrol' -and $state.Configured) {
        $controls.Status.Text = if ($controls.Code.SecurePassword.Length -gt 0) { 'Checking the packaged root certificate and submitting enrollment...' } else { 'Checking the packaged root certificate and sending the adoption request...' }
        # The address and fingerprint shown read-only; Steps uses only the root it wrote.
        $state.Fields = @{
            Configured = $true; RootConfirmed = [bool]$controls.RootConfirmed.IsChecked
            Address = $state.Configured.ServerUrl; Name = $controls.ServerName.Text
            Fingerprint = $state.Configured.Fingerprint
            Code = $controls.Code.SecurePassword
        }
        $controls.Code.Clear()
    } elseif ($Phase -eq 'Enrol') {
        $controls.Status.Text = if ($controls.Code.SecurePassword.Length -gt 0) { 'Checking the root certificate and submitting enrollment...' } else { 'Checking the root certificate and sending the adoption request...' }
        $state.Fields = @{
            Address = $controls.Address.Text; Name = $controls.ServerName.Text
            Fingerprint = $controls.Fingerprint.Text; File = $controls.RootFile.Text
            Code = $controls.Code.SecurePassword
        }
        $controls.Code.Clear()
    } elseif ($Phase -eq 'Install') {
        $controls.Status.Text = 'Checking activation before installing the Windows service...'
        $state.Fields.Key = $controls.Key.Text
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

$unexpected = @{ Step = 'Failure'; Message = 'Setup could not verify the outcome. Review the agent status in Hosts and Windows Services before trying again.' }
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
$controls.Checked.Add_Unchecked({ $controls.Action.IsEnabled = $false })
$controls.RootConfirmed.Add_Checked({ if (!$state.Busy) { $controls.Action.IsEnabled = $true } })
$controls.RootConfirmed.Add_Unchecked({ $controls.Action.IsEnabled = $false })
$controls.Browse.Add_Click({
    $picker = [Microsoft.Win32.OpenFileDialog]::new()
    $picker.Filter = 'Internal root certificate|*.pem;*.cer;*.crt'
    if ($picker.ShowDialog($window)) { $controls.RootFile.Text = $picker.FileName }
})
$controls.Action.Add_Click({ Start-SetupStep $state.Next })
$window.Add_Closing({ param($sender, $eventArgs) $eventArgs.Cancel = $state.Busy })
$window.Add_ContentRendered({ Start-SetupStep 'Check' })
[void]$window.ShowDialog()
$controls.Code.Clear()
exit $state.ExitCode
