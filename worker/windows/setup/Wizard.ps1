#Requires -Version 5.1
#Requires -RunAsAdministrator
# NSIS passes only its own path, whose name says where the settings are, and that of vernimp-setup.json if it is beside it.
param([string] $SetupFile, [string] $Program, [switch] $InstalledAdcs)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
$installedPage = $PSBoundParameters.ContainsKey('InstalledAdcs')
# Use the wizard's own taskbar group and WPF icon before creating any windows.
if (!('Vernimp.Setup.Shell' -as [type])) {
    Add-Type -Namespace Vernimp.Setup -Name Shell -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("shell32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, ExactSpelling = true)]
public static extern int SetCurrentProcessExplicitAppUserModelID(string appId);
[System.Runtime.InteropServices.DllImport("dwmapi.dll", ExactSpelling = true)]
public static extern int DwmSetWindowAttribute(System.IntPtr window, int attribute, ref int value, int size);
'@
}
[Runtime.InteropServices.Marshal]::ThrowExceptionForHR(
    [Vernimp.Setup.Shell]::SetCurrentProcessExplicitAppUserModelID('Rismondo.VERNIMP.Agent.Setup'))
Add-Type -AssemblyName PresentationFramework

# The colours of the console: web/static/theme.css and brand.css, the light and the dark block. Contrast is the
# system colour that takes the place of both when Windows uses a contrast theme.
$palette = @'
Name            Light    Dark     Contrast
Surface         #ffffff  #12161b  Window
Raised          #f7f9fb  #181d23  Window
Field           #ffffff  #181d23  Window
Ink             #293540  #eceff2  WindowText
Muted           #596875  #98a2ad  WindowText
Line            #bdc9d5  #2c343e  WindowText
LineSoft        #e8edf2  #20262e  WindowText
ControlLine     #7b8793  #626e7c  WindowText
Button          #ffffff  #12161b  Control
ButtonInk       #293540  #eceff2  ControlText
Hover           #e9eef3  #171c22  Highlight
HoverInk        #293540  #eceff2  HighlightText
HoverLine       #235cba  #93c0ff  Highlight
Pressed         #bdc9d5  #20262e  Highlight
Accent          #b9474f  #b9474f  Highlight
AccentHover     #bd525a  #bd525a  Highlight
AccentHoverLine #bd525a  #bd525a  WindowText
AccentInk       #ffffff  #ffffff  HighlightText
DisabledLine    #bdc9d5  #20262e  GrayText
DisabledInk     #596875  #98a2ad  GrayText
Focus           #235cba  #93c0ff  WindowText
Progress        #235cba  #93c0ff  Highlight
Track           #bdc9d5  #2c343e  Window
Success         #16713e  #51e286  WindowText
Warning         #8a5900  #ffc32c  WindowText
Error           #b42336  #ff8f8f  WindowText
HeaderInk       #f5f7fa  #f5f7fa  WindowText
HeaderMuted     #a9b9c7  #a9b9c7  WindowText
HeaderMark      #b9474f  #b9474f  WindowText
HeaderLine      #11161d  #20262e  WindowText
'@ -split '\r?\n' | Select-Object -Skip 1 | ForEach-Object { , ($_ -split ' +') }
# Sizes at the normal text size of Windows.
$sizes = @{ TextSize = 14; TextLine = 20; SmallSize = 13; SmallLine = 18; SectionSize = 16; SectionLine = 22; TitleSize = 20; TitleLine = 26
    MatchSize = 26; MatchLine = 34; BrandSize = 15; BrandLine = 19; CaptionSize = 12; CaptionLine = 16; IconSize = 16; BoxSize = 20 }

function Get-SetupAppearance {
    if ([Windows.SystemParameters]::HighContrast) { return 'Contrast' }
    if ([Microsoft.Win32.Registry]::GetValue('HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize', 'AppsUseLightTheme', 1) -eq 0) { return 'Dark' }
    return 'Light'
}
# Settings, Accessibility, Text size: 100 to 225 percent. WPF does not follow it by itself.
function Get-SetupTextScale {
    $percent = [Microsoft.Win32.Registry]::GetValue('HKEY_CURRENT_USER\Software\Microsoft\Accessibility', 'TextScaleFactor', 100)
    if ($percent -isnot [int]) { return 1.0 }
    return [Math]::Max(100, [Math]::Min(225, $percent)) / 100
}
# Settings, Accessibility, Visual effects, Animation effects. Also off in many remote sessions.
function Get-SetupMotion { return [Windows.SystemParameters]::ClientAreaAnimation }
function Get-SetupSystemColor([string] $Name) { return [Windows.SystemColors]::"${Name}Color" }

function Set-SetupAppearance($Form, [string] $Appearance = (Get-SetupAppearance), [double] $Scale = (Get-SetupTextScale)) {
    $column = @('Light', 'Dark', 'Contrast').IndexOf($Appearance) + 1
    foreach ($row in $palette) {
        $color = if ($column -eq 3) { Get-SetupSystemColor $row[3] } else { [Windows.Media.ColorConverter]::ConvertFromString($row[$column]) }
        $Form.Resources[$row[0]] = [Windows.Media.SolidColorBrush]::new($color)
    }
    $Form.Resources['DisabledOpacity'] = [double]@(0.62, 0.84, 1)[$column - 1]
    if ($column -eq 3) { $Form.Resources['Header'] = $Form.Resources['Surface'] } else {
        # 165 degrees, as in the console.
        $band = [Windows.Media.LinearGradientBrush]::new()
        $band.MappingMode = 'Absolute'; $band.StartPoint = '284,-76'; $band.EndPoint = '340,132'
        foreach ($stop in @(@('#060c11', 0), @('#11161d', 0.5), @('#271f29', 1))) { $band.GradientStops.Add([Windows.Media.GradientStop]::new([Windows.Media.ColorConverter]::ConvertFromString($stop[0]), $stop[1])) }
        $Form.Resources['Header'] = $band
    }
    foreach ($name in $sizes.Keys) { $Form.Resources[$name] = [double]($sizes[$name] * $Scale) }
    # The title bar too. Windows before 10 2004 and Server 2022 does not know it and keeps its own.
    $handle = [Windows.Interop.WindowInteropHelper]::new($Form).Handle
    $dark = [int]($Appearance -ceq 'Dark')
    if ($handle -ne [IntPtr]::Zero) { [void][Vernimp.Setup.Shell]::DwmSetWindowAttribute($handle, 20, [ref]$dark, 4) }
    $state.Scale = $Scale
    $Form.MinWidth = [Math]::Min(420 * $Scale, $Form.MaxWidth)
    $Form.MinHeight = [Math]::Min(360 * $Scale, $Form.MaxHeight)
}

# In a narrow window, or with large text, a label stands above its value and the buttons below their text.
function Set-SetupLayout($Form, [double] $Width, [double] $Height) {
    $narrow = $Width -lt 560 * $state.Scale
    $Form.Resources['TermSide'] = [Windows.Controls.Dock]$(if ($narrow) { 'Top' } else { 'Left' })
    $Form.Resources['TermWidth'] = [double]$(if ($narrow) { [double]::NaN } else { 188 * $state.Scale })
    $Form.Resources['ButtonSide'] = [Windows.Controls.Dock]$(if ($narrow) { 'Bottom' } else { 'Right' })
    $Form.Resources['OtherSide'] = [Windows.Controls.Dock]$(if ($narrow) { 'Top' } else { 'Left' })
    $Form.Resources['OtherMargin'] = [Windows.Thickness]$(if ($narrow) { '0,0,0,8' } else { '0,0,16,0' })
    # On a very low screen the room belongs to the page. The title bar still says VERNIMP.
    $Form.FindName('Band').Visibility = if ($Height -lt 240 * $state.Scale) { 'Collapsed' } else { 'Visible' }
    $Form.FindName('StatusRow').MaxHeight = [Math]::Max(60, $Height * 0.3)
    Set-SetupFooter $Form $narrow
}

# What is still missing stands beside the buttons. Where another page, stopping and allowing are offered at once there is
# no room for it, so it stands above them and keeps its line when it is empty: nothing moves while somebody types.
function Set-SetupFooter($Form, [bool] $Narrow) {
    $reason = $Form.FindName('Reason')
    $above = !$Narrow -and $state.Other -and $state.Stop -and $state.Permission
    $Form.Resources['FootSide'] = [Windows.Controls.Dock]$(if ($Narrow -or $above) { 'Bottom' } else { 'Right' })
    $Form.Resources['ReasonMargin'] = [Windows.Thickness]$(if ($Narrow -or $above) { '0,0,0,10' } else { '0,0,16,0' })
    $reason.HorizontalAlignment = if ($above) { 'Right' } else { 'Stretch' }
    $reason.Visibility = if ($reason.Text) { 'Visible' } elseif ($above) { 'Hidden' } else { 'Collapsed' }
}

function New-SetupWindow([string] $Folder) {
    $form = [Windows.Markup.XamlReader]::Parse([IO.File]::ReadAllText((Join-Path $Folder 'Wizard.xaml')))
    $form.MaxHeight = [Windows.SystemParameters]::WorkArea.Height
    $form.MaxWidth = [Windows.SystemParameters]::WorkArea.Width
    Set-SetupAppearance $form
    $form.Width = [Math]::Min($form.Width * $state.Scale, $form.MaxWidth)
    $form.Height = [Math]::Min($form.Height * $state.Scale, $form.MaxHeight)
    Set-SetupLayout $form $form.Width $form.Height
    $icon = [Windows.Media.Imaging.BitmapImage]::new()
    $icon.BeginInit()
    $icon.CacheOption = 'OnLoad'
    $icon.UriSource = [Uri]::new((Join-Path $Folder $(if ($installedPage) { 'installer.ico' } else { 'icon-192.png' })))
    $icon.EndInit()
    $form.Icon = $icon
    return $form
}

# Next is the step of the action button. Permission is the one step that a page about a permission offers. Stop is a
# second one, only beside allowing delivery. Other and Delivery show another such page. Empty means that there is none.
$state = @{ ExitCode = 1602; Busy = $false; Next = 'Server'; Permission = ''; Stop = ''; Other = ''; Delivery = ''; Server = $null; Key = ''; Open = ''; Scale = 1.0; Shown = 0; Watch = $null; Tray = $null }
$window = New-SetupWindow $PSScriptRoot
$controls = @{}
foreach ($name in @('Heading','StateRow','StateShape','State','Intro','Ask','Address','Fingerprint',
    'Connect','ConfiguredUrl','ConfiguredRoot','RootConfirmed','ServerName','Optional','Code','CertificateRequests',
    'Match','MatchCode','Facts','FactComputer','FactAddress','AccessRow','Access','DeliveryRow','DeliveryRule','ShowDelivery','Review','FullKey','Key','ServiceStep','Checked',
    'Roots','AgentAddress','AgentRoot','SetupAddress','SetupRoot','FileRow','FileName','File','Advice','ShowRelease','Release',
    'Page','Adcs','AdcsFile','AdcsWhat','AllowAdcs','RevokeAdcs','Other',
    'DeliveryWider','Ldaps','LdapsWhen','LdapsWhat','LdapsConfirm','LdapsConfirmation','AllowLdaps','RevokeLdaps',
    'Delivery','DeliveryNarrow','DeliveryStop','DeliveryWhat','DeliveryConfirm','DeliveryConfirmation','AllowDelivery','RevokeDelivery','Tray','TrayNote','TrayCommandBox','TrayCommand','DcNote','DcNoteText',
    'Progress','StatusRow','StatusShape','Status','Reason','CloseSetup','Action')) {
    $controls[$name] = $window.FindName($name)
}
$permissions = @('AllowLdaps','RevokeLdaps','AllowAdcs','RevokeAdcs','AllowDelivery','RevokeDelivery')
$panels = @('Ask','Connect','Match','Facts','Review','Roots','FileRow','Advice','Ldaps','Adcs','Delivery','Tray','DcNote')
$timer = [Windows.Threading.DispatcherTimer]::new()
$timer.Interval = [TimeSpan]::FromMilliseconds(250)
$watch = [Windows.Threading.DispatcherTimer]::new()
$watch.Interval = [TimeSpan]::FromSeconds(2)

# **Names of the console** in a text are set in semibold. No text, no line.
function Set-SetupText($Block, [string] $Text) {
    $Block.Inlines.Clear()
    $Block.Visibility = if ($Text) { 'Visible' } else { 'Collapsed' }
    $strong = $false
    foreach ($part in $Text -split '\*\*') {
        $run = [Windows.Documents.Run]::new($part)
        if ($strong) { $run.FontWeight = 'SemiBold' }
        $Block.Inlines.Add($run)
        $strong = !$strong
    }
}

# A state is a shape and a word: Ok, Wait, Off or Error, and '' for words alone. No words, no line.
function Set-SetupState([string] $Name, [string] $Shape, [string] $Text) {
    $brush = switch -CaseSensitive ($Shape) { 'Ok' { 'Success' } 'Wait' { 'Warning' } 'Off' { 'Muted' } 'Error' { 'Error' } default { 'Ink' } }
    $controls[$Name].Text = $Text
    $controls["${Name}Shape"].Tag = $Shape
    foreach ($part in @($controls[$Name], $controls["${Name}Shape"])) { $part.SetResourceReference($(if ($part -is [Windows.Controls.TextBlock]) { [Windows.Controls.TextBlock]::ForegroundProperty } else { [Windows.Controls.Control]::ForegroundProperty }), $brush) }
    $controls["${Name}Row"].Visibility = if ($Text) { 'Visible' } else { 'Collapsed' }
}

# Tells a screen reader that a text changed by itself.
function Send-SetupNotice($Block) {
    $peer = [Windows.Automation.Peers.UIElementAutomationPeer]::FromElement($Block)
    if ($null -ne $peer) { $peer.RaiseAutomationEvent([Windows.Automation.Peers.AutomationEvents]::LiveRegionChanged) }
}
# $About is for a screen reader when the text alone doesn't say what it is about.
function Set-SetupStatus([string] $Text, [string] $Shape = '', [string] $About = '') {
    Set-SetupState 'Status' $Shape $Text
    [Windows.Automation.AutomationProperties]::SetName($controls.Status, $(if ($About) { "$About $Text" } else { $Text }))
    if ($Text) { Send-SetupNotice $controls.Status }
}

# While a step runs, a bar moves under the header. With the animations of Windows off it stands still.
function Set-SetupProgress([bool] $On) {
    $controls.Progress.Tag = if ($On) { if (Get-SetupMotion) { 'Moving' } else { 'Still' } } else { '' }
    $controls.Progress.Visibility = if ($On) { 'Visible' } else { 'Collapsed' }
}

# The primary action names what it sends: a code, or a request that an administrator confirms.
# While something is missing for it, the reason stands beside it.
function Update-SetupAction {
    $reason = ''
    if ($state.Next -ceq 'Enrol') {
        $controls.Action.Content = if ($controls.Code.SecurePassword.Length -gt 0) { 'Connect with code' } else { 'Ask to join' }
        if (!$controls.RootConfirmed.IsChecked) { $reason = 'Compare the two values first.' }
        elseif (!$controls.ServerName.Text.Trim()) { $reason = 'Enter the DNS name of this computer first.' }
    } elseif ($state.Next -ceq 'Install' -and $controls.Checked.Visibility -eq 'Visible' -and !$controls.Checked.IsChecked) {
        $reason = 'Compare the fingerprint first.'
    } elseif ($state.Permission -ceq 'AllowLdaps' -and $controls.LdapsConfirmation.Text -cne 'INITIALIZE') {
        $reason = 'Type INITIALIZE first.'
    } elseif ($state.Permission -ceq 'AllowDelivery' -and $controls.DeliveryConfirmation.Text -cne 'ENABLE') {
        $reason = 'Type ENABLE first.'
    }
    $controls.Reason.Text = if ($state.Busy) { '' } else { $reason }
    Set-SetupFooter $window ($window.Resources['TermSide'] -eq 'Top')
    $controls.Action.IsEnabled = !$state.Busy -and !$reason -and $state.Next
    foreach ($name in $permissions) { $controls[$name].IsEnabled = !$state.Busy -and ((!$reason -and $state.Permission -ceq $name) -or $state.Stop -ceq $name) }
    $controls.Other.IsEnabled = !$state.Busy
    $controls.ShowRelease.IsEnabled = !$state.Busy -and $state['CanReview']
    $controls.Release.IsEnabled = !$state.Busy -and $state['Release'] -and !$state.Next
}

# The short form of the key fingerprint that VERNIMP shows beside the request: four groups of four.
function Get-SetupMatchCode([string] $Key) {
    if ($Key -cnotmatch '\A[0-9a-f]{64}\z') { return '' }
    return $Key.Substring(0, 16).ToUpperInvariant() -replace '(.{4})(?=.)', '$1 '
}
# Groups of eight, four to a line. The name of a setup has only the first 16 digits of a root.
function Format-SetupFingerprint([string] $Value) {
    $text = ($Value -replace '(.{32})(?=.)', ('$1' + [Environment]::NewLine)) -replace '([^\r\n]{8})(?=[^\r\n])', '$1 '
    if ($Value.Length -lt 64) { return 'starts with ' + $text }
    return $text
}
function Format-SetupAddress([string] $Address) { return $Address.TrimEnd('/') }

function Show-SetupFacts($Result, [bool] $Access = $false) {
    $controls.FactComputer.Text = $Result.Name
    $controls.FactAddress.Text = Format-SetupAddress $Result.Address
    $controls.AccessRow.Visibility = if ($Access) { 'Visible' } else { 'Collapsed' }
    $controls.DeliveryRow.Visibility = if ($state.Delivery) { 'Visible' } else { 'Collapsed' }
    $controls.DeliveryRule.Text = if ($Result['Allowed']) { 'Allowed on this computer' } elseif ($Result['Held']) { 'Can''t be read' } else { 'Set in VERNIMP' }
    [Windows.Automation.AutomationProperties]::SetName($controls.ShowDelivery, 'Delivery to services: ' + $controls.DeliveryRule.Text + '. Change it...')
    $controls.Facts.Visibility = 'Visible'
}
# What a person compares with the console: the match code, or the whole fingerprint after a code.
function Show-SetupIdentity($Result, [bool] $Whole = $false) {
    $state.Key = $Result.Key
    $controls.MatchCode.Text = Get-SetupMatchCode $Result.Key
    $controls.Key.Text = Format-SetupFingerprint $Result.Key
    $controls.Match.Visibility = 'Visible'
    $controls.Review.Visibility = 'Visible'
    $controls.FullKey.IsExpanded = $Whole
    $controls.ServiceStep.Visibility = 'Collapsed'
    Show-SetupFacts $Result $true
}
$confirmIn = 'In VERNIMP, **Install an agent** now shows this computer. If it is closed, open **Systems**, **Agents** and choose **Compare and confirm** there. Check the name, source IP and all four groups of the match code. Stop if anything differs.'
$mayClose = ' You can close this window, the installed service keeps waiting.'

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
    $controls.TrayCommandBox.Visibility = if ($offer) { 'Visible' } else { 'Collapsed' }
    $controls.Tray.Visibility = 'Visible'
}

# The page that waits for the confirmation goes on by itself: the agent writes its identity when it was confirmed.
function Watch-SetupIdentity($Result) {
    $state.Watch = $Result['Watch']
    if ($state.Watch) { $state.Watch.Key = $Result.Key; $watch.Start() }
}
function Test-SetupWatch {
    if ($state.Busy) { return }
    # A file that can't be looked at ends the waiting too: the step then says why.
    try { if ([IO.File]::GetLastWriteTimeUtc($state.Watch.File) -eq $state.Watch.Time) { return } } catch { }
    $watch.Stop()
    Start-SetupStep 'Look'
}

# What is left to do on a domain controller. Without $Text nothing is.
function Show-SetupDcNote([string] $Text) {
    Set-SetupText $controls.DcNoteText $Text
    $controls.DcNote.Visibility = if ($Text) { 'Visible' } else { 'Collapsed' }
}
$dcConsole = 'If VERNIMP is to renew the LDAPS certificate of this domain controller, allow delivery for this computer in VERNIMP and select LDAPS there under **Edit service roles**.'
$dcLater = $dcConsole + ' For the very first LDAPS setup, run this setup again as an administrator once the computer is confirmed.'

function Format-SetupUntil([string] $Until) {
    $at = [DateTimeOffset]::Parse($Until, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal)
    return $at.ToLocalTime().ToString('f') + ' (' + $at.UtcDateTime.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) + ' UTC)'
}

# The separate, explicit consent to the first LDAPS setup. It is offered only where it can take effect, never
# preselected and never extended while one is in force.
function Show-SetupLdaps($Result) {
    $controls.Heading.Text = 'First LDAPS setup on this domain controller'
    Set-SetupText $controls.Intro 'VERNIMP sets up the LDAPS certificate of this domain controller for the first time only with a separate consent on this computer and a single-use approval in the VERNIMP console. Renewals don''t need it.'
    $controls.LdapsWhat.Text = $Result.Warning
    $controls.LdapsConfirmation.Clear()
    $controls.Ldaps.Visibility = 'Visible'
    $allowed = $Result.Until -cne ''
    if ($allowed) {
        $state.Permission = 'RevokeLdaps'
        Set-SetupState 'State' 'Ok' ('Allowed until ' + (Format-SetupUntil $Result.Until))
    } elseif ($Result['Unread']) {
        $state.Permission = 'RevokeLdaps'
        Set-SetupState 'State' 'Wait' 'Can''t be read'
    } else {
        $state.Permission = 'AllowLdaps'
        Set-SetupState 'State' 'Off' 'Not allowed'
    }
    $controls.LdapsConfirm.Visibility = if ($state.Permission -ceq 'AllowLdaps') { 'Visible' } else { 'Collapsed' }
    if ($Result['Message']) { Set-SetupStatus $Result.Message 'Error' }
    elseif ($Result['Unread']) { Set-SetupStatus 'Another program uses the file of this consent. It may still count. To end it for certain, choose Revoke consent.' 'Error' }
    # The state on the page says until when.
    elseif ($Result['Changed'] -ceq 'Allowed' -and $allowed) { Set-SetupStatus 'It still needs its approval in the VERNIMP console.' 'Wait' "First LDAPS setup: $($controls.State.Text)." }
    elseif ($Result['Changed'] -ceq 'Delivery') { Set-SetupStatus 'Delivery is now allowed on this computer. The first LDAPS setup needs the permission on this page as well.' 'Ok' }
    elseif ($Result['Changed'] -ceq 'Revoked') { Set-SetupStatus 'Consent revoked. A first LDAPS setup is refused until you allow it again.' 'Ok' }
}

# The separate, explicit decision about deliveries to Windows services. This computer can stop them all, allow a fixed
# list, or leave the selection to VERNIMP. Stopping is offered whenever they are not stopped.
function Show-SetupDelivery($Result) {
    $controls.Heading.Text = 'Delivery to services on this computer'
    $controls.DeliveryConfirmation.Clear()
    $controls.Delivery.Visibility = 'Visible'
    $controls.DeliveryWider.Text = if ($Result['DomainController']) { 'Allowing it here allows more than LDAPS.' } else { 'Allowing it here allows all of this.' }
    $allow = 'Here you decide whether VERNIMP may change the certificates of the Windows services on this computer. '
    if ($Result.Allowed) {
        Set-SetupState 'State' 'Ok' 'Allowed on this computer'
        Set-SetupText $controls.Intro ($allow + 'It may, for the services below.')
        Set-SetupText $controls.DeliveryNarrow ($(if ($Result['DomainController']) { 'To allow only LDAPS, open this computer under **Systems** in VERNIMP, choose **Edit service roles** and select only LDAPS.' }
            else { 'To allow only some of them, open this computer under **Systems** in VERNIMP, choose **Edit service roles** and select them.' }) + ' A selection there counts instead of this list.')
    } elseif ($Result['Stopped']) {
        Set-SetupState 'State' 'Off' 'Stopped'
        Set-SetupText $controls.Intro ($allow + 'It may not: the agent changes none of them, whatever is selected in VERNIMP.')
        Set-SetupText $controls.DeliveryNarrow 'A selection under **Edit service roles** in VERNIMP counts again as soon as you allow delivery, instead of this list. That includes a permission to restart SQL Server. While delivery is stopped, VERNIMP can only revoke that selection.'
    } elseif ($Result['Held']) {
        Set-SetupState 'State' 'Wait' 'Can''t be read'
        Set-SetupText $controls.Intro ($allow + 'What is set here can''t be read now.')
        Set-SetupText $controls.DeliveryNarrow 'A selection under **Edit service roles** in VERNIMP counts instead of what is set here.'
    } else {
        Set-SetupState 'State' 'Off' 'Set in VERNIMP'
        Set-SetupText $controls.Intro ($allow + 'Nothing is set here, so the selection in VERNIMP counts. Without one, only IIS, Remote Desktop Gateway and the Remote Desktop listener may be changed.')
        Set-SetupText $controls.DeliveryNarrow $(if ($Result['DomainController']) { '**To renew only LDAPS, don''t allow it here.** Allow delivery for this computer in VERNIMP, choose **Edit service roles** there and select only LDAPS.' }
            else { '**To allow only some services, don''t allow it here.** Allow delivery for this computer in VERNIMP, choose **Edit service roles** there and select them.' })
    }
    $state.Permission = if ($Result.Allowed -or $Result['Unfinished'] -or $Result['Held']) { 'RevokeDelivery' } else { 'AllowDelivery' }
    if ($state.Permission -ceq 'AllowDelivery' -and !$Result['Stopped']) { $state.Stop = 'RevokeDelivery' }
    $file = 'The certificate requests listed in adcs-operations.json on this computer stay allowed until that file is removed.'
    Set-SetupText $controls.DeliveryStop ('If you stop it, the agent no longer changes the certificate of any Windows service on this computer, IIS and Remote Desktop included. Stopping also withdraws ' +
        $(if ($Result['DomainController']) { 'the permissions for the first LDAPS setup and for certificate requests. ' } else { 'the permission for certificate requests. ' }) +
        $(if ($Result['LocalFile']) { $file + ' ' }) + 'To stop imports into the certificate stores as well, choose **Inspect only** for this computer in VERNIMP.')
    $controls.DeliveryStop.Visibility = if (!$Result['Stopped']) { 'Visible' } else { 'Collapsed' }
    $controls.DeliveryConfirm.Visibility = if ($state.Permission -ceq 'AllowDelivery') { 'Visible' } else { 'Collapsed' }
    if ($Result['Message']) { Set-SetupStatus $Result.Message 'Error' }
    elseif ($Result['Held']) { Set-SetupStatus 'Another program uses the file of this permission. It may still count. To end it for certain, choose Stop delivery.' 'Error' }
    elseif ($Result['Changed'] -ceq 'Revoked') {
        Set-SetupStatus ('Delivery stopped. ' + $(if ($Result['LocalFile']) { $(if ($Result['DomainController']) { 'The first LDAPS setup is no longer allowed either. ' }) + $file }
            elseif ($Result['DomainController']) { 'The first LDAPS setup and certificate requests are no longer allowed on this computer either.' }
            else { 'Certificate requests are no longer allowed on this computer either.' })) 'Ok'
    } elseif ($Result['Changed'] -ceq 'Allowed') { Set-SetupStatus 'Delivery is now allowed on this computer.' 'Ok' }
}

# The separate, explicit consent to certificate requests, for an agent that is already active.
function Show-SetupAdcs($Result) {
    $controls.Heading.Text = 'Certificate requests to AD CS'
    Set-SetupText $controls.Intro 'Check the computer and server before you change this setting.'
    $state.Seen = @{ Allowed = $Result.Allowed; Unread = [bool]$Result['Unread']; LocalFile = $Result.LocalFile }
    $controls.AdcsWhat.Text = $Result.Warning
    $controls.Adcs.Visibility = 'Visible'
    $state.Permission = if ($Result.Allowed -or $Result['Unread']) { 'RevokeAdcs' } else { 'AllowAdcs' }
    if ($Result.Allowed) { Set-SetupState 'State' 'Ok' 'Allowed' } elseif ($Result['Unread']) { Set-SetupState 'State' 'Wait' 'Can''t be read' } else { Set-SetupState 'State' 'Off' 'Not allowed' }
    $controls.AdcsFile.Visibility = if ($Result.LocalFile) { 'Visible' } else { 'Collapsed' }
    if ($Result.LocalFile) {
        # The file decides on its own, with or without this consent.
        Set-SetupState 'State' 'Wait' 'Limited by a local file'
        $controls.AdcsFile.Text = 'Only the CAs and templates in adcs-operations.json on this computer. The setting here counts once that file is removed: ' + $(if ($Result.Allowed) { 'allowed.' } elseif ($Result['Unread']) { 'it can''t be read now.' } else { 'not allowed.' })
    }
    # Applied: the change itself is confirmed and only its log entry is missing.
    if ($Result['Message']) { Set-SetupStatus $Result.Message $(if ($Result['Applied']) { 'Wait' } else { 'Error' }) }
    elseif ($Result['Unread']) { Set-SetupStatus 'The saved permission could not be read. To withdraw it, choose Stop allowing.' 'Error' }
    elseif ($Result.LocalFile -and $Result['Changed']) { Set-SetupStatus 'Setting saved. The local file still decides which requests are allowed.' 'Ok' }
    elseif ($Result['Changed'] -ceq 'Allowed') { Set-SetupStatus 'Certificate requests allowed. VERNIMP shows it after the next contact with the agent.' 'Ok' }
    elseif ($Result['Changed'] -ceq 'Revoked') { Set-SetupStatus 'Certificate requests are no longer allowed.' 'Ok' }
}

function Show-SetupFile([string] $Name, [string] $Path) {
    $controls.FileName.Text = $Name
    $controls.File.Text = $Path
    [Windows.Automation.AutomationProperties]::SetName($controls.File, $Name)
    $controls.FileRow.Visibility = 'Visible'
}

# What a page offers ends with the page. A press that comes late, or from a program that held the button, starts nothing.
function Clear-SetupOffer {
    $state.Next = ''; $state.Permission = ''; $state.Stop = ''; $state.Other = ''; $state.Delivery = ''
    $state.Release = $null; $state.CanReview = $false
}

function Set-SetupResult($Result) {
    $state.Busy = $false
    Set-SetupProgress $false
    $controls.CloseSetup.IsEnabled = $true
    foreach ($name in $panels) { $controls[$name].IsEnabled = $true }
    Set-SetupStatus ''
    $focus = ''
    # What happened to the tray stays true on the page after the confirmation.
    if ($Result['Tray']) { $state.Tray = $Result }
    $new = $Result.Step -notin @('Server', 'Correct', 'Pending')
    if ($new) {
        # Every page starts from the same state. These three stay on the page that is open.
        foreach ($name in $panels) { $controls[$name].Visibility = 'Collapsed' }
        $state.ExitCode = 1602
        $watch.Stop()
        Clear-SetupOffer
        $state.CanReview = !$installedPage -and !$Result['Fresh'] -and ($Result['CanReview'] -or $Result.Step -cin @('Unreadable','Return','Again','Adcs','Ldaps','Delivery','Update','Review'))
        # Keep the choice in reach even with two complete root fingerprints or a waiting request to compare.
        if (!$installedPage -and $Result.Step -cin @('Other','Waiting')) { $state.Other = 'ShowRelease' }
        $controls.ShowRelease.Visibility = if ($state.CanReview) { 'Visible' } else { 'Collapsed' }
        $controls.Release.Visibility = 'Collapsed'
        Set-SetupState 'State' '' ''
        Set-SetupText $controls.Intro ''
        $controls.Action.Visibility = 'Visible'
        $controls.CloseSetup.Content = 'Cancel'
        $controls.Page.ScrollToTop()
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
            Set-SetupText $controls.Intro 'The name of this file doesn''t say which server it belongs to. In VERNIMP, open **Systems**, **Agents** and choose **Install an agent**. It shows both values.'
            $controls.Ask.Visibility = 'Visible'
            $controls.Action.Content = 'Continue'
            if ($Result['Message']) { Set-SetupStatus $Result.Message 'Error' }
            $focus = if ($Result['Field'] -ceq 'Fingerprint') { 'Fingerprint' } else { 'Address' }
        }
        'Connect' {
            $state.Next = 'Enrol'
            $state.Server = $Result.Server
            $controls.Heading.Text = 'Connect this computer'
            Set-SetupState 'State' 'Wait' 'Compare the address and root certificate'
            Set-SetupText $controls.Intro 'Windows and administrator rights checked. In **Systems**, **Agents**, **Install an agent**, compare the address and all 64 root digits. If either differs, cancel and download setup again. No request has been sent.'
            if ($Result['Destination']) {
                $version = if ($Result['Version']) { ' ' + $Result.Version } else { '' }
                $disk = if ($Result['SpaceChecked']) { ' Space checked for the program.' } else { '' }
                Set-SetupText $controls.Advice ("Agent$version installs a Windows service in $($Result.Destination). Data stays in $($Result.Data).$disk Outbound HTTPS only. New computers start in **Inspect only**.")
            }
            if ($Result.Server['ClockWarning']) { Set-SetupStatus 'The reported times differ by more than five minutes. Check both clocks before asking to join.' 'Wait' }
            $controls.Connect.Visibility = 'Visible'
            $controls.ServerName.Text = $Result.Name
            $controls.ConfiguredUrl.Text = Format-SetupAddress $Result.Server.ServerUrl
            $controls.ConfiguredRoot.Text = Format-SetupFingerprint $Result.Server.Fingerprint
            # The comparison is always made anew, by a person.
            $controls.RootConfirmed.IsChecked = $false
            $controls.Optional.IsExpanded = $controls.CertificateRequests.IsChecked -or $controls.Code.SecurePassword.Length -gt 0
            if ($Result['Aside']) { Show-SetupFile 'Former agent' $Result.Aside }
            $focus = 'RootConfirmed'
        }
        'Correct' {
            Set-SetupStatus $Result.Message 'Error'
            if ($Result['Field'] -ceq 'Code' -or $controls.CertificateRequests.IsChecked) { $controls.Optional.IsExpanded = $true }
            if ($Result['Field']) { $focus = $Result.Field }
        }
        'Space' {
            $state.Next = 'Check'
            $controls.Heading.Text = 'Free space for the agent'
            Set-SetupState 'State' 'Error' 'Not enough space'
            Set-SetupText $controls.Intro $Result.Message
            $controls.Action.Content = 'Try again'
        }
        'Unreachable' {
            $state.Next = 'Check'
            $controls.Heading.Text = 'No settings from the VERNIMP server'
            Set-SetupState 'State' 'Error' 'Not connected'
            Set-SetupText $controls.Intro $Result.Message
            $controls.Action.Content = 'Try again'
        }
        'Again' {
            $state.Next = 'SetAside'
            $state.Key = $Result.Key
            $state.Records = $Result.Records
            $controls.Heading.Text = 'Connect this computer again?'
            Set-SetupState 'State' 'Error' 'Not accepted by the server now'
            Set-SetupText $controls.Intro ('The computer was removed in VERNIMP, its request was rejected or expired, or its customer is suspended. ' + $(
                if ($Result.Service -ceq 'Missing' -and $Result.Stuck) { 'The service of the agent is missing, and setup can''t install it again because of what is unfinished below. So choose **Connect again** now, also if only its customer is suspended. This computer can then ask to join as soon as the customer is active.' }
                else { 'If only its customer is suspended, choose **Cancel**' + $(switch ($Result.Service) {
                    'Running' { '. The agent continues by itself when the customer is active again.' }
                    'Stopped' { '. The service of the agent is stopped: start **VERNIMP Agent** in Windows Services. Then the agent continues by itself when the customer is active again.' }
                    'Disabled' { '. The service of the agent is disabled: set **VERNIMP Agent** to **Automatic** in Windows Services and start it. Then the agent continues by itself when the customer is active again.' }
                    default { ', and run setup again when the customer is active again.' }
                }) }))
            Show-SetupFacts $Result
            Set-SetupText $controls.Advice (@(
                if ($Result.Open) { "**Unfinished on this computer.** The new agent does not continue it, so check it yourself:`n`n" + $Result.Open.Replace("`n", "`n`n") }
                'If you connect again, this computer joins as a new one, and an administrator confirms it in VERNIMP under **Systems**, **Agents**. What was allowed on this computer has to be allowed again.'
                'The records and the key of the former agent stay on this computer. Certificates in use stay as they are.'
            ) -join "`n`n")
            if ($Result['Message']) { Set-SetupStatus $Result.Message 'Error' }
            elseif ($Result.Open) { Set-SetupStatus 'The agent left something unfinished. Read what to check before you connect again.' 'Wait' }
            $controls.Action.Content = 'Connect again'
        }
        { $_ -cin @('Other', 'Unreadable') } {
            # Whose agent this is, setup can't know. It removes nothing.
            $state.Next = 'Check'
            $state.ExitCode = 2
            Set-SetupState 'State' 'Error' 'Nothing was changed'
            if ($Result.Step -ceq 'Unreadable') {
                $controls.Heading.Text = 'The identity of the agent can''t be read'
                Set-SetupText $controls.Intro 'Setup can''t tell which server the agent on this computer belongs to.'
                Show-SetupFile 'File' $Result.File
                Set-SetupText $controls.Advice (@(
                    'The file can be in use for a moment, so choose **Check again** first. If that doesn''t help, restore it from a backup of this computer.'
                    'If the file is damaged and there is no backup, choose **Review removal**. Setup checks for unfinished work before you decide.'
                ) -join ([Environment]::NewLine + [Environment]::NewLine))
            } else {
                $controls.Heading.Text = 'The agent trusts another root certificate'
                Set-SetupText $controls.Intro 'The agent on this computer trusts another root certificate than this setup.'
                $controls.AgentAddress.Text = Format-SetupAddress $Result.Address
                $controls.AgentRoot.Text = Format-SetupFingerprint $Result.Root
                $controls.SetupAddress.Text = Format-SetupAddress $Result.Server.ServerUrl
                $controls.SetupRoot.Text = Format-SetupFingerprint $Result.Server.Fingerprint
                $controls.Roots.Visibility = 'Visible'
                Set-SetupText $controls.Advice (@(
                    $(switch ($Result.Agent) {
                        'Service' { 'If the agent belongs to the server or customer of this setup, it takes the new root by itself while it runs and has contact. Check in Windows Services that VERNIMP Agent runs, and in VERNIMP under **Systems**, **Agents** that this computer has contact. Run this setup again later.' }
                        'Task' { 'The agent has asked its server to join, but its Windows service isn''t installed yet. To finish, confirm this computer there under **Agents**, then open the setup of that server again and choose **Install service**. To cancel, reject the request there.' }
                        default { 'The agent was uninstalled. Only an agent that runs can take a new root, so what is left of it can''t be used with the server of this setup.' }
                    })
                    'To join another server, choose **Review removal**. Setup checks this agent before you decide whether to release it.'
                ) -join ([Environment]::NewLine + [Environment]::NewLine))
            }
            $controls.Action.Content = 'Check again'
            $controls.CloseSetup.Content = 'Close'
        }
        { $_ -cin @('Release','ConfirmRelease') } {
            $item = $Result.Release
            $state.Release = $item
            $controls.Heading.Text = if ($item.Moved) { 'Finish removing the agent?' } else { 'Release this computer?' }
            $controls.Action.Visibility = 'Collapsed'
            if ($item.Unreadable) {
                Set-SetupState 'State' 'Error' 'The identity file is damaged'
                Show-SetupFile 'identity.json SHA-256' (Format-SetupFingerprint $item.Digest)
                if (!$item.Second) {
                    $state.Next = 'ConfirmRelease'
                    $controls.Action.Content = 'Continue'
                    $controls.Action.Visibility = 'Visible'
                    Set-SetupText $controls.Intro 'Setup cannot identify the server. If you have a backup of **identity.json**, cancel and restore it first. Otherwise, continue to confirm removal of this identity.'
                } else {
                    $controls.Heading.Text = 'Remove the damaged identity?'
                    Set-SetupText $controls.Intro 'The server is unknown. Releasing this computer permanently removes the damaged identity. To use this computer again, an administrator must confirm a new request.'
                }
            } else {
                Set-SetupState 'State' 'Wait' 'No unfinished changes found'
                Set-SetupText $controls.Intro 'This computer will lose access to the server. To reconnect, an administrator must confirm a new request.'
                Show-SetupFacts $item
            }
            if ($item.Fingerprint) {
                $controls.Key.Text = Format-SetupFingerprint $item.Fingerprint
                $controls.FullKey.IsExpanded = $true
                $controls.ServiceStep.Visibility = 'Collapsed'
                $controls.Review.Visibility = 'Visible'
            }
            Set-SetupText $controls.Advice (@(
                $(if ($item.Present) { 'Setup removes the agent, its key and sign-in certificate, local permissions and delivery records.' }
                  else { 'Setup removes the agent, its local permissions and delivery records. This step leaves any remaining Windows keys and certificates in place.' })
                'Certificates in use and their settings stay. The entry under **Systems**, **Agents** stays until an administrator removes it there.'
            ) -join ([Environment]::NewLine + [Environment]::NewLine))
            if (!$state.Next) { $controls.Release.Visibility = 'Visible' }
        }
        'ReleaseBlocked' {
            $state.Next = 'Check'
            $state.ExitCode = 2
            $controls.Heading.Text = 'The agent could not be released'
            Set-SetupState 'State' 'Error' 'Needs attention'
            Set-SetupText $controls.Intro $Result.Message
            $controls.Action.Content = 'Check again'
            $controls.CloseSetup.Content = 'Close'
        }
        'Released' {
            $state.Next = 'Check'
            $state.ExitCode = 0
            $controls.Heading.Text = 'This computer is ready to connect'
            Set-SetupState 'State' 'Ok' 'Agent removed'
            Set-SetupText $controls.Intro 'Certificates in use and their settings are unchanged. Remove the old entry in VERNIMP under **Systems**, **Agents** when you no longer need it.'
            if ($Result['Message']) { Show-SetupFile 'Windows keys' $Result.Message }
            $controls.Action.Content = 'Connect...'
            $controls.CloseSetup.Content = 'Close'
        }
        'Return' {
            $state.Next = 'Return'
            $controls.Heading.Text = 'Install the agent again'
            Set-SetupText $controls.Intro 'The agent was uninstalled, but this computer kept its access to the server. Setup installs the agent with that access. To use another server, download the agent there and run that setup.'
            Show-SetupFacts $Result
            $controls.Action.Content = 'Install agent'
        }
        'Review' {
            $state.Next = 'Install'
            Show-SetupIdentity $Result (!$Result['Adoption'])
            if ($Result['Adoption']) {
                # Reached when the request was sent but the service did not install, or when setup
                # is reopened for such a request. No second request is sent from here.
                $controls.Heading.Text = 'Request sent'
                Set-SetupState 'State' 'Wait' 'Windows service not installed yet'
                Set-SetupText $controls.Intro 'The request reached the server. Install the Windows service now. It finishes setup in the background once an administrator confirms this computer in VERNIMP under **Systems**, **Agents**.'
                $controls.Checked.Visibility = 'Collapsed'
                if ($Result['ServiceFailed']) { Set-SetupStatus $Result.ServiceFailed 'Error' }
            } else {
                $controls.Heading.Text = 'Confirm this computer in VERNIMP'
                Set-SetupState 'State' 'Wait' 'Waiting for approval'
                Set-SetupText $controls.Intro 'In VERNIMP, open **Systems**, **Agents** and choose **Compare and confirm** for this computer. Check its DNS name and source IP. Enter the full key fingerprint below in the console. Stop if it differs. After confirmation, return here and choose **Install service**.'
                $controls.Checked.Visibility = 'Visible'
                $controls.Checked.IsChecked = $false
                $controls.ServiceStep.Visibility = 'Visible'
            }
            $controls.Action.Content = 'Install service'
            $controls.CloseSetup.Content = 'Finish later'
        }
        'Submitted' {
            # Like unattended setup: the service is installed and claims in the background.
            $state.ExitCode = 0
            Show-SetupIdentity $Result
            if ($Result['Sent']) {
                $controls.Heading.Text = 'Confirm this computer in VERNIMP'
                Set-SetupState 'State' 'Wait' 'Waiting for approval'
                Set-SetupText $controls.Intro ($confirmIn + $mayClose)
            } else {
                $controls.Heading.Text = 'The request may have been sent'
                Set-SetupState 'State' 'Wait' 'No answer from the server'
                Set-SetupText $controls.Intro 'The Windows service is installed and keeps trying with the saved request. Look for this computer in VERNIMP under **Systems**, **Agents**. Do not run setup again or send a second request.'
            }
            Show-SetupTray $Result
            Show-SetupDcNote $(if ($Result['DomainController']) { $dcLater })
            Watch-SetupIdentity $Result
            $controls.Action.Visibility = 'Collapsed'
            $controls.CloseSetup.Content = 'Close'
        }
        'Pending' {
            Set-SetupStatus 'The agent is still waiting for its identity. Check that this computer is confirmed in VERNIMP under Systems, Agents, then choose Install service again in a few seconds. No new code is needed.' 'Wait'
        }
        'Waiting' {
            # The service is installed, by unattended setup or by this one before. Nothing to do here except compare.
            $state.ExitCode = 0
            Show-SetupIdentity $Result
            $controls.Heading.Text = 'Confirm this computer in VERNIMP'
            Set-SetupState 'State' 'Wait' 'Waiting for approval'
            Set-SetupText $controls.Intro ($confirmIn + $mayClose)
            if ($state.Tray) { Show-SetupTray $state.Tray }
            Watch-SetupIdentity $Result
            Show-SetupDcNote $(if ($Result['DomainController']) { $dcLater })
            $controls.Action.Visibility = 'Collapsed'
            $controls.CloseSetup.Content = 'Close'
            if ($Result['Update']) {
                # Optional. Closing keeps the request and the installed version.
                $installed = if ($Result.Update.From) { 'version ' + $Result.Update.From } else { 'an older version' }
                Set-SetupText $controls.Intro ($confirmIn + ' This setup has version ' + $Result.Update.To + ' of the agent, and ' + $installed + ' is installed. **Update agent** installs it now. This computer keeps its request either way.' + $mayClose)
                $state.Next = 'Update'
                $controls.Action.Content = 'Update agent'
                $controls.Action.Visibility = 'Visible'
            }
        }
        'Update' {
            $state.Next = 'Update'
            $controls.Heading.Text = 'Update the agent on this computer'
            # The first agents carry no version in the file.
            $installed = if ($Result.From) { 'Version ' + $Result.From } else { 'An older version' }
            Set-SetupText $controls.Intro ($installed + ' of the VERNIMP Agent is installed. This setup has version ' + $Result.To + '. The agent stops for a moment. This computer keeps its identity and what VERNIMP may do on it.')
            $controls.Action.Content = 'Update agent'
        }
        { $_ -cin @('Ldaps', 'Adcs', 'Delivery') } {
            $state.ExitCode = 0
            # What a decision on this page is about.
            $state.Key = [string]$Result['Key']
            # The first LDAPS setup rests on deliveries. The way to the decision about them is here.
            if ($_ -ceq 'Ldaps') { $state.Delivery = 'ShowDelivery' }
            Show-SetupFacts $Result
            switch -CaseSensitive ($_) { 'Ldaps' { Show-SetupLdaps $Result } 'Adcs' { Show-SetupAdcs $Result } 'Delivery' { Show-SetupDelivery $Result } }
            # The other page about this computer is one button away.
            if (!$installedPage) { $state.Other = [string]$Result['Other'] }
            $controls.Action.Visibility = 'Collapsed'
            $controls.CloseSetup.Content = 'Close'
        }
        default {
            $controls.Action.Visibility = 'Collapsed'
            $controls.CloseSetup.Content = 'Close'
            if ($Result.Step -eq 'Done') {
                $state.ExitCode = 0
                $controls.Heading.Text = 'The agent is installed'
                Set-SetupState 'State' 'Ok' 'Installed'
                if ($Result['Known']) {
                    Set-SetupText $controls.Intro 'The VERNIMP server answered and knows this computer. Its latest contact is shown in VERNIMP under **Systems**, **Agents**. After first contact, open the computer and choose **Inspect now**. New computers start in **Inspect only**. Choose **Allow delivery** separately when ready.'
                } else {
                    Set-SetupText $controls.Intro 'Setup could not confirm the connection yet. In VERNIMP, open **Systems**, **Agents** and check the latest contact of this computer. The agent keeps trying by itself.'
                }
                Show-SetupTray $(if ($state.Tray) { $state.Tray } else { $Result })
                if ($Result['Delivery']) {
                    $state.Other = 'ShowDelivery'
                    Show-SetupDcNote $(if ($Result.Delivery -ceq 'Stopped') { 'Delivery to Windows services is stopped on this computer, LDAPS included. If VERNIMP is to renew the LDAPS certificate, choose **Delivery...** and allow it there.' }
                        else { $dcConsole + ' Or choose **Delivery...** to decide on this computer.' })
                } else { Show-SetupDcNote '' }
            } elseif ($installedPage) {
                # The last write may have succeeded. Only offer a fresh read.
                $state.ExitCode = 2
                $controls.Heading.Text = 'Certificate requests to AD CS'
                Set-SetupState 'State' 'Error' 'Setting unknown'
                Set-SetupText $controls.Intro $Result.Message
                $state.Next = 'ShowAdcs'
                $controls.Action.Content = 'Check again'
                $controls.Action.Visibility = 'Visible'
            } else {
                $state.ExitCode = 2
                $controls.Heading.Text = 'Setup needs attention'
                Set-SetupState 'State' 'Error' 'Not finished'
                Set-SetupText $controls.Intro $Result.Message
                Set-SetupText $controls.Advice 'If installation started, check %ProgramData%\VERNIMP-Worker\agent-install.log. For support, share the failed step and message only. Keep codes, keys and tokens private.'
            }
        }
    }
    if ($Result['Updated']) { Set-SetupStatus ('The agent was updated to version ' + $Result.Updated + '.') 'Ok' }
    # Enter answers only what is asked for on the page. What changes this computer needs a move to its button.
    $controls.Action.IsDefault = $Result.Step -cin @('Ask', 'Connect')
    # On the last page there is nothing left to change, so Enter closes it.
    $controls.CloseSetup.IsDefault = $Result.Step -ceq 'Done'
    Update-SetupAction
    foreach ($name in $permissions) { $controls[$name].Visibility = if ($name -cin @($state.Permission, $state.Stop)) { 'Visible' } else { 'Collapsed' } }
    $controls.Other.Visibility = if ($state.Other) { 'Visible' } else { 'Collapsed' }
    $controls.Other.Content = switch -CaseSensitive ($state.Other) { 'ShowAdcs' { 'Certificate requests...' } 'ShowLdaps' { 'First LDAPS setup...' } 'ShowDelivery' { 'Delivery...' } 'ShowRelease' { 'Review removal...' } }
    # One accent button at a time. Without another one it is Close.
    $main = $controls.Action.Visibility -eq 'Visible' -or $state.Permission -clike 'Allow*'
    $controls.CloseSetup.Style = $window.FindResource($(if ($main) { 'Secondary' } else { 'Primary' }))
    # Without a field to fill in, the focus goes to what the step says: its message, or the name of the page.
    # Neither does anything, so an Enter that comes late or twice changes nothing. A screen reader reads it.
    if (!$focus) { $focus = if ($controls.Status.Text) { 'Status' } else { 'Heading' } }
    $window.UpdateLayout()
    [void]$controls[$focus].Focus()
    # Above a message that has just appeared.
    if ($focus -cne 'Status') { $controls[$focus].BringIntoView() }
    if ($new -and $focus -cne 'Heading') { Send-SetupNotice $controls.Heading }
    $state.Shown = [Environment]::TickCount
}

function Close-SetupStep {
    $timer.Stop()
    if ($state['Pipeline']) { $state.Pipeline.Dispose(); $state.Pipeline = $null }
    if ($state['Runspace']) { $state.Runspace.Dispose(); $state.Runspace = $null }
    if ($state.Fields['Code']) { $state.Fields.Code.Dispose() }
    $state.Fields.Clear()
}

function Start-SetupStep([string] $Phase) {
    if ($state.Busy -or !$Phase) { return }
    if ($installedPage -and $Phase -cnotin @('ShowAdcs','AllowAdcs','RevokeAdcs')) { return }
    $state.Phase = $Phase
    $state.Busy = $true
    Set-SetupProgress $true
    Update-SetupAction
    $controls.CloseSetup.IsEnabled = $false
    foreach ($name in $panels) { $controls[$name].IsEnabled = $false }
    # Every phase gets the server that the first one found, and compares it with the agent again.
    $state.Fields = @{ Server = $state.Server }
    if ($installedPage) { $state.Fields.InstalledAdcs = $true }
    if ($Phase -cin $permissions) { $state.Fields.Key = $state.Key } # of the agent on the page
    if ($Phase -ceq 'Look') { $state.Fields.Key = $state.Watch.Key }
    if ($Phase -eq 'Server') {
        if ($controls.Ask.Visibility -eq 'Visible') { $state.Fields.Address = $controls.Address.Text; $state.Fields.Fingerprint = $controls.Fingerprint.Text }
        if ($Program) { $state.Fields.Program = $Program }
        if ($SetupFile) { $state.Fields.SetupFile = $SetupFile }
    } elseif ($Phase -in @('Check', 'Look')) {
        Set-SetupStatus 'Checking this computer...'
    } elseif ($Phase -eq 'Enrol') {
        Set-SetupStatus $(if ($controls.Code.SecurePassword.Length -gt 0) { 'Checking the root certificate and connecting...' } else { 'Checking the root certificate and sending the request...' })
        # The server shown read-only. Steps uses only the root it wrote.
        $state.Fields.RootConfirmed = [bool]$controls.RootConfirmed.IsChecked
        $state.Fields.Name = $controls.ServerName.Text
        $state.Fields.Code = $controls.Code.SecurePassword
        $state.Fields.CertificateRequests = [bool]$controls.CertificateRequests.IsChecked
        $controls.Code.Clear()
    } elseif ($Phase -eq 'Install') {
        Set-SetupStatus 'Checking activation before installing the Windows service...'
        $state.Fields.Key = $state.Key # of the request on the page
    } elseif ($Phase -cin @('ShowRelease','ConfirmRelease','Release')) {
        if ($Phase -cne 'ShowRelease') { $state.Fields.Release = $state.Release }
        Set-SetupStatus $(if ($Phase -ceq 'Release') { 'Checking the identity and removing the agent...' } else { 'Checking the agent and unfinished changes...' })
    } elseif ($Phase -eq 'SetAside') {
        Set-SetupStatus 'Setting the former agent aside. This can take a minute...'
        $state.Fields.Key = $state.Key # of the agent on the page
        $state.Fields.Records = $state.Records # what the page said about it was read from these
    } elseif ($Phase -eq 'Return') {
        Set-SetupStatus 'Installing the agent...'
    } elseif ($Phase -eq 'Update') {
        Set-SetupStatus 'Updating the agent. This can take two minutes...'
    } elseif ($Phase -in @('ShowLdaps', 'ShowAdcs', 'ShowDelivery')) {
        Set-SetupStatus 'Reading what is allowed on this computer...'
    } elseif ($Phase -eq 'AllowLdaps') {
        Set-SetupStatus 'Saving the local consent...'
        $state.Fields.Confirmation = $controls.LdapsConfirmation.Text
        $controls.LdapsConfirmation.Clear()
    } elseif ($Phase -eq 'RevokeLdaps') {
        Set-SetupStatus 'Revoking the local consent...'
    } elseif ($Phase -eq 'AllowDelivery') {
        Set-SetupStatus 'Allowing delivery...'
        $state.Fields.Confirmation = $controls.DeliveryConfirmation.Text
        $controls.DeliveryConfirmation.Clear()
    } elseif ($Phase -eq 'RevokeDelivery') {
        Set-SetupStatus 'Stopping delivery...'
    } elseif ($Phase -in @('AllowAdcs', 'RevokeAdcs')) {
        $state.Fields.Seen = $state.Seen
        Set-SetupStatus 'Saving the setting...'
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
        Set-SetupResult (Get-SetupUnexpected)
    }
}

function Get-SetupUnexpected {
    $message = if ($state.Phase -ceq 'ShowAdcs') {
        if ($installedPage) { 'The agent could not read the AD CS setting. Wait a moment, then choose Check again.' }
        else { 'Setup could not read the AD CS setting. Nothing was changed. Run setup again.' }
    } elseif ($installedPage) {
        'The agent could not confirm the change. Choose Check again to read the current setting.'
    } else { 'Setup could not verify the outcome. Review the agent status in Agents and Windows Services before trying again.' }
    return @{ Step = 'Failure'; Message = $message }
}
function Complete-SetupStep {
    if (!$state.Handle.IsCompleted) { return }
    try {
        $all = $state.Pipeline.EndInvoke($state.Handle)
        $result = if ($all.Count -eq 1 -and $all[0] -is [hashtable]) { $all[0] } else { Get-SetupUnexpected }
    } catch { $result = Get-SetupUnexpected }
    finally { Close-SetupStep }
    Set-SetupResult $result
}
$timer.Add_Tick({ Complete-SetupStep })
$watch.Add_Tick({ Test-SetupWatch })
# After a refused value Enter answers again once something was changed.
$edited = { $controls.Action.IsDefault = $state.Next -ceq 'Enrol'; Update-SetupAction }
$controls.RootConfirmed.Add_Checked({
    if ($state.Next -ceq 'Enrol') { Set-SetupState 'State' 'Ok' 'You confirmed the address and root certificate' }
})
$controls.RootConfirmed.Add_Unchecked({
    if ($state.Next -ceq 'Enrol') { Set-SetupState 'State' 'Wait' 'Compare the address and root certificate' }
})
$controls.Code.Add_PasswordChanged($edited)
foreach ($box in @($controls.RootConfirmed, $controls.CertificateRequests)) { $box.Add_Checked($edited); $box.Add_Unchecked($edited) }
$controls.ServerName.Add_TextChanged($edited)
$controls.Checked.Add_Checked({ Update-SetupAction }); $controls.Checked.Add_Unchecked({ Update-SetupAction })
$controls.Action.Add_Click({ Start-SetupStep $state.Next })
$controls.Other.Add_Click({ Start-SetupStep $state.Other })
$controls.ShowRelease.Add_Click({ if ($state.CanReview) { Start-SetupStep 'ShowRelease' } })
$controls.Release.Add_Click({ if ($state.Release -and !$state.Next) { Start-SetupStep 'Release' } })
$controls.ShowDelivery.Add_Click({ Start-SetupStep $state.Delivery })
foreach ($name in $permissions) { $controls[$name].Add_Click({ param($sender) if ($sender.Name -cin @($state.Permission, $state.Stop)) { Start-SetupStep $sender.Name } }) }
# Only the exact word enables a consent; nothing is preselected or remembered.
foreach ($name in @('LdapsConfirmation', 'DeliveryConfirmation')) { $controls[$name].Add_TextChanged({ Update-SetupAction }) }
# A double click is one answer, and the page can change under the pointer after the first click. No button takes the second.
$window.Add_PreviewMouseLeftButtonDown({
    param($sender, $eventArgs)
    if ($eventArgs.ClickCount -lt 2) { return }
    $part = $eventArgs.OriginalSource
    while ($part -is [Windows.Media.Visual] -and $part -isnot [Windows.Controls.Button]) { $part = [Windows.Media.VisualTreeHelper]::GetParent($part) }
    $eventArgs.Handled = $part -is [Windows.Controls.Button]
})
# The same for Enter that is held down, or that was pressed before the page was there and waited for it. The minute
# lets a press through when the clock of Windows starts again from its lowest value, after 25 days.
$window.Add_PreviewKeyDown({
    param($sender, $eventArgs)
    $early = [long]$state.Shown - $eventArgs.Timestamp
    if ($eventArgs.Key -eq 'Return' -and ($eventArgs.IsRepeat -or ($early -gt 0 -and $early -lt 60000))) { $eventArgs.Handled = $true }
})
# A fingerprint is shown in groups and copied without them.
foreach ($name in @('ConfiguredRoot', 'Key', 'AgentRoot', 'SetupRoot')) {
    [Windows.DataObject]::AddCopyingHandler($controls[$name], [Windows.DataObjectCopyingEventHandler] {
        param($sender, $eventArgs)
        $text = $sender.SelectedText -creplace '(?<=[0-9a-f])\s+(?=[0-9a-f])', ''
        foreach ($format in @([Windows.DataFormats]::UnicodeText, [Windows.DataFormats]::Text)) { $eventArgs.DataObject.SetData($format, $text) }
    })
}
# What gets the focus is scrolled into view whole: with the ring around it, and a field with its label.
# A field asks again for the line in it when somebody types. That also shows the whole field.
$controls.Page.Content.AddHandler([Windows.FrameworkElement]::RequestBringIntoViewEvent, [Windows.RequestBringIntoViewEventHandler] {
    param($sender, $eventArgs)
    $target = $eventArgs.TargetObject
    # The request below starts above its target. It goes on to the page.
    if ($target -isnot [Windows.FrameworkElement] -or (!$eventArgs.TargetRect.IsEmpty -and $eventArgs.TargetRect.Y -lt 0)) { return }
    while ($target.TemplatedParent -is [Windows.FrameworkElement]) { $target = $target.TemplatedParent }
    $field = ($target -is [Windows.Controls.TextBox] -and !$target.IsReadOnly) -or $target -is [Windows.Controls.PasswordBox]
    if (!$field -and !$eventArgs.TargetRect.IsEmpty) { return }
    $eventArgs.Handled = $true
    $above = if ($field) { 32 * $state.Scale } else { 12 }
    $target.BringIntoView([Windows.Rect]::new(0, -$above, 1, $target.ActualHeight + $above + 12))
})
# Colours and text size follow Windows, also when they were changed while setup was open.
$window.Add_SourceInitialized({ Set-SetupAppearance $window })
$window.Add_Activated({ Set-SetupAppearance $window; Set-SetupLayout $window $window.ActualWidth $window.ActualHeight })
$window.Add_SizeChanged({ Set-SetupLayout $window $window.ActualWidth $window.ActualHeight })
$window.Add_Closing({ param($sender, $eventArgs) $eventArgs.Cancel = $state.Busy })
$window.Add_Closed({ $watch.Stop(); Clear-SetupOffer })
$window.Add_ContentRendered({ if ($installedPage) { Start-SetupStep 'ShowAdcs' } else { Start-SetupStep 'Server' } })
[void]$window.ShowDialog()
$controls.Code.Clear()
exit $state.ExitCode
