#Requires -Version 5.1
# How the interactive setup looks and how it stays usable: appearance, text size, small windows, states and copying.
# No enrolment, registry change, service, network or clipboard. What needs a real window has it on a desktop of its own.
BeforeAll { Set-StrictMode -Version 3 }
Describe 'Setup wizard: look and use' {
    BeforeAll {
        $setup = [IO.Path]::GetFullPath("$PSScriptRoot/../setup")
        $web = [IO.Path]::GetFullPath("$PSScriptRoot/../../../web")
        $gui = [IO.File]::ReadAllText("$setup/Wizard.ps1")
        . "$PSScriptRoot/SetupDesktop.ps1"
        $state = [Management.Automation.Language.Parser]::ParseFile([IO.Path]::GetFullPath("$PSScriptRoot/../State.ps1"), [ref]$null, [ref]$null)
        # The texts that a person really reads before allowing something.
        $warnings = @($state.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -cin @('Get-WorkerEnrollmentWarning', 'Get-WorkerInitializeWarning') }, $false) | ForEach-Object { $_.Extent.Text }) -join [Environment]::NewLine
        $warnings | Should -Match 'Get-WorkerInitializeWarning'
        $script:case = 0
        # -Shown: in a real window, with keyboard focus and Windows' own layout.
        function Invoke-Wizard([string] $Exercise, [switch] $Shown) {
            $folder = Join-Path $TestDrive ('look' + (++$script:case))
            [void](New-Item -ItemType Directory $folder)
            Copy-Item -LiteralPath "$setup/Wizard.xaml", "$web/brand/icon-192.png" -Destination $folder
            [IO.File]::WriteAllText("$folder/Steps.ps1", "param(`$Phase)`nthrow 'not_used'")
            $start = $gui.IndexOf('$ErrorActionPreference')
            $end = $gui.IndexOf('[void]$window.ShowDialog()')
            $helpers = @'

$server = @{ ServerUrl = 'https://agents.example.test:8444/'; Fingerprint = '0123456789abcdef' * 4 }
$agent = @{ Name = 'dc01.example.test'; Address = $server.ServerUrl; Key = 'ab12' * 16 }
# Lays the page out as in a window of this size, without showing it.
function Set-View([string] $Look, [double] $Scale, [double] $Width, [double] $Height) {
    Set-SetupAppearance $window $Look $Scale
    Set-SetupLayout $window $Width $Height
    $page = $window.Content
    $window.Dispatcher.Invoke([Action]{}, 'ContextIdle')
    foreach ($less in 1, 0) { $page.InvalidateMeasure(); $page.Measure([Windows.Size]::new($Width - $less, $Height - $less)) }
    $page.Arrange([Windows.Rect]::new(0, 0, $Width, $Height)); $page.UpdateLayout()
    $window.Dispatcher.Invoke([Action]{}, 'ContextIdle')
}
function Get-Place($Control) { return $Control.TransformToAncestor($window.Content).TransformBounds([Windows.Rect]::new(0, 0, $Control.ActualWidth, $Control.ActualHeight)) }
# The three pages about a permission: Adcs, Ldaps or Delivery, allowed or not. Delivery is then stopped, unless More says otherwise.
function Get-Page([string] $Step, [bool] $Allowed, [hashtable] $More = @{}) {
    $page = @{ Step = $Step; Key = $agent.Key; Name = $agent.Name; Address = $agent.Address; Other = $(if ($Step -ceq 'Adcs' -or ($Step -ceq 'Delivery' -and $Allowed)) { 'ShowLdaps' } else { 'ShowAdcs' }) }
    $page += if ($Step -ceq 'Adcs') { @{ Allowed = $Allowed; LocalFile = $false; Warning = (Get-WorkerEnrollmentWarning) } }
        elseif ($Step -ceq 'Delivery') { @{ Allowed = $Allowed; Stopped = !$Allowed; LocalFile = $false; DomainController = $true } }
        else { @{ Until = $(if ($Allowed) { '2026-12-25T05:30:00.0000000Z' } else { '' }); Warning = (Get-WorkerInitializeWarning) } }
    foreach ($name in $More.Keys) { $page[$name] = $More[$name] }
    return $page
}
$pages = [ordered]@{
    Ask = { Set-SetupResult @{ Step = 'Ask' } }
    Connect = { Set-SetupResult @{ Step = 'Connect'; Name = $agent.Name; Server = $server } }
    Review = { Set-SetupResult (@{ Step = 'Review' } + $agent) }
    Waiting = { Set-SetupResult (@{ Step = 'Waiting'; Sent = $true; DomainController = $false } + $agent) }
    Adcs = { Set-SetupResult (Get-Page 'Adcs' $false) }
    AdcsAllowed = { Set-SetupResult (Get-Page 'Adcs' $true) }
    Ldaps = { Set-SetupResult (Get-Page 'Ldaps' $false) }
    LdapsAllowed = { Set-SetupResult (Get-Page 'Ldaps' $true) }
    Delivery = { Set-SetupResult (Get-Page 'Delivery' $false) }
    DeliveryAllowed = { Set-SetupResult (Get-Page 'Delivery' $true) }
    DeliveryConsole = { Set-SetupResult (Get-Page 'Delivery' $false @{ Stopped = $false; Other = 'ShowLdaps' }) }
    DeliveryServer = { Set-SetupResult (Get-Page 'Delivery' $false @{ Stopped = $false; Other = 'ShowAdcs'; DomainController = $false }) }
    DeliveryHeld = { Set-SetupResult (Get-Page 'Delivery' $false @{ Stopped = $false; Held = $true; Other = 'ShowLdaps' }) }
    Done = { Set-SetupResult @{ Step = 'Done'; Known = $true; Delivery = 'Console'; DomainController = $true; Tray = 'Started' } }
    Other = { Set-SetupResult @{ Step = 'Other'; Address = 'https://old.example.test:8444/'; Root = $agent.Key; Server = $server; Agent = 'Service' } }
    Release = { Set-SetupResult @{ Step = 'Release'; Release = @{ Name = $agent.Name; Address = $agent.Address; Fingerprint = $agent.Key; Moved = $false; Unreadable = $false; Present = $true } } }
    ConfirmRelease = { Set-SetupResult @{ Step = 'ConfirmRelease'; Release = @{ Digest = $agent.Key; Fingerprint = ''; Moved = $false; Unreadable = $true; Second = $true; Present = $false } } }
    ReleaseBlocked = { Set-SetupResult @{ Step = 'ReleaseBlocked'; Message = 'A certificate import is unfinished.' } }
    Released = { Set-SetupResult @{ Step = 'Released' } }
    Failure = { Set-SetupResult @{ Step = 'Failure'; Message = 'It did not finish.' } }
}
'@
            $real = @'

$script:look = 'Light'; $script:size = 1.0
function Get-SetupAppearance { return $script:look }
function Get-SetupTextScale { return $script:size }
function Wait-Window { $window.Dispatcher.Invoke([Action]{}, 'ApplicationIdle') }
function Set-Window([string] $Look, [double] $Scale, [double] $Width, [double] $Height) {
    $script:look = $Look; $script:size = $Scale
    Set-SetupAppearance $window
    $window.Width = $Width; $window.Height = $Height; Wait-Window
    Set-SetupLayout $window $window.ActualWidth $window.ActualHeight; Wait-Window
}
function Get-Box($Part) { return $Part.TransformToAncestor($window).TransformBounds([Windows.Rect]::new($Part.RenderSize)) }
function Get-Parts($Part) { $Part; for ($i = 0; $i -lt [Windows.Media.VisualTreeHelper]::GetChildrenCount($Part); $i++) { Get-Parts ([Windows.Media.VisualTreeHelper]::GetChild($Part, $i)) } }
# A key as Windows delivers it to this window. Held, it does not come up again and the next one is a repeat.
function Send-Key([Windows.Input.Key] $Key, [switch] $Held, [int] $At = [Environment]::TickCount) {
    foreach ($side in @('PreviewKeyDownEvent'; if (!$Held) { 'PreviewKeyUpEvent' })) {
        $press = [Windows.Input.KeyEventArgs]::new([Windows.Input.Keyboard]::PrimaryDevice, [Windows.PresentationSource]::FromVisual($window), $At, $Key)
        $press.RoutedEvent = [Windows.Input.Keyboard]::$side
        [void][Windows.Input.InputManager]::Current.ProcessInput($press)
    }
    Wait-Window
}
# Clicks at one place, as the messages that Windows sends for a mouse. WPF looks what is under the pointer only after it
# has drawn a page, so every click waits for that. Several are still one gesture, however slow the computer is: in this
# process the time for a double click is an hour.
Add-Type -Namespace Vernimp.Test -Name Mouse -MemberDefinition '[DllImport("user32.dll", SetLastError = true)] public static extern bool PostMessage(IntPtr window, int message, IntPtr keys, IntPtr place); [DllImport("user32.dll")] public static extern bool SetKeyboardState(byte[] keys);'
[Windows.Input.MouseDevice].GetField('_doubleClickDeltaTime', [Reflection.BindingFlags]'Instance,NonPublic').SetValue([Windows.Input.Mouse]::PrimaryDevice, 3600000)
function Send-Click([Windows.Point] $At, [int] $Times = 1) {
    $source = [Windows.PresentationSource]::FromVisual($window)
    $pixel = $source.CompositionTarget.TransformToDevice.Transform($At)
    $place = [IntPtr](([int]$pixel.Y -shl 16) -bor [int]$pixel.X)
    for ($i = 0; $i -lt $Times; $i++) { foreach ($message in 0x200, 0x201, 0x202) {
        # WPF also asks whether the left button is down. This says so to the thread of this window only.
        $keys = [byte[]]::new(256); $keys[1] = if ($message -eq 0x201) { 0x80 } else { 0 }; [void][Vernimp.Test.Mouse]::SetKeyboardState($keys)
        if (![Vernimp.Test.Mouse]::PostMessage($source.Handle, $message, [IntPtr][int]($message -eq 0x201), $place)) { throw 'no message' }
        Wait-Window
    } }
}
function Get-Middle($Part) { $box = Get-Box $Part; return [Windows.Point]::new($box.Left + $box.Width / 2, $box.Top + $box.Height / 2) }
$window.WindowStartupLocation = 'Manual'; $window.Left = 0; $window.Top = 0; $window.MaxWidth = 4000; $window.MaxHeight = 4000
# Busy until it is drawn, so that it does not start its own first check.
$state.Busy = $true; $window.Show(); [void]$window.Activate(); Wait-Window; $state.Busy = $false
# WPF shows the ring only to a person who last used the keyboard.
[void][Windows.Input.InputManager].GetProperty('MostRecentInputDevice').GetSetMethod($true).Invoke([Windows.Input.InputManager]::Current, @([Windows.Input.Keyboard]::PrimaryDevice))
'@
            if ($Shown) { $helpers += $real }
            [IO.File]::WriteAllText("$folder/UI.ps1", '$Program = $null; $SetupFile = $null' + [Environment]::NewLine + $warnings + [Environment]::NewLine + $gui.Substring($start, $end - $start) + $helpers +
                [Environment]::NewLine + 'try {' + [Environment]::NewLine + $Exercise + [Environment]::NewLine + "'success' } finally { `$state.Busy = `$false; `$window.Close() }")
            if ($Shown) { return Invoke-OnOwnDesktop "$folder/UI.ps1" }
            $rs = [RunspaceFactory]::CreateRunspace(); $ps = [PowerShell]::Create()
            try {
                $rs.ApartmentState = 'STA'; $rs.Open(); $ps.Runspace = $rs
                [void]$ps.AddCommand("$folder/UI.ps1")
                $out = $ps.Invoke()
                if ($ps.HadErrors) { throw ([string]$ps.Streams.Error[0]) }
                return $out
            } finally { $ps.Dispose(); $rs.Dispose() }
        }
    }

    It 'uses only colours that the console has, and only system colours with a contrast theme' {
        $rows = @(($gui.Substring($gui.IndexOf('Name            Light'), $gui.IndexOf("'@ -split '\r?\n'") - $gui.IndexOf('Name            Light')) -split '\r?\n', 2)[1] -split '\r?\n' | Where-Object { $_ } | ForEach-Object { , ($_ -split ' +') })
        $rows.Count | Should -BeGreaterThan 25
        $css = [IO.File]::ReadAllText("$web/static/theme.css") + [IO.File]::ReadAllText("$web/static/brand.css")
        Add-Type -AssemblyName PresentationFramework
        foreach ($row in $rows) {
            $row.Count | Should -Be 4
            # The console mixes the hover of the accent: 94 percent of it with white.
            foreach ($color in $row[1..2]) { $css.Contains($(if ($color -ceq '#bd525a') { 'color-mix(in srgb, #b9474f 94%, #ffffff)' } else { $color })) | Should -BeTrue -Because "$($row[0]) $color" }
            [Windows.SystemColors].GetProperty($row[3] + 'Color') | Should -Not -BeNullOrEmpty -Because $row[0]
        }
        foreach ($stop in @('#060c11 0%', '#11161d 50%', '#271f29 100%')) { $css.Contains($stop) | Should -BeTrue }
        # Every colour and size in the window is one of these keys, and no colour is written into it.
        $xaml = [IO.File]::ReadAllText("$setup/Wizard.xaml")
        $xaml | Should -Not -Match '"#[0-9A-Fa-f]{3,8}"'
    }

    It 'follows light, dark and contrast, also when Windows changes while setup is open' {
        Invoke-Wizard @'
$script:look = 'Light'; $script:size = 1.0
function Get-SetupAppearance { return $script:look }
function Get-SetupTextScale { return $script:size }
foreach ($case in @(@('Light', '#FFFFFFFF', '#FF293540', '#FFB9474F'), @('Dark', '#FF12161B', '#FFECEFF2', '#FFB9474F'),
    @('Contrast', [string][Windows.SystemColors]::WindowColor, [string][Windows.SystemColors]::WindowTextColor, [string][Windows.SystemColors]::HighlightColor), @('Light', '#FFFFFFFF', '#FF293540', '#FFB9474F'))) {
    $script:look = $case[0]
    Set-SetupAppearance $window
    if ([string]$window.Background.Color -cne $case[1] -or [string]$window.Foreground.Color -cne $case[2] -or [string]$window.Resources['Accent'].Color -cne $case[3]) { throw "colours: $($case[0])" }
}
$script:size = 1.5
Set-SetupAppearance $window
if ($window.FontSize -ne 21 -or $state.Scale -ne 1.5 -or $window.MinWidth -ne [Math]::Min(630, $window.MaxWidth)) { throw 'text size' }
# Every key that the window asks for exists.
$xaml = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Wizard.xaml'))
foreach ($key in [regex]::Matches($xaml, 'DynamicResource (\w+)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique) { if (!$window.Resources.Contains($key)) { throw "missing key: $key" } }
'@ | Should -BeExactly 'success'
    }

    It 'keeps every page reachable at a text size of 100, 150 and 225 percent and in the smallest window' {
        Invoke-Wizard @'
foreach ($name in $pages.Keys) {
    & $pages[$name]
    foreach ($scale in 1, 1.5, 2.25) {
        foreach ($size in @(@(624, 621), @(404, 321))) {
            Set-View 'Light' $scale $size[0] $size[1]
            $where = "$name, $scale, $($size[0])"
            # The buttons stay in the window, whole.
            foreach ($button in @($controls.CloseSetup, $controls.Action, $controls.Other, $controls.Release) + @($permissions | ForEach-Object { $controls[$_] })) {
                if ($button.Visibility -ne 'Visible') { continue }
                $place = Get-Place $button
                if ($place.Left -lt 0 -or $place.Top -lt 0 -or $place.Right -gt $size[0] -or $place.Bottom -gt $size[1] -or $place.Height -lt 40) { throw "button outside: $where" }
            }
            # What does not fit is scrolled, never cut off at the side.
            $page = $controls.Page
            if ($page.ViewportHeight -lt 20) { throw "no room for the page: $where" }
            if ($page.ExtentWidth -gt $page.ViewportWidth + 0.5) { throw "too wide: $where" }
            foreach ($field in 'ConfiguredRoot', 'MatchCode', 'LdapsConfirmation', 'DeliveryConfirmation', 'ShowDelivery') {
                $control = $controls[$field]
                if (!$control.IsDescendantOf($page.Content) -or $control.ActualWidth -eq 0) { continue }
                if ((Get-Place $control).Right -gt $size[0]) { throw "cut off: $field, $where" }
            }
        }
    }
}
'@ | Should -BeExactly 'success'
    }

    It 'shows connecting, waiting and what is allowed without scrolling at the normal size' {
        Invoke-Wizard @'
foreach ($name in 'Ask', 'Connect', 'Waiting', 'Adcs', 'AdcsAllowed', 'Done') {
    & $pages[$name]
    # The client area of a window of 640 by 660.
    Set-View 'Light' 1 624 621
    if ($controls.Page.ScrollableHeight -gt 0) { throw "$name scrolls by $($controls.Page.ScrollableHeight)" }
}
'@ | Should -BeExactly 'success'
    }

    It 'keeps removal away from fresh enrollment and offers it when reopening' {
        Invoke-Wizard @'
foreach ($fresh in $true, $false) {
    Set-SetupResult (@{ Step = 'Review'; Fresh = $fresh } + $agent)
    if (($controls.ShowRelease.Visibility -eq 'Visible') -eq $fresh -or $state.CanReview -eq $fresh) { throw "fresh review: $fresh" }
}
'@ | Should -BeExactly 'success'
    }

    It 'offers a new review after interrupted uninstall and clears it when a backup is required' {
        Invoke-Wizard @'
foreach ($look in 'Light','Dark') {
    foreach ($width in 390,1280,1920) {
        Set-SetupResult @{ Step = 'ReleaseBlocked'; CanReview = $true; Message = 'Program files remain in agent-code. Choose Review removal to finish removing the program and identity.' }
        Set-View $look 1 $width 844
        $review = $controls.ShowRelease
        if ($state.Next -cne 'Check' -or $controls.Action.Content -cne 'Check again') { throw 'no retry' }
        if ($review.Visibility -ne 'Visible' -or !$review.IsEnabled -or $review.IsDefault -or (Get-Place $review).Right -gt $width) { throw "review at $width" }
        & $pages.Release
        if ($controls.Release.Visibility -ne 'Visible' -or $controls.Release.IsDefault) { throw 'release' }
        Set-SetupResult @{ Step = 'ReleaseBlocked'; Message = 'Move the unfinished removal to a protected backup.' }
        if ($state.CanReview -or $review.Visibility -eq 'Visible' -or $controls.Release.Visibility -eq 'Visible') { throw 'stale review' }
        & $pages.Released
        if ($state.Next -cne 'Check' -or $controls.Action.Content -cne 'Connect...') { throw 'connect' }
    }
}
'@ | Should -BeExactly 'success'
    }

    It 'names the possible retained keys after a release and clears the notice on the next page' {
        Invoke-Wizard @'
$name = 'VernimpWorker-' + '3' * 32
Set-SetupResult @{ Step = 'Released'; Message = "Windows kept $name." }
if ($controls.FileRow.Visibility -ne 'Visible' -or !$controls.File.IsReadOnly -or !$controls.File.Text.Contains($name)) { throw 'missing retained key' }
& $pages.Released
if ($controls.FileRow.Visibility -ne 'Collapsed') { throw 'stale retained key' }
'@ | Should -BeExactly 'success'
    }

    It 'offers removal beside both roots, while waiting and when delivery is stopped without putting release on Enter' {
        Invoke-Wizard @'
foreach ($name in 'Delivery', 'Waiting', 'Other') {
    & $pages[$name]
    Set-View 'Light' 1 390 844
    $review = if ($name -eq 'Delivery') { $controls.ShowRelease } else { $controls.Other }
    if ($review.Visibility -ne 'Visible' -or !$review.IsEnabled -or $review.Content -cne 'Review removal...' -or $review.IsDefault) { throw "no review on $name" }
    if ($controls.Release.Visibility -ne 'Collapsed') { throw 'unreviewed release' }
}
'@ | Should -BeExactly 'success'
    }

    It 'shows a different state for hover, pressed and disabled, and a ring for the keyboard, in every appearance' {
        Invoke-Wizard @'
$any = [Reflection.BindingFlags]'Static,NonPublic,Public'
$over = [Windows.UIElement].GetField('IsMouseOverPropertyKey', $any).GetValue($null)
$press = [Windows.Controls.Primitives.ButtonBase].GetField('IsPressedPropertyKey', $any).GetValue($null)
# Everything that a person can see of the control: brushes and lines of its parts.
function Get-Drawn($Part) {
    $drawn = "$($Part.Opacity)"
    foreach ($name in 'Background', 'BorderBrush', 'Foreground', 'Stroke') { if ($Part.PSObject.Properties[$name]) { $drawn += " $($Part.$name)" } }
    foreach ($name in 'BorderThickness', 'Visibility') { if ($Part.PSObject.Properties[$name]) { $drawn += " $($Part.$name)" } }
    for ($i = 0; $i -lt [Windows.Media.VisualTreeHelper]::GetChildrenCount($Part); $i++) { $drawn += '|' + (Get-Drawn ([Windows.Media.VisualTreeHelper]::GetChild($Part, $i))) }
    return $drawn
}
$panel = [Windows.Controls.StackPanel]::new()
$window.Content = $panel
foreach ($look in 'Light', 'Dark', 'Contrast') {
    Set-SetupAppearance $window $look 1
    foreach ($kind in 'Secondary', 'Primary', 'Check', 'Checked', 'Disclosure') {
        $seen = @{}
        foreach ($how in 'default', 'hover', 'pressed', 'disabled') {
            $control = switch ($kind) { { $_ -cin 'Secondary', 'Primary' } { [Windows.Controls.Button]::new() } 'Disclosure' { [Windows.Controls.Primitives.ToggleButton]::new() } default { [Windows.Controls.CheckBox]::new() } }
            $control.Content = 'Text'
            if ($kind -cnotlike 'Check*') { $control.Style = $window.FindResource($kind) }
            $control.IsEnabled = $how -cne 'disabled'
            if ($kind -ceq 'Checked') { $control.IsChecked = $true }
            [void]$panel.Children.Add($control)
            if ($how -cin 'hover', 'pressed') { $control.SetValue($over, $true) }
            if ($how -ceq 'pressed') { $control.SetValue($press, $true) }
            $panel.Measure([Windows.Size]::new(400, 4000)); $panel.UpdateLayout()
            $drawn = Get-Drawn $control
            if ($seen.ContainsKey($drawn)) { throw "$look, $kind`: $how looks like $($seen[$drawn])" }
            $seen[$drawn] = $how
            if (!$control.FocusVisualStyle -or $control.FocusVisualStyle -ne $window.FindResource($(if ($kind -ceq 'Disclosure') { 'DisclosureRing' } else { 'FocusRing' }))) { throw "$look, $kind`: no ring" }
        }
    }
}
'@ | Should -BeExactly 'success'
    }

    It 'opens the optional part when something in it is wrong or chosen, and keeps it closed otherwise' {
        Invoke-Wizard @'
& $pages.Connect
if ($controls.Optional.IsExpanded) { throw 'open at first' }
Set-SetupResult @{ Step = 'Correct'; Field = 'ServerName'; Message = 'Enter the DNS name.' }
if ($controls.Optional.IsExpanded -or $controls.Status.Text -cne 'Enter the DNS name.' -or $controls.StatusShape.Tag -cne 'Error') { throw 'another field' }
Set-SetupResult @{ Step = 'Correct'; Field = 'Code'; Message = 'Enter the complete code.' }
if (!$controls.Optional.IsExpanded -or $controls.Connect.Visibility -ne 'Visible') { throw 'code' }
$controls.Optional.IsExpanded = $false
$controls.CertificateRequests.IsChecked = $true
Set-SetupResult @{ Step = 'Correct'; Message = 'Something else.' }
if (!$controls.Optional.IsExpanded) { throw 'a permission stays in sight' }
& $pages.Connect
if (!$controls.Optional.IsExpanded) { throw 'chosen before' }
if ($controls.RootConfirmed.IsChecked) { throw 'compared before' }
'@ | Should -BeExactly 'success'
    }

    It 'shows a whole ring around everything that Tab reaches, and Tab reaches everything' {
        Invoke-Wizard -Shown @'
$pages.Optional = { & $pages.Connect; $controls.Optional.IsExpanded = $true }
$scrolled = 0
# Also in the smallest window, where the page scrolls and is reached itself.
foreach ($view in @(@('Light', 640, 660), @('Dark', 640, 660), @('Contrast', 640, 660), @('Light', 420, 420))) {
    $look = $view[0]
    Set-Window $look 1 $view[1] $view[2]
    foreach ($name in $pages.Keys) {
        & $pages[$name]; Wait-Window
        if ($controls.Page.IsTabStop) { $scrolled++ }
        if ($name -ceq 'Ldaps') { $controls.LdapsConfirmation.Text = 'INITIALIZE'; Wait-Window }
        if ($name -cin 'Delivery', 'DeliveryConsole') { $controls.DeliveryConfirmation.Text = 'ENABLE'; Wait-Window }
        $open = @(Get-Parts $window.Content | Where-Object { $_ -is [Windows.Controls.Control] -and $_.IsVisible -and $_.IsEnabled -and $_.Focusable -and $_.IsTabStop })
        $seen = [Collections.Generic.List[object]]::new()
        while ($seen.Count -le $open.Count) {
            Send-Key 'Tab'
            $focus = [Windows.Input.Keyboard]::FocusedElement
            $where = "$look, $name, $($focus.GetType().Name) $($focus.Name)"
            if ($seen.Contains($focus)) { break }
            $seen.Add($focus)
            # The ring is an adorner of the control, or a part of a field.
            $rings = @([Windows.Documents.AdornerLayer]::GetAdornerLayer($focus).GetAdorners($focus) | Where-Object { $_ } | ForEach-Object { Get-Parts $_ } | Where-Object { $_ -is [Windows.Shapes.Rectangle] })
            if ($focus.Template.FindName('Ring', $focus)) { $rings += $focus.Template.FindName('Ring', $focus) }
            if ($rings.Count -ne 1 -or !$rings[0].IsVisible) { throw "$($rings.Count) rings: $where" }
            $ring = $rings[0]
            $line = if ($ring -is [Windows.Shapes.Rectangle]) { $ring.Stroke } else { $ring.BorderBrush }
            if ([string]$line.Color -cne [string]$window.Resources['Focus'].Color) { throw "ring colour: $where" }
            # As far out on one side as on the other, and nothing of it cut off.
            $around = Get-Box $ring; $box = Get-Box $focus
            if ([Math]::Abs(($box.Left - $around.Left) - ($around.Right - $box.Right)) -gt 1 -or [Math]::Abs(($box.Top - $around.Top) - ($around.Bottom - $box.Bottom)) -gt 1) { throw "ring $around beside $box`: $where" }
            $room = if ($focus -ne $controls.Page -and $focus.IsDescendantOf($controls.Page)) { Get-Box $controls.Page } else { [Windows.Rect]::new($window.Content.RenderSize) }
            $room.Inflate(0.5, 0.5)
            if (!$room.Contains($around)) { throw "ring $around outside $room`: $where" }
        }
        # Tab goes through the buttons below the page as they are read, and the main one is the last.
        $buttons = @($seen | Where-Object { $_ -is [Windows.Controls.Button] -and !$_.IsDescendantOf($controls.Page) })
        for ($i = 1; $i -lt $buttons.Count; $i++) {
            $before = Get-Box $buttons[$i - 1]; $next = Get-Box $buttons[$i]
            if ($next.Top -lt $before.Bottom -and ($next.Left -lt $before.Right -or $next.Top -ne $before.Top)) { throw "$($buttons[$i].Name) comes after $($buttons[$i - 1].Name): $look, $name, $($view[1])" }
        }
        $last = @($controls.CloseSetup, $controls.Action, $controls.Other, $controls.Release) + @($permissions | ForEach-Object { $controls[$_] }) | Where-Object { $_.IsVisible } | Sort-Object { (Get-Box $_).Bottom }, { (Get-Box $_).Right } | Select-Object -Last 1
        if ($last.Style -ne $window.FindResource('Primary')) { throw "$($last.Name) is last: $look, $name, $($view[1])" }
        foreach ($control in $open) { if (!$seen.Contains($control)) { throw "not reached: $look, $name, $($control.GetType().Name) $($control.Name)" } }
    }
}
if ($scrolled -lt 5) { throw "the page scrolled only $scrolled times" }
'@ | Should -BeExactly 'success'
    }

    It 'cuts nothing in the footer at the smallest width and at the largest text' {
        Invoke-Wizard -Shown @'
foreach ($name in 'Review', 'Connect', 'Adcs', 'Ldaps', 'LdapsAllowed', 'Delivery', 'DeliveryAllowed', 'DeliveryConsole', 'Done', 'Ask', 'Release', 'ConfirmRelease', 'Other', 'Waiting') {
    & $pages[$name]
    # The smallest window at each text size, and one that a small screen makes narrower still.
    foreach ($case in @(@(1, 420), @(1.5, 630), @(2.25, 945), @(2.25, 640))) {
        $window.MaxWidth = if ($case[1] -eq 640) { 640 } else { 4000 }
        Set-Window 'Light' $case[0] $case[1] (360 * $case[0])
        if ([Math]::Abs($window.ActualWidth - $case[1]) -gt 1) { throw "window is $($window.ActualWidth), not $($case[1])" }
        $room = [Windows.Rect]::new($window.Content.RenderSize)
        foreach ($part in Get-Parts ([Windows.Media.VisualTreeHelper]::GetParent($controls.StatusRow))) {
            if ($part -isnot [Windows.FrameworkElement] -or !$part.IsVisible -or $part.ActualWidth -eq 0) { continue }
            $where = "$name at $($case -join ', '): $($part.GetType().Name) $($part.Name)"
            if ([Windows.Controls.Primitives.LayoutInformation]::GetLayoutClip($part)) { throw "cut: $where" }
            if (!$room.Contains((Get-Box $part))) { throw "outside: $where" }
        }
        if ($name -ceq 'Review' -and ($controls.Reason.Text -cne 'Compare the fingerprint first.' -or $controls.CloseSetup.Content -cne 'Finish later' -or $controls.Action.Content -cne 'Install service')) { throw 'not the longest footer' }
        $boxes = @(@($controls.CloseSetup, $controls.Action, $controls.Other, $controls.Release) + @($permissions | ForEach-Object { $controls[$_] }) | Where-Object { $_.IsVisible } | ForEach-Object { Get-Box $_ })
        for ($i = 1; $i -lt $boxes.Count; $i++) { for ($k = 0; $k -lt $i; $k++) { if ($boxes[$i].IntersectsWith($boxes[$k])) { throw "buttons touch: $where" } } }
    }
}
'@ | Should -BeExactly 'success'
    }

    It 'keeps the buttons in one line and says in one line above them what is missing' {
        Invoke-Wizard -Shown @'
Set-Window 'Light' 1 640 660
& $pages.DeliveryConsole; Wait-Window
$buttons = @($controls.Other, $controls.RevokeDelivery, $controls.CloseSetup, $controls.AllowDelivery)
function Get-Lines { return ($buttons | ForEach-Object { $box = Get-Box $_; '{0:0} {1:0}' -f $box.Top, $box.Bottom } | Select-Object -Unique) -join ', ' }
$before = Get-Lines
if ($before -clike '*,*') { throw "buttons at $before" }
$reason = Get-Box $controls.Reason
if ($controls.Reason.Text -cne 'Type ENABLE first.' -or $reason.Height -gt 24) { throw "reason $reason" }
if ($reason.Bottom -gt (Get-Box $controls.AllowDelivery).Top) { throw 'the reason is not above the buttons' }
$page = Get-Box $controls.Page
$controls.DeliveryConfirmation.Text = 'ENABLE'; Wait-Window
if ($controls.Reason.IsVisible -or !$controls.AllowDelivery.IsEnabled) { throw 'still asks for the word' }
if ((Get-Lines) -cne $before -or (Get-Box $controls.Page) -ne $page) { throw 'the page moved while typing' }
# With fewer buttons it stays beside them.
& $pages.Ldaps; Wait-Window
$reason = Get-Box $controls.Reason; $button = Get-Box $controls.AllowLdaps
if ($reason.Top -lt $button.Top -or $reason.Bottom -gt $button.Bottom) { throw "reason $reason beside $button" }
'@ | Should -BeExactly 'success'
    }

    It 'shows a wrong field whole above the message, and the field for the word when somebody types' {
        Invoke-Wizard -Shown @'
Set-Window 'Light' 1 640 660
& $pages.Connect; Wait-Window
Set-SetupResult @{ Step = 'Correct'; Field = 'Code'; Message = 'Enter the complete code from Agents, or clear the field to ask without a code. No request was sent.' }; Wait-Window
$page = Get-Box $controls.Page; $field = Get-Box $controls.Code
if (![object]::ReferenceEquals([Windows.Input.Keyboard]::FocusedElement, $controls.Code)) { throw 'focus' }
if ($field.Top - 32 -lt $page.Top -or $field.Bottom + 8 -gt $page.Bottom) { throw "field $field in $page" }
# In a small window the page starts with its name and what it is about. Whoever types sees the whole field, not only the line in it.
Set-Window 'Light' 1 420 480
& $pages.Ldaps; Wait-Window
if ($controls.Page.VerticalOffset -ne 0) { throw 'the page does not start with its name' }
[void]$controls.LdapsConfirmation.Focus(); Wait-Window
$controls.Page.ScrollToTop(); Wait-Window
$controls.LdapsConfirmation.SelectedText = 'I'; Wait-Window
$page = Get-Box $controls.Page; $field = Get-Box $controls.LdapsConfirmation
if ($field.Top - 5 -lt $page.Top -or $field.Bottom + 5 -gt $page.Bottom) { throw "typing: field $field in $page" }
'@ | Should -BeExactly 'success'
    }

    It 'shows that a step is running, and stands still when Windows shows no animations' {
        Invoke-Wizard -Shown @'
$script:motion = $true
function Get-SetupMotion { return $script:motion }
function Get-Shift { return $controls.Progress.Template.FindName('Part', $controls.Progress).OpacityMask.RelativeTransform.X }
if ($controls.Progress.Visibility -ne 'Collapsed') { throw 'shown before a step' }
$before = Get-Box $controls.Heading
Start-SetupStep 'Check'
if ($controls.Progress.Visibility -ne 'Visible' -or $controls.Progress.Tag -cne 'Moving' -or !$controls.Progress.IsIndeterminate) { throw 'not shown' }
if (![Windows.Automation.AutomationProperties]::GetName($controls.Progress)) { throw 'no name' }
if (!$state.Handle.AsyncWaitHandle.WaitOne(120000)) { throw 'runspace timeout' }
Complete-SetupStep
if ($controls.Progress.Visibility -ne 'Collapsed' -or $controls.Progress.Tag) { throw 'shown after a step' }
Set-SetupProgress $true; Wait-Window
if ((Get-Box $controls.Progress).Width -ne $window.Content.ActualWidth) { throw 'width' }
$from = Get-Shift
for ($i = 0; $i -lt 200 -and (Get-Shift) -eq $from; $i++) { [Threading.Thread]::Sleep(50); Wait-Window }
if ((Get-Shift) -eq $from) { throw 'does not move' }
# The moving part stands out from the rest of the bar.
function Get-Light($Brush) { $c = $Brush.Color; return 0.2126 * $c.ScR + 0.7152 * $c.ScG + 0.0722 * $c.ScB + 0.05 }
foreach ($look in 'Light', 'Dark') {
    Set-Window $look 1 640 660
    $lights = @(Get-Light $window.Resources['Track']; Get-Light $controls.Progress.Template.FindName('Part', $controls.Progress).Fill) | Sort-Object
    if ($lights[1] / $lights[0] -lt 3) { throw "$look`: $($lights[1] / $lights[0])" }
}
# With a contrast theme only its background and its highlight.
Set-Window 'Contrast' 1 640 660
if ($window.Resources['Track'].Color -ne [Windows.SystemColors]::WindowColor -or $controls.Progress.Template.FindName('Part', $controls.Progress).Fill.Color -ne [Windows.SystemColors]::HighlightColor) { throw 'contrast' }
Set-SetupProgress $false
$script:motion = $false
Set-SetupProgress $true; Wait-Window
if ($controls.Progress.Tag -cne 'Still' -or !$controls.Progress.IsVisible) { throw 'not shown without animations' }
if ($controls.Progress.Template.FindName('Part', $controls.Progress).OpacityMask.RelativeTransform.HasAnimatedProperties -or (Get-Shift) -ne 0.35) { throw 'moves without animations' }
'@ | Should -BeExactly 'success'
    }

    # The answer comes at once here, so that the next clicks of the gesture always meet the next page.
    It 'takes a double click as one click, also when the page changes under it' {
        Invoke-Wizard -Shown @'
$ran = [Collections.Generic.List[string]]::new()
function Start-SetupStep([string] $Phase) { $ran.Add($Phase); if ($ran.Count -lt 9) { Set-SetupResult $script:next } }
# Close stands where a permission has just been allowed. This window is no dialog, so it only says that it was pressed.
$controls.CloseSetup.Add_Click({ $ran.Add('Close') })
$retry = @{ Step = 'Unreachable'; Message = 'No answer.' }; $update = @{ Step = 'Update'; From = '1.1.43'; To = '1.1.44' }
$adcs = Get-Page 'Adcs' $false; $adcsAllowed = Get-Page 'Adcs' $true; $ldaps = Get-Page 'Ldaps' $false; $ldapsAllowed = Get-Page 'Ldaps' $true
$delivery = Get-Page 'Delivery' $false; $deliveryAllowed = Get-Page 'Delivery' $true; $console = Get-Page 'Delivery' $false @{ Stopped = $false; Other = 'ShowLdaps' }; $done = @{ Step = 'Done'; Known = $true; Delivery = 'Console' }
$cases = @(
    , @($retry, 'Action', 'Check', $adcs)
    , @($retry, 'Action', 'Check', $adcsAllowed)
    , @($retry, 'Action', 'Check', $ldapsAllowed)
    , @($update, 'Action', 'Update', $adcs)
    , @($ldaps, 'Other', 'ShowAdcs', $adcs)
    , @($adcs, 'Other', 'ShowLdaps', $ldapsAllowed)
    , @($adcs, 'AllowAdcs', 'AllowAdcs', $adcsAllowed)
    , @($adcsAllowed, 'RevokeAdcs', 'RevokeAdcs', $adcs)
    , @($ldaps, 'AllowLdaps', 'AllowLdaps', $ldapsAllowed)
    , @($ldapsAllowed, 'RevokeLdaps', 'RevokeLdaps', $ldaps)
    , @($delivery, 'AllowDelivery', 'AllowDelivery', $ldaps)
    , @($deliveryAllowed, 'RevokeDelivery', 'RevokeDelivery', $delivery)
    , @($console, 'AllowDelivery', 'AllowDelivery', $ldaps)
    , @($console, 'RevokeDelivery', 'RevokeDelivery', $delivery)
    , @($ldaps, 'ShowDelivery', 'ShowDelivery', $deliveryAllowed)
    , @($done, 'Other', 'ShowDelivery', $console)
)
$bad = [Collections.Generic.List[string]]::new()
foreach ($view in @(@(1, 640, 660), @(1, 420, 480), @(2.25, 945, 810))) {
    Set-Window 'Light' $view[0] $view[1] $view[2]
    foreach ($times in 2, 3) { foreach ($case in $cases) {
        $where = "$($view -join ' '), $times clicks on $($case[1]) to $($case[3].Step)"
        Set-SetupResult $case[0]; if ($case[1] -ceq 'AllowLdaps') { $controls.LdapsConfirmation.Text = 'INITIALIZE' } elseif ($case[1] -ceq 'AllowDelivery') { $controls.DeliveryConfirmation.Text = 'ENABLE' }
        Wait-Window; $script:next = $case[3]; $ran.Clear()
        Send-Click ([Windows.Point]::new(5, $window.Content.ActualHeight - 5))
        $controls[$case[1]].BringIntoView(); Wait-Window
        Send-Click (Get-Middle $controls[$case[1]]) $times
        if (($ran -join ' ') -cne $case[2]) { $bad.Add("$where ran '$ran'"); continue }
        # A single click elsewhere answers at once, without waiting.
        $ran.Clear(); Send-Click (Get-Middle $controls.Other)
        if ($case[1] -cne 'Other' -and ($ran -join ' ') -cne $case[3].Other) { $bad.Add("$where, then one click ran '$ran'") }
    } }
}
if ($bad.Count) { throw "$($bad.Count): $($bad -join '; ')" }
'@ | Should -BeExactly 'success'
    }

    # UI Automation can hold a button and press it later, also when it is no longer shown.
    It 'starts nothing when a button is pressed whose page is gone' {
        Invoke-Wizard -Shown @'
$log = [IO.Path]::Combine($PSScriptRoot, 'ran.txt')
[IO.File]::WriteAllText([IO.Path]::Combine($PSScriptRoot, 'Steps.ps1'), 'param($Phase) [IO.File]::AppendAllText("$PSScriptRoot/ran.txt", "$Phase "); return @{ Step = "Failure"; Message = "x" }')
function Read-Ran {
    Wait-Window
    while ($state.Busy) { [Threading.Thread]::Sleep(20); Wait-Window }
    $text = if ([IO.File]::Exists($log)) { [IO.File]::ReadAllText($log).Trim() }
    [IO.File]::Delete($log); return [string]$text
}
function Get-Held([string] $Name) { return [Windows.Automation.Peers.UIElementAutomationPeer]::CreatePeerForElement($controls[$Name]).GetPattern('Invoke') }
# A disabled button refuses at once. That is as good as doing nothing.
function Invoke-Held($Held) { try { $Held.Invoke() } catch { if ("$_" -notmatch 'enabled|ElementNotEnabled' -and $_.Exception.InnerException -isnot [Windows.Automation.ElementNotEnabledException]) { throw } } }
function Set-Words { $controls.LdapsConfirmation.Text = 'INITIALIZE'; $controls.DeliveryConfirmation.Text = 'ENABLE' }
function Open-Page([string] $Name) { & $pages[$Name]; Set-Words; Wait-Window }
$from = [ordered]@{ AllowAdcs = 'Adcs'; RevokeAdcs = 'AdcsAllowed'; AllowLdaps = 'Ldaps'; RevokeLdaps = 'LdapsAllowed'; AllowDelivery = 'Delivery'; RevokeDelivery = 'DeliveryAllowed'; ShowDelivery = 'Ldaps'; Release = 'Release' }
$bad = [Collections.Generic.List[string]]::new()
foreach ($name in @($from.Keys) + 'Action' + 'Other') {
    $start = if ($from.Contains($name)) { $from[$name] } elseif ($name -ceq 'Action') { 'Again' } else { 'Adcs' }
    $pages.Again = { Set-SetupResult (@{ Step = 'Again'; Open = ''; Records = 'r'; Service = 'Installed' } + $agent) }
    # The press works on its own page. Otherwise the rest would prove nothing.
    Open-Page $start; Invoke-Held (Get-Held $name)
    $own = Read-Ran; $expected = @{ Action = 'SetAside'; Other = 'ShowLdaps' }[$name]; if (!$expected) { $expected = $name }
    if ($own -cne $expected) { throw "$name on its page ran '$own'" }
    foreach ($to in 'Adcs', 'AdcsAllowed', 'Ldaps', 'LdapsAllowed', 'Delivery', 'DeliveryAllowed', 'DeliveryConsole', 'Done', 'Waiting', 'Failure') {
        # Two buttons belong to several pages and only show another one. The page for the selection in VERNIMP offers both decisions about delivery itself.
        if ($to -ceq $start -or ($name -ceq 'Other' -and $to -cnotin 'Waiting', 'Failure') -or ($name -ceq 'ShowDelivery' -and $to -ceq 'LdapsAllowed') -or ($name -clike '*Delivery' -and $to -ceq 'DeliveryConsole' -and $name -cne 'ShowDelivery')) { continue }
        foreach ($late in $true, $false) {
            Open-Page $start; $held = Get-Held $name
            # Pressed after the page has changed, or just before and only then delivered.
            if (!$late) { Invoke-Held $held }
            & $pages[$to]; Set-Words
            if ($late) { Wait-Window; Invoke-Held $held }
            $did = Read-Ran
            # The second button on Waiting can only show a review, never release.
            if ($name -ceq 'Other' -and $to -ceq 'Waiting' -and $did -ceq 'ShowRelease') { continue }
            if ($did) { $bad.Add("$name of $start on $to, late $late, ran $did") }
        }
    }
}
# While the other page is being read, and after it has come.
foreach ($pair in @(@('Adcs', 'AllowAdcs', 'Ldaps'), @('Ldaps', 'AllowLdaps', 'Adcs'), @('Delivery', 'AllowDelivery', 'Adcs'))) {
    Open-Page $pair[0]; $held = Get-Held $pair[1]; $way = $state.Other
    Invoke-Held (Get-Held 'Other'); Wait-Window; Invoke-Held $held
    $did = Read-Ran; Invoke-Held $held; $did += Read-Ran
    if ($did -cne $way) { $bad.Add("$($pair[1]) while leaving ran $did") }
}
# Closed: the program ends a moment later.
Open-Page 'Adcs'; $held = @($from.Keys; 'Action'; 'Other') | ForEach-Object { Get-Held $_ }
$window.Close()
if ($window.IsVisible) { throw 'not closed' }
foreach ($one in $held) { Invoke-Held $one }
$did = Read-Ran; if ($did) { $bad.Add("after closing ran $did") }
if ($bad.Count) { throw "$($bad.Count): $($bad -join '; ')" }
'@ | Should -BeExactly 'success'
    }

    It 'goes on by itself from the page that waits, when the agent has written its identity' {
        Invoke-Wizard -Shown @'
$steps = [IO.Path]::Combine($PSScriptRoot, 'Steps.ps1'); $next = [IO.Path]::Combine($PSScriptRoot, 'next.ps1'); $file = [IO.Path]::Combine($PSScriptRoot, 'identity.json')
[IO.File]::WriteAllText($steps, 'param($Phase) & "$PSScriptRoot/next.ps1"')
$ran = [Collections.Generic.List[string]]::new(); $step = ${function:Start-SetupStep}
function Start-SetupStep([string] $Phase) { $ran.Add($Phase); & $step $Phase; $keys.Add([string]$state.Fields['Key']) }
$keys = [Collections.Generic.List[string]]::new()
$watch.Interval = [TimeSpan]::FromMilliseconds(20)
$day = [datetime]::new(2026, 12, 24, 9, 0, 0, [DateTimeKind]::Utc)
function Set-Identity([int] $Hour) { [IO.File]::WriteAllText($file, 'x'); [IO.File]::SetLastWriteTimeUtc($file, $day.AddHours($Hour)) }
function Get-Watch([int] $Hour) { return @{ File = $file; Time = $day.AddHours($Hour) } }
function Wait-Page([scriptblock] $Until) { for ($i = 0; $i -lt 3000 -and !(. $Until); $i++) { Wait-Window; [Threading.Thread]::Sleep(10) }; if (!(. $Until)) { throw "waited for $Until, ran $ran, busy $($state.Busy), $($controls.Heading.Text), $($controls.Intro.Inlines | ForEach-Object Text), watch $($watch.IsEnabled) $($state.Watch.Time.Ticks) $([IO.File]::GetLastWriteTimeUtc($file).Ticks)" } }
function Wait-Quiet { for ($i = 0; $i -lt 20; $i++) { Wait-Window; [Threading.Thread]::Sleep(10) } }
$tray = 'Setup started the VERNIMP tray.'
Set-Identity 0
# No answer yet, then taken by the server, then confirmed. What was said about the tray stays.
Set-SetupResult (@{ Step = 'Submitted'; Sent = $false; Tray = 'Started'; Watch = (Get-Watch 0) } + $agent)
Wait-Quiet
if ($ran.Count) { throw "looked without a reason: $ran" }
$who = "Name = '$($agent.Name)'; Address = '$($agent.Address)'; Key = '$($agent.Key)'; DomainController = `$false"
[IO.File]::WriteAllText($next, "@{ Step = 'Waiting'; Sent = `$true; $who; Watch = @{ File = '$file'; Time = [datetime]::new(2026, 12, 24, 10, 0, 0, [DateTimeKind]::Utc) } }")
Set-Identity 1
Wait-Page { $controls.State.Text -ceq 'Waiting for approval' }
Wait-Quiet
if (($ran -join ' ') -cne 'Look' -or $controls.Tray.Visibility -ne 'Visible' -or !$controls.TrayNote.Text.StartsWith($tray)) { throw "taken: $ran" }
[IO.File]::WriteAllText($next, "@{ Step = 'Done'; Known = `$true; Delivery = '' }")
Set-Identity 2
Wait-Page { $controls.Heading.Text -ceq 'The agent is installed' }
Set-Identity 3; Wait-Quiet
if (($ran -join ' ') -cne 'Look Look' -or $state.ExitCode -ne 0 -or $controls.State.Text -cne 'Installed' -or !$controls.TrayNote.Text.StartsWith($tray)) { throw "confirmed: $ran" }
# The step is about the agent on the page.
if (@($keys | Where-Object { $_ -cne $agent.Key }).Count) { throw "keys: $keys" }
# A file whose time can't be read ends the waiting, and the step says why.
[IO.File]::WriteAllText($next, "@{ Step = 'Failure'; Message = 'Not readable.' }")
Set-SetupResult (@{ Step = 'Waiting'; Sent = $true; DomainController = $false; Watch = @{ File = 'C:\no<such>|name'; Time = $day } } + $agent)
Wait-Page { $ran.Count -eq 3 -and !$state.Busy }
Wait-Quiet
if ($ran.Count -ne 3 -or $controls.State.Text -ceq 'Waiting for approval') { throw "unreadable: $ran, $($controls.State.Text)" }
# Another page, or a closed window, looks no more.
Set-SetupResult (@{ Step = 'Waiting'; Sent = $true; DomainController = $false; Watch = (Get-Watch 3) } + $agent); & $pages.Connect; Set-Identity 4; Wait-Quiet
Set-SetupResult (@{ Step = 'Waiting'; Sent = $true; DomainController = $false; Watch = (Get-Watch 4) } + $agent); $window.Close(); Set-Identity 5; Wait-Quiet
if ($ran.Count -ne 3) { throw "looked again: $ran" }
'@ | Should -BeExactly 'success'
    }

    It 'changes nothing when Enter is pressed again and again while a step runs and after it' {
        Invoke-Wizard -Shown @'
$steps = [IO.Path]::Combine($PSScriptRoot, 'Steps.ps1'); $next = [IO.Path]::Combine($PSScriptRoot, 'next.ps1')
[IO.File]::WriteAllText($steps, 'param($Phase) & "$PSScriptRoot/next.ps1"')
$ran = [Collections.Generic.List[string]]::new(); $step = ${function:Start-SetupStep}
function Start-SetupStep([string] $Phase) { if (!$state.Busy) { $ran.Add($Phase) }; & $step $Phase }
$controls.CloseSetup.Add_Click({ $ran.Add('Close') })
$who = "Name = 'dc01.example.test'; Address = 'https://agents.example.test:8444/'; Key = '$($agent.Key)'"
$to = "Server = @{ ServerUrl = 'https://agents.example.test:8444/'; Fingerprint = '$($server.Fingerprint)' }"
function Get-Answer([string] $Step, [string] $More) { return "@{ Step = '$Step'; $who; Other = '$(if ($Step -ceq 'Adcs') { 'ShowLdaps' } else { 'ShowAdcs' })'; LocalFile = `$false; Warning = 'x'; $More }" }
$no = 'Allowed = $false'; $yes = 'Allowed = $true'; $none = "Until = ''"; $until = "Until = '2026-12-25T05:30:00.0000000Z'"
$typed = { & $pages.Ldaps; $controls.LdapsConfirmation.Text = 'INITIALIZE' }
$typedDelivery = { & $pages.Delivery; $controls.DeliveryConfirmation.Text = 'ENABLE' }
$check = { Set-SetupResult @{ Step = 'Unreachable'; Message = 'No answer.' } }
$ask = { & $pages.Connect; $controls.RootConfirmed.IsChecked = $true }
$cases = @(
    , @($pages.Adcs, 'AllowAdcs', 'AllowAdcs', (Get-Answer 'Adcs' "$yes; Changed = 'Allowed'"), 'Status')
    , @($pages.Adcs, 'AllowAdcs', 'AllowAdcs', (Get-Answer 'Adcs' "$no; Message = 'Not saved.'"), 'Status')
    , @($typed, 'AllowLdaps', 'AllowLdaps', (Get-Answer 'Ldaps' "$until; Changed = 'Allowed'"), 'Status')
    , @($typed, 'AllowLdaps', 'AllowLdaps', (Get-Answer 'Ldaps' "$none; Message = 'Not saved.'"), 'Status')
    , @($pages.AdcsAllowed, 'RevokeAdcs', 'RevokeAdcs', (Get-Answer 'Adcs' "$no; Changed = 'Revoked'"), 'Status')
    , @($pages.AdcsAllowed, 'RevokeAdcs', 'RevokeAdcs', (Get-Answer 'Adcs' "$yes; Message = 'Not saved.'"), 'Status')
    , @($pages.LdapsAllowed, 'RevokeLdaps', 'RevokeLdaps', (Get-Answer 'Ldaps' "$none; Changed = 'Revoked'"), 'Status')
    , @($typedDelivery, 'AllowDelivery', 'AllowDelivery', (Get-Answer 'Ldaps' "$none; Changed = 'Delivery'"), 'Status')
    , @($typedDelivery, 'AllowDelivery', 'AllowDelivery', (Get-Answer 'Delivery' "$no; Message = 'Not saved.'"), 'Status')
    , @($pages.DeliveryAllowed, 'RevokeDelivery', 'RevokeDelivery', (Get-Answer 'Delivery' "$no; Changed = 'Revoked'"), 'Status')
    , @($pages.DeliveryConsole, 'RevokeDelivery', 'RevokeDelivery', (Get-Answer 'Delivery' "$no; Stopped = `$true; Changed = 'Revoked'"), 'Status')
    , @($pages.Ldaps, 'ShowDelivery', 'ShowDelivery', (Get-Answer 'Delivery' $yes), 'Heading')
    , @($pages.Done, 'Other', 'ShowDelivery', (Get-Answer 'Delivery' $no), 'Heading')
    , @($pages.LdapsAllowed, 'Other', 'ShowAdcs', (Get-Answer 'Adcs' $no), 'Heading')
    , @($pages.Adcs, 'Other', 'ShowLdaps', (Get-Answer 'Ldaps' $until), 'Heading')
    , @($check, 'Action', 'Check', (Get-Answer 'Adcs' $no), 'Heading')
    , @($check, 'Action', 'Check', (Get-Answer 'Adcs' $yes), 'Heading')
    , @($check, 'Action', 'Check', (Get-Answer 'Ldaps' $none), 'Heading')
    , @($check, 'Action', 'Check', (Get-Answer 'Ldaps' $until), 'Heading')
    , @($check, 'Action', 'Check', "@{ Step = 'Update'; From = '1.1.43'; To = '1.1.44' }", 'Heading')
    , @($check, 'Action', 'Check', "@{ Step = 'Again'; Open = ''; Records = 'r'; Service = 'Installed'; $who }", 'Heading')
    , @($check, 'Action', 'Check', "@{ Step = 'Return'; $who }", 'Heading')
    , @($check, 'Action', 'Check', "@{ Step = 'Review'; $who }", 'Heading')
    , @($check, 'Action', 'Check', "@{ Step = 'Review'; Adoption = `$true; $who }", 'Heading')
    , @($check, 'Action', 'Check', "@{ Step = 'Waiting'; Sent = `$true; DomainController = `$false; $who }", 'Heading')
    , @($check, 'Action', 'Check', "@{ Step = 'Unreachable'; Message = 'No answer.' }", 'Heading')
    , @($check, 'Action', 'Check', "@{ Step = 'Unreadable'; File = 'x' }", 'Heading')
    , @($check, 'Action', 'Check', "@{ Step = 'Connect'; Name = 'dc01.example.test'; $to }", 'RootConfirmed')
    , @({ Set-SetupResult (@{ Step = 'Again'; Open = ''; Records = 'r'; Service = 'Installed' } + $agent) }, 'Action', 'SetAside', "@{ Step = 'Failure'; Message = 'It did not finish.' }", 'Heading')
    , @({ Set-SetupResult @{ Step = 'Update'; From = '1.1.43'; To = '1.1.44' } }, 'Action', 'Update', (Get-Answer 'Adcs' "$no; Updated = '1.1.44'"), 'Status')
    , @($ask, 'Action', 'Enrol', "@{ Step = 'Correct'; Field = 'Code'; Message = 'Enter the complete code.' }", 'Code')
    , @($ask, 'Action', 'Enrol', "@{ Step = 'Correct'; Message = 'The root certificate could not be verified.' }", 'Status')
    , @($ask, 'Action', 'Enrol', "@{ Step = 'Review'; Adoption = `$true; ServiceFailed = 'Not installed.'; $who }", 'Status')
    , @($ask, 'Action', 'Enrol', "@{ Step = 'Submitted'; Sent = `$true; Tray = 'Started'; $who }", 'Heading')
    , @({ & $pages.Review; $controls.Checked.IsChecked = $true }, 'Action', 'Install', "@{ Step = 'Pending' }", 'Status')
)
$bad = [Collections.Generic.List[string]]::new(); $number = 0
foreach ($held in $false, $true) { foreach ($case in $cases) {
    $number++; $where = "$number $($case[2]) to $([regex]::Match($case[3], "Step = '(\w+)").Groups[1].Value)$(if ($held) { ', held' })"
    [IO.File]::WriteAllText($next, $case[3]); $ran.Clear()
    & $case[0]; Wait-Window
    [void]$controls[$case[1]].Focus(); Wait-Window
    Send-Key 'Return' -Held:$held
    if ($ran.Count -eq 0 -or $ran[0] -cne $case[2]) { throw "did not start: $where, ran $ran" }
    # Pressed all the time, over the moment in which the answer comes.
    while ($state.Busy -and $ran.Count -eq 1) { Send-Key 'Return' -Held:$held; [Threading.Thread]::Sleep(20) }
    foreach ($again in 1..3) { if ($window.IsVisible) { Send-Key 'Return' -Held:$held } }
    if (!$window.IsVisible) { throw "$where closed setup" }
    $focus = [Windows.Input.Keyboard]::FocusedElement
    if ($ran.Count -ne 1) { $bad.Add("$where ran $ran") }
    elseif (![object]::ReferenceEquals($focus, $controls[$case[4]])) { $bad.Add("$where, focus on $($focus.GetType().Name) $($focus.Name)") }
    elseif ($case[4] -cin 'Status', 'Heading') {
        # A screen reader reads what has the focus.
        $said = [Windows.Automation.Peers.UIElementAutomationPeer]::CreatePeerForElement($focus)
        if (!$said.HasKeyboardFocus() -or !$said.GetName().Contains($focus.Text)) { $bad.Add("$where says '$($said.GetName())'") }
    }
    while ($state.Busy) { [Threading.Thread]::Sleep(20); Wait-Window }
    Send-Key 'Return' -Held:$false
} }
if ($bad.Count) { throw "$($bad.Count): $($bad -join '; ')" }
# In the field for the word Enter does not allow anything, also with the right word.
$ran.Clear(); & $typed; Wait-Window; [void]$controls.LdapsConfirmation.Focus()
Send-Key 'Return'; if ($ran.Count -or !$controls.AllowLdaps.IsEnabled) { throw 'Enter allowed the first LDAPS setup' }
& $typedDelivery; Wait-Window; [void]$controls.DeliveryConfirmation.Focus()
Send-Key 'Return'; if ($ran.Count -or !$controls.AllowDelivery.IsEnabled) { throw 'Enter allowed delivery' }
# After a wrong value Enter asks again only once something was changed.
$ran.Clear(); & $ask; Set-SetupResult @{ Step = 'Correct'; Field = 'ServerName'; Message = 'Enter the DNS name.' }; Wait-Window
Send-Key 'Return'; if ($ran.Count) { throw 'asked again' }
$controls.ServerName.Text = 'dc02.example.test'; Wait-Window
Send-Key 'Return'; if (($ran -join ' ') -cne 'Enrol') { throw 'Enter does not answer' }
while ($state.Busy) { [Threading.Thread]::Sleep(20); Wait-Window }
'@ | Should -BeExactly 'success'
    }

    It 'closes the last page with Enter only when the key was pressed on it' {
        Invoke-Wizard -Shown @'
[IO.File]::WriteAllText([IO.Path]::Combine($PSScriptRoot, 'Steps.ps1'), 'return @{ Step = "Done"; Known = $true; Delivery = "Console"; DomainController = $true }')
$ran = [Collections.Generic.List[string]]::new(); $controls.CloseSetup.Add_Click({ $ran.Add('Close') })
& $pages.Review; $controls.Checked.IsChecked = $true; Wait-Window; [void]$controls.Action.Focus()
# Held from the page before, over the answer.
Send-Key 'Return' -Held
if (!$state.Busy) { throw 'did not start' }
while ($state.Busy) { Send-Key 'Return' -Held; [Threading.Thread]::Sleep(20) }
foreach ($again in 1..3) { Send-Key 'Return' -Held }
if ($controls.Heading.Text -cne 'The agent is installed' -or $ran.Count) { throw "a held key: $ran" }
if (![object]::ReferenceEquals([Windows.Input.Keyboard]::FocusedElement, $controls.Heading)) { throw 'focus' }
# Pressed while the page before was open, and delivered only now. The key is up again in between.
$shown = $state.Shown
Send-Key 'Return' -At ($shown - 1); Send-Key 'Return' -At ($shown - 30000)
if ($ran.Count) { throw "an early key: $ran" }
# The counter of Windows can be negative, and jumps once. A real key counts all the same.
foreach ($now in $shown, -5, [int]::MaxValue) {
    & $pages.Done; Wait-Window; $state.Shown = $now; $ran.Clear()
    Send-Key 'Return' -At $(if ($now -eq [int]::MaxValue) { [int]::MinValue + 5 } else { $now + 5 })
    if (($ran -join ' ') -cne 'Close') { throw "a real key at $now`: $ran" }
}
'@ | Should -BeExactly 'success'
    }

    It 'shows the end of the LDAPS permission once, and says it with the message' {
        Invoke-Wizard -Shown @'
foreach ($height in 660, 630, 610) {
    Set-Window 'Light' 1 640 $height
    Set-SetupResult (Get-Page 'Ldaps' $true @{ Changed = 'Allowed' }); Wait-Window
    if ($controls.Status.Text -cne 'It still needs its approval in the VERNIMP console.') { throw "message: $($controls.Status.Text)" }
    if ($controls.State.Text -notlike 'Allowed until * (2026-12-25 05:30 UTC)') { throw 'state' }
    $page = Get-Box $controls.Page; $row = Get-Box $controls.StateRow
    if ($row.Top -lt $page.Top -or $row.Bottom -gt $page.Bottom) { throw "state $row in $page at $height" }
    # The message alone does not say what was allowed. A screen reader hears that too.
    $said = [Windows.Automation.Peers.UIElementAutomationPeer]::CreatePeerForElement($controls.Status).GetName()
    if ($said -cne "First LDAPS setup: $($controls.State.Text). $($controls.Status.Text)") { throw "says $said" }
    & $pages.Ldaps
    Set-SetupStatus 'Another message.'
    if ([Windows.Automation.Peers.UIElementAutomationPeer]::CreatePeerForElement($controls.Status).GetName() -cne 'Another message.') { throw 'says the old message' }
}
'@ | Should -BeExactly 'success'
    }

    It 'ends a test window that does not finish, before its desktop is closed' {
        [IO.File]::WriteAllText("$TestDrive/endless.ps1", 'while ($true) { [Threading.Thread]::Sleep(100) }')
        $said = ''
        try { [void](Invoke-OnOwnDesktop "$TestDrive/endless.ps1" 2) } catch { $said = [string]$_ }
        $said | Should -Match 'did not finish in 2 seconds.*process (\d+) was stopped'
        [void]($said -match 'process (\d+) was stopped')
        # Windows lists an ended process for as long as any program still has it open.
        $left = Get-Process -Id $Matches[1] -ErrorAction Ignore
        ($null -eq $left -or $left.HasExited) | Should -BeTrue
    }

    It 'shows a fingerprint in groups and copies it without them' {
        Invoke-Wizard @'
function Copy-Text($Box) {
    # What the clipboard would get. The clipboard itself is not touched.
    $data = [Windows.DataObject]::new(); $data.SetData([Windows.DataFormats]::UnicodeText, $Box.SelectedText)
    $Box.RaiseEvent([Windows.DataObjectCopyingEventArgs]::new($data, $false))
    return $data.GetData([Windows.DataFormats]::UnicodeText)
}
& $pages.Connect
if ($controls.ConfiguredRoot.Text -cne ('01234567 89abcdef 01234567 89abcdef' + [Environment]::NewLine + '01234567 89abcdef 01234567 89abcdef')) { throw 'groups' }
$controls.ConfiguredRoot.SelectAll()
if ((Copy-Text $controls.ConfiguredRoot) -cne $server.Fingerprint) { throw "copied: $(Copy-Text $controls.ConfiguredRoot)" }
$controls.ConfiguredRoot.Select(4, 9)
if ((Copy-Text $controls.ConfiguredRoot) -cne '456789ab') { throw 'copied a part' }
& $pages.Waiting
$controls.Key.SelectAll()
if ((Copy-Text $controls.Key) -cne $agent.Key) { throw 'copied key' }
'@ | Should -BeExactly 'success'
    }

    It 'gives every value, field and choice a name for a screen reader, and every value can be selected' {
        Invoke-Wizard @'
foreach ($name in $controls.Keys) {
    $control = $controls[$name]
    if ($null -eq $control) { throw "missing: $name" }
    if ($control -is [Windows.Controls.TextBox] -or $control -is [Windows.Controls.PasswordBox] -or $control -is [Windows.Controls.CheckBox] -or $control -is [Windows.Controls.Expander]) {
        if (![Windows.Automation.AutomationProperties]::GetName($control)) { throw "no name: $name" }
        if (!$control.IsTabStop -and $control -isnot [Windows.Controls.Expander]) { throw "not reached by the keyboard: $name" }
    }
}
if ([Windows.Automation.AutomationProperties]::GetName($controls.ConfiguredRoot) -cne 'Root certificate SHA-256' -or [Windows.Automation.AutomationProperties]::GetName($controls.ConfiguredUrl) -cne 'Address') { throw 'names of the console' }
'@ | Should -BeExactly 'success'
    }
}
