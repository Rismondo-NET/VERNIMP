#Requires -Version 5.1
# How setup sets a former agent aside: a real folder, real records, real locks, a real program and real moves.
# Replaced are only the service, the scheduled task, the server and the clock. Everything is below TestDrive.
BeforeAll { Set-StrictMode -Version 3 }
Describe 'Setup sets the former agent aside' {
    BeforeAll {
        $worker = [IO.Path]::GetFullPath("$PSScriptRoot/..")
        foreach ($name in @('Windows', 'Wire', 'Clock', 'State')) { . "$worker/$name.ps1" }
        Initialize-WorkerTls
        $folder = Join-Path $TestDrive 'setup {0}'
        $state = Join-Path $folder 'VERNIMP-Worker'
        $aside = $state + '.before-' + '4' * 16
        [void][IO.Directory]::CreateDirectory($folder)
        Copy-Item -Path "$worker/*.ps1", "$worker/*.cs" -Destination $folder
        [IO.File]::WriteAllText("$folder/Bootstrap-Worker.ps1", 'param([switch] $CheckAncestorsOnly, [switch] $DefineOnly) if ($DefineOnly) { return }; if (!$CheckAncestorsOnly) { exit 1 }; exit 0')
        # The program of the setup. The agent takes the operation lock for every change, so a free one here means that it could still begin one.
        [IO.File]::WriteAllText("$folder/agent.cs", @'
using System.IO;
class P { static int Main(string[] a) {
    string home = Path.GetDirectoryName(System.Reflection.Assembly.GetExecutingAssembly().Location), calls = Path.Combine(home, "calls.txt");
    File.AppendAllText(calls, string.Join(" ", a) + ";");
    if (a[0] == "install") { File.WriteAllText(Path.Combine(home, "service"), ""); return 0; }
    try { new FileStream(Path.Combine(home, "VERNIMP-Worker", "operation.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None).Dispose(); File.AppendAllText(calls, "unlocked;"); } catch (IOException) {}
    if (File.Exists(Path.Combine(home, "stays"))) return 1;
    File.Delete(Path.Combine(home, "service"));
    if (File.Exists(Path.Combine(home, "older"))) return 1;
    string code = Path.Combine(home, "VERNIMP-Worker", "agent-code");
    if (Directory.Exists(code)) {
        File.Delete(Path.Combine(code, "Wire.ps1"));
        if (Directory.GetFileSystemEntries(code).Length == 0) Directory.Delete(code);
    }
    File.Delete(Path.Combine(home, "VERNIMP Agent", "vernimp-agent.exe"));
    return File.Exists(Path.Combine(home, "rest")) ? 1 : 0;
} }
'@)
        $quoted = $folder.Replace("'", "''")
        & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "Add-Type -Path '$quoted/agent.cs' -OutputAssembly '$quoted/vernimp-agent.exe' -OutputType ConsoleApplication"
        [IO.File]::Exists("$folder/vernimp-agent.exe") | Should -BeTrue
        $text = [IO.File]::ReadAllText("$worker/setup/Steps.ps1")
        $define = "if (`$Phase -eq 'Define') { return }"
        $text.Contains($define) | Should -BeTrue
        [IO.File]::WriteAllText("$folder/Steps.ps1", $text.Replace($define, @'
function Note([string] $What) { [IO.File]::AppendAllText((Join-Path $PSScriptRoot 'calls.txt'), $What + ';') }
function Test-Flag([string] $Name) { return [IO.File]::Exists((Join-Path $PSScriptRoot $Name)) }
function Test-Locked([string] $Name) { try { [IO.File]::Open([IO.Path]::Combine($PSScriptRoot, 'VERNIMP-Worker', $Name), 'OpenOrCreate', 'ReadWrite', 'None').Dispose(); return $false } catch { return $true } }
function Assert-WorkerAdmin {}
function Assert-WorkerRuntime {}
function Assert-WorkerInstallationPolicy {}
function Get-WorkerDirectory { return (Join-Path $PSScriptRoot 'VERNIMP-Worker') }
function Get-WorkerLocalService {
    if (Test-Flag 'service') {
        $service = [pscustomobject]@{ StartType = 'Automatic'; Status = $(if (Test-Flag 'stopped') { 'Stopped' } elseif (Test-Flag 'restarting') { 'StartPending' } else { 'Running' })
            DependentServices = @(if (Test-Flag 'dependent') { @{ Status = 'Running' } }) }
        $service | Add-Member ScriptMethod Dispose {}
        $service | Add-Member ScriptMethod Stop {
            Note "pause $(Test-Locked 'agent-install.lock') $(Test-Locked 'operation.lock')"
            if (Test-Flag 'bridge') { $global:SetupAsideInstance.Dispose() }
            [IO.File]::WriteAllText("$PSScriptRoot/stopped", '')
            if (Test-Flag 'late') { [IO.File]::AppendAllText("$PSScriptRoot/VERNIMP-Worker/journal.jsonl", '{"phase":"intent","id":"op_late"}' + [Environment]::NewLine) }
        }
        $service | Add-Member ScriptMethod Refresh {
            if (Test-Flag 'stop-error') { throw 'refresh_failed' }
            $this.Status = 'Stopped'
        }
        $service | Add-Member ScriptMethod Start {
            Note 'restart'
            if (Test-Flag 'restart-error') { throw 'cannot_start' }
            if (Test-Flag 'delayed') { [IO.File]::WriteAllText("$PSScriptRoot/restarting", '') }
            [IO.File]::Delete("$PSScriptRoot/stopped")
        }
        return $service
    }
}
function Get-WorkerRemovalHolder { if (Test-Flag 'foreign-holder') { return 73 }; return 72 }
function Get-WorkerRemovalTaskProcess { 72 }
function Get-CimInstance($ClassName, $Filter) {
    if ($ClassName -eq 'Win32_Process') {
        if ($Filter -eq 'ProcessId=71') { return @{ CreationDate = 1 } }
        $exe = [IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell\v1.0\powershell.exe')
        $entry = if (Test-Flag 'bridge') { 'agent-code\Binary-Worker.ps1' } else { 'Bootstrap-Worker.ps1' }
        $scriptPath = [IO.Path]::Combine((Get-WorkerDirectory), $entry)
        return @{ CreationDate = 2; ParentProcessId = $(if ($Filter -eq 'ProcessId=72') {71} else {70})
            ExecutablePath = $exe; CommandLine = $exe + ' -NoLogo -NoProfile -NonInteractive -File "' + $scriptPath + '"' }
    }
    if (!(Test-Flag 'service')) { return }
    $path = [IO.Path]::Combine($PSScriptRoot, 'VERNIMP Agent', 'vernimp-agent.exe')
    return @{ State = 'Running'; ProcessId = 71; PathName = '"' + $path + '" service'; StartName = $(if (Test-Flag 'foreign') { 'Other' } else { 'LocalSystem' }); ServiceType = 'Own Process' }
}
function Assert-WorkerAncestors([string] $Path) { if (!$Path.StartsWith($PSScriptRoot)) { throw 'outside_test' } }
function Assert-WorkerAcl([string] $Path) { if ($Path -like '*unsafe*' -or ($Path -like '*removal.lock' -and (Test-Flag 'foreign-lock'))) { throw 'state_acl' } }
function Open-WorkerOperationLock([string] $Directory) { if ($global:SetupAsideOpening) { & $global:SetupAsideOpening }; return [IO.File]::Open((Join-Path $Directory 'operation.lock'), 'OpenOrCreate', 'ReadWrite', 'None') }
function Get-WorkerSystemFolder { return $PSScriptRoot }
function Initialize-WorkerDirectory([string] $Path) { [void][IO.Directory]::CreateDirectory($Path) } # its owner needs an elevated test
function Get-WorkerLocalFqdn { return 'server.example.test' }
function Get-SetupMarker { return @{ Key = ''; Adoption = $false } }
function Get-SetupDeliveryConsent {}
function Test-SetupDomainController { return $false }
function Add-SetupTrayResult($Result) { return $Result }
function Get-OwnedWorkerTask {
    if ((Test-Flag 'query-error') -and (Test-Flag 'paused')) { throw 'unavailable' }
    if (Test-Flag 'task') {
        $exe = [IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell\v1.0\powershell.exe')
        $action = @{ Execute = $exe; Arguments = '-NoLogo -NoProfile -NonInteractive -File "' + [IO.Path]::Combine((Get-WorkerDirectory),'Bootstrap-Worker.ps1') + '"' }
        return @{ State = $(if (Test-Flag 'paused') { 'Ready' } else { 'Running' }); Actions = @($action) }
    }
}
function Stop-WorkerTask {
    Note 'stop'
    if (Test-Flag 'task') { [IO.File]::WriteAllText("$PSScriptRoot/paused", '') }
    if (Test-Flag 'task-holder') { $global:SetupAsideInstance.Dispose() }
}
function Unregister-WorkerTask { Note "unregister $(Test-Locked 'operation.lock') $(Test-Locked 'instance.lock')"; [IO.File]::Delete((Join-Path $PSScriptRoot 'task')) }
function Get-SetupSettings([string] $ServerUrl) { if ($global:SetupAsideLoading) { & $global:SetupAsideLoading }; return @{ ServerUrl = $ServerUrl; Fingerprint = 'b' * 64 } }
function Get-SetupKeyAnswer { return $(if (Test-Flag 'accepted') { 'Known' } else { 'Refused' }) }
function Get-WorkerRemovalKeyNames { if (!(Test-Flag 'missing')) { 'VernimpWorker-' + '3' * 32 }; if (Test-Flag 'two') { 'VernimpWorker-' + '6' * 32 } }
function Open-WorkerKey([string] $Name) {
    if (Test-Flag 'missing') { throw 'no_key' }
    $item = [pscustomobject]@{ KeyName = $Name; ExportPolicy = 'None'; KeyUsage = 'Signing'; IsMachineKey = $true; Fingerprint = $(if (Test-Flag 'different') { '8' * 64 } else { '4' * 64 }) }
    $item | Add-Member ScriptMethod Dispose {}
    $item | Add-Member ScriptMethod Delete {
        if ($this.Fingerprint -ne ('4' * 64)) { throw 'wrong_handle' }
        Remove-WorkerIdentity $this.KeyName
        [IO.File]::WriteAllText("$PSScriptRoot/missing", '')
        if (Test-Flag 'after-key') { throw 'cut_off' }
    }
    return $item
}
function Get-WorkerRemovalFingerprint($Key) { $Key.Fingerprint }
function Remove-WorkerRemovalCertificates($Key) { if ($Key.Fingerprint -ne ('4' * 64)) { throw 'wrong_credentials' } }
function Start-WorkerTask { Note 'start task'; if (!(Test-Flag 'still-paused') -and !(Test-Flag 'delayed')) { [IO.File]::Delete("$PSScriptRoot/paused") } }
function Remove-WorkerIdentity([string] $Key) {
    if ([IO.Directory]::Exists("$PSScriptRoot/VERNIMP-Worker") -or !(Test-Flag 'VERNIMP-Worker.removing\identity.json') -or (Test-Flag 'VERNIMP-Worker.removing\journal.jsonl')) { throw 'wrong_order' }
    if (Test-Flag 'blocked') { throw 'key_busy' }
    Note "key $Key"
}
function Remove-WorkerNpsFiles {}
function Clear-SetupMarker {
    if (Test-Flag 'disappear') { [IO.File]::WriteAllText("$PSScriptRoot/missing", '') }
    if (Test-Flag 'swap') { [IO.File]::WriteAllText("$PSScriptRoot/different", '') }
    if (Test-Flag 'appear') { [IO.File]::Delete("$PSScriptRoot/missing") }
}
function Remove-WorkerRemovalFile([string] $Path, $Handle) {
    if ($Handle) { $Handle.Delete() } else { [IO.File]::Delete($Path) }
    $name = [IO.Path]::GetFileName($Path)
    if (Test-Flag ("interrupt-" + $name)) { throw 'cut_off' }
    if ($name -eq 'instance.lock' -and (Test-Flag 'restore')) {
        [IO.File]::WriteAllText("$PSScriptRoot/VERNIMP-Worker.removing/mode.json",'restored')
    }
    if (Test-Flag ("add-" + $name)) {
        [IO.File]::WriteAllText("$PSScriptRoot/VERNIMP-Worker.removing/new-file.txt",'notes')
    }
    if (Test-Flag 'interrupt') {
        [IO.File]::AppendAllText("$PSScriptRoot/order.txt", [IO.Path]::GetFileName($Path) + ';')
        throw 'power_interrupted'
    }
}
function New-WorkerClock {
    $now = @{ At = [datetime]::new(2026, 12, 24, 9, 0, 0, [DateTimeKind]::Utc) }
    return @{ Utc = { $now.At }.GetNewClosure(); Elapsed = { 0.0 }; Wait = { param($Seconds) $now.At = $now.At.AddSeconds($Seconds); if ($now.At.Second -eq 3 -and $global:SetupAsideWaited) { & $global:SetupAsideWaited } }.GetNewClosure() }
}
'@ + [Environment]::NewLine + $define))
        function Invoke-Phase([string] $Name, $Page) {
            [IO.File]::Delete("$folder/calls.txt")
            $WizardData = @{ Server = @{ ServerUrl = 'https://new.example.test:8444/'; Fingerprint = 'b' * 64 } }
            if ($Page -and $Page['Release']) { $WizardData.Release = $Page.Release }
            elseif ($Page) { $WizardData.Key = $Page.Key; $WizardData.Records = $Page.Records }
            $result = & "$folder/Steps.ps1" -Phase $Name
            $script:Calls = if ([IO.File]::Exists("$folder/calls.txt")) { [IO.File]::ReadAllText("$folder/calls.txt") } else { '' }
            return $result
        }
        # A file as Windows gives it to a program that shares nothing.
        function Open-Alone([string] $Name) { return [IO.File]::Open((Join-Path $state $Name), 'OpenOrCreate', 'ReadWrite', 'None') }
        function Set-Flag([string[]] $Names) { foreach ($name in $Names) { [IO.File]::WriteAllText("$folder/$name", '') } }
        function Get-Records([string] $Path) { return (@([IO.Directory]::GetFiles($Path) | Sort-Object | Where-Object { $_ -cnotlike '*.lock' } | ForEach-Object { [IO.Path]::GetFileName($_) + '=' + (Get-WorkerFileHash $_) }) -join ' ') }
        $script:op = 0
        function Start-Operation($Journal) {
            $id = 'op_' + (++$script:op)
            Add-WorkerJournal $Journal @{ phase = 'intent'; id = $id }
            [void]$Journal.Seen.Add($id)
            return $id
        }
        # The former agent of a computer, or with another number the one that takes its place.
        function Save-Agent([string] $Number) {
            Save-WorkerIdentityState @{ Directory = $state } ([ordered]@{ origin = 'https://old.example.test:8444/'; hostname = 'server.example.test'; root = 'b' * 64
                key = 'VernimpWorker-' + '3' * 32; public_key = $Number * 64; receipt = [Vernimp.Windows.Secret]::None(); id = 'host_1'; client = '5' * 64 })
        }
        function Stop-Operation($Journal, [string] $Id) { Add-WorkerJournal $Journal @{ phase = 'result'; id = $Id; report = @{ id = $Id; lease = 'lease_1'; status = 'ok'; result = @{} } } }
        $old = '1' * 64; $new = '2' * 64
        $sql = @{ kind = 'sql_server'; params = @{ instance = 'LAB1' } }
        $dc = @{ kind = 'ldaps'; params = @{ dc_fqdn = 'dc.lab.example' } }
        function Add-ServiceIntent($Journal, [string] $Id, $Binding, [string] $Grant = '') {
            Add-WorkerServiceEvent $Journal @{ phase = 'service_intent'; id = $Id; binding = $Binding; previous = $old; written = $new; from = @('certificate=a'); to = @('certificate=b'); settings = ''; grant = $Grant; services = @(); stamp = '' }
        }
    }
    BeforeEach {
        $global:SetupAsideLoading = $null; $global:SetupAsideOpening = $null; $global:SetupAsideWaited = $null
        foreach ($entry in Get-ChildItem -LiteralPath $folder -Force) {
            if ($entry.PSIsContainer) { [IO.Directory]::Delete($entry.FullName, $true) }
            elseif (!$entry.Extension -or $entry.Name -match '^(interrupt|add)-') { $entry.Delete() }
        }
        [void][IO.Directory]::CreateDirectory($state)
        [void][IO.Directory]::CreateDirectory("$folder/VERNIMP Agent")
        [IO.File]::WriteAllText("$folder/VERNIMP Agent/vernimp-agent.exe", 'installed')
        Save-Agent '4'
        [IO.File]::WriteAllText((Join-Path $state 'mode.json'), 'as it was')
        $journal = Open-WorkerJournal $state
        Stop-Operation $journal (Start-Operation $journal)
        Set-Flag 'service'
    }
    AfterAll { Remove-Variable SetupAsideLoading, SetupAsideOpening, SetupAsideWaited, SetupAsideThere -Scope Global -ErrorAction SilentlyContinue }

    It 'releases only the reviewed identity, with a final check before deleting the service and a rename before the key' {
        $before = Get-Records $state
        $page = Invoke-Phase 'ShowRelease'
        $page.Step | Should -BeExactly 'Release'
        $page.Release.Fingerprint | Should -BeExactly ('4' * 64)
        $page.Release.Address | Should -BeExactly 'https://old.example.test:8444/'
        Get-Records $state | Should -BeExactly $before
        $script:Calls | Should -BeExactly ''
        Save-Agent '9'
        (Invoke-Phase 'Release' $page).Step | Should -BeExactly 'ReleaseBlocked'
        $script:Calls | Should -BeExactly ''
        Save-Agent '4'
        Set-Flag 'different'
        (Invoke-Phase 'Release' $page).Step | Should -BeExactly 'ReleaseBlocked'
        $script:Calls | Should -BeExactly ''
        [IO.File]::Delete("$folder/different")
        (Invoke-Phase 'Release' $page).Step | Should -BeExactly 'Released'
        $script:Calls | Should -BeExactly ('pause True True;stop;uninstall;unregister True True;key VernimpWorker-' + '3' * 32 + ';')
        [IO.Directory]::Exists($state) | Should -BeFalse
        [IO.Directory]::Exists("$state.removing") | Should -BeFalse
        (Invoke-Phase 'Check').Step | Should -BeExactly 'Connect'
    }

    It 'covers the PowerShell and Go writers with the removal catalogue' {
        $code = [regex]::Match([IO.File]::ReadAllText("$worker/embed.go"), '(?m)^//go:embed (Binary-Worker\.ps1 .+)$').Groups[1].Value.Trim().Split(' ')
        $code | Should -Contain 'Binary-Worker.ps1'
        foreach ($name in $code) { Test-WorkerRemovalRecord $name -Code | Should -BeTrue -Because $name }
        $external = 'adcs-operations.json','release-keys.json','tomcat-inventory.json','removal.lock','removal.json'
        # Include the installer, collectors and journals, excluding the catalogue itself.
        foreach ($source in Get-ChildItem -LiteralPath $worker -Filter '*.ps1') {
            $text = [IO.File]::ReadAllText($source.FullName) -creplace '(?s)function Test-WorkerRemovalRecord\b.*?\n}', ''
            foreach ($m in [regex]::Matches($text, "'([a-z0-9-]+\.(?:jsonl?|log|pending|suspended|cer|lock|bin)|roles-disabled|agent-legacy-mode-sent)'")) {
                $name = $m.Groups[1].Value
                if ($name -cnotin $external) { Test-WorkerRemovalRecord $name | Should -BeTrue -Because "$source $name" }
            }
        }
        $agent = "$worker/../../internal/agent"
        $go = @(foreach ($source in Get-ChildItem -LiteralPath $agent -Filter '*_windows.go') { [IO.File]::ReadAllText($source.FullName) }) -join [Environment]::NewLine
        $go += [IO.File]::ReadAllText("$agent/update_publisher.go")
        $go += [IO.File]::ReadAllText("$agent/install.go")
        $names = foreach ($m in [regex]::Matches($go, '(?:filepath\.Join\([\w.]+\.state|os\.OpenFile\(filepath\.Join\(dir), "([^"]+)"|(?:agentActive|agentHistory|publisherRotationFile|installLockName)\s+= "([^"]+)"')) {
            $name = $m.Groups[1].Value + $m.Groups[2].Value
            if ($name -ceq 'agent-rolled-back-') { $name += 'a' * 64 }
            $name
        }
        $names | Should -Contain 'agent-request-history.json'
        $names | Should -Contain 'agent-install.log'
        $names | Should -Contain 'release-rotation.json'
        foreach ($number in '0','9','4294967295') {
            Test-WorkerRemovalRecord ".agent-$number" -Code | Should -BeTrue
            Test-WorkerRemovalRecord ".agent-$number" | Should -BeTrue
            Test-WorkerRemovalRecord ".agent-update-$number" | Should -BeTrue
            Test-WorkerRemovalRecord ".agent-update-$number" -Code | Should -BeFalse
        }
        foreach ($name in $names + @('agent-request-history.json.tmp')) {
            Test-WorkerRemovalRecord $name | Should -BeTrue -Because $name
        }
        foreach ($name in $script:WorkerCodeFiles + @('identity.json','mode.json','roles-disabled','roots.json','holds.json',
            'delivery-consent.json','initialize-consent.json','enrollment-consent.json','task.suspended','upgrade.pending',
            'agent-legacy-mode-sent','worker.log','agent-update.log','adcs-job_0123456789abcdef01234567.json','local-key-job_0123456789abcdef01234567.json',
            ('iis-created-' + '1' * 64 + '.json'),('service-settings-' + 'f' * 64 + '.json'))) {
            Test-WorkerRemovalRecord $name | Should -BeTrue -Because $name
            foreach ($suffix in '.new','.old') { Test-WorkerRemovalRecord ($name + $suffix) | Should -BeFalse -Because "$name$suffix" }
        }
        foreach ($name in $external + @('removal.json.new','journal.jsonl.old','adcs-operations.json.new','adcs-operations.json.old',
            'local-key-.json','adcs-a-b.json','adcs-op_2.json','local-key-job_1.json',
            ('adcs-job_' + 'a' * 23 + '.json'),('local-key-job_' + '0' * 25 + '.json'),('local-key-job_' + 'A' * 24 + '.json'),'iis-created-a.json','mode.json.old.new','.agent-00000000000',
            ('a' * 32 + '.new'),('a' * 32 + '.new.old'))) {
            Test-WorkerRemovalRecord $name | Should -BeFalse -Because $name
        }
    }

    It 'pins the name and bytes of a record and the removal decision until deletion' {
        foreach ($name in 'mode.json','removal.json') {
            $path = Join-Path $state $name
            [IO.File]::WriteAllText($path,'owned')
            $hash = Get-WorkerFileHash $path
            $replacement = "$state/other"
            [IO.File]::WriteAllText($replacement,'other')
            $file = Open-WorkerRemovalFile $path -Decision:($name -eq 'removal.json')
            try {
                { [IO.File]::WriteAllText($path,'changed') } | Should -Throw
                { [IO.File]::Replace($replacement,$path,"$state/backup") } | Should -Throw
                { [IO.File]::Move($path,"$state/moved") } | Should -Throw
                $file.Digest() | Should -BeExactly $hash
                $file.Delete()
            } finally { $file.Dispose() }
            [IO.File]::Exists($path) | Should -BeFalse
            [IO.File]::ReadAllText($replacement) | Should -BeExactly 'other'
        }
    }

    It 'protects unexpected files before stopping anything in <area>' -ForEach @(@{area='state'},@{area='agent-code'}) {
        $page = Invoke-Phase 'ShowRelease'
        $where = if ($area -eq 'state') { $state } else { [IO.Directory]::CreateDirectory("$state/agent-code").FullName }
        [IO.File]::WriteAllText("$where/recovery-notes.txt",'other')
        $result = Invoke-Phase 'Release' $page
        $result.Step | Should -BeExactly 'ReleaseBlocked'
        $result.Message | Should -Match 'move.*recovery-notes.txt'
        $script:Calls | Should -BeExactly ''
        [IO.File]::ReadAllText("$where/recovery-notes.txt") | Should -BeExactly 'other'
    }

    It 'leaves lookalikes in place and names them before stopping the agent' {
        $page = Invoke-Phase 'ShowRelease'
        $page.Step | Should -BeExactly 'Release'
        $hidden = [char]0x200b
        [void][IO.Directory]::CreateDirectory("$state/agent-code")
        foreach ($name in 'adcs-backup.json.old','local-key-notes.json.new','local-key-notes.json','adcs-backup.json',
            '.agent-0001','.agent-9999999999','.agent-update-00','.agent-update-4294967296',"worker$hidden.log",
            "instance$hidden.lock","Windows$hidden.ps1","service-changes-2$hidden.jsonl",'mode.json.old',
            'agent-code/.agent-0001','agent-code/.agent-9999999999',"agent-code/Wire$hidden.ps1") {
            $path = [IO.Path]::GetFullPath("$state/$name")
            [IO.File]::WriteAllText($path,'keep')
            $result = Invoke-Phase 'Release' $page
            $result.Step | Should -BeExactly 'ReleaseBlocked' -Because $name
            $result.Message.Contains($path) | Should -BeTrue -Because $name
            $script:Calls | Should -BeExactly ''
            [IO.File]::ReadAllText($path) | Should -BeExactly 'keep'
            [IO.File]::Delete($path)
        }
    }

    It 'names a busy ordinary file <file> in setup before stopping anything' -ForEach @(
        @{file='worker.log'}, @{file='agent-code/Wire.ps1'}
    ) {
        [void][IO.Directory]::CreateDirectory("$state/agent-code")
        $log = [IO.Path]::GetFullPath("$state/$file")
        $busy = Open-Alone $file
        try {
            $result = Invoke-Phase 'ShowRelease'
            $result.Step | Should -BeExactly 'ReleaseBlocked'
            $result.Message | Should -BeExactly "Cannot open $log. Check permissions, close programs using the file and try again."
            $script:Calls | Should -BeExactly ''
        } finally { $busy.Dispose() }
        (Invoke-Phase 'ShowRelease').Step | Should -BeExactly 'Release'
    }

    It 'names unexpected directories before stopping or unregistering anything' {
        foreach ($name in 'personal','agent-code\personal',("agent-" + [char]0x200b + "code")) {
            $where = [IO.Directory]::CreateDirectory((Join-Path $state $name))
            (Invoke-Phase 'ShowRelease').Message.Contains($where.FullName) | Should -BeTrue
            $script:Calls | Should -BeExactly ''
            $where.Delete()
        }
    }

    It 'blocks an altered survivor during deletion on retry <action>' -ForEach @(
        @{action='restore';file='mode.json'}, @{action='add-instance.lock';file='new-file.txt'}, @{action='add-identity.json';file='new-file.txt'}
    ) {
        Set-Flag 'interrupt-agent-install.lock'
        (Invoke-Phase 'Release' (Invoke-Phase 'ShowRelease')).Step | Should -BeExactly 'ReleaseBlocked'
        Set-Flag $action
        $result = Invoke-Phase 'Check'
        $result.Step | Should -BeExactly 'ReleaseBlocked'
        $result.Message | Should -Match ("move.*" + $file)
        [IO.File]::Exists("$state.removing/removal.json") | Should -BeTrue
        if ($action -ne 'add-identity.json') { $script:Calls | Should -Not -Match 'key ' }
        [IO.File]::Move("$state.removing/$file","$folder/saved")
        (Invoke-Phase 'Check').Step | Should -BeExactly 'Released'
    }

    It 'requires a successful Scheduler query and an owned root registration' {
        function Get-ScheduledTask {
            [CmdletBinding()]param()
            if ($failQuery) { throw 'unavailable' }
            $registration
        }
        $failQuery = $false
        $registration = @{ TaskName = 'VERNIMP Worker'; TaskPath = '\other\'; Principal = @{ UserId = 'SYSTEM' }
            Actions = @(@{ WorkingDirectory = $state; Execute = [IO.Path]::Combine([Environment]::SystemDirectory,'WindowsPowerShell\v1.0\powershell.exe')
                Arguments = '-NoLogo -NoProfile -NonInteractive -File "' + (Join-Path $state 'Bootstrap-Worker.ps1') + '"' }) }
        Get-OwnedWorkerTask $state | Should -BeNullOrEmpty
        $registration.TaskPath = '\'
        (Get-OwnedWorkerTask $state).TaskName | Should -BeExactly 'VERNIMP Worker'
        $registration.Actions[0].WorkingDirectory = $folder
        { Get-OwnedWorkerTask $state } | Should -Throw '*worker_task_not_owned*'
        $failQuery = $true
        { Get-OwnedWorkerTask $state } | Should -Throw '*worker_task_query_failed*'
    }

    It 'attributes instance.lock before stopping and waits for release by <holder>' -ForEach @(
        @{holder='bridge'}, @{holder='task-holder'}, @{holder='stuck'}, @{holder='foreign bridge'}, @{holder='foreign task'}
    ) {
        if ($holder -like '*bridge') { Set-Flag 'bridge' }
        else { [IO.File]::Delete("$folder/service"); Set-Flag 'task' }
        if ($holder -eq 'task-holder') { Set-Flag 'task-holder' }
        $global:SetupAsideInstance = Open-Alone 'instance.lock'
        try {
            $review = Invoke-Phase 'ShowRelease'
            $review.Step | Should -BeExactly 'Release'
            if ($holder -like 'foreign*') {
                Set-Flag 'foreign-holder'
                (Invoke-Phase 'ShowRelease').Message | Should -Match 'instance.lock'
            }
            $result = Invoke-Phase 'Release' $review
            if ($holder -in 'bridge','task-holder') { $result.Step | Should -BeExactly 'Released' }
            else {
                $result.Message | Should -Match 'instance.lock'
                [IO.File]::Exists("$state/identity.json") | Should -BeTrue
                if ($holder -eq 'stuck') { $script:Calls | Should -BeExactly 'stop;start task;' }
                else { $script:Calls | Should -BeExactly '' }
            }
        } finally { $global:SetupAsideInstance.Dispose(); Remove-Variable SetupAsideInstance -Scope Global }
    }

    It 'refuses nonempty locks before stopping the active agent or sweeping a remnant' {
        foreach ($name in 'agent-install.lock','operation.lock','instance.lock') {
            [IO.File]::WriteAllText("$state/$name",'notes')
            (Invoke-Phase 'ShowRelease').Message | Should -Match ("move.*" + $name)
            $script:Calls | Should -BeExactly ''
            (Invoke-Phase 'SetAside' (Invoke-Phase 'Check')).Message | Should -Match ("move.*" + $name)
            $script:Calls | Should -Not -Match 'uninstall|stop|unregister'
            [IO.File]::Delete("$state/$name")
        }
        [IO.Directory]::Move($state,$aside)
        [IO.File]::Delete("$folder/service")
        [void][IO.Directory]::CreateDirectory($state)
        $lookalike = Join-Path $state ("instance" + [char]0x200b + ".lock")
        [IO.File]::WriteAllText($lookalike,'')
        (Invoke-Phase 'Check').Step | Should -BeExactly 'Unreadable'
        (Invoke-Phase 'ShowRelease').Message.Contains($lookalike) | Should -BeTrue
        [IO.File]::Delete($lookalike)
        [IO.File]::WriteAllText("$state/agent-install.lock",'notes')
        (Invoke-Phase 'Check').Message | Should -Match 'move.*agent-install.lock'
        [IO.File]::ReadAllText("$state/agent-install.lock") | Should -BeExactly 'notes'
    }

    It 'keeps an orphan decision staging file and needs a fresh review after backup' {
        [IO.File]::Delete("$folder/service")
        [IO.Directory]::Move($state,"$state.removing")
        [IO.File]::WriteAllText("$state.removing/removal.json.new",'torn')
        (Invoke-Phase 'Check').Message | Should -Match 'Move .*removal.json.new'
        [IO.File]::Move("$state.removing/removal.json.new","$folder/saved")
        $review = Invoke-Phase 'Check'
        $review.Step | Should -BeExactly 'Release'
        (Invoke-Phase 'Release' $review).Step | Should -BeExactly 'Released'
    }

    It 'preserves a file arriving after the decision is deleted' {
        Set-Flag 'add-removal.json'
        (Invoke-Phase 'Release' (Invoke-Phase 'ShowRelease')).Message | Should -Match 'Move .*new-file.txt'
        (Invoke-Phase 'Check').Message | Should -Match 'Move .*new-file.txt'
        [IO.File]::Move("$state.removing/new-file.txt","$folder/saved")
        $result = Invoke-Phase 'Check'
        $result.Step | Should -BeExactly 'Released'
        $result.Message | Should -Match 'cannot confirm'
    }

    It 'rechecks inventory without replaying a key action for a <case> outcome' -ForEach @(
        @{case='legacy';tail=''}, @{case='torn';tail=([char]10 + '{"Rem')}, @{case='corrupt';tail=([char]10 + 'bad' + [char]10)}
    ) {
        $original = [IO.File]::ReadAllBytes("$state/identity.json")
        Set-Flag 'interrupt-identity.json'
        (Invoke-Phase 'Release' (Invoke-Phase 'ShowRelease')).Step | Should -BeExactly 'ReleaseBlocked'
        $path = "$state.removing/removal.json"
        $plan = [IO.File]::ReadAllLines($path)[0]
        [IO.File]::WriteAllText($path,$plan + $tail)
        [IO.File]::Delete("$folder/missing")
        if ($case -ne 'legacy') {
            [IO.File]::Delete("$folder/interrupt-identity.json")
            [IO.File]::WriteAllBytes("$state.removing/identity.json",$original)
        }
        $result = Invoke-Phase 'Check'
        $result.Step | Should -BeExactly 'Released'
        $result.Message | Should -Match 'cannot confirm.*certificates'
        $result.Message | Should -Match 'VernimpWorker-'
        $script:Calls | Should -BeExactly ''
    }

    It 'reports retained keys when interrupted after <file>' -ForEach @(@{file='identity.json'},@{file='removal.json'}) {
        Set-Flag 'blocked'
        (Invoke-Phase 'Release' (Invoke-Phase 'ShowRelease')).Step | Should -BeExactly 'ReleaseBlocked'
        Set-Flag @('different',("interrupt-" + $file))
        (Invoke-Phase 'Check').Step | Should -BeExactly 'ReleaseBlocked'
        $result = Invoke-Phase 'Check'
        $result.Step | Should -BeExactly 'Released'
        $result.Message | Should -Match 'VernimpWorker-'
        if ($file -eq 'removal.json') { $result.Message | Should -Match 'cannot confirm' }
    }

    # A decision belongs only in .removing. Also test a misplaced copy
    # in the active folder: it must never authorize removal.
    It 'finishes recovery with <identity>, <registrations>, <code>, <folders>' -ForEach @(
        foreach ($identity in 'readable','damaged','missing') {
            foreach ($registrations in 'none','service','task','service and task') {
                foreach ($code in 'absent','empty','populated') {
                    foreach ($folders in 'active','active with decision','both','both with decision','detached','detached with decision') {
                        @{ identity=$identity; registrations=$registrations; code=$code; folders=$folders }
                    }
                }
            }
        }
    ) {
        Set-Flag 'accepted'
        if ($registrations -notmatch 'service') { [IO.File]::Delete("$folder/service") }
        if ($registrations -match 'task') { Set-Flag 'task' }
        if ($identity -eq 'damaged') { [IO.File]::WriteAllText("$state/identity.json",'damaged') }
        $digest = Get-WorkerRemovalDigest $state
        if ($identity -eq 'missing') { [IO.File]::Delete("$state/identity.json") }
        if ($code -ne 'absent') { [void][IO.Directory]::CreateDirectory("$state/agent-code") }
        if ($code -eq 'populated') { [IO.File]::WriteAllText("$state/agent-code/Wire.ps1",'installed') }
        $pending = "$state.removing"
        if ($folders -like 'detached*') {
            [IO.Directory]::Move($state,$pending)
            if ($folders -like '*decision') {
                # The two ordinary records have already been deleted.
                [IO.File]::Delete("$pending/mode.json")
                [IO.File]::Delete("$pending/journal.jsonl")
            }
        } elseif ($folders -like 'both*') {
            [void][IO.Directory]::CreateDirectory($pending)
            [IO.File]::WriteAllText("$pending/identity.json",'previous')
            $digest = Get-WorkerRemovalDigest $pending
        }
        if ($folders -like '*decision') {
            $plan = @{ File='identity.json'; Digest=$digest; RemoveKey=$false; Records=@() }
            $where = if ($folders -eq 'active with decision') { $state } else { $pending }
            [IO.File]::WriteAllText("$where/removal.json",(ConvertTo-Json -Compress $plan))
        }
        $page = Invoke-Phase 'Check'
        if ($folders -like 'detached*') {
            if ($registrations -ne 'none') {
                $page.Step | Should -BeExactly 'ReleaseBlocked'
                $page.Message | Should -Match 'uninstall the remaining program'
                $script:Calls | Should -BeExactly ''
                # Simulate the administrator removing the remaining registrations.
                [IO.File]::Delete("$folder/service")
                [IO.File]::Delete("$folder/task")
                $page = Invoke-Phase 'Check'
            }
            if ($code -ne 'absent') {
                $page.Step | Should -BeExactly 'ReleaseBlocked'
                $page.Message | Should -Match 'Move .*agent-code to a protected backup'
                [IO.Directory]::Move("$pending/agent-code","$folder/saved-code")
                $page = Invoke-Phase 'Check'
            }
            if ($folders -like '*decision') {
                $page.Step | Should -BeExactly 'Released'
                $script:Calls | Should -BeExactly ''
            } elseif ($identity -eq 'missing') {
                $page.Step | Should -BeExactly 'ReleaseBlocked'
                $page.Message | Should -Match 'Move .*protected backup'
                [IO.Directory]::Move($pending,"$folder/saved")
                (Invoke-Phase 'Check').Step | Should -BeExactly 'Connect'
                return
            }
        } else {
            if ($identity -eq 'missing') {
                $page.Step | Should -BeExactly 'Unreadable'
                $page.File | Should -BeExactly (Join-Path $state 'identity.json')
                Save-Agent '4' # restore this computer's backup, then Check again
                $page = Invoke-Phase 'Check'
            }
            if ($identity -eq 'damaged') { $page.Step | Should -BeExactly 'Unreadable' }
            elseif ($registrations -match 'service') { $page.Step | Should -BeExactly 'Adcs' }
            elseif ($registrations -eq 'task') {
                $page.Step | Should -BeExactly 'ReleaseBlocked'
                $page.CanReview | Should -BeTrue
            } else { $page.Step | Should -BeExactly 'Return' }
            $expected = $page.Step
            $page = Invoke-Phase 'ShowRelease'
            if ($folders -ne 'active') {
                $page.Step | Should -BeExactly 'ReleaseBlocked'
                $script:Calls | Should -BeExactly ''
                if ($folders -eq 'active with decision') {
                    $page.Message | Should -Match 'Move .*removal.json to a protected backup'
                    [IO.File]::Move("$state/removal.json","$folder/saved")
                } else {
                    $page.Message | Should -Match 'Move .*removing to a protected backup'
                    [IO.Directory]::Move($pending,"$folder/saved")
                    [IO.File]::ReadAllText("$folder/saved/identity.json") | Should -BeExactly 'previous'
                }
                (Invoke-Phase 'Check').Step | Should -BeExactly $expected
                $page = Invoke-Phase 'ShowRelease'
            }
        }
        if ($page.Step -ne 'Released') {
            $page.Step | Should -BeExactly 'Release'
            if ($identity -eq 'damaged') {
                $page = Invoke-Phase 'ConfirmRelease' $page
                $page.Step | Should -BeExactly 'ConfirmRelease'
                $script:Calls | Should -BeExactly ''
            }
            (Invoke-Phase 'Release' $page).Step | Should -BeExactly 'Released'
            if ($identity -eq 'damaged') { $script:Calls | Should -Not -Match 'key ' }
        }
        (Invoke-Phase 'Check').Step | Should -BeExactly 'Connect'
    }

    It 'offers a working next step after partial uninstall with <left>' -ForEach @(
        @{left='damaged with code';next='review removal';page='Unreadable'},
        @{left='damaged';next='restore';page='Unreadable'}, @{left='code';next='review removal';page='Release'},
        @{left='task';next='Task Scheduler';page='Release'}, @{left='unknown';next='unknown';page='Release'},
        @{left='identity';next='reinstall';page='Return'}
    ) {
        Set-Flag @('older','accepted')
        if ($page -eq 'Unreadable') { [IO.File]::WriteAllText("$state/identity.json",'damaged') }
        if ($left -in 'code','task','unknown') { Set-Flag 'task' }
        if ($left -eq 'damaged with code') {
            [void][IO.Directory]::CreateDirectory("$state/agent-code")
            [IO.File]::WriteAllText("$state/agent-code/Wire.ps1",'installed')
        }
        if ($left -eq 'code') { [void][IO.Directory]::CreateDirectory("$state/agent-code") }
        if ($left -eq 'task') { Set-Flag 'still-paused' }
        if ($left -eq 'unknown') { Set-Flag 'query-error' }
        $review = Invoke-Phase 'ShowRelease'
        if ($page -eq 'Unreadable') { $review = Invoke-Phase 'ConfirmRelease' $review }
        $result = Invoke-Phase 'Release' $review
        $result.Message | Should -Match $next
        if ($left -ne 'identity') { $result.Message | Should -Not -Match 'reinstall' }
        $result.CanReview | Should -BeTrue
        if ($left -eq 'unknown') { [IO.File]::Delete("$folder/query-error") }
        [IO.File]::Delete("$folder/older")
        if ($left -eq 'identity') {
            (Invoke-Phase 'Check').Step | Should -BeExactly 'Return'
            (Invoke-Phase 'Return').Step | Should -BeExactly 'Done'
            [IO.File]::Exists("$folder/service") | Should -BeTrue
            [IO.File]::Exists("$state/identity.json") | Should -BeTrue
        } else {
            $again = Invoke-Phase 'Check'
            if ($page -eq 'Unreadable') { $again.Step | Should -BeExactly 'Unreadable' }
            else { $again.CanReview | Should -BeTrue }
            $review = Invoke-Phase 'ShowRelease'
            $review.Step | Should -BeExactly 'Release'
            if ($page -eq 'Unreadable') {
                $review = Invoke-Phase 'ConfirmRelease' $review
                $review.Step | Should -BeExactly 'ConfirmRelease'
                $script:Calls | Should -BeExactly ''
            }
            (Invoke-Phase 'Release' $review).Step | Should -BeExactly 'Released'
            (Invoke-Phase 'Check').Step | Should -BeExactly 'Connect'
        }
    }

    It 'refuses a release with unverified records, an update, a competing lock or a change after review' {
        $page = Invoke-Phase 'ShowRelease'
        foreach ($file in 'agent-install.lock','operation.lock','journal.jsonl') {
            $held = Open-Alone $file
            try { (Invoke-Phase 'Release' $page).Step | Should -BeExactly 'ReleaseBlocked' } finally { $held.Dispose() }
            $script:Calls | Should -BeExactly ''
        }
        foreach ($file in 'upgrade.pending','agent-update.json','unsafe.json') {
            [IO.File]::WriteAllText("$state/$file", 'x')
            (Invoke-Phase 'Release' $page).Step | Should -BeExactly 'ReleaseBlocked'
            $script:Calls | Should -BeExactly ''
            [IO.File]::Delete("$state/$file")
        }
        Set-Flag 'late'
        (Invoke-Phase 'Release' $page).Step | Should -BeExactly 'ReleaseBlocked'
        $script:Calls | Should -BeExactly 'pause True True;stop;restart;'
        $before = Get-Records $state
        (Invoke-Phase 'ShowRelease').Message | Should -Match 'cut off'
        (Invoke-Phase 'Release' $page).Step | Should -BeExactly 'ReleaseBlocked'
        $script:Calls | Should -BeExactly ''
        Get-Records $state | Should -BeExactly $before
        [IO.File]::AppendAllText($journal.Path, '{"id":')
        (Invoke-Phase 'ShowRelease').Message | Should -Match 'journal.jsonl'
        $script:Calls | Should -BeExactly ''
    }

    It 'refuses a different service or a running dependent before offering or starting removal' {
        $page = Invoke-Phase 'ShowRelease'
        $page.Step | Should -BeExactly 'Release'
        foreach ($flag in 'foreign','dependent') {
            Set-Flag $flag
            (Invoke-Phase 'ShowRelease').Step | Should -BeExactly 'ReleaseBlocked'
            (Invoke-Phase 'Release' $page).Step | Should -BeExactly 'ReleaseBlocked'
            $script:Calls | Should -BeExactly ''
            [IO.File]::Delete("$folder/$flag")
        }
    }

    It 'requires a second confirmation of exactly the damaged file and leaves every candidate key' {
        [IO.File]::WriteAllText("$state/identity.json", 'damaged')
        $page = Invoke-Phase 'ShowRelease'
        $page.Step | Should -BeExactly 'Release'
        $page.Release.Unreadable | Should -BeTrue
        $page.Release.Digest | Should -BeExactly (Get-WorkerFileHash "$state/identity.json")
        (Invoke-Phase 'Release' $page).Step | Should -BeExactly 'ReleaseBlocked'
        $confirmation = Invoke-Phase 'ConfirmRelease' $page
        $confirmation.Step | Should -BeExactly 'ConfirmRelease'
        $script:Calls | Should -BeExactly ''
        [IO.File]::WriteAllText("$state/identity.json", 'damaged again')
        (Invoke-Phase 'Release' $confirmation).Step | Should -BeExactly 'ReleaseBlocked'
        Save-Agent '4'
        (Invoke-Phase 'Release' $confirmation).Step | Should -BeExactly 'ReleaseBlocked'
        [IO.File]::WriteAllText("$state/identity.json", 'damaged')
        Set-Flag 'two'
        $result = Invoke-Phase 'Release' $confirmation
        $result.Step | Should -BeExactly 'Released'
        $script:Calls | Should -Not -Match 'key '
        foreach ($n in '3','6') { $result.Message | Should -Match ('VernimpWorker-' + $n * 32) }
    }

    It 'never deletes the sole remaining key for a damaged identity' {
        [IO.File]::WriteAllText("$state/identity.json", 'damaged')
        $page = Invoke-Phase 'ShowRelease'
        $result = Invoke-Phase 'Release' (Invoke-Phase 'ConfirmRelease' $page)
        $result.Step | Should -BeExactly 'Released'
        $script:Calls | Should -Not -Match 'key '
        $result.Message | Should -Match ('VernimpWorker-' + '3' * 32)
    }

    It 'keeps a key changed or newly present at the last step <change>' -ForEach @(@{change='swap'},@{change='appear'}) {
        if ($change -eq 'appear') { Set-Flag 'missing' }
        Set-Flag $change
        $result = Invoke-Phase 'Release' (Invoke-Phase 'ShowRelease')
        $result.Step | Should -BeExactly 'Released'
        $script:Calls | Should -Not -Match 'key '
        $result.Message | Should -Match ('VernimpWorker-' + '3' * 32)
    }

    It 'does not authorize a later key when the reviewed key vanished before the decision' {
        Set-Flag @('disappear','interrupt')
        (Invoke-Phase 'Release' (Invoke-Phase 'ShowRelease')).Step | Should -BeExactly 'ReleaseBlocked'
        [IO.File]::Delete("$folder/interrupt")
        [IO.File]::Delete("$folder/missing")
        $result = Invoke-Phase 'Check'
        $result.Step | Should -BeExactly 'Released'
        $result.Message | Should -Match 'VernimpWorker-'
        $script:Calls | Should -BeExactly ''
    }

    It 'refuses duplicate case variants even on a case-sensitive directory' {
        { Get-WorkerRemovalIdentityFile $state @('identity.json','Identity.json') } | Should -Throw '*identity_missing_or_ambiguous*'
    }

    It 'retains a restored Identity.json when the key is busy and finishes on retry' {
        Rename-Item -LiteralPath "$state/identity.json" -NewName 'restored'
        Rename-Item -LiteralPath "$state/restored" -NewName 'Identity.json'
        Set-Flag 'blocked'
        (Invoke-Phase 'Release' (Invoke-Phase 'ShowRelease')).Step | Should -BeExactly 'ReleaseBlocked'
        [IO.File]::Exists("$state.removing/Identity.json") | Should -BeTrue
        [IO.File]::Delete("$folder/blocked")
        (Invoke-Phase 'Check').Step | Should -BeExactly 'Released'
        $script:Calls | Should -Match 'key '
    }

    It 'resumes after each actual deletion, including journal before local key and the final decision' {
        $at = ConvertTo-WorkerUtc (& (New-WorkerClock).Utc)
        $job = 'job_0123456789abcdef01234567'
        $record = @{ job = $job; at = $at; spec = 'a' * 64; public = ''; csr = ''
            expired = $false; linked = $true; request_hash = ''; key_id = ''; server_at = '' }
        Write-WorkerText "$state/local-key-$job.json" (ConvertTo-Json -Compress $record)
        $id = Start-Operation $journal
        Add-WorkerJournal $journal @{ phase = 'import_intent'; id = $id; fingerprint = $new; key = Get-WorkerLocalKeyName $job; had_leaf = $false; prior_key = $null; intermediates = @() }
        Add-WorkerJournal $journal @{ phase = 'result'; id = $id; report = @{ id = $id; lease = 'lease_1'; status = 'ok'; result = @{} }
            effect = @{ kind = 'import_pfx'; fingerprint = $new; at = $at } }
        [IO.File]::WriteAllText("$folder/order.txt", '')
        Set-Flag 'interrupt'
        $page = Invoke-Phase 'ShowRelease'
        $page.Step | Should -BeExactly 'Release'
        $result = Invoke-Phase 'Release' $page
        $result.Step | Should -BeExactly 'ReleaseBlocked'
        $order = "$folder/order.txt"
        for ($i = 0; $i -lt 12 -and $result.Step -ne 'Released'; $i++) {
            $deleted = [IO.File]::ReadAllText($order)
            $deleted | Should -Not -BeNullOrEmpty
            if ($deleted -notlike '*removal.json;') { [IO.File]::Exists("$state.removing/removal.json") | Should -BeTrue }
            $result = Invoke-Phase 'Check'
        }
        $result.Step | Should -BeExactly 'Released'
        [IO.File]::ReadAllText($order) | Should -Match "journal.jsonl;.*local-key-$job.json;.*Identity.json;removal.json;$"
        [IO.Directory]::Exists("$state.removing") | Should -BeFalse
    }

    It 'retries after key deletion with a replacement key and the original identity still there' {
        Set-Flag 'after-key'
        (Invoke-Phase 'Release' (Invoke-Phase 'ShowRelease')).Step | Should -BeExactly 'ReleaseBlocked'
        $script:Calls | Should -Match 'key VernimpWorker'
        [IO.File]::Delete("$folder/missing")
        Set-Flag 'different'
        $resume = Invoke-Phase 'Check'
        $resume.Step | Should -BeExactly 'Released'
        $resume.Message | Should -Match 'VernimpWorker-'
        $script:Calls | Should -BeExactly ''
    }

    It 'refuses a changed or unexpected survivor after a partial deletion' {
        # A detached tree never needs instance.lock. It must not be added on resume.
        [IO.File]::Delete("$folder/service")
        [IO.Directory]::Move($state, "$state.removing")
        Set-Flag 'interrupt'
        (Invoke-Phase 'Release' (Invoke-Phase 'ShowRelease')).Step | Should -BeExactly 'ReleaseBlocked'
        [IO.File]::Delete("$folder/interrupt")
        foreach ($file in 'unexpected','mode.json','identity.json','removal.json','instance.lock') {
            $path = "$state.removing/$file"
            $before = if ([IO.File]::Exists($path)) { [IO.File]::ReadAllBytes($path) }
            [IO.File]::WriteAllText($path,$(if ($file -eq 'instance.lock') { '' } else { 'changed' }))
            (Invoke-Phase 'Check').Step | Should -BeExactly 'ReleaseBlocked' -Because $file
            $script:Calls | Should -BeExactly ''
            if ($before) { [IO.File]::WriteAllBytes($path,$before) } else { [IO.File]::Delete($path) }
        }
    }

    It 'checks the protected machine file and refuses contention before release' {
        $homeDir = [IO.Directory]::CreateDirectory("$folder/VERNIMP Agent Maintenance").FullName
        $held = [IO.File]::Open("$homeDir/removal.lock", 'OpenOrCreate', 'ReadWrite', 'None')
        try { (Invoke-Phase 'ShowRelease').Step | Should -BeExactly 'ReleaseBlocked' } finally { $held.Dispose() }
        Set-Flag 'foreign-lock'
        (Invoke-Phase 'ShowRelease').Step | Should -BeExactly 'ReleaseBlocked'
        $script:Calls | Should -BeExactly ''
    }

    It 'cleans empty remnants beside an active agent and isolates populated ones' {
        $pending = [IO.Directory]::CreateDirectory("$state.removing")
        [IO.File]::WriteAllText("$state.removing/operation.lock",'')
        (Invoke-Phase 'Check').Step | Should -BeExactly 'Again'
        [IO.Directory]::Exists($pending.FullName) | Should -BeFalse
        $pending.Create()
        [IO.File]::WriteAllText("$state.removing/identity.json",'prior')
        $page = Invoke-Phase 'Check'
        $page.Step | Should -BeExactly 'ReleaseBlocked'
        $page.Message | Should -Match 'backup.*connect again'
        $blocked = Invoke-Phase 'ShowRelease'
        $blocked.Step | Should -BeExactly 'ReleaseBlocked'
        $blocked.Message | Should -Match 'VERNIMP-Worker\.removing'
        [IO.File]::ReadAllText("$state.removing/identity.json") | Should -BeExactly 'prior'
        [IO.Directory]::Move("$state.removing","$state.backup")
        $review = Invoke-Phase 'Check'
        $review.Step | Should -BeExactly 'Again'
        (Invoke-Phase 'SetAside' $review).Step | Should -BeExactly 'Connect'
        [IO.File]::ReadAllText("$state.backup/identity.json") | Should -BeExactly 'prior'
    }

    It 'reconciles an accepted stop even if waiting failed' {
        Set-Flag 'stop-error'
        $result = Invoke-Phase 'Release' (Invoke-Phase 'ShowRelease')
        $script:Calls | Should -BeExactly 'pause True True;restart;'
        $result.Message | Should -Match 'Running'
    }

    It 'waits for delayed restarts before reporting renewal status and permits a fresh review' {
        Set-Flag @('task','stays','delayed')
        $folder = $folder # for the block below, which only has what is set here
        $global:SetupAsideWaited = {
            [IO.File]::Delete("$folder/restarting")
            [IO.File]::Delete("$folder/paused")
        }.GetNewClosure()
        $result = Invoke-Phase 'Release' (Invoke-Phase 'ShowRelease')
        $result.Message | Should -Match 'service is Running.*task is Running'
        $result.CanReview | Should -BeTrue
        [IO.File]::Delete("$folder/stays")
        (Invoke-Phase 'Release' (Invoke-Phase 'ShowRelease')).Step | Should -BeExactly 'Released'
    }

    It 'recovers the task independently after a failed service restart' {
        Set-Flag @('task','stays','restart-error')
        $result = Invoke-Phase 'Release' (Invoke-Phase 'ShowRelease')
        $script:Calls | Should -Match 'restart;start task;'
        $result.Message | Should -Match 'service is Stopped.*task is Running'
    }

    It 'reports a deleted service and restarts the task' {
        Set-Flag @('task','older')
        $result = Invoke-Phase 'Release' (Invoke-Phase 'ShowRelease')
        $script:Calls | Should -Match 'start task;'
        $result.Message | Should -Match 'missing|removed'
        $result.Message | Should -Match 'Review removal'
        $result.Message | Should -Not -Match 'reinstall'
    }

    It 'leaves a task and the records alone if the supplied uninstaller fails' {
        Set-Flag @('task','stays')
        $page = Invoke-Phase 'ShowRelease'
        $before = Get-Records $state
        (Invoke-Phase 'Release' $page).Step | Should -BeExactly 'ReleaseBlocked'
        $script:Calls | Should -BeExactly 'pause True True;stop;uninstall;restart;start task;'
        Get-Records $state | Should -BeExactly $before
        [IO.File]::Exists("$folder/task") | Should -BeTrue
    }

    It 'finishes removal after only the empty renamed folder is left' {
        [IO.File]::Delete("$folder/service")
        [IO.Directory]::Move($state, $aside)
        [void][IO.Directory]::CreateDirectory("$state.removing")
        (Invoke-Phase 'Check').Step | Should -BeExactly 'Released'
        $script:Calls | Should -BeExactly ''
        [IO.Directory]::Exists("$state.removing") | Should -BeFalse
        [IO.File]::Exists("$aside/identity.json") | Should -BeTrue
    }

    It 'finishes an interrupted release from the renamed folder without touching a replacement' {
        $page = Invoke-Phase 'ShowRelease'
        Set-Flag 'blocked'
        (Invoke-Phase 'Release' $page).Step | Should -BeExactly 'ReleaseBlocked'
        [IO.File]::Exists("$state.removing/identity.json") | Should -BeTrue
        [IO.File]::Delete("$folder/blocked")
        [void][IO.Directory]::CreateDirectory($state)
        Save-Agent '9'
        (Invoke-Phase 'Release' $page).Step | Should -BeExactly 'ReleaseBlocked'
        $script:Calls | Should -BeExactly ''
        [IO.File]::Delete("$state/identity.json")
        [IO.Directory]::Delete($state)
        (Invoke-Phase 'Check').Step | Should -BeExactly 'Released'
        $script:Calls | Should -BeExactly ('key VernimpWorker-' + '3' * 32 + ';')
    }

    It 'keeps every record in a folder that is the former agent again with its old name' {
        Set-Flag 'task'
        $before = Get-Records $state
        $page = Invoke-Phase 'Check'
        "$($page.Step) $($page.Name) $($page.Open)" | Should -BeExactly 'Again server.example.test '
        $result = Invoke-Phase 'SetAside' $page
        "$($result.Step) $($result.Aside)" | Should -BeExactly "Connect $aside"
        # The service goes under the operation lock, and the task only when nothing of the agent runs.
        $script:Calls | Should -BeExactly 'uninstall;stop;unregister True True;'
        [IO.Directory]::Exists($state) | Should -BeFalse
        Get-Records $result.Aside | Should -BeExactly $before
        # Now this is a computer without an agent. Nothing of setup looks at the folder beside it.
        (Invoke-Phase 'Check').Step | Should -BeExactly 'Connect'
        Get-Records $result.Aside | Should -BeExactly $before
        [IO.Directory]::Move($result.Aside, $state)
        (Invoke-Phase 'Check').Step | Should -BeExactly 'Again'
        Set-Flag 'accepted'
        (Invoke-Phase 'Check').Step | Should -BeExactly 'Return'
    }

    It 'can be finished by a second setup after <what>' -ForEach @(
        @{ what = 'the service could not be removed'; flags = @('stays'); gone = $false; calls = 'uninstall;' }
        @{ what = 'its service went but its program stayed'; flags = @('older'); gone = $true; calls = 'uninstall;' }
        @{ what = 'something of the agent still ran'; hold = 'instance.lock'; gone = $false; calls = '' }
        @{ what = 'another program kept a file open'; hold = 'mode.json'; gone = $true; calls = 'uninstall;stop;unregister True True;' }
    ) {
        param($flags, $hold, $gone, $calls)
        $before = Get-Records $state
        $page = Invoke-Phase 'Check'
        if ($flags) { Set-Flag $flags }
        $held = if ($hold) { Open-Alone $hold }
        try { $result = Invoke-Phase 'SetAside' $page } finally { if ($held) { $held.Dispose() } }
        $result.Step | Should -BeExactly 'Failure'
        if ($hold -eq 'instance.lock') { $result.Message | Should -BeLike 'Cannot open *instance.lock*' }
        else { $result.Message | Should -BeLike 'The former agent could not be set aside*were not changed*Close Windows Services and every program that uses *VERNIMP-Worker, then run setup again. It goes on from here.' }
        $script:Calls | Should -BeExactly $calls
        [IO.File]::Exists("$folder/service") | Should -Be (!$gone)
        Get-Records $state | Should -BeExactly $before
        @([IO.Directory]::GetDirectories($folder, '*.before-*')).Count | Should -Be 0
        # The second setup, from its first look at the computer.
        foreach ($flag in $flags) { [IO.File]::Delete("$folder/$flag") }
        $page = Invoke-Phase 'Check'
        $page.Step | Should -BeExactly 'Again'
        $result = Invoke-Phase 'SetAside' $page
        $result.Step | Should -BeExactly 'Connect'
        Get-Records $result.Aside | Should -BeExactly $before
        # The next installation refuses a program of another version.
        [IO.File]::Exists("$folder/VERNIMP Agent/vernimp-agent.exe") | Should -BeFalse
    }

    It 'goes on when only program files are left and a file is free a moment later' {
        Set-Flag 'rest'
        $before = Get-Records $state
        $held = Open-Alone 'mode.json'
        $global:SetupAsideWaited = { $held.Dispose() }.GetNewClosure()
        $page = Invoke-Phase 'Check'
        try { $result = Invoke-Phase 'SetAside' $page } finally { $held.Dispose() }
        "$($result.Step) $($result.Aside)" | Should -BeExactly "Connect $aside"
        Get-Records $aside | Should -BeExactly $before
    }

    It 'changes nothing when something else has the name' {
        $page = Invoke-Phase 'Check'
        [void][IO.Directory]::CreateDirectory($aside)
        [IO.File]::WriteAllText("$aside/identity.json", 'a copy')
        $before = Get-Records $state
        $result = Invoke-Phase 'SetAside' $page
        "$($result.Step) $($result.Message)" | Should -BeLike 'Failure The records of the agent go to *.before-4444444444444444, but that name is taken. Nothing was changed. Give what is there another name, then run setup again.'
        $script:Calls | Should -BeExactly ''
        Get-Records $state | Should -BeExactly $before
        [IO.File]::ReadAllText("$aside/identity.json") | Should -BeExactly 'a copy'
    }

    It 'keeps both locks until every record is in its new place' {
        $before = Get-Records $state
        $held = Open-Alone 'mode.json'
        $state = $state; $global:SetupAsideThere = @() # for the block below, which only has what is set here
        # Setup only waits for an open file. This is where a second setup or an uninstaller of any version could come.
        $global:SetupAsideWaited = {
            $global:SetupAsideThere = @(foreach ($name in @('operation', 'instance')) { try { [IO.File]::Open("$state/$name.lock", 'Open', 'ReadWrite', 'None').Dispose(); 'free' } catch { 'held' } })
            $held.Dispose()
        }.GetNewClosure()
        $page = Invoke-Phase 'Check'
        try { $result = Invoke-Phase 'SetAside' $page } finally { $held.Dispose() }
        "$global:SetupAsideThere" | Should -BeExactly 'held held'
        "$($result.Step) $($result.Aside)" | Should -BeExactly "Connect $aside"
        Get-Records $aside | Should -BeExactly $before
        [IO.Directory]::Exists($state) | Should -BeFalse
    }

    It 'brings the records back when setup was cut off after <done>' -ForEach @(
        @{ done = 'the new folder'; names = @() }
        @{ done = 'some of the records'; names = @('journal.jsonl', 'agent-code') }
        @{ done = 'all but the identity'; names = @('journal.jsonl', 'agent-code', 'mode.json', 'root.cer') }
    ) {
        $null = Start-Operation $journal
        [void][IO.Directory]::CreateDirectory("$state/agent-code")
        [IO.File]::WriteAllText("$state/agent-code/State.ps1", 'x')
        [IO.File]::WriteAllText("$state/root.cer", 'x')
        [IO.File]::Delete("$folder/service")
        $before = Get-Records $state
        $page = Invoke-Phase 'Check'
        [void][IO.Directory]::CreateDirectory($aside)
        foreach ($name in $names) { [IO.Directory]::Move("$state/$name", "$aside/$name") }
        # Not while another setup is at it.
        $lock = Open-WorkerOperationLock $state
        try { $result = Invoke-Phase 'Check' } finally { $lock.Dispose() }
        "$($result.Step) $($result.Message)" | Should -BeLike 'Failure The agent on this computer is working right now.*'
        [IO.Directory]::Exists($aside) | Should -BeTrue
        $again = Invoke-Phase 'Check'
        # The page names what is unfinished, as before.
        "$($again.Step) $($again.Records) $($again.Open)" | Should -BeExactly "Again $($page.Records) $($page.Open)"
        $again.Open | Should -Not -BeNullOrEmpty
        Get-Records $state | Should -BeExactly $before
        [IO.File]::Exists("$state/agent-code/State.ps1") | Should -BeTrue
        [IO.Directory]::Exists($aside) | Should -BeFalse
        (Invoke-Phase 'SetAside' $again).Aside | Should -BeExactly $aside
        Get-Records $aside | Should -BeExactly $before
    }

    It 'brings nothing back when the other setup finished before this one had the lock' {
        $before = Get-Records $state
        [IO.File]::Delete("$folder/service")
        [void][IO.Directory]::CreateDirectory($aside)
        [IO.Directory]::Move("$state/journal.jsonl", "$aside/journal.jsonl")
        # What the other setup still does between the look of this one and its lock.
        $state = $state; $aside = $aside
        $global:SetupAsideOpening = { $global:SetupAsideOpening = $null; foreach ($name in @('mode.json', 'identity.json')) { [IO.File]::Move("$state/$name", "$aside/$name") } }.GetNewClosure()
        (Invoke-Phase 'Check').Message | Should -BeLike '*is working right now. Nothing was changed. Run setup again in a minute.'
        Get-Records $aside | Should -BeExactly $before
        Get-Records $state | Should -BeExactly ''
        (Invoke-Phase 'Check').Step | Should -BeExactly 'Connect'
        Get-Records $aside | Should -BeExactly $before
    }

    It 'has no name for an installation without a key yet' {
        $text = [IO.File]::ReadAllText("$state/identity.json")
        $text.Contains('"' + '4' * 64 + '"') | Should -BeTrue
        [IO.File]::WriteAllText("$state/identity.json", $text.Replace('"' + '4' * 64 + '"', '""'))
        (Invoke-Phase 'Check').Step | Should -Not -BeExactly 'Failure'
    }

    It 'needs nothing of a folder that only has free locks' {
        $before = Get-Records $state
        $page = Invoke-Phase 'Check'
        $null = Invoke-Phase 'SetAside' $page
        [void][IO.Directory]::CreateDirectory($state)
        foreach ($name in @('operation.lock', 'instance.lock')) { [IO.File]::WriteAllText("$state/$name", '') }
        # An installation that has only begun holds its lock.
        $lock = Open-Alone 'instance.lock'
        try { foreach ($phase in @('Check', 'Enrol')) { (Invoke-Phase $phase).Message | Should -BeLike 'Cannot open *instance.lock.*' } } finally { $lock.Dispose() }
        (Invoke-Phase 'Check').Step | Should -BeExactly 'Connect'
        [IO.Directory]::Exists($state) | Should -BeFalse
        # Anything else in it is not setup's to remove.
        [void][IO.Directory]::CreateDirectory($state)
        [IO.File]::WriteAllText("$state/journal.jsonl", 'x')
        (Invoke-Phase 'Check').Step | Should -BeExactly 'Unreadable'
        [IO.File]::ReadAllText("$state/journal.jsonl") | Should -BeExactly 'x'
        Get-Records $aside | Should -BeExactly $before
    }

    It 'says that the agent changed when it was uninstalled while the server was asked' {
        $page = Invoke-Phase 'Check'
        $state = $state; $global:SetupAsideLoading = { $global:SetupAsideLoading = $null; [IO.Directory]::Delete($state, $true) }.GetNewClosure()
        $result = Invoke-Phase 'SetAside' $page
        "$($result.Step) $($result.Message)" | Should -BeLike 'Failure The agent on this computer changed*Run setup again.'
        [IO.Directory]::Exists($state) | Should -BeFalse
    }

    It 'leaves another agent alone that took the place while the first one stopped' {
        $page = Invoke-Phase 'Check'
        Set-Flag 'task'
        $held = Open-Alone 'instance.lock'
        $put = { Save-Agent '9' }; $global:SetupAsideWaited = { . $put; $held.Dispose() }.GetNewClosure()
        try { $result = Invoke-Phase 'SetAside' $page } finally { $held.Dispose() }
        "$($result.Step) $($result.Message)" | Should -BeLike 'Failure The former agent could not be set aside*'
        $script:Calls | Should -BeExactly 'uninstall;stop;'
        [IO.File]::Exists("$folder/task") | Should -BeTrue
        @([IO.Directory]::GetDirectories($folder, 'VERNIMP-Worker.before-*')).Count | Should -Be 0
        (Read-WorkerIdentityState $state).public_key | Should -BeExactly ('9' * 64)
    }

    It 'says that a record can''t be read, before the page and after it' {
        $page = Invoke-Phase 'Check'
        foreach ($phase in @('Check', 'SetAside')) {
            $held = Open-Alone 'journal.jsonl'
            try { $result = Invoke-Phase $phase $page } finally { $held.Dispose() }
            "$($result.Step) $($result.Message)" | Should -BeLike "Failure Setup can't read every record of the agent in *VERNIMP-Worker. Nothing was changed.*Close it, then run setup again."
            $script:Calls | Should -BeExactly ''
        }
        (Invoke-Phase 'SetAside' $page).Step | Should -BeExactly 'Connect'
    }

    It 'says what keeps the former agent from coming back: <what>' -ForEach @(
        @{ what = 'nothing'; stuck = $false; make = {} }
        @{ what = 'only a change of a service'; stuck = $false; make = { Add-ServiceIntent $journal (Start-Operation $journal) $sql } }
        @{ what = 'only a change of a trusted root'; stuck = $false; make = { Set-WorkerRootReceipt $state $new 'Added by VERNIMP 0123456789abcdef' 'removing' } }
        @{ what = 'an import'; stuck = $true; make = { Add-WorkerJournal $journal @{ phase = 'import_intent'; id = (Start-Operation $journal); fingerprint = $new; key = 'VernimpDelivery-' + '0' * 32; had_leaf = $false; prior_key = $null; intermediates = @() } } }
        @{ what = 'records that can''t be read'; stuck = $true; make = { [IO.File]::AppendAllText($journal.Path, '{"id":') } }
        @{ what = 'an upgrade that was cut off'; stuck = $true; make = { [IO.File]::WriteAllText((Join-Path $state 'upgrade.pending'), 'x') } }
    ) {
        $seen = Invoke-Phase 'Check'
        "$($seen.Service) $($seen.Stuck)" | Should -BeExactly 'Running False'
        . $make
        Set-Flag 'stopped'
        $page = Invoke-Phase 'Check'
        "$($page.Service) $($page.Stuck)" | Should -BeExactly "Stopped $stuck"
        if ($what -clike 'an upgrade*') { $page.Open | Should -BeLike 'An upgrade of the agent was cut off (upgrade.pending).*' }
        # Whatever came after the first page is shown before anything happens.
        (Invoke-Phase 'SetAside' $seen).Step | Should -BeExactly $(if ($what -ceq 'nothing') { 'Connect' } else { 'Again' })
    }

    It 'offers to install a kept agent again only when that can work, and says why not' {
        [IO.File]::Delete("$folder/service")
        Set-Flag 'accepted'
        (Invoke-Phase 'Check').Step | Should -BeExactly 'Return'
        $held = Open-Alone 'journal.jsonl'
        try { $result = Invoke-Phase 'Check' } finally { $held.Dispose() }
        "$($result.Step) $($result.Message)" | Should -BeLike "Failure Setup can't read the records of the agent in *VERNIMP-Worker. Nothing was changed.*close it and run setup again.*"
        (Invoke-Phase 'Check').Step | Should -BeExactly 'Return'
        # What the agent would refuse every time is said before it is installed. The certificate stays as it is.
        [IO.File]::WriteAllText((Join-Path $state 'upgrade.pending'), 'x')
        (Invoke-Phase 'Check').Message | Should -BeLike '*had not finished an upgrade of the agent (upgrade.pending). Setup can''t install it again. Nothing was changed.*"Windows: remove the agent completely".'
        Add-WorkerJournal $journal @{ phase = 'import_intent'; id = (Start-Operation $journal); fingerprint = $new; key = 'VernimpDelivery-' + '0' * 32; had_leaf = $false; prior_key = $null; intermediates = @() }
        (Invoke-Phase 'Check').Message | Should -BeLike '*had not finished a certificate import and an upgrade of the agent (upgrade.pending). Setup*'
        [IO.File]::Delete((Join-Path $state 'upgrade.pending'))
        (Invoke-Phase 'Check').Message | Should -BeLike '*had not finished a certificate import. Setup*'
        [IO.File]::AppendAllText($journal.Path, '{"id":')
        (Invoke-Phase 'Check').Message | Should -BeLike '*restore it from a backup, or connect this computer as a new one.*"Windows: remove the agent completely".'
        $script:Calls | Should -BeExactly ''
    }

    It 'touches nothing in a folder that others can change, and says what to correct' {
        $page = Invoke-Phase 'Check'
        # Left by an uninstall that was cut off: known, so no reason to stop.
        [void][IO.Directory]::CreateDirectory("$state/agent-code")
        [IO.File]::Delete("$folder/service")
        (Invoke-Phase 'Check').Step | Should -BeExactly 'Again'
        Set-Flag 'service'
        foreach ($wrong in @('unsafe.json', 'agent-code/unsafe.ps1', 'other/x')) {
            [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName("$state/$wrong"))
            [IO.File]::WriteAllText("$state/$wrong", '')
            foreach ($phase in @('Check', 'SetAside')) {
                $result = Invoke-Phase $phase $page
                "$($result.Step) $($result.Message)" | Should -BeLike "Failure Setup can't trust the folder *VERNIMP-Worker. Nothing was changed. Only Administrators and SYSTEM may have access*Correct that, then run setup again." -Because "$phase $wrong"
                $script:Calls | Should -BeExactly ''
            }
            [IO.File]::Delete("$state/$wrong")
            if ($wrong -ceq 'other/x') { [IO.Directory]::Delete("$state/other") }
        }
        (Invoke-Phase 'SetAside' $page).Step | Should -BeExactly 'Connect'
    }

    It 'checks the waiting key records again before setting the agent aside' {
        $seen = Invoke-Phase 'Check'
        $file = Join-Path $state 'local-key-job_1.json'
        $record = @{ job = 'job_1'; at = ConvertTo-WorkerUtc (& (New-WorkerClock).Utc); spec = 'a' * 64; public = ''; csr = ''
            expired = $false; linked = $false; request_hash = ''; key_id = ''; server_at = '' }
        Write-WorkerText $file (ConvertTo-Json -Compress $record)
        $added = Invoke-Phase 'SetAside' $seen
        $added.Step | Should -BeExactly 'Again'
        $added.Open | Should -Match 'connecting again leaves the key on this computer'
        $record.spec = 'b' * 64
        Write-WorkerText $file (ConvertTo-Json -Compress $record)
        $changed = Invoke-Phase 'SetAside' $added
        $changed.Step | Should -BeExactly 'Again'
        $changed.Open | Should -BeExactly $added.Open
        [IO.File]::Delete($file)
        (Invoke-Phase 'SetAside' $changed).Step | Should -BeExactly 'Again'
        $script:Calls | Should -BeExactly ''
    }

    It 'shows the page again for another change that has the same sentence' {
        $null = Start-Operation $journal
        $page = Invoke-Phase 'Check'
        $null = Start-Operation $journal
        $second = Invoke-Phase 'SetAside' $page
        "$($second.Step) $script:Calls" | Should -BeExactly 'Again '
        $second.Open | Should -BeExactly $page.Open
        # So does each other record that the page was read from, also one that only its name tells apart.
        foreach ($name in @('role-bindings.jsonl', 'service-bindings.jsonl', 'service-changes.jsonl', 'service-changes-2.jsonl', 'service-changes-3.jsonl', 'service-changes-4.jsonl', 'ldaps-initialize.jsonl', 'holds.json', 'adcs-intent_1.json')) {
            $seen = Invoke-Phase 'Check'
            [IO.File]::AppendAllText((Join-Path $state $name), '')
            (Invoke-Phase 'SetAside' $seen).Step | Should -BeExactly 'Again' -Because $name
        }
        $seen = Invoke-Phase 'Check'
        # The log and the permissions of an administrator are no unfinished work.
        foreach ($name in @('agent.log', 'ADCS-Operations.json')) { [IO.File]::AppendAllText((Join-Path $state $name), 'x') }
        (Invoke-Phase 'SetAside' $seen).Step | Should -BeExactly 'Connect'
    }

    It 'changes nothing while the agent works, and nothing that the page did not show' {
        $before = Get-Records $state
        $page = Invoke-Phase 'Check'
        $lock = Open-WorkerOperationLock $state
        try { $results = @((Invoke-Phase 'Check'), (Invoke-Phase 'SetAside' $page)) } finally { $lock.Dispose() }
        foreach ($result in $results) { "$($result.Step) $($result.Message)" | Should -BeExactly 'Failure The agent on this computer is working right now. Nothing was changed. Run setup again in a minute.' }
        $script:Calls | Should -BeExactly ''
        Get-Records $state | Should -BeExactly $before
        # The agent began something while setup loaded the settings of the server.
        $global:SetupAsideLoading = { $global:SetupAsideLoading = $null; [IO.File]::AppendAllText($journal.Path, '{"phase":"intent","id":"op_late"}' + "`n") }.GetNewClosure()
        $result = Invoke-Phase 'SetAside' $page
        "$($result.Step) $script:Calls" | Should -BeExactly 'Again '
        $result.Open | Should -BeLike 'At least one operation of the agent was cut off.*'
        $result.Message | Should -BeLike 'The agent has changed since this page was shown. Setup did nothing.*'
        [IO.File]::Exists("$folder/service") | Should -BeTrue
        (Invoke-Phase 'SetAside' $result).Step | Should -BeExactly 'Connect'
    }

    It 'names <what> before the decision, once' -ForEach @(
        @{ what = 'an import'; says = "A certificate import is unfinished.*SHA-256 $('2' * 64)"; make = {
            $id = Start-Operation $journal
            Add-WorkerJournal $journal @{ phase = 'import_intent'; id = $id; fingerprint = $new; key = 'VernimpDelivery-' + '0' * 32; had_leaf = $false; prior_key = $null; intermediates = @() } } }
        @{ what = 'the first LDAPS setup'; says = "The first LDAPS setup is unfinished.*NTDS Personal*SHA-256 $('2' * 64)"; make = {
            Add-WorkerLdapsInitEvent $journal @{ phase = 'init_intent'; id = (Start-Operation $journal); binding = $dc; mode = 'first_activation'; written = $new; baseline = '' } } }
        @{ what = 'a change of LDAPS'; says = "*of a service is unfinished.*LDAPS  new certificate SHA-256 $('2' * 64)  previous $('1' * 64)"; make = {
            Add-WorkerRoleEvent $journal @{ phase = 'bind_intent'; id = (Start-Operation $journal); binding = $dc; previous = $old; written = $new; scope = '' } } }
        @{ what = 'a change of WinRM'; says = '*of a service is unfinished.*WinRM over HTTPS  new certificate*'; make = {
            Add-WorkerRoleEvent $journal @{ phase = 'bind_intent'; id = (Start-Operation $journal); binding = @{ kind = 'winrm_https'; params = @{ address = '*' } }; previous = $old; written = $new; scope = '' } } }
        @{ what = 'a change of SSTP'; says = '*of a service is unfinished.*SSTP  new certificate*'; make = {
            Add-WorkerRoleEvent $journal @{ phase = 'bind_intent'; id = (Start-Operation $journal); binding = @{ kind = 'sstp'; params = @{} }; previous = $old; written = $new; scope = '6' * 64 } } }
        @{ what = 'a change of a Remote Desktop role'; says = '*of a service is unfinished.*Remote Desktop role RDRedirector  new certificate*'; make = {
            Add-WorkerRoleEvent $journal @{ phase = 'bind_intent'; id = (Start-Operation $journal); binding = @{ kind = 'rds_role'; params = @{ role = 'RDRedirector' } }; previous = $old; written = $new; scope = '' } } }
        @{ what = 'a change of an HTTP.sys application'; says = '*of an HTTP.sys application is unfinished.*netsh http show sslcert: 192.0.2.10:8443  application ID 00000000-*'; make = {
            Add-WorkerRoleEvent $journal @{ phase = 'bind_intent'; id = (Start-Operation $journal); binding = @{ kind = 'http_sys_app'; params = @{ address = '192.0.2.10'; port = '8443'; app_id = '00000000-0000-0000-0000-000000000001' } }; previous = $old; written = $new; scope = '6' * 64 } } }
        @{ what = 'a change of SQL Server'; says = '*of a service is unfinished. Check its certificate, and that it runs: SQL Server LAB1  new certificate*'; make = { Add-ServiceIntent $journal (Start-Operation $journal) $sql } }
        @{ what = 'a change of AD FS'; says = '*of a service is unfinished.*AD FS  new certificate*'; make = {
            Register-WorkerServiceRecord $journal 'adfs'; Add-ServiceIntent $journal (Start-Operation $journal) @{ kind = 'adfs'; params = @{ nodes = 'fs1.lab.example' } } } }
        @{ what = 'a lost record of AD FS changes'; says = 'The record of AD FS certificate changes (service-changes-2.jsonl) is missing*'; make = {
            Register-WorkerServiceRecord $journal 'adfs'; Stop-Operation $journal (Start-Operation $journal); [IO.File]::Delete((Get-WorkerChangePath $journal 'adfs')) } }
        @{ what = 'a change of Network Policy Server'; says = '*of a service is unfinished.*Network Policy Server, policy Wi-Fi & LAN  new certificate*'; make = {
            Register-WorkerServiceRecord $journal 'nps'; Add-ServiceIntent $journal (Start-Operation $journal) @{ kind = 'nps'; params = @{ policy = 'Wi-Fi & LAN' } } } }
        @{ what = 'a lost record of changes to Network Policy Server'; says = 'The record of Network Policy Server certificate changes (service-changes-3.jsonl) is missing*nps.msc*'; make = {
            Register-WorkerServiceRecord $journal 'nps'; Stop-Operation $journal (Start-Operation $journal); [IO.File]::Delete((Get-WorkerChangePath $journal 'nps')) } }
        @{ what = 'a lost record of changes to Exchange'; says = 'The record of the mail services of Exchange certificate changes (service-changes-4.jsonl) is missing*connector*'; make = {
            Register-WorkerServiceRecord $journal 'exchange'; Stop-Operation $journal (Start-Operation $journal); [IO.File]::Delete((Get-WorkerChangePath $journal 'exchange')) } }
        @{ what = 'an old change under a later finished operation'; says = '*of a service is unfinished.*SQL Server LAB1*'; make = { Add-ServiceIntent $journal (Start-Operation $journal) $sql; Stop-Operation $journal (Start-Operation $journal) } }
        @{ what = 'a right that was not taken back'; says = "A service can still read the key*SQL Server LAB1  account S-1-5-80-1  certificate SHA-256 $('2' * 64)"; make = {
            $id = Start-Operation $journal; Add-ServiceIntent $journal $id $sql 'S-1-5-80-1'; Stop-Operation $journal $id
            Add-WorkerServiceEvent $journal @{ phase = 'service_closed'; id = $id; binding = $sql; outcome = 'applied' }
            Add-WorkerServiceEvent $journal @{ phase = 'service_right_waits'; id = $id; binding = $sql; process = 4711 } } }
        @{ what = 'a held change of IIS'; says = 'The last certificate change of IIS on 192.0.2.10:443 did not pass its check (2026-12-24 08:00 UTC)*'; make = {
            Set-WorkerIisHold $state @{ ip = '192.0.2.10'; port = '443' } 'binding_iis_commit_failed' 'op_1' ([datetime]::new(2026, 12, 24, 8, 0, 0, [DateTimeKind]::Utc)) } }
        @{ what = 'a record of held changes that can''t be read'; says = "The record of held IIS changes (holds.json) can't be read.*"; make = { [IO.File]::WriteAllText((Join-Path $state 'holds.json'), '{') } }
        @{ what = 'a root certificate that was being added'; says = "Adding a trusted root certificate is unfinished.*certlm.msc*Added by VERNIMP 0123456789abcdef: SHA-256 $('2' * 64)"; make = { Set-WorkerRootReceipt $state $old ('Added by VERNIMP ' + 'f' * 16) 'added'; Set-WorkerRootReceipt $state $new 'Added by VERNIMP 0123456789abcdef' 'adding' } }
        @{ what = 'a root certificate that was being removed'; says = "Removing a trusted root certificate is unfinished.*SHA-256 $('2' * 64)"; make = { Set-WorkerRootReceipt $state $new 'Added by VERNIMP 0123456789abcdef' 'removing' } }
        @{ what = 'a record of roots that can''t be read'; says = "The record of trusted roots (roots.json) can't be read.*Added by VERNIMP."; make = { [IO.File]::WriteAllText((Join-Path $state 'roots.json'), '{') } }
        @{ what = 'a certificate request'; says = 'A certificate request to Microsoft AD CS could not be confirmed as finished. Check it on the CA: ca1.lab.example\Lab CA  request 27'; make = { [IO.File]::WriteAllText((Join-Path $state 'adcs-intent_1.json'), '{"ca_config":"ca1.lab.example\\Lab CA","template":"Web","request_id":27,"poll":1}') } }
        @{ what = 'a certificate request without a number'; says = '*could not be confirmed as finished. Check it on the CA: ca1.lab.example\Lab CA  request number unknown'; make = { [IO.File]::WriteAllText((Join-Path $state 'adcs-intent_1.json'), '{"ca_config":"ca1.lab.example\\Lab CA","template":"Web","request_id":0}') } }
        @{ what = 'a certificate request that can''t be read'; says = '*could not be confirmed as finished. Check it on the CA: adcs-intent_1.json'; make = { [IO.File]::WriteAllText((Join-Path $state 'adcs-intent_1.json'), '{}') } }
        # An effect that was written and never read back, under a later operation that finished.
        @{ what = 'an interrupted change under a later finished operation'; says = 'At least one operation of the agent was cut off.*'; make = {
            $id = Start-Operation $journal
            Add-WorkerJournal $journal @{ phase = 'effect'; id = $id; effect = @{ kind = 'bind'; binding = @{ kind = 'rdgw'; params = @{} }; previous = $old; written = $new } }
            Stop-Operation $journal (Start-Operation $journal) } }
        # A change of IIS or Remote Desktop has no record of its own kind before it is finished.
        @{ what = 'a change that has no sentence of its own'; says = 'At least one operation of the agent was cut off.*changed a certificate*Check the services of this computer.'; make = { $null = Start-Operation $journal } }
        @{ what = 'records that can''t be read'; says = "The records of the agent can't be read, so a change can be unfinished. Check the services of this computer."; make = { [IO.File]::AppendAllText($journal.Path, '{"id":') } }
    ) {
        . $make
        $page = Invoke-Phase 'Check'
        $page.Step | Should -BeExactly 'Again'
        $page.Open | Should -BeLike $says
        $page.Open.Contains("`n") | Should -BeFalse -Because $page.Open
        # Naming it stops nothing: the records stay.
        $before = Get-Records $state
        $result = Invoke-Phase 'SetAside' $page
        $result.Step | Should -BeExactly 'Connect'
        Get-Records $result.Aside | Should -BeExactly $before
    }

    It 'names everything that is open together, and nothing where nothing is' {
        Register-WorkerServiceRecord $journal 'adfs'
        Register-WorkerServiceRecord $journal 'nps'
        Stop-Operation $journal (Start-Operation $journal)
        # Read access that the service uses, the permission file of an administrator and an empty list of holds are not open work.
        $id = Start-Operation $journal; Add-ServiceIntent $journal $id $sql 'S-1-5-80-1'; Stop-Operation $journal $id
        Add-WorkerServiceEvent $journal @{ phase = 'service_closed'; id = $id; binding = $sql; outcome = 'applied' }
        Save-WorkerIisHolds $state @()
        # A root that VERNIMP added is finished.
        Set-WorkerRootReceipt $state $new 'Added by VERNIMP 0123456789abcdef' 'added'
        [IO.File]::WriteAllText((Join-Path $state 'ADCS-Operations.json'), '{}')
        # Operations that were cut off, and that the agent settled when it came back.
        $id = Start-Operation $journal
        Add-WorkerJournal $journal @{ phase = 'import_intent'; id = $id; fingerprint = $new; key = 'VernimpDelivery-' + '0' * 32; had_leaf = $false; prior_key = $null; intermediates = @() }
        Add-WorkerJournal $journal @{ phase = 'import_recovered'; id = $id }
        $id = Start-Operation $journal
        Add-WorkerRoleEvent $journal @{ phase = 'bind_intent'; id = $id; binding = $dc; previous = $old; written = $new; scope = '' }
        Add-WorkerRoleEvent $journal @{ phase = 'bind_effect'; id = $id; binding = $dc }
        $id = Start-Operation $journal; Add-ServiceIntent $journal $id @{ kind = 'wmsvc'; params = @{} }
        Add-WorkerServiceEvent $journal @{ phase = 'service_closed'; id = $id; binding = @{ kind = 'wmsvc'; params = @{} }; outcome = 'unapplied' }
        $id = Start-Operation $journal
        foreach ($row in @(@{ phase = 'init_intent'; mode = 'first_activation'; written = $new; baseline = '' }, @{ phase = 'init_abandoned' })) { Add-WorkerLdapsInitEvent $journal ($row + @{ id = $id; binding = $dc }) }
        Stop-Operation $journal (Start-Operation $journal)
        (Invoke-Phase 'Check').Open | Should -BeExactly ''
        Add-ServiceIntent $journal (Start-Operation $journal) @{ kind = 'wmsvc'; params = @{} }
        $null = Start-Operation $journal
        Set-WorkerIisHold $state @{ ip = '*'; port = '443' } 'check_not_completed' 'op_1' ([datetime]::new(2026, 12, 24, 8, 0, 0, [DateTimeKind]::Utc))
        $lines = (Invoke-Phase 'Check').Open.Split("`n")
        $lines.Count | Should -Be 3
        "$lines" | Should -BeLike '*IIS Management Service*was cut off*IIS on [*]:443*'
        # A kind that a later agent brings and nobody wrote a word for.
        $journal.RoleBindIntents['later'] = @{ id = 'op_later'; binding = @{ kind = 'later'; params = @{} }; previous = ''; written = $new }
        "$(Get-WorkerUnsettled $state $journal)" | Should -BeLike '*A certificate change of a service is unfinished.*: later  new certificate*previous unknown*'
    }
}
