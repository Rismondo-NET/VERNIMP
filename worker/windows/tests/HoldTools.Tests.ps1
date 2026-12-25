#Requires -Version 5.1
# The scripts for administrators in the folder that the agent writes at every start. Everything is in
# throwaway folders under TestDrive: no service, no task and no certificate store is touched.
BeforeAll {
    Set-StrictMode -Version 3
    $base = Split-Path -Parent $PSScriptRoot
    . "$base/Windows.ps1"
    . "$base/Clock.ps1"
    . "$base/Wire.ps1"
    . "$base/State.ps1"
    Initialize-WorkerTls
    # What the agent writes into agent-code: the files embedded for the service.
    $embedded = [IO.File]::ReadAllText("$base/embed.go")
    $service = @([regex]::Match($embedded, '(?m)^//go:embed ([^\r\n]+)\r?\nvar Files ').Groups[1].Value.Split(' '))
    $old = '1' * 64; $new = '2' * 64
    function New-Host([switch] $Task) {
        $state = [IO.Directory]::CreateDirectory((Join-Path $TestDrive ([Guid]::NewGuid().ToString('N')))).FullName
        # The copies of an earlier setup. It does not know the file that holds the change.
        foreach ($name in (Get-WorkerReleaseFiles $base)) { [IO.File]::Copy("$base/$name", "$state/$name") }
        $text = [IO.File]::ReadAllText("$state/State.ps1")
        $text | Should -Match ([regex]::Escape("'service-changes.jsonl'"))
        [IO.File]::WriteAllText("$state/State.ps1", $text.Replace("'service-changes.jsonl'", "'service-changes-unknown.jsonl'"))
        $folders = @($state)
        if (!$Task) {
            $code = [IO.Directory]::CreateDirectory("$state/agent-code").FullName
            foreach ($name in $service) { [IO.File]::Copy("$base/$name", "$code/$name") }
            $folders += $code
        }
        # Only what needs a real computer and a person: the folder in ProgramData, its permissions, the service and the answer.
        foreach ($folder in $folders) {
            [IO.File]::AppendAllText("$folder/State.ps1", @"

function Assert-WorkerRuntime {}
function Assert-WorkerAdmin { if ([IO.File]::Exists('$state/not-admin')) { throw 'Run from an elevated administrator PowerShell.' } }
function Get-WorkerDirectory { '$state' }
function Assert-WorkerAcl {}
function Get-WorkerLocalService { $(if (!$Task) { "@{ Status = 'Running' }" }) }
function Test-WorkerInputRedirected { `$false }
function Read-Host { 'CLEAR' }
function Read-WorkerIdentityState { @{ client = 'enrolled'; public_key = 'fixture' } }
function Get-WorkerAgentVersion { 'fixture' }
"@)
        }
        $journal = Open-WorkerJournal $state
        Add-WorkerJournal $journal @{ phase = 'intent'; id = 'op_1' }
        [void]$journal.Seen.Add('op_1')
        Add-WorkerServiceEvent $journal @{ phase = 'service_intent'; id = 'op_1'; binding = @{ kind = 'sql_server'; params = @{ instance = 'LAB1' } }
            previous = $old; written = $new; from = @('certificate=a'); to = @('certificate=b'); settings = ''; grant = ''; services = @(); stamp = '' }
        return $state
    }
    # A rollback writes the files of the older agent and leaves the three newer scripts: here without what 1.1.45 did not have.
    function Set-OlderCode([string] $Code) {
        foreach ($name in @($service -clike '*.ps1' -cnotmatch '\A(Status-Worker|Clear-WorkerHold|Uninstall-Worker)\.ps1')) {
            $text = [IO.File]::ReadAllText("$Code/$name")
            foreach ($gone in @('Get-WorkerScriptCommand', 'Get-WorkerLostRecords', 'Remove-WorkerNpsFiles', 'Get-WorkerNpsParent')) { $text = $text.Replace($gone, "$gone`Then") }
            $text = [regex]::Replace($text, "\r?\n    @\{ Kind = 'nps'; Since[^}]+\}(\r?\n    @\{ Kind = 'exchange'; Since[^}]+\})?\)", ')')
            [IO.File]::WriteAllText("$Code/$name", $text)
        }
        [IO.File]::ReadAllText("$Code/State.ps1") -cmatch "Kind = '(nps|exchange)'" | Should -BeFalse
    }
    function Get-Open([string] $State) { return @(Get-WorkerServiceIntents (Open-WorkerJournal $State) -Kind service).Count }
    function Invoke-Script([string] $Path, [string[]] $Options = @()) {
        $shell = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        $said = & $shell -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $Path @Options 2>&1 | Out-String
        return @{ Code = $LASTEXITCODE; Said = $said }
    }
}
Describe 'The scripts for administrators beside the running agent' {
    It 'has the three scripts and every file that they load' {
        foreach ($name in @('Status-Worker.ps1', 'Clear-WorkerHold.ps1', 'Uninstall-Worker.ps1')) { $name | Should -BeIn $service }
        foreach ($name in $service) {
            foreach ($match in [regex]::Matches([IO.File]::ReadAllText("$base/$name"), '(?m)^\s*\. "\$PSScriptRoot/([^"]+)"')) { $match.Groups[1].Value | Should -BeIn $service -Because "$name loads it" }
        }
    }
    It 'releases a change that the copy of an earlier setup does not know' {
        $state = New-Host
        # The fault: the old copy sees nothing, and the agent refuses every delivery.
        (Invoke-Script "$state/Clear-WorkerHold.ps1" '-ServiceChange').Said | Should -Match 'No unfinished certificate change of a service'
        Get-Open $state | Should -Be 1
        $result = Invoke-Script "$state/agent-code/Clear-WorkerHold.ps1" '-ServiceChange'
        $result.Code | Should -Be 0 -Because $result.Said
        $result.Said | Should -Match 'LAB1'
        $result.Said | Should -Match 'Closed: '
        Get-Open $state | Should -Be 0
    }
    It 'says the complete command of the script beside it, and the command works' {
        $state = New-Host
        $said = (Invoke-Script "$state/agent-code/Status-Worker.ps1").Said
        $command = Get-WorkerScriptCommand 'Clear-WorkerHold' '-ServiceChange' "$state/agent-code"
        ($said -replace '\s') | Should -BeLike ('*' + ($command -replace '\s') + '*')
        $parts = [regex]::Match($command, '\Apowershell -ExecutionPolicy Bypass -File "([^"]+)" (-ServiceChange)\z')
        (Invoke-Script $parts.Groups[1].Value $parts.Groups[2].Value).Code | Should -Be 0
        Get-Open $state | Should -Be 0
    }
    It 'still works with the files of an older agent after a rollback' {
        $state = New-Host
        Set-OlderCode "$state/agent-code"
        $result = Invoke-Script "$state/agent-code/Status-Worker.ps1"
        $said = $result.Said -replace '\s+', ' '
        $said | Should -Match 'LAB1'
        ($said -replace ' ') | Should -BeLike '*agent-code\Clear-WorkerHold.ps1"-ServiceChangeinanelevatedconsole*'
        $said | Should -Not -Match 'cannot be read'
        $said | Should -BeLike '*older than this script*choose Update agent*'
        $result = Invoke-Script "$state/agent-code/Uninstall-Worker.ps1"
        ($result.Said -replace '\s+', ' ') | Should -BeLike '*Uninstall VERNIMP Agent in Windows first.*'
        # It can release what it knows.
        (Invoke-Script "$state/agent-code/Clear-WorkerHold.ps1" '-ServiceChange').Code | Should -Be 0
        Get-Open $state | Should -Be 0
    }
    It 'does not say after a rollback that nothing is open when the older agent does not know the record' {
        $state = New-Host
        Register-WorkerServiceRecord (Open-WorkerJournal $state) 'nps'
        Set-OlderCode "$state/agent-code"
        $result = Invoke-Script "$state/agent-code/Clear-WorkerHold.ps1" '-ServiceChange'
        $result.Code | Should -Be 1
        $said = $result.Said -replace '\s+', ' '
        $said | Should -BeLike '*older than this script*choose Update agent*'
        $said | Should -Not -Match 'No unfinished|Closed'
        Get-Open $state | Should -Be 1
    }
    It 'fills in a command once, also in a folder with braces' {
        # A loop that read its own output would never end.
        $calls = @{ Count = 0 }
        Mock Get-WorkerScriptCommand { if (++$calls.Count -gt 5) { throw 'endless' }; "$Folder\$Name.ps1" }
        Get-WorkerEventText 'binding_iis_write_held' 'C:\Tools\{Agent}' | Should -BeLike '*run C:\Tools\{Agent}\Clear-WorkerHold.ps1 in an elevated console.'
        $calls.Count | Should -Be 1
    }
    It 'names no script without its command' {
        $command = Get-WorkerScriptCommand 'Status-Worker'
        $command | Should -BeExactly ('powershell -ExecutionPolicy Bypass -File "' + (Join-Path $base 'Status-Worker.ps1') + '"')
        foreach ($name in $service + 'Install-Worker.ps1' -clike '*.ps1') {
            $ast = [Management.Automation.Language.Parser]::ParseFile("$base/$name", [ref]$null, [ref]$null)
            foreach ($text in $ast.FindAll({ param($n) $n -is [Management.Automation.Language.StringConstantExpressionAst] -or $n -is [Management.Automation.Language.ExpandableStringExpressionAst] }, $true)) {
                # The name alone is an entry of a list of files.
                if ($text.Value -cnotmatch '\A[A-Za-z-]+\.ps1\z') { $text.Value | Should -Not -Match '(Clear-WorkerHold|Status-Worker|Uninstall-Worker)\.ps1' -Because $name }
            }
        }
        # Every text for an event is complete, with a script and an option that exist, in the folder that was asked for.
        $found = 0
        foreach ($code in $script:WorkerEventText.Keys) {
            $text = Get-WorkerEventText $code 'C:\Agent files'
            $text | Should -Not -Match '[{}]' -Because $code
            foreach ($match in [regex]::Matches($text, '[A-Za-z-]+\.ps1"?( -[A-Z][A-Za-z]+)?')) {
                if ($match.Value -cnotmatch '\A(Clear-WorkerHold|Status-Worker)\.ps1') { continue }
                $found++
                $script = $Matches[1]
                $text.Substring(0, $match.Index) | Should -BeLike '*powershell -ExecutionPolicy Bypass -File "C:\Agent files\' -Because $code
                if ($match.Groups[1].Success) { $match.Groups[1].Value.Substring(2) | Should -BeIn (Get-Command "$base/$script.ps1").Parameters.Keys -Because $code }
            }
        }
        $found | Should -BeGreaterThan 15
    }
    It 'names the installed scripts when an update is refused, not the ones of the refused release' {
        $said = @(Get-WorkerUpgradeAdvice 'worker_service_binding_open' 'C:\Agent files') -join ' '
        [regex]::Matches($said, '-File "C:\\Agent files\\').Count | Should -Be 4
        [regex]::Matches($said, '-File ').Count | Should -Be 4
    }
    It 'refuses without administrator rights and changes nothing' {
        $state = New-Host
        [IO.File]::WriteAllText("$state/not-admin", '')
        foreach ($name in @('Status-Worker.ps1', 'Clear-WorkerHold.ps1', 'Uninstall-Worker.ps1')) {
            $result = Invoke-Script "$state/agent-code/$name"
            $result.Code | Should -Be 1
            $result.Said | Should -Match 'elevated administrator'
        }
        Get-Open $state | Should -Be 1
    }
    It 'does not let the uninstall script remove the records under an installed service' {
        $state = New-Host
        $before = @(Get-ChildItem -LiteralPath $state -Recurse -File).Count
        $result = Invoke-Script "$state/agent-code/Uninstall-Worker.ps1" '-Force'
        $result.Code | Should -Be 1
        ($result.Said -replace '\s+', ' ') | Should -BeLike '*Uninstall VERNIMP Agent in Windows first.*'
        @(Get-ChildItem -LiteralPath $state -Recurse -File).Count | Should -Be $before
        Get-Open $state | Should -Be 1
    }
}
