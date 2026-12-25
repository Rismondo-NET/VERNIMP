# Each program loads only some of the files. A test that loads more, or that replaces a function, does not notice when
# a program calls a function that it never loads. This follows the calls from each start script instead.
BeforeAll { Set-StrictMode -Version 3 }
Describe 'Functions that a program loads' {
    BeforeAll {
        $worker = [IO.Path]::GetFullPath("$PSScriptRoot/..")
        $read = @{}
        # The functions of a file with what each one calls, what the file calls itself ('') and what it loads.
        function Read-ScriptCalls([string] $Name) {
            if ($read.ContainsKey($Name)) { return $read[$Name] }
            $path = @("$worker/$Name", "$worker/setup/$Name") | Where-Object { [IO.File]::Exists($_) }
            $tokens = $null; $errors = $null
            $ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
            $file = @{ Calls = @{ '' = @{} }; Loads = @() }
            foreach ($fn in $ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) { $file.Calls[$fn.Name] = @{} }
            foreach ($call in $ast.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] }, $true)) {
                if ($call.InvocationOperator -eq 'Dot') {
                    if ($call.CommandElements[0].Extent.Text -cmatch '([A-Za-z-]+\.ps1)') { $file.Loads += $Matches[1] }
                    continue
                }
                $called = $call.GetCommandName()
                if ($called -cnotmatch '\A[A-Z][A-Za-z]*-(?:Worker|Setup)[A-Za-z0-9]*\z') { continue }
                $by = $call.Parent
                while ($null -ne $by -and $by -isnot [Management.Automation.Language.FunctionDefinitionAst]) { $by = $by.Parent }
                $file.Calls[$(if ($null -eq $by) { '' } else { $by.Name })][$called] = "${Name}:$($call.Extent.StartLineNumber)"
            }
            $read[$Name] = $file
            return $file
        }
        function Get-MissingCall([string] $Script) {
            $loaded = @{}; $calls = @{}; $next = [Collections.Generic.Queue[string]]::new(); $next.Enqueue($Script)
            while ($next.Count) {
                $name = $next.Dequeue()
                if ($loaded.ContainsKey($name)) { continue }
                $loaded[$name] = $file = Read-ScriptCalls $name
                foreach ($fn in $file.Calls.Keys) { if ($fn) { $calls[$fn] = $file.Calls[$fn] } }
                foreach ($other in $file.Loads) { $next.Enqueue($other) }
            }
            $seen = @{}
            foreach ($file in $loaded.Values) { foreach ($call in $file.Calls[''].GetEnumerator()) { $seen[$call.Key] = $call.Value; $next.Enqueue($call.Key) } }
            while ($next.Count) {
                $name = $next.Dequeue()
                if (!$calls.ContainsKey($name)) { "$name ($($seen[$name]))"; continue }
                foreach ($call in $calls[$name].GetEnumerator()) { if (!$seen.ContainsKey($call.Key)) { $seen[$call.Key] = $call.Value; $next.Enqueue($call.Key) } }
            }
        }
    }

    It 'has every function that <_> can reach' -ForEach @('Steps.ps1', 'Unattended.ps1', 'Install-Worker.ps1', 'Uninstall-Worker.ps1', 'Status-Worker.ps1',
        'Clear-WorkerHold.ps1', 'Export-RoleInventory.ps1', 'Binary-Worker.ps1', 'Start-Worker.ps1', 'Setup-Agent.ps1') {
        # Wire.ps1 asks first whether this one is there. Only the agent has it.
        @(Get-MissingCall $_ | Where-Object { $_ -cnotlike 'Get-WorkerEnrollmentPermission (Wire.ps1:*' }) -join ', ' | Should -BeExactly ''
    }
    It 'follows a call through other functions' {
        $read['a.ps1'] = @{ Calls = @{ '' = @{ 'Get-WorkerA' = 'a.ps1:1' }; 'Get-WorkerA' = @{ 'Get-WorkerB' = 'a.ps1:2' }; 'Get-WorkerIdle' = @{ 'Get-WorkerNone' = 'a.ps1:3' } }; Loads = @('b.ps1') }
        $read['b.ps1'] = @{ Calls = @{ '' = @{}; 'Get-WorkerB' = @{ 'Get-WorkerGone' = 'b.ps1:4' } }; Loads = @() }
        Get-MissingCall 'a.ps1' | Should -BeExactly 'Get-WorkerGone (b.ps1:4)'
    }
}
