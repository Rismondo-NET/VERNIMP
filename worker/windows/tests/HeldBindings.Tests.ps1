#Requires -Version 5.1
BeforeAll {
    Set-StrictMode -Version 3
    $root = Split-Path $PSScriptRoot -Parent
    foreach ($file in @('Clock.ps1','Wire.ps1','State.ps1','Windows.ps1','ServiceTargets.ps1','Services.ps1','Agent.ps1')) { . (Join-Path $root $file) }
    $script:sql = @{ kind = 'sql_server'; params = @{ instance = 'PROD01' } }
    $script:wmsvc = @{ kind = 'wmsvc'; params = @{} }
    $script:iis = @{ kind = 'iis'; params = @{ site = 'Shop'; ip = '*'; port = '443'; hostname = 'shop.example.test' } }
    $script:leaf = 'ab' * 32
    function Invoke-Inventory([bool] $Offered, $Bindings = @($iis, $sql, $wmsvc)) {
        $context = New-WorkerContext $TestDrive $null $null (New-WorkerClock)
        $context.HeldBindings = $Offered
        Invoke-WorkerOperation $context @{ id = ''; lease = ''; operation = @{ kind = 'inventory'; fingerprint = $leaf; bindings = $Bindings } } 120 @{} @{}
    }
}
Describe 'A service that is held in an inventory' {
    BeforeEach {
        Mock Get-WorkerCertificates { ,@() }
        Mock Remove-WorkerUnusedRights { }
        Mock Write-WorkerLog { }
        $script:why = 'binding_service_unreadable:MSSQL$PROD01'
        Mock Read-WorkerSelection {
            if ($Binding.kind -ceq 'sql_server') { throw $script:why }
            $script:leaf
        }
    }
    It 'gives its reason beside the selections of the others' {
        $places = (Invoke-Inventory $true).bindings
        $places.Count | Should -Be 3
        $places[0].fingerprint | Should -BeExactly $leaf
        $places[1].fingerprint | Should -BeExactly ''
        $places[1].held.reason | Should -BeExactly 'binding_service_unreadable'
        $places[1].held.detail | Should -BeExactly 'MSSQL$PROD01'
        $places[1].binding | Should -Be $sql
        $places[2].Contains('held') | Should -BeFalse
        Should -Invoke Write-WorkerLog -Times 1 -Exactly -ParameterFilter { $Code -ceq 'binding_service_unreadable' }
    }
    It 'refuses the whole inventory for a server that did not ask' { { Invoke-Inventory $false } | Should -Throw '*binding_service_unreadable*' }
    It 'still ends the whole inventory at <cause>' -ForEach @(@{ cause = 'lease_expired' }, @{ cause = 'journal_fault' }) {
        $script:why = $cause
        { Invoke-Inventory $true } | Should -Throw "*$cause*"
    }
    It 'still ends the whole inventory when IIS cannot be read' {
        Mock Read-WorkerSelection { throw 'binding_iis_absent' }
        { Invoke-Inventory $true @($iis) } | Should -Throw '*binding_iis_absent*'
    }
}
Describe 'The connection to the other AD FS servers' {
    It 'uses Kerberos and nothing weaker' {
        $command = (Get-Command Invoke-WorkerAdfsNodes).ScriptBlock.Ast.Find({ param($node) $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -ceq 'Invoke-Command' }, $true)
        $command.Extent.Text | Should -Match ' -Authentication Kerberos '
        $command.Extent.Text | Should -Not -Match '-Credential|-UseSSL|-Authentication (?!Kerberos )'
    }
}
