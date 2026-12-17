#Requires -Version 5.1
# Releases the IIS write holds of this host. Only a host administrator, at an interactive console:
# the server has no way to do this.
# With -LdapsSetup it closes instead an unfinished first LDAPS setup that its job will not settle any
# more: only when the NTDS Personal store is empty (or holds only entries of others) and port 636
# shows what it showed before that setup. It changes nothing but the agent's own journal, and it
# withdraws the local consent to a first setup.
[CmdletBinding()]
param([switch] $LdapsSetup)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
. "$PSScriptRoot/Windows.ps1"
. "$PSScriptRoot/Clock.ps1"
. "$PSScriptRoot/Wire.ps1"
. "$PSScriptRoot/State.ps1"
try { Assert-WorkerRuntime; Assert-WorkerAdmin } catch { Write-Host $_.Exception.Message; exit 1 }
try {
    $directory = Get-WorkerDirectory
    $serviceInstalled = $null -ne (Get-WorkerLocalService 'VERNIMPAgent')
    Assert-WorkerStateTree $directory -ServiceInstalled:$serviceInstalled -AllowHistoryRename
    Initialize-WorkerTls # the hold file is read by the C# decoder
    $context = @{ Directory = $directory; Clock = New-WorkerClock }
    if ($LdapsSetup) {
        $closed = Close-WorkerLdapsInitByAdministrator $context {
            Write-Host 'Before closing: make sure VERNIMP will not retry this first setup (its job has ended), and check the NTDS Personal store and what port 636 serves.'
            Read-Host 'Type CLEAR to close the record of this first LDAPS setup'
        }
        if ($closed) { Write-Host (Get-WorkerEventText 'ldaps_init_closed') }
    } else {
        $released = @(Clear-WorkerIisHolds $context {
            Write-Host 'Before releasing: check netsh http show sslcert and the IIS bindings of each address and port above.'
            Read-Host 'Type CLEAR to allow IIS writes there again'
        })
        if ($released.Count -gt 0) { Write-Host ('Released: ' + ($released -join ', ')) }
    }
} catch {
    $text = Get-WorkerEventText $_.Exception.Message
    if ($text -ne '') { Write-Host $text }
    elseif ($LdapsSetup) { Write-Host 'Nothing was closed: the protected worker state is missing, unreadable or unsafe.' }
    else { Write-Host 'No hold was released: the protected worker state is missing, unreadable or unsafe.' }
    exit 1
}
