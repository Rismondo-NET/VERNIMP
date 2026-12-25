#Requires -Version 5.1
# Releases the IIS write holds of this host. Only a host administrator, at an interactive console:
# the server has no way to do this.
# With -LdapsSetup it closes instead an unfinished first LDAPS setup that its job will not settle any
# more: only when the NTDS Personal store is empty (or holds only entries of others) and port 636
# shows what it showed before that setup. It changes nothing but the agent's own journal, and it
# withdraws the local consent to a first setup.
# With -HttpSysApp it closes instead the record of an unfinished certificate change of an HTTP.sys
# application. It changes nothing in HTTP.sys and nothing but the agent's own journal.
# With -ServiceChange it does the same for a held certificate change of SQL Server, a report server,
# the IIS Management Service, AD FS or Web Application Proxy. It changes nothing in the service.
[CmdletBinding()]
param([switch] $LdapsSetup, [switch] $HttpSysApp, [switch] $ServiceChange)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
. "$PSScriptRoot/Windows.ps1"
. "$PSScriptRoot/Clock.ps1"
. "$PSScriptRoot/Wire.ps1"
. "$PSScriptRoot/State.ps1"
try { Assert-WorkerRuntime; Assert-WorkerAdmin } catch { Write-Host $_.Exception.Message; exit 1 }
if (@(@($LdapsSetup, $HttpSysApp, $ServiceChange) | Where-Object { $_ }).Count -gt 1) { Write-Host 'Use only one of -LdapsSetup, -HttpSysApp and -ServiceChange.'; exit 1 }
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
    } elseif ($HttpSysApp) {
        $closed = @(Clear-WorkerHttpSysAppIntents $context {
            Write-Host 'Before closing: check every registration of each port above with netsh http show sslcert, also its HTTP/2 and other extended settings.'
            Read-Host 'Type CLEAR to close these records and allow changes there again'
        })
        if ($closed.Count -gt 0) { Write-Host ('Closed: ' + ($closed -join ', ')) }
    } elseif ($ServiceChange) {
        # After a rollback State.ps1 is older. It would say that nothing is open where it only does not know the record.
        if (!(Get-Command Get-WorkerLostRecords -ErrorAction Ignore) -and (Open-WorkerJournal $directory).Seen.Contains('service_changes_3_started')) {
            Write-Host 'The agent on this computer is older than this script and does not know every record of a change: run the current VERNIMP-Setup.exe here, choose Update agent, then run this script again.'
            exit 1
        }
        $closed = @(Clear-WorkerHttpSysAppIntents $context -Service {
            Write-Host 'Before closing: check with the configuration tool of each service above that it has the certificate you want everywhere, and that the service runs.'
            Read-Host 'Type CLEAR to close these records and allow changes there again'
        })
        if ($closed.Count -gt 0) { Write-Host ('Closed: ' + ($closed -join ', ')) }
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
    elseif ($LdapsSetup -or $HttpSysApp -or $ServiceChange) { Write-Host 'Nothing was closed: the protected worker state is missing, unreadable or unsafe.' }
    else { Write-Host 'No hold was released: the protected worker state is missing, unreadable or unsafe.' }
    exit 1
}
