#Requires -Version 5.1
# Releases the IIS write holds of this host. Only a host administrator, at an interactive console:
# the server has no way to do this.
[CmdletBinding()]
param()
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
    Assert-WorkerStateTree $directory -ServiceInstalled:$serviceInstalled
    Initialize-WorkerTls # the hold file is read by the C# decoder
    $context = @{ Directory = $directory; Clock = New-WorkerClock }
    $released = @(Clear-WorkerIisHolds $context {
        Write-Host 'Before releasing: check netsh http show sslcert and the IIS bindings of each address and port above.'
        Read-Host 'Type CLEAR to allow IIS writes there again'
    })
    if ($released.Count -gt 0) { Write-Host ('Released: ' + ($released -join ', ')) }
} catch {
    $text = Get-WorkerEventText $_.Exception.Message
    if ($text -ne '') { Write-Host $text } else { Write-Host 'No hold was released: the protected worker state is missing, unreadable or unsafe.' }
    exit 1
}
