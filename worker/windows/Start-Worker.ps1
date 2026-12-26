#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version 3
. "$PSScriptRoot/Windows.ps1"
. "$PSScriptRoot/Clock.ps1"
. "$PSScriptRoot/Wire.ps1"
. "$PSScriptRoot/State.ps1"
. "$PSScriptRoot/Agent.ps1"

try { Assert-WorkerRuntime } catch { Write-Host $_.Exception.Message; exit 1 }
$lock = $null; $root = $null; $context = $null
try {
    Assert-WorkerSystem
    $directory = Get-WorkerDirectory
    if ($PSScriptRoot -ine $directory) { throw 'worker_not_installed' }
    Assert-WorkerStateTree $directory
    $lock = Open-WorkerLock $directory
    Clear-WorkerNpsFiles $directory (New-WorkerClock)
    Initialize-WorkerTls
    # Taken once, from the files this process loaded.
    $agentVersion = Get-WorkerAgentVersion $directory
    $identity = Read-WorkerIdentityState $directory
    $root = Read-WorkerPinnedRoot $directory $identity
    $context = New-WorkerContext $directory (ConvertTo-WorkerOrigin $identity.origin) $root (New-WorkerClock)
    $context.OwnKey = $identity.key
    $context.AgentVersion = $agentVersion
    if ($identity.client -cne '') {
        $certs = Get-WorkerCertificates
        $context.Client = Find-WorkerCertificate $certs $identity.client
        foreach ($cert in $certs) { if (![Object]::ReferenceEquals($context.Client, $cert)) { $cert.Dispose() } }
        if ($null -eq $context.Client -or !(Test-WorkerKeyOwner $context.Client $identity.key $true)) { throw 'identity_key_attachment' }
    }
    $context.ReadOnly = Read-WorkerMode $directory
    $context.ModeFromDisk = $true
    # Read at every start. Delivery stays refused while Module Logging or Transcription is on.
    if (!$context.ReadOnly -and (Get-WorkerLoggingRefusal (Get-WorkerLoggingPolicy)) -cne '') { Write-WorkerLog $context 'powershell_logging_active' }
    $journal = Open-WorkerJournal $directory
    $operationLock = Open-WorkerOperationLock $directory
    try {
        Repair-WorkerJournal $journal
    } finally { $operationLock.Dispose() }
    $loop = @{ Failures = 0; Auth = 0; Suspended = $false; ModeInvalid = $false }
    if ($null -eq $context.Client) { Write-WorkerLog $context 'pending' }
    while ($true) {
        try {
            $context.ReadOnly = Read-WorkerMode $directory
            $delay = Invoke-WorkerCycle $context $identity $journal
            $loop.Failures = 0; $loop.Auth = 0; $loop.ModeInvalid = $false
            if ($loop.Suspended -and $context.Authenticated) { Write-WorkerLog $context 'auth_resumed'; $loop.Suspended = $false }
        } catch { $delay = Get-WorkerFailureDelay $context $loop $_.Exception.Message }
        # Keep the normal task instance idle on an operator-only terminal
        # state. The watchdog trigger is for process failure, not retrying a
        # refused bootstrap or expired credential every five minutes.
        if ($delay -lt 0) { while ($true) { & $context.Clock.Wait 300 } }
        if ($loop.Suspended) { $delay = [Math]::Max($script:WorkerV1.Suspended, $delay) }
        & $context.Clock.Wait $delay
    }
} catch {
    if ($null -ne $context) { try { Write-WorkerLog $context 'fatal' } catch { } }
    Write-Host 'VERNIMP worker stopped. Check the protected state directory and worker status; do not clear the journal.'
    exit 1
} finally {
    if ($null -ne $context -and $null -ne $context.Client) { $context.Client.Dispose() }
    if ($null -ne $root) { $root.Dispose() }
    if ($null -ne $lock) { $lock.Dispose() }
}
