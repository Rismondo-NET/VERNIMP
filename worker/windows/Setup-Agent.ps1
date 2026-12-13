#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding(DefaultParameterSetName='Explicit')]
param(
    [Parameter(Mandatory)][string] $ServerUrl,
    [Parameter(Mandatory, ParameterSetName='Explicit')][string] $HostName,
    [Parameter(Mandatory, ParameterSetName='WindowsName')][switch] $UseWindowsDnsName,
    [Parameter(Mandatory)][string] $RootFingerprint,
    # Unattended: read the one-use or bulk code from a protected local file, or send an adoption
    # request without a code. The code itself is never a parameter.
    [string] $CodeFile,
    [switch] $RequestAdoption
)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/Wire.ps1"
. "$PSScriptRoot/RolesDirectory.ps1"
function Resolve-EnrolmentName {
    param([string]$ExplicitName, $Network)
    if ($ExplicitName) {
        try {
            Assert-WorkerPattern $ExplicitName '\A[A-Za-z0-9.-]+\z'
            $name = $ExplicitName.ToLowerInvariant()
            Assert-WorkerDNS $name
        } catch { throw 'Supply a valid DNS name with -HostName. Use ASCII labels without spaces or a trailing dot.' }
        return $name
    }
    $name = Get-WorkerLocalFqdn $Network
    if (!$name) { throw 'Windows did not report a consistent DNS name and suffix. Supply the approved DNS name with -HostName.' }
    return $name
}

$rootFile = Join-Path $PSScriptRoot 'vernimp-internal-ca.pem'
if (!(Test-Path -LiteralPath $rootFile -PathType Leaf)) {
    throw 'Download vernimp-internal-ca.pem from Hosts and verify its fingerprint independently before enrollment.'
}
$network = if ($UseWindowsDnsName) { [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties() }
$HostName = Resolve-EnrolmentName -ExplicitName $HostName -Network $network
if ($CodeFile -and $RequestAdoption) { Write-Host 'Use -CodeFile or -RequestAdoption, not both. No changes were made.'; exit 10 }
# Only these named switches reach the installer; nothing else is forwarded.
$enrolment = @{}
if ($CodeFile) { $enrolment.CodeFile = $CodeFile }
if ($RequestAdoption) { $enrolment.RequestAdoption = $true }
if ($CodeFile -or $RequestAdoption) { Write-Host "Enrolling $HostName in inspect mode without prompts." }
else { Write-Host "Enrolling $HostName in inspect mode. Check this name against the console before entering a code, or leave it blank to request adoption." }
& "$PSScriptRoot\Install-Worker.ps1" -ServerUrl $ServerUrl -HostName $HostName -RootFile $rootFile -RootFingerprint $RootFingerprint -ReadOnly -FreshInstallOnly @enrolment
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host 'Compare the public key SHA-256 above with the pending host in Hosts, then Confirm or Adopt it there. Once active, run .\vernimp-agent.exe install from this folder to switch to the Windows service.'
