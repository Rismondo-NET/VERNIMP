// Package worker contains the payload for the Windows agent.
package worker

import "embed"

//go:embed Binary-Worker.ps1 Bootstrap-Worker.ps1 Agent.ps1 Adcs.ps1 Clock.ps1 Dns.ps1 State.ps1 Windows.ps1 RolesDirectory.ps1 RolesRemote.ps1 Services.ps1 ServiceTargets.ps1 Wire.ps1 HttpSys.cs WindowsTargets.cs Secrets.cs TlsValidation.cs
var Files embed.FS

// SetupFiles contains public installation scripts for a fresh machine.
// Keep these separate from the service payload and its upgrade journal.
//
//go:embed Setup-Agent.ps1 Install-Worker.ps1 Start-Worker.ps1 Status-Worker.ps1 Uninstall-Worker.ps1 Clear-WorkerHold.ps1 Export-RoleInventory.ps1
var SetupFiles embed.FS
