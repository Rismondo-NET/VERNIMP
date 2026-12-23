# Windows agent version information and icon

`vernimp-agent.exe` carries native Windows resources: a `VERSIONINFO` block
and the multi-resolution VERNIMP icon. Explorer (Properties > Details), Task
Manager, Installed apps and file pickers read them. They are native PE
metadata only. They are not a signature and say nothing about who built the
file; release verification still relies on the manifest hashes. An
Authenticode signature is separate: Windows shows it on the **Digital
Signatures** tab of the file's properties only when a publisher has signed the
file. VERNIMP releases make no promise of one.

## What the EXE contains

| Field | Value |
| --- | --- |
| FileDescription | `VERNIMP Agent` |
| ProductName | `VERNIMP Agent` (the Installed apps display name) |
| CompanyName | `Rismondo NET` (the Installed apps publisher) |
| LegalCopyright | `Copyright 2026 the VERNIMP authors` (as in `NOTICE`) |
| Comments | `VERNIMP certificate operations for this Windows host` |
| InternalName / OriginalFilename | `vernimp-agent` / `vernimp-agent.exe` |
| FileVersion / ProductVersion (text) | the agent version linked as `main.version`, the release manifest's `agent_version` |
| FILEVERSION / PRODUCTVERSION (numeric) | release `X.Y.Z` becomes `X.Y.Z.0`; a development build becomes `0.0.0.0` with the pre-release flag |
| Language | English (United States), Unicode (`040904B0`) |
| Icon | every image of `worker/windows/setup/installer.ico` (256 PNG, 64, 48, 32, 24, 16), unchanged |

The EXE also contains the license texts. `vernimp-agent.exe licenses` prints
the notice, the AGPL and the third-party notices.

Each part of a release version must fit a Windows version field (0 to
65535). A larger part stops the build instead of being truncated.

The service, the tray copy, downloads, updates and the setup payload all use
the same EXE, so all of them carry these resources.

## How it is built

`tools/winres` (standard library Go, no Windows SDK, any build host) writes a
COFF object with one `.rsrc` section. The Go linker merges a `.syso` file in
the package directory into the PE resource directory. The object has no
timestamp, so two builds of one version give the same EXE.

`tools/package.ps1` writes `cmd/vernimp-agent/rsrc_windows_amd64.syso` into
its build snapshot, right before it builds the Windows agent, and deletes the
snapshot afterwards. The file name limits it to `windows/amd64`; the Linux
agents and server binaries do not link it. The packager refuses to build if a
`.syso` file is already in the source tree, because it would be linked
unseen.

`go build -overlay` cannot supply a `.syso` file (the linker opens the real
path), so the object never goes into the checkout.

## Building on a developer machine

Linux and Windows build hosts use the same entry point. Replace `OUTPUT_DIRECTORY`
with a directory outside the checkout.

```powershell
tools/package.ps1 -Version 0.9.3 -Development -Architecture amd64 -OutputDirectory OUTPUT_DIRECTORY
```

The Windows agent in the output carries the resources. A plain
`go build ./cmd/vernimp-agent` still works but produces an EXE without them.

To build only the object, for example in a scratch copy of the source tree,
replace `SCRATCH` with that copy's directory:

```powershell
go run ./tools/winres -version 1.4.2 -icon worker/windows/setup/installer.ico -arch amd64 -out SCRATCH/cmd/vernimp-agent/rsrc_windows_amd64.syso
```

The tool never overwrites an existing file.

## Checking an EXE

```powershell
[Diagnostics.FileVersionInfo]::GetVersionInfo('vernimp-agent.exe') | Format-List
```

`go test ./tools/winres` checks the object, links it into Windows amd64 and
arm64 test executables with the local Go toolchain and reads the resources
back from the PE image. It also holds CompanyName, ProductName and Comments
to the Installed apps entry in `internal/agent/programs_windows.go`, and
LegalCopyright to `NOTICE`.
