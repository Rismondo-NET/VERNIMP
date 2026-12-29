<p align="center">
  <img src="docs/images/readme-header.png" width="100%" alt="VERNIMP. Trust expires. Renew it. An expiry date in March is struck out and replaced by one in June.">
</p>

<p align="center">
  <a href="https://github.com/Rismondo-NET/VERNIMP/releases/latest"><strong>Download a release</strong></a> ·
  <a href="https://rismondo-net.github.io/VERNIMP/">Try the interactive demo</a> ·
  <a href="docs/installation/README.md">Install on Linux</a> ·
  <a href="#your-first-certificate">Verify your first certificate</a> ·
  <a href="docs/issuers/README.md">Connect an issuer</a> ·
  <a href="docs/consumers/README.md">Deliver a certificate</a> ·
  <a href="api/openapi.yaml">API</a> ·
  <a href="#license">AGPL-3.0</a>
</p>

# VERNIMP

VERNIMP is a self-hosted TLS certificate manager for administrators who renew certificates across appliances, servers and cloud services. It orders a certificate, delivers it to each destination and checks what each reachable TLS endpoint presents. Each destination has its own history.

If you manage just one web server that already renews and reloads its certificate reliably, keep that setup. VERNIMP needs a Linux server of its own to run and back up.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/overview-dark.png">
  <img src="docs/images/overview.png" width="100%" alt="Sample console with a failed VPN delivery, the affected certificate and the action to take next">
</picture>

*The console with sample data. Open a delivery to compare the expected certificate with the one served by the endpoint.*

## Your first certificate

On a fresh Linux server, [check the requirements](docs/installation/README.md#what-you-need), then run the guided installer.

```sh
curl -fsSL https://raw.githubusercontent.com/Rismondo-NET/VERNIMP/main/deploy/get-vernimp.sh | sudo sh
```

The script checks the release against GitHub’s SHA-256 digest. You can also [check and install the archive by hand](docs/installation/REFERENCE.md#install-by-hand).

1. [Check the printed fingerprint and create the first administrator](docs/installation/README.md#3-open-the-link). The setup guide opens at **Backup**.
2. [Issue a test certificate](docs/installation/README.md#4-issue-a-test-certificate) for a service that can safely serve an untrusted certificate. For an internal test, **A CA of my own, here** needs no public domain.
3. Allow the address of the system, then [deliver the certificate](docs/installation/README.md#5-deliver-it-and-check-the-live-service). Compare the live fingerprint with the expected one. Check the name and chain trust separately. A test certificate can match and still be untrusted.
4. In production, [approve unattended renewal and delivery](docs/installation/README.md#6-check-renewal-and-alerts) for the places you choose.

## Where it fits

### Automatic certificate renewal

For shorter certificate lifetimes, choose a source that can renew unattended. Use [ACME](docs/issuers/README.md), the protocol of Let’s Encrypt, and prove domain control with a DNS record. You can also connect Microsoft’s certificate authority (AD CS) or run an internal CA in VERNIMP. If you sign requests (CSRs) by hand, you still need to return each signed certificate.

Approve production renewal and delivery for the intended destinations. If one fails, you can retry it with the same certificate. Check the [consumer matrix](docs/consumers/README.md#supported-systems) for rollback limits and evidence for each operation.

- **FortiGate** import and selection were tested on one FortiOS 8.0.3 device. Its administrative and authentication portal listeners then served the new certificate. Rollback on hardware remains untested.
- **MikroTik** WebFig, API and SSTP were tested on a RouterOS 7.24.8 virtual router, with renewal and rollback. Reverse proxy tests used a simulator.
- **TrueNAS** had one first delivery through the JSON-RPC API seen live. The edition and version were not recorded. Renewal, rollback and the REST API of CORE have simulator coverage only.
- **Proxmox VE** node HTTPS certificates and **Kubernetes** TLS Secrets (1.28 or later) have simulator coverage only.
- **IIS** HTTPS bindings and the receive connectors, IMAP and POP of one **Exchange Server Subscription Edition** server were observed on real systems with the [Windows agent](docs/agents/README.md). Exchange 2019 and hybrid deployments are untested.

### Device certificates

Computers, phones and network devices can [enroll through SCEP or EST](docs/issuers/README.md#ad-cs-certificates-for-scep-and-est-devices). For Microsoft Intune, follow the [SCEP pilot](docs/DEVICE-CERTIFICATES.md). The Windows 11 pilot with AD CS on VERNIMP 0.1.49 covered first issuance on one PC. Renewal was not tested.

### Certificate monitoring and discovery

Use read-only discovery on allowed networks and [monitor expiry with Prometheus](docs/operations/README.md#choose-a-monitoring-integration). A discovery result gives no permission to deliver. After renewal, check the live service again. A system can report the new certificate while its listener still serves the old one.

## Requirements

| Part | Runs on |
| --- | --- |
| Server | One Linux amd64 host with systemd: Debian 12 or 13, Ubuntu 22.04, 24.04 or 26.04 LTS, or a RHEL-family system from version 9. The console opens in a current browser. The database is part of the server. |
| Windows agent | Windows Server 2019 or later, x64, with Windows PowerShell 5.1 and .NET Framework 4.8 |
| Linux agent | A systemd host, amd64 or arm64 |

You provide the Linux system: a virtual machine, a container or a physical server. VERNIMP installs, updates, backs up and restores inside it. Setup never asks for access to a hypervisor and changes nothing on one. If the system lacks something VERNIMP needs, use another supported system. Do not weaken the host for it. Delivering a certificate to Proxmox VE is a separate, optional connection.

The installer accepts the systems in the table. Tested so far are Debian 13 and an installation on Ubuntu 24.04. The Windows agent was tested on Windows Server 2025. Test other versions before production.

Release 0.1.54 was installed in a virtual machine with Ubuntu 24.04 and in an unprivileged Proxmox VE 9 container without nesting, made from the Debian 13 template. It did not start in the tested Debian 13 container image from linuxcontainers.org, because that image takes the encryption key away from the service.

Appliances and cloud services need no agent. The server reaches them through their own management API.

## How it protects keys and systems

- **Secrets are encrypted at rest.** Private keys and credentials are stored encrypted. A backup archive does not contain the key that opens it. Store both off the server, in separate places.
- **Staging comes first.** By default, nothing is ordered from a production CA or written to a production system without an administrator’s approval that names the objects and actions. A standing approval can cover later renewals. Administrators can allow MCP tokens to act without this step.
- **Live verification is separate.** Only a TLS connection opened by the server marks an endpoint as verified. Fingerprint, name and chain trust are separate results.
- **Delivery retries reuse the existing certificate.** Redeploy uses the same version too. After an uncertain outcome VERNIMP reads the state back before it repeats anything.
- **Changes are recorded.** The audit history is a hash chain that shows changed entries. To detect a complete rewrite or rollback, keep a recorded audit position outside the server.

## Project status

VERNIMP is in active development, with 0.1.x releases. Some integrations have been used against real products. Many have only been tested with simulators. The [consumer matrix](docs/consumers/README.md) says which is which for every system. Read it before you rely on an integration.

## Before production

Test each service in isolation on the exact product version you run. Check how to recover access if the management certificate changes. Keep the backup decryption key separate from the archive and rehearse a restore.

Release checks and downloads from [Rismondo-NET/VERNIMP](https://github.com/Rismondo-NET/VERNIMP/releases) work without a GitHub account or access token. An administrator chooses when to install an update. See [updates and recovery](docs/operations/README.md#platform-updates) for the verification steps and signing status.

## Build from source

You need the Go version in [go.mod](go.mod).

```sh
git clone https://github.com/Rismondo-NET/VERNIMP.git
cd VERNIMP
go build ./...
```

Release archives come from [tools/package.ps1](tools/package.ps1), which also compiles the Windows setup program. [CONTRIBUTING.md](CONTRIBUTING.md) describes the full checks.

## Documentation and help

| Topic | Where |
| --- | --- |
| Install, upgrade and remove | [Installation guide](docs/installation/README.md) |
| Certificate sources and DNS providers | [Issuer guide](docs/issuers/README.md) |
| Device and user certificates through Intune, Wi-Fi and VPN sign-in with NPS | [Device certificates](docs/DEVICE-CERTIFICATES.md) |
| Firewalls, appliances and cloud services | [Consumer guide](docs/consumers/README.md) |
| Windows and Linux hosts | [Agent guide](docs/agents/README.md) |
| Daily work, monitoring and updates | [Operations guide](docs/operations/README.md) |
| Something went wrong | [Recovery runbook](docs/RUNBOOK.md) |

Public issues need invented examples. Remove identifying details, credentials and captures. [Report vulnerabilities privately](https://github.com/Rismondo-NET/VERNIMP/security/advisories/new).

- [Report an integration result](https://github.com/Rismondo-NET/VERNIMP/issues/new?template=integration-report.yml), whether it worked or failed.
- [Report a bug](https://github.com/Rismondo-NET/VERNIMP/issues/new?template=bug.yml) or [request an integration](https://github.com/Rismondo-NET/VERNIMP/issues/new?template=integration-request.yml).
- [Flag a documentation problem](https://github.com/Rismondo-NET/VERNIMP/issues/new?template=documentation.yml) or [ask a question](https://github.com/Rismondo-NET/VERNIMP/issues/new?template=question.yml).

[Contribute](CONTRIBUTING.md) · [Report a security issue](SECURITY.md) · [HTTP API](api/openapi.yaml) · [Agent protocol](docs/WORKER-PROTOCOL.md)

## License

Copyright 2026 the VERNIMP authors. VERNIMP is free software under the [GNU Affero General Public License, version 3](LICENSE) (`AGPL-3.0-only`). It comes without any warranty. This table is a summary. The license text decides.

| You want to | What the license asks |
| --- | --- |
| Run VERNIMP, also in a company or for your customers | Nothing further while you run it unmodified |
| Change it for yourself | Nothing further while only you use it |
| Let others use a changed version over a network | Offer those users the source code of your version (section 13). The console has a **License and source** page for this. [Point it at your source](docs/operations/README.md#license-and-source). |
| Pass on copies, changed or not, for example an agent for a customer's computer | Pass on the license, the notices and access to the complete source code of that version (sections 4 to 6). The agent downloads include this. Say in a changed version that you changed it and when. |

- **Certificates and data.** The license covers the program, not the certificates and data you process with it.
- **Name and logo.** The license includes no trademark rights. A fork must not pass itself off as VERNIMP. See [NOTICE](NOTICE).
- **Earlier releases.** Releases up to and including 0.1.42 were published under the Apache License 2.0 and keep it.
- **Third-party software.** The components in the binaries keep their own licenses, listed in [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES).
