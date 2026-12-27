<p align="center">
  <img src="web/brand/readme-banner.svg" width="100%" alt="VERNIMP — Certificates In. Trust Out.">
</p>

<p align="center">
  <a href="https://github.com/Rismondo-NET/VERNIMP/releases/latest"><strong>Download a release</strong></a> ·
  <a href="https://rismondo-net.github.io/VERNIMP/">Try the interactive demo</a> ·
  <a href="docs/installation/README.md">Install on Linux</a> ·
  <a href="docs/issuers/README.md">Connect an issuer</a> ·
  <a href="docs/consumers/README.md">Deliver a certificate</a> ·
  <a href="api/openapi.yaml">API</a> ·
  <a href="#license">AGPL-3.0</a>
</p>

# VERNIMP

VERNIMP is a self-hosted TLS certificate manager. It orders certificates, delivers them to the services you choose and checks what clients actually receive. A single certificate can serve a firewall, a web server and several published applications. Each destination has its own delivery history and verification result.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/overview-dark.png">
  <img src="docs/images/overview.png" width="100%" alt="Sample console with a failed VPN delivery, the affected certificate and the action to take next">
</picture>

*The console with sample data. Open a delivery to compare the expected certificate with the one served by the endpoint.*

## Your first certificate

On a fresh Debian, Ubuntu or RHEL-family server, one command installs VERNIMP. It asks at most three questions and prints the link to the console:

```sh
curl -fsSL https://raw.githubusercontent.com/Rismondo-NET/VERNIMP/main/deploy/get-vernimp.sh | sudo sh
```

[The installation guide](docs/installation/README.md) says what the command checks and how to install without it. Then start with a test domain you control and a service that can safely serve an untrusted staging certificate.

| Step | What you do | What to check |
| --- | --- | --- |
| 1 · [Install the server](docs/installation/README.md) | Open the printed link and create the first administrator. | The setup guide opens at **Backup**. Keep the archive and its key separately off the server. |
| 2 · [Issue a test certificate](docs/issuers/README.md#walkthrough-lets-encrypt-staging-with-cloudflare-dns) | Use a staging CA and a DNS provider for your test zone. | The certificate covers the requested names and temporary DNS records are gone. |
| 3 · [Choose a system](docs/consumers/README.md#add-a-certificate-in-one-go) | On the issued certificate choose **Add to a system…**. | The review names the intended service, the endpoints to check and any restart. |
| 4 · [Verify and renew](docs/operations/README.md#from-order-to-verified-delivery) | Confirm delivery and follow it in **Activity → Deliveries**. | The live fingerprint matches. Check name, chain trust and the next renewal separately. |

## Where it fits

- **Issuance** · Use ACME with DNS-01, Microsoft AD CS or a VERNIMP issuing CA. Import existing certificates or handle a manual CSR. The [issuer guide](docs/issuers/README.md) walks through Let's Encrypt staging with Cloudflare and explains which sources renew automatically.
- **Appliances and cloud services** · Connect directly to systems such as FortiGate, MikroTik RouterOS, TrueNAS, Proxmox, Kubernetes, FLYTIMP and Microsoft Entra Application Proxy. The [consumer matrix](docs/consumers/README.md) lists supported operations, verification, rollback limits and which integrations have only been exercised with simulators.
- **Windows and Linux** · Download a configured [agent](docs/agents/README.md). A computer can ask to join, use a one-time code or join with its whole fleet. Confirmed computers start in inspection mode. Grant delivery separately.
- **Operations** · See [what needs attention](docs/operations/README.md), review production changes and retry a failed delivery using the same certificate version. A failed destination can be handled independently of the others.

## Requirements

| Part | Runs on |
| --- | --- |
| Server | One Linux amd64 host with systemd: Debian 12 or 13, Ubuntu 22.04, 24.04 or 26.04 LTS, or a RHEL-family system from version 9. The console opens in a current browser. The database is part of the server. |
| Windows agent | Windows Server 2019 or later, x64, with Windows PowerShell 5.1 and .NET Framework 4.8 |
| Linux agent | A systemd host, amd64 or arm64 |

Appliances and cloud services need no agent. The server reaches them through their own management API.

## How it protects keys and systems

- **Secrets are encrypted at rest.** Private keys and credentials are stored encrypted. The key that opens a backup is kept apart from the archive.
- **Staging comes first.** Nothing is ordered from a production CA or written to a production system until an administrator approves the named objects and actions.
- **Delivered is not the same as verified.** Only a TLS connection opened by the server marks an endpoint as verified. Fingerprint, name and chain trust are separate results.
- **A repeat never issues again.** Retry and redeploy use the certificate that already exists. After an uncertain outcome VERNIMP reads the state back before it repeats anything.
- **Changes are recorded.** The audit history is a hash chain, so later edits are detectable.

## Project status

VERNIMP is in active development, with 0.1.x releases. Some integrations have been used against real products. Many have only been tested with simulators. The [consumer matrix](docs/consumers/README.md) says which is which for every system. Read it before you rely on an integration.

## Before production

Use a separate test environment to qualify each binding on the exact product version you run. Check how to recover access if the management certificate changes. Keep the backup decryption key separate from the archive and rehearse a restore.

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

Report bugs and ask questions in the [issues](https://github.com/Rismondo-NET/VERNIMP/issues). Remove host names, addresses and credentials first.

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
