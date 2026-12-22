<p align="center">
  <img src="web/brand/readme-banner.svg" width="100%" alt="VERNIMP — Certificates In. Trust Out.">
</p>

<p align="center">
  <a href="https://github.com/Rismondo-NET/VERNIMP/releases/latest"><strong>Download a release</strong></a> ·
  <a href="docs/installation/README.md">Install on Linux</a> ·
  <a href="docs/issuers/README.md">Connect an issuer</a> ·
  <a href="docs/consumers/README.md">Deliver a certificate</a> ·
  <a href="api/openapi.yaml">API</a>
</p>

# VERNIMP

VERNIMP is a self-hosted TLS certificate manager. It orders certificates, delivers them to the services you choose and checks what clients actually receive. A single certificate can serve a firewall, a web server and several published applications. Each destination has its own delivery history and verification result.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/overview-dark.png">
  <img src="docs/images/overview.png" width="100%" alt="Sample console with a failed VPN delivery, the affected certificate and the action to take next">
</picture>

*The console with sample data. Open a delivery to compare the expected certificate with the one served by the endpoint.*

## Your first certificate

Start with a test domain you control and a service that can safely serve an untrusted staging certificate.

| Step | What you do | What to check |
| --- | --- | --- |
| 1 · [Install the server](docs/installation/README.md) | Verify the Linux release, sign in and configure a test network. | The console is reachable over trusted HTTPS and you have a recoverable backup. |
| 2 · [Choose an issuer](docs/issuers/README.md) | Connect a staging CA and a DNS provider, then request a certificate. | The certificate covers the requested names and temporary DNS records are gone. |
| 3 · [Connect a consumer](docs/consumers/README.md) | Choose a system, bind a certificate to a listener and review the plan. | The plan names the intended service, the endpoints to check and any restart. |
| 4 · [Verify and renew](docs/operations/README.md) | Deliver once, compare the live fingerprint and review approval coverage. | The endpoint serves the expected certificate. Check name and chain trust separately. |

## Where it fits

- **Issuance** · Use ACME with DNS-01, Microsoft AD CS or a VERNIMP issuing CA. Import existing certificates or handle a manual CSR. The [issuer guide](docs/issuers/README.md) walks through Let's Encrypt staging with Cloudflare and explains which sources renew automatically.
- **Appliances and cloud services** · Connect directly to systems such as FortiGate, TrueNAS, Proxmox, Kubernetes, FLYTIMP and Microsoft Entra Application Proxy. The [consumer matrix](docs/consumers/README.md) lists supported operations, verification, rollback limits and which integrations have only been exercised with simulators.
- **Windows and Linux** · Download a configured [host agent](docs/agents/README.md). Request adoption, use a one-time code or enroll a fleet. Confirmed hosts start in inspection mode. Grant delivery separately.
- **Operations** · See [what needs attention](docs/operations/README.md), review production changes and retry a failed delivery using the same certificate version. A failed destination can be handled independently of the others.

## Before production

Use a separate test environment to qualify each binding on the exact product version you run. Check how to recover access if the management certificate changes. Keep the backup decryption key separate from the archive and rehearse a restore.

Release checks and downloads from [Rismondo-NET/VERNIMP](https://github.com/Rismondo-NET/VERNIMP/releases) work without a GitHub account or access token. An administrator chooses when to install an update. See [updates and recovery](docs/operations/README.md#platform-updates) for the verification steps and signing status.

## Project

[Contribute](CONTRIBUTING.md) · [Report a security issue](SECURITY.md) · [HTTP API](api/openapi.yaml) · [Agent protocol](docs/WORKER-PROTOCOL.md)

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) and [third-party notices](THIRD-PARTY-NOTICES) for attribution.
