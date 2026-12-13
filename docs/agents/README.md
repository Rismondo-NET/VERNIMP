# VERNIMP agents for Windows and Linux

The VERNIMP agent lets a VERNIMP server deliver certificates to services on Windows and Linux hosts. It asks for work over its own mutually authenticated HTTPS connection. The server never connects to it. This guide covers installing, enrolling, binding, updating and removing the agent.

Every example uses placeholder names such as `web01.example.net` and `vernimp-worker.example.net`. Replace them with your own values. Placeholders such as `HEX` stand for values that you must verify yourself first. Never paste an enrollment code into a command line.

- Back to the [VERNIMP overview](../../README.md)
- Server setup: [Installation](../installation/README.md)
- Where certificates come from: [Issuers](../issuers/README.md)
- Where certificates go: [Consumers](../consumers/README.md)
- Day-to-day work: [Operations](../operations/README.md)

## How the agent stays safe

The agent changes nothing until three separate checks have passed.

1. **The host enrolls, and an administrator confirms it.** A new host sends its public key and waits in **Hosts** as pending. It receives no work and no keys until an administrator compares its name, source address, environment and full key fingerprint with the machine, then confirms it.
2. **The host starts in Inspect only.** A confirmed host may report what is installed, but it may not change anything. An administrator switches it to **Allow delivery** when it is ready.
3. **The local administrator decides the scope.** On Linux, the agent writes only to directories and controls only systemd units that a local root user has allowed. The console can see this scope but cannot change it. On Windows, the agent changes only the service bindings that you create in the console, and it refuses any binding whose current state it did not expect.

Deliveries also follow the console's approval rules. A production host, certificate or binding always needs a named approval. VERNIMP marks a binding as verified only after its own server has connected to the service and seen the new certificate served.

## Requirements

| Platform | Supported | Notes |
| --- | --- | --- |
| Windows | Windows Server 2019 or later, x64 | Setup uses Windows PowerShell 5.1 and .NET Framework 4.8. Keep script and logging policies enabled. |
| Linux | systemd hosts, amd64 or arm64 | The agent runs as a hardened systemd service. |

The host must reach the server's worker listener over HTTPS, for example `https://vernimp-worker.example.net:9443`. The worker listener can use a different address, port and certificate from the console.

## Download and verify the package

1. Sign in to the console as an administrator. Open **Hosts → Download agent**.
2. Choose the worker DNS name that the new host can reach. Download the Windows x64, Linux x64 or Linux ARM64 ZIP.
3. Extract the whole ZIP into a new directory that only administrators can access.
4. Compare the executable's SHA-256 digest with the release record you trust. `SHA256SUMS` in the ZIP detects a damaged download. It does not prove where the file came from.

The ZIP contains `vernimp-setup.json` with the worker address, the public installation root and its SHA-256. It contains no enrollment code, private key or host permission. Keep it beside the executable.

During setup you check the worker address and the root SHA-256 against **Hosts → Download agent**. Do this in a console that you reached independently, not one opened from a link inside the package.

## Choose how a host enrolls

| Method | Where to start | Best for |
| --- | --- | --- |
| **Adoption** | No code. Leave the code blank or use `--adopt`. Approve it with **Hosts → Adopt…**. | Individual hosts on networks the server already knows. The server derives the environment from the source address. |
| **One-use code** | **Hosts → Add a host** | One prepared host. The code is tied to that host name, source address and environment, and lasts ten minutes. |
| **Bulk code** | **Hosts → Bulk enrollment codes** | A fleet rollout. One code serves many hosts in one environment. |

When you create a bulk code, give it a descriptive name and choose one environment. Then choose either **Expires at a set time** or **No expiry**. A code without expiry works until you revoke it. The code value is shown once, so store it in your deployment system's secret store at once.

- When the expiry passes, the code accepts no new requests. Requests it already sent still wait for review.
- **Revoke…** stops the code and rejects its outstanding requests. Hosts that are already confirmed stay active.
- Every host enrolled with a bulk code still waits in **Hosts** until an administrator confirms its key.

Over the API, `POST /api/v1/hosts/enrollment-codes` takes `name`, `environment` and an optional RFC 3339 `expiresAt`. Leave out `expiresAt` for a code that is valid until it is revoked.

Your server administrator can turn adoption off. In that case every host needs a one-use or bulk code.

## Windows

### Install with the wizard

1. Run `VERNIMP-Setup.exe` from the extracted folder, with `vernimp-setup.json` beside it, and approve elevation.
2. Compare the worker HTTPS address and root SHA-256 with **Hosts → Download agent** in your trusted console. Confirm only if both match.
3. Check the proposed DNS name.
   - To request adoption, leave **Enrollment code** blank and choose **Request adoption**.
   - To use a code, enter a one-use or bulk code and choose **Enroll host**.
4. In the console, open **Hosts** and choose **Adopt…** (no code) or **Review…** (with a code). Compare the host name, source address, environment and full public key fingerprint with what the wizard shows. Confirm only a match, and reject anything you did not expect.
5. Return to the wizard to finish installing the Windows service. Wait for the first contact in **Hosts**.

The service is named `VERNIMPAgent` and runs as LocalSystem. The tray icon starts at each Windows sign-in and shows the connection, mode and last contact.

### Silent installation

Run the configured installer elevated, with `vernimp-setup.json` beside it. The switches are case-sensitive. Replace `HEX` with the 64 hexadecimal digits of the root SHA-256 that you verified in **Hosts**.

Request adoption:

```text
VERNIMP-Setup.exe /S /ROOTSHA256=HEX
```

Use a one-use or bulk code from a protected file, and set the host name explicitly:

```text
VERNIMP-Setup.exe /S /ROOTSHA256=HEX /HOSTNAME=web01.example.net /CODEFILE="C:\VernimpDeploy\enrollment.txt"
```

Leave out `/HOSTNAME` to use the computer's DNS name. Setup accepts each switch once and refuses anything else.

The code file must be a regular local file that holds only the code. Only SYSTEM, Administrators and the account running setup may own it or have access to it. Setup refuses the file otherwise. One way to prepare such a folder:

```powershell
New-Item -ItemType Directory -Path C:\VernimpDeploy | Out-Null
icacls C:\VernimpDeploy /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
```

Have your deployment system write the code into `C:\VernimpDeploy\enrollment.txt`, and delete the file after setup. Keep the code off command lines, out of environment variables, transcripts and logs, and out of the ZIP.

Silent setup installs and starts the service while the host waits for review. An administrator must still confirm each host. To read the fingerprint on the machine, open the installer interactively on that host.

| Exit code | Meaning | What to do |
| --- | --- | --- |
| 0 | Request accepted, service installed | Review the host in **Hosts**. |
| 1 | Unexpected failure | Check the host and **Hosts** before you retry. |
| 10 | Invalid command line | Check the switches. Nothing was changed. |
| 11 | Requirements not met | Check x64, elevation, Windows PowerShell 5.1, .NET Framework 4.8 and local policy. |
| 12 | `vernimp-setup.json` missing or invalid | Extract a fresh ZIP into a new folder. |
| 13 | Root SHA-256 missing or wrong | Check the value against **Hosts → Download agent**. |
| 14 | Code file refused | Check the file's path, owner and access list. |
| 15 | No usable DNS name | Pass `/HOSTNAME`. |
| 16 | An agent, worker task or agent state already exists | Check the existing installation and **Hosts** first. |
| 20 | Request not sent | Check connectivity and trust. Local setup state was removed. |
| 21 | Request refused | Check the enrollment method. Local setup state was removed. |
| 22 | Request accepted, service not installed | Open setup interactively on the host to finish. Do not enroll again. |
| 23 | Outcome unknown | The service keeps trying with its saved receipt. Check **Hosts**. Do not enroll again or reuse the code. |

Exit codes 10 to 16 change nothing on the host.

### Check the Windows agent

From an ordinary PowerShell session:

```powershell
& "$env:ProgramFiles\VERNIMP Agent\tray\vernimp-agent.exe" status
Get-Service -Name VERNIMPAgent
```

`status` shows the host, worker address, version, mode, condition and last successful contact. The installer and service record their steps in `%ProgramData%\VERNIMP-Worker\agent-install.log`.

## Linux

### Install interactively

Use the executable for your architecture. Substitute `arm64` for `amd64` on ARM64.

```sh
chmod +x ./vernimp-agent-linux-amd64
sudo ./vernimp-agent-linux-amd64 install --setup ./vernimp-setup.json
```

The installer shows the worker address, host name and root SHA-256. Compare them with **Hosts → Download agent** in your trusted console, and type `yes` only if they match. Nothing is written before that. Add `--hostname web01.example.net` if the system reports only a short name or a name that differs from the one you expect in **Hosts**.

The installer creates the configuration, protected state, the agent service and an update watchdog. `/usr/local/bin/vernimp-agent` points to a root-owned executable in `/usr/local/lib/vernimp-agent`.

Then enroll:

```sh
sudo vernimp-agent enroll --adopt
```

Or, with a one-use or bulk code, enter it at the hidden prompt:

```sh
sudo vernimp-agent enroll
```

Compare the printed public-key fingerprint, environment and source address with the pending host in **Hosts** before confirming it. The service then claims its identity and renews it before it expires.

### Silent installation

```sh
sudo ./vernimp-agent-linux-amd64 install --setup ./vernimp-setup.json \
  --silent --root-sha256 HEX --hostname web01.example.net
```

Replace `HEX` with the root SHA-256 that you obtained separately from a trusted console. The installer checks the root before it writes anything, then sends an adoption request.

To use a one-use or bulk code instead, add `--code-file /run/vernimp/enrollment`. The file must be a regular file owned by root, mode `0400` or `0600`, with no links, holding the code alone on one line. Have your deployment system create it, and delete it after use. Never pass the code itself as an argument or in an environment variable.

If installation succeeded but enrollment did not, resume with one of these:

```sh
sudo vernimp-agent enroll --adopt
sudo vernimp-agent enroll --code-file /run/vernimp/enrollment
```

### Check the Linux agent

```sh
sudo vernimp-agent status
journalctl -u vernimp-agent.service
```

`status` prints the connection, mode, last contact and the local delivery scope as JSON.

### Local delivery scope

Grant each certificate directory and each service unit separately. Use a dedicated directory with root-owned parents and no group or world write access.

```sh
sudo install -d -o root -g root -m 0755 /etc/web-tls
sudo vernimp-agent allow --path /etc/web-tls
sudo vernimp-agent allow --unit nginx.service --profile nginx
```

- A directory grant covers files directly inside it. Add `--recursive` only if the service reads certificate files from subdirectories.
- A unit reloads by default. Add `--action restart` for a service that must restart.
- Supported profiles: `nginx`, `apache`, `haproxy` (with `--haproxy-config PATH`), `generic_unit` (with your own test command after `--`), `pkcs12_unit` and `openclaw_gateway`.
- To withdraw a grant: `sudo vernimp-agent allow --remove --path /etc/web-tls` or `sudo vernimp-agent allow --remove --unit nginx.service`.

The console shows the new scope after the next poll. System trust directories, such as `/etc/ssl` and `/etc/pki`, and their parents are reserved.

## Inspect and confirm before delivery

1. After the first authenticated contact, open the host in **Hosts**. Check the platform, version, last contact and, on Linux, the reported local scope.
2. Choose **Inspect host**. The agent reports the certificates and bindings it can see. It only reads.
3. Pair the certificate with a consumer for this host and add a binding (examples below).
4. Choose **Preview** on the binding. Preview shows what a delivery would change, based on the latest inspection.
5. When the host is ready, choose **Allow delivery…** on the host. A production host needs its own approval.
6. Approve and deliver. Then check the served fingerprint, chain and host name in the console. They are separate results.

To stop deliveries to a host at any time, choose **Switch to inspect only…**. If the server sends no mode or an invalid one, the agent stays read-only.

## Binding examples

### IIS site on Windows

This example renews the certificate on an existing HTTPS binding of the IIS site `Example Web` for `www.example.net` on port 443.

1. In IIS, make sure the site already has the HTTPS binding. For an SNI binding (**Require Server Name Indication**) or a specific IP address, assign its first certificate by hand. VERNIMP replaces certificates on existing registrations. It does not create them.
2. In **Consumers**, open the Windows host's consumer and choose **Add a binding**. Under **Where on the system**, choose **IIS HTTPS site binding**.
3. Enter the binding values:

   | Field | Value |
   | --- | --- |
   | site | `Example Web` |
   | ip | `*` |
   | port | `443` |
   | hostname | `www.example.net` |
   | IIS HTTPS binding mode | `SNI` (or `Auto` to follow the binding's current setting) |

4. Under **Endpoints to check**, enter host `www.example.net` and port `443`. VERNIMP connects there after delivery to see which certificate is served.
5. Preview, approve and deliver.

The agent refuses a write that could change another service's certificate. This covers, for example, a shared non-SNI endpoint, an HTTP.sys registration owned by another application, an RD Gateway port, or IIS TLS settings such as **Disable legacy TLS**. The refusal names the reason in the console. After each write the agent reads IIS and HTTP.sys back. If anything is not as expected, it places a hold on that address and port and stops further IIS writes there until an administrator has checked the bindings and cleared the hold with `Clear-WorkerHold.ps1` from the matching support ZIP.

### nginx on Linux

nginx reads:

```nginx
ssl_certificate     /etc/web-tls/fullchain.pem;
ssl_certificate_key /etc/web-tls/server.key;
```

1. Grant `/etc/web-tls` and `nginx.service` as shown in [Local delivery scope](#local-delivery-scope).
2. In **Consumers**, open the Linux host's consumer and choose **Add a binding**. Under **Where on the system**, choose **Linux nginx certificate files and reload**.
3. Enter:

   | Field | Value |
   | --- | --- |
   | Systemd unit | `nginx.service` |
   | Full chain path | `/etc/web-tls/fullchain.pem` |
   | Private key path | `/etc/web-tls/server.key` |

   Leave owner, group and mode blank to use root and the defaults: `0644` for public files, `0600` for keys.
4. Under **Endpoints to check**, enter host `www.example.net` and port `443`.
5. Preview, approve and deliver.

The agent writes each file to a temporary file in the same directory, then renames it into place. It then runs `/usr/sbin/nginx -t` in a sandboxed test unit and reloads nginx only if the test passes. If the test fails, the agent restores the previous files and reports `linux_config_test_failed`.

### OpenClaw Gateway on Linux

Use this binding when an OpenClaw Gateway system service with a static account terminates TLS itself. If a reverse proxy terminates TLS, bind the proxy instead.

1. In the gateway configuration, enable `gateway.tls.enabled`, set `autoGenerate` to `false`, and point `certPath` and `keyPath` at separate files in a dedicated directory, for example `/etc/openclaw/tls/fullchain.pem` and `/etc/openclaw/tls/gateway.key`. See the [OpenClaw gateway TLS settings](https://docs.openclaw.ai/gateway/config-gateway#gatewaytls). Keep a working certificate in place for the first start.
2. Grant the directory and the gateway's systemd unit. Use the unit name your installation actually uses:

   ```sh
   sudo vernimp-agent allow --path /etc/openclaw/tls
   sudo vernimp-agent allow --unit openclaw-gateway.service --profile openclaw_gateway
   ```

   By default the agent runs no service command, because the gateway watches its TLS files. If your gateway does not watch them, add `--action restart`. A restart interrupts clients.
3. After the next poll, check **Hosts → Local certificate delivery scope** for **OpenClaw Gateway TLS allowed**.
4. In **Consumers**, open the Linux host's consumer and choose **Add a binding**. Under **Where on the system**, choose **OpenClaw Gateway TLS (Linux)**. Check the **Approved systemd unit**, then enter the same two paths. Leave the key owner, group and mode blank. The key then belongs to the service account with mode `0600`.
5. Under **Endpoints to check**, enter the address and port where the gateway itself serves TLS, as set in its configuration. Preview, approve and deliver.

## File protection

| | Windows | Linux |
| --- | --- | --- |
| Agent state | `%ProgramData%\VERNIMP-Worker`, owned by SYSTEM or Administrators and accessible only to them | `/etc/vernimp-agent` and `/var/lib/vernimp-agent`, mode `0700`. The identity key and state files are mode `0600`. |
| Delivered keys | Imported as non-exportable keys in the machine store. No PFX or key file is written to disk. | Temporary files are created with mode `0600` at most. The final mode, `0600` or `0640`, and the owner are set before the file is renamed into place. |
| Destination checks | The agent refuses a certificate whose key it did not deliver. | The agent refuses symlinks, hard links, POSIX access ACLs and paths outside allowed directories. |
| Change record | A journal records each intent before it happens and each result afterwards. | The agent records the previous bytes, owner, mode and SHA-256 of every file before replacing it. |

The Linux service runs with `ProtectSystem=strict`, `NoNewPrivileges` and a system-call filter. It can write only to its own state and the allowed certificate directories. Both agents run with full system rights (root or SYSTEM), so treat the host's administrator accounts as part of your certificate trust.

## Updates

**Hosts → Agent updates** shows the running version, the version the server carries and the host's update policy: **Automatic**, **Manual** or **Off**. A manual update needs a single-use approval that names the host, the version and the SHA-256.

The agent downloads the new executable over its own connection and checks the digest. A watchdog then restarts the agent and waits up to ten minutes for an authenticated contact from the new version. If none arrives, the watchdog restores the previous executable automatically. Identity, journal and mode stay as they were.

On Linux, a root user must also allow each update locally with the version and SHA-256 taken from a release record you trust:

```sh
sudo vernimp-agent allow --update-sha256 HEX --update-version 1.2.3
```

**Release signing is optional.** It applies only if your server and hosts are configured with publisher pins and you install signed releases. In that case the agent checks the release signature for the exact version and SHA-256 before it downloads anything, and refuses on any mismatch. Without pins, the agent trusts the digest it receives from its pinned server over mutual TLS. The Windows executable has no Authenticode signature unless your publisher signs it.

## Roll back safely

- **A failed agent update** rolls back by itself, as described above. A digest that was rolled back is not offered again without a specific manual approval.
- **A failed configuration test on Linux** restores the previous files before any reload.
- **An approved rollback** puts back the previous certificate set. It changes nothing if the files or binding were changed outside VERNIMP since the last delivery. On Linux the agent then reports `linux_file_set_changed`. On Windows it refuses the rollback.
- **An interrupted service reload or restart on Linux** holds further writes as `linux_activation_unknown`. Check the files and the service. To restore the previous set, run `sudo vernimp-agent recover-files`, which stops the agent and restores only files that still match the recorded change. Reload the service yourself and confirm the served certificate before starting the agent again.
- **A delivery you want to stop** ends with **Switch to inspect only…** on the host. Nothing else on the host changes.

Retry and redeploy never issue a new certificate.

## Remove the agent

Before you remove an agent, pause deliveries to the host and let running operations and updates finish.

### Windows: Programs and Features

1. Open **Control Panel → Programs and Features** (on newer Windows versions also listed under **Installed apps**).
2. Select **VERNIMP Agent → Uninstall** and approve elevation.
3. Confirm the removal. **Cancel** leaves the agent installed.

For unattended removal, run the registered quiet uninstall command from an elevated PowerShell:

```powershell
& "$env:ProgramFiles\VERNIMP Agent\tray\vernimp-agent.exe" uninstall
```

The service, tray and program files are removed. Windows may remove files in use at the next restart.

### Linux: command line

```sh
sudo vernimp-agent uninstall
```

Type `yes` to confirm, or add `--silent` for unattended removal. An unfinished change or update blocks removal. The command removes the systemd units and installed executables.

### What stays

On both platforms, removal keeps the host identity, the journal and every certificate the agent delivered. On Linux, `/etc/vernimp-agent` and `/var/lib/vernimp-agent` also stay. Your services keep running with their current certificates, and a later reinstall can pick the identity up again. Keep these directories protected, because they contain private key material.

To retire a host permanently, also choose **Hosts → Remove host…** in the console and type the host name. This revokes the agent's identity. Before enrolling the same machine afresh, move the retained agent state to protected, administrator-only storage.

## Troubleshooting

| You see | Check |
| --- | --- |
| Host stays pending | An administrator must confirm it within 24 hours. Compare the fingerprint on the host. |
| Linux `authentication_refused` in `status` | Run `sudo vernimp-agent enroll` again. It reuses the saved key and receipt. Use `--new-code` only after **Hosts** shows no matching host. |
| Windows exit 22 or 23 | Do not enroll again. Open setup interactively, or check **Hosts**. |
| Tray shows a grey slash | The agent is waiting, updating or disconnected. A gap of more than 15 minutes counts as disconnected. |
| Delivery refused with a cause code | Open the delivery in the console. The cause names the check that failed. |

Never delete agent state, reuse a one-use code or clear a journal to get past an error. For more on daily work, see [Operations](../operations/README.md).
