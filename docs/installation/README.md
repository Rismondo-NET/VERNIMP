# Get started with VERNIMP on Linux

This guide takes you from a downloaded release to a signed-in console with backups running. It covers a single server on a fresh Linux host. Read it once before you start, because two choices made during installation cannot be changed later.

[Back to the overview](../../README.md)

## Before you start

For local tenant storage, follow the ordinary installation or update. Then open **Settings → Platform → Tenants** as the local administrator. The [console conversion](../RUNBOOK.md#convert-the-existing-installation-from-the-console) is optional. A full rollback of the container or VM can silently undo key deletions when the start records are local.

For optional independent rollback protection on a new supervised tenant installation, read the [tenant procedure](../RUNBOOK.md#linux-supervisor-service) before running the installer. Use the standard data directory and include both `"prepare_tenant_service": true` and `"update_repository": ""` in the answers file for preflight and installation. This starts the combined server with the backup timer and updater disabled. Create the first administrator and stop at the sign-in screen. Take a verified offline copy before proceeding. The rest of this guide assumes combined mode.

**Host.** VERNIMP runs on Linux amd64 with systemd as PID 1.

- Supported distributions are Debian 12 and 13, Ubuntu 22.04, 24.04 and 26.04 LTS, and RHEL-family 9 or later.
- Use a fresh host with synchronized time and root access on a terminal.
- Allow at least 512 MiB free on each filesystem that holds `/opt/vernimp`, `/etc/vernimp` or the data directory, plus room for growth and local backups.
- The installer leaves DNS, firewall rules, SELinux and AppArmor policy unchanged. Arrange those yourself.

**Address and names.** The installer asks three questions. Enter accepts each default.

| Prompt | Default | When you choose another value |
| --- | --- | --- |
| Listen address | `127.0.0.1:8443` | Use a private IP address of this server and a free port from 1024 to 65535, for example `10.0.0.10:8443`. |
| Console host names | The listen IP | Put the listen IP first, then every DNS name browsers and agents will use, for example `10.0.0.10,vernimp.corp.example`. Omit schemes and ports. |
| Data directory | `/var/lib/vernimp` | Use an unused path under `/var/lib`, `/srv`, `/mnt` or `/opt`, outside `/opt/vernimp`. Its parents must exist and be owned by root. |

Decide these before you install:

- **The listen address and the data directory are permanent.** Neither can be changed afterwards.
- **List every name now.** The console's internal certificate authority can only sign the names given at installation, names below them and private addresses. A name added later outside that set needs a certificate from another CA.
- **Loopback or direct access.** The default listens on loopback only. Reach it from your workstation through an SSH tunnel such as the one below, then open `https://127.0.0.1:8443/`. For direct access, choose a private listen address and arrange routing and DNS for your console name.

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8443:127.0.0.1:8443 admin@vernimp-host.corp.example
```

## 1. Download and verify the release

1. Open the Releases page linked from the [overview](../../README.md) and select the latest stable release, tagged `vX.Y.Z`. No account or token is needed.
2. Download the release asset named `vernimp-X.Y.Z.tar.gz`. Ignore the automatically generated source code archives.
3. Copy the full SHA-256 digest shown for that asset on the Releases page. Record it apart from the downloaded file, so a tampered download cannot also supply its own digest.
4. Transfer the archive into `/root` on the server as a regular file.

Work in one root Bash terminal for the rest of the installation. Do not record the session or redirect its output, because initialization prints a one-time secret. Replace the file name and digest with your own values. Use the 64 hex digits without a `sha256:` prefix.

```bash
archive=/root/vernimp-X.Y.Z.tar.gz
sha256='REPLACE_WITH_THE_64_HEX_DIGIT_DIGEST'
media=(--archive "$archive" --expect-sha256 "$sha256")
[[ $sha256 =~ ^[0-9a-fA-F]{64}$ ]] &&
  printf '%s  %s\n' "$sha256" "$archive" | sha256sum --check --strict
```

**Stop unless the check prints `OK`.** A matching digest proves the file is the one the Releases page describes. It does not prove who published it.

**Release signatures are optional.** A release may also carry a detached signature file named `vernimp-X.Y.Z.tar.gz.sig.json`. Use it only if you have obtained the publisher's public key fingerprints through a channel you trust independently of the download. In that case, place the signature beside the archive, add `--signature "$archive.sig.json"` to the `media` array and require `Publisher signature accepted` in the next step. Once publisher keys are configured on a host, every later release must be signed. Never remove keys to make an archive pass.

## 2. Unpack and check every file

Unpack into a new private directory, then check the unpacked tree against the verified archive.

```bash
stage=$(mktemp -d /root/vernimp-install.XXXXXXXX) &&
  tar --extract --gzip --file "$archive" --directory "$stage" \
      --no-same-owner --no-same-permissions &&
  cd "$stage/vernimp-release" &&
  ./vernimp-installer verify-release --release . "${media[@]}"
```

Expect `Archive SHA-256 matched the expected digest` and `unpacked files match its manifest`, followed by the version you chose and `linux/amd64`. Stop on any mismatch. Keep this directory and the archive until the installation is complete, because an interrupted install resumes from the same media.

## 3. Install

From the verified `vernimp-release` directory, run the read-only preflight and resolve every `STOP` it reports. Then run the installer, which asks the three questions above and checks your answers again.

```bash
./vernimp-installer preflight &&
  sh deploy/install.sh "${media[@]}"
```

**Answers file (optional).** To check custom values before installing, pass `--answers /root/answers.json` to both commands. This skips the questions but still needs a terminal. The file must be owned by root, mode `0600`, and contain no secrets. The last three keys are optional. Both network lists default to empty. Omitting `update_repository` selects `Rismondo-NET/VERNIMP` on a new installation. Set it to `""` to disable discovery.

```json
{
  "listen": "10.0.0.10:8443",
  "allowed_hosts": ["10.0.0.10", "vernimp.corp.example"],
  "data_dir": "/var/lib/vernimp",
  "update_repository": "Rismondo-NET/VERNIMP",
  "device_allow_cidrs": [],
  "scan_allow_cidrs": []
}
```

Initialization prints the instance ID, the internal CA's SHA-256 fingerprint and a **first-administrator token that works once and expires after two hours**. Keep the token in that terminal and note the fingerprint. Wait for `VERNIMP X.Y.Z is ready at https://…` and the backup timer confirmation before you continue.

## 4. Check the installation

Run these as root. If you changed the listen address, use it in the health request.

```bash
/opt/vernimp/current/vernimp-installer status
openssl x509 -in /etc/vernimp/internal-ca.pem -noout -fingerprint -sha256
curl --noproxy '*' --fail --silent --show-error \
  --cacert /etc/vernimp/internal-ca.pem https://127.0.0.1:8443/api/v1/health
```

- `status` shows your version in phase `installed`, with `vernimpd.service`, `vernimpd-backup.timer` and `vernimp-updater.path` active. A nonzero exit means drift or an incomplete installation.
- The OpenSSL fingerprint matches the one printed during initialization.
- Health reports `status` as `ok`, the same version and instance ID, and `bootstrapRequired` as `true`.

## 5. Trust the console and sign in

1. Copy only `/etc/vernimp/internal-ca.pem` to your workstation over a trusted channel. This file is public. Never copy `/etc/vernimp/kek`.
2. Run the same OpenSSL command on your workstation and compare the full fingerprint with the server. Trust the CA in your browser or operating system only if they match.
3. Open the console URL. Stop on any certificate warning or unexpected page. HTTP 421 means the name you used is not one of the console host names.
4. In **Set up the first administrator**, enter the token. Choose a user name of 1 to 64 characters that starts with a lowercase letter or a digit and may continue with `.`, `-` or `_`. Choose a unique password of at least 12 characters. Select **Create the administrator**, then **Sign in**.

Health now reports `bootstrapRequired` as `false`. The setup guide opens automatically. **Finish later** keeps your place. Return through **Settings → Setup guide**. While preparing the first delivery on a new installation, you can also choose **Open setup guide** on Overview.

## 6. Set the address, device ranges and agent listener

**Console address.** In **Settings → Console address**, choose the HTTPS origin used for sign-in links, notifications and agents. Saving a new server address briefly reloads VERNIMP.

**Console names and production ranges.** On the server, run `/opt/vernimp/current/vernimp-installer reconfigure` as root. It changes the console host names, the default public URL, the update source and the production device ranges. Enter keeps a value, and nothing changes until you type `yes`. A change restarts the running server.

**Device networks.** VERNIMP writes only to devices inside the network list of their environment. Each list starts empty and allows nothing. Edit lab and staging ranges in `/etc/vernimp/vernimpd.json`. Set production ranges through the installer with `reconfigure` so its records stay consistent. Use networks such as `10.0.20.0/24` or single addresses. Host names are refused, and the lists must not overlap.

| Key | Holds |
| --- | --- |
| `lab_networks` | Lab devices. Writes here need no production approval. |
| `staging_device_networks` | Staging devices. |
| `device_allow_cidrs` | Production devices. Set with `reconfigure`. Every write here needs a named approval. |
| `staging_zones` | DNS zones that count as staging, for example `staging.corp.example`. |
| `dns_resolvers` | Resolvers as `host:port` that see public DNS. Required for live checks on public services such as Entra Application Proxy, Key Vault and ACM. |

Never put a production address in the lab or staging list.

**Agent listener.** Windows and Linux agents connect to a separate HTTPS listener, which is off by default. Set `worker_listen` in the same file, for example `"worker_listen": "10.0.0.10:8444"`. The agent name, such as `vernimp.corp.example`, must resolve to that address and be one of the console host names. An agent's source address normally falls inside one of the device networks above, which also decides its environment. A host from an address in no list can still request adoption without a code. It waits as **Unassigned** until an administrator chooses its environment under a named approval, unless `disable_unassigned_worker_adoption` is set. See [Choose how a host enrolls](../agents/README.md#choose-how-a-host-enrolls).

**EST listener.** Network and IoT devices that enroll through EST connect to a listener of their own. Set `est_listen`, for example `"est_listen": "10.0.0.10:8446"`, and open this port for the devices. It is off by default and must not sit behind a proxy that ends TLS. See [Enroll devices through EST](../RUNBOOK.md#enroll-devices-through-est).

**Validation listeners.** To validate names with HTTP-01 or TLS-ALPN-01 instead of DNS records, set `http_validation_listen` or `tls_validation_listen`, for example `"http_validation_listen": "0.0.0.0:8080"`, and forward public port 80 or 443 to it. Both are off by default. See [Validate names without DNS](../RUNBOOK.md#validate-names-without-dns-http-01-and-tls-alpn-01) for proxies, firewalls and low ports.

After editing the file, restart and repeat the health check.

```bash
systemctl restart vernimpd.service
```

**Inventory scans.** Read-only certificate scans start blocked. An administrator adds authorized private ranges in **Discovery → Sources → Scan allowlist**. Scan only addresses whose owner has approved it. Scan permission does not grant device access.

## 7. First steps that change nothing in production

Work through the setup guide in this order and keep everything in lab or staging until a delivery has been observed end to end.

1. **Platform.** Review server health and the last backup. Keep a local administrator for recovery even after you add single sign-on.
2. **Certificate sources.** Start with a staging ACME profile and a DNS validation profile for a staging zone. See the [issuer guide](../issuers/README.md).
3. **Targets.** Add a lab connection and a consumer, or enroll a lab agent from **Hosts → Download agent**. See the [consumer guide](../consumers/README.md).
4. **First delivery.** Issue a staging certificate, deliver it to the lab target and confirm that the console reports it as verified. Verified means VERNIMP observed the certificate served on the wire.
5. **Notifications.** Add a channel and send a test message.

Production issuance and writes to production devices always require an approval that names the objects and actions. Grant the first one only after the lab delivery works.

## 8. Back up the data and the key

A daily timer writes a verified archive and keeps the newest 14. In **Settings → Backup**, choose **Back up now** as a global administrator. Read **Manual backup** and match its filename with the [recorded archive and audit position](../RUNBOOK.md#create-and-check-a-backup). If the result is unconfirmed, check the server folder and audit history before starting another backup. The next scheduled retention pass includes this archive.

To check the scheduled backup service itself, run these commands on the server as root.

```bash
systemctl start vernimpd-backup.service
journalctl -u vernimpd-backup.service -b -n 20 --no-pager
```

Require a successful run and a new `Verified archive published` entry. Then protect three things, each in its own place.

- **Archives.** Copy the `.vbackup` files from `backups/` in the data directory to versioned or immutable off-host storage. For the standard data directory, run `/bin/sh /opt/vernimp/current/deploy/backup-hook.sh` as root before each external job and treat a nonzero exit as failure. The supplied hook writes to `/var/lib/vernimp/backups`. With a custom data directory, verify which folder the external job captures and check for the new archive there.
- **Key-encryption key.** `/etc/vernimp/kek` unlocks every stored private key and credential, and the archives are useless without it. Record it once, with its version (`kek_version` in the configuration), in a secret store or on offline media. Keep it apart from the archives and never include it in the backup job.
- **Host configuration.** Keep `/etc/vernimp/vernimpd.json` and, if you configured them, the release key files `/etc/vernimp/release-keys.json` and `/etc/vernimp/release-rotation.json`.

**Restore.** Follow the [restore procedure](../RUNBOOK.md#restore-an-archive) on an isolated destination. The restore command refuses to overwrite a database, its SQLite sidecars or an audit anchor. Rehearse recovery with the original key before relying on your backups.

## Upgrade

Before upgrading, schedule a maintenance window, let running work finish, record the installed version, instance ID and CA fingerprint, and confirm a fresh off-host backup and access to its key. Review the agent update policy, because enrolled agents may receive a new version after the server upgrade.

### From the console

1. New installations check `Rismondo-NET/VERNIMP` without a GitHub account or token. To move an existing installation, use `vernimp-installer reconfigure` to set `update_repository` to `Rismondo-NET/VERNIMP`. An explicit empty string turns off update checks.
2. The server needs outbound HTTPS to `api.github.com`. Downloads may redirect to `release-assets.githubusercontent.com` or `objects.githubusercontent.com`.
3. In **Settings → Platform updates**, choose **Check for updates**, then **Download & verify**. At **Ready to install**, compare the version, commit and SHA-256 in **Technical details** with the Releases page.
4. Choose **Review installation** and confirm. The console is briefly unavailable while the updater takes a backup, installs and restarts.
5. At **Update complete**, choose **Reload console** and repeat the checks in step 4 of this guide. Expect the new version, the same instance ID and CA fingerprint, and `bootstrapRequired` as `false`.

### By hand

Use this path for hosts without outbound access. It has no automatic rollback.

1. Download and verify the newer release as in steps 1 and 2, and stay in its `vernimp-release` directory.
2. Check `/opt/vernimp/current/vernimp-installer status` and resolve any drift first.
3. Run `/opt/vernimp/current/vernimp-installer uninstall`. This stops the server and keeps the configuration, data, key and accounts. **Never add `--purge` for an upgrade.**
4. Run `./vernimp-installer status` from the new media and require phase `removed`. Then run `./vernimp-installer preflight` and `sh deploy/install.sh "${media[@]}"` without `--answers`. The installer reuses the recorded settings and issues no new token.
5. Repeat the checks in step 4 of this guide.

## Roll back

- **Console upgrade.** If the new version does not become ready, the updater restores the previous release and its database by itself. The console shows **Update failed** with the cause. Inspect the journal before retrying.

  ```bash
  journalctl -u vernimp-updater.service -u vernimp-update-backup.service -u vernimp-update-restore.service
  ```

- **Recovery required.** The updater stopped and cannot tell which side is safe. Leave the hold and markers in place and start with the read-only command below, which explains the available actions.

  ```bash
  /opt/vernimp/vernimp-updater recover status
  ```

- **Manual upgrade.** The installer refuses to install an older version over newer data, and an older server refuses a database a newer one has migrated. Never start the older server on the migrated data. To go back, restore the backup taken just before the upgrade with the older release, as described under Restore. Keep that backup and its key until you are sure you will not go back.

Any restore loses what happened after the backup, including orders placed at a CA and changes written to targets. Check the CA's records and the targets before relying on the restored state.

## Health and monitoring

| Check | Where |
| --- | --- |
| Liveness, version, instance | `GET /api/v1/health` over HTTPS with the internal CA |
| Installation drift | `/opt/vernimp/current/vernimp-installer status` as root |
| Server log | `journalctl -u vernimpd.service -b` |
| Backups | `journalctl -u vernimpd-backup.service` and the `backup_stale` alert |
| External heartbeat | **Settings → Monitoring**, with an HTTPS push URL from your monitor |
| Prometheus metrics | **Settings → Monitoring** creates a bearer token that enables `GET /metrics` on the console listener |

## If installation stops

- **Interrupted install or failed readiness.** Run `./vernimp-installer status` from the verified directory and read `journalctl -u vernimpd.service -b`. Correct the cause and run `sh deploy/install.sh "${media[@]}"` again without `--answers`. In a new shell, verify the same archive with its original digest first.
- **Lost or expired token.** The token is never shown again. If no administrator exists yet, issue a new one in a private root terminal. It replaces the old token.

  ```bash
  systemctl stop vernimpd.service &&
    /opt/vernimp/current/vernimpd init -config /etc/vernimp/vernimpd.json -new-token &&
    systemctl start vernimpd.service
  ```

## Remove VERNIMP

Retire enrolled agents in **Hosts** first. `vernimp-installer uninstall` stops the server and keeps the configuration, data and key. `uninstall --purge` asks you to type the instance ID and then permanently deletes the configuration, the key and everything in the data directory, including local backups. Copy a verified backup and the key off the host before you purge.
