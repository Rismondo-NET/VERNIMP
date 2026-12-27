# Installation reference

Details behind the [installation guide](README.md). You do not need this page for an ordinary first installation.

[Overview](../../README.md) · [Installation guide](README.md) · [Runbook](../RUNBOOK.md)

## Choices to get right

- **The data folder is permanent.** Use an unused path under `/var/lib`, `/srv`, `/mnt` or `/opt`, outside `/opt/vernimp`. Its parents must exist and be owned by root.
- **The address.** The installer proposes the private address of the main network connection with port 8443. It must be an address of this server and a free port from 1024 to 65535. You can change it later in the console.
- **The names.** The certificate authority inside the console can sign only the names given at installation, names below them and private addresses. A name added later outside that set needs a certificate from another CA, which the console can obtain and renew itself.
- **No private address.** The console then listens on `127.0.0.1:8443` only. Open an SSH tunnel from your computer, leave it open, and use the link from the installer. The last screen shows the command:

  ```sh
  ssh -L 8443:127.0.0.1:8443 your-name@this-server
  ```

The installer changes no DNS records, no SELinux and no AppArmor policy. It changes the firewall only after a yes or with `--open-firewall`, only in ufw or firewalld, and removes that rule again with the installation. In ufw the rule holds for the address of the console, in firewalld for the zone of its network connection.

**Tenants.** For storage on the same server, install as usual and convert later under **Settings → Platform → Tenants**, see [the conversion](../RUNBOOK.md#convert-the-existing-installation-from-the-console). A full rollback of the container or VM can silently undo key deletions when the start records are local. For independent rollback protection, read the [tenant procedure](../RUNBOOK.md#linux-supervisor-service) before you install. It needs an [answers file](#answers-file) with `"prepare_tenant_service": true` and `"update_repository": ""`.

## Options of the command

Options follow `sudo sh -s --`:

```sh
curl -fsSL https://raw.githubusercontent.com/Rismondo-NET/VERNIMP/main/deploy/get-vernimp.sh | sudo sh -s -- --version 1.2.3
```

| Option | Effect |
| --- | --- |
| `--version X.Y.Z` | Installs this version instead of the newest stable one. Not together with `--archive`, which has its version. |
| `--proxy URL` | Reaches GitHub through this proxy. An address with a password is refused, because every account on the server could read it. `sudo --preserve-env=https_proxy sh` works too. |
| `--archive FILE --sha256 HEX` | Installs from a file on this server, without a connection. |
| `--listen ADDRESS:PORT`, `--names NAME[,NAME]`, `--data-dir DIR` | Answers a question in advance. |
| `--open-firewall` | Opens the console port in ufw or firewalld. If it was not opened, the last lines say why. Also works on an installed server, with the same command. |
| `--unattended` | Asks nothing, see below. |
| `--verbose` | Shows every check and step. |

The script accepts downloads only from `github.com`, `release-assets.githubusercontent.com` and `objects.githubusercontent.com`, over HTTPS with certificate checks. It needs curl or wget, tar and gzip, works in the private folder `/root/.vernimp-setup` and deletes it at the end. If something else stands there, it stops and leaves it alone.

## Unattended installation

```sh
curl -fsSL https://raw.githubusercontent.com/Rismondo-NET/VERNIMP/main/deploy/get-vernimp.sh |
  sudo sh -s -- --unattended --listen 10.20.0.5:8443 --names console.example.test --open-firewall
```

What you leave out takes the value the installer would propose. The one-time link is a secret and goes to `/etc/vernimp/setup-link`, readable by root only, never to the output. Show it with `sudo cat /etc/vernimp/setup-link`. The next `setup-link` command replaces it. The exit status is 0 only when the server answers.

### Answers file

`--answers /root/answers.json` replaces the questions with a file. It must be owned by root with mode `0600` and holds no secrets. The last three keys are optional. Both network lists start empty. Without `update_repository` a new installation uses `Rismondo-NET/VERNIMP`. Set it to `""` to turn off the update check.

```json
{
  "listen": "10.20.0.5:8443",
  "allowed_hosts": ["10.20.0.5", "console.example.test"],
  "data_dir": "/var/lib/vernimp",
  "update_repository": "Rismondo-NET/VERNIMP",
  "device_allow_cidrs": [],
  "scan_allow_cidrs": []
}
```

## Without an internet connection

On a computer with a connection, open the [Releases page](https://github.com/Rismondo-NET/VERNIMP/releases), download `vernimp-X.Y.Z.tar.gz` and note the SHA-256 shown beside it. Save [the script](https://raw.githubusercontent.com/Rismondo-NET/VERNIMP/main/deploy/get-vernimp.sh) as `get-vernimp.sh`. Copy both files to the server. Replace `X.Y.Z` with the release version and `THE_64_CHARACTERS` with its SHA-256 before running this command.

```sh
sudo sh get-vernimp.sh --archive ./vernimp-X.Y.Z.tar.gz --sha256 THE_64_CHARACTERS
```

## Install by hand

This is the same installation without the script. You check the digest, and the signature if there is one, yourself. Work in one root Bash terminal.

1. Download `vernimp-X.Y.Z.tar.gz` from the [Releases page](https://github.com/Rismondo-NET/VERNIMP/releases). Ignore the source code archives. Write down the SHA-256 shown there, apart from the file, and copy the archive to `/root` on the server.
2. Compare the digest. **Stop unless it prints `OK`.** This proves that the file is the one the Releases page describes, not who published it.

   ```bash
   archive=/root/vernimp-X.Y.Z.tar.gz
   sha256='REPLACE_WITH_THE_64_HEX_DIGIT_DIGEST'
   media=(--archive "$archive" --expect-sha256 "$sha256")
   printf '%s  %s\n' "$sha256" "$archive" | sha256sum --check --strict
   ```

3. Unpack into a new private folder and compare every file with the archive.

   ```bash
   stage=$(mktemp -d /root/vernimp-install.XXXXXXXX) &&
     tar --extract --gzip --file "$archive" --directory "$stage" \
         --no-same-owner --no-same-permissions &&
     cd "$stage/vernimp-release" &&
     ./vernimp-installer verify-release --release . "${media[@]}"
   ```

   Expect `Archive SHA-256 matched the expected digest` and `unpacked files match its manifest`.
4. Run `./vernimp-installer preflight` if you want to see every check first. It changes nothing.
5. Install with `sh deploy/install.sh "${media[@]}"`. The questions and the end are the same as in the guide. Keep the folder until the installation is complete: an interrupted one continues from the same files with the same command.

**Release signatures are optional.** A release can carry `vernimp-X.Y.Z.tar.gz.sig.json`. Use it only if you obtained the publisher's key fingerprints through a channel that does not depend on the download. Put the file beside the archive, add `--signature "$archive.sig.json"` to `media` and require `Publisher signature accepted` in step 3. Once a server holds publisher keys, every later release must be signed. The script then only requires that a signature is there: the program that checks it comes from the same archive. To rely on a signature, check it here with an installer you already trust, for example `/opt/vernimp/current/vernimp-installer verify-release "${media[@]}"` on a server that has VERNIMP. Never remove keys to make an archive pass.

## Check the installation

```bash
sudo /opt/vernimp/current/vernimp-installer status
```

- `status` shows your version in phase `installed` with `vernimpd.service`, `vernimpd-backup.timer` and `vernimp-updater.path` active. Any other exit status than 0 means that something differs from what was installed.
- **CA fingerprint** belongs to the server's certificate authority. **Settings → Trust this server** shows the same value. The fingerprint at the end of the installation is another one: that of the console's own certificate, for the first visit.
- `https://ADDRESS:PORT/api/v1/health` answers with the version and the instance ID. HTTP 421 means that the name you used is not one of the console names.

## The link for the first administrator

The link holds a token behind the `#`. A browser never sends that part to a server, and the page removes it from the address bar as soon as it has read it. The token works once, for two hours, and only while there is no administrator.

`sudo /opt/vernimp/current/vernimp-installer setup-link` makes a new link and invalidates the old one. It restarts the service. After an administrator exists it refuses. For a lost password see [Recover administrator access](../RUNBOOK.md#recover-administrator-access).

If the server was set up without the installer:

```bash
systemctl stop vernimpd.service &&
  /opt/vernimp/current/vernimpd init -config /etc/vernimp/vernimpd.json -new-token &&
  systemctl start vernimpd.service
```

## Set the address, device ranges and agent listener

All of this is under **Settings → Server settings** in the console. The configuration file on the server holds the start values and is not edited in normal operation. Each saved change restarts VERNIMP for a few seconds. See [Server settings](../RUNBOOK.md#change-server-settings) for the steps, the trial of a new console address and the recovery commands.

**Console address.** Under **Console access**, set the listen address, the names the console answers to and the HTTPS address used for sign-in links, notifications and agents. A change is tried for 5 minutes and goes back by itself unless you confirm it at the new address. Choose the certificate under **Settings → Console address**.

**Device networks.** VERNIMP writes only to devices inside the networks of their environment. Each list starts empty and allows nothing. Use networks such as `10.0.20.0/24` or single addresses. Host names are refused, and the lists must not overlap.

| Setting | Holds |
| --- | --- |
| **Device networks → Lab** | Lab devices. Writes here need no production approval. |
| **Device networks → Staging** | Staging devices. |
| **Device networks → Production** | Production devices. Every write here needs a named approval. |
| **DNS → Staging zones** | DNS zones that count as staging, for example `staging.corp.example`. |
| **DNS → DNS servers** | DNS servers as `host:port` that see public DNS. Required for live checks on public services such as Entra Application Proxy, Key Vault and ACM. |

Never put a production address in the lab or staging list.

**Agent listener.** Windows and Linux agents connect to a separate HTTPS listener, which is off by default. Enter its address under **Listeners → Agents**, for example `10.0.0.10:8444`. The agent name, such as `vernimp.corp.example`, must resolve to that address and be one of the console host names. An agent's source address normally falls inside one of the device networks above, which also decides its environment. A host from an address in no list can still request adoption without a code. If **Computer enrollment** allows **Computers outside known networks**, look for **Unknown network** under **Systems → Agents**. An administrator must choose the environment with a named approval. See [Choose how a host enrolls](../agents/README.md#choose-how-a-host-enrolls).

**EST listener.** Network and IoT devices that enroll through EST connect to a listener of their own. Enter its address under **Listeners → EST**, for example `10.0.0.10:8446`, and open this port for the devices. It is off by default and must not sit behind a proxy that ends TLS. See [Enroll devices through EST](../RUNBOOK.md#enroll-devices-through-est).

**Validation listeners.** To validate names with HTTP-01 or TLS-ALPN-01 instead of DNS records, enter an address under **Listeners → HTTP-01 checks** or **TLS-ALPN-01 checks**, for example `0.0.0.0:8080`, and forward public port 80 or 443 to it. Both are off by default. See [Validate names without DNS](../RUNBOOK.md#validate-names-without-dns-http-01-and-tls-alpn-01) for proxies, firewalls and low ports.

`/opt/vernimp/current/vernimp-installer reconfigure` still changes the start values for the console names, the default public URL, the update source and the production networks, for example before the first sign-in. It says which settings are saved in the console. If you change the start value of such a setting, the server uses the new start value until the setting is saved again in the console.

**Firewall.** VERNIMP does not change the firewall when you change a listener. The review of the change shows the command for the new port. The installer opens only the console port, and only when you ask it to. A rule you add yourself stays when you remove VERNIMP.

**After removing and installing again.** An ordinary uninstall keeps the data, and with it the settings saved in the console. The new installation starts at the saved console address and the last lines name it. The configuration file keeps its start address. If you name another start address with `--listen`, the server uses that one and holds the saved address back until you decide in the console.

**Inventory scans.** Read-only certificate scans start blocked. Open **Discovery → Networks and logs → Networks that VERNIMP may check**. Choose **Add network ranges…** or **Edit network ranges…**. Include only private ranges whose owners approved the scan. Scan permission does not grant device access.

## Back up the data and the key

For an ordinary installation a daily timer writes a verified archive. It keeps the newest 14 through that archive’s time, including the new copy. After a clock correction it also keeps up to 14 later-dated backups, newest first. Allow space for both groups and the next snapshot. For a fresh backup between scheduled runs, sign in as a global administrator.

1. Open **Settings → Backup → Manual backup**. With separate tenants, a platform administrator uses **Backup of the installation** for [all tenants together](../RUNBOOK.md#backup-with-separate-tenants).
2. Choose **Back up now**. Wait for confirmation that the backup was verified.
3. Match the filename with the [recorded archive and audit position](../RUNBOOK.md#create-and-check-a-backup). If the result is unconfirmed, check the server folder and audit history before starting another backup. The next scheduled retention pass includes this archive.

With separate tenants the service makes its own backups and the timer stays off. Copy the whole `backups` folder, keep the installation key separately and follow [Backup with separate tenants](../RUNBOOK.md#backup-with-separate-tenants).

For an ordinary installation, check the scheduled backup service on the server as root.

```bash
systemctl start vernimpd-backup.service
journalctl -u vernimpd-backup.service -b -n 20 --no-pager
```

Require a successful run and a new `Verified archive published` entry. Protect the following material off this server.

- **Archives.** Copy the `.vbackup` files from `backups/` in the data directory to versioned or immutable off-host storage. For the standard data directory, run `/bin/sh /opt/vernimp/current/deploy/backup-hook.sh` as root before each external job and treat a nonzero exit as failure. The supplied hook writes to `/var/lib/vernimp/backups`. With a custom data directory, verify which folder the external job captures and check for the new archive there.
- **Deleted keys.** Copy the newest intact `vernimp.db.erasures` beside the database if present. Refresh the copy after every permanent deletion. Without it, [deleted keys can return](../RUNBOOK.md#restore-and-keys-deleted-after-the-backup).
- **Key-encryption key.** `/etc/vernimp/kek` unlocks every stored private key and credential, and the archives are useless without it. Record it once, with its version (`kek_version` in the configuration), in a secret store or on offline media. Keep it apart from the archives and never include it in the backup job.
- **Host configuration.** Keep `/etc/vernimp/vernimpd.json` and, if you configured them, the release key files `/etc/vernimp/release-keys.json` and `/etc/vernimp/release-rotation.json`.

**Restore.** Rehearse on an isolated replacement. Follow [The server is lost](../RUNBOOK.md#the-server-is-lost) for one archive or [A lost server with separate tenants](../RUNBOOK.md#a-lost-server-with-separate-tenants) for the whole folder. Keep the old server offline during a real recovery. After startup, finish the [restore review](../RUNBOOK.md#after-the-restore) before resuming deliveries.

## Upgrade

Before upgrading, schedule a maintenance window, let running work finish, record the installed version, instance ID and CA fingerprint, and confirm a fresh off-host backup and access to its key. Review the agent update policy, because enrolled agents may receive a new version after the server upgrade.

### From the console

The server needs outbound HTTPS to `api.github.com`. Downloads may redirect to `release-assets.githubusercontent.com` or `objects.githubusercontent.com`. Follow [Platform updates](../operations/README.md#platform-updates) for the checks, confirmation and restart. With separate tenants, [upgrade the installed tenant service](../RUNBOOK.md#upgrade-the-installed-tenant-service) on the server.

### By hand

Use this path for hosts without outbound access. It has no automatic rollback.

1. Download and verify the newer release as under [Install by hand](#install-by-hand), and stay in its `vernimp-release` directory.
2. Check `/opt/vernimp/current/vernimp-installer status` and resolve any drift first.
3. Run `/opt/vernimp/current/vernimp-installer uninstall`. This stops the server and keeps the configuration, data, key and accounts. **Never add `--purge` for an upgrade.**
4. Run `./vernimp-installer status` from the new media and require phase `removed`. Then run `./vernimp-installer preflight` and `sh deploy/install.sh "${media[@]}"` without `--answers`. The installer reuses the recorded settings and issues no new token.
5. Repeat the [checks](#check-the-installation).

## Roll back

- **Console upgrade.** If the startup check fails, the updater tries to restore the previous release and its database. After commit it finishes the switch on retry. Inspect the installed version, service and journal [before retrying](../RUNBOOK.md#a-platform-update-stopped).

  ```bash
  journalctl -u vernimp-updater.service -u vernimp-update-backup.service -u vernimp-update-restore.service
  ```

- **Recovery required.** Keep both releases, the backup, hold and markers in place. Start with the command below. It can start the offline inspection helper and explains the choices without applying one.

  ```bash
  /opt/vernimp/vernimp-updater recover status
  ```

- **Manual upgrade.** The installer refuses to install an older version over newer data, and an older server refuses a database a newer one has migrated. Never start the older server on migrated data. Only [0.1.50 can go back to 0.1.49](../RUNBOOK.md#go-back-from-0150-to-0149) without a backup. For 0.1.52 follow [Go back from 0.1.52](../RUNBOOK.md#go-back-from-0152). For 0.1.51 follow [Go back from 0.1.51](../RUNBOOK.md#go-back-from-0151). In every other case restore the backup taken just before the upgrade with the older release, as described under Restore. Keep that backup and its key until you are sure you will not go back.

The restored database lacks changes after the backup. Orders already placed at a CA and changes written to systems still stand. Check both before resuming automation.

## Health and monitoring

| Check | Where |
| --- | --- |
| Liveness, version, instance | `GET /api/v1/health` over HTTPS with the internal CA |
| Installation drift | `/opt/vernimp/current/vernimp-installer status` as root |
| Server log | `journalctl -u vernimpd.service -b` |
| Backups | `journalctl -u vernimpd-backup.service` and the alerts `backup_stale` and `backup_retention` |
| External heartbeat | **Settings → Monitoring**, with an HTTPS push URL from your monitor |
| Prometheus metrics | **Settings → Monitoring** creates a bearer token that enables `GET /metrics` on the console listener |

## If installation stops

Run the same command again. The installer records each step and continues with the same version and answers. If the server has another address by then, or another program took the port, add `--listen ADDRESS:PORT`: until the installation is finished, the address and the names can change. This also holds for a new installation that continues with kept data. An address that was changed by hand in the kept `vernimpd.json` is not taken over: name it with `--listen`. It never starts over an existing database. `status` shows how far it came, and `journalctl -u vernimpd.service -b` why the service does not start.

| Message | Cause and next step |
| --- | --- |
| The port is in use | Another program holds it. Choose another port, or stop that program. When 8443 is taken, the installer says so and proposes 9443 or 10443. |
| Not enough space | The message names the disk, what is free and what is needed. |
| This system is not supported | The message names what was found. `--force-unsupported` tries it anyway, for tests only. |
| The SHA-256 differs | The file was deleted. Try once more. If it differs again, do not install it and report it. |
| Another version was started | An interrupted installation continues only with its own version. Leave out `--version`. |
| VERNIMP is already installed and runs | The same command was run again. Whatever an interrupted run left open, a firewall rule or the link, is done now. Updates are in the console. |
| VERNIMP is installed, but something differs | The message names the version or the answer that differs, or that the service or the console does not answer, and the one command that helps. The exit status is not 0. |
| The listener cannot bind the address | Another program uses the port, or the server has another address now. The message shows the option to add. |
| An earlier removal was interrupted | Run the command in the message. It deletes what is left of the program, then the installation can start. |
| The firewall did not open the port | VERNIMP runs. Run the shown command yourself, or the same installation command again. |
| Something else stands in the place of an installer file | The installer deletes and replaces only files it recorded. Look at the named file, move it elsewhere, and run the command again. |

## Remove VERNIMP

[Remove enrolled agents](../agents/README.md#remove-the-agent) and retire them in **Systems → Agents** first.

**Separate tenants** use a supervisor and additional storage. Both commands refuse that layout. Follow [Take a tenant server offline](../RUNBOOK.md#take-a-tenant-server-offline). Keep the supervisor settings in place.

**Before a purge**, keep the verified backup, configuration and latest list of deleted keys off this computer. Store the key and its version separately. The installer asks for the instance ID shown on the terminal. Press Enter without typing it to cancel.

| Command, as root | What it does |
| --- | --- |
| `/opt/vernimp/current/vernimp-installer uninstall` | Stops the server and removes the current program and its services. Keeps earlier releases, settings, data, key, system account and, when available, a verified removal tool at `/opt/vernimp/vernimp-installer`. Installing the same or a newer release continues with the kept data. |
| `/opt/vernimp/current/vernimp-installer uninstall --purge` | Stops the server and removes the services, recorded releases, settings, key and data folder **with its local backups**. It lists what remains, including the system account and the command to remove it. System journal entries expire as usual. |
| `/opt/vernimp/vernimp-installer uninstall --purge` | Deletes what an earlier ordinary removal kept. |

**After an interruption**, repeat the same command with the same options. If saving the removal tool failed before shutdown, check space and permissions under `/opt/vernimp` first. If the current program is gone, use the saved installer named by the command. A warning about an earlier installation means the retained tool can be older. If it cannot read this version, or no usable tool was kept, run `sudo ./vernimp-installer uninstall` from the matching verified release. Add `--purge` only to finish a purge. It asks for the ID again while it still has the installation record. If the firewall refuses to remove a rule the installer added, removal continues and shows the command for that rule.

**If release files remain**, run `sudo ls -la -- /opt/vernimp/releases`. Later updates also keep older releases from before this version when the installation has no record of them. The installer leaves changed or busy releases and signatures it cannot match. It names each remaining path and continues removing the confirmed data. Compare those paths with your original release archives and installation records. Move anything you need to keep outside `/opt/vernimp` before installing again. A fresh installation needs that folder absent or empty.
