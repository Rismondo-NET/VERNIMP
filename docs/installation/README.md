# Install VERNIMP

From a fresh Linux server to a signed-in console: one command, at most three questions, one link.

[Back to the overview](../../README.md) · [Installation reference](REFERENCE.md)

## What you need

- A server or virtual machine with **Debian 12 or 13, Ubuntu 22.04, 24.04 or 26.04, or a RHEL-family system 9 or later**, an x86-64 processor and systemd. Use a server that does nothing else.
- An account that may use `sudo`, and 2 GB of free disk space. Backups need more over time.
- HTTPS access to `github.com`, or the [archive on another computer](REFERENCE.md#without-an-internet-connection).
- If you have one, a DNS name that points to the server. You can also start with the address alone.

## 1. Run one command

```sh
curl -fsSL https://raw.githubusercontent.com/Rismondo-NET/VERNIMP/main/deploy/get-vernimp.sh | sudo sh
```

No curl? Use `wget -qO- https://raw.githubusercontent.com/Rismondo-NET/VERNIMP/main/deploy/get-vernimp.sh | sudo sh`. Behind a proxy, add `-s -- --proxy http://proxy.example.test:3128` after `sudo sh`, and give the proxy to curl as well with `-x`.

The command finds the newest release, downloads it, compares it with the SHA-256 that GitHub publishes for it, and starts the installer. On a mismatch it stops. Nothing on the server is changed before you confirm the summary.

**What this check proves.** The archive arrived complete and is the one GitHub holds for this release. It does not protect you from somebody who can publish in the VERNIMP repository, and the command itself is trusted because it comes from there over HTTPS. To read the script first, or to check a digest and a signature yourself, [install by hand](REFERENCE.md#install-by-hand).

## 2. Answer the questions

Enter accepts the value in brackets. A value that cannot work is explained at once and asked again.

| Question | What it is for | Can it change later? |
| --- | --- | --- |
| Address of the console | The address of this server that browsers and agents connect to. If another program uses port 8443, the installer says so and proposes a free port. | Yes, in the console. |
| Name of the console | The DNS name people type. | Yes, in the console. |
| Folder for the database | Where data and local backups are kept. | No. |

If a firewall on the server blocks the console port, the installer offers to open it. Then it shows a summary. **Enter installs. `n` or Ctrl+C stops without a trace.**

## 3. Open the link

At the end the installer prints a link. Open it in your browser within two hours. It works once.

The browser warns, because it does not know this server yet. Open the certificate in the warning and compare its SHA-256 fingerprint with the one the installer printed. If they match, continue. The page explains how to make the warning go away.

Choose a user name and a password. You are signed in, and the setup guide opens.

## 4. Continue in the console

The setup guide leads to the first delivered certificate in seven short steps: backup, certificate source, domain proof, first delivery, alerts, sign-in and automation. Each step says when it is done. **Try it with a test certificate** makes and issues one with a CA for tests in one go. The line below follows the order by itself and says why if it fails. You can skip a step, or leave the guide and return at **Settings → Setup guide**. Stay with test certificates and test systems until the step **First delivery** says that VERNIMP has seen a certificate in use. Production always needs a named approval.

One thing belongs outside the console: **keep a copy of the backups and of the key on another system.** Without the key the backups are useless. See [Back up the data and the key](REFERENCE.md#back-up-the-data-and-the-key).

## If something goes wrong

Every message says what is wrong, what was changed and which command comes next.

| Situation | What to do |
| --- | --- |
| The installation was interrupted, by you or by a power loss | Run the same command again. It continues where it stopped, with the same version and answers. If nothing was set up yet, it starts again with the questions. |
| `curl` or `wget` shows an error and no question appears | The script did not arrive, or not completely, and nothing ran. Check the connection to `raw.githubusercontent.com` and run the command again. |
| The link expired or got lost | `sudo /opt/vernimp/current/vernimp-installer setup-link` |
| The console does not open | `sudo /opt/vernimp/current/vernimp-installer status`, then `sudo journalctl -u vernimpd -b` |
| You want to start over | `sudo /opt/vernimp/current/vernimp-installer uninstall --purge` deletes VERNIMP with all its data. See [Remove VERNIMP](REFERENCE.md#remove-vernimp). |

[The reference](REFERENCE.md) covers unattended installation, servers without internet access, updates, roll back and monitoring.
