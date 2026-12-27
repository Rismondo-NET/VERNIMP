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

1. Open the link the installer prints. It works once, for two hours.
2. In the browser warning, compare the certificate’s SHA-256 fingerprint with the one the installer printed. Stop if they differ. Check the address and the certificate on the server before continuing.
3. Enter a **User name** for the first administrator.
4. Choose a **Password** of at least 12 characters. Repeat it in **Password again**.
5. Choose **Create and sign in**. The setup guide opens at **Backup**.

## 4. Continue in the console

For a first test, use a staging CA, a test name you control and a service that can safely serve an untrusted certificate. Production needs a named approval. Choose **Continue** after each completed step. **Finish later** saves your place for **Settings → Setup guide**.

1. In **Backup**, choose **Back up now**. Wait for confirmation. If the result is uncertain, check **Settings → Backup** before starting another backup.
2. [Store the archive and the key separately off the server](REFERENCE.md#back-up-the-data-and-the-key). You need both to restore.
3. In **Certificate source**, choose [a source that can sign](../issuers/README.md#choose-a-source). For ACME, choose **A public CA** and start with a staging directory. An internal CA can already offer a test certificate here.
4. For ACME with DNS, list your dedicated test zone under **Settings → Server settings → DNS → Staging zones** before [adding the DNS provider](../issuers/README.md#2-add-the-dns-provider) in **Domain proof**.
5. Under **Try it with a test certificate**, open **Make a test certificate** if it is collapsed. Enter a **Display name** and the test name under **DNS SANs**. Check **Optional details** for preselected values. The test form excludes production CAs and DNS providers.
6. Choose **Create and issue**. Wait for **Issued** and the expiry date. If the order stops, choose **Open certificate** to check the cause. The certificate stays in VERNIMP until you deliver it.
7. In **First delivery**, [choose a system and review the delivery](../consumers/README.md#add-a-certificate-in-one-go). Check the fingerprint on the live service. A place without a network check can finish this step with installation alone.
8. In **Alerts**, test a notification channel and check that the message arrives.
9. In **Sign-in**, keep local accounts or connect your directory.
10. In **Automation**, review the renewal and cleanup rules before choosing **Finish & open Overview**.

**Skip this step** lets you move on with work still open. Check the status of each step when you return.

## If something goes wrong

Every message says what is wrong, what was changed and which command comes next.

| Situation | What to do |
| --- | --- |
| The installation was interrupted, by you or by a power loss | Run the same command again. It continues where it stopped, with the same version and answers. If nothing was set up yet, it starts again with the questions. |
| `curl` or `wget` shows an error and no question appears | The script did not arrive, or not completely, and nothing ran. Check the connection to `raw.githubusercontent.com` and run the command again. |
| The link expired or got lost | `sudo /opt/vernimp/current/vernimp-installer setup-link` |
| The console does not open | `sudo /opt/vernimp/current/vernimp-installer status`, then `sudo journalctl -u vernimpd -b` |
| You want to start over | On a server without separate tenants, `sudo /opt/vernimp/current/vernimp-installer uninstall --purge` deletes the data and local backups after confirmation. Read [Remove VERNIMP](REFERENCE.md#remove-vernimp) first. |

[The reference](REFERENCE.md) covers unattended installation, servers without internet access, updates, roll back and monitoring.
