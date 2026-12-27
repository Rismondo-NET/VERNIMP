# Install VERNIMP

Install the server, then use the setup guide to issue a test certificate, see it live and check when it will renew.

[Back to the overview](../../README.md) · [Installation reference](REFERENCE.md)

## What you need

- A server or virtual machine with **Debian 12 or 13, Ubuntu 22.04, 24.04 or 26.04, or a RHEL-family system 9 or later**, an x86-64 processor and systemd. Use a server that does nothing else.
- An account that may use `sudo`, and 2 GB of free disk space. Backups need more over time.
- For the command below, HTTPS access to `raw.githubusercontent.com` for the script, `api.github.com` for the release details and [GitHub’s download hosts](REFERENCE.md#options-of-the-command) for the archive. Otherwise [bring the archive from another computer](REFERENCE.md#without-an-internet-connection).
- A private address your browser can reach, or an [SSH tunnel](REFERENCE.md#choices-to-get-right). A DNS name is optional for the console. If you plan to use agents, include the name their computers will use.

## 1. Run one command

```sh
curl -fsSL https://raw.githubusercontent.com/Rismondo-NET/VERNIMP/main/deploy/get-vernimp.sh | sudo sh
```

No curl? Use `wget -qO- https://raw.githubusercontent.com/Rismondo-NET/VERNIMP/main/deploy/get-vernimp.sh | sudo sh`. Behind a proxy, add `-s -- --proxy http://proxy.example.test:3128` after `sudo sh`, and give the proxy to curl as well with `-x`.

The command finds the newest release, downloads it, compares it with the SHA-256 that GitHub publishes for it, and starts the installer. On a mismatch it stops. Nothing on the server is changed before you confirm the summary.

**What this check proves.** The archive matches the one GitHub holds for this release. You still trust the publisher and the [script](../../deploy/get-vernimp.sh) you run as root. To check the digest and any signature yourself, [install by hand](REFERENCE.md#install-by-hand).

## 2. Answer the questions

Enter accepts the value in brackets. A value that cannot work is explained at once and asked again.

| Question | What it is for | Can it change later? |
| --- | --- | --- |
| Address of the console | Choose the private address browsers can reach. The installer proposes port 8443 or a free alternative. Agents use a separate port. | Yes, in the console. |
| Name of the console | Enter DNS names separated by commas, without `https://` or a port. Use `none` for just the address. | Yes, with [limits on the certificate](REFERENCE.md#choices-to-get-right). |
| Folder for the database and its backups | Accept `/var/lib/vernimp` or name a new folder below `/var/lib`, `/srv`, `/mnt` or `/opt`, in an existing root-owned directory. | No. |

If the installer offers to open the console port in the firewall, Enter leaves it closed. Review the summary. At **Install now? [Y/n]**, Enter installs and `n` cancels.

## 3. Open the link

1. Keep the printed link private. Open it in your browser within two hours. It works once and fills in the set-up token.
2. In the browser warning, compare the console certificate’s SHA-256 fingerprint with the one the installer printed. Stop if they differ. The **CA fingerprint** in `status` belongs to the signing authority and will be different.
3. Enter a **User name** for the first administrator, starting with a lower-case letter or digit.
4. Choose a **Password** of at least 12 characters. Repeat it in **Password again**.
5. Choose **Create and sign in**. The setup guide opens at **Backup**.

In **Backup**, choose **Back up now**. Wait for verification, then [store the archive, key and configuration separately off the server](REFERENCE.md#back-up-the-data-and-the-key). If the result is uncertain, check the archive under **Settings → Backup** before starting another backup.

Choose **Continue** after a completed step. **Finish later** keeps your place in **Settings → Setup guide**. Save any entries first. **Skip this step** leaves the work open.

## 4. Issue a test certificate

Pick a test service that VERNIMP can reach over TLS and that can safely serve an untrusted certificate. Use the name clients actually connect to. In **Certificate source**, choose who signs the certificate (the certificate authority, or CA).

| What you have | What to choose |
| --- | --- |
| An internal test service | **A CA of my own, here**. Give the CA a name. The guide preselects **Staging** under **Optional details**. Choose **Create VERNIMP CA**. The test form opens here. Clients need to trust [this CA](../issuers/README.md#vernimp-ca) to accept its certificates. |
| A public name you control | **A public CA**. Keep **Let's Encrypt (staging)**, enter **Contact email** and choose **Add certificate authority**. Continue to **Domain proof** below. |
| A Windows CA | **Our Microsoft AD CS**. First [connect a domain-joined computer](../agents/README.md#install-an-agent) and [allow requests, prepare a server template and register the test root](../issuers/README.md#microsoft-ad-cs). Select the agent, CA and template, check the root and allowed names, then choose **Add CA**. |

### Domain proof for a public CA

Before adding a provider, list the dedicated test zone under **Settings → Server settings → DNS → Staging zones**. Save, wait for the restart, then return to the guide and choose a **Provider**. Staging zones apply only to the first tenant. In an added tenant, a DNS provider counts as production, so test with a CA of your own.

- **DNS** works for wildcards too. [Give the provider access to the test zone](../issuers/README.md#2-add-the-dns-provider) so VERNIMP can create and remove a temporary record.
- **HTTP-01 through this server** works for individual names, but not in an added tenant. First [enable HTTP-01 checks](../issuers/README.md#without-dns-changes-http-01-and-tls-alpn-01) and route port 80 for each name to that listener. Keep this route for renewals.

Choose **Add DNS provider** for either method. Check for **Staging**, then use **Test…** where offered. If the provider says **Production**, check **Staging zones** and add a new provider. The test form excludes production providers and CAs.

### Issue with any of the three sources

Under **Try it with a test certificate**, enter a short **Display name** and the service name under **DNS SANs**. Check the CA and any provider under **Optional details**. Choose **Create and issue**. Wait for **Issued** and the expiry date. If the order stops, **Open certificate** shows the cause. Issuing alone changes nothing on the service. Choose **Continue** to reach **First delivery**.

## 5. Deliver it and check the live service

1. Under **Settings → Server settings → Device networks → Staging**, list only the test addresses for the system and live check. [The lists start empty](REFERENCE.md#set-the-address-device-ranges-and-agent-listener). Save, wait for the restart, then return to **First delivery** in the guide.
2. For a new computer, choose **Windows or Linux server → Get the agent**. If you see a list, choose **Add a system** first. [Install and confirm the agent](../agents/README.md#install-an-agent). If the agent port is off, enable it and wait for the restart. Compare the computer’s identity before confirming. It starts in **Inspect only**. [Review its services and allow delivery](../agents/README.md#inspect-and-confirm-before-delivery).
3. In **First delivery**, choose the system and the service. Check the selected certificate matches the one you just issued. To start from that exact certificate, open it under **Certificates** and choose **Add to a system…**.
4. Choose **Review**. Check the service address, port, name, any restart and who receives the private key. Choose **Deliver** for the existing version. **Order and deliver** would request a new one. [Follow the delivery](../consumers/README.md#add-a-certificate-in-one-go).
5. In **Activity → Deliveries**, compare the expected fingerprint with the one VERNIMP saw live. Check the name and chain trust separately. A staging certificate can match and still be untrusted. Installation alone cannot prove what clients receive. If the old certificate is still served, [check the service and retry delivery](../operations/README.md#triage-a-failure).

## 6. Check renewal and alerts

- On the certificate, check **More → Edit automatic renewal… → Renewal starts**. Keep the CA, proof method and system available. Check the new version live after the first renewal.
- **For production**, use the production CA, provider where needed and system. Review **Renew and install by itself** when offered. A one-time approval covers only that action. Under **Unattended renewal** on the certificate, [check the standing approval](../operations/README.md#approvals-and-recurring-work) covers renewal and delivery to each intended place through the next renewal.
- Return to **Settings → Setup guide**. In **Alerts**, choose **Save channel**, then **Send a test message**. Check that it arrives and that rules send failures and approval reminders to this channel.
- In **Sign-in**, keep local accounts or connect your directory. In **Automation**, review the rules and any skipped steps, then choose **Finish & open Overview**. [Back up the configured server](REFERENCE.md#back-up-the-data-and-the-key) and rehearse a restore.

## If something goes wrong

| Situation | What to do |
| --- | --- |
| The installation was interrupted, by you or by a power loss | Run the same command again. It continues where it stopped, with the same version and answers. If nothing was set up yet, it starts again with the questions. |
| `curl` or `wget` shows an error and no question appears | The script did not arrive, or not completely, and nothing ran. Check the connection to `raw.githubusercontent.com` and run the command again. |
| The link expired or got lost | Before the first administrator exists, `sudo /opt/vernimp/current/vernimp-installer setup-link` restarts the service and replaces the link. Otherwise [recover administrator access](../RUNBOOK.md#recover-administrator-access). |
| The console does not open | `sudo /opt/vernimp/current/vernimp-installer status`, then `sudo journalctl -u vernimpd -b` |
| You want to start over | On a server without separate tenants, `sudo /opt/vernimp/current/vernimp-installer uninstall --purge` deletes the data and local backups after confirmation. Read [Remove VERNIMP](REFERENCE.md#remove-vernimp) first. |

[The reference](REFERENCE.md) covers unattended installation, servers without internet access, updates, roll back and monitoring.
