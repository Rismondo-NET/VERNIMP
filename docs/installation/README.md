# Install VERNIMP

Install the server, then issue a test certificate, see it live and check when it will renew. For a first test without public DNS, use **A CA of my own, here** and a private staging service where you can test changes before production.

Have the service’s DNS name, private address, TLS port and permission to replace its certificate ready. For example, clients might use `portal.example.test` on port 443. Substitute your own service throughout. Choose a test system where a restart or an untrusted certificate will not interrupt users.

[Back to the overview](../../README.md) · [Installation reference](REFERENCE.md)

## What you need

Start inside an existing Linux VM, container or server. Run every installation command there. Your provider supplies the guest. You need no access to the virtualization platform.

- **System and rights.** Use x86-64 Linux with systemd and an account that can run `sudo` inside the guest. The installer targets Debian 12 or 13, Ubuntu 22.04, 24.04 or 26.04, and RHEL-family systems 9 or later. A dedicated guest is recommended.
- **CPU, RAM and disk.** Start with two virtual CPUs, 2 GB of RAM and 2 GB of free disk space. These are planning figures, not measured minimums. Allow more disk space for growth and backups. See [Prepare the guest](REFERENCE.md#prepare-the-guest).
- **Backup.** Arrange [storage outside the guest](REFERENCE.md#back-up-the-data-and-the-key) for the archives and configuration. Store the key separately. You need both the key and an archive to restore.
- **Ports and DNS.** Choose a private address your browser can reach and a free TCP port for the console, normally 8443. A console DNS name is optional. If you plan to use agents, include the name their computers resolve and plan a [separate agent listener](REFERENCE.md#set-the-address-device-ranges-and-agent-listener). Allow outbound access from the guest to the test service’s management and TLS ports.
- **Downloads.** The command needs DNS and outbound HTTPS to `raw.githubusercontent.com` for the script, `api.github.com` for the release details and [GitHub’s download hosts](REFERENCE.md#options-of-the-command) for the archive. Otherwise [use an offline archive](REFERENCE.md#without-an-internet-connection).

**Tested configurations.** Release 0.1.54 was installed in a virtual machine with Ubuntu 24.04 and in an unprivileged Proxmox VE 9 container without nesting, made from the Debian 13 template. It did not start in the tested Debian 13 container image from linuxcontainers.org, because that image takes the encryption key away from the service. If your guest lacks a prerequisite, ask your provider for a guest that meets it.

## 1. Run one command

```sh
curl -fsSL https://raw.githubusercontent.com/Rismondo-NET/VERNIMP/main/deploy/get-vernimp.sh | sudo sh
```

No curl? Use `wget -qO- https://raw.githubusercontent.com/Rismondo-NET/VERNIMP/main/deploy/get-vernimp.sh | sudo sh`. Behind a proxy, add `-s -- --proxy http://proxy.example.test:3128` after `sudo sh`, and give the proxy to curl as well with `-x`.

The command finds the newest release, downloads it, compares it with the SHA-256 that GitHub publishes for it, and starts the installer. On a mismatch it stops. The script unpacks the archive in a temporary directory. On a new installation, review the summary before the installer sets up the service.

**What this check proves.** The archive matches the one GitHub holds for this release. You still trust the publisher and the [script](../../deploy/get-vernimp.sh) you run as root. To check the digest and any signature yourself, [install by hand](REFERENCE.md#install-by-hand).

## 2. Answer the questions

Enter accepts the value in brackets. A value that cannot work is explained at once and asked again.

| Question | What it is for | Can it change later? |
| --- | --- | --- |
| Address of the console | Choose the private address browsers can reach. The installer proposes port 8443 or a free alternative. Agents use a separate port. | Yes, in the console. |
| Name of the console | Enter DNS names separated by commas, without `https://` or a port. Use `none` for just the address. | Yes, with [limits on the certificate](REFERENCE.md#choices-to-get-right). |
| Folder for the database and its backups | Accept `/var/lib/vernimp` or name a new folder below `/var/lib`, `/srv`, `/mnt` or `/opt`, in an existing root-owned directory. | No. |

If the installer offers to open the console port in the firewall, Enter leaves it closed. Review the service, address, data folder and any guest firewall change in the summary. Type `1` to change the address, `2` the names, `3` the data folder or, when offered, `4` the firewall. At **Install now? [y/N]**, type **y** to install. Enter or `n` cancels. Before 0.1.54 the prompt was **[Y/n]** and Enter installs. Fix anything marked **STOP** and choose **Check again**. Your other answers stay.

## 3. Open the link

1. Keep the printed link private. Open it in your browser within two hours. It works once and fills in the set-up token.
2. In the browser warning, compare the console certificate’s SHA-256 fingerprint with the one the installer printed. Stop if they differ. The **CA fingerprint** in `status` belongs to the signing authority and will be different.
3. Enter a **User name** for the first administrator, starting with a lower-case letter or digit.
4. Choose a **Password** of at least 12 characters. Repeat it in **Password again**.
5. Choose **Create and sign in**. The setup guide opens at **Backup**.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/administrator-dark.png">
  <img src="../images/administrator.png" width="440" alt="Create your administrator with the certificate warning expanded to explain where to compare the SHA-256 fingerprint">
</picture>

In **Backup**, choose **Back up now**. Wait for verification, then [store the archive, key and configuration separately off the server](REFERENCE.md#back-up-the-data-and-the-key). If the result is uncertain, check the archive under **Settings → Backup** before starting another backup.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/setup-guide-dark.png">
  <img src="../images/setup-guide.png" width="100%" alt="Setup guide at step one with Back up now and the remaining steps through Automation">
</picture>

If the browser closes before sign-in, reopen the private link. If the administrator already exists, sign in with that account. For an expired link, see [If something goes wrong](#if-something-goes-wrong).

Choose **Continue** after a completed step. **Finish later** keeps your place in **Settings → Setup guide**. After a reload or restart, sign in again if asked and open the guide there. Saved settings remain. Save any entries before leaving. **Skip this step** leaves the work open.

### Allow the test service

Under **Settings → Server settings → Device networks → Staging**, list only the test addresses for the system and live check. [The lists start empty](REFERENCE.md#set-the-address-device-ranges-and-agent-listener). Save, wait for the restart, then sign in again if asked and return to the setup guide. Use a private test address. Loopback is available only in **Lab**, with a Lab CA, certificate and system and explicit permission for loopback.

## 4. Issue a test certificate

Pick a test service that VERNIMP can reach over TLS and that can safely serve an untrusted certificate. Use the name clients actually connect to. In **Certificate source**, choose who signs the certificate (the certificate authority, or CA).

| What you have | What to choose |
| --- | --- |
| An internal test service | **A CA of my own, here**. Give the CA a name such as **Office test CA**. The guide preselects **Staging** under **Optional details**. Choose **Create VERNIMP CA**. The test form opens here. **Domain proof** is unnecessary for this CA. Clients need to trust [this CA](../issuers/README.md#vernimp-ca) to accept its certificates. |
| A public name you control | **A public CA**. Keep **Let's Encrypt (staging)**, enter **Contact email** and choose **Add certificate authority**. Continue to **Domain proof** below. |
| A Windows CA | **Our Microsoft AD CS**. First [connect a domain-joined computer](../agents/README.md#install-an-agent) and [allow requests, prepare a server template and register the test root](../issuers/README.md#microsoft-ad-cs). Select the agent, CA and template, check the root and allowed names, then choose **Add CA**. |

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/certificate-source-dark.png">
  <img src="../images/certificate-source.png" width="720" alt="A CA of my own, here selected with Office test CA as the name">
</picture>

### Domain proof for a public CA

Before adding a provider, list the dedicated test zone under **Settings → Server settings → DNS → Staging zones**. Save, wait for the restart, then return to the guide and choose a **Provider**. Staging zones apply only to the first tenant. In an added tenant, a DNS provider counts as production, so test with a CA of your own.

- **DNS** works for wildcards too. [Give the provider access to the test zone](../issuers/README.md#2-add-the-dns-provider) so VERNIMP can create and remove a temporary record.
- **HTTP-01 through this server** works for individual names, but not in an added tenant. First [enable HTTP-01 checks](../issuers/README.md#without-dns-changes-http-01-and-tls-alpn-01) and route port 80 for each name to that listener. Keep this route for renewals.

Choose **Add DNS provider** for either method. Check for **Staging**, then use **Test…** where offered. If the provider says **Production**, check **Staging zones** and add a new provider. The test form excludes production providers and CAs.

### Issue with any of the three sources

Under **Try it with a test certificate**, enter a **Display name** such as **Test portal** and the service name under **DNS SANs**, the DNS names the certificate is valid for. A DNS name is optional only if you supply an IP address instead. Check the CA and any provider under **Optional details**. Choose **Create and issue**. Wait for **Issued** and the expiry date. If the order stops or you lose the page, open the saved certificate and check the order before trying again. **Make another test certificate** creates a separate record. Issuing alone changes nothing on the service. Choose **Continue** to reach **First delivery**.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/test-certificate-dark.png">
  <img src="../images/test-certificate.png" width="720" alt="Test portal as the display name and portal.example.test under DNS SANs before Create and issue">
</picture>

## 5. Deliver it and check the live service

The console address is for your browser. The service address below is what VERNIMP checks over TLS. An agent uses its own listener to reach VERNIMP.

1. If you saved Device networks after issuing, return to **First delivery** after the restart. Choose **Use** beside the certificate if offered. If a list appears, select the existing system or choose **Add a system**. For a supported appliance, select its type, choose **Staging**, enter its management address and compare its fingerprint with the one on the appliance before trusting it. For a new computer, choose **Windows or Linux server → Get the agent**. [Install and confirm the agent](../agents/README.md#install-an-agent). If the agent port is off, enable it and wait for the restart. Compare the computer’s identity before confirming. It starts in **Inspect only**. [Review its services and allow delivery](../agents/README.md#inspect-and-confirm-before-delivery).
2. Choose the service. If the page says it cannot check the place, choose **Enter it** and supply the address and port clients use. Check the selected certificate matches the one you just issued. To start from that exact certificate, open it under **Certificates** and choose **Add to a system…**.
3. Choose **Review**. Check the service address, port, name, any restart and who receives the private key. Check **With this you approve**. Choose **Deliver** to approve delivery of the existing version. If you see **Start and wait for approval**, an administrator must approve it before it can continue. **Order and deliver** would request a new one. [Follow the delivery](../consumers/README.md#add-a-certificate-in-one-go).
4. Wait for **Seen on the network**. In **Activity → Deliveries**, open the delivery. Compare the SHA-256 fingerprints under **Intended** and **Served on the wire**. Look for **Serves version** with the right number, **Trusted** and **Covers the name**. A matching fingerprint proves which certificate the service presented. The chain links it to its issuing authorities. An untrusted chain is common in staging. Verification stays open until the name and chain pass too. Check which roots the test client trusts, or choose **Skip this step** to continue with the guide. The guide can mark delivery **Done** for an installed certificate without a live check. Only a live check shows what clients receive. If the old certificate is still served, [check the service and retry delivery](../operations/README.md#triage-a-failure).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/verified-delivery-dark.png">
  <img src="../images/verified-delivery.png" width="100%" alt="The live check on fw.example.test port 443 shows version 3, a trusted chain and a matching name">
</picture>

In this example, the firewall serves the intended version on port 443.

If the check cannot reach the service, check its listener, port, firewall and permitted addresses. For a name mismatch, compare the DNS name in the check with the names in the certificate. For an incomplete chain, install the intermediate certificates on the service. Check again before ordering anything else.

## 6. Check renewal and alerts

- Choose **Open the certificate** on the delivery progress page. Look for **Renews** on the timeline. To review the schedule, check **More → Edit automatic renewal… → Renewal starts**. Keep the CA, proof method and system available. Check the new version live after the first renewal.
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
