# Operating VERNIMP

[Overview](../../README.md) · [Installation](../installation/README.md) · [Issuers](../issuers/README.md) · [Consumers](../consumers/README.md) · [Agents](../agents/README.md)

Use one low-risk service to prove the entire path before you add more destinations. For example, issue a staging certificate for a test site, deliver it to an isolated web server, then renew it with the operator away. Verify the served certificate after **both** deliveries.

## Plan the boundaries

Change these settings under **Settings → Server settings** in the console. The configuration file on the server, `/etc/vernimp/vernimpd.json`, holds only the start values. Read [Server settings](../RUNBOOK.md#change-server-settings) before changing network access. Keep a working session and an independent way back into the host while changing addresses.

| Setting | What to decide |
| --- | --- |
| **Device networks** | Separate lab, staging and production devices into disjoint address ranges. An empty list grants no access. Verify which source address the server sees for agents. |
| **Discovery → Allowed scan networks** | Set a separate boundary for read-only inventory. A discovery result does not authorize delivery. |
| **DNS → Staging zones** | Reserve DNS zones solely for tests. With no staging zones, treat DNS profiles as production. |
| **DNS → DNS servers** | Configure trusted resolvers as `host:port` that see public DNS. Public endpoint checks require them and reject disallowed answers. Verify split DNS before your first order. |
| **Certificate authorities → Roots of internal CAs** | Identify the issuing roots that qualify for lab or staging. Check the actual issuer chain before trusting an internal CA. |
| **Listeners → Agents** | Enable a separate HTTPS listener if you use agents. Include the listener name in the server certificate. |
| **Listeners → EST** | Let devices enroll and renew through EST on this address. Empty is off. Devices must reach it without a proxy that ends TLS. See the [runbook](../RUNBOOK.md#enroll-devices-through-est). |
| **Listeners → HTTP-01 checks**, **TLS-ALPN-01 checks** | Let this server answer a CA for HTTP-01 (port 80) or TLS-ALPN-01 (port 443). Empty is off. These addresses are public and serve validation answers only. See the [runbook](../RUNBOOK.md#validate-names-without-dns-http-01-and-tls-alpn-01). |
| **Computer enrollment → Enrollment without a code** | Turn it off if every new host must present an enrollment code. |
| **Computer enrollment → Computers outside known networks** | Turn it off to refuse code-free requests from source addresses that belong to no configured environment. Adoption from configured device networks is unaffected. An adopted unassigned address admits only that host's worker channel. It never extends what the server may probe. |
| **Certificate requests** | Turn it off to stop certificate requests from people and from enrolled computers. Agents then receive no request codes. Requests already waiting can still be reviewed and declined. |

Keep production outside the test ranges. An operation involving a production object needs a production approval, even when other objects belong to a test environment.

## From order to verified delivery

1. Review the names, issuer and proof on the [certificate](../issuers/README.md#5-define-the-certificate). Each name clients use must be covered.
2. Review the [delivery plan](../consumers/README.md#add-a-certificate-in-one-go). Check each place, any restart and how to recover access before confirming.
3. Follow the order in **Activity → Jobs**. Record the fingerprint and expiry of the issued version.
4. Open **Activity → Deliveries**. Check each system separately. A device can accept a certificate while its listener still serves the old one.
5. Compare the expected and observed fingerprints for each address, port and server name. Check the name and chain independently. A staging certificate can match even when clients reject its issuer.
6. On the certificate, open **More → Edit automatic renewal…** and check **Renewal starts**. Review [approval coverage](#approvals-and-recurring-work) before that date.
7. After the scheduled renewal, check the new version and each endpoint again. Keep the previous certificate until recovery has been tested.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/certificate-dark.png">
  <img src="../images/certificate.png" width="100%" alt="Certificate timeline with version 3 in service on both firewall listeners and the renewal date for version 4">
</picture>

## Approvals and recurring work

Use a single-use approval for a particular production action. A standing renewal approval covers one certificate and the selected actions and bindings. Review every destination receiving the private key, especially when several published applications share a connection. Confirm the application identity as well as the displayed address.

A new binding or changed scope can require a replacement approval. On a production certificate, an administrator can open **Unattended renewal** and check what the approval covers.

- If there is no standing approval, choose **Approve unattended renewal…**.
- If renewal is covered but automatic delivery still needs approval, choose **Approve delivery…**.
- To change other terms of an existing approval, choose **Edit unattended renewal…**.

Check **Approvals** for expiry and **Overview** for gaps before the next order. The start of the renewal window is a scheduling event. Expiry and missed approval deadlines require separate attention. A paused consumer can still have a failed or unverified binding.

For a new computer, [compare its identity before confirming it](../agents/README.md#choose-how-a-host-enrolls). A pending computer receives no work. [Review its services](../agents/README.md#inspect-and-confirm-before-delivery) before **Allow delivery…**. A waiting version can be delivered at once.

## Triage a failure

| Symptom | First check | Safe next step |
| --- | --- | --- |
| Order waiting | Job, validation records, CA response and approval coverage | Correct the cause and let scheduled retries run. Check whether an order already exists before requesting another. |
| Delivery failed on one system | Consumer, binding and the failed delivery's version | Retry that delivery after fixing access. Other consumers can finish independently. |
| Device selected the right certificate but the endpoint serves another | Server name, load balancer, listener and restart or propagation state | Use **Check live** on the binding. Redeploy the existing version only if required. |
| The outcome is unknown | History, remote configuration and a fresh observation | Reconcile the result before repeating a change. A started request may lack a recorded outcome. |
| No one received an alert | Notification configuration, recent messages and delivery attempts | Test the channel and check monitoring independently of the console. |
| Service restored from backup | Restore quarantine, snapshot time and current device state | Follow the [recovery runbook](../RUNBOOK.md) before resuming work. |

Automatic retries are bounded. After a job stops for attention, resolve the cause and choose the retry action. Retry and redeploy keep the existing version. Force renewal creates a separate order.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/failed-delivery-dark.png">
  <img src="../images/failed-delivery.png" width="100%" alt="The VPN gateway accepted version 2 but the live check shows different expected and served fingerprints">
</picture>

In **Activity → Alerts**, set **Show** to **Open** to see current problems. **Hide for me** on **Overview** hides a warning there for your account. The warning returns if the alert changes or reopens. The alert stays open in **Activity → Alerts**, monitoring and notifications until its cause is gone.

## Choose a monitoring integration

Start in **Settings → Monitoring → Prometheus metrics**. The console exposes stored state at the displayed HTTPS `GET /metrics` URL. Leave certificate display names off and restrict access to the data, which can include IDs across teams. Only a live probe verifies the certificate served by a listener.

| If you need | Start here | First check |
| --- | --- | --- |
| Time series and alert rules | [Prometheus](prometheus/README.md) scrapes the console directly. | For the same instance, check that `up{job="vernimp"}` and `vernimp_build_info{job="vernimp"}` both equal 1. |
| A dashboard for an existing Prometheus job | [Grafana](grafana/README.md) queries Prometheus. It needs no console token. | Select the source and instance. Confirm **Reporting** in **Scrape status** before reading the other panels. |
| A local service on a Linux Checkmk agent | [Checkmk](checkmk/README.md) reads a raw snapshot published by a separate collector. It works without a Prometheus server. | Check the snapshot is at most 120 seconds old and discover **VERNIMP**. Treat **UNKNOWN** as a collection problem. |

Coordinate direct collectors before changing access. Each console supports one active metrics token at a time. Rotation invalidates the previous value immediately for every collector. Keep the token in protected collector files and preserve TLS verification.

Prometheus adds `up`, `job` and `instance` locally. Checkmk needs the unmodified response, including the `# TYPE` lines. If data disappears, follow [scrape recovery](../RUNBOOK.md#recover-a-missing-metrics-scrape).

To check all three examples offline, run the following from the repository root with the pinned Go toolchain and dependencies already cached.

```sh
GOPROXY=off GOTOOLCHAIN=local go test -p=1 -count=1 ./internal/metrics ./cmd/vernimp-checkmk
```

The tests feed synthetic data through the HTTP handler and Checkmk parser and compare metric names and labels with the rule and dashboard examples. They open no listener and do not evaluate PromQL or import a dashboard.

## Platform updates

With separate tenants the console shows **Settings → Agent updates**. A platform administrator [upgrades the tenant service on the server](../RUNBOOK.md#upgrade-the-installed-tenant-service).

For a single installation, [prepare for the upgrade](../installation/REFERENCE.md#upgrade) first. Fresh installations check [VERNIMP releases](https://github.com/Rismondo-NET/VERNIMP/releases) without a GitHub account or token. Upgrades keep the selected source. [Change the source or turn checks off](../RUNBOOK.md#change-the-update-source) under **Settings → Server settings → Updates**.

1. Open **Settings → Platform updates → Technical details and update policy**. Check the repository and installed version. For the public repository, **Edit update policy…** lets you remove a stored token. Older binaries and restored backups can still have the old behavior.
2. Choose **Check for updates** or, after the first check, **Check again**. On a rate limit, wait until the displayed retry time. Daily checks discover versions. An administrator starts installation.
3. Read the release notes and check backup compatibility.
4. Choose **Download & verify**. Wait for **Ready to install**.
5. Under **Technical details and update policy**, compare **Release**, **Commit** and **SHA-256** with the release you selected. Stop if any value differs.
6. Choose **Review installation**. If work is still running, [check the hold](../RUNBOOK.md#a-prepared-platform-update-is-waiting).
7. Confirm **Install** followed by the version number. The updater stops the server, backs up the database and starts the new version. Expect a brief disconnection.
8. At **Update complete**, choose **Reload console** if offered. Repeat the [installation checks](../installation/REFERENCE.md#check-the-installation). Expect the new version, unchanged instance ID and CA fingerprint, and `bootstrapRequired` set to `false`. Check scheduled backups and pending work.

If the status is uncertain, choose **Refresh status** before taking another action. After a rollback, inspect the cause. For **Recovery required**, keep the hold in place and follow [A platform update stopped](../RUNBOOK.md#a-platform-update-stopped).

### Agent update signing

The archive digest and tag commit identify the published build. Publisher authentication additionally requires independently trusted signing keys. This source snapshot ships with no production publisher pins. Do not infer a publisher signature from a matching digest or from the presence of a signature file.

For a signed deployment, configure matching publisher and recovery keys on the server and on the agents, then install a newer signed release. Reinstalling the same version does not backfill missing evidence. A pinned agent requires a valid signature over a manifest that names its exact version and platform digest before download. Review the [agent protocol](../WORKER-PROTOCOL.md) and [agent guide](../agents/README.md) before rollout. Windows Authenticode is a separate check.

## License and source

VERNIMP is under the AGPL-3.0. **License and source** at the end of the sidebar and on the sign-in page opens `/legal/`. The page names the running version, links to its source code and shows the license texts. It works without signing in and cannot be switched off, so it is not part of the setup guide.

If you run a changed version for other people, the license asks you to offer them the source of that version. This includes commits you have not published and local edits. Do one of the following before others use it:

- Set `SourceURL` in [legal.go](../../legal.go) to your repository and push the tag or commit you build from. The page links to that tag or commit.
- Publish the complete source of the build as an archive or page and build all programs with `-ldflags "-X github.com/Rismondo-NET/VERNIMP.sourceAddress=https://…"`. The page then links to exactly this address.

If the page says that the version does not name its exact source, do not offer that build to others.

If you pass an agent on, pass on its source address too. The ZIP downloads contain it in `SOURCE-AND-LICENSES.txt`. For the Windows installer it is next to the download under **Systems → Agents → Install an agent…**, and `vernimp-agent licenses` prints it.

## Prepare for recovery

[Keep an off-host backup](../installation/REFERENCE.md#back-up-the-data-and-the-key), the matching key and key version in separate custody, the original configuration, and the verified release needed to recover. Protect the backup as sensitive material. Record the last successful restore rehearsal and repeat it after a change to storage or key custody.

[Rehearse a cold restore](../RUNBOOK.md#rehearse-a-cold-restore-on-a-replacement-host) on an isolated destination. Prove that the archive opens, that the instance identity matches and that work stays quarantined. Inventory external changes since the snapshot. A database restore cannot undo certificates already issued or changes already applied to devices.
