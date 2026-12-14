# Recovery runbook

[Operations](operations/README.md) · [Installation](installation/README.md) · [Host agents](agents/README.md)

## A previous destination is no longer available

When replacing a standing approval, compare the current destinations and actions. **Show previous binding IDs** lists old entries that are no longer available to select. Recreating a binding gives it a new ID even when its host and service look the same. The old permission cannot transfer to it. Select the new destination only if you intend to authorize it. If the approval allows delivery, check which systems will receive the private key.

The confirmation box lists current destinations or actions you are removing and any earlier end date. A historical ID alone needs no removal confirmation. If some destinations on a system remain unchecked, the dialog explains that automatic delivery to that system still needs approval. A standing approval cannot authorize first-time LDAPS setup or unblock a platform update.

## A prepared platform update is waiting

Open **Settings → Platform updates**. While installation is waiting, the verified download stays available. **Refresh status** checks again without requesting a restart.

- If a host is working, use **Open the blocking job** and wait for its report. If the outcome is unknown, check the operation and the actual host state before repeating any change. Never delete a journal entry to clear the hold.
- For an agent update, check **Hosts** and wait for the update to finish. For a notification in transit, wait for the send to complete.
- An invalidated read offered by a stopped delivery during planning can stay in history. If the agent never obtained it and the record proves it was only a plan read, it does not hold installation. A lease, an uncertain write or an unidentified operation still blocks it.

Servers running 0.1.26 or 0.1.27 can report all of these conditions as a leased delivery and count even an unclaimed plan read. The running server decides whether to restart. Downloading a newer archive does not change that decision. If the only blocker is a confirmed unclaimed plan read, follow the [manual upgrade procedure](installation/README.md#by-hand) for an installer-managed system. First ensure all actual work has finished, verify the release media and a current off-host backup, and confirm access to its key. A manual upgrade has no automatic rollback. Stop if an operation is unresolved or the updater is already installing or recovering.

## The host does not appear after setup

1. Open **Hosts** and look for the computer before sending a second request. If it is pending, compare its public key fingerprint with setup and review it there. Do not enroll it again.
2. If the Windows wizard reports **HTTP 403**, check the source address in **History** for the refused enrollment. Adoption refuses an address that matches more than one environment, and an address in no environment when `disable_unassigned_worker_adoption` is set. Without that setting such a request appears as **Unassigned**; a refused one may also hit the limit of 4 outstanding unassigned requests per address (HTTP 409). A source on a loopback address or in the shared address space (100.64.0.0/10) that matches no environment is refused before it is recorded, so it never appears as a waiting **Unassigned** request. Enroll such a host from an address in its environment's network list. A one-use code requires the specified address. A bulk code requires the address to belong to the code's environment. A missing address assignment prevents a pending host from appearing.
3. For an installer-managed production network, review `device_allow_cidrs` with `vernimp-installer reconfigure`. Preserve existing entries, approve only the intended addresses and plan for a service restart. Check installer status afterward. Review `lab_networks` and `staging_device_networks` separately. For **HTTP 401**, check whether adoption is enabled or the supplied code is still valid.
4. Retry after a definite refusal and successful cleanup. If the outcome is uncertain or state remains, use [agent recovery](agents/README.md) before retrying. Never paste the code into a command line or support message.

## Retire a bulk enrollment code

Under **Hosts → Bulk enrollment codes**, expand the device count to see current states and open each host. **Revoke…** blocks further use and rejects pending requests. **Delete…** does the same and moves the entry to **Deleted bulk codes**. Both preserve confirmed host identities and the audit history. Revoke a host separately if it should lose access. A deleted code cannot be reactivated. For a new rollout, create a new code and replace the protected file in your deployment tool.

Going back to an earlier release does not keep this history. An earlier server refuses to open a database that a later release has migrated, so it never shows newer records. To go back, restore the backup taken just before the update, using the release that wrote it. Follow [Restore an archive](#restore-an-archive) and the rollback limits under [A platform update stopped](#a-platform-update-stopped). The restored data knows nothing that happened after the backup: deleted codes, adoptions, device requests, renamed or removed consumers and deliveries are back in their earlier state or missing. A restore revokes every bulk code. Create fresh codes for any installations still to come, and review the hosts and requests before resuming work.

## A host needs a certificate

1. Check **Hosts** for an active enrollment and a recent poll. **Inspect host** refreshes Windows service detection. An absent service is excluded. On a domain controller, look for LDAPS. For a key and certificate without a service change, choose **Windows Certificate Store**.
2. Follow [Request a certificate from the host](agents/README.md#request-a-certificate-from-the-host). If a code fails, reopen the tray request or run `sudo vernimp-agent request` after the next poll. The console expires codes after ten minutes, on use or on restart. The time the agent shows is an estimate and can be longer. A waiting request for another destination, or a destination that is not offered, is refused without using up the code. Never ask a user to send the code to you. A host without a browser can use `sudo vernimp-agent request --submit` on Linux.
3. In **Requests**, review the computer and the intended use. Verify the requester separately. **Approve and continue** records the decision and opens setup. It issues no certificate by itself. A different pending request for the same host must be reviewed before another can be submitted. With `request_policy.disabled` set to `true`, new requests and code offers stop. Administrators can review and decline pending requests while the policy is disabled. Approval requires requests to be enabled.
4. Choose or create the certificate and pair it. Check the host and every binding on it before **Allow delivery…**: it can deliver a version that is already waiting at once. Follow production approval prompts. Confirm **Bound** for a store import or check the actual service and its live probe. Store imports keep earlier certificates and have no automatic reversal.
5. To undo an unused consumer, use **Remove consumer…**. If the page offers **Review stopped delivery**, open it and choose **Retire delivery…**. No approval or retry is needed. Choose **Review consumer** to check removal again. Attempts retired before any write remain under **Deliveries → Retired deliveries** and no longer block removal. Other deliveries still keep the consumer in inventory. Use **Pause scheduling** to stop automatic delivery. To give it a clearer name, use **Rename…**. Bindings, schedules, history and permissions stay attached. See [Rename, remove or pause a consumer](consumers/README.md#rename-remove-or-pause-a-consumer).
6. If a stopped delivery belongs to a binding you no longer want, remove the binding instead of retrying. If the binding is already gone, use **Retire delivery…**. See [When Retry is the wrong answer](consumers/README.md#when-retry-is-the-wrong-answer).

## A certificate is missing from a team binding

Check which team owns the consumer. The team binding dialog lists only certificates owned by that team. To add one, open **Certificates** and choose **New certificate** for the same team. If that action is unavailable, ask an administrator to check your team access and the certificate sources granted to the team. Then return to **Consumers** and choose **Add a binding**.

## Read current certificate is refused for a new connection

**Read current certificate** in a new connection (also inside **Add consumer → New connection**) checks the management host the way saving does, without the API token and before anything is sent to the device. A refusal shows its reason at the field to correct and the next step in **First connection**. In manual trust mode, **Check address again** repeats only the address check and keeps the pins and CA you entered. The console never shows the addresses the name resolved to or the configured networks. The audit record of the refused read holds the reason code. A refused save or environment change is recorded as a denied request, except for a name that does not resolve, which is an input error. Entering pins or a CA manually does not bypass this check: saving checks the address again.

| Reason (code) | Correct it |
| --- | --- |
| Name does not resolve (`device_name_unresolved`) | Check the spelling. The name must resolve on the VERNIMP server, not only on your computer; a multicast DNS name such as a `.local` name may not. Or enter the device's IP address. |
| No device addresses for the environment (`device_addresses_not_configured`) | The list of that environment is empty. If the device belongs there, add its network: production with `vernimp-installer reconfigure` (`device_allow_cidrs`), lab and staging in `lab_networks` and `staging_device_networks` in the server configuration, then restart. Otherwise choose the device's environment. |
| Outside the device addresses (`device_address_outside_environment`) | Choose the environment the device belongs to, or add its network to that environment's list as above. Approve only the intended network. |
| One address outside (`device_address_partly_outside`) | Every address of the name must be inside the list, IPv6 included. Remove the stray record from DNS, use a name or address with only listed addresses, or list that network too. |
| Public address in the lab (`device_address_not_private`) | Lab devices must use private addresses. Use the private address or another environment. |
| Loopback (`device_address_loopback`) | Enter the device's own address. Only a lab connection may use loopback, and it needs both: **Allow a loopback address** on the connection and the loopback network in `lab_networks`. With the box ticked but the network missing, the refusal is `device_address_outside_environment` or `device_addresses_not_configured` for the lab. |
| Never contacted (`device_address_blocked`) | Link-local, multicast, shared (100.64.0.0/10) and platform addresses cannot be allowed by any list. Use the device's routable address. |

After a change to the server configuration, read the certificate again. A changed environment, host or port discards the previous result. A save refused for one of these reasons can be sent again with the same Idempotency-Key once the cause is corrected; it is checked again, not answered from the refusal.

## An endpoint is refused for a host from an unassigned network

A host adopted from a network in no environment may use the worker channel from its one reviewed address. That does not let the server check endpoints there. Adding or changing such an endpoint is refused with `endpoint_not_allowed`, which names the address and the network setting. Nothing is written to the host.

1. Keep the binding without an endpoint where its kind allows that, for example the Windows Certificate Store. It ends at **Bound**.
2. If the endpoint must be checked live, ask the server administrator to add the address to the network list of the host's own environment (`lab_networks`, `staging_device_networks` or `device_allow_cidrs`). That needs a restart. From then on the list decides for the host as well.
3. If the address belongs in another environment's list, the host is refused from it after the change. Enroll it again for that environment.

Do not widen a list beyond the addresses you reviewed.

## An LDAPS binding names the wrong domain controller

An LDAPS binding can only name the domain controller its consumer delivers to. The certificate must contain that exact DNS name. A binding stored by an earlier release with another `dc_fqdn` is shown on the consumer with **the LDAPS binding names another domain controller**. Its deliveries park with `binding_ldaps_host_mismatch` before the import. No private key, import or selection change reaches the host. A certificate without the exact name parks with `binding_ldaps_certificate_name_missing`. A host enrolled with a short name parks with `binding_ldaps_host_name_unknown`; enroll the domain controller again with its full DNS name.

**After an update from 0.1.26.** A delivery covers every binding of one certificate on one consumer. One LDAPS binding stored with the wrong domain controller therefore stops the whole delivery, including the other places of that certificate on that consumer. A wildcard name alone does not count as the domain controller's name.

1. Open the consumer and read the binding's problem. It names the domain controller in the binding and the enrolled host.
2. Remove the binding. The host keeps what it serves.
3. Add LDAPS on the consumer of the intended domain controller. If needed, first add the exact name to the certificate.
4. Deliver through the new binding. VERNIMP never rebinds or deletes the old binding for you. Do not retry the parked delivery. Removing the binding ends it if it changed nothing. A stopped delivery whose binding is already gone can be ended with **Retire delivery…**.

An empty `NTDS\My` store on the domain controller does not prove that LDAPS is idle. Windows can serve a certificate from `LocalMachine\My`. Check what port 636 serves before you change the store, and follow [Active Directory LDAPS](agents/README.md#active-directory-ldaps) for the store conditions that stop a delivery.

## Set up LDAPS on a domain controller for the first time

VERNIMP renews LDAPS only from the one certificate selected in `NTDS\My`. When that store is empty, a delivery parks with `binding_ldaps_store_empty`. A first setup fills it once, for one binding, under its own approval. Only a global administrator can do it in the console, and only a host administrator can allow it on the domain controller. See [Active Directory LDAPS](agents/README.md#active-directory-ldaps) for the store rules.

1. **Check.** Open the consumer of the domain controller. In the LDAPS binding, under **LDAPS first setup** (shown before the first delivery and after a delivery stopped for a reason a first setup addresses), choose **Check LDAPS setup…**. The agent only reads: port 636, `NTDS\My`, the certificates in Local Computer Personal that Windows could select on its own, and whether the local consent is in place. Nothing is written.
2. **Read the result.** It names one of these outcomes:
   - **Already set up: no first setup is needed.** One certificate is selected in `NTDS\My` and port 636 serves it. Use ordinary delivery; it rotates that selection.
   - **Port 636 already serves a certificate that VERNIMP can adopt.** Choose **Review adoption…**. Adoption pins the served certificate in `NTDS\My`. Nothing is imported and no key is sent.
   - **Nothing is served or selected yet: this needs a first activation.** Choose **Review first activation…**. Only a first activation imports the version with its private key into Local Computer Personal before pinning it.
   - **A first setup is not safe here yet**, **The check could not establish enough to decide** or **An earlier first setup is unfinished on the host**: follow the next step shown. No first setup is offered.
   A check older than one hour, or one followed by a newer check, is **out of date**. Check again.
3. **Review.** The review lists everything that stands in the way, each with its action. If it names `worker_initialize_consent_required`, ask the host administrator for the local consent (step 4), then check again.
4. **Local consent on the domain controller.** The host administrator runs `VERNIMP-Setup.exe` again as an administrator. On **First LDAPS setup on this domain controller** they type `INITIALIZE` and choose **Allow for 24 hours**. Without the wizard, `Install-Worker.ps1 -AllowLdapsInitialization` asks for the same word. The consent ends after 24 hours or with the first setup that completes. **Revoke consent** (or `-RevokeLdapsInitialization`) withdraws it. Delivery to LDAPS must already be allowed on the host; it is not implied.
5. **Start.** With nothing in the way, choose **Activate version N…** or **Adopt certificate…**. Enter **Why this first setup is made** and your password, or sign in with Microsoft again. A confirmation from earlier in the session does not count. Starting creates a single-use approval for exactly this binding, version and mode, valid for 10 minutes, and spends it on the one job in the same transaction. If the start is refused, nothing was approved or queued: **Nothing was started.** Choose **Check again**. If a wrong password is refused, the message is shown at the cleared password field. Type it again; the reason stays.

   If the answer to a start was lost (the connection dropped, or the window was closed), do not start again from a new check. A second start of the same binding is refused while the first one runs: **No second setup was started.** Choose **Open job** and follow that job.
6. **Follow the job.** The steps are **Read the binding again**, **Import the version with its private key** (first activation only), **Pin the certificate in NTDS Personal** and **Check live from this server**. Only that live check marks the binding verified. When the job has finished, the window reads the binding once more and says **Verified** only if this server saw port 636 serve the version. Otherwise it says **Not verified yet** and what the binding shows. Then choose **Check live** on the binding; it only reads. After the setup is verified, the binding no longer shows **LDAPS first setup**, even from an old link.

Before any import to a domain controller, for a first activation and for every delivery that includes an LDAPS binding, the agent reads the selection again in the same step. An import is offered and leased only while that read is at most 5 minutes old and nothing was written on the host since. Without such a read nothing is offered and the step reads again. An offered import whose read is no longer current when the agent polls is withdrawn before any key is handed out, and the audit log records `worker.offer_withdrawn`.

A stopped or starting NTDS service (`binding_ldaps_dc_unavailable`) is retried a bounded number of times and then parks with that cause. An empty store, more than one entry, a store that disagrees with port 636, or an unfinished first setup park at once: retrying does not change them.

### When a first setup stops

- **Retry.** A first-setup job is resumed only with **Retry** on its job, by a global administrator in the console, within 24 hours after its approval was spent and under that same approval. No retry approval, standing approval or MCP token can resume it. After 24 hours the job cannot be resumed; check the LDAPS setup again to see what is in place.
- **No rollback.** A first setup cannot be rolled back (`binding_initialize_no_rollback`). If the job cannot confirm its result, the agent removes its own entry from `NTDS\My` again. Once a first setup has succeeded, VERNIMP does not undo it; removing the entry is done on the host.
- **Return not shown** (`binding_ldaps_initialize_return_unproven`). The agent removed its own entry, but port 636 or `NTDS\My` does not show the state from before the setup. The job parks and is not sent again. Check what port 636 serves and what Local Computer Personal holds, then check the LDAPS setup again.
- **Unfinished on the host** (`binding_ldaps_initialize_pending`). Nothing else is written to LDAPS until the same job is retried. If that job has ended and `NTDS\My` holds no entry of the agent, the host administrator runs `Clear-WorkerHold.ps1 -LdapsSetup` in an elevated console and types `CLEAR`. It checks the store and port 636 again, changes only the agent's journal and withdraws the local consent. It refuses while the agent's entry is in the store, while port 636 does not show the state from before, and while the store cannot be read. Then start again from **Check LDAPS setup…**; a new approval and a new local consent are needed.
- While a first setup may be open on a host, a queued agent update for it waits, and the Windows installer refuses an older release (`worker_ldaps_initialize_open`).

## A platform update stopped

Check the installed version, service state and updater journal from a trusted root terminal on the server.

```sh
/opt/vernimp/current/vernimp-installer status
/opt/vernimp/vernimp-updater recover status
systemctl status vernimpd.service vernimp-updater.path vernimp-updater.service
journalctl -u vernimp-updater.service -u vernimpd.service -n 100 --no-pager
```

A managed update holds new work, drains active operations, stops the server, takes a backup, switches the release and tests readiness before committing. A slow backup or cold start can extend the outage. Preserve the journal and backup while the updater is working.

- **Rolled back.** Confirm the previous version is ready and inspect the failed phase before retrying.
- **Recovery required.** Leave the hold and boot protection intact. Confirm which release and data snapshot belong together. Read the recovery options from the matching updater. Preserve both releases and the backup until recovery is complete.
- **Manual downgrade.** An earlier release refuses a database that a later release has migrated, and the installer refuses to install an older version over newer data. Never try to run the earlier server on the migrated data. Use the backup taken just before the update, its matching key material and the earlier release, and follow [Restore an archive](#restore-an-archive) on an isolated host. Without that backup there is no way back. Everything after the backup is lost, including certificates already ordered and changes already written to targets. Review all external changes since that snapshot.

## Restore an archive

1. Retire the original instance or isolate the rehearsal network. Prevent two schedulers from acting on the same inventory.
2. Collect the verified release, original configuration, encrypted backup, original key-encryption key and its version. Keep keys out of logs, tickets and shell arguments.
3. On a replacement host, provision compatible binaries, the matching service account and systemd units from verified media or your host backup. Stop the service, backup timer and all other writers. Check that the selected installation has no pending update. Do not copy transaction markers from a failed host.
4. Restore the configuration, key version, console TLS files and original key to their configured paths with the original permissions. Keep the managed key source root-owned with mode `0600`. A root restore requires `service_user` to name an existing service account. Use a fresh destination with no database, SQLite sidecars or audit anchor. Preserve the original data separately. Never run `init` on this destination.
5. From a trusted root terminal, replace the example archive path and run the matching server binary.

   ```sh
   /opt/vernimp/current/vernimpd restore -config /etc/vernimp/vernimpd.json -from /root/recovery/ARCHIVE.vbackup
   ```

   Stop on an authentication or key failure. Preserve the original archive. If the installer can no longer identify the recovered directory, follow [the storage procedure](#after-a-restore-or-storage-move) before starting the units.
6. Start the server in isolation. Check the instance identity, audit history, latest certificate versions and quarantine. Compare external orders, revocations and deployed fingerprints with the snapshot before acknowledging the restore.
7. Recreate required approvals and bulk codes. Pending receipts from the snapshot cannot complete enrollment. Review agents in inspection mode and enable delivery deliberately. Resume consumers one at a time and verify each live endpoint. Generate a new metrics token and re-enable the external heartbeat if used. Verify the backup timer and off-host copies.

## After a restore or storage move

Use this procedure only when the managed installer reports that it cannot identify the data directory. A copied directory can have a new filesystem identity. First prove that the configured path, storage, owner and instance ID are the ones you intended. Stop if the directory contents or identity are uncertain.

1. Complete or recover any interrupted update. Use the verified installer for this release. Make a separate backup before repairing the installation.
2. Stop all managed writers as root.

   ```sh
   systemctl stop vernimpd.service vernimpd-backup.timer vernimpd-backup.service vernimp-updater.path vernimp-updater.service vernimp-update-backup.service vernimp-update-restore.service
   ```

3. Run `/opt/vernimp/current/vernimp-installer repair --rebind-data` on a terminal. Compare the database identity with your independent record before typing it. The installer checks the directory and records its new identity. Keep space beside the directory for a temporary database copy.
4. Run `/opt/vernimp/current/vernimp-installer repair` and check `status` again. Once the installation is consistent, start the managed units.

   ```sh
   systemctl start vernimpd.service vernimpd-backup.timer vernimp-updater.path
   ```

5. Check health, backup scheduling and quarantine. Repairing the directory identity does not reconcile changes made outside VERNIMP.
