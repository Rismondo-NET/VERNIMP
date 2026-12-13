# Recovery runbook

[Operations](operations/README.md) · [Installation](installation/README.md) · [Host agents](agents/README.md)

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
- **Manual downgrade.** An older binary can reject a newer schema. Use the pre-upgrade backup and matching key material with the earlier release on an isolated host. Review all external changes since that snapshot.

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
