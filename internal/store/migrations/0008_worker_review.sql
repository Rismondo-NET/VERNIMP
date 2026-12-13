-- Suspended hosts still reserve their name/key and connection profile via
-- the existing active-row indexes. Only an explicit reinstatement clears this.
ALTER TABLE worker_hosts ADD COLUMN suspension_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE worker_hosts ADD COLUMN last_renewed_ms INTEGER NOT NULL DEFAULT 0;

-- Offline restore operates on the snapshot's original schema. Its host alert
-- carries the suspension across the first open of pre-0008 snapshots.
UPDATE worker_hosts SET suspension_reason='host_suspended_after_restore'
WHERE state='active' AND EXISTS (
  SELECT 1 FROM alerts WHERE object_type='worker_host' AND object_id=worker_hosts.id
    AND condition='host_suspended_after_restore' AND state='open'
);
