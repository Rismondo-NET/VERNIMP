-- An administrator may delete a bulk enrollment code from the list. The row
-- stays so that hosts enrolled with it and the audit trail keep their
-- reference. A deleted code is always revoked first, so it has no digest.
ALTER TABLE worker_bulk_codes ADD COLUMN deleted_ms INTEGER
    CHECK (deleted_ms IS NULL OR revoked_ms IS NOT NULL);

CREATE INDEX worker_hosts_bulk_code ON worker_hosts(bulk_code_id)
    WHERE bulk_code_id IS NOT NULL;
