-- A deleted bulk enrollment code stays only while a host names it as the way it
-- enrolled. Codes that no host used were kept by earlier versions as well.
DELETE FROM worker_bulk_codes WHERE deleted_ms IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM worker_hosts WHERE worker_hosts.bulk_code_id=worker_bulk_codes.id);

-- How many days after expiry a private key is erased and the record of the
-- version is deleted, per environment. NULL keeps them without limit. A record
-- never goes before its key. An upgrade deletes nothing in production and no
-- record: both start without limit. The daily pass sets its first time itself,
-- two weeks after it first sees this schema.
ALTER TABLE policy ADD COLUMN retention_lab_key_days INTEGER DEFAULT 90 CHECK (retention_lab_key_days BETWEEN 1 AND 36500);
ALTER TABLE policy ADD COLUMN retention_lab_record_days INTEGER CHECK (retention_lab_record_days IS NULL
    OR (retention_lab_key_days IS NOT NULL AND retention_lab_record_days BETWEEN retention_lab_key_days AND 36500));
ALTER TABLE policy ADD COLUMN retention_staging_key_days INTEGER DEFAULT 90 CHECK (retention_staging_key_days BETWEEN 1 AND 36500);
ALTER TABLE policy ADD COLUMN retention_staging_record_days INTEGER CHECK (retention_staging_record_days IS NULL
    OR (retention_staging_key_days IS NOT NULL AND retention_staging_record_days BETWEEN retention_staging_key_days AND 36500));
ALTER TABLE policy ADD COLUMN retention_production_key_days INTEGER CHECK (retention_production_key_days BETWEEN 1 AND 36500);
ALTER TABLE policy ADD COLUMN retention_production_record_days INTEGER CHECK (retention_production_record_days IS NULL
    OR (retention_production_key_days IS NOT NULL AND retention_production_record_days BETWEEN retention_production_key_days AND 36500));
ALTER TABLE policy ADD COLUMN retention_next_ms INTEGER;
ALTER TABLE policy ADD COLUMN retention_last TEXT NOT NULL DEFAULT '{}';

-- A version number is the position within its certificate. This is how many
-- older ones were deleted, so that the numbers of the others stay.
ALTER TABLE versions ADD COLUMN deleted_before INTEGER NOT NULL DEFAULT 0 CHECK (deleted_before>=0);

-- Finished background checks and replaced endpoint results. NULL keeps them.
ALTER TABLE policy ADD COLUMN history_days INTEGER DEFAULT 90 CHECK (history_days BETWEEN 7 AND 36500);
ALTER TABLE policy ADD COLUMN history_next_ms INTEGER;
ALTER TABLE policy ADD COLUMN history_last TEXT NOT NULL DEFAULT '{}';

-- A deleted host leaves the inventory. Its row stays only while the history of
-- a delivery, an update or a request names it.
ALTER TABLE worker_hosts ADD COLUMN deleted_ms INTEGER
    CHECK (deleted_ms IS NULL OR (state='revoked' AND connection_id IS NULL));

-- Deleting an old job looks for agent operations that name it.
CREATE INDEX worker_operations_by_job ON worker_operations(job_id);
CREATE INDEX worker_observations_by_job ON worker_observations(job_id);
