-- A stopped delivery is history only after an explicit retirement. This
-- includes retirements recorded before this migration. A failed stage or a
-- cancelled job alone says nothing about writes to the target.
CREATE INDEX audit_delivery_retirements ON audit_log(object_id)
    WHERE object_type='deployment' AND action='deployment.retired' AND outcome='ok';

CREATE VIEW retired_deliveries AS
SELECT d.id FROM audit_log a
JOIN deployments d ON d.id=a.object_id
JOIN jobs j ON j.id=d.job_id AND j.subject_type='deployment' AND j.subject_id=d.id
WHERE a.object_type='deployment' AND a.action='deployment.retired' AND a.outcome='ok'
  AND j.kind='deploy' AND j.state='cancelled' AND d.mode='deploy'
  AND d.state='failed' AND d.stage='issued' AND d.object_name='' AND d.rollback_job_id='';

-- Only active consumers refer to a live connection. Copy the reference before
-- replacing the NOT NULL column. Existing consumers keep their exact profile.
ALTER TABLE consumers ADD COLUMN live_profile TEXT REFERENCES connection_profiles(id);
UPDATE consumers SET live_profile=connection_profile_id;
ALTER TABLE consumers DROP COLUMN connection_profile_id;
ALTER TABLE consumers RENAME COLUMN live_profile TO connection_profile_id;

-- Keep the foreign key and team scope of historical deliveries. The original
-- name moves out of the unique namespace when the consumer leaves inventory.
-- The removal audit event keeps the former connection ID.
ALTER TABLE consumers ADD COLUMN removed_name TEXT
    CHECK ((removed_name IS NULL AND connection_profile_id IS NOT NULL)
        OR (removed_name IS NOT NULL AND paused=1 AND name='removed:'||id AND connection_profile_id IS NULL));

CREATE VIEW active_consumers AS SELECT * FROM consumers WHERE removed_name IS NULL;

-- A caller that read the consumer just before removal must not be able to
-- create work against its historical identity.
CREATE TRIGGER bindings_require_active_consumer BEFORE INSERT ON bindings
WHEN EXISTS (SELECT 1 FROM consumers WHERE id=NEW.consumer_id AND removed_name IS NOT NULL)
BEGIN SELECT RAISE(ABORT, 'consumer removed'); END;

CREATE TRIGGER deployments_require_active_consumer BEFORE INSERT ON deployments
WHEN EXISTS (SELECT 1 FROM consumers WHERE id=NEW.consumer_id AND removed_name IS NOT NULL)
BEGIN SELECT RAISE(ABORT, 'consumer removed'); END;
