ALTER TABLE worker_agent_update_policy ADD COLUMN production_default TEXT NOT NULL DEFAULT 'automatic'
    CHECK (production_default IN ('automatic','manual','off'));
ALTER TABLE worker_agent_update_policy ADD COLUMN production_parallel_limit INTEGER NOT NULL DEFAULT 1
    CHECK (production_parallel_limit >= 1);
ALTER TABLE worker_agent_update_policy ADD COLUMN migration_restore_seq INTEGER NOT NULL DEFAULT 0;
ALTER TABLE worker_hosts ADD COLUMN production_agent_update_override TEXT NOT NULL DEFAULT ''
    CHECK (production_agent_update_override IN ('','automatic','manual','off'));

-- Preserve explicit console choices. The old schema also gave every host an
-- implicit manual policy, so only a recorded choice or an off setting opts out.
UPDATE worker_hosts SET production_agent_update_override = CASE agent_update_policy
    WHEN 'automatic' THEN 'automatic' WHEN 'off' THEN 'off' ELSE 'manual' END
WHERE environment='production' AND (agent_update_policy='off' OR id IN (
    SELECT object_id FROM audit_log WHERE action='worker.agent_update_policy_set' AND object_type='worker_host'
));

-- A restore pauses rollout only if this audit chain already had agent updates.
WITH rollout_restore AS (
    SELECT MAX(restored.seq) AS seq FROM audit_log restored
    WHERE restored.actor='system:restore' AND restored.action='backup.restored'
        AND EXISTS(SELECT 1 FROM audit_log earlier
            WHERE earlier.seq<restored.seq AND earlier.action GLOB 'worker.agent_update_*')
)
UPDATE worker_agent_update_policy
SET production_default='manual', migration_restore_seq=(SELECT seq FROM rollout_restore)
WHERE (SELECT seq FROM rollout_restore) IS NOT NULL;

ALTER TABLE worker_agent_updates ADD COLUMN download_requested INTEGER NOT NULL DEFAULT 0 CHECK (download_requested IN (0,1));
ALTER TABLE worker_agent_updates ADD COLUMN slot_acquired_ms INTEGER NOT NULL DEFAULT 0;
ALTER TABLE worker_agent_updates ADD COLUMN slot_released INTEGER NOT NULL DEFAULT 0 CHECK (slot_released IN (0,1));
ALTER TABLE worker_agent_updates ADD COLUMN slot_stall_on_upgrade INTEGER NOT NULL DEFAULT 0 CHECK (slot_stall_on_upgrade IN (0,1));

UPDATE worker_agent_updates SET slot_acquired_ms=updated_ms, slot_stall_on_upgrade=(state='unknown')
WHERE state IN ('leased','downloaded','unknown');

CREATE TABLE production_agent_release_halts (
    version TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    host_id TEXT NOT NULL,
    update_id TEXT NOT NULL,
    halted_ms INTEGER NOT NULL,
    backfilled INTEGER NOT NULL DEFAULT 0 CHECK (backfilled IN (0,1)),
    PRIMARY KEY (version,sha256)
);

-- Earlier production rollbacks also stop further offers of these exact bytes.
INSERT INTO production_agent_release_halts(version,sha256,host_id,update_id,halted_ms,backfilled)
SELECT version,sha256,host_id,id,updated_ms,1
FROM (
    SELECT u.*, ROW_NUMBER() OVER (PARTITION BY u.version,u.sha256 ORDER BY u.updated_ms,u.id) AS first_rollback
    FROM worker_agent_updates u JOIN worker_hosts h ON h.id=u.host_id
    WHERE u.state='rolled_back' AND h.environment='production'
)
WHERE first_rollback=1;
