ALTER TABLE worker_agent_updates ADD COLUMN cause_code TEXT NOT NULL DEFAULT '';
-- A schema-0021 restore records the cause in the audit before this column exists.
UPDATE worker_agent_updates SET cause_code=CASE WHEN id IN (
    SELECT json_extract(detail,'$.update') FROM audit_log
    WHERE actor='system:restore' AND action='worker.agent_update_cancelled'
      AND json_extract(detail,'$.cause_code')='agent_update_cancelled_restore'
) THEN 'agent_update_cancelled_restore' ELSE 'agent_update_cancelled_legacy' END
WHERE state='cancelled';
