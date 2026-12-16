-- Existing pairings retain their current scheduling and retry behaviour.
ALTER TABLE bindings ADD COLUMN first_delivery TEXT NOT NULL DEFAULT ''
    CHECK (first_delivery IN ('', 'hold', 'automatic'));

-- Preserve the destinations available at upgrade for resumable deliveries
-- that have no saved plan. A later admission may release a new binding
-- before an older job runs. An empty set must stay empty in that case.
UPDATE jobs AS j
SET params = json_insert(j.params, '$.delivery_targets', coalesce((
    SELECT group_concat(b.id, ',' ORDER BY b.id)
    FROM bindings b
    WHERE b.consumer_id=d.consumer_id AND b.certificate_id=d.certificate_id
), ''))
FROM deployments d
WHERE j.kind='deploy' AND j.subject_type='deployment'
  AND j.state IN ('queued','running','failed','needs_attention')
  AND d.id=j.subject_id AND d.job_id=j.id AND d.mode='deploy'
  AND NOT EXISTS (SELECT 1 FROM deployment_bindings p WHERE p.deployment_id=d.id);
