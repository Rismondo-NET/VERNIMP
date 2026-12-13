ALTER TABLE versions ADD COLUMN early_replacement INTEGER NOT NULL DEFAULT 0 CHECK (early_replacement IN (0,1));

-- Use the deployment's own connection when it is known. For older rows
-- without a deployment subject, only infer the connection from a unique identity.
WITH old_locks AS MATERIALIZED (
  SELECT j.id, COALESCE(
    (SELECT c.connection_profile_id FROM deployments d JOIN consumers c ON c.id=d.consumer_id
      WHERE j.subject_type='deployment' AND d.id=j.subject_id),
    (SELECT CASE WHEN COUNT(*)=1 THEN MIN(p.id) END FROM connection_profiles p
      WHERE 'device:'||p.device_identity=j.lock_key)
  ) AS profile FROM jobs j
  WHERE j.lock_key LIKE 'device:%' AND j.state NOT IN ('succeeded','cancelled')
)
UPDATE jobs SET lock_key='connection:'||(SELECT profile FROM old_locks WHERE old_locks.id=jobs.id)
WHERE id IN (SELECT id FROM old_locks WHERE profile IS NOT NULL AND profile<>'');

CREATE TABLE notification_deferred_alerts (
  object_type TEXT NOT NULL,
  object_id TEXT NOT NULL,
  condition TEXT NOT NULL,
  due_ms INTEGER NOT NULL,
  PRIMARY KEY(object_type,object_id,condition),
  FOREIGN KEY(object_type,object_id,condition)
    REFERENCES notification_alert_state(object_type,object_id,condition) ON DELETE CASCADE
);
CREATE INDEX notification_deferred_due ON notification_deferred_alerts(due_ms);
CREATE INDEX notification_outbox_retention ON notification_outbox(updated_ms) WHERE state IN ('sent','cancelled');
CREATE INDEX notification_throttle_retention ON notification_alert_throttle(last_ms);

-- Advance each digest's starting point only when its channel accepts it.
ALTER TABLE notification_rule_channels ADD COLUMN summary_through_ms INTEGER;
UPDATE notification_rule_channels AS rc SET summary_through_ms=(
  SELECT MAX(CAST(substr(o.event_id,length(rc.rule_id)+10) AS INTEGER))
  FROM notification_outbox o
  WHERE o.channel_id=rc.channel_id AND o.event='summary' AND o.state='sent'
    AND instr(o.event_id,'summary:'||rc.rule_id||':')=1
);
