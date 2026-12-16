-- Routing metadata stays local, outside the immutable channel payload.
ALTER TABLE notification_outbox ADD COLUMN route_rule TEXT NOT NULL DEFAULT '';
ALTER TABLE notification_outbox ADD COLUMN digest_scope TEXT NOT NULL DEFAULT '';

-- One cursor per open condition and destination, even for overlapping rules.
-- Closing the alert drops the cursor, including on reopen.
CREATE TABLE notification_reminders (
  object_type TEXT NOT NULL,
  object_id TEXT NOT NULL,
  condition TEXT NOT NULL,
  channel_id TEXT NOT NULL,
  message_id TEXT NOT NULL UNIQUE REFERENCES notification_outbox(id) ON DELETE CASCADE,
  due_ms INTEGER,
  PRIMARY KEY(object_type,object_id,condition,channel_id),
  FOREIGN KEY(object_type,object_id,condition)
    REFERENCES notification_alert_state(object_type,object_id,condition) ON DELETE CASCADE
);
CREATE INDEX notification_reminders_due ON notification_reminders(due_ms) WHERE due_ms IS NOT NULL;
CREATE INDEX notification_reminders_channel ON notification_reminders(channel_id);
