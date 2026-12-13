CREATE TABLE notification_channels (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  settings TEXT NOT NULL,
  deleted INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX notification_channel_names ON notification_channels(name) WHERE deleted=0;
CREATE TABLE notification_secrets (
  channel_id TEXT NOT NULL REFERENCES notification_channels(id),
  field TEXT NOT NULL,
  secret_id TEXT NOT NULL REFERENCES secrets(id),
  PRIMARY KEY(channel_id,field)
);
CREATE TABLE notification_rules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  spec TEXT NOT NULL,
  next_ms INTEGER,
  since_ms INTEGER NOT NULL
);
CREATE TABLE notification_rule_channels (
  rule_id TEXT NOT NULL REFERENCES notification_rules(id) ON DELETE CASCADE,
  channel_id TEXT NOT NULL REFERENCES notification_channels(id),
  PRIMARY KEY(rule_id,channel_id)
);
CREATE TABLE notification_outbox (
  id TEXT PRIMARY KEY,
  channel_id TEXT NOT NULL REFERENCES notification_channels(id),
  channel_name TEXT NOT NULL,
  event TEXT NOT NULL,
  event_id TEXT NOT NULL,
  payload TEXT NOT NULL,
  actor TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('pending','sending','retrying','unknown','sent','parked','cancelled')),
  attempts INTEGER NOT NULL DEFAULT 0,
  unknown_repeats INTEGER NOT NULL DEFAULT 0,
  created_ms INTEGER NOT NULL,
  next_ms INTEGER,
  updated_ms INTEGER NOT NULL,
  result TEXT NOT NULL DEFAULT '{}',
  UNIQUE(channel_id,event_id)
);
CREATE INDEX notification_due ON notification_outbox(next_ms) WHERE next_ms IS NOT NULL;
CREATE INDEX notification_recent ON notification_outbox(created_ms DESC,id DESC);
CREATE TABLE notification_alert_state (
  object_type TEXT NOT NULL,
  object_id TEXT NOT NULL,
  condition TEXT NOT NULL,
  code TEXT NOT NULL,
  severity TEXT NOT NULL,
  payload TEXT NOT NULL,
  PRIMARY KEY(object_type,object_id,condition)
);
CREATE TABLE notification_alert_throttle (
  object_type TEXT NOT NULL,
  object_id TEXT NOT NULL,
  condition TEXT NOT NULL,
  last_ms INTEGER NOT NULL,
  PRIMARY KEY(object_type,object_id,condition)
);
CREATE TABLE notification_collected (
  rule_id TEXT NOT NULL REFERENCES notification_rules(id) ON DELETE CASCADE,
  event_id TEXT NOT NULL,
  occurred_ms INTEGER NOT NULL,
  payload TEXT NOT NULL,
  PRIMARY KEY(rule_id,event_id)
);
CREATE TABLE notification_renewals (
  version_id TEXT PRIMARY KEY REFERENCES versions(id),
  certificate_id TEXT NOT NULL REFERENCES certificates(id),
  completed_ms INTEGER
);
CREATE TABLE notification_renewal_bindings (
  version_id TEXT NOT NULL REFERENCES notification_renewals(version_id) ON DELETE CASCADE,
  binding_id TEXT NOT NULL,
  PRIMARY KEY(version_id,binding_id)
);
