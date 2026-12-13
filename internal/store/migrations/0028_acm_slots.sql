CREATE TABLE acm_slots (
  connection_id TEXT NOT NULL REFERENCES connection_profiles(id) ON DELETE CASCADE,
  slot TEXT NOT NULL,
  tag TEXT NOT NULL,
  pending_fingerprint TEXT NOT NULL DEFAULT '',
  arn TEXT UNIQUE,
  PRIMARY KEY (connection_id, slot)
);
