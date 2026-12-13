CREATE TABLE heartbeat_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0,1)),
  url_secret_id TEXT REFERENCES secrets(id),
  interval_minutes INTEGER NOT NULL DEFAULT 5 CHECK (interval_minutes BETWEEN 1 AND 1440),
  failure_suffix TEXT NOT NULL DEFAULT '/fail',
  generation INTEGER NOT NULL DEFAULT 0,
  next_attempt_ms INTEGER NOT NULL DEFAULT 0,
  last_attempt_ms INTEGER,
  last_success_ms INTEGER,
  result TEXT NOT NULL DEFAULT '',
  cause TEXT NOT NULL DEFAULT '',
  http_status INTEGER NOT NULL DEFAULT 0,
  CHECK (enabled = 0 OR url_secret_id IS NOT NULL)
);
INSERT INTO heartbeat_settings (id) VALUES (1);

CREATE TABLE metrics_access (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  token_hash BLOB CHECK (token_hash IS NULL OR length(token_hash) = 32),
  include_certificate_names INTEGER NOT NULL DEFAULT 0 CHECK (include_certificate_names IN (0,1)),
  changed_ms INTEGER
);
INSERT INTO metrics_access (id) VALUES (1);
