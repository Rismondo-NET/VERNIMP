-- The installation owns the default list. An explicit empty override must
-- survive a restart and must never be confused with using that default.
CREATE TABLE discovery_network_policy (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  version INTEGER NOT NULL DEFAULT 0 CHECK (version >= 0),
  defaults_hash TEXT NOT NULL DEFAULT '',
  allowlist TEXT NOT NULL DEFAULT '',
  CHECK ((defaults_hash = '' AND allowlist = '') OR
         (length(defaults_hash) = 64 AND json_type(allowlist) = 'array' AND json_array_length(allowlist) <= 128))
);
INSERT INTO discovery_network_policy(singleton) VALUES (1);
