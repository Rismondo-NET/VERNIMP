-- The certificates the console itself serves, chosen by the delivery of a
-- certificate to a consumer of type vernimp_console. One row per host name of
-- allowed_hosts; a name without a row is served by the internal CA. The row
-- names the version by its leaf fingerprint and id; the key stays in the vault.
CREATE TABLE console_selections (
  name TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL,
  version_id TEXT NOT NULL,
  selected_ms INTEGER NOT NULL
);
