-- A directory session ends after a bounded time, so that a role taken away in
-- the directory ends access within it.
ALTER TABLE sign_in_settings ADD COLUMN session_minutes INTEGER NOT NULL DEFAULT 60 CHECK (session_minutes BETWEEN 5 AND 720);

-- Changes of accounts and of the sign-in are confirmed like approvals are.
-- Flows live ten minutes, so those under way are dropped, not carried over.
DROP TABLE sign_in_flows;
CREATE TABLE sign_in_flows (
  id TEXT PRIMARY KEY,
  state_hash TEXT NOT NULL UNIQUE,
  binding_hash TEXT NOT NULL,
  purpose TEXT NOT NULL CHECK (purpose IN ('sign_in','test','approval','update_install','administration')),
  user_id TEXT NOT NULL DEFAULT '',
  session_hash TEXT NOT NULL DEFAULT '',
  request TEXT NOT NULL DEFAULT '',
  request_hash TEXT NOT NULL DEFAULT '',
  credential_id TEXT NOT NULL DEFAULT '',
  config_version INTEGER NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('pending','exchanging','confirmed','failed','used')),
  problem TEXT NOT NULL DEFAULT '',
  created_ms INTEGER NOT NULL,
  expires_ms INTEGER NOT NULL,
  auth_time_ms INTEGER
);
CREATE INDEX sign_in_flows_expiry ON sign_in_flows(expires_ms);
