-- NULL-equivalent JSON preserves app-role sign-in for existing installations.
ALTER TABLE sign_in_settings ADD COLUMN role_sources TEXT NOT NULL DEFAULT 'null';
ALTER TABLE sign_in_flows ADD COLUMN result TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN idp_login TEXT NOT NULL DEFAULT '';

CREATE TABLE ldap_sign_in (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  version INTEGER NOT NULL,
  config TEXT NOT NULL,
  bind_secret_id TEXT NOT NULL DEFAULT '',
  active INTEGER NOT NULL DEFAULT 0 CHECK (active IN (0,1)),
  session_minutes INTEGER NOT NULL CHECK (session_minutes BETWEEN 5 AND 720),
  tested_ms INTEGER
);
