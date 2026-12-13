-- Console sign-in with Microsoft Entra ID.

-- A user is either local (password_hash set, idp_subject empty) or linked to an
-- identity of the directory by (tenant, object id), and then has no password.
-- The pair is the only identity key: names and mail addresses are not.
ALTER TABLE users ADD COLUMN idp_tenant TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN idp_subject TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN display_name TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX users_identity ON users(idp_tenant, idp_subject) WHERE idp_subject <> '';

-- The sign-in configuration of the instance: one row. The keys of the
-- certificate credential are sealed secrets; only certificates are stored here.
-- version changes with every change of the configuration, so that a flow
-- started under another one is refused.
CREATE TABLE sign_in_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  version INTEGER NOT NULL,
  tenant_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  local_sign_in TEXT NOT NULL CHECK (local_sign_in IN ('all','break_glass_only')),
  active INTEGER NOT NULL DEFAULT 0,
  secret_id TEXT NOT NULL DEFAULT '',
  certificate_pem TEXT NOT NULL DEFAULT '',
  pending_secret_id TEXT NOT NULL DEFAULT '',
  pending_certificate_pem TEXT NOT NULL DEFAULT '',
  tested_secret_id TEXT NOT NULL DEFAULT '',
  tested_ms INTEGER,
  updated_ms INTEGER NOT NULL
);

-- Sign-ins and re-authentications that are under way, and the confirmed
-- re-authentications that wait to be used once. Neither the state nor the
-- browser's binding value is stored, only their hashes; the nonce and the PKCE
-- verifier are derived from the binding value and are not stored at all. No
-- code and no token is ever written here.
CREATE TABLE sign_in_flows (
  id TEXT PRIMARY KEY,
  state_hash TEXT NOT NULL UNIQUE,
  binding_hash TEXT NOT NULL,
  purpose TEXT NOT NULL CHECK (purpose IN ('sign_in','test','approval','update_install')),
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
