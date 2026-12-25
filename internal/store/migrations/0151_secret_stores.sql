-- An OpenBao or HashiCorp Vault server that credentials are read from.
CREATE TABLE secret_stores (
  id TEXT NOT NULL PRIMARY KEY,
  name TEXT NOT NULL UNIQUE CHECK (name <> ''),
  kind TEXT NOT NULL CHECK (kind IN ('openbao')),
  address TEXT NOT NULL,
  trusted_roots_pem TEXT NOT NULL DEFAULT '',  -- empty: the trust of the operating system
  namespace TEXT NOT NULL DEFAULT '',
  role_id TEXT NOT NULL,
  credential_secret_id TEXT NOT NULL,          -- the sealed secret ID of the AppRole
  revision INTEGER NOT NULL DEFAULT 1,
  created_ms INTEGER NOT NULL
);

-- Where a credential of a DNS provider or a connection is read from. The row in
-- secrets holds only what was typed beside it. No value from the store is here.
CREATE TABLE secret_store_credentials (
  secret_id TEXT NOT NULL PRIMARY KEY REFERENCES secrets(id) ON DELETE CASCADE,
  store_id TEXT NOT NULL REFERENCES secret_stores(id),
  mount TEXT NOT NULL,
  path TEXT NOT NULL,
  form TEXT NOT NULL CHECK (form IN ('object','text')),
  fields TEXT NOT NULL,                        -- [{"name": credential field, "from": field of the secret}]
  -- The version of the secret that was refused last. The credential is used again
  -- only when the store holds another one.
  refused_version TEXT NOT NULL DEFAULT ''
);
CREATE INDEX secret_store_credentials_store ON secret_store_credentials(store_id);
