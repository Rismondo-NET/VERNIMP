-- Existing CA profiles keep their ACME source.
ALTER TABLE ca_profiles ADD COLUMN source TEXT NOT NULL DEFAULT 'acme' CHECK (source IN ('acme','vernimp'));

CREATE TABLE issuing_ca_profiles (
  ca_profile_id TEXT PRIMARY KEY REFERENCES ca_profiles(id),
  kind TEXT NOT NULL DEFAULT 'root' CHECK (kind IN ('root','subordinate')),
  policy TEXT NOT NULL
);

-- A subordinate's CSR and key are committed before it can be downloaded.
CREATE TABLE issuing_ca_requests (
  ca_profile_id TEXT PRIMARY KEY REFERENCES issuing_ca_profiles(ca_profile_id),
  generation INTEGER NOT NULL CHECK (generation > 0),
  csr_der BLOB NOT NULL,
  key_secret_id TEXT NOT NULL REFERENCES secrets(id),
  issuer_url TEXT NOT NULL,
  crl_url TEXT NOT NULL
);

-- A production root's certificate is prepared before approval. Its public
-- fingerprint and publication settings are the scope of the activation.
CREATE TABLE issuing_ca_root_drafts (
  ca_profile_id TEXT PRIMARY KEY REFERENCES issuing_ca_profiles(ca_profile_id),
  generation INTEGER NOT NULL CHECK (generation > 0),
  key_secret_id TEXT NOT NULL REFERENCES secrets(id),
  cert_der BLOB NOT NULL,
  reuse_key INTEGER NOT NULL CHECK (reuse_key IN (0,1)),
  issuer_url TEXT NOT NULL,
  crl_url TEXT NOT NULL
);

-- A generation keeps its own publication identity. A later CA certificate may
-- use another key, so older leaves must keep reaching the original CA and CRL.
CREATE TABLE issuing_ca_generations (
  id TEXT PRIMARY KEY,
  ca_profile_id TEXT NOT NULL REFERENCES issuing_ca_profiles(ca_profile_id),
  generation INTEGER NOT NULL CHECK (generation > 0),
  active INTEGER NOT NULL CHECK (active IN (0,1)),
  key_secret_id TEXT NOT NULL REFERENCES secrets(id),
  cert_der BLOB NOT NULL,
  chain_pem TEXT NOT NULL,
  issuer_url TEXT NOT NULL,
  crl_url TEXT NOT NULL,
  not_after_ms INTEGER NOT NULL,
  crl_der BLOB NOT NULL,
  crl_number INTEGER NOT NULL CHECK (crl_number > 0),
  crl_this_update_ms INTEGER NOT NULL,
  crl_next_update_ms INTEGER NOT NULL,
  crl_refresh_ms INTEGER NOT NULL,
  last_leaf_expiry_ms INTEGER,
  serve_until_ms INTEGER,
  UNIQUE (ca_profile_id, generation)
);
CREATE UNIQUE INDEX issuing_ca_active ON issuing_ca_generations(ca_profile_id) WHERE active=1;
CREATE INDEX issuing_ca_crl_due ON issuing_ca_generations(crl_refresh_ms);
CREATE INDEX issuing_ca_key_generations ON issuing_ca_generations(key_secret_id);

-- Restore marks each existing signing key for a one-time CRL number margin.
CREATE TABLE issuing_ca_crl_restore_margin (
  key_secret_id TEXT PRIMARY KEY REFERENCES secrets(id)
);

-- A signing key shares a publication retry schedule across its generations.
-- A null retry time means the work is parked for an operator.
CREATE TABLE issuing_ca_crl_failures (
  key_secret_id TEXT PRIMARY KEY REFERENCES secrets(id),
  ca_profile_id TEXT NOT NULL REFERENCES issuing_ca_profiles(ca_profile_id),
  attempts INTEGER NOT NULL CHECK (attempts > 0),
  next_retry_ms INTEGER,
  last_error TEXT NOT NULL
);

CREATE TABLE issuing_ca_versions (
  version_id TEXT PRIMARY KEY REFERENCES versions(id),
  generation_id TEXT NOT NULL REFERENCES issuing_ca_generations(id),
  key_secret_id TEXT NOT NULL REFERENCES secrets(id),
  serial TEXT NOT NULL,
  UNIQUE (key_secret_id, serial)
);
CREATE INDEX issuing_ca_versions_generation ON issuing_ca_versions(generation_id);

-- A revocation commits before any CRL is signed. Publication fills in both
-- nullable fields in the same transaction that installs the signed list.
CREATE TABLE issuing_ca_revocations (
  version_id TEXT PRIMARY KEY REFERENCES issuing_ca_versions(version_id),
  reason_code INTEGER NOT NULL CHECK (reason_code IN (0,1,2,3,4,5,9,10)),
  revoked_ms INTEGER NOT NULL,
  published_ms INTEGER,
  crl_number INTEGER,
  CHECK ((published_ms IS NULL) = (crl_number IS NULL))
);
