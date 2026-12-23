-- SCEP enrollment. A profile binds one issuer, one authorization method and
-- one name policy to a URL. Challenges and private keys are only stored in
-- the vault (scep_credentials) or as digests (scep_challenges).
CREATE TABLE scep_profiles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  ca_id TEXT NOT NULL REFERENCES ca_profiles(id),
  environment TEXT NOT NULL CHECK(environment IN ('lab','staging','production')),
  policy TEXT NOT NULL CHECK(json_valid(policy)),
  enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
  grant_id TEXT REFERENCES approvals(id),
  created_by TEXT NOT NULL,
  created_ms INTEGER NOT NULL,
  updated_ms INTEGER NOT NULL
);

-- ra: the RSA key that decrypts requests and signs replies, with its certificate.
-- challenge: the static challenge. intune: the key of the Entra app registration.
CREATE TABLE scep_credentials (
  id TEXT PRIMARY KEY,
  profile_id TEXT NOT NULL REFERENCES scep_profiles(id),
  kind TEXT NOT NULL CHECK(kind IN ('ra','challenge','intune')),
  secret_id TEXT NOT NULL REFERENCES secrets(id),
  cert_der BLOB,
  not_after_ms INTEGER,
  created_ms INTEGER NOT NULL,
  retired_ms INTEGER,
  CHECK((kind='challenge') = (cert_der IS NULL)),
  CHECK((cert_der IS NULL) = (not_after_ms IS NULL))
);
-- One current credential of each kind. A retired RA key still decrypts until
-- its certificate expires.
CREATE UNIQUE INDEX scep_credentials_current ON scep_credentials(profile_id,kind) WHERE retired_ms IS NULL;

CREATE TABLE scep_challenges (
  id TEXT PRIMARY KEY,
  profile_id TEXT NOT NULL REFERENCES scep_profiles(id),
  digest BLOB NOT NULL UNIQUE CHECK(typeof(digest)='blob' AND length(digest)=32),
  names TEXT NOT NULL CHECK(json_valid(names)),
  created_by TEXT NOT NULL,
  created_ms INTEGER NOT NULL,
  expires_ms INTEGER NOT NULL,
  used_ms INTEGER,
  revoked_ms INTEGER
);
CREATE INDEX scep_challenges_profile ON scep_challenges(profile_id,created_ms);

-- An issued row is never deleted: it is what stops a repeated request from
-- being issued twice. replaces is the version a renewal follows, so that a
-- device may renew with an unchanged key and transaction ID. job_id is the
-- order at a public CA; the request stays in 'issuing' until that job ends.
-- version_id has no foreign key: retention deletes the record of an expired
-- version and leaves the request without its names.
CREATE TABLE scep_requests (
  id TEXT PRIMARY KEY,
  profile_id TEXT NOT NULL REFERENCES scep_profiles(id),
  transaction_id TEXT NOT NULL,
  message_type TEXT NOT NULL CHECK(message_type IN ('17','19')),
  request_hash TEXT NOT NULL,
  key_hash TEXT NOT NULL,
  replaces TEXT NOT NULL DEFAULT '',
  identity TEXT NOT NULL CHECK(json_valid(identity)),
  key_type TEXT NOT NULL,
  material BLOB,
  state TEXT NOT NULL CHECK(state IN ('pending','issuing','issued','denied','refused')),
  fail_info TEXT NOT NULL DEFAULT '',
  cause TEXT NOT NULL DEFAULT '',
  challenge_id TEXT REFERENCES scep_challenges(id),
  certificate_id TEXT REFERENCES certificates(id),
  version_id TEXT UNIQUE,
  job_id TEXT NOT NULL DEFAULT '',
  decided_by TEXT NOT NULL DEFAULT '',
  report_state TEXT NOT NULL DEFAULT '' CHECK(report_state IN ('','pending','sent','failed')),
  created_ms INTEGER NOT NULL,
  updated_ms INTEGER NOT NULL,
  CHECK((state='issued') = (version_id IS NOT NULL)),
  CHECK(version_id IS NULL OR certificate_id IS NOT NULL)
);
CREATE UNIQUE INDEX scep_requests_transaction ON scep_requests(profile_id,transaction_id,replaces,message_type) WHERE state<>'refused';
CREATE UNIQUE INDEX scep_requests_request ON scep_requests(profile_id,request_hash,replaces,message_type) WHERE state<>'refused';
CREATE INDEX scep_requests_time ON scep_requests(profile_id,created_ms);
CREATE INDEX scep_requests_certificate ON scep_requests(certificate_id);
CREATE UNIQUE INDEX scep_requests_job ON scep_requests(job_id) WHERE job_id<>'';
CREATE INDEX scep_requests_key ON scep_requests(profile_id,key_hash);

-- SQLite cannot extend a CHECK in place.
CREATE TABLE tenant_routes_next (
    kind TEXT NOT NULL CHECK (kind IN ('agent_host','enrollment_code','bulk_code',
        'enrollment_receipt','device_code','mcp_token','metrics_token','acme_profile','issuing_ca','scep_profile')),
    digest BLOB NOT NULL CHECK (typeof(digest)='blob' AND length(digest)=32),
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT
        CHECK (typeof(tenant_id)='text' AND tenant_id=trim(tenant_id) AND tenant_id<>'' AND lower(tenant_id)<>'platform'),
    created_ms INTEGER NOT NULL CHECK (typeof(created_ms)='integer'),
    PRIMARY KEY (kind,digest)
);
INSERT INTO tenant_routes_next(kind,digest,tenant_id,created_ms) SELECT kind,digest,tenant_id,created_ms FROM tenant_routes;
DROP TABLE tenant_routes;
ALTER TABLE tenant_routes_next RENAME TO tenant_routes;
CREATE INDEX tenant_routes_by_tenant ON tenant_routes(tenant_id,kind);
CREATE UNIQUE INDEX enrollment_route ON tenant_routes(digest) WHERE kind IN ('enrollment_code','bulk_code');
