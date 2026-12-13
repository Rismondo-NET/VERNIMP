CREATE TABLE acmes_profiles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  ca_id TEXT NOT NULL REFERENCES issuing_ca_profiles(ca_profile_id),
  environment TEXT NOT NULL CHECK(environment IN ('lab','staging','production')),
  policy TEXT NOT NULL,
  created_by TEXT NOT NULL,
  activation_approval_id TEXT REFERENCES approvals(id)
);

CREATE TABLE acmes_eab (
  id TEXT PRIMARY KEY,
  profile_id TEXT NOT NULL REFERENCES acmes_profiles(id),
  secret_id TEXT NOT NULL REFERENCES secrets(id),
  label TEXT NOT NULL,
  revoked_ms INTEGER,
  created_ms INTEGER NOT NULL,
  enrollment_approval_id TEXT REFERENCES approvals(id)
);
CREATE INDEX acmes_eab_profile ON acmes_eab(profile_id);

CREATE TABLE acmes_enrollment_grants (
  approval_id TEXT PRIMARY KEY REFERENCES approvals(id),
  eab_id TEXT NOT NULL REFERENCES acmes_eab(id)
);
CREATE INDEX acmes_enrollment_grants_eab ON acmes_enrollment_grants(eab_id);

CREATE TABLE acmes_accounts (
  id TEXT PRIMARY KEY,
  profile_id TEXT NOT NULL REFERENCES acmes_profiles(id),
  eab_id TEXT NOT NULL UNIQUE REFERENCES acmes_eab(id),
  jwk BLOB NOT NULL,
  thumbprint TEXT NOT NULL,
  contacts TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('valid','deactivated')),
  created_ms INTEGER NOT NULL,
  UNIQUE(profile_id, thumbprint)
);

CREATE TABLE acmes_orders (
  id TEXT PRIMARY KEY,
  profile_id TEXT NOT NULL REFERENCES acmes_profiles(id),
  account_id TEXT NOT NULL REFERENCES acmes_accounts(id),
  identifiers TEXT NOT NULL,
  not_before_ms INTEGER,
  not_after_ms INTEGER,
  created_ms INTEGER NOT NULL,
  expires_ms INTEGER NOT NULL,
  version_id TEXT UNIQUE REFERENCES versions(id),
  csr_hash TEXT
);
CREATE INDEX acmes_orders_profile_time ON acmes_orders(profile_id, created_ms);
CREATE INDEX acmes_orders_account_time ON acmes_orders(account_id, created_ms);

CREATE TABLE acmes_authorizations (
  id TEXT PRIMARY KEY,
  order_id TEXT NOT NULL REFERENCES acmes_orders(id),
  identifier_type TEXT NOT NULL,
  identifier_value TEXT NOT NULL,
  deactivated INTEGER NOT NULL DEFAULT 0 CHECK(deactivated IN (0,1))
);
CREATE INDEX acmes_authz_order ON acmes_authorizations(order_id);

CREATE TABLE acmes_challenges (
  id TEXT PRIMARY KEY,
  authorization_id TEXT NOT NULL REFERENCES acmes_authorizations(id),
  type TEXT NOT NULL CHECK(type IN ('http-01','dns-01','tls-alpn-01')),
  token TEXT NOT NULL UNIQUE,
  job_id TEXT UNIQUE REFERENCES jobs(id),
  key_authorization TEXT,
  validated_ms INTEGER,
  UNIQUE(authorization_id, type)
);

CREATE TABLE acmes_validation_failures (
  job_id TEXT NOT NULL REFERENCES jobs(id),
  attempt INTEGER NOT NULL,
  profile_id TEXT NOT NULL REFERENCES acmes_profiles(id),
  account_id TEXT NOT NULL REFERENCES acmes_accounts(id),
  failed_ms INTEGER NOT NULL,
  PRIMARY KEY(job_id, attempt)
);
CREATE INDEX acmes_validation_profile_time ON acmes_validation_failures(profile_id, failed_ms);
CREATE INDEX acmes_validation_account_time ON acmes_validation_failures(account_id, failed_ms);

CREATE TABLE csr_enrollments (
  certificate_id TEXT PRIMARY KEY REFERENCES certificates(id),
  source TEXT NOT NULL CHECK(source IN ('acme_server','csr')),
  profile_id TEXT REFERENCES acmes_profiles(id),
  account_id TEXT REFERENCES acmes_accounts(id),
  csr_der BLOB,
  validity_days INTEGER,
  requested_by TEXT,
  version_id TEXT UNIQUE REFERENCES versions(id),
  CHECK((source = 'acme_server' AND profile_id IS NOT NULL AND account_id IS NOT NULL AND csr_der IS NULL)
     OR (source = 'csr' AND profile_id IS NULL AND account_id IS NULL AND csr_der IS NOT NULL))
);

CREATE TABLE csr_request_results (
  request_id TEXT PRIMARY KEY,
  version_id TEXT NOT NULL UNIQUE REFERENCES versions(id),
  key_type TEXT NOT NULL,
  validity_days INTEGER NOT NULL
);
