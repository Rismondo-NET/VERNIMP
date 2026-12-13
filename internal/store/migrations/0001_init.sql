-- VERNIMP schema, migration 1. Shipped migrations are append-only.

CREATE TABLE users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('viewer','operator','admin')),
  disabled INTEGER NOT NULL DEFAULT 0,
  created_ms INTEGER NOT NULL
);

CREATE TABLE sessions (
  id_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  csrf_hash TEXT NOT NULL,
  created_ms INTEGER NOT NULL,
  expires_ms INTEGER NOT NULL,
  last_seen_ms INTEGER NOT NULL
);

CREATE TABLE bootstrap (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  token_hash TEXT NOT NULL,
  expires_ms INTEGER NOT NULL,
  used_ms INTEGER
);

CREATE TABLE secrets (
  id TEXT PRIMARY KEY,
  object_id TEXT NOT NULL,
  purpose TEXT NOT NULL,
  key_version INTEGER NOT NULL,
  wrapped_dek BLOB NOT NULL,
  ciphertext BLOB NOT NULL,
  created_ms INTEGER NOT NULL
);

-- The identity of this installation: one row, made by `vernimpd init`.
CREATE TABLE instance (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  instance_id TEXT NOT NULL,
  created_ms INTEGER NOT NULL
);

-- The installation's own certificate authority: one row. The key is a sealed
-- secret (purpose 'internal-ca-key'); only the certificate is stored here.
CREATE TABLE internal_ca (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  cert_pem TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  key_secret_id TEXT NOT NULL,
  not_before_ms INTEGER NOT NULL,
  not_after_ms INTEGER NOT NULL,
  created_ms INTEGER NOT NULL
);

-- The certificate the console serves when tls_cert is not configured: one row.
CREATE TABLE console_certificate (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  hosts TEXT NOT NULL,
  cert_pem TEXT NOT NULL,
  key_secret_id TEXT NOT NULL,
  serial TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  not_before_ms INTEGER NOT NULL,
  not_after_ms INTEGER NOT NULL,
  issued_ms INTEGER NOT NULL
);

CREATE TABLE ca_profiles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  directory_url TEXT NOT NULL,
  environment TEXT NOT NULL CHECK (environment IN ('lab','staging','production')),
  tls_roots_pem TEXT NOT NULL DEFAULT '',
  issuer_roots_pem TEXT NOT NULL DEFAULT '',
  contact_email TEXT NOT NULL DEFAULT '',
  account_url TEXT NOT NULL DEFAULT '',
  account_key_secret_id TEXT NOT NULL DEFAULT '',
  allow_loopback INTEGER NOT NULL DEFAULT 0,
  abandoned_orders INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'ok' CHECK (status IN ('ok','credential_rejected')),
  status_detail TEXT NOT NULL DEFAULT '',
  created_ms INTEGER NOT NULL
);

CREATE TABLE dns_profiles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  provider TEXT NOT NULL,
  credential_secret_id TEXT NOT NULL,
  zones TEXT NOT NULL DEFAULT '[]',
  environment TEXT NOT NULL CHECK (environment IN ('lab','staging','production')),
  allow_loopback INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'ok' CHECK (status IN ('ok','credential_rejected')),
  status_detail TEXT NOT NULL DEFAULT '',
  created_ms INTEGER NOT NULL
);

-- What a create answered, kept for 24 hours so that a repeat after a lost answer
-- gets the same answer instead of a name conflict. Keyed by who asked, which
-- request it was and the key the caller chose.
CREATE TABLE idempotent_answers (
  actor TEXT NOT NULL,
  route TEXT NOT NULL,
  key TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  status INTEGER NOT NULL,
  response TEXT NOT NULL,
  created_ms INTEGER NOT NULL,
  PRIMARY KEY (actor, route, key)
);

CREATE TABLE connection_profiles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  adapter TEXT NOT NULL,
  host TEXT NOT NULL,
  port INTEGER NOT NULL,
  auth_secret_id TEXT NOT NULL DEFAULT '',
  pins TEXT NOT NULL DEFAULT '[]',
  trusted_roots_pem TEXT NOT NULL DEFAULT '',
  environment TEXT NOT NULL CHECK (environment IN ('lab','staging','production')),
  allow_loopback INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'ok' CHECK (status IN ('ok','credential_rejected')),
  status_detail TEXT NOT NULL DEFAULT '',
  created_ms INTEGER NOT NULL,
  -- What the device said it is (adapter type and the adapter's own identity, a
  -- serial number for FortiOS), recorded at first contact. Empty until then.
  device_identity TEXT NOT NULL DEFAULT '',
  -- One device, one connection profile: the lock and the pins are per profile.
  -- The host is stored lower case without a trailing dot.
  UNIQUE (adapter, host, port)
);
-- Two profiles that turn out to reach the same device are caught here, whatever
-- the names and addresses they were given.
CREATE UNIQUE INDEX connection_profiles_device_identity ON connection_profiles(device_identity) WHERE device_identity <> '';

CREATE TABLE certificates (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  names TEXT NOT NULL,
  ca_profile_id TEXT NOT NULL REFERENCES ca_profiles(id),
  dns_profile_ids TEXT NOT NULL DEFAULT '[]',
  key_policy TEXT NOT NULL,
  renew_before_days INTEGER NOT NULL DEFAULT 30,
  paused INTEGER NOT NULL DEFAULT 0,
  environment TEXT NOT NULL CHECK (environment IN ('lab','staging','production')),
  created_ms INTEGER NOT NULL
);

CREATE TABLE versions (
  id TEXT PRIMARY KEY,
  certificate_id TEXT NOT NULL REFERENCES certificates(id),
  order_id TEXT NOT NULL UNIQUE,
  leaf_pem TEXT NOT NULL,
  chain_pem TEXT NOT NULL,
  key_secret_id TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  not_before_ms INTEGER NOT NULL,
  not_after_ms INTEGER NOT NULL,
  serial TEXT NOT NULL,
  created_ms INTEGER NOT NULL
);
CREATE INDEX versions_by_certificate ON versions(certificate_id, created_ms);

CREATE TABLE consumers (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  adapter TEXT NOT NULL,
  connection_profile_id TEXT NOT NULL REFERENCES connection_profiles(id),
  environment TEXT NOT NULL CHECK (environment IN ('lab','staging','production')),
  paused INTEGER NOT NULL DEFAULT 0,
  config TEXT NOT NULL DEFAULT '{}',
  created_ms INTEGER NOT NULL
);

CREATE TABLE bindings (
  id TEXT PRIMARY KEY,
  consumer_id TEXT NOT NULL REFERENCES consumers(id),
  -- the device the place is on, copied from the consumer
  connection_profile_id TEXT NOT NULL REFERENCES connection_profiles(id),
  certificate_id TEXT NOT NULL REFERENCES certificates(id),
  kind TEXT NOT NULL,
  params TEXT NOT NULL DEFAULT '{}',
  endpoints TEXT NOT NULL DEFAULT '[]',
  created_ms INTEGER NOT NULL,
  -- one place on a consumer is paired with one certificate
  UNIQUE (consumer_id, kind, params),
  -- and one place on a device with one certificate, whichever consumer names it
  UNIQUE (connection_profile_id, kind, params)
);

CREATE TABLE deployments (
  id TEXT PRIMARY KEY,
  version_id TEXT NOT NULL REFERENCES versions(id),
  consumer_id TEXT NOT NULL REFERENCES consumers(id),
  certificate_id TEXT NOT NULL REFERENCES certificates(id),
  job_id TEXT NOT NULL DEFAULT '',
  stage TEXT NOT NULL DEFAULT 'issued' CHECK (stage IN ('issued','staged','imported','bound','verified')),
  state TEXT NOT NULL DEFAULT 'pending',
  object_name TEXT NOT NULL DEFAULT '',
  mode TEXT NOT NULL DEFAULT 'deploy' CHECK (mode IN ('deploy','import')),
  -- the failure a rollback compensates, and the rollback job itself
  cause TEXT NOT NULL DEFAULT '',
  -- Why the delivery failed, as a stable code and the evidence for it; see
  -- internal/cause. Empty while nothing has gone wrong.
  failure_code TEXT NOT NULL DEFAULT '',
  failure_evidence TEXT NOT NULL DEFAULT '{}',
  rollback_job_id TEXT NOT NULL DEFAULT '',
  -- management key seen before this deployment changed it, so that it can be
  -- accepted again for a rollback
  management_pin_before TEXT NOT NULL DEFAULT '',
  -- when places were last bound, for targets whose changes propagate slowly
  last_bind_ms INTEGER,
  staged_ms INTEGER,
  imported_ms INTEGER,
  bound_ms INTEGER,
  verified_ms INTEGER,
  last_error TEXT NOT NULL DEFAULT '',
  created_ms INTEGER NOT NULL,
  updated_ms INTEGER NOT NULL
);
CREATE INDEX deployments_by_consumer ON deployments(consumer_id, created_ms);

-- The places one deployment changes, copied from the pairing when it is planned,
-- with what was selected there before the first bind.
CREATE TABLE deployment_bindings (
  deployment_id TEXT NOT NULL REFERENCES deployments(id),
  binding_key TEXT NOT NULL,
  binding_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  params TEXT NOT NULL DEFAULT '{}',
  control_channel INTEGER NOT NULL DEFAULT 0,
  endpoints TEXT NOT NULL DEFAULT '[]',
  previous TEXT NOT NULL DEFAULT '[]',
  replaces TEXT NOT NULL DEFAULT '',
  replaces_fp TEXT NOT NULL DEFAULT '',
  replaces_not_after_ms INTEGER,
  -- What the last read-back from the system showed as selected here: the
  -- fingerprint of that certificate and when it was read. Empty and NULL until
  -- there was a read-back that could say.
  configured_fp TEXT NOT NULL DEFAULT '',
  configured_read_ms INTEGER,
  state TEXT NOT NULL CHECK (state IN ('planned','binding','bound','verified','restoring','restored')),
  PRIMARY KEY (deployment_id, binding_key)
);

CREATE TABLE observations (
  id TEXT PRIMARY KEY,
  deployment_id TEXT NOT NULL REFERENCES deployments(id),
  binding_id TEXT NOT NULL,
  host TEXT NOT NULL,
  port INTEGER NOT NULL,
  sni TEXT NOT NULL,
  checked_ms INTEGER NOT NULL,
  served_leaf_fp TEXT NOT NULL DEFAULT '',
  fingerprint_match INTEGER NOT NULL DEFAULT 0,
  chain_result TEXT NOT NULL DEFAULT '',
  name_match INTEGER NOT NULL DEFAULT 0,
  presented_certs INTEGER NOT NULL DEFAULT 0,
  error TEXT NOT NULL DEFAULT '',
  purpose TEXT NOT NULL DEFAULT 'deploy' CHECK (purpose IN ('deploy','rollback')),
  expected_fp TEXT NOT NULL DEFAULT ''
);
CREATE INDEX observations_by_deployment ON observations(deployment_id, checked_ms);

CREATE TABLE jobs (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  idempotency_key TEXT NOT NULL UNIQUE,
  subject_type TEXT NOT NULL,
  subject_id TEXT NOT NULL,
  lock_key TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL CHECK (state IN ('queued','running','succeeded','failed','needs_attention','cancelled')),
  params TEXT NOT NULL DEFAULT '{}',
  attempt INTEGER NOT NULL DEFAULT 0,
  next_run_ms INTEGER NOT NULL,
  last_error TEXT NOT NULL DEFAULT '',
  created_ms INTEGER NOT NULL,
  updated_ms INTEGER NOT NULL,
  -- among jobs with one lock key, a higher priority runs first
  priority INTEGER NOT NULL DEFAULT 0,
  -- the approval that lets this job act on production objects ('' when none is needed)
  approval_id TEXT NOT NULL DEFAULT '',
  -- Why the job failed or was parked, as a stable code and the evidence for it;
  -- see internal/cause. Empty unless the job is failed or needs attention.
  cause_code TEXT NOT NULL DEFAULT '',
  cause_evidence TEXT NOT NULL DEFAULT '{}'
);

-- An admin's named permission for production actions. A single-use approval
-- names one action on named objects and is spent by the job or the change that
-- uses it; a standing one names a certificate, its CA profile and the bindings
-- it may be delivered to, with the unattended actions it allows, and stays until
-- it expires or is revoked. Expiry is a time, not a state: "active" past
-- expires_ms is expired.
CREATE TABLE approvals (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('standing','single_use')),
  state TEXT NOT NULL CHECK (state IN ('active','used','revoked')),
  action TEXT NOT NULL DEFAULT '',
  objects TEXT NOT NULL DEFAULT '[]',
  certificate_id TEXT NOT NULL DEFAULT '',
  ca_profile_id TEXT NOT NULL DEFAULT '',
  binding_ids TEXT NOT NULL DEFAULT '[]',
  actions TEXT NOT NULL DEFAULT '[]',
  reason TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL,
  created_ms INTEGER NOT NULL,
  expires_ms INTEGER NOT NULL,
  used_ms INTEGER,
  used_by TEXT NOT NULL DEFAULT '',
  revoked_ms INTEGER,
  revoked_by TEXT NOT NULL DEFAULT '',
  expiry_noted INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX jobs_runnable ON jobs(state, next_run_ms);

CREATE TABLE steps (
  job_id TEXT NOT NULL REFERENCES jobs(id),
  seq INTEGER NOT NULL,
  name TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('pending','intended','unknown','retry','waiting','succeeded','failed_terminal')),
  attempts INTEGER NOT NULL DEFAULT 0,
  polls INTEGER NOT NULL DEFAULT 0,
  idempotency_key TEXT NOT NULL,
  intent_ms INTEGER,
  outcome TEXT NOT NULL DEFAULT '',
  outcome_ms INTEGER,
  next_run_ms INTEGER NOT NULL DEFAULT 0,
  error TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (job_id, name)
);

CREATE TABLE journal (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id TEXT NOT NULL,
  step TEXT NOT NULL,
  attempt INTEGER NOT NULL,
  event TEXT NOT NULL,
  outcome TEXT NOT NULL DEFAULT '',
  idempotency_key TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  at_ms INTEGER NOT NULL
);
CREATE INDEX journal_by_job ON journal(job_id, id);

CREATE TABLE host_pauses (
  host TEXT PRIMARY KEY,
  until_ms INTEGER NOT NULL,
  reason TEXT NOT NULL DEFAULT ''
);

CREATE TABLE acme_orders (
  id TEXT PRIMARY KEY,
  certificate_id TEXT NOT NULL REFERENCES certificates(id),
  job_id TEXT NOT NULL,
  ca_profile_id TEXT NOT NULL REFERENCES ca_profiles(id),
  state TEXT NOT NULL CHECK (state IN ('creating','open','finalizing','valid','abandoned','failed')),
  order_url TEXT NOT NULL DEFAULT '',
  finalize_url TEXT NOT NULL DEFAULT '',
  certificate_url TEXT NOT NULL DEFAULT '',
  key_secret_id TEXT NOT NULL,
  authz_urls TEXT NOT NULL DEFAULT '[]',
  finalize_sent_ms INTEGER,
  created_ms INTEGER NOT NULL,
  updated_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX one_open_order_per_certificate ON acme_orders(certificate_id)
  WHERE state IN ('creating','open','finalizing');

CREATE TABLE dns_records (
  id TEXT PRIMARY KEY,
  order_id TEXT NOT NULL REFERENCES acme_orders(id),
  dns_profile_id TEXT NOT NULL REFERENCES dns_profiles(id),
  name TEXT NOT NULL,
  value TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('planned','created','removed')),
  created_ms INTEGER NOT NULL,
  updated_ms INTEGER NOT NULL,
  UNIQUE (order_id, name, value)
);

CREATE TABLE alerts (
  id TEXT PRIMARY KEY,
  object_type TEXT NOT NULL,
  object_id TEXT NOT NULL,
  condition TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('open','closed')),
  message TEXT NOT NULL,
  occurrences INTEGER NOT NULL DEFAULT 1,
  opened_ms INTEGER NOT NULL,
  updated_ms INTEGER NOT NULL,
  closed_ms INTEGER,
  UNIQUE (object_type, object_id, condition)
);

-- Operator-adjustable behaviour. One row.
CREATE TABLE policy (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  auto_rollback INTEGER NOT NULL DEFAULT 1,
  renewal_attempts INTEGER NOT NULL DEFAULT 5 CHECK (renewal_attempts BETWEEN 1 AND 20),
  renewal_spacing_ms INTEGER NOT NULL DEFAULT 43200000 CHECK (renewal_spacing_ms >= 3600000),
  dns_fixed_delay_ms INTEGER NOT NULL DEFAULT 60000 CHECK (dns_fixed_delay_ms >= 10000)
);
INSERT INTO policy(id) VALUES (1);

CREATE TABLE audit_log (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts_ms INTEGER NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  object_type TEXT NOT NULL DEFAULT '',
  object_id TEXT NOT NULL DEFAULT '',
  outcome TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '{}',
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL
);
CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
