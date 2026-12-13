CREATE TABLE worker_enrolments (
  digest TEXT PRIMARY KEY,
  hostname TEXT NOT NULL,
  address TEXT NOT NULL,
  environment TEXT NOT NULL CHECK(environment IN ('lab','staging','production')),
  expires_ms INTEGER NOT NULL
);

CREATE TABLE worker_hosts (
  id TEXT PRIMARY KEY,
  hostname TEXT NOT NULL,
  address TEXT NOT NULL,
  environment TEXT NOT NULL CHECK(environment IN ('lab','staging','production')),
  fingerprint TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('pending','active','revoked')),
  receipt_digest TEXT,
  created_ms INTEGER NOT NULL,
  last_seen_ms INTEGER NOT NULL DEFAULT 0,
  agent_version TEXT NOT NULL DEFAULT '',
  csr BLOB NOT NULL,
  certificate BLOB,
  serial TEXT NOT NULL DEFAULT '',
  previous_serial TEXT NOT NULL DEFAULT '',
  expires_ms INTEGER NOT NULL DEFAULT 0,
  connection_id TEXT REFERENCES connection_profiles(id)
);
CREATE UNIQUE INDEX worker_hosts_receipt ON worker_hosts(receipt_digest) WHERE receipt_digest IS NOT NULL;
CREATE UNIQUE INDEX worker_hosts_connection ON worker_hosts(connection_id) WHERE connection_id IS NOT NULL;
CREATE UNIQUE INDEX worker_hosts_key ON worker_hosts(hostname,fingerprint) WHERE state IN ('pending','active');

CREATE TABLE worker_operations (
  id TEXT PRIMARY KEY,
  call_key TEXT NOT NULL UNIQUE,
  host_id TEXT NOT NULL REFERENCES worker_hosts(id),
  job_id TEXT NOT NULL REFERENCES jobs(id),
  delivery_id TEXT NOT NULL REFERENCES deployments(id),
  state TEXT NOT NULL CHECK(state IN ('offered','leased','reported','unknown')),
  operation TEXT NOT NULL,
  result TEXT NOT NULL DEFAULT '',
  reported_status TEXT NOT NULL DEFAULT '',
  offered_ms INTEGER NOT NULL,
  lease TEXT NOT NULL DEFAULT '',
  expires_ms INTEGER NOT NULL DEFAULT 0,
  artifact_digest TEXT,
  password_secret_id TEXT REFERENCES secrets(id)
);
CREATE INDEX worker_operations_poll ON worker_operations(host_id,state,offered_ms);
CREATE UNIQUE INDEX worker_operations_one_lease ON worker_operations(host_id) WHERE state='leased';
