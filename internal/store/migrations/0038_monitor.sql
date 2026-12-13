-- Preserve the existing source values while extending their allowed set.
ALTER TABLE ca_profiles ADD COLUMN previous_source TEXT;
UPDATE ca_profiles SET previous_source=source;
ALTER TABLE ca_profiles DROP COLUMN source;
ALTER TABLE ca_profiles ADD COLUMN source TEXT NOT NULL DEFAULT 'acme' CHECK (source IN ('acme','vernimp','manual','adcs-agent'));
UPDATE ca_profiles SET source=previous_source;
ALTER TABLE ca_profiles DROP COLUMN previous_source;

CREATE TABLE monitored_endpoints (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  host TEXT NOT NULL,
  port INTEGER NOT NULL,
  protocol TEXT NOT NULL,
  sni TEXT NOT NULL,
  interval_seconds INTEGER NOT NULL,
  thresholds TEXT NOT NULL,
  paused INTEGER NOT NULL,
  revision INTEGER NOT NULL DEFAULT 1,
  next_probe_ms INTEGER NOT NULL,
  failures INTEGER NOT NULL DEFAULT 0,
  sighting_id TEXT REFERENCES discovery_sightings(id),
  certificate_id TEXT REFERENCES certificates(id),
  UNIQUE(host,port,protocol,sni)
);
CREATE INDEX monitored_endpoints_due ON monitored_endpoints(paused,next_probe_ms);
CREATE INDEX monitored_endpoints_certificate ON monitored_endpoints(certificate_id);

CREATE TABLE monitor_observations (
  observation_id INTEGER PRIMARY KEY,
  endpoint_id TEXT NOT NULL REFERENCES monitored_endpoints(id),
  job_id TEXT NOT NULL UNIQUE REFERENCES jobs(id),
  revision INTEGER NOT NULL,
  checked_ms INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('observed','unreachable','needs_attention')),
  cause_code TEXT NOT NULL DEFAULT '',
  fingerprint TEXT NOT NULL DEFAULT '',
  expected_version_id TEXT REFERENCES versions(id),
  facts TEXT NOT NULL DEFAULT '{}',
  chain_pem TEXT NOT NULL DEFAULT '',
  changed INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX monitor_observations_latest ON monitor_observations(endpoint_id, revision, observation_id DESC);
CREATE INDEX monitor_observations_history ON monitor_observations(endpoint_id, observation_id DESC) WHERE changed=1;

CREATE TABLE monitor_policy (
  id INTEGER PRIMARY KEY CHECK (id=1),
  expiry_days TEXT NOT NULL
);
INSERT INTO monitor_policy(id,expiry_days) VALUES (1,'[30,14,7]');

CREATE TABLE manual_certificate_profiles (
  certificate_id TEXT PRIMARY KEY REFERENCES certificates(id),
  subject TEXT NOT NULL,
  renewal_csr_cancelled_for TEXT REFERENCES versions(id)
);

CREATE TABLE manual_certificate_requests (
  id TEXT PRIMARY KEY,
  certificate_id TEXT NOT NULL REFERENCES manual_certificate_profiles(certificate_id),
  csr_der BLOB NOT NULL,
  key_secret_id TEXT NOT NULL REFERENCES secrets(id),
  created_ms INTEGER NOT NULL,
  version_id TEXT UNIQUE REFERENCES versions(id),
  chain_trust TEXT NOT NULL DEFAULT 'unassessed'
    CHECK (chain_trust IN ('unassessed','environment_trusted','system_trusted','untrusted','system_roots_unavailable')),
  untrusted_acknowledged INTEGER NOT NULL DEFAULT 0 CHECK (untrusted_acknowledged IN (0,1))
);
CREATE UNIQUE INDEX manual_certificate_request_pending ON manual_certificate_requests(certificate_id) WHERE version_id IS NULL;
