CREATE TABLE discovery_sources (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  settings TEXT NOT NULL DEFAULT '{}',
  revision INTEGER NOT NULL DEFAULT 1
);
INSERT INTO discovery_sources(id,kind,name) VALUES ('network_scan','network_scan','Network scans');
INSERT INTO discovery_sources(id,kind,name,settings)
  VALUES ('ct_crtsh','ct_log','crt.sh','{"baseUrl":"https://crt.sh/"}');

CREATE TABLE discovery_sightings (
  id TEXT PRIMARY KEY,
  source_id TEXT NOT NULL REFERENCES discovery_sources(id),
  place TEXT NOT NULL,
  host TEXT NOT NULL,
  port INTEGER NOT NULL,
  protocol TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  spki_fingerprint TEXT NOT NULL,
  facts TEXT NOT NULL,
  chain_pem TEXT NOT NULL,
  first_seen_ms INTEGER NOT NULL,
  last_seen_ms INTEGER NOT NULL,
  ct_tbs TEXT NOT NULL DEFAULT '',
  UNIQUE(source_id,place,fingerprint)
);
CREATE INDEX discovery_sightings_by_time ON discovery_sightings(last_seen_ms DESC,id);
CREATE INDEX discovery_sightings_by_key ON discovery_sightings(spki_fingerprint,fingerprint);
CREATE INDEX discovery_sightings_by_ct_tbs ON discovery_sightings(source_id,place,ct_tbs) WHERE ct_tbs<>'';

CREATE TABLE discovery_policy (
  id INTEGER PRIMARY KEY CHECK(id=1),
  expiring_days INTEGER NOT NULL CHECK(expiring_days BETWEEN 1 AND 365)
);
INSERT INTO discovery_policy VALUES (1,14);

CREATE TABLE discovery_scan_jobs (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  settings TEXT NOT NULL,
  paused INTEGER NOT NULL CHECK(paused IN (0,1)),
  revision INTEGER NOT NULL,
  next_run_ms INTEGER
);
CREATE INDEX discovery_scan_jobs_by_due ON discovery_scan_jobs(next_run_ms) WHERE paused=0;

CREATE TABLE discovery_scan_attempts (
  id INTEGER PRIMARY KEY,
  job_id TEXT NOT NULL REFERENCES jobs(id),
  host TEXT NOT NULL,
  port INTEGER NOT NULL,
  protocol TEXT NOT NULL,
  intent_ms INTEGER NOT NULL,
  outcome_ms INTEGER,
  outcome TEXT NOT NULL CHECK(outcome IN ('intended','unknown','refused','unavailable','no_answer','observed')),
  cause_code TEXT NOT NULL DEFAULT '',
  sighting_id TEXT REFERENCES discovery_sightings(id)
);
CREATE INDEX discovery_scan_attempts_by_run ON discovery_scan_attempts(job_id,host,port,protocol,id);

CREATE TABLE discovery_ct_watches (
  id TEXT PRIMARY KEY,
  source_id TEXT NOT NULL REFERENCES discovery_sources(id),
  domain TEXT NOT NULL UNIQUE,
  interval_seconds INTEGER NOT NULL,
  expected_issuers TEXT NOT NULL,
  paused INTEGER NOT NULL CHECK(paused IN (0,1)),
  revision INTEGER NOT NULL,
  next_run_ms INTEGER
);
CREATE INDEX discovery_ct_watches_by_due ON discovery_ct_watches(next_run_ms) WHERE paused=0;

CREATE TABLE discovery_ct_calls (
  id INTEGER PRIMARY KEY,
  job_id TEXT NOT NULL REFERENCES jobs(id),
  request_key TEXT NOT NULL,
  intent_ms INTEGER NOT NULL,
  outcome_ms INTEGER,
  outcome TEXT NOT NULL CHECK(outcome IN ('intended','unknown','succeeded','failed_retryable','failed_terminal')),
  cause_code TEXT NOT NULL DEFAULT '',
  result TEXT NOT NULL DEFAULT ''
);
CREATE INDEX discovery_ct_calls_by_job ON discovery_ct_calls(job_id,request_key,id);
CREATE TABLE discovery_ct_pacing (
  host TEXT PRIMARY KEY,
  next_ms INTEGER NOT NULL
);
CREATE TABLE discovery_ct_entries (
  source_id TEXT NOT NULL REFERENCES discovery_sources(id),
  source_revision INTEGER NOT NULL,
  entry_id INTEGER NOT NULL,
  certificate BLOB NOT NULL,
  PRIMARY KEY(source_id,source_revision,entry_id)
);
CREATE TABLE discovery_ct_polls (
  job_id TEXT PRIMARY KEY REFERENCES jobs(id),
  completed_ms INTEGER NOT NULL,
  partial INTEGER NOT NULL DEFAULT 0 CHECK(partial IN (0,1))
);

CREATE TABLE discovery_claims (
  sighting_id TEXT PRIMARY KEY REFERENCES discovery_sightings(id),
  certificate_id TEXT NOT NULL UNIQUE REFERENCES certificates(id),
  draft TEXT NOT NULL DEFAULT '',
  claimed_ms INTEGER NOT NULL
);
CREATE TABLE discovery_imports (
  version_id TEXT PRIMARY KEY REFERENCES versions(id),
  sighting_id TEXT NOT NULL REFERENCES discovery_sightings(id),
  imported_ms INTEGER NOT NULL
);
ALTER TABLE versions ADD COLUMN import_restriction TEXT NOT NULL DEFAULT ''
  CHECK(import_restriction IN ('','expired','below_policy'));
ALTER TABLE versions ADD COLUMN import_binding_id TEXT NOT NULL DEFAULT '';
-- The account and directory at newOrder are immutable provenance. Legacy
-- orders leave them empty because the current profile may have changed.
ALTER TABLE acme_orders ADD COLUMN directory_url TEXT NOT NULL DEFAULT '';
ALTER TABLE acme_orders ADD COLUMN account_url TEXT NOT NULL DEFAULT '';
