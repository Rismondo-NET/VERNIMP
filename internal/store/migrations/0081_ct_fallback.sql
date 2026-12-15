-- Existing watches have exactly one destination until explicitly changed.
ALTER TABLE discovery_ct_watches ADD COLUMN fallback_source_id TEXT REFERENCES discovery_sources(id)
  CHECK(fallback_source_id IS NULL OR fallback_source_id<>source_id);

-- Keep a separate cursor even if both saved sources use Cert Spotter.
CREATE TABLE discovery_ct_fallback_cursors (
  watch_id TEXT PRIMARY KEY REFERENCES discovery_ct_watches(id) ON DELETE CASCADE,
  endpoint_revision INTEGER NOT NULL,
  after_id TEXT NOT NULL
);

-- A durable decision on one primary call selects the fallback for the rest
-- of this job. Older calls and completed polls keep unknown attribution.
ALTER TABLE discovery_ct_calls ADD COLUMN source_id TEXT REFERENCES discovery_sources(id);
ALTER TABLE discovery_ct_calls ADD COLUMN fallback_reason TEXT NOT NULL DEFAULT ''
  CHECK(fallback_reason IN ('','timeout','rate_limit','server_error'));
-- Retry-After on the switching call follows this job to its alternate.
ALTER TABLE discovery_ct_calls ADD COLUMN fallback_after_ms INTEGER
  CHECK(fallback_after_ms IS NULL OR fallback_reason<>'');
CREATE UNIQUE INDEX discovery_ct_fallback_once ON discovery_ct_calls(job_id) WHERE fallback_reason<>'';
ALTER TABLE discovery_ct_polls ADD COLUMN source_id TEXT REFERENCES discovery_sources(id);
