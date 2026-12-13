ALTER TABLE discovery_sources ADD COLUMN ct_token_secret_id TEXT REFERENCES secrets(id);
ALTER TABLE discovery_sources ADD COLUMN ct_endpoint_revision INTEGER NOT NULL DEFAULT 1;

CREATE TABLE discovery_ct_cursors (
  watch_id TEXT PRIMARY KEY REFERENCES discovery_ct_watches(id),
  endpoint_revision INTEGER NOT NULL,
  after_id TEXT NOT NULL
);

CREATE TABLE discovery_ct_watch_issuances (
  watch_id TEXT NOT NULL REFERENCES discovery_ct_watches(id),
  sighting_id TEXT NOT NULL REFERENCES discovery_sightings(id),
  present INTEGER NOT NULL DEFAULT 1 CHECK(present IN (0,1)),
  acknowledgement TEXT NOT NULL DEFAULT '',
  PRIMARY KEY(watch_id,sighting_id)
);

-- Preserve the existing watch alert evidence until a complete poll replaces it.
INSERT INTO discovery_ct_watch_issuances(watch_id,sighting_id)
SELECT DISTINCT w.id,s.id
FROM alerts a JOIN discovery_ct_watches w ON a.object_id=w.id
JOIN json_each(a.renewal_evidence,'$.issuances') item
JOIN discovery_sightings s ON s.id=json_extract(item.value,'$.sighting') AND s.source_id=w.source_id
WHERE a.object_type='discovery_ct_watch' AND a.condition='discovery_ct_external_certificate' AND a.state='open';

CREATE TABLE certificate_caa_evidence (
  certificate_id TEXT PRIMARY KEY REFERENCES certificates(id),
  checked_ms INTEGER NOT NULL,
  results TEXT NOT NULL
);
