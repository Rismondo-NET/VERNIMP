-- The CA's view of time: the Date header of its ACME responses beside what this
-- server's clock read around the request. Only the newest few per CA profile are
-- kept; they say how far this clock is from the CA's.
CREATE TABLE ca_time_observations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ca_profile_id TEXT NOT NULL REFERENCES ca_profiles(id) ON DELETE CASCADE,
  sent_ms INTEGER NOT NULL,
  received_ms INTEGER NOT NULL,
  date_ms INTEGER NOT NULL
);
CREATE INDEX ca_time_observations_by_ca ON ca_time_observations(ca_profile_id, id);
-- What the CA's Date header read when a version was issued, to check that header
-- against the CA's own dating of the certificate.
ALTER TABLE versions ADD COLUMN ca_date_ms INTEGER;
