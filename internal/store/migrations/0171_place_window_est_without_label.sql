-- The own maintenance window of one certificate on one system, which applies to
-- all its places there: they are delivered in one change. schedule is the window,
-- or {"days":"off"} for any time. Without a row the certificate follows the
-- window of the system. The row goes with the last place of the pair.
CREATE TABLE delivery_windows (
  consumer_id TEXT NOT NULL REFERENCES consumers(id) ON DELETE CASCADE,
  certificate_id TEXT NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
  schedule TEXT NOT NULL CHECK (schedule <> ''),
  PRIMARY KEY (consumer_id, certificate_id)
);
CREATE INDEX delivery_windows_certificate ON delivery_windows(certificate_id);

-- The one EST profile of a tenant that also answers at the address without a
-- label (RFC 7030 3.2.2). Off for all profiles, and never for two.
ALTER TABLE scep_profiles ADD COLUMN without_label INTEGER NOT NULL DEFAULT 0 CHECK(without_label IN (0,1));
CREATE UNIQUE INDEX scep_profiles_without_label ON scep_profiles(without_label) WHERE without_label=1;
