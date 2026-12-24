-- One held service never stops the others.
--
-- separated_from is the delivery that a place was taken out of because the host
-- holds it. The place then has a delivery of its own, so each of the two says
-- what is true for its places alone.
ALTER TABLE deployments ADD COLUMN separated_from TEXT NOT NULL DEFAULT '';
CREATE INDEX deployments_separated ON deployments(separated_from) WHERE separated_from <> '';

-- A yielded job waits for something outside VERNIMP and gave its place in the
-- queue of its device back. Later jobs for other services may run meanwhile.
ALTER TABLE jobs ADD COLUMN yielded INTEGER NOT NULL DEFAULT 0 CHECK (yielded IN (0,1));

-- Whether the server looks again by itself at a delivery that a host holds.
ALTER TABLE policy ADD COLUMN continue_held INTEGER NOT NULL DEFAULT 1 CHECK (continue_held IN (0,1));

-- How many days after an inspection the server reads a host again. 0: never.
ALTER TABLE policy ADD COLUMN inspect_days INTEGER NOT NULL DEFAULT 7 CHECK (inspect_days BETWEEN 0 AND 90);

-- Certificates in use on a host that somebody renews elsewhere, so VERNIMP does
-- not warn about them. An empty fingerprint stands for the whole host.
CREATE TABLE host_certificate_choices (
  host_id TEXT NOT NULL REFERENCES worker_hosts(id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL DEFAULT '' CHECK (fingerprint = '' OR (length(fingerprint) = 64 AND fingerprint NOT GLOB '*[^0-9a-f]*')),
  actor TEXT NOT NULL,
  created_ms INTEGER NOT NULL,
  PRIMARY KEY (host_id, fingerprint)
);

-- The certificates that services of the host use, as the inspections said it
-- last for each place. An inspection that could not read a service leaves what is
-- known about it. Empty: no inspection has been read since this migration.
ALTER TABLE worker_hosts ADD COLUMN certificates_in_use TEXT NOT NULL DEFAULT '';
