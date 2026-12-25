-- Whether the agent may add trusted roots on its computer, as it reported last:
-- on or blocked. Empty: the agent cannot do it.
ALTER TABLE worker_hosts ADD COLUMN trust_roots TEXT NOT NULL DEFAULT '';

-- A root certificate that an administrator wanted trusted on a computer, or not
-- trusted any more, and what the agent saw there last.
CREATE TABLE host_roots (
  host_id TEXT NOT NULL REFERENCES worker_hosts(id),
  fingerprint TEXT NOT NULL,             -- SHA-256 of the root
  ca_profile_id TEXT NOT NULL,           -- where the administrator chose it
  certificate TEXT NOT NULL,             -- PEM
  wanted TEXT NOT NULL CHECK (wanted IN ('trusted','removed')),
  job_id TEXT NOT NULL,                  -- the last job, which holds its approval
  requested_by TEXT NOT NULL,
  requested_ms INTEGER NOT NULL,
  -- NULL until an agent has answered.
  trusted INTEGER CHECK (trusted IN (0,1)),
  -- 1: VERNIMP added it. 0: it was there before, so VERNIMP never removes it.
  added INTEGER CHECK (added IN (0,1)),
  seen_ms INTEGER,
  PRIMARY KEY (host_id, fingerprint)
) STRICT;
CREATE INDEX host_roots_job ON host_roots(job_id);
