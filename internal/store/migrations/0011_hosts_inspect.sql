ALTER TABLE worker_hosts ADD COLUMN mode TEXT NOT NULL DEFAULT 'inspect' CHECK(mode IN ('inspect','deliver'));
UPDATE worker_hosts SET mode='deliver' WHERE EXISTS (
  SELECT 1 FROM worker_operations o JOIN deployments d ON d.id=o.delivery_id
  JOIN jobs j ON j.id=d.job_id
  WHERE o.host_id=worker_hosts.id AND o.job_id=d.job_id AND o.state='reported' AND o.reported_status='ok'
    AND json_extract(o.operation,'$.kind')='import_pfx'
    AND j.state='succeeded' AND d.mode='deploy' AND d.stage='verified'
);

-- Rebuild to allow inspections to use the same per-host lease and journal,
-- without manufacturing a deployment or copying artifact authorization.
CREATE TABLE worker_operations_0011 (
  id TEXT PRIMARY KEY,
  call_key TEXT NOT NULL UNIQUE,
  host_id TEXT NOT NULL REFERENCES worker_hosts(id),
  job_id TEXT NOT NULL REFERENCES jobs(id),
  delivery_id TEXT REFERENCES deployments(id),
  state TEXT NOT NULL CHECK(state IN ('offered','leased','reported','unknown')),
  operation TEXT NOT NULL,
  result TEXT NOT NULL DEFAULT '',
  reported_status TEXT NOT NULL DEFAULT '',
  offered_ms INTEGER NOT NULL,
  lease TEXT NOT NULL DEFAULT '',
  expires_ms INTEGER NOT NULL DEFAULT 0,
  artifact_digest TEXT,
  password_secret_id TEXT REFERENCES secrets(id),
  CHECK(delivery_id IS NOT NULL OR (artifact_digest IS NULL AND password_secret_id IS NULL))
);
INSERT INTO worker_operations_0011 SELECT * FROM worker_operations;
DROP TABLE worker_operations;
ALTER TABLE worker_operations_0011 RENAME TO worker_operations;
CREATE INDEX worker_operations_poll ON worker_operations(host_id,state,offered_ms);
CREATE UNIQUE INDEX worker_operations_one_lease ON worker_operations(host_id) WHERE state='leased';

CREATE TABLE worker_observations (
  operation_id TEXT PRIMARY KEY REFERENCES worker_operations(id),
  host_id TEXT NOT NULL REFERENCES worker_hosts(id),
  job_id TEXT NOT NULL REFERENCES jobs(id),
  observed_ms INTEGER NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('inventory','read_binding')),
  binding TEXT NOT NULL DEFAULT '',
  result TEXT NOT NULL
);
CREATE INDEX worker_observations_by_host ON worker_observations(host_id,kind,binding);

-- The historic receipt time is not recoverable: use the CA's date instead.
ALTER TABLE versions ADD COLUMN received_ms INTEGER;
ALTER TABLE versions ADD COLUMN clock_disagreement_ms INTEGER;
ALTER TABLE versions ADD COLUMN clock_setback_ms INTEGER;
