-- Certificates whose private key is made on a computer and never leaves it. A
-- connection names the computer, because an agent that enrolls again keeps it.
CREATE TABLE certificate_local_keys (
  certificate_id TEXT NOT NULL PRIMARY KEY REFERENCES certificates(id),
  connection_profile_id TEXT NOT NULL REFERENCES connection_profiles(id),
  -- The order for which the computer made the key of the current public request.
  request_job_id TEXT NOT NULL DEFAULT '',
  created_ms INTEGER NOT NULL
) STRICT;
CREATE INDEX certificate_local_keys_connection ON certificate_local_keys(connection_profile_id);

-- Whether the agent said with its last poll that it can make such keys.
ALTER TABLE worker_hosts ADD COLUMN local_keys INTEGER NOT NULL DEFAULT 0 CHECK (local_keys IN (0,1));
