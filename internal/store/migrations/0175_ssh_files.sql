CREATE TABLE discovery_ssh_hosts (
 id TEXT PRIMARY KEY,
 settings TEXT NOT NULL,
 public_key TEXT NOT NULL,
 key_secret_id TEXT NOT NULL REFERENCES secrets(id),
 revision INTEGER NOT NULL,
 next_run_ms INTEGER,
 host_key_kind TEXT NOT NULL DEFAULT '',
 presented TEXT NOT NULL DEFAULT '',
 last_job TEXT NOT NULL DEFAULT ''
);
CREATE TABLE discovery_ssh_files (
 host_id TEXT NOT NULL REFERENCES discovery_ssh_hosts(id) ON DELETE CASCADE,
 path TEXT NOT NULL,
 checked_ms INTEGER,
 success_ms INTEGER,
 outcome TEXT NOT NULL DEFAULT 'pending',
 sighting_id TEXT REFERENCES discovery_sightings(id) ON DELETE SET NULL,
 PRIMARY KEY(host_id,path)
);
CREATE INDEX discovery_ssh_current ON discovery_ssh_files(sighting_id);
