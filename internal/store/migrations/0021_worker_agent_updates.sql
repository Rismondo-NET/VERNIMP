-- Software updates have their own policy, independent of certificate delivery.
ALTER TABLE worker_hosts ADD COLUMN agent_update_policy TEXT NOT NULL DEFAULT 'manual'
    CHECK (agent_update_policy IN ('off', 'manual', 'automatic'));
ALTER TABLE worker_hosts ADD COLUMN agent_update_supported INTEGER NOT NULL DEFAULT 0
    CHECK (agent_update_supported IN (0, 1));

CREATE TABLE worker_agent_update_policy (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  automatic INTEGER NOT NULL CHECK (automatic IN (0, 1))
);
INSERT INTO worker_agent_update_policy VALUES (1, 0);

CREATE TABLE worker_agent_updates (
  id TEXT PRIMARY KEY,
  host_id TEXT NOT NULL REFERENCES worker_hosts(id),
  release TEXT NOT NULL,
  version TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  previous_version TEXT NOT NULL,
  automatic INTEGER NOT NULL CHECK (automatic IN (0, 1)),
  approval_id TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL CHECK (state IN ('queued', 'leased', 'downloaded', 'succeeded', 'rolled_back', 'cancelled', 'unknown')),
  created_ms INTEGER NOT NULL,
  updated_ms INTEGER NOT NULL,
  lease TEXT NOT NULL DEFAULT '',
  deadline_ms INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX worker_agent_update_history ON worker_agent_updates(host_id, created_ms, id);
CREATE UNIQUE INDEX worker_agent_update_pending ON worker_agent_updates(host_id)
    WHERE state IN ('queued', 'leased', 'downloaded');
