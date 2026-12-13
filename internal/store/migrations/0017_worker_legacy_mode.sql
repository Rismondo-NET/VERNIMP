-- Historical local setting reported by the binary after taking over a script worker.
ALTER TABLE worker_hosts ADD COLUMN legacy_local_mode TEXT NOT NULL DEFAULT ''
    CHECK (legacy_local_mode IN ('', 'inspect', 'deliver'));
