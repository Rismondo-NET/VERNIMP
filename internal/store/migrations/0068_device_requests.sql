-- Device requests convey intent only. The approval authorizes no work on its
-- own. Issuance, pairing and delivery still use their own named approvals.
CREATE TABLE device_requests (
    id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL REFERENCES worker_hosts(id),
    destination TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    decision TEXT CHECK (decision IN ('approve', 'decline')),
    decided_ms INTEGER,
    decided_by TEXT,
    CHECK ((decision IS NULL) = (decided_ms IS NULL)),
    CHECK ((decision IS NULL) = (decided_by IS NULL))
);
CREATE UNIQUE INDEX device_request_pending ON device_requests(host_id) WHERE decision IS NULL;
