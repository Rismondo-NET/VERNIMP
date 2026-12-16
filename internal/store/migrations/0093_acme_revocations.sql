-- One irrevocable intent per leaf. A crash at any point after the commit
-- leaves unknown and cannot authorize a second CA request.
CREATE TABLE acme_revocations (
    version_id TEXT PRIMARY KEY NOT NULL REFERENCES versions(id),
    fingerprint TEXT NOT NULL UNIQUE,
    reason INTEGER NOT NULL CHECK (reason IN (0,1,3,4,5)),
    state TEXT NOT NULL CHECK (state IN ('unknown','revoked','rejected','not_sent')),
    requested_ms INTEGER NOT NULL,
    finished_ms INTEGER
);
