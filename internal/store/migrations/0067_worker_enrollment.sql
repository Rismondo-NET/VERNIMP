-- A reusable code permits requests only. The code itself is disclosed once.
-- Revocation and restore discard the digest but preserve the audit reference.
CREATE TABLE worker_bulk_codes (
    id TEXT PRIMARY KEY,
    digest TEXT UNIQUE CHECK (digest IS NULL OR length(digest)=64),
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    environment TEXT NOT NULL CHECK (environment IN ('lab','staging','production')),
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER CHECK (expires_ms IS NULL OR expires_ms > created_ms),
    revoked_ms INTEGER,
    uses INTEGER NOT NULL DEFAULT 0 CHECK (uses >= 0),
    CHECK ((digest IS NULL) = (revoked_ms IS NOT NULL))
);

ALTER TABLE worker_hosts ADD COLUMN enrollment_method TEXT NOT NULL DEFAULT ''
    CHECK (enrollment_method IN ('','bulk','adoption'));
ALTER TABLE worker_hosts ADD COLUMN bulk_code_id TEXT REFERENCES worker_bulk_codes(id)
    CHECK ((bulk_code_id IS NOT NULL) = (enrollment_method='bulk'));
CREATE INDEX worker_pending_requests ON worker_hosts(enrollment_method, created_ms, address)
    WHERE state='pending';
