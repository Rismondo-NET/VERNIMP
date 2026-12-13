ALTER TABLE users ADD COLUMN request_only INTEGER NOT NULL DEFAULT 0 CHECK (request_only IN (0,1));

CREATE TABLE certificate_requests (
    id TEXT PRIMARY KEY NOT NULL,
    requester_id TEXT NOT NULL REFERENCES users(id),
    team_id TEXT NOT NULL REFERENCES teams(id),
    kind TEXT NOT NULL CHECK (kind IN ('new_certificate','renew','revoke')),
    state TEXT NOT NULL CHECK (state IN ('submitted','approved','rejected','running','done','failed')),
    environment TEXT NOT NULL CHECK (environment IN ('lab','staging','production')),
    production INTEGER NOT NULL CHECK (production IN (0,1)),
    input TEXT NOT NULL,
    csr_der BLOB,
    reviewer_id TEXT REFERENCES users(id),
    acting_team_id TEXT REFERENCES teams(id),
    approval_id TEXT NOT NULL DEFAULT '',
    job_id TEXT NOT NULL DEFAULT '',
    result_version_id TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
);
CREATE INDEX requests_by_requester ON certificate_requests(requester_id, state, created_ms);
CREATE INDEX requests_by_team ON certificate_requests(team_id, state, created_ms);
CREATE INDEX requests_by_state ON certificate_requests(state, created_ms);

CREATE TABLE certificate_public_csrs (
    certificate_id TEXT PRIMARY KEY NOT NULL REFERENCES certificates(id),
    der BLOB NOT NULL
);
