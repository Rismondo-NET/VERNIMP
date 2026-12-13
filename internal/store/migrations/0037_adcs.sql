-- Extend the issuer registry while preserving every existing profile's source.
-- MONITOR's 0038 can already be installed when the runner fills this gap.
-- Replace only the source column so the rest of the table and its references survive.
ALTER TABLE ca_profiles ADD COLUMN issuer_source TEXT NOT NULL DEFAULT 'acme'
    CHECK (issuer_source IN ('acme','vernimp','manual','adcs-agent'));
UPDATE ca_profiles SET issuer_source=source;
ALTER TABLE ca_profiles DROP COLUMN source;
ALTER TABLE ca_profiles RENAME COLUMN issuer_source TO source;

CREATE TABLE adcs_profiles (
    ca_profile_id TEXT PRIMARY KEY REFERENCES ca_profiles(id),
    host_id TEXT NOT NULL REFERENCES worker_hosts(id),
    ca_config TEXT NOT NULL,
    template TEXT NOT NULL,
    allowed_names TEXT NOT NULL,
    allowed_suffixes TEXT NOT NULL,
    renewal_days INTEGER NOT NULL CHECK(renewal_days BETWEEN 0 AND 3650),
    allow_client_auth INTEGER NOT NULL DEFAULT 0 CHECK(allow_client_auth IN (0,1)),
    enrollment_revision INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE adcs_requests (
    job_id TEXT PRIMARY KEY REFERENCES jobs(id),
    ca_profile_id TEXT NOT NULL REFERENCES adcs_profiles(ca_profile_id),
    key_secret_id TEXT NOT NULL,
    csr_der BLOB NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('submitting','unknown','pending','parked','denied','issued','refused','failed')),
    request_id INTEGER NOT NULL DEFAULT 0 CHECK(request_id BETWEEN 0 AND 2147483647),
    operator_request_id INTEGER NOT NULL DEFAULT 0 CHECK(operator_request_id IN (0,1)),
    poll INTEGER NOT NULL DEFAULT 0,
    deadline_ms INTEGER NOT NULL,
    submitted_ms INTEGER NOT NULL,
    checked_ms INTEGER,
    enrollment_revision INTEGER NOT NULL DEFAULT 1,
    disposition TEXT NOT NULL DEFAULT '',
    resubmit_approval_id TEXT NOT NULL DEFAULT '',
    restore_audit_seq INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX adcs_requests_by_profile ON adcs_requests(ca_profile_id);
CREATE INDEX audit_adcs_restore_history ON audit_log(seq) WHERE action='backup.restored';
