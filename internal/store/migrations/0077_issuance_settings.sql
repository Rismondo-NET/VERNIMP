-- Overrides refer only to endpoints trusted for the same purpose by this host.
CREATE TABLE issuance_settings (
    singleton INTEGER PRIMARY KEY CHECK (singleton=1),
    version INTEGER NOT NULL DEFAULT 0,
    defaults_hash TEXT NOT NULL DEFAULT '',
    selection TEXT NOT NULL DEFAULT ''
);
INSERT INTO issuance_settings(singleton) VALUES(1);
CREATE INDEX dns_profile_test_history ON audit_log(object_id,action)
    WHERE object_type='dns_profile' AND action IN ('dns_profile.test.started','dns_profile.test.finished');
