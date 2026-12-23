-- LDAP sign-in of one tenant. The row is on the platform, because sessions,
-- identities and role mappings are there: one transaction checks them all, and
-- a restored tenant cannot bring back a directory that was switched off since.
-- directory_id is random and part of the identity of every account of this
-- directory. A directory that is removed and set up again is another one.
CREATE TABLE tenant_ldap_sign_in (
    tenant_id TEXT PRIMARY KEY NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    directory_id TEXT NOT NULL UNIQUE CHECK (typeof(directory_id)='text' AND directory_id<>'' AND directory_id=lower(trim(directory_id))),
    version INTEGER NOT NULL,
    config TEXT NOT NULL,
    bind_secret_id TEXT NOT NULL DEFAULT '',
    active INTEGER NOT NULL DEFAULT 0 CHECK (active IN (0,1)),
    session_minutes INTEGER NOT NULL CHECK (session_minutes BETWEEN 5 AND 720),
    tested_ms INTEGER
);

-- What the platform took away and every tenant concerned still has to follow,
-- and what a tenant's own journal says about its directory. Both databases are
-- compared by it (tenant_catch_up.go).
CREATE INDEX audit_tenant_catch_up ON audit_log(seq)
    WHERE action IN ('user.access_withdrawn','sign_in.configured','sign_in.activated','sign_in.deactivated','sign_in.removed');

-- A directory that was removed and set up again counted from 1 before. Its
-- version now follows every version in the log, so that a page of the removed
-- one never fits it.
UPDATE ldap_sign_in SET version=version+(SELECT coalesce(max(json_extract(detail,'$.configVersion')),0) FROM audit_log
    WHERE action IN ('sign_in.configured','sign_in.activated','sign_in.deactivated','sign_in.removed') AND json_extract(detail,'$.method')='ldap');
