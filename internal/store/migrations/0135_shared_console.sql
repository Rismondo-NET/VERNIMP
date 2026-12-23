-- What the platform says about the parts of the server that every tenant uses.
-- Only an installation with tenants writes these tables.

-- A binding by which a certificate of a tenant may reach the console, or by
-- which the key of such a certificate may reach another target. A platform
-- administrator made it or it existed when this version was installed. The row
-- is the authority of every unattended renewal and delivery through that
-- binding. It does not end with the account that granted it.
CREATE TABLE console_permits (
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    binding_id TEXT NOT NULL,
    certificate_id TEXT NOT NULL,
    console_name TEXT NOT NULL DEFAULT '',
    granted_by TEXT NOT NULL,
    granted_ms INTEGER NOT NULL CHECK (typeof(granted_ms)='integer'),
    PRIMARY KEY (tenant_id, binding_id)
);

-- Every key the console was served with, until its certificate ends. Nobody but
-- a platform administrator takes one of them out of the installation.
CREATE TABLE console_keys (
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    fingerprint TEXT NOT NULL,
    key_sha256 TEXT NOT NULL,
    not_after_ms INTEGER NOT NULL CHECK (typeof(not_after_ms)='integer'),
    first_ms INTEGER NOT NULL CHECK (typeof(first_ms)='integer'),
    PRIMARY KEY (tenant_id, fingerprint)
);

-- The names a tenant may have checked by the public validation listeners of the
-- server: single names, and domains with every name below them. A name without a
-- decision waits for a platform administrator. claims lists who else had the
-- name when it was allowed (console, tenant:<id>): the permission covers these
-- and nobody who comes later.
CREATE TABLE listener_names (
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    name TEXT NOT NULL CHECK (name<>'' AND name=lower(trim(name))),
    subdomains INTEGER NOT NULL CHECK (subdomains IN (0,1)),
    state TEXT NOT NULL CHECK (state='allowed' OR subdomains=0 AND state IN ('waiting','refused')),
    claims TEXT NOT NULL DEFAULT '',
    decided_by TEXT NOT NULL DEFAULT '',
    changed_ms INTEGER NOT NULL CHECK (typeof(changed_ms)='integer'),
    PRIMARY KEY (tenant_id, name, subdomains)
);

-- Existing console certificates and validated names were taken over once.
CREATE TABLE shared_console_adoption (
    singleton INTEGER PRIMARY KEY CHECK (singleton=1),
    adopted_ms INTEGER NOT NULL CHECK (typeof(adopted_ms)='integer')
);

-- Who asked for a job, read again before each of its steps.
CREATE INDEX audit_job_requests ON audit_log(object_id, seq)
    WHERE action IN ('job.submitted','job.retried');
