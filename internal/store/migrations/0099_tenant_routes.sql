-- Use binary digests even for public IDs. Routes select a cell, never grant access.
CREATE TABLE tenant_routes (
    kind TEXT NOT NULL CHECK (kind IN ('agent_host','enrollment_code','bulk_code',
        'enrollment_receipt','device_code','mcp_token','metrics_token','acme_profile','issuing_ca')),
    digest BLOB NOT NULL CHECK (typeof(digest)='blob' AND length(digest)=32),
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    created_ms INTEGER NOT NULL,
    PRIMARY KEY (kind,digest)
);
CREATE INDEX tenant_routes_by_tenant ON tenant_routes(tenant_id,kind);
-- The enrollment endpoint receives one code, not a caller-selected code kind.
CREATE UNIQUE INDEX enrollment_route ON tenant_routes(digest) WHERE kind IN ('enrollment_code','bulk_code');
