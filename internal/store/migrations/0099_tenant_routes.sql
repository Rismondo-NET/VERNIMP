-- Use binary digests even for public IDs. Routes select a cell, never grant access.
CREATE TABLE tenant_routes (
    kind TEXT NOT NULL CHECK (kind IN ('agent_host','enrollment_code','bulk_code',
        'enrollment_receipt','device_code','mcp_token','metrics_token','acme_profile','issuing_ca')),
    digest BLOB NOT NULL CHECK (typeof(digest)='blob' AND length(digest)=32),
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT
        CHECK (typeof(tenant_id)='text' AND tenant_id=trim(tenant_id) AND tenant_id<>'' AND lower(tenant_id)<>'platform'),
    created_ms INTEGER NOT NULL CHECK (typeof(created_ms)='integer'),
    PRIMARY KEY (kind,digest)
);
CREATE INDEX tenant_routes_by_tenant ON tenant_routes(tenant_id,kind);
-- The enrollment endpoint receives one code, not a caller-selected code kind.
CREATE UNIQUE INDEX enrollment_route ON tenant_routes(digest) WHERE kind IN ('enrollment_code','bulk_code');
