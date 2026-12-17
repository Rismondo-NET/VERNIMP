-- Cross-tenant CIDR overlap is checked under the store's write transaction.
CREATE TABLE tenant_networks (
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    environment TEXT NOT NULL CHECK (environment IN ('lab','staging','production')),
    purpose TEXT NOT NULL CHECK (purpose IN ('device','discovery','notification','heartbeat')),
    prefix TEXT NOT NULL CHECK (trim(prefix)<>''),
    created_ms INTEGER NOT NULL,
    PRIMARY KEY (tenant_id,environment,purpose,prefix)
);
