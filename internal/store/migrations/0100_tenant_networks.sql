-- Cross-tenant CIDR overlap is checked under the store's write transaction.
CREATE TABLE tenant_networks (
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT
        CHECK (typeof(tenant_id)='text' AND tenant_id=trim(tenant_id) AND tenant_id<>'' AND lower(tenant_id)<>'platform'),
    environment TEXT NOT NULL,
    purpose TEXT NOT NULL CHECK (purpose IN ('device','discovery','notification','heartbeat')),
    prefix TEXT NOT NULL CHECK (typeof(prefix)='text' AND prefix=trim(prefix) AND prefix<>''),
    created_ms INTEGER NOT NULL CHECK (typeof(created_ms)='integer'),
    PRIMARY KEY (tenant_id,environment,purpose,prefix),
    CHECK ((purpose='device' AND environment IN ('lab','staging','production')) OR
           (purpose<>'device' AND environment=''))
);
