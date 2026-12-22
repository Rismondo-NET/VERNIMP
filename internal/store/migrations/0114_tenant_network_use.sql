-- A network can be assigned for hosts with an agent only (agent), and the DNS
-- servers of a tenant's ACME validation are assigned one by one (resolver).
CREATE TABLE tenant_networks_next (
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT
        CHECK (typeof(tenant_id)='text' AND tenant_id=trim(tenant_id) AND tenant_id<>'' AND lower(tenant_id)<>'platform'),
    environment TEXT NOT NULL,
    purpose TEXT NOT NULL CHECK (purpose IN ('device','agent','discovery','notification','heartbeat','resolver')),
    prefix TEXT NOT NULL CHECK (typeof(prefix)='text' AND prefix=trim(prefix) AND prefix<>''),
    created_ms INTEGER NOT NULL CHECK (typeof(created_ms)='integer'),
    PRIMARY KEY (tenant_id,environment,purpose,prefix),
    CHECK ((purpose IN ('device','agent') AND environment IN ('lab','staging','production')) OR
           (purpose NOT IN ('device','agent') AND environment=''))
);
INSERT INTO tenant_networks_next SELECT tenant_id,environment,purpose,prefix,created_ms FROM tenant_networks;
DROP TABLE tenant_networks;
ALTER TABLE tenant_networks_next RENAME TO tenant_networks;
