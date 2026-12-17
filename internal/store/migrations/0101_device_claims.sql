CREATE TABLE device_claims (
    identity_mac BLOB PRIMARY KEY NOT NULL CHECK (typeof(identity_mac)='blob' AND length(identity_mac)=32),
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT
        CHECK (typeof(tenant_id)='text' AND tenant_id=trim(tenant_id) AND tenant_id<>'' AND lower(tenant_id)<>'platform'),
    created_ms INTEGER NOT NULL CHECK (typeof(created_ms)='integer')
);
CREATE INDEX device_claims_by_tenant ON device_claims(tenant_id);
