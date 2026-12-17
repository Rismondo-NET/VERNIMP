-- A vault.Sealed envelope for a 32-byte KEK. Both boxes include nonce and tag.
-- Keep old versions for retained archives. Never cascade away key material.
CREATE TABLE tenant_keys (
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT
        CHECK (typeof(tenant_id)='text' AND tenant_id=trim(tenant_id) AND tenant_id<>'' AND lower(tenant_id)<>'platform'),
    version INTEGER NOT NULL CHECK (typeof(version)='integer' AND version BETWEEN 1 AND 4294967295),
    wrapping_version INTEGER NOT NULL CHECK (typeof(wrapping_version)='integer' AND wrapping_version BETWEEN 1 AND 4294967295),
    wrapped_dek BLOB NOT NULL CHECK (typeof(wrapped_dek)='blob' AND length(wrapped_dek)=60),
    ciphertext BLOB NOT NULL CHECK (typeof(ciphertext)='blob' AND length(ciphertext)=60),
    state TEXT NOT NULL CHECK (state IN ('active','retained')),
    created_ms INTEGER NOT NULL CHECK (typeof(created_ms)='integer'),
    recovery_ms INTEGER CHECK (recovery_ms IS NULL OR (typeof(recovery_ms)='integer' AND recovery_ms>=created_ms)),
    PRIMARY KEY (tenant_id,version)
);
CREATE UNIQUE INDEX one_active_tenant_key ON tenant_keys(tenant_id) WHERE state='active';
