-- Explicit target in the primary key: NULL or an empty ID never grants root.
-- The companion FK is NULL only for the literal platform target.
-- Remove memberships explicitly: deleting a user must not bypass the last-admin guard.
CREATE TABLE tenant_members (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    target TEXT NOT NULL,
    tenant_id TEXT REFERENCES tenants(id) ON DELETE RESTRICT,
    role TEXT NOT NULL CHECK (role IN ('viewer','operator','admin','scoped','requester')),
    created_ms INTEGER NOT NULL,
    PRIMARY KEY (user_id,target),
    CHECK (tenant_id IS NULLIF(target,'platform') AND (target<>'platform' OR role='admin'))
);
CREATE INDEX tenant_members_by_target ON tenant_members(target,user_id);

CREATE TABLE tenant_role_mappings (
    target TEXT NOT NULL,
    tenant_id TEXT REFERENCES tenants(id) ON DELETE RESTRICT,
    source TEXT NOT NULL CHECK (source IN ('entra','ldap')),
    kind TEXT NOT NULL CHECK (kind='group' OR (kind='app_role' AND source='entra')),
    value TEXT NOT NULL CHECK (trim(value)<>''),
    role TEXT NOT NULL CHECK (role IN ('viewer','operator','admin','scoped','requester')),
    created_ms INTEGER NOT NULL,
    PRIMARY KEY (target,source,kind,value),
    CHECK (tenant_id IS NULLIF(target,'platform') AND (target<>'platform' OR role='admin'))
);

-- Retain verified app roles too, so removing a mapping can be evaluated without sign-in.
CREATE TABLE platform_verified_groups (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    source TEXT NOT NULL CHECK (source IN ('entra','ldap')),
    kind TEXT NOT NULL CHECK (kind='group' OR (kind='app_role' AND source='entra')),
    value TEXT NOT NULL CHECK (trim(value)<>''),
    verified_ms INTEGER NOT NULL,
    PRIMARY KEY (user_id,source,kind,value)
);
ALTER TABLE sessions ADD COLUMN active_tenant_id TEXT REFERENCES tenants(id) ON DELETE RESTRICT;
