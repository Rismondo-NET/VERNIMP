-- Explicit target in the primary key: NULL or an empty ID never grants root.
-- The companion FK is NULL only for the literal platform target.
-- Remove memberships explicitly: deleting a user must not bypass the last-admin guard.
CREATE TABLE tenant_members (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT
        CHECK (typeof(user_id)='text' AND user_id=trim(user_id) AND user_id<>''),
    target TEXT NOT NULL CHECK (typeof(target)='text' AND target=trim(target) AND target<>''),
    tenant_id TEXT REFERENCES tenants(id) ON DELETE RESTRICT
        CHECK (tenant_id IS NULL OR (typeof(tenant_id)='text' AND tenant_id=trim(tenant_id) AND tenant_id<>'' AND lower(tenant_id)<>'platform')),
    role TEXT NOT NULL CHECK (role IN ('viewer','operator','admin','scoped','requester')),
    created_ms INTEGER NOT NULL CHECK (typeof(created_ms)='integer'),
    PRIMARY KEY (user_id,target),
    CHECK (tenant_id IS NULLIF(target,'platform') AND (target<>'platform' OR role='admin'))
);
CREATE INDEX tenant_members_by_target ON tenant_members(target,user_id);

CREATE TABLE tenant_role_mappings (
    target TEXT NOT NULL CHECK (typeof(target)='text' AND target=trim(target) AND target<>''),
    tenant_id TEXT REFERENCES tenants(id) ON DELETE RESTRICT
        CHECK (tenant_id IS NULL OR (typeof(tenant_id)='text' AND tenant_id=trim(tenant_id) AND tenant_id<>'' AND lower(tenant_id)<>'platform')),
    source TEXT NOT NULL CHECK (source IN ('entra','ldap')),
    kind TEXT NOT NULL CHECK (kind='group' OR (kind='app_role' AND source='entra')),
    value TEXT NOT NULL CHECK (typeof(value)='text' AND value=trim(value) AND value<>''),
    display_name TEXT NOT NULL CHECK (typeof(display_name)='text' AND display_name=trim(display_name) AND display_name<>''),
    role TEXT NOT NULL CHECK (role IN ('viewer','operator','admin','scoped','requester')),
    created_ms INTEGER NOT NULL CHECK (typeof(created_ms)='integer'),
    PRIMARY KEY (target,source,kind,value),
    CHECK (tenant_id IS NULLIF(target,'platform') AND (target<>'platform' OR role='admin'))
);

-- Retain verified app roles too, so removing a mapping can be evaluated without sign-in.
CREATE TABLE platform_verified_groups (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE
        CHECK (typeof(user_id)='text' AND user_id=trim(user_id) AND user_id<>''),
    source TEXT NOT NULL CHECK (source IN ('entra','ldap')),
    kind TEXT NOT NULL CHECK (kind='group' OR (kind='app_role' AND source='entra')),
    value TEXT NOT NULL CHECK (typeof(value)='text' AND value=trim(value) AND value<>''),
    verified_ms INTEGER NOT NULL CHECK (typeof(verified_ms)='integer'),
    PRIMARY KEY (user_id,source,kind,value)
);
ALTER TABLE sessions ADD COLUMN active_tenant_id TEXT REFERENCES tenants(id) ON DELETE RESTRICT
    CHECK (active_tenant_id IS NULL OR (typeof(active_tenant_id)='text' AND active_tenant_id=trim(active_tenant_id)
        AND active_tenant_id<>'' AND lower(active_tenant_id)<>'platform'));
