-- Age, not a count: archives can age out even after the last backup. NULL never prunes.
ALTER TABLE tenants ADD COLUMN backup_retention_days INTEGER CHECK (backup_retention_days IS NULL OR
    (typeof(backup_retention_days)='integer' AND backup_retention_days>0));

CREATE TABLE backup_sets (
    id TEXT PRIMARY KEY NOT NULL CHECK (trim(id)<>''),
    state TEXT NOT NULL CHECK (state IN ('pending','complete','incomplete')),
    created_ms INTEGER NOT NULL,
    finished_ms INTEGER CHECK (finished_ms>=created_ms),
    CHECK ((state='pending')=(finished_ms IS NULL))
);
CREATE TABLE backup_set_members (
    set_id TEXT NOT NULL REFERENCES backup_sets(id) ON DELETE CASCADE,
    target TEXT NOT NULL,
    tenant_id TEXT REFERENCES tenants(id) ON DELETE RESTRICT,
    state TEXT NOT NULL CHECK (state IN ('pending','success','failed')),
    archive TEXT,
    sha256 BLOB,
    finished_ms INTEGER,
    PRIMARY KEY (set_id,target),
    CHECK (tenant_id IS NULLIF(target,'platform')),
    CHECK ((state='pending')=(finished_ms IS NULL)),
    CHECK ((state='success' AND archive IS NOT NULL AND trim(archive)<>'' AND
            typeof(sha256)='blob' AND length(sha256)=32) OR
           (state<>'success' AND archive IS NULL AND sha256 IS NULL))
);
CREATE INDEX backup_members_by_target ON backup_set_members(target,finished_ms);
