-- The link points across files, not at this file's registry or instance.
CREATE TABLE database_role (
    singleton INTEGER PRIMARY KEY CHECK (singleton=1),
    role TEXT NOT NULL CHECK (role IN ('combined','platform','tenant')),
    tenant_id TEXT,
    platform_instance_id TEXT,
    preparing INTEGER NOT NULL DEFAULT 0 CHECK (typeof(preparing)='integer' AND preparing IN (0,1) AND (preparing=0 OR role='platform')),
    CHECK ((role='tenant' AND typeof(tenant_id)='text' AND tenant_id=trim(tenant_id) AND tenant_id<>'' AND lower(tenant_id)<>'platform'
            AND typeof(platform_instance_id)='text' AND platform_instance_id=trim(platform_instance_id) AND platform_instance_id<>'')
        OR (role<>'tenant' AND tenant_id IS NULL AND platform_instance_id IS NULL))
);
INSERT INTO database_role(singleton,role) VALUES(1,'combined');
