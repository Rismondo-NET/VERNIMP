-- The link points across files, not at this file's registry or instance.
CREATE TABLE database_role (
    singleton INTEGER PRIMARY KEY CHECK (singleton=1),
    role TEXT NOT NULL CHECK (role IN ('combined','platform','tenant')),
    tenant_id TEXT,
    platform_instance_id TEXT,
    preparing INTEGER NOT NULL DEFAULT 0 CHECK (preparing IN (0,1) AND (preparing=0 OR role='platform')),
    CHECK ((role='tenant' AND tenant_id IS NOT NULL AND trim(tenant_id) NOT IN ('','platform')
            AND platform_instance_id IS NOT NULL AND trim(platform_instance_id)<>'')
        OR (role<>'tenant' AND tenant_id IS NULL AND platform_instance_id IS NULL))
);
INSERT INTO database_role(singleton,role) VALUES(1,'combined');
