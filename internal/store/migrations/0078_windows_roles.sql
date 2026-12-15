-- Empty policy preserves the existing host rules. A dash explicitly disables every service role.
ALTER TABLE worker_hosts ADD COLUMN windows_roles TEXT NOT NULL DEFAULT '';
ALTER TABLE worker_hosts ADD COLUMN windows_role_report TEXT NOT NULL DEFAULT '';
