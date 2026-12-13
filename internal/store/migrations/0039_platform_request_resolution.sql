ALTER TABLE platform_updates ADD COLUMN request_version TEXT NOT NULL DEFAULT '';
ALTER TABLE platform_updates ADD COLUMN request_resolution TEXT NOT NULL DEFAULT '';
ALTER TABLE platform_updates ADD COLUMN request_installed_version TEXT NOT NULL DEFAULT '';
ALTER TABLE platform_updates ADD COLUMN request_resolved_ms INTEGER NOT NULL DEFAULT 0;
