-- Legacy catalog observations have no recorded source. Keep their history,
-- but require a new check before offering the configured repository's release.
ALTER TABLE platform_updates ADD COLUMN check_repository TEXT NOT NULL DEFAULT '';
