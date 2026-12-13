-- Automatic cleanup is opt-in. It never grants production authority.
ALTER TABLE policy ADD COLUMN cleanup_enabled INTEGER NOT NULL DEFAULT 0 CHECK(cleanup_enabled IN (0,1));
