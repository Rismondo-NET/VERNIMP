-- Earlier observations have no recorded leaf expiry. Do not infer it from
-- the version a delivery was trying to install.
ALTER TABLE observations ADD COLUMN served_not_after_ms INTEGER;
