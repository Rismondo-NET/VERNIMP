-- VERNIMP cannot revoke at an AD CS CA. An administrator records here that a
-- certificate of a device was revoked there, so that it renews nothing.
ALTER TABLE adcs_requests ADD COLUMN revoked_ms INTEGER;
