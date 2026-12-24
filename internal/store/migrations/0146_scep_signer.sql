-- A device may sign its first request with a temporary key instead of the one it
-- wants a certificate for. Windows does. This is the SHA-256 of that key, so that
-- the device can ask for the outcome later. Empty when it signed with the same key.
ALTER TABLE scep_requests ADD COLUMN signer_hash TEXT NOT NULL DEFAULT '';
