-- The agent hostname remains the identity used for enrollment, matching and LDAPS.
ALTER TABLE worker_hosts ADD COLUMN display_name TEXT NOT NULL DEFAULT '';
