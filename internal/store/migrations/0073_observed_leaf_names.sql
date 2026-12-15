-- Optional display text from the exact leaf observed by the TLS probe.
-- Leave older checks unknown. Do not copy names from the intended version.
ALTER TABLE observations ADD COLUMN served_names TEXT NOT NULL DEFAULT '';
