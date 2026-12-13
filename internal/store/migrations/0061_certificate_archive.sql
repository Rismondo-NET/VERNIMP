-- Archived entries retain their versions, keys and complete history. A
-- restore is a separate operation from resuming automated renewal.
ALTER TABLE certificates ADD COLUMN archived INTEGER NOT NULL DEFAULT 0
    CHECK (archived IN (0, 1) AND (archived = 0 OR paused = 1));
