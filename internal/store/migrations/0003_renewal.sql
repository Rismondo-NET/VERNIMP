-- The old default and an explicitly entered 30 were stored identically.
UPDATE certificates SET renew_before_days=0 WHERE renew_before_days=30;

ALTER TABLE policy ADD COLUMN approval_notice_days INTEGER NOT NULL DEFAULT 7 CHECK (approval_notice_days BETWEEN 1 AND 30);
ALTER TABLE approvals ADD COLUMN superseded_by TEXT NOT NULL DEFAULT '';
ALTER TABLE alerts ADD COLUMN renewal_evidence TEXT NOT NULL DEFAULT '{}';

CREATE TABLE renewal_info (
  version_id TEXT PRIMARY KEY REFERENCES versions(id) ON DELETE CASCADE,
  next_read_ms INTEGER NOT NULL,
  read_ms INTEGER,
  window_start_ms INTEGER,
  window_end_ms INTEGER,
  pick_ms INTEGER,
  problem TEXT NOT NULL DEFAULT ''
);
