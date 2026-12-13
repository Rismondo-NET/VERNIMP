-- The policy revision is independent of the write-only token and check results.
ALTER TABLE platform_updates ADD COLUMN policy_revision TEXT NOT NULL DEFAULT '';
UPDATE platform_updates SET policy_revision=lower(hex(randomblob(16))) WHERE one=1;
