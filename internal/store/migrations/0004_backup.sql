ALTER TABLE policy ADD COLUMN backup_max_age_days INTEGER NOT NULL DEFAULT 7 CHECK (backup_max_age_days BETWEEN 0 AND 3650);

CREATE INDEX audit_backup_history ON audit_log(object_id, seq DESC)
  WHERE action='backup.created' AND object_type='instance';
