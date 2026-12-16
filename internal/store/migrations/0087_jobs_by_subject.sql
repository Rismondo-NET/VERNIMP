-- Subject history and latest-job lookups read one kind in reverse rowid order.
CREATE INDEX jobs_by_subject ON jobs(kind, subject_id);
