-- An agent that waits for its next step asks several times a second whether a
-- job of its connection is due. Without this index each time reads every due job.
CREATE INDEX jobs_by_lock ON jobs(lock_key, state, next_run_ms);
