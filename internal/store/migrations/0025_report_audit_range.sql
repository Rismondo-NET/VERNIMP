-- Bound time-range exports without scanning the full audit history.
CREATE INDEX audit_log_by_time ON audit_log(ts_ms);
