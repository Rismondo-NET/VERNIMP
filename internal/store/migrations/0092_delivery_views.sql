-- The certificate history needs the leading column. The latest attempt and
-- per-binding plan use both equalities, then walk created_ms and rowid backwards.
CREATE INDEX deployments_by_certificate_consumer ON deployments(certificate_id, consumer_id, created_ms);
