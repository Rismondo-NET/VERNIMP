-- One explicit choice per request. Historical IDs deliberately do not
-- prevent removing a pairing or retiring a destination. Never backfill by
-- name, host, recency or the current certificate of a consumer.
CREATE TABLE request_links (
    request_id TEXT PRIMARY KEY NOT NULL,
    certificate_id TEXT NOT NULL,
    consumer_id TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    binding_id TEXT NOT NULL DEFAULT '',
    issue_job_id TEXT NOT NULL DEFAULT '',
    version_id TEXT NOT NULL DEFAULT '',
    deployment_id TEXT NOT NULL DEFAULT ''
);
CREATE INDEX request_links_certificate ON request_links(certificate_id, consumer_id);
CREATE INDEX request_links_issue ON request_links(issue_job_id) WHERE issue_job_id <> '';
CREATE UNIQUE INDEX request_links_binding ON request_links(binding_id) WHERE binding_id <> '';

-- Internal issuers use a job ID as the order ID. ACME stores the
-- corresponding order separately. Keep the link in the issuance transaction.
CREATE TRIGGER request_issued AFTER INSERT ON versions BEGIN
    UPDATE request_links SET version_id=NEW.id
    WHERE certificate_id=NEW.certificate_id AND version_id='' AND issue_job_id<>''
      AND (issue_job_id=NEW.order_id OR issue_job_id=(
        SELECT job_id FROM acme_orders WHERE id=NEW.order_id AND certificate_id=NEW.certificate_id));
END;

-- Each row describes only the selected binding in the admitted delivery.
-- A historical "verified" flag alone does not establish a live match.
CREATE VIEW request_progress AS
SELECT l.*,
 CASE
  WHEN c.id IS NULL OR c.connection_profile_id IS NOT l.connection_id
    OR (l.binding_id<>'' AND b.id IS NULL) THEN 'changed'
  WHEN l.deployment_id<>'' THEN
   CASE
    WHEN d.id IS NULL OR d.superseded_by<>'' OR p.superseded_by<>''
      OR EXISTS(SELECT 1 FROM retired_deliveries WHERE id=d.id) THEN 'changed'
    WHEN d.state IN ('failed','needs_attention','rolling_back','rolled_back','superseded')
      OR dj.state IN ('failed','needs_attention','cancelled') THEN 'blocked'
    WHEN p.state IN ('restoring','restored') OR
      (p.configured_read_ms IS NOT NULL AND p.configured_fp<>'' AND p.configured_fp<>v.fingerprint) THEN 'blocked'
    WHEN p.state='verified' AND v.fingerprint<>'' AND json_array_length(p.endpoints)>0
      AND NOT EXISTS (
        SELECT 1 FROM json_each(p.endpoints) ep
        WHERE NOT COALESCE((
          SELECT o.purpose='deploy' AND o.error='' AND o.fingerprint_match=1
           AND o.expected_fp=v.fingerprint AND o.served_leaf_fp=v.fingerprint
           AND o.checked_ms>=COALESCE(p.configured_read_ms,0)
          FROM observations o WHERE o.deployment_id=d.id AND o.binding_id=l.binding_id
           AND o.host=json_extract(ep.value,'$.host') AND o.port=json_extract(ep.value,'$.port')
           AND o.sni IN (json_extract(ep.value,'$.sni'),
            COALESCE(NULLIF(json_extract(ep.value,'$.sni'),''),json_extract(ep.value,'$.host')))
          ORDER BY o.rowid DESC LIMIT 1),0)
      ) THEN 'verified'
    WHEN p.state IN ('bound','verified') AND p.configured_read_ms IS NOT NULL
      AND p.configured_fp=v.fingerprint AND v.fingerprint<>'' AND COALESCE(json_array_length(p.endpoints),0)=0 THEN 'readback'
    WHEN p.state IN ('bound','verified') THEN 'bound'
    WHEN d.state='succeeded' THEN 'changed'
    ELSE 'sending' END
  WHEN l.issue_job_id<>'' AND (j.id IS NULL OR (j.state='succeeded' AND l.version_id='')) THEN 'changed'
  WHEN j.state IN ('failed','needs_attention','cancelled') THEN 'blocked'
  WHEN l.issue_job_id<>'' AND j.state IN ('running','queued') THEN 'issuing'
  WHEN l.version_id<>'' AND v.id IS NULL THEN 'changed'
  WHEN l.binding_id<>'' THEN 'paired'
  WHEN l.version_id<>'' THEN 'issued'
  ELSE 'defined' END AS progress
FROM request_links l
LEFT JOIN consumers c ON c.id=l.consumer_id
LEFT JOIN bindings b ON b.id=l.binding_id AND b.certificate_id=l.certificate_id
 AND b.consumer_id=l.consumer_id AND b.connection_profile_id=l.connection_id
LEFT JOIN jobs j ON j.id=l.issue_job_id AND j.subject_id=l.certificate_id
LEFT JOIN versions v ON v.id=l.version_id AND v.certificate_id=l.certificate_id
LEFT JOIN deployments d ON d.id=l.deployment_id AND d.certificate_id=l.certificate_id
 AND d.consumer_id=l.consumer_id AND d.version_id=v.id AND d.mode='deploy'
LEFT JOIN jobs dj ON dj.id=d.job_id
LEFT JOIN deployment_bindings p ON p.deployment_id=d.id AND p.binding_id=b.id;
