-- What a channel was told, or may have been told, about each silent computer:
-- when it was last told of a failure and of an end, and whether it still waits
-- for the end. host_id has no foreign key. The end of a removed computer is
-- still sent.
CREATE TABLE notification_silence (
  channel_id TEXT NOT NULL REFERENCES notification_channels(id),
  host_id TEXT NOT NULL,
  told_ms INTEGER NOT NULL,
  ended_ms INTEGER NOT NULL DEFAULT 0,
  open INTEGER NOT NULL CHECK (open IN (0,1)),
  PRIMARY KEY(channel_id,host_id)
);
-- What was sent before the upgrade. Until a shared message is settled, only the
-- message itself knows what became of its members. A channel still waits for the
-- end if the silence lasts, or if the end is in the outbox. That end must belong
-- to the failure that was told: to the latest silence, or to one before it that
-- ended before the latest began. Anything else counts for the hourly limits and
-- is deleted with the next message.
INSERT INTO notification_silence(channel_id,host_id,told_ms,ended_ms,open)
WITH told AS MATERIALIZED (
  SELECT id,updated_ms,CASE WHEN instr(event_id,'group:')=1 AND route_rule<>'' THEN route_rule ELSE '{}' END AS route
  FROM notification_outbox
  WHERE event IN ('failure','resolved') AND (state IN ('sent','unknown') OR unknown_repeats>0) AND json_extract(payload,'$.cause.code')='host_silent'
), message(id,ms) AS (
  SELECT id,updated_ms FROM told
  UNION ALL SELECT j.value,updated_ms FROM told,json_each(told.route,'$.members') j
), waiting AS MATERIALIZED (
  SELECT channel_id,json_extract(payload,'$.object.id') AS host_id,created_ms AS ms FROM notification_outbox
  WHERE event='resolved' AND state IN ('pending','retrying') AND json_extract(payload,'$.cause.code')='host_silent'
)
SELECT o.channel_id,json_extract(o.payload,'$.object.id'),
  max(iif(o.event='failure',message.ms,0)),max(iif(o.event='resolved',message.ms,0)),
  max(coalesce(o.event='failure' AND a.state='open' AND o.created_ms>=a.opened_ms,0))
    OR (max(w.host_id IS NOT NULL) AND max(iif(o.event='failure',o.created_ms,0))>max(iif(o.event='resolved',o.created_ms,0))
      AND (max(iif(o.event='failure',o.created_ms,0))>=coalesce(max(a.opened_ms),0)
        OR max(iif(w.ms<a.opened_ms,w.ms,0))>=max(iif(o.event='failure',o.created_ms,0))))
FROM message
JOIN notification_outbox o ON o.id=message.id AND json_extract(o.payload,'$.object.type')='worker_host'
JOIN notification_channels c ON c.id=o.channel_id AND c.deleted=0
LEFT JOIN alerts a ON a.object_type='worker_host' AND a.object_id=json_extract(o.payload,'$.object.id') AND a.condition='host_silent'
LEFT JOIN waiting w ON w.channel_id=o.channel_id AND w.host_id=json_extract(o.payload,'$.object.id')
GROUP BY 1,2;
