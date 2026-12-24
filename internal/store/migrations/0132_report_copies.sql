-- What somebody wrote for one report and one period, in the language of the
-- report. covers holds the keys of the interruptions that the cause explains.
CREATE TABLE customer_report_notes (
    report_id TEXT NOT NULL REFERENCES customer_reports(id) ON DELETE CASCADE,
    period TEXT NOT NULL,
    language TEXT NOT NULL,
    cause TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL DEFAULT '',
    covers TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(covers)),
    PRIMARY KEY (report_id,period,language)
);
-- What the readers of this report call a service of a certificate. service is the
-- name in the report. Other reports on the same certificate do not show it.
CREATE TABLE customer_report_labels (
    report_id TEXT NOT NULL REFERENCES customer_reports(id) ON DELETE CASCADE,
    certificate_id TEXT NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
    service TEXT NOT NULL,
    language TEXT NOT NULL,
    label TEXT NOT NULL CHECK (label<>''),
    PRIMARY KEY (report_id,certificate_id,service,language)
);
-- One row for each sending of a report. It stays as the receipt that this period
-- was sent when the copy is deleted. The copy is written before anything
-- leaves, and the outbox sends exactly these bytes. The message in the outbox
-- has the event ID 'customer-report:' and this ID.
CREATE TABLE customer_report_sends (
    id TEXT PRIMARY KEY NOT NULL,
    report_id TEXT NOT NULL REFERENCES customer_reports(id) ON DELETE CASCADE,
    period TEXT NOT NULL,
    -- due: to be written. held: an interruption has no explanation. queued:
    -- handed to the outbox. failed: it certainly did not leave.
    state TEXT NOT NULL CHECK (state IN ('due','held','queued','sent','unknown','failed','cancelled')),
    test INTEGER NOT NULL DEFAULT 0 CHECK (test IN (0,1)),
    actor TEXT NOT NULL,
    -- The customer and selection it was made for, and a digest of the
    -- definition, sender, explanation and names it was made from.
    made_for TEXT NOT NULL DEFAULT '',
    basis TEXT NOT NULL DEFAULT '',
    recipients TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(recipients)),
    subject TEXT NOT NULL DEFAULT '',
    body TEXT NOT NULL DEFAULT '',
    html TEXT NOT NULL DEFAULT '',
    reply_to TEXT NOT NULL DEFAULT '',
    -- Numbers for the list: interruptions, second attempts, requests.
    finding TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(finding)),
    reason TEXT NOT NULL DEFAULT '',
    -- The address that the mail server refused.
    refused TEXT NOT NULL DEFAULT '',
    tries INTEGER NOT NULL DEFAULT 0,
    next_ms INTEGER,
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
);
CREATE INDEX customer_report_sends_report ON customer_report_sends(report_id,period);
CREATE INDEX customer_report_sends_due ON customer_report_sends(next_ms) WHERE state='due';
-- The files of a copy. A page is the document for the console, not attached.
CREATE TABLE customer_report_files (
    send_id TEXT NOT NULL REFERENCES customer_report_sends(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('pdf','csv','page')),
    name TEXT NOT NULL,
    data BLOB NOT NULL,
    PRIMARY KEY (send_id,kind)
);
-- How long copies stay after they were sent. NULL keeps them without limit.
-- Without a row the server's default applies.
CREATE TABLE customer_report_policy (
    singleton INTEGER PRIMARY KEY CHECK (singleton=1),
    keep_days INTEGER CHECK (keep_days BETWEEN 1 AND 36500)
);

-- What was sent before has a state but no copy. What still waited is written
-- anew, so that it carries the new document.
INSERT INTO customer_report_sends(id,report_id,period,state,actor,reason,next_ms,created_ms,updated_ms)
    SELECT 'crs_'||o.id, r.id, json_extract(o.payload,'$.customer_report.period'),
        CASE o.state WHEN 'sent' THEN 'sent' WHEN 'parked' THEN 'failed' WHEN 'pending' THEN 'due' WHEN 'retrying' THEN 'due' ELSE 'unknown' END,
        'system', COALESCE(json_extract(o.result,'$.cause.summary'),''),
        CASE WHEN o.state IN ('pending','retrying') THEN o.created_ms END, o.created_ms, o.updated_ms
    FROM notification_outbox o JOIN customer_reports r ON r.id=json_extract(o.payload,'$.customer_report.id')
    WHERE o.event='customer_report' AND o.state<>'cancelled';
UPDATE notification_outbox SET state='cancelled',next_ms=NULL,
    result='{"state":"cancelled","steps":[],"cause":{"code":"notification_route_changed","severity":"info","summary":"The report is written again in its new form."}}'
    WHERE event='customer_report' AND state IN ('pending','retrying');
-- An unknown one is no longer repeated from the outbox.
UPDATE notification_outbox SET next_ms=NULL WHERE event='customer_report';

-- The remark printed on every report becomes the message of the next one. No
-- clock is read here: the period follows from the next date, or from the last
-- recorded event for a report that nobody receives. A report leaves at 08:00 in
-- its own zone. Six hours later, UTC has the same day everywhere from UTC-9 to
-- UTC+14, so the month is the one that the scheduler uses.
INSERT INTO customer_report_notes(report_id,period,language,message)
    SELECT id, CASE WHEN json_extract(spec,'$.delivery.frequency')='quarterly'
        THEN strftime('%Y',last,'unixepoch')||'-Q'||((CAST(strftime('%m',last,'unixepoch') AS INTEGER)+2)/3)
        ELSE strftime('%Y-%m',last,'unixepoch') END, json_extract(spec,'$.language'), trim(json_extract(spec,'$.remarks'))
    FROM (SELECT id,spec,unixepoch(COALESCE(next_ms+21600000,(SELECT MAX(ts_ms) FROM audit_log),created_ms)/1000,'unixepoch','start of month','-1 day') AS last FROM customer_reports)
    WHERE trim(COALESCE(json_extract(spec,'$.remarks'),''))<>'';
UPDATE customer_reports SET spec=json_remove(spec,'$.remarks');
