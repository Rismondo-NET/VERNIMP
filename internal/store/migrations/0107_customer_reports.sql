-- Provider identity printed on customer reports. No row until it is saved.
CREATE TABLE report_provider (
    singleton INTEGER PRIMARY KEY CHECK (singleton=1),
    revision INTEGER NOT NULL,
    details TEXT NOT NULL CHECK (json_valid(details)),
    -- A validated image, re-encoded or rebuilt by the server. Base64.
    logo_type TEXT NOT NULL DEFAULT '' CHECK (logo_type IN ('','image/png','image/svg+xml')),
    logo TEXT NOT NULL DEFAULT '',
    CHECK ((logo_type='')=(logo=''))
);
-- One saved report per customer. A team that no longer exists must never widen
-- the report, so spec keeps its ID and generation refuses it.
CREATE TABLE customer_reports (
    id TEXT PRIMARY KEY NOT NULL,
    revision INTEGER NOT NULL,
    customer TEXT NOT NULL CHECK (customer<>''),
    spec TEXT NOT NULL CHECK (json_valid(spec)),
    -- Next scheduled email. NULL while delivery is off, which is the default.
    next_ms INTEGER,
    created_ms INTEGER NOT NULL
);
CREATE INDEX customer_reports_due ON customer_reports(next_ms) WHERE next_ms IS NOT NULL;
