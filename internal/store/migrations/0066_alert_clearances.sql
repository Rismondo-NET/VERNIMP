-- Polling can increment occurrences and updated_ms even when nothing
-- changed. A close and a reopen can also share the same clock tick.
ALTER TABLE alerts ADD COLUMN clear_revision INTEGER NOT NULL DEFAULT 0;
CREATE TRIGGER alerts_advance_clear_revision
AFTER UPDATE OF state,message,renewal_evidence ON alerts
WHEN NEW.state<>OLD.state OR NEW.message<>OLD.message OR NEW.renewal_evidence<>OLD.renewal_evidence
BEGIN
    UPDATE alerts SET clear_revision=clear_revision+1 WHERE id=NEW.id;
END;

-- One receipt per reader and alert. The operational state remains unchanged.
CREATE TABLE alert_clearances (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    alert_id TEXT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    revision TEXT NOT NULL CHECK(length(revision)=64),
    PRIMARY KEY (user_id, alert_id)
) WITHOUT ROWID;
