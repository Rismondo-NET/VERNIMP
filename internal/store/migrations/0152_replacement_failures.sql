-- How many orders of a replacement failed in a row at a CA profile is counted
-- when an order ends, in the order in which they end. It was read from the state
-- that the jobs have now, so that one retried job ended the hold of a CA. From
-- five on nothing but a person sets the count back: ForgiveReissueFailures.
-- A failed job that is parked for a person did not fail twice.
CREATE INDEX ca_reissue_items_job ON ca_reissue_items(job_id);
ALTER TABLE ca_profiles ADD COLUMN replace_failures INTEGER NOT NULL DEFAULT 0;

-- What a replacement in progress has counted so far stays.
WITH ended AS (
    SELECT i.ca_profile_id AS ca, j.state='succeeded' AS good, ROW_NUMBER() OVER (ORDER BY j.updated_ms,j.rowid) AS n
    FROM ca_reissue_items i JOIN jobs j ON j.id=i.job_id
    WHERE i.state='ordered' AND i.forgiven=0 AND j.state IN ('succeeded','failed','needs_attention')
)
UPDATE ca_profiles SET replace_failures=(SELECT COUNT(*) FROM ended WHERE ca=ca_profiles.id
    AND n>COALESCE((SELECT MAX(n) FROM ended WHERE ca=ca_profiles.id AND good),0));

ALTER TABLE ca_reissue_items DROP COLUMN forgiven;

CREATE TRIGGER ca_reissue_order_ended AFTER UPDATE OF state ON jobs
WHEN OLD.state IN ('queued','running') AND NEW.state IN ('succeeded','failed','needs_attention')
BEGIN
    UPDATE ca_profiles SET replace_failures=CASE
        WHEN NEW.state<>'succeeded' THEN replace_failures+1
        WHEN replace_failures<5 THEN 0
        ELSE replace_failures END
    WHERE id IN (SELECT ca_profile_id FROM ca_reissue_items WHERE job_id=NEW.id);
END;
