-- When an administrator retired a CA or DNS profile, NULL while it can be used.
-- A retired profile has no credential any more. It stays for the history.
ALTER TABLE ca_profiles ADD COLUMN retired_ms INTEGER;
ALTER TABLE dns_profiles ADD COLUMN retired_ms INTEGER;

-- Certificates from a CSR, ACME, SCEP or EST were named "host (certificate ID)".
-- They are now called by their first name, with the next free number when it
-- is taken.
-- A name an active approval was given for stays.
CREATE TEMP TABLE enrolled_names AS
SELECT id,base,row_number() OVER (PARTITION BY base ORDER BY created_ms,id) AS n,
  EXISTS(SELECT 1 FROM certificates t WHERE t.name=g.base) AS taken,
  (SELECT max(1,COALESCE(max(CAST(substr(t.name,length(g.base)+3) AS INTEGER)),1)) FROM certificates t
    WHERE t.name>=g.base||' (' AND t.name<g.base||' )') AS top
FROM (SELECT id,created_ms,json_extract(names,'$[0]') AS base FROM certificates c
  WHERE name=json_extract(names,'$[0]')||' ('||id||')'
  AND NOT EXISTS(SELECT 1 FROM approvals a WHERE a.certificate_id=c.id AND a.state='active')) g;
UPDATE OR IGNORE certificates SET name=(SELECT CASE WHEN n+taken=1 THEN base ELSE base||' ('||(top+n+taken-1)||')' END FROM enrolled_names e WHERE e.id=certificates.id)
WHERE id IN (SELECT id FROM enrolled_names);
DROP TABLE enrolled_names;
