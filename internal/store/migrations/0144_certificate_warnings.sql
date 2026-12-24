-- What VERNIMP does not warn about, in more kinds than one certificate and one
-- computer: a service or an issuer, on one computer or on all of them.
--
-- host_id NULL stands for every computer. covers says what value is:
--   certificate  the SHA-256 fingerprint
--   computer     empty: everything on this computer
--   service      the key of the service in the inspection
--   issuer       the name of the issuer
CREATE TABLE host_certificate_choices_new (
  id TEXT NOT NULL PRIMARY KEY,
  host_id TEXT REFERENCES worker_hosts(id) ON DELETE CASCADE,
  covers TEXT NOT NULL CHECK (covers IN ('certificate','computer','service','issuer')),
  value TEXT NOT NULL CHECK (CASE covers
    WHEN 'certificate' THEN length(value) = 64 AND value NOT GLOB '*[^0-9a-f]*'
    WHEN 'computer' THEN value = '' AND host_id IS NOT NULL
    ELSE value <> '' END),
  actor TEXT NOT NULL,
  created_ms INTEGER NOT NULL
);
INSERT INTO host_certificate_choices_new(id,host_id,covers,value,actor,created_ms)
  SELECT 'choice_'||lower(hex(randomblob(16))),host_id,CASE fingerprint WHEN '' THEN 'computer' ELSE 'certificate' END,fingerprint,actor,created_ms FROM host_certificate_choices;
DROP TABLE host_certificate_choices;
ALTER TABLE host_certificate_choices_new RENAME TO host_certificate_choices;
CREATE UNIQUE INDEX host_certificate_choices_once ON host_certificate_choices(COALESCE(host_id,''),covers,value);
