-- What a VERNIMP CA was allowed to issue, one row for each change. The current
-- policy stays in issuing_ca_profiles. A row never changes: approvals point to it.
CREATE TABLE issuing_ca_policy_versions (
  id TEXT NOT NULL PRIMARY KEY, -- the CA, a colon and the revision
  ca_profile_id TEXT NOT NULL REFERENCES issuing_ca_profiles(ca_profile_id),
  revision INTEGER NOT NULL CHECK (revision>0),
  policy TEXT NOT NULL,
  created_by TEXT NOT NULL DEFAULT '',
  created_ms INTEGER NOT NULL,
  UNIQUE (ca_profile_id,revision)
) STRICT;

INSERT INTO issuing_ca_policy_versions(id,ca_profile_id,revision,policy,created_ms)
  SELECT i.ca_profile_id||':1',i.ca_profile_id,1,json_remove(i.policy,'$.allowKerberosLogon'),p.created_ms
  FROM issuing_ca_profiles i JOIN ca_profiles p ON p.id=i.ca_profile_id;

-- Sign-in to Windows was the only thing that could be added to a CA so far.
INSERT INTO issuing_ca_policy_versions(id,ca_profile_id,revision,policy,created_by,created_ms)
  SELECT i.ca_profile_id||':2',i.ca_profile_id,2,i.policy,COALESCE(e.actor,''),COALESCE(e.ts_ms,p.created_ms)
  FROM issuing_ca_profiles i JOIN ca_profiles p ON p.id=i.ca_profile_id
  LEFT JOIN audit_log e ON e.seq=(SELECT MAX(seq) FROM audit_log WHERE action='ca_profile.template_logon_enabled' AND object_id=i.ca_profile_id)
  WHERE json_extract(i.policy,'$.allowKerberosLogon');

-- The policy that an approval was given under. It never covers more than that,
-- whatever the CA may issue later. Whether an approval from before knew about
-- the sign-in to Windows is not recorded, so none of them covers it.
ALTER TABLE approvals ADD COLUMN ca_policy TEXT NOT NULL DEFAULT '';

UPDATE approvals AS a SET ca_policy=v.id
FROM (SELECT b.id AS approval,COALESCE(NULLIF(b.ca_profile_id,''),
    (SELECT COALESCE(i.ca_profile_id,r.target_ca_profile_id) FROM ca_reissue_items i JOIN ca_reissues r ON r.id=i.reissue_id WHERE i.approval_id=b.id),
    (SELECT COALESCE(json_extract(NULLIF(json_extract(j.params,'$.change'),''),'$.caProfileId'),c.ca_profile_id) FROM jobs j JOIN certificates c ON c.id=j.subject_id
      WHERE j.kind='issue' AND (j.id=b.used_by OR j.id=(SELECT json_extract(o.value,'$.id') FROM json_each(b.objects) o WHERE json_extract(o.value,'$.type')='job')) ORDER BY j.id=b.used_by DESC LIMIT 1),
    (SELECT c.ca_profile_id FROM json_each(b.objects) o JOIN certificates c ON c.id=json_extract(o.value,'$.id') WHERE json_extract(o.value,'$.type')='certificate' LIMIT 1),
    (SELECT p.ca_id FROM json_each(b.objects) o JOIN acmes_profiles p ON p.id=json_extract(o.value,'$.id') WHERE json_extract(o.value,'$.type')='acme_profile' LIMIT 1),
    (SELECT p.ca_id FROM json_each(b.objects) o JOIN scep_profiles p ON p.id=json_extract(o.value,'$.id') WHERE json_extract(o.value,'$.type')='scep_profile' LIMIT 1),
    (SELECT json_extract(o.value,'$.id') FROM json_each(b.objects) o WHERE json_extract(o.value,'$.type')='ca_profile' LIMIT 1)) AS ca
  FROM (SELECT id,ca_profile_id,used_by,CASE WHEN json_valid(objects) AND json_type(objects)='array' THEN objects ELSE '[]' END AS objects FROM approvals) AS b) AS found
JOIN issuing_ca_policy_versions v ON v.ca_profile_id=found.ca AND v.revision=1
WHERE found.approval=a.id;
