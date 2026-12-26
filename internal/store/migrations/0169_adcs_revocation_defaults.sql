-- Lists of Windows CAs are read by default. crl_seen names the newest issued
-- version, environment and trust anchors that were looked at, so that an idle
-- pass does not verify the chains again.
ALTER TABLE adcs_profiles ADD COLUMN crl_checks INTEGER NOT NULL DEFAULT 1 CHECK(crl_checks IN (0,1));
ALTER TABLE adcs_profiles ADD COLUMN crl_seen TEXT NOT NULL DEFAULT '';

-- address is the administrator's own one. Empty means that of the certificate.
-- uploaded says where the present result comes from. chosen is false for a row
-- that nobody asked for: its failures are shown, but raise no alert.
ALTER TABLE adcs_revocation_lists ADD COLUMN address TEXT NOT NULL DEFAULT '';
ALTER TABLE adcs_revocation_lists ADD COLUMN uploaded INTEGER NOT NULL DEFAULT 0 CHECK(uploaded IN (0,1));
ALTER TABLE adcs_revocation_lists ADD COLUMN chosen INTEGER NOT NULL DEFAULT 0 CHECK(chosen IN (0,1));
UPDATE adcs_revocation_lists SET chosen=1;

-- Somebody who switched the checks off stays off. A CA with one key on and
-- one off stays on, and the row of the other key stays off.
UPDATE adcs_profiles SET crl_checks=0 WHERE
    EXISTS (SELECT 1 FROM adcs_revocation_lists l WHERE l.ca_profile_id=adcs_profiles.ca_profile_id)
    AND NOT EXISTS (SELECT 1 FROM adcs_revocation_lists l WHERE l.ca_profile_id=adcs_profiles.ca_profile_id AND l.enabled=1);

-- From here on, switching off only stops reading, and the last signed result
-- counts until it expires. A result that was switched off before must not
-- come back to life.
UPDATE adcs_revocation_lists SET read_ms=NULL,published_ms=NULL,expires_ms=NULL,delta_ms=NULL,delta_expires_ms=NULL,failed_ms=NULL WHERE enabled=0;

DROP VIEW adcs_revocation_proofs;
CREATE VIEW adcs_revocation_proofs AS
SELECT version_id,ca_profile_id,reason,revoked_ms,list_number,NULL from_ms,NULL until_ms
FROM adcs_revocation_evidence WHERE reason IS NOT NULL
UNION ALL
SELECT e.version_id,e.ca_profile_id,6,e.delta_hold_ms,json_extract(l.checkpoint,'$.Delta.Number'),l.delta_ms,l.delta_expires_ms
FROM adcs_revocation_evidence e JOIN adcs_revocation_lists l USING(ca_profile_id,signer)
WHERE e.reason IS NULL AND e.delta_hold_ms IS NOT NULL AND l.delta_expires_ms IS NOT NULL
UNION ALL
SELECT e.version_id,e.ca_profile_id,6,e.base_hold_ms,json_extract(l.checkpoint,'$.Base.Number'),COALESCE(l.delta_expires_ms,l.published_ms),l.expires_ms
FROM adcs_revocation_evidence e JOIN adcs_revocation_lists l USING(ca_profile_id,signer)
WHERE e.reason IS NULL AND e.base_hold_ms IS NOT NULL AND l.expires_ms IS NOT NULL;
