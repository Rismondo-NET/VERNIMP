-- One review and independent base/delta high-water marks per CA subject and key.
CREATE TABLE adcs_revocation_lists (
    ca_profile_id TEXT NOT NULL REFERENCES adcs_profiles(ca_profile_id) ON DELETE CASCADE,
    signer TEXT NOT NULL,
    base_review TEXT NOT NULL,
    review TEXT NOT NULL,
    enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
    ticket TEXT NOT NULL UNIQUE,
    due_ms INTEGER NOT NULL,
    started_ms INTEGER NOT NULL,
    read_ms INTEGER,
    published_ms INTEGER,
    expires_ms INTEGER,
    delta_ms INTEGER,
    delta_expires_ms INTEGER,
    failed_ms INTEGER,
    problem TEXT NOT NULL DEFAULT '',
    checkpoint TEXT NOT NULL DEFAULT '{}',
    freshest TEXT NOT NULL DEFAULT '[]',
    lower_candidate TEXT NOT NULL DEFAULT 'null',
    accepted_lower TEXT NOT NULL DEFAULT 'null',
    PRIMARY KEY (ca_profile_id, signer)
);

-- Never store unrelated serial numbers. A permanent proof belongs to the
-- immutable version. The first reason, date and number are historical proof.
-- The effective reason can escalate for renewal checks. Holds, absences and
-- ambiguous removals in a full list follow the snapshots.
CREATE TABLE adcs_revocation_evidence (
    version_id TEXT PRIMARY KEY REFERENCES versions(id) ON DELETE CASCADE,
    ca_profile_id TEXT NOT NULL,
    signer TEXT NOT NULL,
    first_reason INTEGER,
    reason INTEGER,
    revoked_ms INTEGER,
    list_number TEXT,
    base_hold_ms INTEGER,
    delta_hold_ms INTEGER,
    base_unknown INTEGER NOT NULL CHECK(base_unknown IN (0,1)),
    CHECK((reason IS NULL AND first_reason IS NULL) OR
          (reason IS NOT NULL AND first_reason IS NOT NULL AND reason NOT IN (6,8) AND
           first_reason NOT IN (6,8) AND revoked_ms IS NOT NULL AND list_number IS NOT NULL))
);
CREATE INDEX adcs_evidence_by_issuer ON adcs_revocation_evidence(ca_profile_id, signer);

-- Join once on version_id. Permanent proof has no time limit. For a hold
-- apply from_ms <= the injected clock < until_ms. Once a delta expires the
-- base alone applies again until its own expiry.
CREATE VIEW adcs_revocation_proofs AS
SELECT version_id,ca_profile_id,reason,revoked_ms,list_number,NULL from_ms,NULL until_ms
FROM adcs_revocation_evidence WHERE reason IS NOT NULL
UNION ALL
SELECT e.version_id,e.ca_profile_id,6,e.delta_hold_ms,json_extract(l.checkpoint,'$.Delta.Number'),l.delta_ms,l.delta_expires_ms
FROM adcs_revocation_evidence e JOIN adcs_revocation_lists l USING(ca_profile_id,signer)
WHERE e.reason IS NULL AND e.delta_hold_ms IS NOT NULL AND l.enabled=1 AND l.delta_expires_ms IS NOT NULL
UNION ALL
SELECT e.version_id,e.ca_profile_id,6,e.base_hold_ms,json_extract(l.checkpoint,'$.Base.Number'),COALESCE(l.delta_expires_ms,l.published_ms),l.expires_ms
FROM adcs_revocation_evidence e JOIN adcs_revocation_lists l USING(ca_profile_id,signer)
WHERE e.reason IS NULL AND e.base_hold_ms IS NOT NULL AND l.enabled=1 AND l.expires_ms IS NOT NULL;
