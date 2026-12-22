-- The renewal time of every certificate without its own days: the share of the
-- lifetime that is left, in percent. NULL follows the CA, or two thirds of the
-- lifetime. The bounds are those of automatic timing.
ALTER TABLE policy ADD COLUMN renewal_share INTEGER CHECK (renewal_share BETWEEN 17 AND 66);

-- A changed default makes many certificates due at once. Their orders are
-- spread: this version is not ordered under the default before this time.
ALTER TABLE versions ADD COLUMN renewal_hold_ms INTEGER;

-- The CA that issued a version, once its certificate moved to another CA. NULL
-- is the CA of the certificate.
ALTER TABLE versions ADD COLUMN ca_profile_id TEXT REFERENCES ca_profiles(id);

-- The key type of a version, once its certificate was given another one. NULL
-- is the key type of the certificate.
ALTER TABLE versions ADD COLUMN key_policy TEXT;

-- A reissue of many certificates of one CA. A certificate takes the new CA and
-- key in the transaction that places its order, so one that waits is unchanged.
CREATE TABLE ca_reissues (
    id TEXT PRIMARY KEY,
    ca_profile_id TEXT NOT NULL REFERENCES ca_profiles(id),
    target_ca_profile_id TEXT NOT NULL REFERENCES ca_profiles(id),
    key_policy TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('running','paused','stopped','finished')),
    note TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    run INTEGER NOT NULL DEFAULT 1, -- counts up with every resume
    finished_ms INTEGER
);
CREATE UNIQUE INDEX ca_reissues_open ON ca_reissues(ca_profile_id) WHERE state IN ('running','paused');

CREATE TABLE ca_reissue_items (
    id TEXT PRIMARY KEY,
    reissue_id TEXT NOT NULL REFERENCES ca_reissues(id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    certificate_id TEXT NOT NULL REFERENCES certificates(id),
    version_id TEXT NOT NULL,
    review TEXT NOT NULL,
    approval_id TEXT NOT NULL DEFAULT '',
    job_id TEXT NOT NULL DEFAULT '',
    run INTEGER NOT NULL DEFAULT 0, -- the run that placed the order
    state TEXT NOT NULL CHECK (state IN ('waiting','ordered','renewed','skipped','stopped')),
    reason TEXT NOT NULL DEFAULT '',
    UNIQUE (reissue_id, certificate_id)
);
