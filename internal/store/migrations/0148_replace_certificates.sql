-- Replacing many certificates no longer starts at one CA only. ca_profile_id
-- NULL is a selection of certificates from any CA, target_ca_profile_id NULL
-- leaves every certificate at its own CA. Only a rebuild can drop NOT NULL.
CREATE TABLE ca_reissues_new (
    id TEXT PRIMARY KEY,
    ca_profile_id TEXT REFERENCES ca_profiles(id),
    target_ca_profile_id TEXT REFERENCES ca_profiles(id),
    key_policy TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('running','paused','stopped','finished')),
    note TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    run INTEGER NOT NULL DEFAULT 1, -- counts up with every resume
    finished_ms INTEGER
);
INSERT INTO ca_reissues_new(id,ca_profile_id,target_ca_profile_id,key_policy,state,note,actor,created_ms,run,finished_ms)
    SELECT id,ca_profile_id,target_ca_profile_id,key_policy,state,note,actor,created_ms,run,finished_ms FROM ca_reissues ORDER BY rowid;

CREATE TABLE ca_reissue_items_new (
    id TEXT PRIMARY KEY,
    reissue_id TEXT NOT NULL REFERENCES ca_reissues_new(id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    certificate_id TEXT NOT NULL REFERENCES certificates(id),
    version_id TEXT NOT NULL,
    review TEXT NOT NULL,
    approval_id TEXT NOT NULL DEFAULT '',
    job_id TEXT NOT NULL DEFAULT '',
    ca_profile_id TEXT REFERENCES ca_profiles(id), -- the CA of the order
    forgiven INTEGER NOT NULL DEFAULT 0, -- a failed order no longer counts against its CA
    state TEXT NOT NULL CHECK (state IN ('waiting','ordered','renewed','skipped','stopped')),
    reason TEXT NOT NULL DEFAULT '',
    UNIQUE (reissue_id, certificate_id)
);
-- Until now only the failures of the current run of an open reissue counted.
INSERT INTO ca_reissue_items_new(id,reissue_id,position,certificate_id,version_id,review,approval_id,job_id,ca_profile_id,forgiven,state,reason)
    SELECT i.id,i.reissue_id,i.position,i.certificate_id,i.version_id,i.review,i.approval_id,i.job_id,
        CASE i.state WHEN 'ordered' THEN r.target_ca_profile_id END,
        i.state='ordered' AND NOT (r.state IN ('running','paused') AND i.run=r.run),i.state,i.reason
    FROM ca_reissue_items i JOIN ca_reissues r ON r.id=i.reissue_id ORDER BY i.rowid;

-- The items go first: dropping a table deletes its rows, and that cascades.
DROP TABLE ca_reissue_items;
DROP TABLE ca_reissues;
ALTER TABLE ca_reissues_new RENAME TO ca_reissues;
ALTER TABLE ca_reissue_items_new RENAME TO ca_reissue_items;
CREATE UNIQUE INDEX ca_reissues_open ON ca_reissues(ca_profile_id) WHERE state IN ('running','paused');
CREATE INDEX ca_reissue_items_certificate ON ca_reissue_items(certificate_id);
