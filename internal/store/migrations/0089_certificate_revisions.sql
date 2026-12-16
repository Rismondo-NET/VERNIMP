-- Links are historical. Neither side owns the other's versions or grants.
CREATE TABLE certificate_revisions (
    revision_id TEXT PRIMARY KEY NOT NULL REFERENCES certificates(id),
    original_id TEXT NOT NULL REFERENCES certificates(id),
    CHECK (revision_id <> original_id)
);
CREATE INDEX certificate_revisions_original ON certificate_revisions(original_id);
