CREATE TABLE service_apply_journal (
    seq INTEGER PRIMARY KEY,
    intent_id TEXT NOT NULL UNIQUE,
    job_id TEXT NOT NULL REFERENCES jobs(id),
    binding_id TEXT NOT NULL,
    selection TEXT NOT NULL,
    prior_evidence TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL CHECK (state IN ('intended', 'applied', 'confirmed', 'restart', 'superseded')),
    intended_ms INTEGER NOT NULL,
    decided_ms INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX service_apply_job_binding ON service_apply_journal (job_id, binding_id, seq DESC);
