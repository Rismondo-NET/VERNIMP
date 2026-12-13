-- Grace periods only govern when the operator should review a retired leaf.
-- No historical import is retroactively attributed to VERNIMP.
ALTER TABLE policy ADD COLUMN retention_grace_days INTEGER NOT NULL DEFAULT 14
    CHECK (retention_grace_days BETWEEN 1 AND 365);
ALTER TABLE deployments ADD COLUMN import_origin TEXT NOT NULL DEFAULT 'unknown'
    CHECK (import_origin IN ('unknown','created','agent_managed'));
