-- Keep the original place states as evidence. Supersession releases ownership
-- without rewriting the plan, observations, or the job that ran.
ALTER TABLE deployments ADD COLUMN superseded_by TEXT NOT NULL DEFAULT '';
ALTER TABLE deployment_bindings ADD COLUMN superseded_by TEXT NOT NULL DEFAULT '';
