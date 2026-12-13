ALTER TABLE deployment_bindings ADD COLUMN factory_rollback TEXT NOT NULL DEFAULT '';
ALTER TABLE deployment_bindings ADD COLUMN lossy_baseline_fp TEXT;
