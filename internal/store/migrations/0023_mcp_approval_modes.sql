ALTER TABLE mcp_settings ADD COLUMN lab_approval_required INTEGER NOT NULL DEFAULT 1 CHECK (lab_approval_required IN (0, 1));
ALTER TABLE mcp_settings ADD COLUMN production_approval_required INTEGER NOT NULL DEFAULT 1 CHECK (production_approval_required IN (0, 1));

ALTER TABLE approvals ADD COLUMN auto INTEGER NOT NULL DEFAULT 0 CHECK (auto IN (0, 1));
ALTER TABLE approvals ADD COLUMN via TEXT NOT NULL DEFAULT '' CHECK (via IN ('', 'mcp'));
