ALTER TABLE users ADD COLUMN directory_verified_ms INTEGER;
ALTER TABLE mcp_settings ADD COLUMN directory_verification_days INTEGER NOT NULL DEFAULT 7
    CHECK (directory_verification_days BETWEEN 1 AND 30);
