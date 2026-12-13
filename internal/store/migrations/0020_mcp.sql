CREATE TABLE mcp_settings (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    mcp_enabled INTEGER NOT NULL CHECK (mcp_enabled IN (0, 1))
);
INSERT INTO mcp_settings(singleton, mcp_enabled) VALUES (1, 0);

CREATE TABLE mcp_tokens (
    id TEXT PRIMARY KEY NOT NULL,
    token_hash BLOB UNIQUE NOT NULL CHECK (length(token_hash) = 32),
    name TEXT NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id),
    created_by TEXT NOT NULL REFERENCES users(id),
    created_ms INTEGER NOT NULL,
    last_used_ms INTEGER,
    expires_ms INTEGER,
    revoked_ms INTEGER,
    revoked_reason TEXT NOT NULL DEFAULT '' CHECK (revoked_reason IN ('', 'manual', 'restore', 'account'))
);
CREATE INDEX mcp_tokens_user ON mcp_tokens(user_id, created_ms);
