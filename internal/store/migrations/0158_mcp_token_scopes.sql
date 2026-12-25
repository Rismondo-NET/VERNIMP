-- What each MCP token may do: a JSON list of permissions. A token without any
-- may use no tool. The marker before-scopes is written here and nowhere else:
-- a token from before this release keeps the tools it was made for.
ALTER TABLE mcp_tokens ADD COLUMN scopes TEXT NOT NULL DEFAULT '[]';
UPDATE mcp_tokens SET scopes='["before-scopes"]';
