-- Optional browser link for agents. The server rechecks the full origin
-- against its current console listener and certificates before advertising it.
CREATE TABLE agent_console_address (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  selected_url TEXT NOT NULL DEFAULT '' CHECK (length(selected_url) <= 512),
  server_url TEXT NOT NULL DEFAULT '' CHECK (length(server_url) <= 512),
  saved_default TEXT NOT NULL DEFAULT '' CHECK (length(saved_default) <= 512),
  version INTEGER NOT NULL DEFAULT 0 CHECK (version >= 0)
);
INSERT INTO agent_console_address(singleton) VALUES (1);
