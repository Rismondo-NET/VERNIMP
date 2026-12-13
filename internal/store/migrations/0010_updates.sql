CREATE TABLE platform_updates (
  one INTEGER PRIMARY KEY CHECK (one = 1),
  daily INTEGER NOT NULL DEFAULT 1 CHECK (daily IN (0, 1)),
  token_id TEXT REFERENCES secrets(id),
  candidate TEXT NOT NULL DEFAULT '',
  checked_ms INTEGER NOT NULL DEFAULT 0,
  next_ms INTEGER NOT NULL DEFAULT 0,
  failure TEXT NOT NULL DEFAULT '',
  request_id TEXT NOT NULL DEFAULT '',
  request_action TEXT NOT NULL DEFAULT '',
  request_ms INTEGER NOT NULL DEFAULT 0,
  observed_request TEXT NOT NULL DEFAULT ''
);
INSERT INTO platform_updates(one) VALUES (1);
