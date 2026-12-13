CREATE TABLE setup_guide (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  fresh INTEGER NOT NULL CHECK (fresh IN (0, 1)),
  shown INTEGER NOT NULL DEFAULT 0 CHECK (shown IN (0, 1)),
  step TEXT NOT NULL DEFAULT 'welcome',
  steps_json TEXT NOT NULL DEFAULT '{}',
  version INTEGER NOT NULL DEFAULT 0 CHECK (version >= 0),
  finished INTEGER NOT NULL DEFAULT 0 CHECK (finished IN (0, 1)),
  updated_by TEXT,
  updated_ms INTEGER
);

-- An installation that already completed bootstrap must opt in after upgrading.
INSERT INTO setup_guide (id, fresh)
VALUES (1, NOT EXISTS (SELECT 1 FROM users) AND
           NOT EXISTS (SELECT 1 FROM bootstrap WHERE used_ms IS NOT NULL));
