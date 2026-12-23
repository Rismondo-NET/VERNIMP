-- The server settings changed in the console. saved holds one entry for each
-- changed setting with the start value it was changed from: the entry applies
-- only while the configuration file still has that value. trial holds a change
-- of the console address that nobody has confirmed yet, and reverted says why
-- the last trial ended without a confirmation. A tenant file has no row.
CREATE TABLE server_settings (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  revision INTEGER NOT NULL DEFAULT 0 CHECK (revision >= 0),
  saved TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(saved) AND length(saved) <= 1048576),
  trial TEXT NOT NULL DEFAULT '' CHECK (trial = '' OR (json_valid(trial) AND length(trial) <= 1048576)),
  reverted TEXT NOT NULL DEFAULT '' CHECK (reverted = '' OR (json_valid(reverted) AND length(reverted) <= 65536))
);
INSERT INTO server_settings(singleton)
  SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM database_role WHERE role = 'tenant');
