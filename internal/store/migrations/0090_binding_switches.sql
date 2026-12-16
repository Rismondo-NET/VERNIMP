-- A switch replaces a pairing, never a deployment snapshot. Only an
-- explicitly reviewed delivery can clear the initial scheduling hold.
CREATE TABLE binding_switches (
    binding_id TEXT PRIMARY KEY NOT NULL REFERENCES bindings(id) ON DELETE CASCADE,
    pending INTEGER NOT NULL DEFAULT 1 CHECK (pending IN (0, 1))
);
