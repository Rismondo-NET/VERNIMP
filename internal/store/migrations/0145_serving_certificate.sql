-- serving: this certificate was the last answer of its place on the network.
-- What was found before is not known to be served. The next check says it.
ALTER TABLE discovery_sightings ADD COLUMN serving INTEGER NOT NULL DEFAULT 0 CHECK (serving IN (0,1));
