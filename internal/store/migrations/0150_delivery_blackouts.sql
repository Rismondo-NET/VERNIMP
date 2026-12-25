-- Periods in which VERNIMP starts no delivery by itself, for chosen systems or
-- for every system. all_systems is a choice of its own: a period for one system
-- never becomes one for all of them when that system is removed.
CREATE TABLE delivery_blackouts (
  blackout_id TEXT NOT NULL PRIMARY KEY,
  name TEXT NOT NULL CHECK (name <> ''),
  reason TEXT NOT NULL CHECK (reason <> ''),
  starts_ms INTEGER NOT NULL,
  ends_ms INTEGER NOT NULL CHECK (ends_ms > starts_ms),
  time_zone TEXT NOT NULL,
  all_systems INTEGER NOT NULL CHECK (all_systems IN (0,1)),
  revision INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE delivery_blackout_consumers (
  blackout_id TEXT NOT NULL REFERENCES delivery_blackouts(blackout_id) ON DELETE CASCADE,
  consumer_id TEXT NOT NULL REFERENCES consumers(id) ON DELETE CASCADE,
  PRIMARY KEY (blackout_id, consumer_id)
);
CREATE INDEX delivery_blackout_consumers_consumer ON delivery_blackout_consumers(consumer_id);
