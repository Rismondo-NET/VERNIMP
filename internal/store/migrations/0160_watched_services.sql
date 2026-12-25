-- A service that renews its certificate by itself is quiet until somebody chose
-- to watch it. watch=1 is that choice. Every other row says "handled elsewhere",
-- as before, also for such a service.
ALTER TABLE host_certificate_choices ADD COLUMN watch INTEGER NOT NULL DEFAULT 0
  CHECK (watch = 0 OR watch = 1 AND covers = 'service');
