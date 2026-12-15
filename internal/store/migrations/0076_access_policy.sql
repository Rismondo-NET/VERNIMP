-- Preserve account references and reserve names after permanent retirement.
ALTER TABLE users ADD COLUMN retired INTEGER NOT NULL DEFAULT 0
  CHECK(retired=0 OR (retired=1 AND disabled=1 AND password_hash='' AND idp_subject=''));

-- Console choices may narrow the installation policy. Defaults retain it.
CREATE TABLE access_policy (
  singleton INTEGER PRIMARY KEY CHECK(singleton=1),
  revision INTEGER NOT NULL DEFAULT 1,
  requests_disabled INTEGER NOT NULL DEFAULT 0 CHECK(requests_disabled IN (0,1)),
  grants_disabled INTEGER NOT NULL DEFAULT 0 CHECK(grants_disabled IN (0,1)),
  adoption_disabled INTEGER NOT NULL DEFAULT 0 CHECK(adoption_disabled IN (0,1)),
  unassigned_disabled INTEGER NOT NULL DEFAULT 0 CHECK(unassigned_disabled IN (0,1))
);
INSERT INTO access_policy(singleton) VALUES(1);
