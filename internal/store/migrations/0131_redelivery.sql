-- Automatic deliveries that ended in a verified rollback are tried again with
-- growing waits. The switch and the limit belong to the renewal policy. Only a
-- delivery that was started with this version takes part: its job carries a
-- mark, so rollbacks that lie in the past start nothing after an update.
ALTER TABLE policy ADD COLUMN redelivery INTEGER NOT NULL DEFAULT 1 CHECK (redelivery IN (0,1));
ALTER TABLE policy ADD COLUMN redelivery_attempts INTEGER NOT NULL DEFAULT 10 CHECK (redelivery_attempts BETWEEN 1 AND 30);

-- These private keys are known to be compromised, by the SHA-256 of the public
-- key. No version that has one is delivered any more, and an alert stays open
-- until each version of the certificate that has it is revoked or expired.
-- Taking the mark back deletes the row. The audit log keeps both.
CREATE TABLE leaked_keys (
  certificate_id TEXT NOT NULL REFERENCES certificates(id),
  key_sha256 TEXT NOT NULL,
  reported_ms INTEGER NOT NULL,
  reported_by TEXT NOT NULL,
  PRIMARY KEY (certificate_id,key_sha256)
);
