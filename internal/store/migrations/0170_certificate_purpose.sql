-- What the certificate of a version can be used for, read from the certificate.
-- NULL has not been read yet: the scheduler fills older versions in small steps,
-- and whoever asks earlier reads the certificate itself.
ALTER TABLE versions ADD COLUMN purpose TEXT;
CREATE INDEX versions_without_purpose ON versions(id) WHERE purpose IS NULL;
