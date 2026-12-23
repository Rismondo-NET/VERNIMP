-- What a person agreed to lose at a place: the certificate it had before the
-- first delivery, where VERNIMP has no key to bring it back. JSON, or empty if
-- nobody was asked. It ends when VERNIMP's own certificate is in the place.
ALTER TABLE bindings ADD COLUMN replaced TEXT NOT NULL DEFAULT '';
