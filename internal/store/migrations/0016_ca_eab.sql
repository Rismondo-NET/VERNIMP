-- External Account Binding (RFC 8555 section 7.3.4) and the catalogue row a CA
-- profile was made from. The key ID is not a secret; the HMAC key is a sealed
-- secret and only its id is stored here. All are empty for existing profiles.
ALTER TABLE ca_profiles ADD COLUMN catalogue_id TEXT NOT NULL DEFAULT '';
ALTER TABLE ca_profiles ADD COLUMN eab_kid TEXT NOT NULL DEFAULT '';
ALTER TABLE ca_profiles ADD COLUMN eab_hmac_secret_id TEXT NOT NULL DEFAULT '';
-- Set while the profile is rejected because the CA refused the EAB credential,
-- as opposed to any other refusal: only another credential helps then.
ALTER TABLE ca_profiles ADD COLUMN eab_refused INTEGER NOT NULL DEFAULT 0;
