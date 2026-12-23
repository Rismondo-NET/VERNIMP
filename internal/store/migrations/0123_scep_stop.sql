-- After AD CS issued a certificate that a SCEP or EST profile does not allow,
-- the profile sends nothing more to the CA until an administrator lets it go on.
ALTER TABLE scep_profiles ADD COLUMN stopped_ms INTEGER;
