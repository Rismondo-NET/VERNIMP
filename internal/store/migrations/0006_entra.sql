-- Fixed-host connection options contain no credentials. Only the public
-- certificate is stored here; its private key is sealed by the keystore.
ALTER TABLE connection_profiles ADD COLUMN connection_config TEXT NOT NULL DEFAULT '{}';
ALTER TABLE connection_profiles ADD COLUMN credential_certificate_pem TEXT NOT NULL DEFAULT '';
