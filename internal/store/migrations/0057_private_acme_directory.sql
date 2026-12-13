-- Never redirect an existing public account to a newly configured private
-- issuer or let a private profile fall back to a public address.
CREATE TABLE private_acme_profiles (
  ca_profile_id TEXT PRIMARY KEY NOT NULL REFERENCES ca_profiles(id)
);
