-- Sign-in can use SAML as well as OpenID Connect. Existing configurations stay
-- OpenID Connect; the SAML entity ID and signing certificate are public values.
ALTER TABLE sign_in_settings ADD COLUMN protocol TEXT NOT NULL DEFAULT 'oidc' CHECK (protocol IN ('oidc','saml'));
ALTER TABLE sign_in_settings ADD COLUMN login_label TEXT NOT NULL DEFAULT '';
ALTER TABLE sign_in_settings ADD COLUMN saml_entity_id TEXT NOT NULL DEFAULT '';
ALTER TABLE sign_in_settings ADD COLUMN saml_signing_certificate TEXT NOT NULL DEFAULT '';
