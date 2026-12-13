-- Older tests cannot identify the administrator who proved access. Keep the
-- active sign-in and both credentials. A pending activation needs a new test.
ALTER TABLE sign_in_settings ADD COLUMN tested_subject TEXT NOT NULL DEFAULT '';
UPDATE sign_in_settings SET tested_secret_id='', tested_redirect_uri='', tested_ms=NULL;

-- A test can precede the first sign-in and creation of a local account, so
-- match the directory identity. Re-enabling it cannot revive the old test.
CREATE TRIGGER sign_in_clear_test_on_disable
AFTER UPDATE OF disabled ON users
WHEN NEW.disabled=1 AND NEW.idp_subject<>''
BEGIN
  UPDATE sign_in_settings
  SET tested_subject='', tested_secret_id='', tested_redirect_uri='', tested_ms=NULL
  WHERE tenant_id=NEW.idp_tenant AND tested_subject=NEW.idp_subject;
END;
