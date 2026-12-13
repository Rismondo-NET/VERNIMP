ALTER TABLE sessions ADD COLUMN confirmed_ms INTEGER;
ALTER TABLE sessions ADD COLUMN confirmed_role TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN confirmed_method TEXT NOT NULL DEFAULT '';

CREATE TRIGGER sessions_clear_confirmation_on_role_change
AFTER UPDATE OF role, disabled ON users
WHEN OLD.role <> NEW.role OR OLD.disabled <> NEW.disabled
BEGIN
  UPDATE sessions SET confirmed_ms=NULL, confirmed_role='', confirmed_method='' WHERE user_id=NEW.id;
END;
