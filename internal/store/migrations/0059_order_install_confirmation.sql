-- Granted only at interactive sign-in. Existing sessions remain unchanged.
ALTER TABLE sessions ADD COLUMN order_install_confirm INTEGER NOT NULL DEFAULT 0 CHECK (order_install_confirm IN (0,1));

CREATE TRIGGER sessions_clear_order_install_on_user_change
AFTER UPDATE OF role, disabled, team_only, request_only, idp_tenant, idp_subject, password_hash ON users
WHEN OLD.role <> NEW.role OR OLD.disabled <> NEW.disabled OR OLD.team_only <> NEW.team_only
  OR OLD.request_only <> NEW.request_only OR OLD.idp_tenant <> NEW.idp_tenant
  OR OLD.idp_subject <> NEW.idp_subject OR OLD.password_hash <> NEW.password_hash
BEGIN
  UPDATE sessions SET order_install_confirm=0 WHERE user_id=NEW.id AND order_install_confirm=1;
END;
