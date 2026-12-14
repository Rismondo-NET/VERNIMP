-- Consent to adopt or confirm a pending host is its own sign-in choice.
-- Consent to orders and updates (order_install_confirm) never implies it,
-- and sessions from before this migration have not given it.
ALTER TABLE sessions ADD COLUMN host_adoption_confirm INTEGER NOT NULL DEFAULT 0 CHECK (host_adoption_confirm IN (0,1));

CREATE TRIGGER sessions_clear_host_adoption_on_user_change
AFTER UPDATE OF role, disabled, team_only, request_only, idp_tenant, idp_subject, password_hash ON users
WHEN OLD.role <> NEW.role OR OLD.disabled <> NEW.disabled OR OLD.team_only <> NEW.team_only
  OR OLD.request_only <> NEW.request_only OR OLD.idp_tenant <> NEW.idp_tenant
  OR OLD.idp_subject <> NEW.idp_subject OR OLD.password_hash <> NEW.password_hash
BEGIN
  UPDATE sessions SET host_adoption_confirm=0 WHERE user_id=NEW.id AND host_adoption_confirm=1;
END;
