-- Choosing order/install confirmation in an existing session does not opt
-- anyone into standing renewal approval. Only a new sign-in can do that.
ALTER TABLE sessions ADD COLUMN renewal_confirm INTEGER NOT NULL DEFAULT 0 CHECK (renewal_confirm IN (0,1));

CREATE TRIGGER sessions_clear_renewal_on_user_change
AFTER UPDATE OF role, disabled, team_only, request_only, idp_tenant, idp_subject, password_hash ON users
WHEN OLD.role <> NEW.role OR OLD.disabled <> NEW.disabled OR OLD.team_only <> NEW.team_only
  OR OLD.request_only <> NEW.request_only OR OLD.idp_tenant <> NEW.idp_tenant
  OR OLD.idp_subject <> NEW.idp_subject OR OLD.password_hash <> NEW.password_hash
BEGIN
  UPDATE sessions SET renewal_confirm=0 WHERE user_id=NEW.id AND renewal_confirm=1;
END;
