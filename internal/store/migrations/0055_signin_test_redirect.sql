-- A previous test cannot prove a redirect that was never recorded.
-- Existing active sign-in and the recovery account remain available.
ALTER TABLE sign_in_settings ADD COLUMN tested_redirect_uri TEXT NOT NULL DEFAULT '';
