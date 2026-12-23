-- How long a sign-in or a confirmation counts for further approvals in the same
-- session. Empty: one hour, and in a tenant as long as the installation allows.
-- The columns order_install_confirm, renewal_confirm and host_adoption_confirm
-- of sessions are no longer used.
ALTER TABLE policy ADD COLUMN confirm_again TEXT NOT NULL DEFAULT '' CHECK (confirm_again IN ('','always','15m','1h','8h','session'));
