-- agent_root: whose root the agent of this host uses, as it said in its last
-- poll. 'own' is its tenant's. Empty: a version that knows only the
-- installation's. 'ready' and the causes: it knows both and has not changed.
ALTER TABLE worker_hosts ADD COLUMN agent_root TEXT NOT NULL DEFAULT '';
-- Until then a computer with the key of this host gets a new identity although
-- its own is outdated. Set by an administrator, ended by the first use.
ALTER TABLE worker_hosts ADD COLUMN identity_open_ms INTEGER NOT NULL DEFAULT 0;
-- When a computer with the key of this host last showed an older or unknown
-- identity.
ALTER TABLE worker_hosts ADD COLUMN identity_copied_ms INTEGER NOT NULL DEFAULT 0;
-- How far the clock of the host is ahead of this server's, negative when it is
-- behind, as its agent said last. 0 also while it has not said it.
ALTER TABLE worker_hosts ADD COLUMN clock_off_ms INTEGER NOT NULL DEFAULT 0;
