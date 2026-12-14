-- A code-free adoption request from a source address that belongs to no
-- configured environment waits as "unassigned". Its environment column holds
-- 'production' as a fail-closed placeholder until an administrator chooses the
-- environment at adoption; the API reports it as unassigned.
ALTER TABLE worker_hosts ADD COLUMN environment_unassigned INTEGER NOT NULL DEFAULT 0
    CHECK (environment_unassigned IN (0,1)
        AND (environment_unassigned=0 OR (enrollment_method='adoption' AND state<>'active' AND environment='production')));

-- The reviewed association of one adopted host with the one source address it
-- was adopted from. It lets exactly that host, with exactly that address, use
-- the worker channel although the address is in no environment's device
-- networks. It never widens an environment's network policy.
ALTER TABLE worker_hosts ADD COLUMN reviewed_address TEXT NOT NULL DEFAULT ''
    CHECK (reviewed_address='' OR (reviewed_address=address AND enrollment_method='adoption'));
