-- The plan of "Secure a system": which certificate goes to which places of one
-- connection. What has been done is read from the certificate, bindings, jobs
-- and deliveries themselves, never from here.
CREATE TABLE system_setups (
    id TEXT PRIMARY KEY NOT NULL,
    -- The person who started it. Later steps run with the rights this person
    -- has at that time.
    author_id TEXT NOT NULL,
    owner_team_id TEXT NOT NULL DEFAULT '',
    connection_profile_id TEXT NOT NULL,
    -- Empty until the certificate exists. Set once, in the transaction that
    -- creates it, so a repeated step cannot create a second one.
    certificate_id TEXT NOT NULL DEFAULT '',
    plan TEXT NOT NULL CHECK (json_valid(plan)),
    state TEXT NOT NULL CHECK (state IN ('draft','open','finished')),
    -- Why the last step was refused, '{}' while nothing is wrong.
    problem TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(problem)),
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
);
CREATE INDEX system_setups_open ON system_setups(state,updated_ms);
