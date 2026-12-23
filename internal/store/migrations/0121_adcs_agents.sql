-- An AD CS profile lists its Windows agents in the order they are used.
-- adcs_profiles.host_id stays the agent chosen with the CA: an approval that
-- names no agent covers that one alone.
CREATE TABLE adcs_profile_agents (
    ca_profile_id TEXT NOT NULL REFERENCES adcs_profiles(ca_profile_id),
    host_id TEXT NOT NULL REFERENCES worker_hosts(id),
    position INTEGER NOT NULL CHECK(position BETWEEN 0 AND 7),
    PRIMARY KEY(ca_profile_id,host_id),
    UNIQUE(ca_profile_id,position)
);
CREATE INDEX adcs_profile_agents_by_host ON adcs_profile_agents(host_id);
INSERT INTO adcs_profile_agents(ca_profile_id,host_id,position) SELECT ca_profile_id,host_id,0 FROM adcs_profiles;

-- The agent a request belongs to, stored before anything is offered to it.
-- passed_agents holds the agents that provably did not submit the request.
ALTER TABLE adcs_requests ADD COLUMN host_id TEXT REFERENCES worker_hosts(id);
ALTER TABLE adcs_requests ADD COLUMN passed_agents TEXT NOT NULL DEFAULT '{}';
UPDATE adcs_requests SET host_id=(SELECT p.host_id FROM adcs_profiles p WHERE p.ca_profile_id=adcs_requests.ca_profile_id);
CREATE INDEX adcs_requests_by_host ON adcs_requests(host_id);

-- What the agent last reported about local permission for certificate requests.
-- Empty means an agent that does not report it.
ALTER TABLE worker_hosts ADD COLUMN adcs_permission TEXT NOT NULL DEFAULT ''
    CHECK(adcs_permission IN ('','off','on','file','invalid'));
