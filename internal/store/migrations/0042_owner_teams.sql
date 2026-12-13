CREATE TABLE teams (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL COLLATE NOCASE UNIQUE,
    allowed_name_patterns TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE team_member_sources (
    team_id TEXT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    source TEXT NOT NULL CHECK (source IN ('local', 'entra', 'ldap')),
    principal TEXT NOT NULL,
    access TEXT NOT NULL CHECK (access IN ('read', 'manage')),
    PRIMARY KEY (team_id, source, principal)
);
CREATE INDEX team_sources_by_principal ON team_member_sources(source, principal, team_id);

ALTER TABLE users ADD COLUMN team_only INTEGER NOT NULL DEFAULT 0 CHECK (team_only IN (0,1));
ALTER TABLE mcp_tokens ADD COLUMN global_role TEXT NOT NULL DEFAULT 'viewer'
    CHECK (global_role IN ('scoped', 'viewer', 'operator', 'admin'));
UPDATE mcp_tokens SET global_role=(SELECT role FROM users WHERE users.id=mcp_tokens.user_id);
ALTER TABLE mcp_tokens ADD COLUMN team_grants TEXT NOT NULL DEFAULT '[]';

CREATE TABLE verified_team_groups (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    source TEXT NOT NULL CHECK (source IN ('entra', 'ldap')),
    principal TEXT NOT NULL,
    PRIMARY KEY (user_id, source, principal)
);

ALTER TABLE certificates ADD COLUMN owner_team_id TEXT REFERENCES teams(id);
ALTER TABLE consumers ADD COLUMN owner_team_id TEXT REFERENCES teams(id);
CREATE INDEX certificates_by_owner_team ON certificates(owner_team_id);
CREATE INDEX consumers_by_owner_team ON consumers(owner_team_id);

CREATE TABLE team_ca_profiles (
    team_id TEXT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    ca_profile_id TEXT NOT NULL REFERENCES ca_profiles(id) ON DELETE CASCADE,
    PRIMARY KEY (team_id, ca_profile_id)
);

CREATE TABLE team_dns_profiles (
    team_id TEXT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    dns_profile_id TEXT NOT NULL REFERENCES dns_profiles(id) ON DELETE CASCADE,
    PRIMARY KEY (team_id, dns_profile_id)
);

CREATE TABLE team_connection_profiles (
    team_id TEXT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    connection_profile_id TEXT NOT NULL REFERENCES connection_profiles(id) ON DELETE CASCADE,
    PRIMARY KEY (team_id, connection_profile_id)
);
CREATE INDEX connection_teams_by_profile ON team_connection_profiles(connection_profile_id,team_id);
