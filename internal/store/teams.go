package store

import (
	"context"
	"database/sql"
)

// TeamOnlyRole is stored as a separate discriminator to preserve the original
// users.role constraint on existing SQLite databases.
const TeamOnlyRole = "scoped"

const RequestOnlyRole = "requester"

func storedUserRole(role string) (string, bool, bool) {
	switch role {
	case TeamOnlyRole:
		return "viewer", true, false
	case RequestOnlyRole:
		return "viewer", false, true
	}
	return role, false, false
}

// Team is the owner of certificates and consumers and a scope for access grants.
type Team struct {
	ID, Name            string
	AllowedNamePatterns []string
}

// TeamMemberSource grants access to a local account or a directory group.
type TeamMemberSource struct {
	TeamID, Source, Principal, Access string
}

// TeamGrant is a resolved grant for a principal.
type TeamGrant struct {
	TeamID string `json:"teamId"`
	Access string `json:"access"`
}

// teamMemberSQL is shared by the authorization and portal identity queries.
const teamMemberSQL = `((u.idp_subject='' AND m.source='local' AND m.principal=u.id)
	OR (u.idp_subject<>'' AND EXISTS (SELECT 1 FROM verified_team_groups g
		WHERE g.user_id=u.id AND g.source=m.source AND g.principal=m.principal)))`

// ReplaceVerifiedTeamGroups records group membership from a successful directory
// verification. Pass an empty list to clear an earlier result.
func ReplaceVerifiedTeamGroups(ctx context.Context, tx *sql.Tx, userID, source string, groups []string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM verified_team_groups WHERE user_id=?`, userID); err != nil {
		return err
	}
	for _, principal := range groups {
		if _, err := tx.ExecContext(ctx, `INSERT INTO verified_team_groups(user_id,source,principal) VALUES(?,?,?)
			ON CONFLICT DO NOTHING`, userID, source, principal); err != nil {
			return err
		}
	}
	return nil
}

// DirectoryTeamGroups lists the configured group identifiers for one provider.
func DirectoryTeamGroups(ctx context.Context, q Querier, source string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT principal FROM team_member_sources WHERE source=? ORDER BY principal`, source)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var groups []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		groups = append(groups, id)
	}
	return groups, rows.Err()
}

// TeamGrants resolves live team policy against a local account or the latest
// verified directory group membership.
func TeamGrants(ctx context.Context, q Querier, u User) ([]TeamGrant, error) {
	rows, err := q.QueryContext(ctx, `SELECT team_id, CASE WHEN MAX(access='manage') THEN 'manage' ELSE 'read' END
		FROM team_member_sources m JOIN users u ON u.id=?
		WHERE `+teamMemberSQL+` GROUP BY team_id ORDER BY team_id`, u.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	grants := []TeamGrant{}
	for rows.Next() {
		var grant TeamGrant
		if err := rows.Scan(&grant.TeamID, &grant.Access); err != nil {
			return nil, err
		}
		grants = append(grants, grant)
	}
	return grants, rows.Err()
}

func scanTeam(row interface{ Scan(...any) error }) (Team, error) {
	var team Team
	var patterns string
	err := row.Scan(&team.ID, &team.Name, &patterns)
	decodeJSON(patterns, &team.AllowedNamePatterns)
	return team, notFound(err)
}

func GetTeam(ctx context.Context, q Querier, id string) (Team, error) {
	return scanTeam(q.QueryRowContext(ctx, `SELECT id,name,allowed_name_patterns FROM teams WHERE id=?`, id))
}

func ListTeams(ctx context.Context, q Querier) ([]Team, error) {
	rows, err := q.QueryContext(ctx, `SELECT id,name,allowed_name_patterns FROM teams ORDER BY name,id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var teams []Team
	for rows.Next() {
		team, err := scanTeam(rows)
		if err != nil {
			return nil, err
		}
		teams = append(teams, team)
	}
	return teams, rows.Err()
}

// TeamNames returns the name of every team by its ID.
func TeamNames(ctx context.Context, q Querier) (map[string]string, error) {
	teams, err := ListTeams(ctx, q)
	names := make(map[string]string, len(teams))
	for _, team := range teams {
		names[team.ID] = team.Name
	}
	return names, err
}

func CreateTeam(ctx context.Context, q Querier, team Team) error {
	_, err := q.ExecContext(ctx, `INSERT INTO teams(id,name,allowed_name_patterns) VALUES(?,?,?)`,
		team.ID, team.Name, jsonString(team.AllowedNamePatterns))
	return mapUnique(err)
}

func UpdateTeam(ctx context.Context, q Querier, team Team) error {
	r, err := q.ExecContext(ctx, `UPDATE teams SET name=?,allowed_name_patterns=? WHERE id=?`,
		team.Name, jsonString(team.AllowedNamePatterns), team.ID)
	return teamRowChanged(r, mapUnique(err))
}

// TeamMemberSources returns assignments to one team.
func TeamMemberSources(ctx context.Context, q Querier, teamID string) ([]TeamMemberSource, error) {
	rows, err := q.QueryContext(ctx, `SELECT team_id,source,principal,access FROM team_member_sources
		WHERE team_id=? ORDER BY source,principal`, teamID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var sources []TeamMemberSource
	for rows.Next() {
		var source TeamMemberSource
		if err := rows.Scan(&source.TeamID, &source.Source, &source.Principal, &source.Access); err != nil {
			return nil, err
		}
		sources = append(sources, source)
	}
	return sources, rows.Err()
}

// ReplaceTeamMemberSources replaces one team's sources within the caller's transaction.
func ReplaceTeamMemberSources(ctx context.Context, tx *sql.Tx, teamID string, sources []TeamMemberSource) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM team_member_sources WHERE team_id=?`, teamID); err != nil {
		return err
	}
	if _, err := GetTeam(ctx, tx, teamID); err != nil {
		return err
	}
	for _, source := range sources {
		if _, err := tx.ExecContext(ctx, `INSERT INTO team_member_sources(team_id,source,principal,access) VALUES(?,?,?,?)`,
			teamID, source.Source, source.Principal, source.Access); err != nil {
			return mapUnique(err)
		}
	}
	return nil
}

// TeamProfiles lists the profiles explicitly made available to a team.
type TeamProfiles struct {
	CA, DNS, Connections []string
}

func TeamProfileAccess(ctx context.Context, q Querier, teamID string) (TeamProfiles, error) {
	rows, err := q.QueryContext(ctx, `SELECT 'ca', ca_profile_id FROM team_ca_profiles WHERE team_id=?
		UNION ALL SELECT 'dns', dns_profile_id FROM team_dns_profiles WHERE team_id=?
		UNION ALL SELECT 'connection', connection_profile_id FROM team_connection_profiles WHERE team_id=?
		ORDER BY 1,2`, teamID, teamID, teamID)
	if err != nil {
		return TeamProfiles{}, err
	}
	defer rows.Close()
	var profiles TeamProfiles
	for rows.Next() {
		var kind, id string
		if err := rows.Scan(&kind, &id); err != nil {
			return TeamProfiles{}, err
		}
		switch kind {
		case "ca":
			profiles.CA = append(profiles.CA, id)
		case "dns":
			profiles.DNS = append(profiles.DNS, id)
		case "connection":
			profiles.Connections = append(profiles.Connections, id)
		}
	}
	return profiles, rows.Err()
}

// ReplaceTeamProfileAccess replaces one team's allowlists within the caller's transaction.
func ReplaceTeamProfileAccess(ctx context.Context, tx *sql.Tx, teamID string, profiles TeamProfiles) error {
	for _, profile := range []struct {
		clear, insert string
		ids           []string
	}{
		{`DELETE FROM team_ca_profiles WHERE team_id=?`, `INSERT INTO team_ca_profiles(team_id,ca_profile_id) VALUES(?,?)`, profiles.CA},
		{`DELETE FROM team_dns_profiles WHERE team_id=?`, `INSERT INTO team_dns_profiles(team_id,dns_profile_id) VALUES(?,?)`, profiles.DNS},
		{`DELETE FROM team_connection_profiles WHERE team_id=?`, `INSERT INTO team_connection_profiles(team_id,connection_profile_id) VALUES(?,?)`, profiles.Connections},
	} {
		if _, err := tx.ExecContext(ctx, profile.clear, teamID); err != nil {
			return err
		}
		for _, id := range profile.ids {
			if _, err := tx.ExecContext(ctx, profile.insert, teamID, id); err != nil {
				return mapUnique(err)
			}
		}
	}
	return nil
}

// ConnectionTeamIDs gives the owner teams allowed to use a target connection.
func ConnectionTeamIDs(ctx context.Context, q Querier, profileID string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT team_id FROM team_connection_profiles WHERE connection_profile_id=? ORDER BY team_id`, profileID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	teams := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		teams = append(teams, id)
	}
	return teams, rows.Err()
}

// ReplaceConnectionTeamIDs changes the teams allowed to use one connection.
func ReplaceConnectionTeamIDs(ctx context.Context, tx *sql.Tx, profileID string, teams []string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM team_connection_profiles WHERE connection_profile_id=?`, profileID); err != nil {
		return err
	}
	for _, id := range teams {
		if _, err := tx.ExecContext(ctx, `INSERT INTO team_connection_profiles(team_id,connection_profile_id) VALUES(?,?)`, id, profileID); err != nil {
			return err
		}
	}
	return nil
}

func SetCertificateOwner(ctx context.Context, q Querier, id, teamID string) error {
	r, err := q.ExecContext(ctx, `UPDATE certificates SET owner_team_id=NULLIF(?, '') WHERE id=?`, teamID, id)
	return teamRowChanged(r, err)
}

func SetConsumerOwner(ctx context.Context, q Querier, id, teamID string) error {
	r, err := q.ExecContext(ctx, `UPDATE consumers SET owner_team_id=NULLIF(?, '') WHERE id=? AND removed_name IS NULL`, teamID, id)
	return teamRowChanged(r, err)
}

func teamRowChanged(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}
