package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

// MCPToken is console metadata. The credential digest is available only to the
// insert and authentication queries.
type MCPToken struct {
	ID, Name, UserID, CreatedBy     string
	UserName, Role, CreatedByName   string
	Created, Used, Expires, Revoked time.Time
	Directory                       bool
	DirectoryVerifiedUntil          time.Time
	TeamGrants                      []TeamGrant
	Scopes                          []string
}

// MCPBeforeScopes marks a token from before tokens had permissions. It stands
// alone. Only the migration writes it. No request may name it.
const MCPBeforeScopes = "before-scopes"

// BeforeScopes tells a token that keeps the tools it was made for.
func (t MCPToken) BeforeScopes() bool { return slices.Contains(t.Scopes, MCPBeforeScopes) }

type MCPSettings struct {
	Enabled                    bool `json:"enabled"`
	LabApprovalRequired        bool `json:"labApprovalRequired"`
	ProductionApprovalRequired bool `json:"productionApprovalRequired"`
	DirectoryVerificationDays  int  `json:"directoryVerificationDays"`
}

type MCPSettingsChange struct {
	Enabled                    *bool `json:"enabled,omitempty"`
	LabApprovalRequired        *bool `json:"labApprovalRequired,omitempty"`
	ProductionApprovalRequired *bool `json:"productionApprovalRequired,omitempty"`
	DirectoryVerificationDays  *int  `json:"directoryVerificationDays,omitempty"`
}

func (c MCPSettingsChange) Empty() bool {
	return c.Enabled == nil && c.LabApprovalRequired == nil && c.ProductionApprovalRequired == nil && c.DirectoryVerificationDays == nil
}

func (c MCPSettingsChange) Apply(s MCPSettings) MCPSettings {
	if c.Enabled != nil {
		s.Enabled = *c.Enabled
	}
	if c.LabApprovalRequired != nil {
		s.LabApprovalRequired = *c.LabApprovalRequired
	}
	if c.ProductionApprovalRequired != nil {
		s.ProductionApprovalRequired = *c.ProductionApprovalRequired
	}
	if c.DirectoryVerificationDays != nil {
		s.DirectoryVerificationDays = *c.DirectoryVerificationDays
	}
	return s
}

func GetMCPSettings(ctx context.Context, q Querier) (MCPSettings, error) {
	var s MCPSettings
	err := q.QueryRowContext(ctx, `SELECT mcp_enabled,lab_approval_required,production_approval_required,directory_verification_days
		FROM mcp_settings WHERE singleton=1`).Scan(&s.Enabled, &s.LabApprovalRequired, &s.ProductionApprovalRequired, &s.DirectoryVerificationDays)
	return s, err
}

func PutMCPSettings(ctx context.Context, q Querier, s MCPSettings) error {
	_, err := q.ExecContext(ctx, `UPDATE mcp_settings SET mcp_enabled=?,lab_approval_required=?,production_approval_required=?,directory_verification_days=? WHERE singleton=1`,
		s.Enabled, s.LabApprovalRequired, s.ProductionApprovalRequired, s.DirectoryVerificationDays)
	return err
}

// mcpRoleSQL intersects the saved global role with the current global role.
const mcpRoleSQL = `CASE WHEN u.team_only OR t.global_role='scoped' THEN 'scoped'
	WHEN u.role='viewer' OR t.global_role='viewer' THEN 'viewer'
	WHEN u.role='operator' OR t.global_role='operator' THEN 'operator' ELSE 'admin' END`

// MCPAdmissionPolicy reads the authenticated user's current role and policy at
// the same database boundary that spends an approval and journals the work.
func MCPAdmissionPolicy(ctx context.Context, q Querier, tokenID, actor string, now time.Time) (MCPSettings, MCPIdentity, error) {
	var s MCPSettings
	var p MCPIdentity
	var verified sql.NullInt64
	var grants, scopes string
	err := q.QueryRowContext(ctx, `SELECT s.mcp_enabled,s.lab_approval_required,s.production_approval_required,s.directory_verification_days,
		t.id,t.created_by,u.id,`+mcpRoleSQL+`,u.idp_tenant,u.idp_subject,u.directory_verified_ms,t.team_grants,t.scopes
		FROM mcp_tokens t JOIN users u ON u.id=t.user_id CROSS JOIN mcp_settings s
		WHERE t.id=? AND t.user_id=? AND t.revoked_ms IS NULL AND (t.expires_ms IS NULL OR t.expires_ms>?)
			AND u.disabled=0 AND u.request_only=0 AND s.singleton=1 AND s.mcp_enabled=1`, tokenID, actor, Ms(now)).
		Scan(&s.Enabled, &s.LabApprovalRequired, &s.ProductionApprovalRequired, &s.DirectoryVerificationDays,
			&p.TokenID, &p.CreatedBy, &p.User.ID, &p.User.Role, &p.User.IDPTenant, &p.User.IDPSubject, &verified, &grants, &scopes)
	p.DirectoryVerified = FromNullMs(verified)
	if err == nil {
		err = json.Unmarshal([]byte(scopes), &p.Scopes)
	}
	if err == nil {
		p.User.TeamGrants, err = effectiveMCPTeams(ctx, q, p.User, grants)
	}
	return s, p, notFound(err)
}

func SetMCPEnabled(ctx context.Context, q Querier, enabled bool) error {
	_, err := q.ExecContext(ctx, `UPDATE mcp_settings SET mcp_enabled=? WHERE singleton=1`, enabled)
	return err
}

func CreateMCPToken(ctx context.Context, q Querier, t MCPToken, digest [32]byte) error {
	var expires any
	if !t.Expires.IsZero() {
		expires = Ms(t.Expires)
	}
	_, err := q.ExecContext(ctx, `INSERT INTO mcp_tokens(id,token_hash,name,user_id,created_by,created_ms,expires_ms,global_role,team_grants,scopes)
		VALUES(?,?,?,?,?,?,?,COALESCE(NULLIF(?,''),(SELECT role FROM users WHERE id=?)),?,?)`, t.ID, digest[:], t.Name, t.UserID, t.CreatedBy, Ms(t.Created), expires, t.Role, t.UserID,
		jsonString(append([]TeamGrant{}, t.TeamGrants...)), jsonString(append([]string{}, t.Scopes...)))
	return mapUnique(err)
}

// LiveMCPToken returns a token that can still be used, for a change of it.
func LiveMCPToken(ctx context.Context, q Querier, id string, now time.Time) (MCPToken, error) {
	t := MCPToken{ID: id}
	var scopes string
	err := q.QueryRowContext(ctx, `SELECT name,user_id,scopes FROM mcp_tokens WHERE id=? AND revoked_ms IS NULL AND (expires_ms IS NULL OR expires_ms>?)`,
		id, Ms(now)).Scan(&t.Name, &t.UserID, &scopes)
	if err == nil {
		err = json.Unmarshal([]byte(scopes), &t.Scopes)
	}
	return t, notFound(err)
}

func SetMCPTokenScopes(ctx context.Context, q Querier, id string, scopes []string) error {
	_, err := q.ExecContext(ctx, `UPDATE mcp_tokens SET scopes=? WHERE id=?`, jsonString(append([]string{}, scopes...)), id)
	return err
}

type MCPIdentity struct {
	TokenID, CreatedBy string
	User               User
	DirectoryVerified  time.Time
	Scopes             []string
}

// MayUse says whether the token has the permission that the server requires for
// a tool. It is asked for the call and again where the work is recorded.
func (p MCPIdentity) MayUse(tool, needs string) bool {
	if !slices.Contains(p.Scopes, MCPBeforeScopes) {
		return needs != "" && slices.Contains(p.Scopes, needs)
	}
	// The tools of the last release without permissions. Never add one.
	switch tool {
	case "list_certificates", "get_certificate", "list_consumers", "get_consumer", "list_hosts", "list_alerts", "list_jobs", "get_job",
		"renew_certificate", "deliver", "retry_job", "add_host":
		return true
	}
	return false
}

// ActiveMCPToken resolves the bearer digest and the user's current role in one
// read. No session or password material is read from the users table.
func ActiveMCPToken(ctx context.Context, q Querier, digest [32]byte, now time.Time) (MCPIdentity, error) {
	var p MCPIdentity
	var verified sql.NullInt64
	var grants, scopes string
	err := q.QueryRowContext(ctx, `SELECT t.id,t.created_by,u.id,`+mcpRoleSQL+`,u.idp_tenant,u.idp_subject,u.directory_verified_ms,t.team_grants,t.scopes
		FROM mcp_tokens t JOIN users u ON u.id=t.user_id
		WHERE t.token_hash=? AND t.revoked_ms IS NULL AND (t.expires_ms IS NULL OR t.expires_ms>?) AND u.disabled=0 AND u.request_only=0`,
		digest[:], Ms(now)).Scan(&p.TokenID, &p.CreatedBy, &p.User.ID, &p.User.Role, &p.User.IDPTenant, &p.User.IDPSubject, &verified, &grants, &scopes)
	p.DirectoryVerified = FromNullMs(verified)
	if err == nil {
		err = json.Unmarshal([]byte(scopes), &p.Scopes)
	}
	if err == nil {
		p.User.TeamGrants, err = effectiveMCPTeams(ctx, q, p.User, grants)
	}
	return p, notFound(err)
}

func effectiveMCPTeams(ctx context.Context, q Querier, u User, saved string) ([]TeamGrant, error) {
	var original []TeamGrant
	if err := json.Unmarshal([]byte(saved), &original); err != nil {
		return nil, err
	}
	if len(original) == 0 {
		return nil, nil
	}
	current, err := TeamGrants(ctx, q, u)
	if err != nil {
		return nil, err
	}
	byTeam := make(map[string]string, len(original))
	for _, prior := range original {
		byTeam[prior.TeamID] = prior.Access
	}
	effective := current[:0]
	for _, grant := range current {
		switch byTeam[grant.TeamID] {
		case "read":
			grant.Access = "read"
		case "manage":
		default:
			continue
		}
		effective = append(effective, grant)
	}
	return effective, nil
}

// MCPDirectoryDeadline uses the same window for authentication and token metadata.
func MCPDirectoryDeadline(verified, now time.Time, days int) time.Time {
	if verified.IsZero() {
		return time.Time{}
	}
	if verified.After(now) {
		verified = now
	}
	return verified.Add(time.Duration(days) * 24 * time.Hour)
}

func ListMCPTokens(ctx context.Context, q Querier, owner string, now time.Time) ([]MCPToken, error) {
	rows, err := q.QueryContext(ctx, `SELECT t.id,t.name,t.user_id,t.created_by,
		COALESCE(NULLIF(u.display_name,''),u.username),CASE WHEN u.request_only THEN 'requester' ELSE `+mcpRoleSQL+` END,t.created_ms,t.last_used_ms,t.expires_ms,t.revoked_ms,
		COALESCE(NULLIF(creator.display_name,''),creator.username),
		u.idp_subject<>'',u.directory_verified_ms,s.directory_verification_days,t.scopes
		FROM mcp_tokens t JOIN users u ON u.id=t.user_id JOIN users creator ON creator.id=t.created_by CROSS JOIN mcp_settings s
		WHERE s.singleton=1 AND (?='' OR t.user_id=?) ORDER BY t.created_ms DESC,t.id`,
		owner, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MCPToken{}
	for rows.Next() {
		var t MCPToken
		var created int64
		var used, expires, revoked, verified sql.NullInt64
		var days int
		var scopes string
		if err := rows.Scan(&t.ID, &t.Name, &t.UserID, &t.CreatedBy, &t.UserName, &t.Role, &created, &used, &expires, &revoked,
			&t.CreatedByName, &t.Directory, &verified, &days, &scopes); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(scopes), &t.Scopes); err != nil {
			return nil, err
		}
		t.Created = T(created)
		if t.Directory {
			t.DirectoryVerifiedUntil = MCPDirectoryDeadline(FromNullMs(verified), now, days)
		}
		if used.Valid {
			t.Used = T(used.Int64)
		}
		if expires.Valid {
			t.Expires = T(expires.Int64)
		}
		if revoked.Valid {
			t.Revoked = T(revoked.Int64)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func RecordDirectoryVerification(ctx context.Context, q Querier, userID string, now time.Time) error {
	_, err := q.ExecContext(ctx, `UPDATE users SET directory_verified_ms=? WHERE id=? AND idp_subject<>''`, Ms(now), userID)
	return err
}

func ClearDirectoryVerification(ctx context.Context, q Querier, userID string) error {
	_, err := q.ExecContext(ctx, `UPDATE users SET directory_verified_ms=NULL WHERE id=?`, userID)
	return err
}

func RevokeUserMCPTokens(ctx context.Context, q Querier, userID string, now time.Time) error {
	_, err := q.ExecContext(ctx, `UPDATE mcp_tokens SET revoked_ms=?,revoked_reason='account' WHERE revoked_ms IS NULL AND user_id=?`,
		Ms(now), userID)
	return err
}

func RevokeDirectoryMCPTokens(ctx context.Context, q Querier, now time.Time) error {
	_, err := q.ExecContext(ctx, `UPDATE mcp_tokens SET revoked_ms=?,revoked_reason='account' WHERE revoked_ms IS NULL
		AND user_id IN (SELECT id FROM users WHERE `+notLDAP+`)`, Ms(now))
	return err
}

func RevokeRestrictedMCPTokens(ctx context.Context, q Querier, now time.Time) error {
	_, err := q.ExecContext(ctx, `UPDATE mcp_tokens SET revoked_ms=?,revoked_reason='account' WHERE revoked_ms IS NULL
		AND user_id IN (SELECT id FROM users WHERE idp_subject='' AND role<>'admin')`, Ms(now))
	return err
}

func TouchMCPToken(ctx context.Context, q Querier, id string, now time.Time) error {
	_, err := q.ExecContext(ctx, `UPDATE mcp_tokens SET last_used_ms=? WHERE id=? AND (last_used_ms IS NULL OR last_used_ms<?)`,
		Ms(now), id, Ms(now))
	return err
}

// ErrMCPTokenActive refuses the deletion of a token that still gives access.
var ErrMCPTokenActive = errors.New("the token is still valid")

// DeleteMCPToken removes a token that has ended and returns whose it was.
// Another user's token is treated as absent.
func DeleteMCPToken(ctx context.Context, q Querier, id, owner string, now time.Time) (user, name string, err error) {
	var ended bool
	if err := q.QueryRowContext(ctx, `SELECT user_id,name,revoked_ms IS NOT NULL OR COALESCE(expires_ms<=?,0) FROM mcp_tokens WHERE id=? AND (?='' OR user_id=?)`,
		Ms(now), id, owner, owner).Scan(&user, &name, &ended); err != nil {
		return "", "", notFound(err)
	}
	if !ended {
		return "", "", ErrMCPTokenActive
	}
	_, err = q.ExecContext(ctx, `DELETE FROM mcp_tokens WHERE id=?`, id)
	return user, name, err
}

// RevokeMCPToken is idempotent and treats another user's token as absent.
// The caller passes a transaction so the revocation and its audit commit together.
func RevokeMCPToken(ctx context.Context, q Querier, id, owner string, now time.Time) (bool, error) {
	var revoked sql.NullInt64
	if err := q.QueryRowContext(ctx, `SELECT revoked_ms FROM mcp_tokens WHERE id=? AND (?='' OR user_id=?)`,
		id, owner, owner).Scan(&revoked); err != nil {
		return false, notFound(err)
	}
	if revoked.Valid {
		return false, nil
	}
	_, err := q.ExecContext(ctx, `UPDATE mcp_tokens SET revoked_ms=?,revoked_reason='manual' WHERE id=?`, Ms(now), id)
	return err == nil, err
}

// MCPTokenDigest is the lookup key of a token, never the token.
func MCPTokenDigest(ctx context.Context, q Querier, id string) (digest [32]byte, err error) {
	var stored []byte
	if err := q.QueryRowContext(ctx, `SELECT token_hash FROM mcp_tokens WHERE id=?`, id).Scan(&stored); err != nil {
		return digest, notFound(err)
	}
	if copy(digest[:], stored) != len(digest) || len(stored) != len(digest) {
		return digest, ErrConflict
	}
	return digest, nil
}

// ResetRestoredMCP ends token authority inside an ordinary restore transaction.
// The staged snapshot can predate MCP. Its database is migrated on server start.
func ResetRestoredMCP(ctx context.Context, tx *sql.Tx, now time.Time) (int64, error) {
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='mcp_settings')`).
		Scan(&exists); err != nil || !exists {
		return 0, err
	}
	if err := SetMCPEnabled(ctx, tx, false); err != nil {
		return 0, err
	}
	var hasModes bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pragma_table_info('mcp_settings') WHERE name='production_approval_required')`).
		Scan(&hasModes); err != nil {
		return 0, err
	}
	if hasModes {
		if _, err := tx.ExecContext(ctx, `UPDATE mcp_settings SET lab_approval_required=1,production_approval_required=1 WHERE singleton=1`); err != nil {
			return 0, err
		}
	}
	res, err := tx.ExecContext(ctx, `UPDATE mcp_tokens SET revoked_ms=?,revoked_reason='restore' WHERE revoked_ms IS NULL`, Ms(now))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func FindCertificateByName(ctx context.Context, q Querier, name string) (Certificate, error) {
	c, err := scanCert(q.QueryRowContext(ctx, `SELECT `+certCols+` FROM certificates WHERE name=?`, name))
	if err == nil && c.Deleted {
		return Certificate{}, ErrNotFound
	}
	return c, notFound(err)
}

func ListCertificateBindings(ctx context.Context, q Querier, certificateID string) ([]Binding, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+bindCols+` FROM bindings WHERE certificate_id=? ORDER BY consumer_id,kind,id`, certificateID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Binding
	for rows.Next() {
		b, err := scanBinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}
