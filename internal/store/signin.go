package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

// ---- users linked to a directory ----

// GetUserByIdentity loads the user linked to (tenant, subject).
func GetUserByIdentity(ctx context.Context, q Querier, tenant, subject string) (User, error) {
	if subject == "" {
		return User{}, ErrNotFound
	}
	u, err := scanUser(q.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE idp_tenant=? AND idp_subject=?`, tenant, subject))
	return u, notFound(err)
}

// SetUserDirectoryFacts records what the directory said at the latest sign-in.
func SetUserDirectoryFacts(ctx context.Context, q Querier, id, role, displayName string) error {
	role, teamOnly, requestOnly := storedUserRole(role)
	_, err := q.ExecContext(ctx, `UPDATE users SET role=?,team_only=?,request_only=?,display_name=? WHERE id=? AND idp_subject<>''`, role, teamOnly, requestOnly, displayName, id)
	return err
}

// CountLocalAdmins returns the number of enabled administrators that sign in
// with a password: the break-glass accounts.
func CountLocalAdmins(ctx context.Context, q Querier) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0 AND idp_subject=''`).Scan(&n)
	return n, err
}

// SetLocalRole updates the global role and its scoped discriminators together.
func SetLocalRole(ctx context.Context, tx *sql.Tx, id, role string) error {
	role, teamOnly, requestOnly := storedUserRole(role)
	_, err := tx.ExecContext(ctx, `UPDATE users SET role=?,team_only=?,request_only=? WHERE id=? AND idp_subject='' AND retired=0`, role, teamOnly, requestOnly, id)
	return err
}

// SetUserDisabled disables or enables a user.
func SetUserDisabled(ctx context.Context, q Querier, id string, disabled bool) error {
	_, err := q.ExecContext(ctx, `UPDATE users SET disabled=? WHERE id=?`, b2i(disabled), id)
	return err
}

// A deleted account keeps its row as the historical identity of what the person
// did: requests, tokens created for others and audit events refer to it. The
// row gives up the user name, the password, the directory identity and every
// access. Its user name becomes its own ID, which no account can hold: the ID
// is random and assigned at creation. The display name still says who it was.

// Deleted reports whether only the historical identity of the account is left.
func (u User) Deleted() bool { return u.Retired && u.Username == u.ID }

// DeleteUser removes the account of a user who can no longer sign in and frees
// the user name or the directory identity. ErrConflict means that the account
// can still be enabled or is deleted already.
func DeleteUser(ctx context.Context, tx *sql.Tx, u User) error {
	for _, statement := range []string{
		`DELETE FROM sessions WHERE user_id=?`,
		`DELETE FROM sign_in_flows WHERE user_id=?`,
		`DELETE FROM mcp_tokens WHERE user_id=?`,
		`DELETE FROM verified_team_groups WHERE user_id=?`,
		`DELETE FROM platform_verified_groups WHERE user_id=?`,
		`DELETE FROM team_member_sources WHERE source='local' AND principal=?`,
		`DELETE FROM alert_clearances WHERE user_id=?`,
	} {
		if _, err := tx.ExecContext(ctx, statement, u.ID); err != nil {
			return err
		}
	}
	res, err := tx.ExecContext(ctx, `UPDATE users SET username=id,display_name=?,password_hash='',disabled=1,retired=1,
		idp_tenant='',idp_subject='',idp_login='',directory_verified_ms=NULL
		WHERE id=? AND username=? AND username<>id AND disabled=1 AND (retired=1 OR idp_subject<>'')`,
		u.Name()+" (deleted)", u.ID, u.Username)
	if ok, err := oneRow(res, err); err != nil {
		return mapUnique(err)
	} else if !ok {
		return ErrConflict
	}
	return nil
}

// DeleteUserSessions ends every session of one user.
func DeleteUserSessions(ctx context.Context, q Querier, userID string) error {
	_, err := q.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=?`, userID)
	return err
}

// DeleteDirectorySessions ends sessions made by the Microsoft provider.
func DeleteDirectorySessions(ctx context.Context, q Querier) error {
	_, err := q.ExecContext(ctx, `DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE idp_subject<>'' AND idp_tenant<>?)`, LDAPIdentityTenant)
	return err
}

// DeleteRestrictedSessions ends the sessions of local users who are not
// break-glass administrators.
func DeleteRestrictedSessions(ctx context.Context, q Querier) error {
	_, err := q.ExecContext(ctx, `DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE idp_subject='' AND role<>'admin')`)
	return err
}

// ---- the sign-in configuration ----

// Local sign-in policies.
const (
	LocalSignInAll        = "all"
	LocalSignInBreakGlass = "break_glass_only"
)

// DefaultSessionMinutes is how long a session of a directory user lasts when
// nothing else is set.
const DefaultSessionMinutes = 60

// Sign-in protocols.
const (
	SignInProtocolOIDC = "oidc"
	SignInProtocolSAML = "saml"
)

// SignInSettings is the one row of the sign-in configuration.
type SignInSettings struct {
	Version                         int64
	TenantID, ClientID, LocalSignIn string
	// Protocol is SignInProtocolOIDC or SignInProtocolSAML; empty is stored
	// as OIDC.
	Protocol string
	// LoginLabel is the optional text of the sign-in button.
	LoginLabel string
	// SAMLEntityID and SAMLSigningCertificate describe the SAML identity
	// provider. Both are public values, not secrets.
	SAMLEntityID, SAMLSigningCertificate string
	// SessionMinutes bounds a session of a directory user from its start.
	SessionMinutes                         int
	Roles                                  *EntraRoles
	Active                                 bool
	SecretID, CertificatePEM               string
	PendingSecretID, PendingCertificatePEM string
	TestedSecretID, TestedRedirectURI      string
	TestedSubject                          string `json:"-"`
	Tested, Updated                        time.Time
}

// ClearSignInTest invalidates a prior administrator test.
func (s *SignInSettings) ClearSignInTest() {
	s.TestedSecretID, s.TestedRedirectURI, s.TestedSubject, s.Tested = "", "", "", time.Time{}
}

// InvalidateSignInTest leaves a concurrent change of configuration or a
// successful test by a different administrator untouched.
func InvalidateSignInTest(ctx context.Context, q Querier, version int64, tenant, subject string) error {
	_, err := q.ExecContext(ctx, `UPDATE sign_in_settings
		SET tested_subject='',tested_secret_id='',tested_redirect_uri='',tested_ms=NULL
		WHERE version=? AND tenant_id=? AND tested_subject=?`, version, tenant, subject)
	return err
}

// GetSignInSettings reads the configuration, ErrNotFound before there is one.
func GetSignInSettings(ctx context.Context, q Querier) (SignInSettings, error) {
	var s SignInSettings
	var active int
	var tested sql.NullInt64
	var updated int64
	var roles string
	err := q.QueryRowContext(ctx, `SELECT version,tenant_id,client_id,local_sign_in,active,secret_id,certificate_pem,pending_secret_id,pending_certificate_pem,tested_secret_id,tested_redirect_uri,tested_subject,tested_ms,updated_ms,session_minutes,role_sources,protocol,login_label,saml_entity_id,saml_signing_certificate FROM sign_in_settings WHERE id=1`).
		Scan(&s.Version, &s.TenantID, &s.ClientID, &s.LocalSignIn, &active, &s.SecretID, &s.CertificatePEM, &s.PendingSecretID, &s.PendingCertificatePEM, &s.TestedSecretID, &s.TestedRedirectURI, &s.TestedSubject, &tested, &updated, &s.SessionMinutes, &roles,
			&s.Protocol, &s.LoginLabel, &s.SAMLEntityID, &s.SAMLSigningCertificate)
	if err == nil {
		err = json.Unmarshal([]byte(roles), &s.Roles)
	}
	s.Active, s.Updated = active != 0, T(updated)
	if tested.Valid {
		s.Tested = T(tested.Int64)
	}
	return s, notFound(err)
}

// PutSignInSettings stores the configuration.
func PutSignInSettings(ctx context.Context, q Querier, s SignInSettings) error {
	roles, err := json.Marshal(s.Roles)
	if err != nil {
		return err
	}
	protocol := s.Protocol
	if protocol == "" {
		protocol = SignInProtocolOIDC
	}
	_, err = q.ExecContext(ctx, `INSERT INTO sign_in_settings(id,version,tenant_id,client_id,local_sign_in,active,secret_id,certificate_pem,pending_secret_id,pending_certificate_pem,tested_secret_id,tested_redirect_uri,tested_subject,tested_ms,updated_ms,session_minutes,role_sources,protocol,login_label,saml_entity_id,saml_signing_certificate)
		VALUES(1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET version=excluded.version, tenant_id=excluded.tenant_id, client_id=excluded.client_id,
		  local_sign_in=excluded.local_sign_in, active=excluded.active, secret_id=excluded.secret_id, certificate_pem=excluded.certificate_pem,
		  pending_secret_id=excluded.pending_secret_id, pending_certificate_pem=excluded.pending_certificate_pem,
		  tested_secret_id=excluded.tested_secret_id, tested_redirect_uri=excluded.tested_redirect_uri, tested_subject=excluded.tested_subject,
		  tested_ms=excluded.tested_ms, updated_ms=excluded.updated_ms,
		  session_minutes=excluded.session_minutes, role_sources=excluded.role_sources,
		  protocol=excluded.protocol, login_label=excluded.login_label,
		  saml_entity_id=excluded.saml_entity_id, saml_signing_certificate=excluded.saml_signing_certificate`,
		s.Version, s.TenantID, s.ClientID, s.LocalSignIn, b2i(s.Active), s.SecretID, s.CertificatePEM, s.PendingSecretID, s.PendingCertificatePEM,
		s.TestedSecretID, s.TestedRedirectURI, s.TestedSubject, NullMs(s.Tested), Ms(s.Updated), s.SessionMinutes, string(roles),
		protocol, s.LoginLabel, s.SAMLEntityID, s.SAMLSigningCertificate)
	return err
}

// ---- flows ----

// Flow states.
const (
	FlowPending    = "pending"
	FlowExchanging = "exchanging"
	FlowConfirmed  = "confirmed"
	FlowFailed     = "failed"
	FlowUsed       = "used"
)

// SignInFlow is one sign-in or re-authentication under way.
type SignInFlow struct {
	ID, StateHash, BindingHash, Purpose string
	UserID, SessionHash                 string
	Request, RequestHash, CredentialID  string
	ConfigVersion                       int64
	State, Problem, Result              string
	Created, Expires, AuthTime          time.Time
}

const flowCols = `id,state_hash,binding_hash,purpose,user_id,session_hash,request,request_hash,credential_id,config_version,state,problem,created_ms,expires_ms,auth_time_ms,result`

// CreateSignInFlow stores a new flow.
func CreateSignInFlow(ctx context.Context, q Querier, f SignInFlow) error {
	_, err := q.ExecContext(ctx, `INSERT INTO sign_in_flows(`+flowCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		f.ID, f.StateHash, f.BindingHash, f.Purpose, f.UserID, f.SessionHash, f.Request, f.RequestHash, f.CredentialID, f.ConfigVersion,
		f.State, f.Problem, Ms(f.Created), Ms(f.Expires), NullMs(f.AuthTime), f.Result)
	return mapUnique(err)
}

func scanFlow(r interface{ Scan(...any) error }) (SignInFlow, error) {
	var f SignInFlow
	var created, expires int64
	var auth sql.NullInt64
	err := r.Scan(&f.ID, &f.StateHash, &f.BindingHash, &f.Purpose, &f.UserID, &f.SessionHash, &f.Request, &f.RequestHash, &f.CredentialID,
		&f.ConfigVersion, &f.State, &f.Problem, &created, &expires, &auth, &f.Result)
	f.Created, f.Expires = T(created), T(expires)
	if auth.Valid {
		f.AuthTime = T(auth.Int64)
	}
	return f, notFound(err)
}

// GetSignInFlow loads a flow by id.
func GetSignInFlow(ctx context.Context, q Querier, id string) (SignInFlow, error) {
	return scanFlow(q.QueryRowContext(ctx, `SELECT `+flowCols+` FROM sign_in_flows WHERE id=?`, id))
}

// GetSignInFlowByState loads a flow by the hash of its state.
func GetSignInFlowByState(ctx context.Context, q Querier, stateHash string) (SignInFlow, error) {
	return scanFlow(q.QueryRowContext(ctx, `SELECT `+flowCols+` FROM sign_in_flows WHERE state_hash=?`, stateHash))
}

// ClaimSignInFlow takes a pending, unexpired flow for the one exchange it may
// have. It reports false when someone else did, or the flow is spent.
func ClaimSignInFlow(ctx context.Context, q Querier, id string, now time.Time) (bool, error) {
	res, err := q.ExecContext(ctx, `UPDATE sign_in_flows SET state=? WHERE id=? AND state=? AND expires_ms>?`, FlowExchanging, id, FlowPending, Ms(now))
	return oneRow(res, err)
}

// FinishSignInFlow records how the exchange of a claimed flow ended.
func FinishSignInFlow(ctx context.Context, q Querier, id, state, problem string, authTime time.Time) error {
	_, err := q.ExecContext(ctx, `UPDATE sign_in_flows SET state=?,problem=?,auth_time_ms=? WHERE id=? AND state=?`,
		state, problem, NullMs(authTime), id, FlowExchanging)
	return err
}

// SetSignInFlowResult records the outcome of an authenticated settings test.
func SetSignInFlowResult(ctx context.Context, q Querier, id, result string) error {
	_, err := q.ExecContext(ctx, `UPDATE sign_in_flows SET result=? WHERE id=? AND purpose='test' AND state=?`, result, id, FlowExchanging)
	return err
}

// UseSignInFlow spends a confirmed re-authentication, once: it must be of this
// purpose, user, session and request, and the sign-in must not be older than
// notBefore.
func UseSignInFlow(ctx context.Context, q Querier, id, purpose, userID, sessionHash, requestHash string, notBefore time.Time) (bool, error) {
	res, err := q.ExecContext(ctx, `UPDATE sign_in_flows SET state=? WHERE id=? AND state=? AND purpose=? AND user_id=? AND session_hash=? AND request_hash=? AND auth_time_ms>=?`,
		FlowUsed, id, FlowConfirmed, purpose, userID, sessionHash, requestHash, Ms(notBefore))
	return oneRow(res, err)
}

// PruneSignInFlows removes flows that expired before the given time.
func PruneSignInFlows(ctx context.Context, q Querier, before time.Time) error {
	_, err := q.ExecContext(ctx, `DELETE FROM sign_in_flows WHERE expires_ms<?`, Ms(before))
	return err
}

// CountAnonymousSignInFlows counts the sign-ins nobody had a session to start.
func CountAnonymousSignInFlows(ctx context.Context, q Querier) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM sign_in_flows WHERE user_id=''`).Scan(&n)
	return n, err
}

// CountUserSignInFlows counts the flows one user has started.
func CountUserSignInFlows(ctx context.Context, q Querier, userID string) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM sign_in_flows WHERE user_id=?`, userID).Scan(&n)
	return n, err
}

func oneRow(res sql.Result, err error) (bool, error) {
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}
