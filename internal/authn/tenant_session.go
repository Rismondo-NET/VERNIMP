package authn

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/directory"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// TenantSession is empty on a combined installation. Projected means only that
// PR 8's single prepared copy has this tenant's user projection. It is not a
// dispatcher: a different tenant must never borrow this cell's handlers/grants.
type TenantSession struct {
	ActiveTenantID string
	TenantIDs      []string
	PlatformAdmin  bool
	Projected      bool
}

// The default identifies the projection, not the session. Unlike AccessTarget,
// allow a suspended default to exist while signing in to another active tenant.
func sessionTarget(ctx context.Context, q store.Querier) (string, error) {
	return sessionTargetFor(ctx, q, false)
}

// Only a platform-only session service may read an activated platform. The
// projection and directory paths still accept preparation fixtures only.
func sessionTargetFor(ctx context.Context, q store.Querier, split bool) (string, error) {
	var role, target string
	var preparing bool
	err := q.QueryRowContext(ctx, `SELECT role,preparing,coalesce((SELECT id FROM tenants WHERE is_default=1),'') FROM database_role WHERE singleton=1`).Scan(&role, &preparing, &target)
	if err != nil || (role == "combined" && !split) {
		return "", err
	}
	if role != "platform" || preparing == split || target == "" {
		return "", ErrSession
	}
	return target, nil
}

// Keep the legacy users.role projection tied to the default even when the
// directory user may enter only another tenant. A requester placeholder in
// that case confers no access: neither checkProjection nor Projected accepts it.
func signInRole(ctx context.Context, q store.Querier, target string, facts []store.DirectoryClaim, legacy authz.Role) (authz.Role, error) {
	if target == "" {
		return legacy, nil
	}
	mappings, err := store.AllRoleMappings(ctx, q)
	if err != nil {
		return "", err
	}
	access := directory.MatchTargets(mappings, facts)
	tenants, err := store.EnterableTenants(ctx, q)
	if err != nil {
		return "", err
	}
	for _, tenant := range tenants {
		if access.RoleFor(tenant.ID) != "" {
			if role := access.RoleFor(target); role != "" {
				return role, nil
			}
			return authz.Requester, nil
		}
	}
	return "", nil
}

func (s *Service) localSessionAllowed(ctx context.Context, q store.Querier, u store.User, restricted bool) (bool, error) {
	target, err := s.sessionProjection(ctx, q)
	if err != nil {
		return false, err
	}
	if target == "" {
		return !restricted || u.Role == string(authz.Admin), nil
	}
	if !restricted {
		return true, nil
	}
	return store.LocalPlatformAdmin(ctx, q, u.ID)
}

// enter resolves only active registry rows, never a target inferred from a
// claim. Only a new login may choose a fallback. The last successful entry is
// a preference, not authority, and survives logout without retaining a cookie.
func enter(ctx context.Context, q store.Querier, u *store.User, projection, requested string, login bool) (TenantSession, error) {
	var out TenantSession
	access, err := storedAccess(ctx, q, *u)
	if err != nil {
		return out, err
	}
	tenants, err := store.EnterableTenants(ctx, q)
	if err != nil {
		return out, err
	}
	for _, tenant := range tenants {
		if authz.ValidAccountRole(access.RoleFor(tenant.ID)) {
			out.TenantIDs = append(out.TenantIDs, tenant.ID)
		}
	}
	if login {
		if len(out.TenantIDs) == 0 {
			return TenantSession{}, ErrCredentials
		}
		requested = out.TenantIDs[0] // EnterableTenants is ordered by immutable ID.
		if len(out.TenantIDs) > 1 {
			var last string
			err := q.QueryRowContext(ctx, `SELECT object_id FROM audit_log WHERE actor=? AND object_type='tenant' AND action IN ('session.tenant_entered','session.tenant_switched') AND outcome='ok' ORDER BY seq DESC LIMIT 1`, u.ID).Scan(&last)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return TenantSession{}, err
			}
			if slices.Contains(out.TenantIDs, last) {
				requested = last
			}
		}
	}
	if !slices.Contains(out.TenantIDs, requested) {
		return TenantSession{}, ErrSession
	}
	out.ActiveTenantID = requested
	out.PlatformAdmin = access.RoleFor(store.PlatformTarget) == authz.Admin
	role := string(access.RoleFor(requested))
	out.Projected = requested == projection && u.Role == role
	u.Role = role
	if !out.Projected {
		u.TeamGrants = nil
	}
	return out, nil
}

func bindTenant(ctx context.Context, tx *sql.Tx, hash, target string) error {
	res, err := tx.ExecContext(ctx, `UPDATE sessions SET active_tenant_id=? WHERE id_hash=? AND active_tenant_id IS NULL`, target, hash)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return errors.Join(ErrSession, err)
	}
	return nil
}

// NewPlatform binds only identity and session state. Team grants are read
// after dispatch, never from a platform projection or an arbitrary default.
func NewPlatform(db *store.DB, clk clock.Clock, aud *audit.Writer) *Service {
	s := NewForCell(db, nil, clk, aud)
	s.split = true
	return s
}

func (s *Service) PlatformOnly() bool { return s.split && s.cellDB == nil }

func (s *Service) sessionProjection(ctx context.Context, q store.Querier) (string, error) {
	target, err := sessionTargetFor(ctx, q, s.PlatformOnly())
	if err != nil || target == "" || s.PlatformOnly() {
		return target, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if target != s.preparedProjection || !s.CombinedWith(s.DB) {
		return "", ErrSession
	}
	return target, nil
}

func (s *Service) bindLogin(ctx context.Context, tx *sql.Tx, out *Session) error {
	projection, err := s.sessionProjection(ctx, tx)
	if err != nil || projection == "" {
		return err
	}
	out.TenantSession, err = enter(ctx, tx, &out.User, projection, "", true)
	if err != nil {
		return err
	}
	if s.split {
		target, err := s.Audit.LoginTenant(ctx, tx, out.ActiveTenantID, out.TenantIDs)
		if err != nil {
			return err
		}
		if target != out.ActiveTenantID {
			out.TenantSession, err = enter(ctx, tx, &out.User, projection, target, false)
			if err != nil {
				return err
			}
		}
		out.Projected = false
		out.User.TeamGrants = nil
	}
	if err := bindTenant(ctx, tx, digest(out.Token), out.ActiveTenantID); err != nil {
		return err
	}
	if s.split {
		return s.Audit.SessionEntry(audit.ByPlatformAdministrator(ctx, out.PlatformAdmin), tx, out.User.ID, "", out.ActiveTenantID)
	}
	return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: out.User.ID, Action: "session.tenant_entered", ObjectType: "tenant", ObjectID: out.ActiveTenantID})
}

// Check provider policy separately from the legacy projection: the latter is
// not the signed-in user's authority in a different tenant.
func tenantPolicy(ctx context.Context, q store.Querier, u store.User, sess store.Session, now time.Time) error {
	if u.Disabled || u.Retired || !now.Before(sess.Expires) || now.Sub(sess.LastSeen) > SessionIdle {
		return ErrSession
	}
	if UserSource(u) == SourceLDAP {
		active, minutes, err := store.GetLDAPSessionPolicy(ctx, q, u.IDPTenant)
		if err != nil {
			return err
		}
		if !active || now.Sub(sess.Created) >= directorySession(minutes) {
			return ErrSession
		}
		return nil
	}
	settings, err := signInSettings(ctx, q)
	if err != nil {
		return err
	}
	if u.External() {
		if !settings.Active || u.IDPTenant != settings.TenantID || now.Sub(sess.Created) >= directorySession(settings.SessionMinutes) {
			return ErrSession
		}
	} else if localRestricted(settings) {
		allowed, err := store.LocalPlatformAdmin(ctx, q, u.ID)
		if err != nil {
			return err
		}
		if !allowed {
			return ErrSession
		}
	}
	return nil
}

type tenantIdentity struct {
	TenantSession
	user       store.User
	row        store.Session
	projection string
	lostTenant string
}

func (s *Service) tenantIdentity(ctx context.Context, q store.Querier, hash string) (tenantIdentity, error) {
	var id tenantIdentity
	projection, err := s.sessionProjection(ctx, q)
	if err != nil {
		return id, err
	}
	if projection == "" {
		return id, ErrSession
	}
	id.projection = projection
	id.row, err = store.GetSession(ctx, q, hash)
	if errors.Is(err, store.ErrNotFound) {
		return id, ErrSession
	}
	if err != nil {
		return id, err
	}
	var active string
	if err := q.QueryRowContext(ctx, `SELECT coalesce(active_tenant_id,'') FROM sessions WHERE id_hash=?`, hash).Scan(&active); err != nil {
		return id, err
	}
	if active == "" {
		return id, ErrSession
	}
	id.user, err = store.GetUser(ctx, q, id.row.UserID)
	if err != nil {
		return id, err
	}
	if err := tenantPolicy(ctx, q, id.user, id.row, s.Clock.Now()); err != nil {
		return id, err
	}
	if s.split && !platformSAMLSessionAllowed(ctx, q, id.user) {
		return id, ErrSession
	}
	id.TenantSession, err = enter(ctx, q, &id.user, projection, active, false)
	if errors.Is(err, ErrSession) {
		id.lostTenant = active
	}
	return id, err
}

// touchEvery is how often a session that is in use records it.
const touchEvery = time.Minute

// AuthenticateSession reads the binding and its current grants together, on
// one snapshot. Only a session that ends here needs the write lock: a request
// that reads never waits for another person's change. The combined path keeps
// its existing lookup, idle touch and team reader.
func (s *Service) AuthenticateSession(ctx context.Context, token string) (store.User, TenantSession, error) {
	if (s.cellDB == nil && !s.split) || token == "" || len(token) > 128 {
		return store.User{}, TenantSession{}, ErrSession
	}
	projection, err := s.sessionProjection(ctx, s.DB.SQL())
	if err != nil {
		return store.User{}, TenantSession{}, err
	}
	if projection == "" {
		u, err := s.authenticateCombined(ctx, token)
		return u, TenantSession{}, err
	}
	hash := digest(token)
	var id tenantIdentity
	err = s.DB.Read(ctx, func(tx *sql.Tx) error {
		var err error
		if id, err = s.tenantIdentity(ctx, tx, hash); err != nil {
			return err
		}
		if s.split {
			id.Projected = false
			id.user.TeamGrants = nil
		}
		if id.Projected {
			id.user.TeamGrants, err = store.TeamGrants(ctx, tx, id.user)
		}
		return err
	})
	if errors.Is(err, ErrSession) && id.row.UserID != "" {
		if err := s.endLostSession(ctx, hash); err != nil {
			return store.User{}, TenantSession{}, err
		}
		return store.User{}, TenantSession{}, ErrSession
	}
	if err != nil {
		return store.User{}, TenantSession{}, err
	}
	if id.ActiveTenantID == "" {
		return store.User{}, TenantSession{}, ErrSession
	}
	if now := s.Clock.Now(); dueTouch(id.row.LastSeen, now) {
		// The next request writes it if this one finds the database in use.
		if err := s.DB.TxSoon(ctx, func(tx *sql.Tx) error { return touch(ctx, tx, hash, id.row.LastSeen, now) }); err != nil && !errors.Is(err, store.ErrBusy) {
			return store.User{}, TenantSession{}, err
		}
	}
	return id.user, id.TenantSession, nil
}

// endLostSession ends a session that a snapshot found invalid, unless it is
// valid after all.
func (s *Service) endLostSession(ctx context.Context, hash string) error {
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		id, err := s.tenantIdentity(ctx, tx, hash)
		if errors.Is(err, ErrSession) && id.row.UserID != "" {
			// Commit the invalidation before reporting refusal. A later regrant
			// must not revive an observed-invalid session or its confirmations.
			if err := endTenantSession(ctx, tx, hash); err != nil {
				return err
			}
			if id.lostTenant != "" {
				return s.Audit.AppendTx(audit.WithoutActingTeam(ctx), tx, audit.Event{Actor: id.row.UserID, Action: "session.ended", ObjectType: "tenant", ObjectID: id.lostTenant, Detail: map[string]any{"reason": "tenant_access_lost"}})
			}
			return nil
		}
		if errors.Is(err, ErrSession) {
			return nil // another request has ended it
		}
		return err
	})
}

func endTenantSession(ctx context.Context, tx *sql.Tx, hash string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM sign_in_flows WHERE session_hash=? AND state IN ('pending','exchanging','confirmed')`, hash); err != nil {
		return err
	}
	return store.DeleteSession(ctx, tx, hash)
}

// SwitchTenant never moves a session in place. The old session, its open
// proofs/drafts and the replacement are one immediate transaction with audit.
func (s *Service) SwitchTenant(ctx context.Context, token, from, to string) (Session, error) {
	if token == "" || len(token) > 128 || from == "" {
		return Session{}, ErrSession
	}
	if to == "" || from == to {
		return Session{}, store.ErrNotFound
	}
	next, err := s.newSession()
	if err != nil {
		return Session{}, err
	}
	old := digest(token)
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		id, err := s.tenantIdentity(ctx, tx, old)
		if err != nil {
			return err
		}
		if id.ActiveTenantID != from {
			return ErrSession
		}
		if !slices.Contains(id.TenantIDs, to) {
			return store.ErrNotFound
		}
		next.User, err = store.GetUser(ctx, tx, id.user.ID)
		if err != nil {
			return err
		}
		next.TenantSession, err = enter(ctx, tx, &next.User, id.projection, to, false)
		if err != nil {
			return err
		}
		if s.split {
			next.Projected = false
			next.User.TeamGrants = nil
		}
		next.Expires = id.row.Expires
		var proof struct {
			at           sql.NullInt64
			role, method sql.NullString
		}
		if err := tx.QueryRowContext(ctx, `SELECT confirmed_ms,confirmed_role,confirmed_method FROM sessions WHERE id_hash=?`, old).Scan(&proof.at, &proof.role, &proof.method); err != nil {
			return err
		}
		if err := endTenantSession(ctx, tx, old); err != nil {
			return err
		}
		hash := digest(next.Token)
		if err := store.CreateSession(ctx, tx, store.Session{IDHash: hash, UserID: next.User.ID, CSRFHash: digest(next.CSRF), Created: id.row.Created, Expires: next.Expires, LastSeen: s.Clock.Now()}); err != nil {
			return err
		}
		if err := bindTenant(ctx, tx, hash, to); err != nil {
			return err
		}
		// The person stays the same, so what they proved stays too. It counts
		// only where they have the role they proved it with.
		if proof.at.Valid && !s.Clock.Now().Before(id.row.LastSeen) {
			if _, err := tx.ExecContext(ctx, `UPDATE sessions SET confirmed_ms=?,confirmed_role=?,confirmed_method=? WHERE id_hash=?`, proof.at, proof.role, proof.method, hash); err != nil {
				return err
			}
		}
		if s.split {
			return s.Audit.SessionEntry(audit.ByPlatformAdministrator(ctx, next.PlatformAdmin), tx, next.User.ID, from, to)
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: next.User.ID, Action: "session.tenant_switched", ObjectType: "tenant", ObjectID: to, Detail: map[string]any{"from": from}})
	})
	if err != nil {
		return Session{}, err
	}
	return next, nil
}

func (s *Service) RenameTenant(ctx context.Context, token, active, target, previous, next string) error {
	return s.registryChange(ctx, token, active, func(tx *sql.Tx, actor string) error {
		if err := store.RenameTenant(ctx, tx, target, previous, next); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "tenant.renamed", ObjectType: "tenant", ObjectID: target})
	})
}

func (s *Service) ChangeTenantRetention(ctx context.Context, token, active, target string, previous, next int) error {
	return s.registryChange(ctx, token, active, func(tx *sql.Tx, actor string) error {
		if err := store.ChangeTenantRetention(ctx, tx, target, previous, next); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "tenant.retention_changed", ObjectType: "tenant", ObjectID: target, Detail: map[string]any{"previousDays": previous, "days": next}})
	})
}

func (s *Service) registryChange(ctx context.Context, token, active string, change func(*sql.Tx, string) error) error {
	if !s.split || token == "" || len(token) > 128 || active == "" {
		return ErrSession
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		id, err := s.tenantIdentity(ctx, tx, digest(token))
		if err != nil {
			return err
		}
		if id.ActiveTenantID != active {
			return ErrSession
		}
		if !id.PlatformAdmin {
			return authz.ErrRole
		}
		return change(tx, id.user.ID)
	})
}

// InstallationChange runs a change of the installation's own settings and
// checks the administrator again in the same transaction: in tenant mode a
// platform administrator, otherwise an administrator of the server.
func (s *Service) InstallationChange(ctx context.Context, token, active string, user store.User, change func(*sql.Tx, string) error) error {
	if s.split {
		return s.registryChange(ctx, token, active, change)
	}
	if token == "" {
		return ErrSession
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		valid, err := s.ConfirmationSessionValid(ctx, tx, token, user)
		if err != nil {
			return err
		}
		if !valid {
			return ErrSession
		}
		if authz.Role(user.Role) != authz.Admin {
			return authz.ErrRole
		}
		return change(tx, user.ID)
	})
}
