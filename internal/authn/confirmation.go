package authn

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const RecentConfirmationLifetime = 10 * time.Minute

type Confirmation struct {
	Method string
	At     time.Time
	Reused bool
	// ID joins the platform's record of a proof spent in a tenant with the
	// tenant's record of the action.
	ID string
}

// OrderInstallConfirmation checks only the choice for orders and updates.
func (s *Service) OrderInstallConfirmation(ctx context.Context, q store.Querier, token string, user store.User) (Confirmation, error) {
	c, err := s.SessionConfirmations(ctx, q, token, user)
	return c.OrderInstall, err
}

// RenewalConfirmation checks only the choice for standing renewal grants.
func (s *Service) RenewalConfirmation(ctx context.Context, q store.Querier, token string, user store.User) (Confirmation, error) {
	c, err := s.SessionConfirmations(ctx, q, token, user)
	return c.Renewal, err
}

// HostAdoptionConfirmation checks only the choice for adopting or confirming
// one named pending host. The order and update choice never stands in for it.
func (s *Service) HostAdoptionConfirmation(ctx context.Context, q store.Querier, token string, user store.User) (Confirmation, error) {
	c, err := s.SessionConfirmations(ctx, q, token, user)
	return c.HostAdoption, err
}

// LoginConfirmations reads the order and renewal choices. It is kept for
// callers that predate host adoption; it never reports that choice.
func (s *Service) LoginConfirmations(ctx context.Context, q store.Querier, token string, user store.User) (orderInstall, renewal Confirmation, err error) {
	c, err := s.SessionConfirmations(ctx, q, token, user)
	return c.OrderInstall, c.Renewal, err
}

// SessionConfirmations holds the sign-in choices still valid for a session.
// A zero Confirmation means that choice is not available.
type SessionConfirmations struct {
	OrderInstall Confirmation
	Renewal      Confirmation
	HostAdoption Confirmation
}

// SessionConfirmations reads the independent administrator choices without
// opening the recent approval window. Callers must recheck the selected
// action in the transaction that admits it.
func (s *Service) SessionConfirmations(ctx context.Context, q store.Querier, token string, user store.User) (SessionConfirmations, error) {
	var out SessionConfirmations
	if token == "" || len(token) > 128 || user.Disabled || user.Role != string(authz.Admin) {
		return out, nil
	}
	// Ignore any directory choices persisted by earlier versions.
	if UserSource(user) != SourceLocal {
		return out, nil
	}
	now := s.Clock.Now()
	var created int64
	var orders, renewals, adoption bool
	// Both the sign-in and the last observed activity must predate this
	// check, even when the clock has moved backwards.
	err := q.QueryRowContext(ctx, `SELECT s.created_ms,s.order_install_confirm,s.renewal_confirm,s.host_adoption_confirm FROM sessions s JOIN users u ON u.id=s.user_id
		WHERE s.id_hash=? AND (s.order_install_confirm=1 OR s.renewal_confirm=1 OR s.host_adoption_confirm=1)
		AND u.id=? AND u.role=? AND u.disabled=0 AND u.team_only=0 AND u.request_only=0
		AND u.idp_tenant=? AND u.idp_subject=?
		AND s.expires_ms>? AND s.created_ms<=s.last_seen_ms AND s.last_seen_ms BETWEEN ? AND ?`,
		digest(token), user.ID, user.Role, user.IDPTenant, user.IDPSubject,
		store.Ms(now), store.Ms(now.Add(-SessionIdle)), store.Ms(now)).Scan(&created, &orders, &renewals, &adoption)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	at := store.T(created)
	proof := Confirmation{Method: "session_login", At: at, Reused: true}
	if orders {
		out.OrderInstall = proof
	}
	if renewals {
		out.Renewal = proof
	}
	if adoption {
		out.HostAdoption = proof
	}
	return out, nil
}

// RememberConfirmation opens the approval window after a fresh confirmation
// for an approval. Other confirmation purposes do not use it.
func (s *Service) RememberConfirmation(ctx context.Context, token string, user store.User, method string) (Confirmation, error) {
	if token == "" || UserSource(user) == SourceLDAP {
		return Confirmation{}, ErrSession
	}
	now := store.T(store.Ms(s.Clock.Now()))
	res, err := s.DB.SQL().ExecContext(ctx, `UPDATE sessions SET confirmed_ms=?,confirmed_role=?,confirmed_method=?
		WHERE id_hash=? AND user_id=? AND expires_ms>? AND last_seen_ms>=?
		AND EXISTS (SELECT 1 FROM users WHERE id=? AND role=? AND disabled=0)`,
		store.Ms(now), user.Role, method, digest(token), user.ID, store.Ms(now), store.Ms(now.Add(-SessionIdle)), user.ID, user.Role)
	if err != nil {
		return Confirmation{}, err
	}
	if count, err := res.RowsAffected(); err != nil || count != 1 {
		return Confirmation{}, errors.Join(ErrSession, err)
	}
	return Confirmation{Method: method, At: now}, nil
}

// ConfirmationSessionValid checks a fresh action's session again in the
// transaction that performs it, without opening the approval window.
func (s *Service) ConfirmationSessionValid(ctx context.Context, q store.Querier, token string, user store.User) (bool, error) {
	var created int64
	now := s.Clock.Now()
	err := q.QueryRowContext(ctx, `SELECT s.created_ms FROM sessions s JOIN users u ON u.id=s.user_id
		WHERE s.id_hash=? AND u.id=? AND u.role=? AND u.disabled=0 AND u.idp_tenant=? AND u.idp_subject=?
		AND s.expires_ms>? AND s.last_seen_ms>=?`,
		digest(token), user.ID, user.Role, user.IDPTenant, user.IDPSubject, store.Ms(now), store.Ms(now.Add(-SessionIdle))).Scan(&created)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if UserSource(user) == SourceLDAP {
		active, minutes, err := store.GetLDAPSessionPolicy(ctx, q, user.IDPTenant)
		age := now.Sub(store.T(created))
		return active && age >= 0 && age < directorySession(minutes), err
	}
	return true, nil
}

// RecentConfirmation reads an unexpired proof of this session and role. A
// backward clock adjustment cannot make a confirmation from the future valid.
func (s *Service) RecentConfirmation(ctx context.Context, q store.Querier, token string, user store.User) (Confirmation, error) {
	var proof Confirmation
	// A pre-upgrade LDAP confirmation cannot attest to current membership.
	if token == "" || UserSource(user) == SourceLDAP {
		return proof, nil
	}
	now := s.Clock.Now()
	var at int64
	err := q.QueryRowContext(ctx, `SELECT s.confirmed_ms,s.confirmed_method FROM sessions s JOIN users u ON u.id=s.user_id
		WHERE s.id_hash=? AND u.id=? AND u.role=? AND u.disabled=0 AND s.confirmed_role=u.role
		AND s.expires_ms>? AND s.last_seen_ms>=? AND s.confirmed_ms<=? AND s.confirmed_ms>?`,
		digest(token), user.ID, user.Role, store.Ms(now), store.Ms(now.Add(-SessionIdle)), store.Ms(now), store.Ms(now.Add(-RecentConfirmationLifetime))).Scan(&at, &proof.Method)
	if errors.Is(err, sql.ErrNoRows) {
		return Confirmation{}, nil
	}
	if err != nil {
		return Confirmation{}, err
	}
	proof.At, proof.Reused = store.T(at), true
	return proof, nil
}
