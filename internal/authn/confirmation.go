package authn

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Confirmation is proof that the person at a session was there: they signed in
// or confirmed something at this time.
type Confirmation struct {
	Method string
	At     time.Time
	// SignIn: the proof is the sign-in of the session, not a confirmation.
	SignIn bool
	// Reused: the person did not prove it for this action. The proof stands
	// until Until and has to be read again when the action is written.
	Reused bool
	Until  time.Time
	// ID joins the platform's record of a proof spent in a tenant with the
	// tenant's record of the action.
	ID string
}

// confirmAgain is the setting for how long a proof counts, the strictest first.
// No session outlives SessionLifetime.
var confirmAgain = []struct {
	value string
	lasts time.Duration
}{{"always", 0}, {"15m", 15 * time.Minute}, {DefaultConfirmAgain, time.Hour}, {"8h", 8 * time.Hour}, {"session", SessionLifetime}}

const DefaultConfirmAgain = "1h"

// ErrConfirmAgain means that a proof ran out before the action was written.
var ErrConfirmAgain = errors.New("your last confirmation no longer counts: confirm this action again")

// ConfirmAgainRank orders the values of the setting: a higher one asks less
// often. It is negative for a value that does not exist.
func ConfirmAgainRank(value string) int {
	for i, c := range confirmAgain {
		if c.value == value {
			return i
		}
	}
	return -1
}

// ConfirmAgain is what applies: the setting of the installation, or the one of
// the tenant where that is stricter. Both may be empty.
func ConfirmAgain(installation, tenant string) string {
	if ConfirmAgainRank(installation) < 0 {
		installation = DefaultConfirmAgain
	}
	if rank := ConfirmAgainRank(tenant); rank >= 0 && rank < ConfirmAgainRank(installation) {
		return tenant
	}
	return installation
}

// SetConfirmAgain changes the setting in the database of tx, whose history is
// log. detail says how the actor confirmed it.
func SetConfirmAgain(ctx context.Context, tx *sql.Tx, log *audit.Writer, actor, from, to string, detail map[string]any) error {
	if err := store.SetConfirmAgain(ctx, tx, to); err != nil {
		return err
	}
	detail["confirm_again_from"], detail["confirm_again_to"] = from, to
	return log.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "policy.changed", ObjectType: "policy", ObjectID: "confirm_again", Detail: detail})
}

// signInMethod marks a stored proof that is the sign-in itself.
const signInMethod = "sign_in:"

// remember keeps a proof with the session. It counts for the person and the
// role they have now.
func (s *Service) remember(ctx context.Context, q store.Querier, hash string, user store.User, method string, at time.Time) error {
	res, err := q.ExecContext(ctx, `UPDATE sessions SET confirmed_ms=?,confirmed_role=?,confirmed_method=?,last_seen_ms=? WHERE id_hash=? AND user_id=?`,
		store.Ms(at), user.Role, method, store.Ms(s.Clock.Now()), hash, user.ID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return errors.Join(ErrSession, err)
	}
	return nil
}

// touch records that a session was used at now. last is the use before it. If
// the server's clock is behind that, it was set back: the age of the proof is
// unknown, so it ends, also for the time when the clock has caught up again.
func touch(ctx context.Context, q store.Querier, hash string, last, now time.Time) error {
	if !now.Before(last) {
		return store.TouchSession(ctx, q, hash, now)
	}
	// Another request may have done it, and the person confirmed again since.
	_, err := q.ExecContext(ctx, `UPDATE sessions SET last_seen_ms=?,confirmed_ms=NULL,confirmed_role='',confirmed_method='' WHERE id_hash=? AND last_seen_ms=?`,
		store.Ms(now), hash, store.Ms(last))
	return err
}

func dueTouch(last, now time.Time) bool { return now.Before(last) || now.Sub(last) > touchEvery }

// directoryProof is what a Microsoft sign-in proves. Microsoft may answer from
// its own session without asking the person, so only the time it names for
// their last sign-in counts, and without one nothing does.
func (s *Service) directoryProof(at time.Time) Confirmation {
	if now := s.Clock.Now(); at.After(now) {
		at = now
	}
	return Confirmation{Method: SourceDirectory, At: at}
}

// RememberConfirmation keeps a confirmation that was just checked, so that it
// counts for later actions as well.
func (s *Service) RememberConfirmation(ctx context.Context, token string, user store.User, method string) (Confirmation, error) {
	proof := Confirmation{Method: method, At: store.T(store.Ms(s.Clock.Now()))}
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if valid, err := s.ConfirmationSessionValid(ctx, tx, token, user); err != nil || !valid {
			return errors.Join(ErrSession, err)
		}
		return s.remember(ctx, tx, digest(token), user, method, proof.At)
	})
	if err != nil {
		return Confirmation{}, err
	}
	return proof, nil
}

// StandingConfirmation is the last proof of this session that still counts for
// further actions; At is zero when there is none. It is bound to the session,
// the account and its role, and ends with any of them. again is the setting of
// the tenant, if there is one. Every action reads it once more in the
// transaction that performs it.
func (s *Service) StandingConfirmation(ctx context.Context, q store.Querier, token string, user store.User, again string) (Confirmation, error) {
	if token == "" || len(token) > 128 {
		return Confirmation{}, nil
	}
	return s.standing(ctx, q, digest(token), user, again)
}

func (s *Service) standing(ctx context.Context, q store.Querier, hash string, user store.User, again string) (Confirmation, error) {
	var none Confirmation
	row, current, err := s.sessionNow(ctx, q, hash)
	if errors.Is(err, ErrSession) || errors.Is(err, store.ErrNotFound) {
		return none, nil
	}
	if err != nil {
		return none, err
	}
	if current.ID != user.ID || current.Role != user.Role || current.PasswordHash != user.PasswordHash ||
		current.IDPTenant != user.IDPTenant || current.IDPSubject != user.IDPSubject {
		return none, nil
	}
	var at int64
	var role, method string
	if err := q.QueryRowContext(ctx, `SELECT COALESCE(confirmed_ms,0),COALESCE(confirmed_role,''),COALESCE(confirmed_method,'') FROM sessions WHERE id_hash=?`, hash).Scan(&at, &role, &method); err != nil {
		return none, err
	}
	installation, err := store.ConfirmAgain(ctx, q)
	if err != nil {
		return none, err
	}
	lasts := confirmAgain[ConfirmAgainRank(ConfirmAgain(installation, again))].lasts
	proof := Confirmation{At: store.T(at), Until: store.T(at).Add(lasts), Reused: true}
	proof.Method, proof.SignIn = strings.CutPrefix(method, signInMethod)
	// With a clock that was set back the age of the proof is unknown. The next
	// request of the session forgets it (touch).
	now := store.T(store.Ms(s.Clock.Now()))
	if at == 0 || role != current.Role || proof.At.After(row.LastSeen) || row.LastSeen.After(now) || !now.Before(proof.Until) {
		return none, nil
	}
	return proof, nil
}

// sessionNow reads a valid session and its user, with the role in the tenant
// the session is in.
func (s *Service) sessionNow(ctx context.Context, q store.Querier, hash string) (store.Session, store.User, error) {
	projection, err := s.sessionProjection(ctx, q)
	if err != nil {
		return store.Session{}, store.User{}, err
	}
	if projection != "" {
		id, err := s.tenantIdentity(ctx, q, hash)
		return id.row, id.user, err
	}
	row, err := store.GetSession(ctx, q, hash)
	if err != nil {
		return row, store.User{}, err
	}
	u, err := store.GetUser(ctx, q, row.UserID)
	if err != nil {
		return row, u, err
	}
	allowed, err := sessionAllowed(ctx, q, row, u, s.Clock.Now())
	if err == nil && !allowed {
		err = ErrSession
	}
	return row, u, err
}

// ConfirmationSessionValid checks a fresh action's session again in the
// transaction that performs it, without opening the approval window.
func (s *Service) ConfirmationSessionValid(ctx context.Context, q store.Querier, token string, user store.User) (bool, error) {
	var created int64
	now := s.Clock.Now()
	err := q.QueryRowContext(ctx, `SELECT s.created_ms FROM sessions s JOIN users u ON u.id=s.user_id
		WHERE s.id_hash=? AND u.id=? AND CASE WHEN u.request_only THEN 'requester' WHEN u.team_only THEN 'scoped' ELSE u.role END=? AND u.disabled=0 AND u.idp_tenant=? AND u.idp_subject=?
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
