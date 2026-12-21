package authn

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ConversionSession describes a row that blocks conversion, including idle
// sessions whose stored expiry has not yet passed. No session identifiers.
type ConversionSession struct {
	Name     string    `json:"name"`
	Source   string    `json:"source"`
	Created  time.Time `json:"createdAt"`
	LastSeen time.Time `json:"lastSeenAt"`
	Expires  time.Time `json:"expiresAt"`
	Idle     bool      `json:"idle"`
}

func SignOutOthersRequest(revision string) any {
	return map[string]string{"action": "sign_out_others", "revision": revision}
}

func (s *Service) conversionSessions(ctx context.Context, tx *sql.Tx, actor store.User, token string, now time.Time) ([]ConversionSession, string, error) {
	if actor.Role != string(authz.Admin) || (UserSource(actor) != SourceLocal && UserSource(actor) != SourceDirectory) || s.CheckAccountSession(ctx, tx, actor, token) != nil {
		return nil, "", authz.ErrRole
	}
	keep := digest(token)
	rows, err := tx.QueryContext(ctx, `SELECT s.id_hash, u.username, u.display_name, u.idp_tenant, u.idp_subject,
  s.created_ms, s.last_seen_ms, s.expires_ms FROM main.sessions s JOIN main.users u ON u.id=s.user_id
  WHERE s.expires_ms>? AND s.id_hash<>? ORDER BY s.created_ms DESC, s.id_hash`, store.Ms(now), keep)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	// Bind confirmation to this browser and the exact set shown. Ordinary
	// activity updates last_seen_ms and must not invalidate the dialog.
	var ids strings.Builder
	ids.WriteString("conversion sessions " + keep)
	list := []ConversionSession{}
	for rows.Next() {
		var id string
		var user store.User
		var created, seen, expires int64
		if err := rows.Scan(&id, &user.Username, &user.DisplayName, &user.IDPTenant, &user.IDPSubject, &created, &seen, &expires); err != nil {
			return nil, "", err
		}
		ids.WriteString(" " + id)
		list = append(list, ConversionSession{Name: user.Name(), Source: UserSource(user), Created: store.T(created), LastSeen: store.T(seen), Expires: store.T(expires), Idle: now.Sub(store.T(seen)) > SessionIdle})
	}
	return list, digest(ids.String()), rows.Err()
}

func (s *Service) OtherConversionSessions(ctx context.Context, actor store.User, token string) (list []ConversionSession, revision string, err error) {
	err = s.combinedTx(ctx, func(tx *sql.Tx) error {
		var e error
		list, revision, e = s.conversionSessions(ctx, tx, actor, token, s.Clock.Now())
		return e
	})
	return
}

// SignOutOthers keeps the requesting login. The HTTP handler checks a local
// password before entering the writer. Entra confirmation is spent here.
func (s *Service) SignOutOthers(ctx context.Context, actor store.User, token, revision, reauthID string, stillBlocked bool) error {
	var stale bool
	err := s.combinedTx(ctx, func(tx *sql.Tx) error {
		now := s.Clock.Now()
		list, current, err := s.conversionSessions(ctx, tx, actor, token, now)
		if err != nil {
			return err
		}
		if actor.External() {
			if err := s.spendTenantProof(ctx, tx, actor, token, reauthID, SignOutOthersRequest(revision)); err != nil {
				return authz.ErrRole
			}
		}
		if !stillBlocked || len(list) == 0 || current != revision {
			// A confirmed but unused Microsoft flow would itself block
			// conversion. Consume only this proof, with no session changes.
			stale = true
			return nil
		}
		keep := digest(token)
		if _, err := tx.ExecContext(ctx, `DELETE FROM main.sign_in_flows WHERE state IN ('pending','exchanging','confirmed')
			AND session_hash IN (SELECT id_hash FROM main.sessions WHERE expires_ms>? AND id_hash<>?)`, store.Ms(now), keep); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, "DELETE FROM main.sessions WHERE expires_ms>? AND id_hash<>?", store.Ms(now), keep)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n != int64(len(list)) {
			return store.ErrConflict
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor.ID, Action: "session.others_signed_out", ObjectType: "user", ObjectID: actor.ID, Detail: map[string]any{"count": len(list)}})
	})
	if err == nil && stale {
		return store.ErrConflict
	}
	return err
}
