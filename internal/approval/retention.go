package approval

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The standing approval for the production retention periods. It names the
// periods themselves, so it covers nothing once they are different.
func retentionObjects(periods string) []Ref {
	return []Ref{{Type: "retention_policy", ID: periods}}
}

// GrantRetention gives the standing approval to erase expired production keys
// and records after these periods. It replaces the one before and has no end
// date. The caller stores the periods in the same transaction.
func (s *Service) GrantRetention(ctx context.Context, tx *sql.Tx, actor, periods string) (string, error) {
	if err := RequireConfirmation(ctx, tx, s.Clock.Now(), RetentionChange); err != nil {
		return "", err
	}
	if active, err := isActiveGlobalAdmin(ctx, tx, actor); err != nil {
		return "", err
	} else if !active {
		return "", invalid("only a global administrator can approve the retention of production certificates")
	}
	grant := Approval{ID: store.NewID("apv"), Kind: Standing, State: StateActive, Action: ActionRetention, Objects: retentionObjects(periods),
		Actions: []string{ActionRetention}, CreatedBy: actor, Created: s.Clock.Now()}
	before, err := s.retentionGrants(ctx, tx)
	if err != nil {
		return "", err
	}
	for _, a := range before {
		if _, err := tx.ExecContext(ctx, `UPDATE approvals SET superseded_by=? WHERE id=?`, grant.ID, a.ID); err != nil {
			return "", err
		}
		if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "approval.superseded", ObjectType: "approval", ObjectID: a.ID,
			Detail: map[string]any{"replacement": grant.ID, "count": 1}}); err != nil {
			return "", err
		}
	}
	return grant.ID, s.insert(ctx, tx, grant, noCAPolicy)
}

// WithdrawRetention revokes the approval, if there is one.
func (s *Service) WithdrawRetention(ctx context.Context, tx *sql.Tx, actor string) error {
	grants, err := s.retentionGrants(ctx, tx)
	if err != nil {
		return err
	}
	for _, a := range grants {
		if err := s.revoke(ctx, tx, actor, a.ID, false); err != nil {
			return err
		}
	}
	return nil
}

// Retention returns the approval in force for exactly these periods.
// ErrUnavailable means there is none.
func (s *Service) Retention(ctx context.Context, q store.Querier, periods string) (string, error) {
	grants, err := s.retentionGrants(ctx, q)
	if err != nil {
		return "", err
	}
	now := s.Clock.Now()
	for _, a := range grants {
		if !now.Before(a.Created) && slices.Equal(a.Objects, retentionObjects(periods)) {
			return a.ID, nil
		}
	}
	return "", ErrUnavailable
}

// RecordRetention records what was deleted under the approval.
func (s *Service) RecordRetention(ctx context.Context, tx *sql.Tx, actor, grant, certificate, version, what string) error {
	if grant == "" {
		return errors.New("a production deletion names no approval")
	}
	return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "approval.used", ObjectType: "approval", ObjectID: grant,
		Detail: map[string]any{"kind": Standing, "action": ActionRetention, "certificate": certificate, "version": version, "deletes": what}})
}

func (s *Service) retentionGrants(ctx context.Context, q store.Querier) ([]Approval, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+cols+` FROM approvals WHERE kind='standing' AND action=? AND state='active' AND superseded_by='' AND `+liveExpiry+` ORDER BY created_ms DESC, rowid DESC`,
		ActionRetention, store.Ms(s.Clock.Now()))
	if err != nil {
		return nil, err
	}
	return collect(rows)
}
