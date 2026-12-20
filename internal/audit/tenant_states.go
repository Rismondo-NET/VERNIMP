package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var tenantStatePair = regexp.MustCompile(`^pair_[0-9a-f]{24}$`)

type tenantStateFact struct {
	Actor, Action string `json:"-"`
	CorrelationID string `json:"correlationId"`
	Generation    int    `json:"generation"`
}

func tenantStateFacts(ctx context.Context, q store.Querier, tenantID string, generation int) ([]tenantStateFact, error) {
	rows, err := q.QueryContext(ctx, `SELECT actor,action,detail FROM audit_log
		WHERE object_type='tenant' AND object_id=? AND outcome='ok'
		AND action IN ('tenant.suspended','tenant.reactivated') ORDER BY seq`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var facts []tenantStateFact
	seen := make(map[string]bool)
	for rows.Next() {
		var f tenantStateFact
		var detail []byte
		if err := rows.Scan(&f.Actor, &f.Action, &detail); err != nil {
			return nil, err
		}
		if json.Unmarshal(detail, &f) != nil || f.Generation < 1 {
			return nil, errors.New("audit: invalid tenant state detail")
		}
		if f.Generation != generation {
			continue
		}
		if !tenantStatePair.MatchString(f.CorrelationID) || seen[f.CorrelationID] {
			return nil, errors.New("audit: invalid or repeated tenant state correlation")
		}
		seen[f.CorrelationID] = true
		facts = append(facts, f)
	}
	return facts, rows.Err()
}

// CheckTenantStateReceipts checks the existing prefix without appending a
// missing suffix. Callers must verify both chains and hold stable snapshots.
func CheckTenantStateReceipts(ctx context.Context, platform, cell store.Querier, tenantID string, generation int) error {
	if tenantID == "" || generation < 1 {
		return store.ErrConflict
	}
	facts, err := tenantStateFacts(ctx, platform, tenantID, generation)
	if err != nil {
		return err
	}
	_, err = pendingTenantStates(ctx, cell, tenantID, generation, facts)
	return err
}

func pendingTenantStates(ctx context.Context, cell store.Querier, tenantID string, generation int, facts []tenantStateFact) ([]tenantStateFact, error) {
	receipts, err := tenantStateFacts(ctx, cell, tenantID, generation)
	if err != nil {
		return nil, err
	}
	if len(receipts) > len(facts) || !slices.Equal(receipts, facts[:len(receipts)]) {
		return nil, errors.New("audit: tenant state receipts disagree with platform history")
	}
	return facts[len(receipts):], nil
}

// ReplayTenantStates runs after both chains and the tenant binding have been
// verified, before serving the cell. Within one generation, receipts must be a
// prefix of the committed platform transitions: appending cannot repair a gap.
func (w *Writer) ReplayTenantStates(ctx context.Context, platform store.Querier, tenantID string, generation int) error {
	if tenantID == "" || generation < 1 {
		return store.ErrConflict
	}
	ctx = WithoutActingTeam(ctx)
	facts, err := tenantStateFacts(ctx, platform, tenantID, generation)
	if err != nil {
		return err
	}
	return w.db.Tx(ctx, func(tx *sql.Tx) error {
		pending, err := pendingTenantStates(ctx, tx, tenantID, generation, facts)
		if err != nil {
			return err
		}
		for _, f := range pending {
			e := Event{Actor: f.Actor, Action: f.Action, ObjectType: "tenant", ObjectID: tenantID, Outcome: OutcomeOK,
				Detail: map[string]any{"correlationId": f.CorrelationID, "generation": generation}}
			if err := w.AppendTx(ctx, tx, e); err != nil {
				return err
			}
		}
		return nil
	})
}
