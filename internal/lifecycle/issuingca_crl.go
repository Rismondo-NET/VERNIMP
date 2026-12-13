package lifecycle

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (a Acting) RetryIssuingCRL(ctx context.Context, id string) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	s := a.s
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := store.IssuingCAKind(ctx, tx, id); err != nil {
			return err
		}
		count, err := store.RetryParkedIssuingCRLs(ctx, tx, id)
		if err != nil || count == 0 {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "issuing_ca.crl_retry_requested",
			ObjectType: "ca_profile", ObjectID: id, Detail: map[string]any{"keys": count}})
	})
}
