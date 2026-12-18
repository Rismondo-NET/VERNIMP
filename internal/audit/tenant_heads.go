package audit

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const tenantHeadAction = "backup.tenant_head"

// RecordTenantHead commits with the member result, before the platform snapshot.
// The snapshot's head, not the later backup.created event, must survive restore.
func (w *Writer) RecordTenantHead(ctx context.Context, tx *sql.Tx, tenant, set string, head Head) error {
	if tenant == "" || set == "" || head.Seq < 1 || head.Hash == "" {
		return ErrChainBroken
	}
	return w.AppendTx(WithoutActingTeam(ctx), tx, Event{Actor: "system", Action: tenantHeadAction, ObjectType: "tenant", ObjectID: tenant,
		Detail: map[string]any{"setId": set, "head_seq": head.Seq, "head_hash": head.Hash}})
}

// TenantHead reads an exact set, or the newest checkpoint for this tenant.
// Only use a platform chain already verified against its independent anchor.
func TenantHead(ctx context.Context, platform store.Querier, tenant, set string) (Head, error) {
	var h Head
	err := platform.QueryRowContext(ctx, `SELECT json_extract(detail,'$.head_seq'),json_extract(detail,'$.head_hash')
		FROM audit_log WHERE action=? AND object_type='tenant' AND object_id=? AND outcome='ok'
		AND (?='' OR json_extract(detail,'$.setId')=?) ORDER BY seq DESC LIMIT 1`, tenantHeadAction, tenant, set, set).Scan(&h.Seq, &h.Hash)
	if errors.Is(err, sql.ErrNoRows) {
		return Head{}, store.ErrNotFound
	}
	h.Rows = int(h.Seq)
	return h, err
}

// CheckTenantHead checks a prefix, not equality with today's head. Both chains
// must already have passed full verification. A tenant may predate its first set.
func CheckTenantHead(ctx context.Context, platform store.Querier, tenant string, cell store.Querier) error {
	h, err := TenantHead(ctx, platform, tenant, "")
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	var matches bool
	if err := cell.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM audit_log WHERE seq=? AND hash=?)`, h.Seq, h.Hash).Scan(&matches); err != nil {
		return err
	}
	if !matches {
		return ErrChainBroken
	}
	return nil
}
