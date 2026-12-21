package app

import (
	"bytes"
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Compare with the still-open verified backup/prepare snapshot, not just its
// audit head. The writer independently recomputes ownership before rewrap.
// Success is not committable until the rest of the role change succeeds.
func transferSplitSecrets(ctx context.Context, source, writer *sql.Tx, installation string, from, to *vault.Vault) error {
	if ctx == nil || ctx.Err() != nil || source == nil || writer == nil || source == writer {
		return tenancy.ErrUnavailable
	}
	plan, err := store.ReadSplitSecretPlan(ctx, source)
	if err != nil || !sameSplitEnvelopes(ctx, source, writer, plan) || !checkSplitVersions(ctx, source, writer, plan, from) ||
		!checkSplitACMEAccounts(ctx, source, writer, from) {
		return tenancy.ErrUnavailable
	}
	if err := store.RewrapSplitSecrets(ctx, writer, installation, from, to); err != nil || !checkSplitVersions(ctx, source, writer, plan, to) ||
		!checkSplitACMEAccounts(ctx, source, writer, to) {
		return tenancy.ErrUnavailable
	}
	return nil
}

func sameSplitEnvelopes(ctx context.Context, source, writer *sql.Tx, plan store.SplitSecretPlan) bool {
	const query = `SELECT id,object_id,purpose,created_ms,key_version,wrapped_dek,ciphertext FROM main.secrets ORDER BY id COLLATE BINARY`
	left, err := source.QueryContext(ctx, query)
	if err != nil {
		return false
	}
	defer left.Close()
	right, err := writer.QueryContext(ctx, query)
	if err != nil {
		return false
	}
	defer right.Close()
	for range len(plan) {
		if !left.Next() || !right.Next() || !sameSplitEnvelope(left, right, plan) {
			return false
		}
	}
	return !left.Next() && !right.Next() && left.Err() == nil && right.Err() == nil && ctx.Err() == nil
}

func sameSplitEnvelope(left, right *sql.Rows, plan store.SplitSecretPlan) bool {
	type metadata struct {
		id, object, purpose string
		created             int64
		version             uint32
	}
	var before, after metadata
	var a, b, c, d []byte
	defer func() { clear(a); clear(b); clear(c); clear(d) }()
	return left.Scan(&before.id, &before.object, &before.purpose, &before.created, &before.version, &a, &b) == nil &&
		right.Scan(&after.id, &after.object, &after.purpose, &after.created, &after.version, &c, &d) == nil &&
		before == after && plan[before.id] != store.SplitSecretUnknown && bytes.Equal(a, c) && bytes.Equal(b, d)
}
