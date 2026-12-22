package app

import (
	"context"
	"crypto/sha256"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Transaction-local witness only. Capture immediately after successful rewrap,
// before removing any bindings. Never reconstruct it from a reopened cell.
type retainedSplitRow struct {
	object, purpose     string
	created             int64
	wrapped, ciphertext [sha256.Size]byte
}

type retainedSplitSecrets map[string]retainedSplitRow

func captureRetainedSplitSecrets(ctx context.Context, source, writer *sql.Tx, ring *vault.Vault) (retainedSplitSecrets, error) {
	if source == nil || writer == nil || source == writer || ring == nil || ring.CurrentVersion() != 1 {
		return nil, tenancy.ErrUnavailable
	}
	plan, err := store.ReadSplitSecretPlan(ctx, source)
	if err != nil {
		return nil, tenancy.ErrUnavailable
	}
	// The two platform pairs, a stored sign-in key and the release token move
	// unchanged. The same snapshot must classify exactly those as moved.
	credentials, err := store.SplitMovedCredentials(ctx, source)
	if err != nil {
		return nil, tenancy.ErrUnavailable
	}
	expected := 2 + len(credentials)
	for _, id := range credentials {
		if plan[id] != store.SplitSecretPlatformPair {
			return nil, tenancy.ErrUnavailable
		}
	}
	want := make(retainedSplitSecrets)
	var probes, moved int
	for id, class := range plan {
		switch class {
		case store.SplitSecretPlatformPair:
			moved++
			continue
		case store.SplitSecretKEKProbe:
			probes++
		case store.SplitSecretTenant:
		default:
			return nil, tenancy.ErrUnavailable
		}
		var original retainedSplitRow
		if source.QueryRowContext(ctx, `SELECT object_id,purpose,created_ms FROM main.secrets WHERE id=? COLLATE BINARY`, id).
			Scan(&original.object, &original.purpose, &original.created) != nil {
			return nil, tenancy.ErrUnavailable
		}
		row, ok := readRetainedSplitRow(ctx, writer, id, ring)
		if !ok || row.object != original.object || row.purpose != original.purpose || row.created != original.created {
			return nil, tenancy.ErrUnavailable
		}
		want[id] = row
	}
	if probes != 1 || moved != expected || ctx.Err() != nil {
		return nil, tenancy.ErrUnavailable
	}
	return want, nil
}

func readRetainedSplitRow(ctx context.Context, tx *sql.Tx, id string, ring *vault.Vault) (retainedSplitRow, bool) {
	var r retainedSplitRow
	var box vault.Sealed
	defer func() { clear(box.WrappedDEK); clear(box.Ciphertext) }()
	const query = `SELECT object_id,purpose,created_ms,key_version,wrapped_dek,ciphertext FROM main.secrets
		WHERE id=? COLLATE BINARY AND typeof(id)='text' AND typeof(object_id)='text' AND typeof(purpose)='text'
		AND typeof(created_ms)='integer' AND typeof(key_version)='integer' AND key_version=1
		AND typeof(wrapped_dek)='blob' AND typeof(ciphertext)='blob'`
	if tx.QueryRowContext(ctx, query, id).Scan(&r.object, &r.purpose, &r.created, &box.KeyVersion, &box.WrappedDEK, &box.Ciphertext) != nil {
		return retainedSplitRow{}, false
	}
	value, err := ring.Open(r.object, r.purpose, box)
	value.Zero()
	if err != nil {
		return retainedSplitRow{}, false
	}
	r.wrapped, r.ciphertext = sha256.Sum256(box.WrappedDEK), sha256.Sum256(box.Ciphertext)
	return r, true
}

func (want retainedSplitSecrets) check(ctx context.Context, tx *sql.Tx, ring *vault.Vault) error {
	var n int
	if len(want) == 0 || tx == nil || ring == nil || ring.CurrentVersion() != 1 ||
		tx.QueryRowContext(ctx, `SELECT count(*) FROM main.secrets`).Scan(&n) != nil || n != len(want) {
		return tenancy.ErrUnavailable
	}
	for id, expected := range want {
		if actual, ok := readRetainedSplitRow(ctx, tx, id, ring); !ok || actual != expected {
			return tenancy.ErrUnavailable
		}
	}
	return ctx.Err()
}
