package app

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// One canonical JSON record per line; no verifier, key or plaintext value.
// The source plan supplies classes before commit. On readback classify only
// the unique probe specially; reference ownership needs a separate proof.
func (rows retainedSplitSecrets) digest() ([32]byte, error) {
	var zero [32]byte
	h := sha256.New()
	enc := json.NewEncoder(h)
	if enc.Encode(struct {
		Format string
		Count  int
	}{"offline-split-retained-v1", len(rows)}) != nil {
		return zero, tenancy.ErrUnavailable
	}
	probes := 0
	for _, id := range slices.Sorted(maps.Keys(rows)) {
		r := rows[id]
		if len(id) != 28 || !strings.HasPrefix(id, "sec_") || strings.Trim(id[4:], "0123456789abcdef") != "" ||
			!validSplitBinding(r.object) || !validSplitBinding(r.purpose) || r.wrapped == zero || r.ciphertext == zero {
			return zero, tenancy.ErrUnavailable
		}
		class := "tenant"
		if r.object == keystore.PurposeKEKCheck || r.purpose == keystore.PurposeKEKCheck {
			if r.object != keystore.PurposeKEKCheck || r.purpose != keystore.PurposeKEKCheck {
				return zero, tenancy.ErrUnavailable
			}
			class = "probe"
			probes++
		}
		if enc.Encode(struct {
			ID, Class, Object, Purpose string
			CreatedMS                  int64
			Version                    uint32
			Wrapped, Ciphertext        [32]byte
		}{id, class, r.object, r.purpose, r.created, 1, r.wrapped, r.ciphertext}) != nil {
			return zero, tenancy.ErrUnavailable
		}
	}
	if probes != 1 {
		return zero, tenancy.ErrUnavailable
	}
	return [32]byte(h.Sum(nil)), nil
}

func validSplitBinding(s string) bool {
	return len(s) > 0 && len(s) <= 4096 && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

// The expected values must come from independent authenticated evidence,
// never from the file being checked. Caller verifies role, schema and graph.
func checkRetainedSplitDigest(ctx context.Context, tx *sql.Tx, ring *vault.Vault, count int64, expected [32]byte) error {
	_, err := verifiedRetainedSplitRows(ctx, tx, ring, count, expected)
	return err
}

func verifiedRetainedSplitRows(ctx context.Context, tx *sql.Tx, ring *vault.Vault, count int64, expected [32]byte) (retainedSplitSecrets, error) {
	if tx == nil || ring == nil || ring.CurrentVersion() != 1 || count < 1 || expected == ([32]byte{}) {
		return nil, tenancy.ErrUnavailable
	}
	ids, err := tx.QueryContext(ctx, `SELECT id FROM main.secrets`)
	if err != nil {
		return nil, tenancy.ErrUnavailable
	}
	got := make(retainedSplitSecrets)
	for ids.Next() {
		var id string
		if ids.Scan(&id) != nil || int64(len(got)) >= count {
			ids.Close()
			return nil, tenancy.ErrUnavailable
		}
		got[id] = retainedSplitRow{}
	}
	if ids.Close() != nil || ids.Err() != nil || int64(len(got)) != count {
		return nil, tenancy.ErrUnavailable
	}
	for id := range got {
		row, ok := readRetainedSplitRow(ctx, tx, id, ring)
		if !ok {
			return nil, tenancy.ErrUnavailable
		}
		got[id] = row
	}
	if digest, err := got.digest(); err != nil || digest != expected {
		return nil, tenancy.ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return got, nil
}
