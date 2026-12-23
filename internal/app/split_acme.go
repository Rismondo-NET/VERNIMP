package app

import (
	"context"
	"database/sql"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const splitACMEProfiles = `SELECT id FROM main.ca_profiles WHERE source='acme' ORDER BY id COLLATE BINARY`

// Orders and issued certificates are not judged again: they are carried byte
// for byte, and a migration is no statement of trust in them. The account and
// EAB keys must open, because later renewals depend on them.

func splitACMEColumn(ctx context.Context, tx *sql.Tx, query string) ([]string, bool) {
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return nil, false
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) != nil || id == "" {
			return nil, false
		}
		out = append(out, id)
	}
	return out, rows.Err() == nil
}

// An unused profile may not have an account yet. Once there is an account
// URL, its key must open with this ring and parse; a profile with a key but
// no account URL can still register. The EAB key only has to open.
func checkSplitACMEProfile(ctx context.Context, tx *sql.Tx, ring *vault.Vault, id string) bool {
	p, err := store.GetCAProfile(ctx, tx, id)
	if err != nil || p.ID != id || p.Source != "acme" {
		return false
	}
	if p.AccountKeySecretID == "" {
		return p.AccountURL == "" && splitACMEEAB(ctx, tx, ring, p)
	}
	return splitACMEAccountKey(ctx, tx, ring, p) && splitACMEEAB(ctx, tx, ring, p)
}

func splitACMEAccountKey(ctx context.Context, tx *sql.Tx, ring *vault.Vault, p store.CAProfile) bool {
	keys := keystore.Keystore{Vault: ring}
	sec, err := keys.Get(ctx, tx, p.AccountKeySecretID, p.ID, keystore.PurposeAccountKey)
	defer sec.Zero()
	if err != nil {
		return false
	}
	_, err = pki.ParsePKCS8(sec)
	return err == nil
}

func splitACMEEAB(ctx context.Context, tx *sql.Tx, ring *vault.Vault, p store.CAProfile) bool {
	if p.EABSecretID == "" {
		return true
	}
	keys := keystore.Keystore{Vault: ring}
	sec, err := keys.Get(ctx, tx, p.EABSecretID, p.ID, acme.PurposeEABKey)
	defer sec.Zero()
	return err == nil && !sec.IsZero()
}

// Account and EAB keys are rewrapped like every tenant secret. Compare the
// references in both files and open them with the ring of this phase: the
// cell's renewals at first start depend on them, not only on decryption.
func checkSplitACMEAccounts(ctx context.Context, source, writer *sql.Tx, ring *vault.Vault) bool {
	if ctx == nil || source == nil || writer == nil || source == writer || ring == nil ||
		!splitVersionNamesSafe(ctx, source) || !splitVersionNamesSafe(ctx, writer) {
		return false
	}
	left, ok := splitACMEColumn(ctx, source, splitACMEProfiles)
	if !ok {
		return false
	}
	right, ok := splitACMEColumn(ctx, writer, splitACMEProfiles)
	if !ok || !slices.Equal(left, right) {
		return false
	}
	for _, id := range left {
		before, err := store.GetCAProfile(ctx, source, id)
		if err != nil {
			return false
		}
		after, err := store.GetCAProfile(ctx, writer, id)
		if err != nil || before.ID != after.ID || before.Source != after.Source || before.Environment != after.Environment ||
			before.AccountURL != after.AccountURL || before.AccountKeySecretID != after.AccountKeySecretID ||
			before.EABKid != after.EABKid || before.EABSecretID != after.EABSecretID || !checkSplitACMEProfile(ctx, writer, ring, id) {
			return false
		}
	}
	return ctx.Err() == nil
}
