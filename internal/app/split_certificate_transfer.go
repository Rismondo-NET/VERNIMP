package app

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const splitVersionIDs = "SELECT id FROM main.versions ORDER BY id COLLATE BINARY"

// Reject an unreadable version before admission. This is a read-only
// preflight, independent of the later two-file transfer checks.
func checkSplitSourceVersions(ctx context.Context, tx *sql.Tx, plan store.SplitSecretPlan, ring *vault.Vault) bool {
	if ctx == nil || ctx.Err() != nil || tx == nil || plan == nil || ring == nil {
		return false
	}
	var readOnly bool
	if tx.QueryRowContext(ctx, "PRAGMA query_only").Scan(&readOnly) != nil || !readOnly || !splitVersionNamesSafe(ctx, tx) {
		return false
	}
	rows, err := tx.QueryContext(ctx, splitVersionIDs)
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if rows.Scan(&id) != nil || id == "" {
			return false
		}
		v, err := store.GetVersion(ctx, tx, id)
		if err != nil || v.ID != id || v.OrderID == "" || v.CertificateID == "" || !splitVersionKeyPlanned(plan, v) || !checkSplitLeaf(ctx, tx, ring, v) {
			return false
		}
	}
	return rows.Err() == nil && ctx.Err() == nil
}

// Store readers use unqualified names. Never compare a TEMP shadow
// against the ID list from main, even on the source connection.
func splitVersionNamesSafe(ctx context.Context, tx *sql.Tx) bool {
	var occupied bool
	return tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema)").Scan(&occupied) == nil && !occupied
}

// The caller checks both schemas and the secret ownership plan first.
// Compare the whole history, including expired and restricted versions.
// Check the writer with the source ring before transfer and with the cell
// ring afterwards. No private material enters the plan or the audit log.
func checkSplitVersions(ctx context.Context, source, writer *sql.Tx, plan store.SplitSecretPlan, ring *vault.Vault) bool {
	if ctx == nil || ctx.Err() != nil || source == nil || writer == nil || source == writer || ring == nil || plan == nil {
		return false
	}
	if !splitVersionNamesSafe(ctx, source) || !splitVersionNamesSafe(ctx, writer) {
		return false
	}
	left, err := source.QueryContext(ctx, splitVersionIDs)
	if err != nil {
		return false
	}
	defer left.Close()
	right, err := writer.QueryContext(ctx, splitVersionIDs)
	if err != nil {
		return false
	}
	defer right.Close()
	for left.Next() {
		var a, b string
		if left.Scan(&a) != nil || a == "" || !right.Next() || right.Scan(&b) != nil || a != b {
			return false
		}
		before, err := store.GetVersion(ctx, source, a)
		if err != nil || before.ID != a || before.OrderID == "" || before.CertificateID == "" || !splitVersionKeyPlanned(plan, before) {
			return false
		}
		after, err := store.GetVersion(ctx, writer, b)
		if err != nil || before != after || !checkSplitLeaf(ctx, writer, ring, after) {
			return false
		}
	}
	return !right.Next() && left.Err() == nil && right.Err() == nil && ctx.Err() == nil
}

// Check the stored binding and encoding, without treating migration as
// a trust decision or requiring a historical certificate to be current.
func checkSplitLeaf(ctx context.Context, tx *sql.Tx, ring *vault.Vault, v store.Version) bool {
	leaves, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
	if err != nil || len(leaves) != 1 || string(pki.EncodeCertificatesPEM(leaves...)) != v.LeafPEM {
		return false
	}
	leaf := leaves[0]
	if pki.Fingerprint(leaf) != v.Fingerprint || leaf.SerialNumber.Text(16) != v.Serial || !v.NotBefore.Equal(leaf.NotBefore) || !v.NotAfter.Equal(leaf.NotAfter) {
		return false
	}
	if v.ChainPEM != "" {
		chain, err := pki.ParseCertificatesPEM([]byte(v.ChainPEM))
		if err != nil || string(pki.EncodeCertificatesPEM(chain...)) != v.ChainPEM {
			return false
		}
	}
	if v.KeySecretID == "" {
		return checkSplitKeylessLeaf(ctx, tx, leaf, v)
	}
	keys := keystore.Keystore{Vault: ring}
	secret, err := keys.Get(ctx, tx, v.KeySecretID, v.OrderID, keystore.PurposeCertificateKey)
	defer secret.Zero()
	if err != nil {
		return false
	}
	key, err := pki.ParsePKCS8(secret)
	return err == nil && pki.KeyMatchesCertificate(key, leaf) == nil && ctx.Err() == nil
}
