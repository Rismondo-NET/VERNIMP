package app

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"maps"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const splitVersionIDs = "SELECT id FROM main.versions ORDER BY id COLLATE BINARY"

// splitUnreadableKeys names every stored key that the conversion could not carry:
// it does not open, does not belong to its certificate or has no owner. One of
// them would otherwise stop the conversion in the middle. The second result is
// false when the check itself could not finish. A version whose key is missing
// without a record of why is listed apart: erased gives the fingerprint of each
// version whose key was deleted on purpose.
func splitUnreadableKeys(ctx context.Context, tx *sql.Tx, plan store.SplitSecretPlan, ring *vault.Vault, erased map[string]string) (out, lost []httpapi.ConversionObject, ok bool) {
	if ctx == nil || ctx.Err() != nil || tx == nil || plan == nil || ring == nil {
		return nil, nil, false
	}
	var readOnly bool
	if tx.QueryRowContext(ctx, "PRAGMA query_only").Scan(&readOnly) != nil || !readOnly || !splitVersionNamesSafe(ctx, tx) {
		return nil, nil, false
	}
	named := map[string]bool{} // secrets that an entry already covers
	versions, ok := splitACMEColumn(ctx, tx, splitVersionIDs)
	if !ok {
		return nil, nil, false
	}
	for _, id := range versions {
		v, err := store.GetVersion(ctx, tx, id)
		if err != nil {
			return nil, nil, false
		}
		list := &out
		if v.ID == id && v.CertificateID != "" && splitVersionKeyPlanned(plan, v) && checkSplitLeaf(ctx, tx, ring, v) {
			if v.KeySecretID != "" {
				continue
			}
			explained, err := splitKeylessExplained(ctx, tx, v, erased)
			if err != nil {
				return nil, nil, false
			}
			if explained {
				continue
			}
			list = &lost
		}
		named[v.KeySecretID] = true
		var name string
		if err := tx.QueryRowContext(ctx, `SELECT name FROM main.certificates WHERE id=?`, v.CertificateID).Scan(&name); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, nil, false
		}
		entry := httpapi.ConversionObject{Label: "Certificate " + cmp.Or(name, v.CertificateID), Link: "#certificates/" + v.CertificateID}
		if !slices.Contains(*list, entry) {
			*list = append(*list, entry)
		}
	}
	profiles, ok := splitACMEColumn(ctx, tx, splitACMEProfiles)
	if !ok {
		return nil, nil, false
	}
	for _, id := range profiles {
		if checkSplitACMEProfile(ctx, tx, ring, id) {
			continue
		}
		if p, err := store.GetCAProfile(ctx, tx, id); err == nil {
			named[p.AccountKeySecretID], named[p.EABSecretID] = true, true
		}
		out = append(out, httpapi.ConversionObject{Label: "Account key of the CA profile " + id, Link: "#settings/ca"})
	}
	keys := keystore.Keystore{Vault: ring}
	// The backup of the conversion refuses these too, but only after admission.
	unproven, err := issuingca.UnprovenKeys(ctx, tx, &keys)
	if err != nil {
		return nil, nil, false
	}
	for _, id := range slices.Sorted(maps.Keys(unproven)) {
		named[id] = true
		out = append(out, httpapi.ConversionObject{Label: "Key of the internal CA " + unproven[id], Link: "#settings/ca"})
	}
	rows, err := tx.QueryContext(ctx, "SELECT id,object_id,purpose FROM main.secrets ORDER BY id COLLATE BINARY")
	if err != nil {
		return nil, nil, false
	}
	defer rows.Close()
	for rows.Next() {
		var id, object, purpose string
		if rows.Scan(&id, &object, &purpose) != nil {
			return nil, nil, false
		}
		secret, err := keys.Get(ctx, tx, id, object, purpose)
		secret.Zero()
		if (err != nil || plan[id] == store.SplitSecretUnknown) && !named[id] {
			out = append(out, httpapi.ConversionObject{Label: purpose + " of " + object})
		}
	}
	return out, lost, rows.Err() == nil && ctx.Err() == nil
}

// A version without a key belongs to a requester who kept it, or its key was
// released later. Every other version key must be a tenant secret of the plan.
func splitVersionKeyPlanned(plan store.SplitSecretPlan, v store.Version) bool {
	return v.KeySecretID == "" || v.OrderID != "" && plan[v.KeySecretID] == store.SplitSecretTenant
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
		if err != nil || before.ID != a || before.CertificateID == "" || !splitVersionKeyPlanned(plan, before) {
			return false
		}
		after, err := store.GetVersion(ctx, writer, b)
		if err != nil || before != after || !checkSplitLeaf(ctx, writer, ring, after) {
			return false
		}
	}
	return !right.Next() && left.Err() == nil && right.Err() == nil && ctx.Err() == nil
}

// Check that the certificate is the recorded one and that its key opens and
// belongs to it. This is no trust decision, and an old certificate may be long
// expired. The stored text itself is carried unchanged and never re-encoded.
func checkSplitLeaf(ctx context.Context, tx *sql.Tx, ring *vault.Vault, v store.Version) bool {
	leaves, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
	if err != nil || len(leaves) != 1 {
		return false
	}
	leaf := leaves[0]
	if pki.Fingerprint(leaf) != v.Fingerprint {
		return false
	}
	if v.KeySecretID == "" {
		return ctx.Err() == nil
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
