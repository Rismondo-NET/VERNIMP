package app

import (
	"context"
	"crypto/x509"
	"database/sql"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Caps the work of one check. A larger inventory is refused, not truncated.
const splitACMEMaxOrders = 20000

// certificatesOK combines the per-source evidence that only the app can
// provide. Neither part is a trust decision or permission to migrate.
func (s splitPreviewSource) certificatesOK(ctx context.Context, tx *sql.Tx) bool {
	return s.manualOK(ctx, tx) && s.acmeOK(ctx, tx)
}

// acmeOK authenticates completed ACME issuance in this snapshot: the account
// key of every ACME profile, and for each valid order its single version, the
// certificate and profile it names, the leaf's names and the issuer signature,
// as recorded. Expired and replaced versions stay part of the history. The
// chain is not re-evaluated against a current trust store: a migration must
// not turn a historical import into a present trust statement. The store owns
// the history replay and row counts; this adds no permission of its own.
func (s splitPreviewSource) acmeOK(ctx context.Context, tx *sql.Tx) bool {
	var orders, profiles int
	if ctx == nil || tx == nil || tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM main.acme_orders),
		(SELECT count(*) FROM main.ca_profiles WHERE source='acme')`).Scan(&orders, &profiles) != nil {
		return false
	}
	if orders == 0 && profiles == 0 {
		return true
	}
	if !s.usedLocal || s.keys == nil || s.keys.Vault == nil || orders > splitACMEMaxOrders || !splitVersionNamesSafe(ctx, tx) {
		return false
	}
	ring := s.keys.Vault
	ids, ok := splitACMEColumn(ctx, tx, `SELECT id FROM main.ca_profiles WHERE source='acme' ORDER BY id COLLATE BINARY`)
	if !ok {
		return false
	}
	for _, id := range ids {
		if !checkSplitACMEProfile(ctx, tx, ring, id) {
			return false
		}
	}
	// Every version that names an ACME order belongs to exactly one valid
	// order. Other states (abandoned, failed) never produced a version.
	var stray bool
	if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.versions v JOIN main.acme_orders o ON o.id=v.order_id
		WHERE o.state<>'valid' OR o.certificate_id IS NOT v.certificate_id)
		OR EXISTS(SELECT 1 FROM main.versions GROUP BY order_id HAVING count(*)>1
			AND order_id IN (SELECT id FROM main.acme_orders))
		OR EXISTS(SELECT 1 FROM main.acme_orders o WHERE o.state NOT IN ('valid','abandoned','failed'))
		OR EXISTS(SELECT 1 FROM main.acme_orders o LEFT JOIN main.ca_profiles c ON c.id=o.ca_profile_id
			WHERE c.id IS NULL OR c.source<>'acme')`).Scan(&stray) != nil || stray {
		return false
	}
	valid, ok := splitACMEColumn(ctx, tx, `SELECT id FROM main.acme_orders WHERE state='valid' ORDER BY id COLLATE BINARY`)
	if !ok {
		return false
	}
	for _, id := range valid {
		if !checkSplitACMEOrder(ctx, tx, ring, id) {
			return false
		}
	}
	return ctx.Err() == nil
}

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

func splitKnownEnvironment(env string) bool {
	return env == store.EnvLab || env == store.EnvStaging || env == store.EnvProduction
}

// An unused profile may not have an account yet. Once there is an account
// URL, its key must open with this ring and parse; a profile with a key but
// no account URL can still register. The EAB key only has to open.
func checkSplitACMEProfile(ctx context.Context, tx *sql.Tx, ring *vault.Vault, id string) bool {
	p, err := store.GetCAProfile(ctx, tx, id)
	if err != nil || p.ID != id || p.Source != "acme" || !splitKnownEnvironment(p.Environment) {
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
	return err == nil && !sec.IsZero() && p.EABKid != ""
}

// One valid order, one version, one certificate of the same ACME profile and
// environment. checkSplitLeaf binds the stored encoding and the key (or, for
// a CSR supplied by the requester, the public CSR) to the leaf.
func checkSplitACMEOrder(ctx context.Context, tx *sql.Tx, ring *vault.Vault, id string) bool {
	var cert, ca, key, version string
	if tx.QueryRowContext(ctx, `SELECT o.certificate_id,o.ca_profile_id,o.key_secret_id,v.id
		FROM main.acme_orders o JOIN main.versions v ON v.order_id=o.id
		WHERE o.id=? COLLATE BINARY AND o.state='valid' AND typeof(o.key_secret_id)='text'
		AND (SELECT count(*) FROM main.versions WHERE order_id=o.id)=1`, id).Scan(&cert, &ca, &key, &version) != nil {
		return false
	}
	c, err := store.GetCertificate(ctx, tx, cert)
	if err != nil || c.ID != cert || c.Deleted || c.CAProfileID != ca || len(c.Names) == 0 {
		return false
	}
	p, err := store.GetCAProfile(ctx, tx, ca)
	if err != nil || p.Source != "acme" || p.Environment != c.Environment || p.AccountURL == "" || p.AccountKeySecretID == "" {
		return false
	}
	v, err := store.GetVersion(ctx, tx, version)
	if err != nil || v.ID != version || v.OrderID != id || v.CertificateID != cert || v.KeySecretID != key ||
		v.Created.IsZero() || !checkSplitLeaf(ctx, tx, ring, v) {
		return false
	}
	leaves, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
	if err != nil || len(leaves) != 1 {
		return false
	}
	leaf := leaves[0]
	if leaf.IsCA || len(leaf.IPAddresses)+len(leaf.URIs)+len(leaf.EmailAddresses) != 0 || !splitSameNames(leaf.DNSNames, c.Names) {
		return false
	}
	// The issuer as recorded: the leaf is signed by the first chain element and
	// each element by the next. No root store and no current time are consulted.
	chain, err := pki.ParseCertificatesPEM([]byte(v.ChainPEM))
	if err != nil || len(chain) == 0 {
		return false
	}
	child := leaf
	for _, issuer := range chain {
		if !issuer.IsCA || child.CheckSignatureFrom(issuer) != nil {
			return false
		}
		child = issuer
	}
	return ctx.Err() == nil
}

// The ACME issuer compares names case-insensitively, ignoring order and duplicates.
func splitSameNames(a, b []string) bool {
	norm := func(in []string) []string {
		out := make([]string, len(in))
		for i, n := range in {
			out[i] = strings.ToLower(n)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return len(a) > 0 && slices.Equal(norm(a), norm(b))
}

// A version without a key exists only for an ACME order placed with the
// requester's public CSR. Accept nothing else: in particular not a key
// released by deletion or erasure, which the erasure blocker covers anyway.
func checkSplitKeylessLeaf(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, v store.Version) bool {
	var cert, key string
	if v.KeySecretID != "" || v.OrderID == "" || tx.QueryRowContext(ctx, `SELECT certificate_id,key_secret_id FROM main.acme_orders
		WHERE id=? COLLATE BINARY AND state='valid' AND typeof(key_secret_id)='text'`, v.OrderID).Scan(&cert, &key) != nil ||
		cert != v.CertificateID || key != "" {
		return false
	}
	der, err := store.CertificatePublicCSR(ctx, tx, v.CertificateID)
	if err != nil || len(der) == 0 {
		return false
	}
	public, _, err := pki.CSRPublicKey(der)
	return err == nil && !leaf.IsCA && pki.PublicKeyMatchesCertificate(public, leaf) == nil && ctx.Err() == nil
}

// Keyless versions are checked by checkSplitLeaf; every other version key
// must be a tenant secret in this snapshot's plan.
func splitVersionKeyPlanned(plan store.SplitSecretPlan, v store.Version) bool {
	return v.KeySecretID == "" || plan[v.KeySecretID] == store.SplitSecretTenant
}

// Account and EAB keys are rewrapped like every tenant secret. Compare the
// references in both files and open them with the ring of this phase: the
// cell's renewals at first start depend on them, not only on decryption.
func checkSplitACMEAccounts(ctx context.Context, source, writer *sql.Tx, ring *vault.Vault) bool {
	if ctx == nil || source == nil || writer == nil || source == writer || ring == nil ||
		!splitVersionNamesSafe(ctx, source) || !splitVersionNamesSafe(ctx, writer) {
		return false
	}
	const query = `SELECT id FROM main.ca_profiles WHERE source='acme' ORDER BY id COLLATE BINARY`
	left, ok := splitACMEColumn(ctx, source, query)
	if !ok {
		return false
	}
	right, ok := splitACMEColumn(ctx, writer, query)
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
