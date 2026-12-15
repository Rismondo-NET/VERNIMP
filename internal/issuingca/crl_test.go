package issuingca

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func testAuthority(t *testing.T) (*Authority, context.Context) {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "authority.sqlite")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	kek := make([]byte, vault.KeySize)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(1, kek)
	clear(kek)
	if err != nil {
		t.Fatal(err)
	}
	clk := clock.NewFake(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	return &Authority{DB: db, Keys: &keystore.Keystore{Vault: v, Clock: clk}, Clock: clk,
		PublicationOrigin: "http://pki.example.test"}, ctx
}

func testRoot(t *testing.T, a *Authority, ctx context.Context) (store.IssuingCAGeneration, *x509.Certificate) {
	t.Helper()
	p := Policy{}
	p.SetDefaults("Test issuing CA")
	id := store.NewID("ca")
	prepared, err := a.PrepareCAKey(p.KeyPolicy)
	if err != nil {
		t.Fatal(err)
	}
	err = a.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := a.CreateRoot(ctx, tx, store.CAProfile{ID: id, Name: "Test issuing CA", Source: store.CASourceVernimp,
			Environment: store.EnvLab, Created: a.Clock.Now()}, p); err != nil {
			return err
		}
		return a.ActivateRoot(ctx, tx, id, prepared)
	})
	if err != nil {
		t.Fatal(err)
	}
	g, err := store.ActiveIssuingCAGeneration(ctx, a.DB.SQL(), id)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(g.CertDER)
	if err != nil {
		t.Fatal(err)
	}
	return g, cert
}

func TestIssuingSignerRefusesAMismatchedSealedKey(t *testing.T) {
	t.Parallel()
	a, ctx := testAuthority(t)
	g, cert := testRoot(t, a, ctx)
	p := Policy{}
	p.SetDefaults(cert.Subject.CommonName)
	prepared, err := a.PrepareCAKey(p.KeyPolicy)
	if err != nil {
		t.Fatal(err)
	}
	keyID, err := a.sealCAKey(ctx, a.DB.SQL(), g.CAProfileID, prepared, p.KeyPolicy)
	if err != nil {
		t.Fatal(err)
	}
	g.KeySecretID = keyID
	if _, err := a.signer(ctx, a.DB.SQL(), g, cert); err == nil {
		t.Fatal("signer accepted a sealed key that differs from its stored CA certificate")
	}
}

func TestIssuingCRLNumberFollowsTheSigningKey(t *testing.T) {
	t.Parallel()
	a, ctx := testAuthority(t)
	g, cert := testRoot(t, a, ctx)
	now := a.Clock.Now()
	number, err := store.NextIssuingCRLNumber(ctx, a.DB.SQL(), g.KeySecretID, now)
	if err != nil || number != g.CRLNumber+1 {
		t.Fatalf("same key must advance by one if the timestamp is the same: %d (%v)", number, err)
	}
	fresh, err := store.NextIssuingCRLNumber(ctx, a.DB.SQL(), "new-key", now)
	if err != nil || fresh != now.Unix() {
		t.Fatalf("a new key must start at the publication timestamp: %d (%v)", fresh, err)
	}
	key, err := a.signer(ctx, a.DB.SQL(), g, cert)
	if err != nil {
		t.Fatal(err)
	}
	if err := signCRL(&g, cert, key, now, 7, number, nil); err != nil {
		t.Fatal(err)
	}
	crl, err := x509.ParseRevocationList(g.CRLDER)
	if err != nil || crl.Number.Int64() != number || crl.CheckSignatureFrom(cert) != nil ||
		!g.CRLRefresh.Equal(now.Add(84*time.Hour)) {
		t.Fatalf("CRL signature, number, or refresh date invalid: %v", err)
	}
}
