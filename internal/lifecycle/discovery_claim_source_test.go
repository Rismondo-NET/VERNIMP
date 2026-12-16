package lifecycle

import (
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/discovery"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

func TestDiscoveryClaimUsesSavedIssuerSource(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "claim.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	clk := clock.NewFake(testNotBefore)
	s := Service{DB: db, Clock: clk, Audit: audit.New(db, clk)}
	scan := discovery.Service{DB: db, Clock: clk}
	for _, source := range []string{store.CASourceACME, store.CASourceVernimp, store.CASourceADCS, store.CASourceManual} {
		if err := store.CreateCAProfile(ctx, db.SQL(), store.CAProfile{ID: source, Source: source, Name: source, Environment: store.EnvStaging, Created: clk.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	for _, source := range []string{store.CASourceVernimp, store.CASourceADCS} {
		key, err := pki.GenerateKey(pki.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		name := source + ".example.test"
		tpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{name}, NotBefore: clk.Now(), NotAfter: clk.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		x, err := scan.Record(ctx, discovery.Observation{SourceID: discovery.NetworkSource, Place: name, Host: name, Port: 443, Protocol: "tls", Served: true, Certificates: []*x509.Certificate{leaf}})
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []DiscoveryClaimInput{
			{CAProfileID: store.CASourceACME}, {CAProfileID: store.CASourceManual}, {CAProfileID: "missing"},
			{CAProfileID: source, DNSProfileIDs: []string{"stale"}}, {CAProfileID: source, Environment: store.EnvLab},
		} {
			bad.Name = name
			if _, err := s.doClaimDiscovery(ctx, "admin", x.ID, bad); !errors.Is(err, ErrInvalid) {
				t.Fatalf("expected invalid claim for %+v, got %v", bad, err)
			}
		}
		input := DiscoveryClaimInput{Name: name, CAProfileID: source, Draft: &DiscoveryDraftInput{}}
		claim, err := s.doClaimDiscovery(ctx, "admin", x.ID, input)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := store.GetCertificate(ctx, db.SQL(), claim.CertificateID)
		if err != nil || cert.CAProfileID != source || len(cert.DNSProfileIDs) != 0 || cert.ACMEPreauthorizedOnly || cert.Environment != store.EnvStaging ||
			len(cert.Names) != 1 || cert.Names[0] != name || claim.Draft == nil || claim.Draft.Mode != "monitor_only" {
			t.Fatalf("claim: %+v certificate: %+v error: %v", claim, cert, err)
		}
		if _, err := store.LatestVersion(ctx, db.SQL(), cert.ID); !errors.Is(err, store.ErrNotFound) {
			t.Fatal("claim must not issue")
		}
		if _, err := s.doClaimDiscovery(ctx, "admin", x.ID, input); !errors.Is(err, ErrConflict) {
			t.Fatalf("duplicate claim: %v", err)
		}
	}
}
