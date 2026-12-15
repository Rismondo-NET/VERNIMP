package acme

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type labAnswers []netip.Addr

func (r labAnswers) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return r, nil
}

func TestLabCADirectoryRefusesAddressOutsideLab(t *testing.T) {
	t.Parallel()
	// If a policy accepts the mixed answer, only the first (local) address
	// can be dialled. Use a plain local listener to stop before ACME traffic.
	listener := httptest.NewServer(http.NotFoundHandler())
	defer listener.Close()
	directory := strings.Replace(listener.URL, "http://127.0.0.1", "https://ca.lab.example", 1)
	local := netip.MustParseAddr("127.0.0.1")
	guard := &netguard.Guard{Resolver: labAnswers{local}}
	lab, err := netguard.ParseAddressList([]string{"127.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	s := &Issuer{Guard: guard, Clock: clock.Real(), Environments: authz.Environments{LabDevices: lab}}
	if err := s.Environments.CheckCA(t.Context(), guard, store.EnvLab, directory); err != nil {
		t.Fatal(err)
	}
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	guard.Resolver = labAnswers{local, netip.MustParseAddr("192.168.218.50")}
	_, err = s.connect(t.Context(), store.CAProfile{DirectoryURL: directory, Environment: store.EnvLab, AllowLoopback: true}, "", key)
	if !errors.Is(err, netguard.ErrRefused) || !strings.Contains(err.Error(), "address list of its environment") {
		t.Fatalf("want lab address-list refusal, got %v", err)
	}
}

func TestLabDNSProviderUsesLabAddressList(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	kek := make([]byte, vault.KeySize)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(1, kek)
	clear(kek)
	if err != nil {
		t.Fatal(err)
	}
	keys := &keystore.Keystore{Vault: v, Clock: clock.Real()}
	credential := vault.SecretString("lab-dns-test")
	defer credential.Zero()
	id, err := keys.Put(ctx, db.SQL(), "dns", keystore.PurposeDNSCredential, credential)
	if err != nil {
		t.Fatal(err)
	}
	lab, err := netguard.ParseAddressList([]string{"10.99.0.0/16"})
	if err != nil {
		t.Fatal(err)
	}
	var policy netguard.Policy
	dns := dnsprovider.NewRegistry(dnsprovider.Definition{
		ID: "local", LabOnly: true,
		New: func(_ vault.Secret, env dnsprovider.Env) (dnsprovider.Provider, error) {
			policy = env.With("dns.lab.example")
			return nil, nil
		},
	})
	s := &Issuer{DB: db, Keys: keys, DNS: dns, Clock: keys.Clock, Environments: authz.Environments{LabDevices: lab}}
	if _, err := s.provider(ctx, store.DNSProfile{ID: "dns", Provider: "local", Environment: store.EnvLab, CredentialSecretID: id}); err != nil {
		t.Fatal(err)
	}
	if err := policy.Check("dns.lab.example", netip.MustParseAddr("10.99.0.5")); err != nil {
		t.Errorf("lab address rejected: %v", err)
	}
	if err := policy.Check("dns.lab.example", netip.MustParseAddr("192.168.218.50")); !errors.Is(err, netguard.ErrRefused) {
		t.Errorf("want lab address-list refusal, got %v", err)
	}
	if err := policy.Check("other.lab.example", netip.MustParseAddr("10.99.0.5")); !errors.Is(err, netguard.ErrRefused) {
		t.Errorf("want host refusal, got %v", err)
	}
}
