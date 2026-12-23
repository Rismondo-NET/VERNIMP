package internalca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// seedCA is a CA with the key of the vectors. The key is made from a sentence
// at test time; no key is kept in the repository.
func seedCA(t *testing.T) *CA {
	t.Helper()
	raw := sha256.Sum256([]byte("vernimp test seed, not a key of any installation"))
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw[:])
	if err != nil {
		t.Fatal(err)
	}
	return &CA{key: key}
}

func created() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }

func mustRoot(t *testing.T, ca *CA, tenant store.Tenant, generation int) *AgentRoot {
	t.Helper()
	if tenant.Created.IsZero() {
		tenant.Created = created()
	}
	root, err := ca.agentRoot(tenant, generation)
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// Names and public keys were computed outside of Go (HMAC and curve arithmetic
// in Python). If this test fails, agents in the field would no longer find
// their server: change the code back, never the values.
func TestAgentRootVectors(t *testing.T) {
	other := store.Tenant{ID: "tenant_0123456789abcdef01234567", State: "active"}
	for _, v := range []struct {
		tenant     store.Tenant
		generation int
		name, key  string
		cert       string
	}{
		{store.Tenant{ID: "tenant_ffffffffffffffffffffffff", Default: true, State: "active"}, 1, "a5ecc33f28f611a2186cb16fc90b17981", "b5339747efcd642ea8f786c930e79cd84e125652fef332d3658615a7408a1dd5", "6e570f3580acc283618ba5d121c48d950d76aed6f67c6400545d8931a330ab0f"},
		{store.Tenant{Default: true}, 2, "a6ff096505efba3274f6b98b5632be0e2", "970cb296c8d27d965c13593077ba1c9114535fa9fad6ef5c679e73c7976f2efb", "0d5d0eac9d4c3353f85add0c2e0baca6c692d0ac791b4a5efa14ca6e1d402669"},
		{other, 1, "a790da89f8ec93a540137d8da317d3757", "fd5254ca64069dcda4c4c899d318b7d6434edb443e940d868b5d13ec2e9e00d4", "96c6765e6bc065d45c8c572016dfb22393715821bd18fe5dacc0997d4c10004d"},
		{other, 2, "aaae317b5df9bddeba1d4c2633afdf7bc", "b34e42ce1bda2800112dfdd1c2dc0a85c970e6f5d3c44166937a8d57a629432e", "9e6dd60b5c67cada35efef8ec46253cda0217e634faaa76a10e45500902dfac9"},
	} {
		root := mustRoot(t, seedCA(t), v.tenant, v.generation)
		if root.Name != v.name+".agents.vernimp.invalid" {
			t.Errorf("name %s, want %s", root.Name, v.name)
		}
		if got := pki.SPKIFingerprint(root.Certificate()); got != v.key {
			t.Errorf("%s: key %s, want %s", v.name, got, v.key)
		}
		// The fingerprint that the console shows and a setup package holds.
		if got := root.Fingerprint(); got != v.cert {
			t.Errorf("%s: certificate %s, want %s", v.name, got, v.cert)
		}
	}
}

func TestAgentRootsAreSeparate(t *testing.T) {
	seen := map[string]string{}
	add := func(label string, ca *CA, tenant store.Tenant, generation int) {
		root := mustRoot(t, ca, tenant, generation)
		for _, value := range []string{root.Name, pki.SPKIFingerprint(root.Certificate())} {
			if before, twice := seen[value]; twice {
				t.Errorf("%s and %s share %s", before, label, value)
			}
			seen[value] = label
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for label, ca := range map[string]*CA{"one": seedCA(t), "other": {key: key}} {
		add(label+" first", ca, store.Tenant{Default: true}, 1)
		// A tenant whose ID is the word of the first one is still another.
		add(label+" named first", ca, store.Tenant{ID: "first"}, 1)
		add(label+" t1", ca, store.Tenant{ID: "t"}, 1)
		add(label+" t11", ca, store.Tenant{ID: "t"}, 11)
		add(label+" t:1", ca, store.Tenant{ID: "t1"}, 1)
	}
}

func TestAgentRootRefused(t *testing.T) {
	for name, tenant := range map[string]store.Tenant{
		"deleted":   {ID: "tenant_0123456789abcdef01234567", State: "deleted", Created: created()},
		"no date":   {ID: "tenant_0123456789abcdef01234567", State: "active"},
		"no tenant": {Created: created()},
		"zero byte": {ID: "t\x001", Created: created()},
	} {
		if _, err := seedCA(t).AgentRoot(tenant); !errors.Is(err, ErrNoAgentRoot) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// One value in 2^32 is no key, so the way past it needs a parser that refuses.
func TestAgentRootKeyRejection(t *testing.T) {
	seed := []byte("vernimp test seed of thirty-two!")
	var offered [][]byte
	key, err := deriveAgentKey(seed, "first", 1, func(c elliptic.Curve, raw []byte) (*ecdsa.PrivateKey, error) {
		offered = append(offered, bytes.Clone(raw))
		if len(offered) < 3 {
			return nil, errors.New("not a key")
		}
		return ecdsa.ParseRawPrivateKey(c, raw)
	})
	if err != nil || len(offered) != 3 {
		t.Fatalf("%d tries, %v", len(offered), err)
	}
	want, err := deriveAgent(seed, "key", "first", 1, 2, 32)
	if err != nil {
		t.Fatal(err)
	}
	got, err := key.Bytes()
	if err != nil || !bytes.Equal(got, want) || bytes.Equal(offered[0], offered[1]) {
		t.Fatal("the third value was not used, or a value came twice")
	}
	if _, err := deriveAgentKey(seed, "first", 1, func(elliptic.Curve, []byte) (*ecdsa.PrivateKey, error) { return nil, errors.New("no") }); err == nil {
		t.Fatal("a key without a value")
	}
	// What the library really refuses: zero, the order, and everything above.
	order := elliptic.P256().Params().N
	for _, n := range []*big.Int{big.NewInt(0), order, new(big.Int).Add(order, big.NewInt(1))} {
		if _, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), n.FillBytes(make([]byte, 32))); err == nil {
			t.Errorf("%x is accepted as a key", n)
		}
	}
}

// What the root is for, and nothing else.
func TestAgentRootSigns(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	root := mustRoot(t, seedCA(t), store.Tenant{ID: "tenant_0123456789abcdef01234567"}, 1)
	other := mustRoot(t, seedCA(t), store.Tenant{ID: "tenant_0123456789abcdef01234568"}, 1)
	issued, err := root.IssueServer([]string{root.Name}, now, 90*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer issued.Key.Zero()
	leaf, err := pki.ParseCertificatesPEM(issued.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(r *AgentRoot, name string) error {
		pool := x509.NewCertPool()
		// The agent's copy, derived on its own.
		pool.AddCert(r.Certificate())
		_, err := leaf[0].Verify(x509.VerifyOptions{Roots: pool, DNSName: name, CurrentTime: now})
		return err
	}
	// The same bytes again, and a copy with other dates: a tenant of an
	// installation that was converted a second time.
	again, err := seedCA(t).AgentRoot(store.Tenant{ID: "tenant_0123456789abcdef01234567", Created: created()})
	if err != nil || !bytes.Equal(again.Certificate().Raw, root.Certificate().Raw) {
		t.Fatalf("the root differs the second time: %v", err)
	}
	later := mustRoot(t, seedCA(t), store.Tenant{ID: "tenant_0123456789abcdef01234567", Created: created().AddDate(0, 1, 0)}, 1)
	for _, own := range []*AgentRoot{again, later} {
		if err := verify(own, root.Name); err != nil {
			t.Errorf("own root: %v", err)
		}
	}
	if until := root.Certificate().NotAfter; !until.Equal(created().AddDate(30, 0, 0)) {
		t.Errorf("valid until %s", until)
	}
	// From 2050 on, dates have another form in a certificate. Both leaves work
	// there, and neither is shortened before the root's own last weeks.
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{time.Date(2050, 6, 1, 0, 0, 0, 0, time.UTC), created().AddDate(30, 0, -91)} {
		csr, err := pki.NewCSR(key, []string{"host.example.test"})
		if err != nil {
			t.Fatal(err)
		}
		agent, err := root.IssueWorker("wrk_0123456789abcdef", csr, at)
		if err != nil {
			t.Fatal(err)
		}
		issued, err := root.IssueServer([]string{root.Name}, at, 90*24*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		issued.Key.Zero()
		server, err := pki.ParseCertificatesPEM(issued.CertPEM)
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AddCert(root.Certificate())
		for leaf, valid := range map[*x509.Certificate]time.Duration{agent: WorkerValidity, server[0]: 90 * 24 * time.Hour} {
			if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: at.Add(valid - time.Hour), KeyUsages: leaf.ExtKeyUsage}); err != nil || !leaf.NotAfter.Equal(at.Add(valid)) {
				t.Errorf("%s: valid until %s: %v", at, leaf.NotAfter, err)
			}
		}
	}
	if verify(other, root.Name) == nil || verify(root, other.Name) == nil {
		t.Error("another tenant's root or name is accepted")
	}
	for _, host := range []string{other.Name, "console.example.test", "sub.vernimp.invalid", "192.0.2.10", "10.0.0.5", "::1"} {
		if _, err := root.IssueServer([]string{host}, now, 24*time.Hour); !errors.Is(err, ErrRequest) {
			t.Errorf("%s: %v", host, err)
		}
	}
	if c := root.Certificate(); strings.Contains(c.Subject.String(), "tenant_") || c.Subject.String() != c.Issuer.String() || !c.MaxPathLenZero {
		t.Errorf("certificate of %s", c.Subject)
	}
}
