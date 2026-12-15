package acme

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"net/http"
	"net/netip"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestPrivateACMEIssuedChain(t *testing.T) {
	t.Parallel()
	now := clock.Real().Now()
	makeKey := func() crypto.Signer {
		k, err := pki.GenerateKey(pki.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	issue := func(serial int64, ca bool, key crypto.Signer, issuer *x509.Certificate, signer crypto.Signer) *x509.Certificate {
		c := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: big.NewInt(serial).String()},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: ca, BasicConstraintsValid: true}
		if issuer == nil {
			issuer = c
		}
		if ca {
			c.KeyUsage = x509.KeyUsageCertSign
		} else {
			c.DNSNames = []string{"service.example.test"}
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, c, issuer, key.Public(), signer)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	rk, ik, other := makeKey(), makeKey(), makeKey()
	root := issue(1, true, rk, nil, rk)
	wrong := issue(2, true, other, nil, other)
	intermediate := issue(3, true, ik, root, rk)
	leaf := issue(4, false, makeKey(), intermediate, ik)
	b := pki.Bundle{Leaf: leaf, Chain: []*x509.Certificate{intermediate}}
	trusted := string(pki.EncodeCertificatesPEM(root))
	if err := verifyPrivateLeaf(b, trusted, now); err != nil {
		t.Fatal(err)
	}
	if verifyPrivateLeaf(b, string(pki.EncodeCertificatesPEM(wrong)), now) == nil ||
		verifyPrivateLeaf(b, trusted, now.Add(2*time.Hour)) == nil ||
		verifyPrivateLeaf(pki.Bundle{Leaf: leaf}, trusted, now) == nil ||
		verifyPrivateLeaf(pki.Bundle{Leaf: intermediate}, trusted, now) == nil {
		t.Fatal("accepted a wrong root, expired leaf, missing intermediate, or CA")
	}
	leaf.EmailAddresses = []string{"extra@example.test"}
	if verifyPrivateLeaf(b, trusted, now) == nil {
		t.Fatal("accepted an extra identity")
	}
}

type syntheticDirectory struct{ calls int }

func (s *syntheticDirectory) RoundTrip(req *http.Request) (*http.Response, error) {
	s.calls++
	return &http.Response{StatusCode: 200, Body: http.NoBody, Request: req}, nil
}

func TestPrivateACMEOrigin(t *testing.T) {
	t.Parallel()
	base := new(syntheticDirectory)
	transport := privateCAOrigin{host: "ca.example.test:8443", base: base}
	for _, target := range []string{"https://ca.example.test:8443/newOrder", "http://ca.example.test:8443/newOrder", "https://ca.example.test/order", "https://other.example.test:8443/order", "https://user@ca.example.test:8443/order"} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = transport.RoundTrip(req)
		if target == "https://ca.example.test:8443/newOrder" {
			if err != nil {
				t.Fatal(err)
			}
		} else if !errors.Is(err, netguard.ErrRefused) {
			t.Fatal("accepted off-origin URL")
		}
	}
	if base.calls != 1 {
		t.Fatalf("forwarded %d requests", base.calls)
	}
}

func TestPrivateACMEProfileNeverChangesNetworkClass(t *testing.T) {
	t.Parallel()
	const directory = "https://ca.example.test:8443/directory"
	// Static mixed answers ensure no test ever contacts a private address.
	guard := &netguard.Guard{Resolver: labAnswers{netip.MustParseAddr("10.227.45.17"), netip.MustParseAddr("10.227.45.18")}}
	s := &Issuer{Guard: guard, Clock: clock.Real()}
	ca := store.CAProfile{PrivateDirectory: true, Environment: store.EnvProduction, DirectoryURL: directory}
	if _, err := s.connect(t.Context(), ca, "", nil); !errors.Is(err, authz.ErrEnvironment) {
		t.Fatalf("missing pin: %v", err)
	}
	s.Environments.PrivateACMEDirectories = map[string]string{directory: "10.227.45.17"}
	if err := s.Environments.CheckCA(t.Context(), guard, store.EnvProduction, directory); !errors.Is(err, authz.ErrEnvironment) {
		t.Fatalf("mixed address answer: %v", err)
	}
	if _, err := s.connect(t.Context(), ca, "", nil); !errors.Is(err, authz.ErrEnvironment) {
		t.Fatalf("missing dedicated roots: %v", err)
	}
	ca.PrivateDirectory = false
	if _, err := s.connect(t.Context(), ca, "", nil); !errors.Is(err, authz.ErrEnvironment) {
		t.Fatalf("existing public profile reused privately: %v", err)
	}
}
