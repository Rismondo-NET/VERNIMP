package workerchan

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// testRoot makes a certificate whose CA flag and issuer can be wrong.
func testRoot(t *testing.T, ca, selfSigned bool) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := clock.Real().Now()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example Root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: ca, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	parent, signer := tpl, key
	if !selfSigned {
		if signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestTrustRootOperationNamesOneRoot(t *testing.T) {
	t.Parallel()
	root, other := testRoot(t, true, true), testRoot(t, true, true)
	op := func(kind, action, fp string, cert *x509.Certificate) Operation {
		o := Operation{Kind: kind, Root: &RootTrust{Action: action, Fingerprint: fp}}
		if cert != nil {
			o.Root.Certificate = cert.Raw
		}
		return o
	}
	fp := pki.Fingerprint(root)
	for name, o := range map[string]Operation{
		"install": op(TrustRoot, RootInstall, fp, root), "remove": op(TrustRoot, RootRemove, fp, nil), "read": op(ReadRoot, "", fp, nil),
	} {
		if err := o.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	leaf, foreign := testRoot(t, false, true), testRoot(t, true, false)
	with := op(TrustRoot, RootRemove, fp, nil)
	with.Fingerprint = fp
	for name, o := range map[string]Operation{
		"another certificate":  op(TrustRoot, RootInstall, fp, other),
		"no certificate":       op(TrustRoot, RootInstall, fp, nil),
		"not a CA":             op(TrustRoot, RootInstall, pki.Fingerprint(leaf), leaf),
		"not signed by itself": op(TrustRoot, RootInstall, pki.Fingerprint(foreign), foreign),
		"certificate to read":  op(ReadRoot, "", fp, root),
		"action to read":       op(ReadRoot, RootInstall, fp, root),
		"unknown action":       op(TrustRoot, "replace", fp, nil),
		"no root":              {Kind: TrustRoot},
		"root of an inventory": op(Inventory, "", fp, nil),
		"another field":        with,
	} {
		if o.Validate() == nil {
			t.Errorf("accepted: %s", name)
		}
	}
}

// Only the CAs of the tenant itself: never a public one and never a certificate
// that somebody pasted for manual signing.
func TestTrustableRootsAreInternal(t *testing.T) {
	t.Parallel()
	root, leaf := testRoot(t, true, true), testRoot(t, false, true)
	chain := string(pki.EncodeCertificatesPEM(leaf, root))
	for _, c := range []struct {
		ca   store.CAProfile
		want int
	}{
		{store.CAProfile{Source: store.CASourceVernimp, IssuerRootsPEM: chain}, 1},
		{store.CAProfile{Source: store.CASourceADCS, IssuerRootsPEM: chain}, 1},
		{store.CAProfile{Source: store.CASourceACME, PrivateDirectory: true, IssuerRootsPEM: chain}, 1},
		{store.CAProfile{Source: store.CASourceACME, IssuerRootsPEM: chain}, 0},
		{store.CAProfile{Source: store.CASourceManual, IssuerRootsPEM: chain}, 0},
		{store.CAProfile{Source: store.CASourceVernimp}, 0},
	} {
		got, err := TrustableRoots(c.ca)
		if err != nil || len(got) != c.want {
			t.Errorf("%s private=%t: %d roots, want %d: %v", c.ca.Source, c.ca.PrivateDirectory, len(got), c.want, err)
		}
	}
}

// A file is named only for a root that is there and that VERNIMP did not add,
// and only as a path that a person can read.
func TestRootResultSource(t *testing.T) {
	t.Parallel()
	yes, no := true, false
	read := Operation{Kind: ReadRoot, Root: &RootTrust{}}
	const path = "/etc/pki/ca-trust/source/anchors/example.pem"
	for _, c := range []struct {
		result RootResult
		want   bool
	}{
		{RootResult{Trusted: &yes, Added: &no, Source: path}, true},
		{RootResult{Trusted: &yes, Added: &no, Source: "/etc/Beispiel Zertifikate/würzel.crt"}, true},
		{RootResult{Trusted: &yes, Added: &no}, true},
		{RootResult{Trusted: &yes, Added: &yes, Source: path}, false},
		{RootResult{Trusted: &no, Added: &no, Source: path}, false},
		{RootResult{Trusted: &yes, Added: &no, Source: "example.pem"}, false},
		{RootResult{Trusted: &yes, Added: &no, Source: "/etc/a\nb"}, false},
		{RootResult{Trusted: &yes, Added: &no, Source: "/etc/‮gnp.crt"}, false},
		{RootResult{Trusted: &yes, Added: &no, Source: "/etc/\xff"}, false},
		{RootResult{Trusted: &yes, Added: &no, Source: "/" + strings.Repeat("a", 4096)}, false},
	} {
		if got := c.result.valid(read); got != c.want {
			t.Errorf("%q: %t", c.result.Source, got)
		}
	}
}

// A root that is still trusted counts as removed on Linux only with the file that
// brings it in. An agent for Windows names none.
func TestRootRemovalNeedsAProof(t *testing.T) {
	t.Parallel()
	yes, no := true, false
	for _, c := range []struct {
		action         string
		result         RootResult
		windows, linux bool
	}{
		{RootRemove, RootResult{Trusted: &no, Added: &no}, true, true},
		{RootRemove, RootResult{Trusted: &yes, Added: &no, Source: "/etc/example.pem"}, true, true},
		{RootRemove, RootResult{Trusted: &yes, Added: &no}, true, false},
		{RootRemove, RootResult{Trusted: &yes, Added: &yes}, false, false},
		{RootInstall, RootResult{Trusted: &yes, Added: &yes}, true, true},
		{RootInstall, RootResult{Trusted: &yes, Added: &no, Source: "/etc/example.pem"}, true, true},
		{RootInstall, RootResult{Trusted: &yes, Added: &no}, true, false}, // the file can be gone, and the list only old
		{RootInstall, RootResult{Trusted: &no, Added: &no}, false, false},
	} {
		if windows, linux := rootDone(c.action, c.result), rootProven(c.action, c.result); windows != c.windows || linux != c.linux {
			t.Errorf("%s, trusted %t, added %t, %q: Windows %t, Linux %t", c.action, *c.result.Trusted, *c.result.Added, c.result.Source, windows, linux)
		}
	}
}

func TestTrustRootsReportOfEachSystem(t *testing.T) {
	t.Parallel()
	for _, v := range []string{TrustRootsBlocked, TrustRootsOff, TrustRootsUnsupported, TrustRootsUnclear, "other"} {
		windows, linux := v == TrustRootsBlocked, v != TrustRootsBlocked && v != "other"
		if validTrustRoots(v, false) != windows || validTrustRoots(v, true) != linux {
			t.Errorf("%s: Windows %t, Linux %t", v, !windows, !linux)
		}
	}
}
