package internalca_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type rig struct {
	t     *testing.T
	path  string
	kek   []byte
	clk   *clock.Fake
	db    *store.DB
	auth  *internalca.Authority
	audit *audit.Writer
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{t: t, path: filepath.Join(t.TempDir(), "vernimp.db"), clk: clock.NewFake(time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)), kek: make([]byte, 32)}
	if _, err := rand.Read(r.kek); err != nil {
		t.Fatal(err)
	}
	dbfixture.Seed(t, r.path)
	r.open(r.kek)
	return r
}

func (r *rig) open(kek []byte) {
	r.t.Helper()
	if r.db != nil {
		r.db.Close()
	}
	db, err := store.Open(context.Background(), r.path)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { db.Close() })
	v, err := vault.New(1, kek)
	if err != nil {
		r.t.Fatal(err)
	}
	r.db = db
	r.audit = audit.New(db, r.clk)
	r.auth = &internalca.Authority{DB: db, Keys: &keystore.Keystore{Vault: v, Clock: r.clk}, Clock: r.clk, Audit: r.audit, Hosts: []string{"console.lab.test", "192.168.218.24"}}
}

func verify(t *testing.T, ca *internalca.CA, leafPEM []byte, name string, now time.Time, usage x509.ExtKeyUsage) error {
	t.Helper()
	certs, err := pki.ParseCertificatesPEM(leafPEM)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Certificate())
	_, err = certs[0].Verify(x509.VerifyOptions{Roots: roots, DNSName: name, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{usage}})
	return err
}

func TestEnsureCreatesOnceAndReloadsTheSameCA(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	ctx := context.Background()
	if _, err := r.auth.Load(ctx); !errors.Is(err, internalca.ErrNotFound) {
		t.Fatalf("load before create: %v", err)
	}
	if _, _, err := r.auth.Ensure(ctx, ""); err == nil {
		t.Fatal("a CA was made for an instance without an id")
	}
	ca, created, err := r.auth.Ensure(ctx, "inst_0123456789abcdef01234567")
	if err != nil || !created {
		t.Fatalf("ensure: %v created=%v", err, created)
	}
	c := ca.Certificate()
	if !c.IsCA || !c.BasicConstraintsValid || c.MaxPathLen != 0 || !c.MaxPathLenZero {
		t.Errorf("CA constraints: %+v", c)
	}
	if c.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign {
		t.Errorf("CA key usage: %v", c.KeyUsage)
	}
	if c.PublicKeyAlgorithm != x509.ECDSA || c.PublicKey.(*ecdsa.PublicKey).Curve != elliptic.P256() {
		t.Errorf("CA key is not ECDSA P-256")
	}
	if got := c.NotAfter.Sub(c.NotBefore); got < 3650*24*time.Hour || got > 3660*24*time.Hour {
		t.Errorf("CA validity %v, want about 10 years", got)
	}
	if !strings.Contains(c.Subject.CommonName, "inst_0123456789abcdef01234567") {
		t.Errorf("the CA name does not carry the instance id: %q", c.Subject.CommonName)
	}
	// A second call changes nothing.
	again, created, err := r.auth.Ensure(ctx, "inst_other")
	if err != nil || created || again.Fingerprint() != ca.Fingerprint() {
		t.Fatalf("second ensure: %v created=%v", err, created)
	}
	// A restart (new process: database reopened, vault rebuilt from the key
	// file) serves the same CA.
	r.open(r.kek)
	reloaded, err := r.auth.Load(ctx)
	if err != nil || reloaded.Fingerprint() != ca.Fingerprint() || !bytes.Equal(reloaded.CertificatePEM(), ca.CertificatePEM()) {
		t.Fatalf("reload: %v", err)
	}
	// The same key: what it signed before verifies against the reloaded CA.
	issued, err := ca.IssueServer([]string{"console.lab.test"}, r.clk.Now(), 90*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(t, reloaded, issued.CertPEM, "console.lab.test", r.clk.Now(), x509.ExtKeyUsageServerAuth); err != nil {
		t.Errorf("a certificate of the first run does not verify against the reloaded CA: %v", err)
	}
	// A different key-encryption key does not open it.
	wrong := make([]byte, 32)
	if _, err := rand.Read(wrong); err != nil {
		t.Fatal(err)
	}
	r.open(wrong)
	if _, err := r.auth.Load(ctx); err == nil {
		t.Error("the CA opened under another key-encryption key")
	}
}

func TestTheKeyIsSealedAndNeverInTheDatabaseOrAuditRows(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	ctx := context.Background()
	ca, _, err := r.auth.Ensure(ctx, "inst_aaaaaaaaaaaaaaaaaaaaaaaa")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ca.IssueServer([]string{"a.console.lab.test"}, r.clk.Now(), 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	rows, _, err := r.audit.Recent(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatal("creating the CA left no audit row")
	}
	for _, row := range rows {
		blob := row.Action + row.ObjectID + fmt.Sprint(row.Detail)
		if strings.Contains(blob, ca.Fingerprint()) || strings.Contains(blob, "PRIVATE KEY") {
			t.Errorf("audit row carries CA material: %+v", row)
		}
	}
	r.db.Close()
	r.db = nil
	for _, suffix := range []string{"", "-wal"} {
		raw, err := os.ReadFile(r.path + suffix)
		if err != nil {
			continue
		}
		if bytes.Contains(raw, []byte("PRIVATE KEY")) || bytes.Contains(raw, []byte("EC PRIVATE")) {
			t.Errorf("%s holds a private key in the clear", filepath.Base(r.path+suffix))
		}
	}
}

func TestListenerCertificateVerifiesForItsNamesAndNothingElse(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	ctx := context.Background()
	ca, _, err := r.auth.Ensure(ctx, "inst_bbbbbbbbbbbbbbbbbbbbbbbb")
	if err != nil {
		t.Fatal(err)
	}
	now := r.clk.Now()
	issued, err := ca.IssueServer([]string{"Console.Lab.Test", "192.168.218.24", "fd00::24"}, now, 90*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leaf := mustLeaf(t, issued.CertPEM)
	if !slices.Equal(leaf.DNSNames, []string{"console.lab.test"}) {
		t.Errorf("DNS names: %v", leaf.DNSNames)
	}
	var ips []string
	for _, ip := range leaf.IPAddresses {
		ips = append(ips, ip.String())
	}
	if !slices.Equal(ips, []string{"192.168.218.24", "fd00::24"}) {
		t.Errorf("IP addresses: %v", ips)
	}
	if got := leaf.NotAfter.Sub(now); got != 90*24*time.Hour {
		t.Errorf("valid for %v, want 90 days from now", got)
	}
	if issued.NotAfter != leaf.NotAfter || issued.Serial == "" || issued.Fingerprint != pki.Fingerprint(leaf) {
		t.Errorf("issued metadata does not describe the certificate: %+v", issued)
	}
	for _, name := range []string{"console.lab.test", "192.168.218.24", "fd00::24"} {
		if err := verify(t, ca, issued.CertPEM, name, now, x509.ExtKeyUsageServerAuth); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, name := range []string{"other.lab.test", "192.168.218.25", "lab.test", "x.console.lab.test", "fd00::25"} {
		if err := verify(t, ca, issued.CertPEM, name, now, x509.ExtKeyUsageServerAuth); err == nil {
			t.Errorf("verified for %s, which is not one of its names", name)
		}
	}
	// Only as a server certificate, and only in its time.
	if err := verify(t, ca, issued.CertPEM, "console.lab.test", now, x509.ExtKeyUsageClientAuth); err == nil {
		t.Error("verified as a client certificate")
	}
	if err := verify(t, ca, issued.CertPEM, "console.lab.test", now.Add(91*24*time.Hour), x509.ExtKeyUsageServerAuth); err == nil {
		t.Error("verified after it expired")
	}
	// Not for another installation's CA.
	other := newRig(t)
	otherCA, _, err := other.auth.Ensure(ctx, "inst_cccccccccccccccccccccccc")
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(t, otherCA, issued.CertPEM, "console.lab.test", now, x509.ExtKeyUsageServerAuth); err == nil {
		t.Error("verified against another installation's CA")
	}
	// The key it was issued with belongs to the certificate.
	signer, err := pki.ParsePKCS8(issued.Key)
	if err != nil {
		t.Fatal(err)
	}
	if err := pki.KeyMatchesCertificate(signer, leaf); err != nil {
		t.Error(err)
	}
	if got := issued.Key.String(); got != "[redacted]" {
		t.Errorf("the key prints as %q", got)
	}
}

func TestIPOnlyServerCertificateHasNoCommonName(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	ca, _, err := r.auth.Ensure(context.Background(), "inst_bbbbbbbbbbbbbbbbbbbbbbbb")
	if err != nil {
		t.Fatal(err)
	}
	now := r.clk.Now()
	issued, err := ca.IssueServer([]string{"127.0.0.1"}, now, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer issued.Key.Zero()
	leaf := mustLeaf(t, issued.CertPEM)
	if leaf.Subject.CommonName != "" || len(leaf.DNSNames) != 0 {
		t.Fatal("an IP-only server leaf must not contain a CN or DNS SAN")
	}
	if err := verify(t, ca, issued.CertPEM, "127.0.0.1", now, x509.ExtKeyUsageServerAuth); err != nil {
		t.Fatal(err)
	}
	if err := leaf.VerifyHostname("127.0.0.2"); err == nil {
		t.Fatal("verified for an IP address outside the SAN")
	}
}

func mustLeaf(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()
	certs, err := pki.ParseCertificatesPEM(certPEM)
	if err != nil || len(certs) != 1 {
		t.Fatalf("leaf: %v", err)
	}
	return certs[0]
}

// The CA signs one kind of certificate. This is the proof: the only exported
// way to a signature is IssueServer, what it returns is not a CA and cannot act
// as one, and the requests it refuses are the ones that would widen it.
func TestTheCAcannotIssueACA(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	ctx := context.Background()
	ca, _, err := r.auth.Ensure(ctx, "inst_dddddddddddddddddddddddd")
	if err != nil {
		t.Fatal(err)
	}
	// 1. The surface: no method takes a template, a public key or a parent.
	var methods []string
	typ := reflect.TypeOf(ca)
	for i := range typ.NumMethod() {
		methods = append(methods, typ.Method(i).Name)
	}
	slices.Sort(methods)
	// AgentRoot takes a registry entry and nothing else, and its result can sign
	// for one derived name only (agentroot_test.go).
	if want := []string{"AgentRoot", "Certificate", "CertificatePEM", "Fingerprint", "IssueServer", "IssueWorker"}; !slices.Equal(methods, want) {
		t.Fatalf("the CA's exported methods are %v; a new one that signs needs this test, the review and a reason: want %v", methods, want)
	}
	m, _ := typ.MethodByName("IssueServer")
	in := []reflect.Type{}
	for i := 1; i < m.Type.NumIn(); i++ {
		in = append(in, m.Type.In(i))
	}
	if want := []reflect.Type{reflect.TypeOf([]string{}), reflect.TypeOf(time.Time{}), reflect.TypeOf(time.Duration(0))}; !slices.Equal(in, want) {
		t.Errorf("IssueServer takes %v, want hosts, time and validity only", in)
	}
	// 2. What it issues is not a CA, whatever the names are.
	now := r.clk.Now()
	issued, err := ca.IssueServer([]string{"ca.console.lab.test", "10.0.0.1"}, now, 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leaf := mustLeaf(t, issued.CertPEM)
	if leaf.IsCA || !leaf.BasicConstraintsValid || leaf.KeyUsage&x509.KeyUsageCertSign != 0 || leaf.KeyUsage&x509.KeyUsageCRLSign != 0 {
		t.Errorf("the issued certificate can act as a CA: IsCA=%v usage=%v", leaf.IsCA, leaf.KeyUsage)
	}
	if !slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) {
		t.Errorf("extended key usage: %v", leaf.ExtKeyUsage)
	}
	// 3. Using it as a CA fails: a certificate signed by its key does not chain.
	signer, err := pki.ParsePKCS8(issued.Key)
	if err != nil {
		t.Fatal(err)
	}
	child := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "child"}, DNSNames: []string{"child.lab.test"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	childKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, child, leaf, childKey.Public(), signer)
	if err != nil {
		t.Fatal(err) // creating is allowed by the library; verifying is what matters
	}
	childCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(ca.Certificate())
	inter.AddCert(leaf)
	if _, err := childCert.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: "child.lab.test", CurrentTime: now}); err == nil {
		t.Error("a certificate signed by an issued certificate verifies: the issued certificate acts as a CA")
	}
	// 4. The requests that would widen it are refused.
	for _, hosts := range [][]string{
		nil, {}, {""}, {"*.lab.test"}, {"lab.test."}, {"a b.lab.test"}, {"-bad.lab.test"}, {"a_b.lab.test"}, {"ok.lab.test", "OK.lab.test"},
		{"10.0.0.1", "10.0.0.1"}, {"https://x.lab.test"}, {"x.lab.test:8443"}, {"ca\x00.lab.test"}, {strings.Repeat("a", 64) + ".lab.test"},
	} {
		if _, err := ca.IssueServer(hosts, now, 24*time.Hour); !errors.Is(err, internalca.ErrRequest) {
			t.Errorf("hosts %q accepted (%v)", hosts, err)
		}
	}
	tooMany := make([]string, internalca.MaxHosts+1)
	for i := range tooMany {
		tooMany[i] = "h" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".lab.test"
	}
	if _, err := ca.IssueServer(tooMany, now, 24*time.Hour); !errors.Is(err, internalca.ErrRequest) {
		t.Errorf("%d hosts accepted", len(tooMany))
	}
	for _, valid := range []time.Duration{0, -time.Hour, time.Hour, 500 * 24 * time.Hour} {
		if _, err := ca.IssueServer([]string{"x.console.lab.test"}, now, valid); !errors.Is(err, internalca.ErrRequest) {
			t.Errorf("validity %v accepted", valid)
		}
	}
	// 5. Not after it ran out itself, and never beyond it.
	if _, err := ca.IssueServer([]string{"x.console.lab.test"}, ca.Certificate().NotAfter.Add(time.Hour), 24*time.Hour); err == nil {
		t.Error("issued with an expired CA")
	}
	late, err := ca.IssueServer([]string{"x.console.lab.test"}, ca.Certificate().NotAfter.Add(-24*time.Hour), 90*24*time.Hour)
	if err != nil || mustLeaf(t, late.CertPEM).NotAfter.After(ca.Certificate().NotAfter) {
		t.Errorf("a certificate outlives its CA: %v", err)
	}
}

// Review of M3, finding 3. Operators trust this CA in their browsers. It may
// sign for the domain the console lives in and for local addresses, and for
// nothing else: the limit is in the CA certificate itself, marked critical, so
// that a client refuses anything else even from someone who holds the key.
func TestTheCAIsLimitedToTheConsoleNamesAndLocalAddresses(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	ctx := context.Background()
	ca, _, err := r.auth.Ensure(ctx, "inst_eeeeeeeeeeeeeeeeeeeeeeee")
	if err != nil {
		t.Fatal(err)
	}
	cert := ca.Certificate()
	if !cert.PermittedDNSDomainsCritical {
		t.Error("the name constraints are not critical")
	}
	if len(cert.PermittedDNSDomains) != 2 || cert.PermittedDNSDomains[1] != "console.lab.test" {
		t.Errorf("permitted DNS names: %v, want the reserved name and console.lab.test", cert.PermittedDNSDomains)
	}
	if len(cert.PermittedIPRanges) == 0 {
		t.Fatal("no permitted address ranges: any address could be signed for")
	}
	for _, public := range []string{"8.8.8.8", "2001:4860:4860::8888"} {
		for _, n := range cert.PermittedIPRanges {
			if n.Contains(net.ParseIP(public)) {
				t.Errorf("%s is inside the permitted range %s", public, n)
			}
		}
	}
	now := r.clk.Now()
	for _, hosts := range [][]string{{"www.example.com"}, {"console.lab.test", "login.example.org"}, {"8.8.8.8"}, {"test"}, {"sibling.lab.test"}, {"lab.test"}} {
		if _, err := ca.IssueServer(hosts, now, 24*time.Hour); !errors.Is(err, internalca.ErrRequest) {
			t.Errorf("a certificate for %v was issued: %v", hosts, err)
		}
	}
	for _, hosts := range [][]string{{"console.lab.test"}, {"deep.console.lab.test"}, {"10.1.2.3"}, {"127.0.0.1"}, {"fd00::1"}} {
		if _, err := ca.IssueServer(hosts, now, 24*time.Hour); err != nil {
			t.Errorf("a certificate for %v inside the limits was refused: %v", hosts, err)
		}
	}
}
