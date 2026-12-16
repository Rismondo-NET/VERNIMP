package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

// The two roots deliberately reuse both name and key. Only the DER differs.
func trustFixtures(t *testing.T) (trustPlan, []*x509.Certificate) {
	t.Helper()
	at := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	makeCert := func(serial int64, ca bool, parent *x509.Certificate) *x509.Certificate {
		t.Helper()
		template := &x509.Certificate{
			Subject: pkix.Name{CommonName: "same name"}, SerialNumber: big.NewInt(serial),
			NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour),
			IsCA: ca, BasicConstraintsValid: true,
		}
		if ca {
			template.KeyUsage = x509.KeyUsageCertSign
		}
		if parent == nil {
			parent = template
		} else {
			template.Subject.CommonName = "child"
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	old, current := makeCert(1, true, nil), makeCert(2, true, nil)
	child := makeCert(3, true, current)
	entry := func(c *x509.Certificate) trustCA {
		return trustCA{fmt.Sprintf("%X", sha256.Sum256(c.Raw)), c.NotBefore, c.NotAfter}
	}
	yes, no := true, false
	return trustPlan{ID: "ca1", AsOf: at, Incomplete: &no, Generations: []trustGeneration{
		{"ca1", 1, "root", &no, &no, []trustCA{entry(old)}},
		{"ca1", 2, "root", &yes, &no, []trustCA{entry(current)}},
		{"ca2", 1, "subordinate", &yes, &no, []trustCA{entry(child), entry(current)}},
	}}, []*x509.Certificate{old, current, child, makeCert(4, false, current)}
}

func TestCompareTrustOffline(t *testing.T) {
	t.Chdir(t.TempDir())
	p, certs := trustFixtures(t)
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	write(t, "ca-plan.json", raw)
	args := []string{"ca-plan.json", "client-cas.pem"}
	check := func(data []byte, wantOK bool, fragments ...string) {
		t.Helper()
		write(t, args[1], data)
		var out strings.Builder
		err := runCompareTrust(args, &out)
		if (err == nil) != wantOK {
			t.Fatalf("unexpected result %v: %s", err, out.String())
		}
		for _, s := range fragments {
			if !strings.Contains(out.String(), s) {
				t.Fatalf("missing %q in %s", s, out.String())
			}
		}
		for _, s := range []string{"verified", "same name", "BEGIN CERTIFICATE", "PRIVATE KEY"} {
			if strings.Contains(out.String(), s) {
				t.Errorf("unexpected %q", s)
			}
		}
		for path, want := range map[string][]byte{args[0]: raw, args[1]: data} {
			got, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatal("input changed")
			}
		}
	}
	check(pki.EncodeCertificatesPEM(certs[0], certs[2]), false,
		"ca1 generation 1 (previous) | Root present in file. SHA-256 "+pki.Fingerprint(certs[0]),
		"ca1 generation 2 (active) | Root missing from file. SHA-256 "+pki.Fingerprint(certs[1]),
		"ca2 generation 1 (active) | Root missing from file. Matching intermediates")
	both := bytes.ReplaceAll(pki.EncodeCertificatesPEM(certs[1], certs[0], certs[1]), []byte("\n"), []byte("\r\n"))
	check(both, true, "Distinct public CA certificates in file (2)", "Client trust unknown", "2026-03-01T10:00:00Z",
		"ca2 generation 1 (active) | Root present in file. SHA-256 "+pki.Fingerprint(certs[1]))
	incomplete := true
	p.Incomplete = &incomplete
	raw, err = json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	write(t, args[0], raw)
	check(both, false, "Incomplete plan", "ca1 generation 1 (previous) | Root present in file")
}

func TestCompareTrustUnclear(t *testing.T) {
	p, certs := trustFixtures(t)
	inventory, err := readTrustInventory(pki.EncodeCertificatesPEM(certs[:3]...))
	if err != nil {
		t.Fatal(err)
	}
	for reason, change := range map[string]func(*trustGeneration){
		"incomplete":  func(g *trustGeneration) { g.Incomplete = g.Active },
		"unknown":     func(g *trustGeneration) { g.Incomplete = nil },
		"empty":       func(g *trustGeneration) { g.Chain = nil },
		"no root":     func(g *trustGeneration) { g.Chain = g.Chain[:1] },
		"kind":        func(g *trustGeneration) { g.Kind = "other" },
		"duplicate":   func(g *trustGeneration) { g.Chain[0] = g.Chain[1] },
		"invalid":     func(g *trustGeneration) { g.Chain[0].Fingerprint = strings.Repeat("Z", 64) },
		"missing":     func(g *trustGeneration) { g.Chain[1].Fingerprint = "" },
		"expired":     func(g *trustGeneration) { g.Chain[0].NotAfter = p.AsOf },
		"future":      func(g *trustGeneration) { g.Chain[1].NotBefore = p.AsOf.Add(time.Second) },
		"wrong order": func(g *trustGeneration) { g.Chain[0], g.Chain[1] = g.Chain[1], g.Chain[0] },
	} {
		g := p.Generations[2]
		g.Chain = append([]trustCA(nil), g.Chain...)
		change(&g)
		if msg, ok := g.compare(p.AsOf, inventory); ok || !strings.HasPrefix(msg, "Unclear.") {
			t.Errorf("%s: %s", reason, msg)
		}
	}
}

func TestCompareTrustRejectsMixedPEM(t *testing.T) {
	p, certs := trustFixtures(t)
	t.Chdir(t.TempDir())
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	write(t, "plan", raw)
	good := string(pki.EncodeCertificatesPEM(certs[0]))
	bad := func(kind string) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: []byte("CANARY")}))
	}
	headers := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"Test": "CANARY"}, Bytes: certs[0].Raw})
	for i, input := range []string{
		"", " \n\t", good + "CANARY", "CANARY\n" + good, good + bad("CERTIFICATE"),
		good + bad("PRIVATE KEY"), bad("ENCRYPTED PRIVATE KEY") + good,
		good + bad("CERTIFICATE REQUEST"), good + string(headers),
		"-----BEGIN CERTIFICATE-----\nCANARY\n" + good, good + "-----BEGIN CERTIFICATE-----",
		good + string(pki.EncodeCertificatesPEM(certs[3])), strings.Repeat(good, trustBlockLimit+1),
	} {
		write(t, "inventory", []byte(input))
		var out strings.Builder
		err := runCompareTrust([]string{"plan", "inventory"}, &out)
		if !errors.Is(err, errTrustPEM) || out.Len() != 0 || strings.Contains(err.Error(), "CANARY") {
			t.Errorf("case %d: unexpected output or error", i)
		}
	}
	if got, err := readTrustInventory([]byte(strings.Repeat(good, trustBlockLimit))); err != nil || len(got) != 1 {
		t.Fatal("inclusive block limit")
	}
}

func TestCompareTrustPlanAndFileLimits(t *testing.T) {
	t.Chdir(t.TempDir())
	p, certs := trustFixtures(t)
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	good := pki.EncodeCertificatesPEM(certs[0], certs[1])
	args := []string{"plan", "inventory"}
	check := func(wantOK bool, args ...string) {
		t.Helper()
		var out strings.Builder
		err := runCompareTrust(args, &out)
		if (err == nil) != wantOK || !wantOK && (out.Len() != 0 || strings.Contains(err.Error(), "CANARY")) {
			t.Fatal("unexpected output or result")
		}
	}
	pad := func(input []byte, size int) []byte {
		return append(input, bytes.Repeat([]byte(" "), size-len(input))...)
	}
	write(t, "plan", pad(raw, trustPlanLimit))
	write(t, "inventory", pad(good, trustPEMLimit))
	check(true, args...)
	check(false)
	check(false, "plan", "../CANARY")
	check(false, "plan", ".")
	check(false, "plan", "missing-CANARY")
	write(t, "inventory", pad(good, trustPEMLimit+1))
	check(false, args...)
	write(t, "inventory", good)
	for _, bad := range []string{
		string(pad(raw, trustPlanLimit+1)), "null", string(raw) + "{}",
		`{"id":"CANARY",` + string(raw[1:]), `{"other":"CANARY",` + string(raw[1:]),
		strings.Replace(string(raw), `"id":"ca1"`, `"id":"absent"`, 1),
		strings.Replace(string(raw), `"generation":2`, `"generation":1`, 1),
		strings.Replace(string(raw), `"asOf"`, `"CANARY"`, 1),
	} {
		write(t, "plan", []byte(bad))
		check(false, args...)
	}
	first := p.Generations[0]
	p.Generations[0].Chain = make([]trustCA, 32)
	if !p.valid() {
		t.Fatal("inclusive path limit")
	}
	p.Generations[0].Chain = make([]trustCA, 33)
	if p.valid() {
		t.Fatal("excessive path accepted")
	}
	p.Generations = make([]trustGeneration, 1025)
	for i := range p.Generations {
		p.Generations[i] = first
		p.Generations[i].Generation = i + 1
	}
	if p.valid() {
		t.Fatal("excessive generation count accepted")
	}
	p.Generations = p.Generations[:1024]
	if !p.valid() {
		t.Fatal("inclusive generation limit")
	}
	p.Generations = nil
	if p.valid() {
		t.Fatal("empty plan accepted")
	}
}
