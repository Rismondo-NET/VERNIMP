package issuingca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestCSRLeafIPConstraints(t *testing.T) {
	t.Parallel()
	_, permitted, err := net.ParseCIDR("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	_, excluded, err := net.ParseCIDR("10.3.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	chain := []*x509.Certificate{{PermittedIPRanges: []*net.IPNet{permitted}, ExcludedIPRanges: []*net.IPNet{excluded}}}
	for _, tc := range []struct {
		ip      string
		policy  Policy
		allowed bool
	}{
		{"10.2.0.1", Policy{}, true},
		{"10.3.0.1", Policy{}, false},
		{"192.168.218.1", Policy{}, false},
		{"10.2.0.1", Policy{AllowedNamePatterns: []string{"node.example.test"}}, false},
	} {
		if err := allowedLeafNames(tc.policy, chain, nil, []net.IP{net.ParseIP(tc.ip)}); (err == nil) != tc.allowed {
			t.Errorf("%s allowed = %v, want %v", tc.ip, err == nil, tc.allowed)
		}
	}
}

func TestCSRLeafValidityWindow(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	end := now.Add(8 * day)
	tooLate := now.Add(9 * day)
	expired := now
	for _, tc := range []struct {
		name    string
		request CSRLeaf
		ok      bool
	}{
		{"clamped", CSRLeaf{ValidityDays: 10}, true},
		{"invalid days", CSRLeaf{ValidityDays: 0}, false},
		{"above policy", CSRLeaf{ValidityDays: 30}, false},
		{"after issuer", CSRLeaf{ValidityDays: 10, NotAfter: &tooLate}, false},
		{"expired window", CSRLeaf{ValidityDays: 10, NotAfter: &expired}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, got, err := tc.request.window(now, end, 20)
			if tc.ok {
				if err != nil || !got.Equal(end) {
					t.Fatalf("window ended %v: %v", got, err)
				}
			} else if !errors.Is(err, ErrCSRPolicy) {
				t.Fatalf("expected CSR policy error, got %v", err)
			}
		})
	}
}

// A submitted request starts five minutes early, never before a date it names
// and never so early that the certificate is longer than the profile allows.
func TestCSRLeafStartsBeforeIssuanceWithinItsValidity(t *testing.T) {
	a, ctx := testAuthority(t)
	g, _ := testRoot(t, a, ctx)
	a.Audit = audit.New(a.DB, a.Clock)
	a.Clock.(*clock.Fake).Advance(time.Hour)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"a.example.test"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	request, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	now := a.Clock.Now().UTC().Truncate(time.Second)
	early, start, short, full := now.Add(-5*time.Minute), now.Add(time.Hour), now.Add(10*day), now.Add(30*day)
	for _, tc := range []struct {
		name                string
		notBefore, notAfter *time.Time
		from, to            time.Time
	}{
		{"no dates", nil, nil, early, early.Add(30 * day)},
		{"start", &start, nil, start, start.Add(30 * day)},
		{"near end", nil, &short, early, short},
		{"end at the limit", nil, &full, now, full},
	} {
		var v store.Version
		if err := a.DB.Tx(ctx, func(tx *sql.Tx) error {
			id := store.NewID("cert")
			c := store.Certificate{ID: id, Name: id, Names: []string{"a.example.test"}, CAProfileID: g.CAProfileID, KeyPolicy: "ecdsa-p256",
				RenewBeforeDays: 30, Paused: true, Environment: store.EnvLab, Created: now}
			err := store.CreateCertificate(ctx, tx, c)
			if err == nil {
				v, err = a.IssueCSR(ctx, tx, store.NewID("ord"), c, CSRLeaf{Request: request, DNSNames: c.Names, ValidityDays: 30, NotBefore: tc.notBefore, NotAfter: tc.notAfter, Actor: "test"})
			}
			return err
		}); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if !v.NotBefore.Equal(tc.from) || !v.NotAfter.Equal(tc.to) {
			t.Errorf("%s: valid from %v to %v, want %v to %v", tc.name, v.NotBefore, v.NotAfter, tc.from, tc.to)
		}
	}
}
