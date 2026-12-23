package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func secretCount(t *testing.T, a *App) int {
	t.Helper()
	var n int
	if err := a.DB.SQL().QueryRow(`SELECT COUNT(*) FROM secrets`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func openAlerts(t *testing.T, a *App) []store.Alert {
	t.Helper()
	all, err := store.ListAlerts(context.Background(), a.DB.SQL())
	if err != nil {
		t.Fatal(err)
	}
	var open []store.Alert
	for _, al := range all {
		if al.State == "open" {
			open = append(open, al)
		}
	}
	return open
}

func current(t *testing.T, a *App) *x509.Certificate {
	t.Helper()
	c := a.ConsoleCertificate()
	if c == nil || c.Leaf == nil {
		t.Fatal("the console serves no certificate")
	}
	return c.Leaf
}

// ensure runs one round of keeping the certificate, as the server does at start
// and whenever it is due.
func ensure(t *testing.T, a *App) (time.Time, bool) {
	t.Helper()
	due, issued, err := a.ensureConsoleCertificate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return due, issued
}

func TestWorkerNamesUseCurrentInternalListenerCertificate(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a := s.open()
	defer a.Close()
	ensure(t, a)
	a.Config.AllowedHosts = append(a.Config.AllowedHosts, "other.lab.test")
	if names := a.workerNames(); len(names) != 1 || names[0] != "console.lab.test" {
		t.Fatalf("unexpected worker names %v", names)
	}
	s.clk.Set(current(t, a).NotAfter.Add(time.Minute))
	if len(a.workerNames()) != 0 {
		t.Fatal("offered an expired worker identity")
	}
}

// An installation made with an address alone has no DNS name to offer, now or
// later. Its agents use the address that the certificate names.
func TestWorkerNamesFallBackToTheAddress(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a := s.open()
	defer a.Close()
	ensure(t, a)
	leaf := *current(t, a)
	leaf.DNSNames, leaf.IPAddresses = nil, []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("192.0.2.10").To4(), net.ParseIP("2001:db8::10")}
	a.console.Store(&tls.Certificate{Leaf: &leaf})
	if names := a.workerNames(); !slices.Equal(names, []string{"192.0.2.10", "2001:db8::10"}) {
		t.Fatalf("unexpected addresses %v", names)
	}
	leaf.DNSNames = []string{"console.lab.test"}
	if names := a.workerNames(); !slices.Equal(names, []string{"console.lab.test"}) {
		t.Fatalf("offered an address beside a name: %v", names)
	}
}

func TestConsoleCertificateIsRenewedThirtyDaysBeforeExpiry(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a := s.open()
	defer a.Close()
	start := s.clk.Now()
	first, issued := ensure(t, a)
	if issued {
		t.Fatal("init had made the certificate; opening the server issued another")
	}
	cert := current(t, a)
	if cert.NotAfter.Sub(start) < 89*24*time.Hour || cert.NotAfter.Sub(start) > 90*24*time.Hour+time.Hour {
		t.Errorf("valid until %v from %v: not 90 days", cert.NotAfter, start)
	}
	if want := cert.NotAfter.Add(-30 * 24 * time.Hour); !first.Equal(want) {
		t.Errorf("renewal due %v, want %v (30 days before the end)", first, want)
	}
	serial := cert.SerialNumber.String()
	secrets := secretCount(t, a)

	// 29 days before the end: nothing to do yet.
	s.clk.Set(cert.NotAfter.Add(-30*24*time.Hour - time.Hour))
	if _, issued := ensure(t, a); issued || current(t, a).SerialNumber.String() != serial {
		t.Error("renewed too early")
	}
	// At 30 days before the end it is renewed, with a fresh key, and the old key
	// is gone from the vault.
	s.clk.Set(cert.NotAfter.Add(-30 * 24 * time.Hour))
	due, issued := ensure(t, a)
	renewed := current(t, a)
	if !issued || renewed.SerialNumber.String() == serial {
		t.Fatal("not renewed when due")
	}
	if !renewed.NotAfter.After(cert.NotAfter) || !due.After(s.clk.Now()) {
		t.Errorf("the renewed certificate ends %v (old %v), next renewal %v", renewed.NotAfter, cert.NotAfter, due)
	}
	if renewed.NotAfter.Sub(s.clk.Now()) < 89*24*time.Hour {
		t.Errorf("the renewed certificate is not valid for 90 days: %v", renewed.NotAfter.Sub(s.clk.Now()))
	}
	if got := secretCount(t, a); got != secrets {
		t.Errorf("secrets %d before, %d after a renewal: the old key was not removed", secrets, got)
	}
	if string(renewed.RawSubjectPublicKeyInfo) == string(cert.RawSubjectPublicKeyInfo) {
		t.Error("the key was reused")
	}
	// It is in the audit log, without the key.
	rows, _, err := a.Audit.Recent(context.Background(), 500)
	if err != nil {
		t.Fatal(err)
	}
	issuedRows := 0
	for _, r := range rows {
		if r.Action == "console_certificate.issued" {
			issuedRows++
		}
	}
	if issuedRows != 2 {
		t.Errorf("%d console_certificate.issued rows, want 2 (init and the renewal)", issuedRows)
	}
}

// A changed allowed_hosts gets a certificate that names the new hosts at the
// next start, not at the next renewal.
func TestConsoleCertificateFollowsAllowedHosts(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a := s.open()
	ensure(t, a)
	serial := current(t, a).SerialNumber.String()
	a.Close()
	s.cfg.AllowedHosts = []string{"console.lab.test", siteIPv4().String(), "127.0.0.1", "new.console.lab.test"}
	a = s.open()
	if _, issued := ensure(t, a); !issued {
		t.Fatal("a new allowed host did not get a new certificate")
	}
	cert := current(t, a)
	if cert.SerialNumber.String() == serial || cert.VerifyHostname("new.console.lab.test") != nil {
		t.Errorf("the certificate does not name the new host: %v", cert.DNSNames)
	}
	a.Close()
	// Init states it too.
	out, err := s.init(nil)
	if err != nil || !strings.Contains(out, "new.console.lab.test") {
		t.Errorf("init: %v\n%s", err, out)
	}
}

// The renewal fails while the certificate is still good: an alert opens at once,
// thirty days before the end, the certificate stays in use, and the alert closes
// when a renewal works.
func TestAFailedRenewalOpensAnAlertWellBeforeExpiry(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a := s.open()
	defer a.Close()
	ctx := context.Background()
	if _, err := a.refreshConsoleCertificate(ctx); err != nil || len(openAlerts(t, a)) != 0 {
		t.Fatalf("a healthy start: %v %v", err, openAlerts(t, a))
	}
	cert := current(t, a)
	saved := a.CA
	a.CA = nil // the CA cannot be used
	s.clk.Set(cert.NotAfter.Add(-30 * 24 * time.Hour))
	next, err := a.refreshConsoleCertificate(ctx)
	if err == nil || next != ConsoleRetryEvery {
		t.Fatalf("the renewal did not fail or is not retried within the hour: %v %v", err, next)
	}
	alerts := openAlerts(t, a)
	if len(alerts) != 1 || alerts[0].Condition != ConditionConsoleCertificate {
		t.Fatalf("alerts: %+v", alerts)
	}
	if !strings.Contains(alerts[0].Message, "stays in use") || !strings.Contains(alerts[0].Message, cert.NotAfter.UTC().Format("2006-01-02")) {
		t.Errorf("the alert does not say what happens next: %q", alerts[0].Message)
	}
	if left := cert.NotAfter.Sub(s.clk.Now()); left < 29*24*time.Hour {
		t.Errorf("only %v left when the alert opened", left)
	}
	if current(t, a).SerialNumber.String() != cert.SerialNumber.String() {
		t.Error("the certificate in use changed although the renewal failed")
	}
	// Failing again updates the same alert.
	s.clk.Advance(time.Hour)
	if _, err := a.refreshConsoleCertificate(ctx); err == nil || len(openAlerts(t, a)) != 1 {
		t.Errorf("second failure: %v, %d alerts", err, len(openAlerts(t, a)))
	}
	a.CA = saved
	s.clk.Advance(time.Hour)
	if _, err := a.refreshConsoleCertificate(ctx); err != nil {
		t.Fatalf("recovery: %v", err)
	}
	if len(openAlerts(t, a)) != 0 || current(t, a).SerialNumber.String() == cert.SerialNumber.String() {
		t.Errorf("after a renewal: alerts %v", openAlerts(t, a))
	}
}

// A CA that ends within sixty days is an alert of its own, and does not make
// the server renew in a loop.
func TestCAThatEndsSoonIsAnAlertNotALoop(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a := s.open()
	defer a.Close()
	s.clk.Set(a.CA.Certificate().NotAfter.Add(-20 * 24 * time.Hour))
	next, err := a.refreshConsoleCertificate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if next < time.Hour {
		t.Errorf("next round in %v: the server would renew in a loop", next)
	}
	alerts := openAlerts(t, a)
	if len(alerts) != 1 || !strings.Contains(alerts[0].Message, "internal CA") {
		t.Errorf("alerts: %+v", alerts)
	}
	if current(t, a).NotAfter.After(a.CA.Certificate().NotAfter) {
		t.Error("the console certificate outlives the CA")
	}
}

func (s *site) dial(addr, serverName string, roots *x509.CertPool) (*x509.Certificate, error) {
	conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: roots, ServerName: serverName, Time: s.clk.Now, MinVersion: tls.VersionTLS12})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0], nil
}

// The server serves the CA's certificate for exactly the hosts it was given,
// takes a renewed one into use without a restart, and the whole thing is
// driven by the injected clock.
func TestServerServesTheInternalCAsCertificateAndReloadsItWithoutARestart(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a := s.open()
	ctx, cancel := context.WithCancel(context.Background())
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx, l) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("stop: %v", err)
		}
		a.Close()
	}()
	roots := x509.NewCertPool()
	roots.AddCert(a.CA.Certificate())
	addr := l.Addr().String()

	first, err := s.dial(addr, "console.lab.test", roots)
	if err != nil {
		t.Fatalf("the console's certificate does not verify against the internal CA: %v", err)
	}
	// For its names and nothing else.
	for _, name := range []string{siteIPv4().String(), "127.0.0.1"} {
		if _, err := s.dial(addr, name, roots); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, name := range []string{"other.lab.test", siteIPv4().Next().String(), "lab.test"} {
		if _, err := s.dial(addr, name, roots); err == nil {
			t.Errorf("the certificate verifies for %s", name)
		}
	}
	// A client that does not have the CA does not accept it.
	if _, err := s.dial(addr, "console.lab.test", x509.NewCertPool()); err == nil {
		t.Error("accepted without the CA")
	}

	// Sixty-one days later, the server renews on its own and serves the new
	// certificate on the same listener.
	s.clk.Advance(61 * 24 * time.Hour)
	deadline := clock.Real().Now().Add(10 * time.Second)
	var second *x509.Certificate
	for clock.Real().Now().Before(deadline) {
		if second, err = s.dial(addr, "console.lab.test", roots); err != nil {
			t.Fatalf("the console stopped serving a verifiable certificate while renewing: %v", err)
		}
		if second.SerialNumber.Cmp(first.SerialNumber) != 0 {
			break
		}
		if err := clock.Real().Sleep(ctx, 20*time.Millisecond); err != nil {
			t.Fatal(err)
		}
	}
	if second.SerialNumber.Cmp(first.SerialNumber) == 0 {
		t.Fatal("the certificate was not renewed after 61 days")
	}
	if !second.NotAfter.After(first.NotAfter) {
		t.Errorf("renewed certificate ends %v, the old one %v", second.NotAfter, first.NotAfter)
	}
	// HTTPS still answers with it.
	if _, err := s.dial(addr, siteIPv4().String(), roots); err != nil {
		t.Errorf("after the renewal: %v", err)
	}
}

// Without init and without tls_cert there is nothing to serve; the server says
// what to do.
func TestServerWithoutACertificateAndWithoutACAStopsWithAnInstruction(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	// A configured certificate wins; an installation without CA and without
	// tls_cert does not start.
	a := s.open()
	if _, err := a.DB.SQL().Exec(`DELETE FROM console_certificate`); err != nil {
		t.Fatal(err)
	}
	a.CA = nil
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	defer a.Close()
	err = a.Run(context.Background(), l)
	if !errors.Is(err, ErrNoInternalCA) || !strings.Contains(err.Error(), "vernimpd init") {
		t.Errorf("Run without a CA: %v", err)
	}
}

func TestConfiguredCertificateWinsOverTheInternalOne(t *testing.T) {
	t.Parallel()
	s := newSeededSite(t)
	s.cfg.TLSCert, s.cfg.TLSKey = s.dir+"/tls.crt", s.dir+"/tls.key"
	out := s.mustInit()
	if !strings.Contains(out, "not needed") {
		t.Errorf("init with tls_cert configured:\n%s", out)
	}
	a := s.open()
	defer a.Close()
	if _, err := store.GetConsoleCertificate(context.Background(), a.DB.SQL()); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a console certificate was made although tls_cert is configured: %v", err)
	}
	if a.CA == nil {
		t.Error("the CA is still made: workers need it later")
	}
}
