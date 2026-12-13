package e2e_test

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/dnscheck"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Exercise both VERNIMP implementations over HTTPS with separate databases,
// vaults and approval histories. Only the clock and the lab DNS zone are shared.
func TestIssuerInteropEABRepairAndUnattendedRenewal(t *testing.T) {
	// challtestsrv registers a process-wide DNS handler. The client owns the
	// DNS zone, so start its fixture last.
	ca, w := newWorld(t), newWorld(t)
	ca.clk = w.clk
	ca.restart()

	// The production ACME validator disallows loopback resolvers. Pin the lab
	// DNS server and check the digest of each signed challenge over DNS.
	resolver := &dnscheck.Resolver{Guard: &netguard.Guard{}}
	server := dnscheck.Server{Address: w.ca.DNSAddress, Policy: netguard.Policy{AllowLoopback: true, Hosts: []string{"127.0.0.1"}}}
	validate := func(ctx context.Context, _ acmeserver.Profile, proof acmeserver.Proof) error {
		if proof.Type != "dns-01" || strings.TrimPrefix(proof.Identifier, "*.") != "lab.example.test" {
			return errors.New("unexpected challenge")
		}
		txt, err := resolver.TXT(ctx, server, "_acme-challenge.lab.example.test.")
		if err != nil {
			return err
		}
		sum := sha256.Sum256([]byte(proof.KeyAuthorization))
		if !slices.Contains(txt, base64.RawURLEncoding.EncodeToString(sum[:])) {
			return errors.New("missing DNS-01 proof")
		}
		return nil
	}

	// Run the issuer's queued validations between client requests, with the
	// HTTP Date header on the same simulated clock when renewal comes due.
	api := ca.app.API.Handler()
	https := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Date", ca.clk.Now().UTC().Format(http.TimeFormat))
		if _, err := ca.app.Engine.Tick(r.Context()); err != nil {
			t.Errorf("issuer engine: %v", err)
		}
		api.ServeHTTP(rw, r)
	}))
	t.Cleanup(https.Close)
	protocol := acmeserver.New(ca.app.Service.IssuingCA, ca.app.Engine, acmeserver.Options{Origin: https.URL, Validate: validate})
	ca.app.API.Enrollment, ca.app.Service.Enrollment = protocol, protocol
	admin := ca.admin()
	rootID := id(ca, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "Interop CA", "environment": "lab"}))
	gen, err := store.ActiveIssuingCAGeneration(ca.ctx, ca.app.DB.SQL(), rootID)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(gen.CertDER)
	if err != nil {
		t.Fatal(err)
	}
	config := enrollmentProfileInput("DNS enrollment", rootID)
	config["identifiers"] = []string{"lab.example.test", "*.lab.example.test"}
	profile := admin.must(201, "POST", "/api/v1/acme-profiles", config)
	path := "/api/v1/acme-profiles/" + id(ca, profile)
	credential := admin.must(201, "POST", path+"/eab", map[string]any{"label": "Interop client"})
	kid, key := credential["id"].(string), credential["hmacKey"].(string)
	wrong := newEABKey(t)
	w.configure(options{caExtra: map[string]any{
		"directoryUrl": profile["directory"], "tlsRootsPem": string(pki.EncodeCertificatesPEM(https.Certificate())),
		"issuerRootsPem": string(pki.EncodeCertificatesPEM(root)), "eabKid": kid, "eabHmacKey": wrong,
	}})
	w.issue()
	w.drive()
	job := w.newestJob()
	w.jobCauseOf(job.ID, "ca_eab_rejected")
	if ca.count("SELECT COUNT(*) FROM acmes_accounts") != 0 || len(w.records()) != 0 {
		t.Fatal("the failed account binding must not create an account or start validation")
	}
	w.admin().must(204, "PUT", "/api/v1/ca-profiles/"+w.caID+"/eab", eab(kid, key))
	w.retry(job.ID)

	check := func(version int) string {
		t.Helper()
		if w.versionCount() != version || ca.versionCount() != version {
			t.Fatalf("expected %d issued versions on both sides\nclient:\n%sissuer:\n%s", version, w.jobs(), ca.jobs())
		}
		if ca.count("SELECT COUNT(*) FROM acmes_orders") != version || ca.count("SELECT COUNT(*) FROM acmes_accounts WHERE eab_id=?", kid) != 1 {
			t.Fatalf("expected one account and %d orders", version)
		}
		if got := ca.count("SELECT COUNT(*) FROM jobs WHERE kind='acme_validate' AND state='succeeded'"); got != 2*version {
			t.Fatalf("issuer validated %d proofs, want %d", got, 2*version)
		}
		if w.count("SELECT COUNT(*) FROM dns_records WHERE state='removed'") != 2*version || len(w.ca.TXT("_acme-challenge.lab.example.test.")) != 0 {
			t.Fatal("expected cleanup of both the base and wildcard challenges")
		}
		fp := w.fingerprint()
		if ca.fingerprint() != fp || w.dev.ServedFingerprint() != fp {
			t.Fatalf("issued and served fingerprints differ\n%s", w.jobs())
		}
		dep := w.deployment()
		w.expect(dep, "stage", "verified")
		for _, port := range []int{w.dev.Port, w.dev.ServicePort} {
			endpoint := w.endpointOn(dep, port)
			w.expect(endpoint, "servedFingerprint", fp)
			w.expect(endpoint, "nameMatch", true)
			w.expect(endpoint, "chainResult", "trusted")
		}
		return fp
	}
	first := check(1)
	at, _ := renewalAt(w)
	w.restart()
	w.clk.Set(at.Add(-time.Millisecond))
	scheduleRenewal(w)
	if len(w.jobsOfKind("issue")) != 1 {
		t.Fatal("a second order was scheduled early")
	}
	w.clk.Set(at)
	w.drive()
	if check(2) == first {
		t.Fatal("the old certificate is still served")
	}
	w.neverLeaves(wrong, key)
}
