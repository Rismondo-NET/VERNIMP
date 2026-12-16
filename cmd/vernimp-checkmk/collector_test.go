package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/metrics"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

// Exercise the actual handler in memory, including empty groups, opt-in
// display names, grouped alerts and a failure after a successful scrape.
func TestCollector(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	clk := clock.NewFake(now)
	path := filepath.Join(t.TempDir(), "synthetic.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	aud := audit.New(db, clk)
	s := metrics.Service{DB: db, Clock: clk, Audit: aud, Version: "internal-only"}
	token, err := s.Rotate(ctx, "lab")
	if err != nil {
		t.Fatal(err)
	}
	defer token.Zero()
	scrape := func(want string) string {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/metrics", nil)
		req.Header.Set("Authorization", "Bearer "+string(token.Reveal()))
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		body := rec.Body.String()
		if rec.Code != http.StatusOK || evaluate(strings.NewReader(body)) != want {
			t.Fatalf("unexpected local check result (collector HTTP %d)", rec.Code)
		}
		return body
	}
	scrape(counts{}.line())
	if err := s.SetCertificateNames(ctx, "lab", true); err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.SQL().ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO ca_profiles (id,name,directory_url,environment,created_ms)
		VALUES ('ca','Staging','https://ca.example.invalid','staging',1)`)
	exec(`INSERT INTO certificates (id,name,names,ca_profile_id,key_policy,environment,created_ms)
		VALUES ('crt',?,'["example.test"]','ca','p256','staging',1)`, "internal-only\\\"\n3 \"Injected\" - example")
	exec(`INSERT INTO versions (id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms)
		VALUES ('ver','crt','ord','','','','fp',1,?,'1',1)`, store.Ms(now.Add(7*24*time.Hour)))
	exec(`INSERT INTO worker_hosts (id,hostname,address,environment,fingerprint,state,created_ms,last_seen_ms,csr)
		VALUES ('host','internal-only','192.0.2.2','lab','fp','active',1,?,X'')`, store.Ms(now.Add(-600*time.Second)))
	scrape(counts{expiring: 1}.line())
	for _, condition := range []string{"deploy_failed:one", "deploy_failed:two", "other:one"} {
		if err := aud.RaiseAlert(ctx, db.SQL(), "consumer", "target", condition, "synthetic"); err != nil {
			t.Fatal(err)
		}
	}
	clk.Advance(time.Second)
	want := counts{expiring: 1, overdue: 1, open: 3}.line()
	named := scrape(want)
	if err := s.SetCertificateNames(ctx, "lab", false); err != nil {
		t.Fatal(err)
	}
	plain := scrape(want)
	t.Run("monitoring examples", func(t *testing.T) {
		checkMonitoringExamples(t, plain, named)
	})
	clk.Advance(7 * 24 * time.Hour)
	scrape(counts{expired: 1, overdue: 1, open: 3}.line())
	if err := s.Revoke(ctx, "lab"); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusNotFound || !strings.HasPrefix(evaluate(rec.Body), unknown) {
		t.Fatal("disabled endpoint should produce UNKNOWN")
	}
}
