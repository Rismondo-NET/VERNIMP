package metrics

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

func TestScrapeTokenIsOnceOnlyRotatableRevocableAndAudited(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	clk := clock.NewFake(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC))
	dbPath := filepath.Join(t.TempDir(), "metrics.db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	aud := audit.New(db, clk)
	if err := store.CreateInstance(ctx, db.SQL(), "inst_test", clk.Now()); err != nil {
		t.Fatal(err)
	}
	if err := aud.Append(ctx, audit.Event{Actor: "cli", Action: "backup.created", ObjectType: "instance", ObjectID: "inst_test",
		Detail: map[string]any{"created_at": clk.Now().Add(-2 * time.Hour), "authenticated": true}}); err != nil {
		t.Fatal(err)
	}
	if err := aud.Append(ctx, audit.Event{Actor: "cli", Action: "backup.created", ObjectType: "instance", ObjectID: "inst_test",
		Detail: map[string]any{"created_at": clk.Now(), "authenticated": false}}); err != nil {
		t.Fatal(err)
	}

	s := &Service{DB: db, Clock: clk, Audit: aud, Version: "test-build"}
	scrape := func(token string, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil).WithContext(ctx)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("scrape status %d, want %d", rec.Code, want)
		}
		return rec
	}
	scrape("", http.StatusNotFound)
	first, err := s.Rotate(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	defer first.Zero()
	firstToken := string(first.Reveal())
	scrape("", http.StatusUnauthorized)
	scrape("wrong", http.StatusUnauthorized)
	for _, tc := range []struct {
		method string
		repeat bool
		want   int
	}{
		{http.MethodGet, true, http.StatusUnauthorized},
		{http.MethodPost, false, http.StatusMethodNotAllowed},
		{http.MethodHead, false, http.StatusMethodNotAllowed},
	} {
		req := httptest.NewRequest(tc.method, "/metrics", nil).WithContext(ctx)
		req.Header.Set("Authorization", "Bearer "+firstToken)
		if tc.repeat {
			req.Header.Add("Authorization", "Bearer "+firstToken)
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != tc.want || tc.want == http.StatusMethodNotAllowed && rec.Header().Get("Allow") != http.MethodGet {
			t.Errorf("%s (repeated header %v) returned %d, want %d", tc.method, tc.repeat, rec.Code, tc.want)
		}
	}
	good := scrape(firstToken, http.StatusOK)
	for _, sample := range []string{
		"# TYPE vernimp_certificates gauge\n", "vernimp_certificates{state=\"active\"} 0\n",
		"vernimp_certificates{state=\"revoked\"} 0\n",
		"vernimp_backup_last_verified_age_seconds 7200\n", "vernimp_build_info{version=\"test-build\"} 1\n",
		"vernimp_heartbeat_last_success_timestamp_seconds 0\n",
	} {
		if !strings.Contains(good.Body.String(), sample) {
			t.Errorf("missing sample %s", sample)
		}
	}
	if !strings.HasPrefix(good.Header().Get("Content-Type"), "text/plain; version=0.0.4") {
		t.Fatal("missing Prometheus content type")
	}
	var hash []byte
	if err := db.SQL().QueryRowContext(ctx, `SELECT token_hash FROM metrics_access`).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if len(hash) != 32 || strings.Contains(string(hash), firstToken) {
		t.Fatal("token stored without hashing")
	}

	second, err := s.Rotate(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	defer second.Zero()
	scrape(firstToken, http.StatusUnauthorized)
	scrape(string(second.Reveal()), http.StatusOK)
	if _, err := db.SQL().ExecContext(ctx, `DROP TABLE heartbeat_settings`); err != nil {
		t.Fatal(err)
	}
	if failed := scrape(string(second.Reveal()), http.StatusServiceUnavailable); strings.Contains(failed.Body.String(), "vernimp_") {
		t.Fatal("collector failure returned a partial scrape")
	}
	if err := s.Revoke(ctx, "admin"); err != nil {
		t.Fatal(err)
	}
	scrape(string(second.Reveal()), http.StatusNotFound)
	rows, err := aud.Rows(ctx, 0, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 5 || rows[2].Action != "metrics.token_rotated" || rows[3].Action != "metrics.token_rotated" || rows[4].Action != "metrics.token_revoked" {
		t.Fatalf("unexpected audit: %v", rows)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	scrape(firstToken, http.StatusServiceUnavailable)
}

func TestPrometheusLabelEscaping(t *testing.T) {
	t.Parallel()
	if got := label("name\\with\"quote\nand newline"); got != `"name\\with\"quote\nand newline"` {
		t.Fatalf("bad label %s", got)
	}
}

func operationalMetricsService(t *testing.T) *Service {
	t.Helper()
	ctx := t.Context()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	clk := clock.NewFake(now)
	dbPath := filepath.Join(t.TempDir(), "samples.db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := db.SQL().ExecContext(ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO ca_profiles (id,name,directory_url,environment,created_ms)
		VALUES ('ca','Staging','https://ca.example','staging',1)`)
	exec(`INSERT INTO certificates (id,name,names,ca_profile_id,key_policy,environment,created_ms)
		VALUES ('crt','Example','["example.test"]','ca','p256','staging',1)`)
	exec(`INSERT INTO versions (id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms)
		VALUES ('ver','crt','ord','','','','fp',1,?,'1',1)`, store.Ms(now.Add(48*time.Hour)))
	exec(`INSERT INTO jobs (id,kind,idempotency_key,subject_type,subject_id,state,params,next_run_ms,created_ms,updated_ms)
		VALUES ('renew','issue','renew','certificate','crt','needs_attention','{"action":"renew"}',1,1,1),
		       ('issue','issue','issue','certificate','crt','needs_attention','{"action":"issue"}',1,1,1),
		       ('deliver','deploy','deliver','deployment','dep','succeeded','{}',1,1,1),
		       ('import','deploy','import','deployment','dep','succeeded','{"mode":"import"}',1,1,1)`)
	exec(`INSERT INTO worker_hosts (id,hostname,address,environment,fingerprint,state,created_ms,last_seen_ms,csr)
		VALUES ('host','name','192.0.2.2','lab','fp','active',1,?,X'')`, store.Ms(now.Add(-90*time.Second)))
	exec(`UPDATE heartbeat_settings SET last_success_ms=? WHERE id=1`, store.Ms(now))
	aud := audit.New(db, clk)
	for _, condition := range []string{"deploy_failed:crt", "deploy_failed:other"} {
		if err := aud.RaiseAlert(ctx, db.SQL(), "consumer", "target", condition, "delivery failed"); err != nil {
			t.Fatal(err)
		}
	}
	return &Service{DB: db, Clock: clk, Audit: aud, Version: "test"}
}

func TestOperationalMetricsIncludeStoredOutcomesAgesAndExpiry(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := operationalMetricsService(t)
	data, err := s.collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, sample := range []string{
		`vernimp_certificate_expiry_days{id="crt"} 2`,
		`vernimp_certificates{state="active"} 1`,
		`vernimp_renewals{outcome="needs_attention"} 1`,
		`vernimp_deliveries{outcome="succeeded"} 1`,
		`vernimp_open_alerts{condition="deploy_failed"} 2`,
		`vernimp_worker_last_poll_age_seconds{id="host"} 90`,
		`vernimp_heartbeat_last_success_timestamp_seconds 1767268800`,
	} {
		if !strings.Contains(string(data), sample+"\n") {
			t.Errorf("missing sample %s", sample)
		}
	}
	if strings.Contains(string(data), `name="Example"`) {
		t.Fatal("default scrape exposed the certificate display name")
	}
	checkPrometheusExamples(t, data)
	if err := s.SetCertificateNames(ctx, "admin", true); err != nil {
		t.Fatal(err)
	}
	data, err = s.collect(ctx)
	if err != nil || !strings.Contains(string(data), `vernimp_certificate_expiry_days{id="crt",name="Example"} 2`) {
		t.Fatalf("opt-in did not add certificate name: %v", err)
	}
	if err := s.SetCertificateNames(ctx, "admin", false); err != nil {
		t.Fatal(err)
	}
	data, err = s.collect(ctx)
	if err != nil || strings.Contains(string(data), `name="Example"`) {
		t.Fatalf("opt-out did not remove the label: %v", err)
	}
}
