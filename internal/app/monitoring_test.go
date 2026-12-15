package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/heartbeat"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestConsoleMonitoringAndRestore(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	site := newSeededSite(t)
	firstToken := tokenLine.FindStringSubmatch(site.mustInit())[1]
	a := site.open()
	defer a.Close()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	password := vault.SecretString("monitoring-admin-password-73d2")
	viewerPassword := vault.SecretString("monitoring-viewer-password-73d2")
	admin, err := a.Auth.Bootstrap(ctx, vault.SecretString(firstToken), "admin", password)
	must(err)
	_, err = a.Auth.CreateUser(ctx, admin.ID, "viewer", viewerPassword, authz.Viewer)
	must(err)
	session, err := a.Auth.Login(ctx, "admin", password, "local-test")
	must(err)
	viewer, err := a.Auth.Login(ctx, "viewer", viewerPassword, "local-test")
	must(err)
	handler := a.API.Handler()
	const base = "https://console.lab.test"
	call := func(method, path, body, bearer string, session authn.Session, csrf bool, code int) string {
		t.Helper()
		req := httptest.NewRequest(method, base+path, strings.NewReader(body)).WithContext(ctx)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if session.Token != "" {
			req.AddCookie(&http.Cookie{Name: httpapi.CookieName, Value: session.Token})
		}
		if csrf {
			req.Header.Set(httpapi.CSRFHeader, session.CSRF)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		r := httptest.NewRecorder()
		handler.ServeHTTP(r, req)
		if r.Code != code || r.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s got status %d, wanted %d and no-store", method, path, r.Code, code)
		}
		return r.Body.String()
	}
	const tokenRoute = "/api/v1/settings/metrics-token"
	const statusRoute = "/api/v1/settings/monitoring"
	const heartbeatRoute = "/api/v1/settings/heartbeat"
	empty := authn.Session{}
	call("GET", "/metrics", "", "", session, false, 404)
	call("POST", tokenRoute, "", "", session, false, 403)
	call("POST", tokenRoute, "", "", viewer, true, 403)
	call("PUT", heartbeatRoute, `{"enabled":true,"intervalMinutes":5,"failureSuffix":"/fail","url":"http://monitor.example/canary"}`, "", session, true, 400)
	refused := call("PUT", heartbeatRoute, `{"enabled":false,"intervalMinutes":5,"failureSuffix":"/fail","privateAddresses":["::/0"]}`, "", session, true, 400)
	if !strings.Contains(refused, "privateAddresses") || !strings.Contains(refused, "entry 1") {
		t.Fatal("heartbeat refusal did not identify the field and bad entry")
	}
	status := call("PUT", heartbeatRoute, `{"enabled":true,"intervalMinutes":5,"failureSuffix":"/fail","privateAddresses":["192.168.241.9/24"],"url":"https://monitor.example/heartbeat-canary"}`, "", session, true, 200)
	if strings.Contains(status, "heartbeat-canary") || !strings.Contains(status, `"urlConfigured":true`) ||
		!strings.Contains(status, `"privateAddresses":["192.168.241.0/24"]`) {
		t.Fatal("heartbeat settings response revealed the URL or omitted the configured settings")
	}
	var token struct{ Token string }
	must(json.Unmarshal([]byte(call("POST", tokenRoute, "", "", session, true, 201)), &token))
	if token.Token == "" {
		t.Fatal("rotation did not issue a token")
	}
	call("GET", "/metrics", "", "", session, false, 401)
	call("GET", "/metrics", "", "wrong", empty, false, 401)
	call("GET", "/metrics", "", token.Token, empty, false, 200)
	_, err = a.DB.SQL().ExecContext(ctx, `UPDATE heartbeat_settings SET result='rejected',cause='heartbeat_receiver_refused',http_status=503`)
	must(err)
	adminStatus := call("GET", statusRoute, "", "", session, false, 200)
	status = call("GET", statusRoute, "", "", viewer, false, 200)
	if strings.Contains(status, token.Token) || strings.Contains(status, "heartbeat-canary") {
		t.Fatal("read returned a monitoring credential")
	}
	if !strings.Contains(adminStatus, `"httpStatus":503`) || strings.Contains(status, "httpStatus") ||
		!strings.Contains(status, "heartbeat_receiver_refused") {
		t.Fatal("heartbeat result code was not restricted to the administrator")
	}

	out := t.TempDir()
	record, err := backup.Create(ctx, backup.CreateOptions{Database: site.cfg.Database, Out: out,
		KEKFile: site.cfg.KEKFile, ServerVersion: "test", Clock: site.clk})
	must(err)
	call("DELETE", tokenRoute, "", "", session, true, 204)
	call("GET", "/metrics", "", token.Token, empty, false, 404)

	dbPath := filepath.Join(t.TempDir(), "fresh.db")
	_, err = backup.Restore(ctx, backup.RestoreOptions{Database: dbPath, From: filepath.Join(out, record.Name),
		KEKFile: site.cfg.KEKFile, Clock: site.clk})
	must(err)
	fresh, err := store.OpenExisting(ctx, dbPath)
	must(err)
	defer fresh.Close()
	var enabled, configured, metricToken bool
	must(fresh.SQL().QueryRowContext(ctx, `SELECT enabled,url_secret_id IS NOT NULL FROM heartbeat_settings`).Scan(&enabled, &configured))
	must(fresh.SQL().QueryRowContext(ctx, `SELECT token_hash IS NOT NULL FROM metrics_access`).Scan(&metricToken))
	if enabled || !configured || metricToken {
		t.Fatal("restore did not disable heartbeat and revoke metrics access")
	}
}

func TestMetricsDenialsUseConsoleAnonymousBudgetAndAudit(t *testing.T) {
	t.Parallel()
	site := newInitializedSite(t)
	a := site.open()
	defer a.Close()
	ctx := t.Context()
	a.API.Limits.AnonymousBurst = 1
	token, err := a.Service.Metrics.Rotate(ctx, "test-admin")
	if err != nil {
		t.Fatal(err)
	}
	defer token.Zero()
	handler := a.API.Handler()
	for _, want := range []int{401, 429, 200} {
		req := httptest.NewRequest("GET", "https://console.lab.test/metrics", nil).WithContext(ctx)
		value := "test-invalid-metrics-secret"
		if want == 200 {
			value = string(token.Reveal())
		}
		req.Header.Set("Authorization", "Bearer "+value)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != want || want == 429 && rec.Header().Get("Retry-After") == "" {
			t.Fatalf("metrics answered %d, want %d", rec.Code, want)
		}
	}
	if err := a.Audit.Flush(ctx, true); err != nil {
		t.Fatal(err)
	}
	var denied, repeated int
	if err := a.DB.SQL().QueryRowContext(ctx, `SELECT
		count(CASE WHEN action='request.denied' AND json_extract(detail,'$.path')='/metrics' THEN 1 END),
		COALESCE(sum(CASE WHEN action='request.denied.repeated' THEN json_extract(detail,'$.count') END),0)
		FROM audit_log`).Scan(&denied, &repeated); err != nil || denied != 1 || repeated != 1 {
		t.Fatalf("metrics denial audit has %d first and %d repeated denials: %v", denied, repeated, err)
	}
	if strings.Contains(site.logs.String(), "test-invalid-metrics-secret") {
		t.Fatal("a rejected bearer token reached the log")
	}
}

func TestHeartbeatRequiresARecentSchedulerPass(t *testing.T) {
	t.Parallel()
	site := newInitializedSite(t)
	a := site.open()
	defer a.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// The guarded client must refuse this local metadata address before
	// connecting. That gives the healthy path a deterministic refusal cause.
	url := vault.SecretString("https://169.254.169.254/ping")
	defer url.Zero()
	if err := a.Service.Heartbeat.Configure(ctx, "admin", heartbeat.Settings{
		Enabled: true, IntervalMinutes: 1,
	}, url); err != nil {
		t.Fatal(err)
	}
	run := a.monitorScheduler(ctx, 2*time.Second)
	done := make(chan struct{})
	go func() { defer close(done); run() }()
	defer func() { cancel(); <-done }()
	result := func() string {
		t.Helper()
		status, err := a.Service.Heartbeat.Status(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if status.Result == "not_sent" {
			return status.Cause
		}
		return status.Result
	}
	eventually(t, "heartbeat waiting for the first scheduler pass", func() bool {
		return site.clk.Waiters() > 0
	})
	if got := result(); got != "" {
		t.Fatalf("heartbeat attempted before any scheduler evidence: %q", got)
	}
	a.Service.SchedulerResult(true)
	site.clk.Advance(5 * time.Second)
	eventually(t, "heartbeat with a healthy scheduler", func() bool { return result() == "heartbeat_address_blocked" })
	eventually(t, "heartbeat waiting again", func() bool { return site.clk.Waiters() > 0 })
	site.clk.Advance(time.Minute)
	eventually(t, "heartbeat reports the stalled scheduler", func() bool { return result() == "unhealthy" })
	eventually(t, "heartbeat waiting for the next interval", func() bool { return site.clk.Waiters() > 0 })
	site.clk.Advance(55 * time.Second)
	a.Service.SchedulerResult(true)
	eventually(t, "heartbeat waiting for the healthy interval", func() bool { return site.clk.Waiters() > 0 })
	site.clk.Advance(5 * time.Second)
	eventually(t, "heartbeat picks up scheduler recovery", func() bool { return result() == "heartbeat_address_blocked" })
}
