package httpapi

import (
	"context"
	"encoding/csv"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestLiveCheckHistory(t *testing.T) {
	s := certificateListServer(t, 16)
	s.Clock = s.Service.Clock
	s.Audit = audit.New(s.Service.DB, s.Clock)
	s.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	s.AllowedHosts = []string{"console.invalid"}
	ctx, db, now := t.Context(), s.Service.DB.SQL(), s.Clock.Now()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("UPDATE consumers SET name=? WHERE id='0'", " =<script>alert(1)</script>, test")
	exec("UPDATE consumers SET owner_team_id='b' WHERE id='2'")
	exec("UPDATE certificates SET owner_team_id='b' WHERE id='4'")
	exec("UPDATE certificates SET archived=1,paused=1 WHERE id='6'")
	exec(`UPDATE bindings SET endpoints='[{"host":"hidden.invalid","port":443,"sni":""}]' WHERE id IN ('1','2','4')`)
	exec(`UPDATE bindings SET endpoints='[{"host":"edge.invalid","port":443,"sni":""},{"host":"edge.invalid","port":443,"sni":"other.invalid"}]' WHERE id='0'`)
	add := func(id, dep, binding, host string, ago time.Duration, match bool, chain, purpose, problem string) {
		t.Helper()
		leaf := "omitted-leaf"
		if problem != "" {
			leaf = ""
		}
		if err := store.CreateObservation(ctx, db, store.Observation{ID: id, DeploymentID: dep, BindingID: binding, Host: host, Port: 443,
			Checked: now.Add(-ago), ServedLeafFP: leaf, FingerprintMatch: match, ChainResult: chain, NameMatch: true,
			Purpose: purpose, Error: problem}); err != nil {
			t.Fatal(err)
		}
	}
	add("a", "0", "0", "edge.invalid", 12*time.Hour, true, "trusted", "deploy", "")
	add("b", "8", "0", "edge.invalid", 9*time.Hour, true, "trusted", "deploy", "")
	add("c", "0", "0", "edge.invalid", 10*time.Hour, false, "trusted", "deploy", "")
	add("d", "8", "0", "edge.invalid", 8*time.Hour, false, "unreachable", "deploy", "omitted-diagnostic")
	add("e", "8", "0", "edge.invalid", 8*time.Hour, true, "omitted-unknown", "deploy", "")
	add("end", "8", "0", "outside.invalid", 0, true, "trusted", "deploy", "")
	add("early", "0", "0", "outside.invalid", 12*time.Hour+time.Millisecond, true, "trusted", "deploy", "")
	add("rollback", "8", "0", "rollback.invalid", time.Hour, true, "trusted", "rollback", "")
	add("wrong", "1", "0", "other-team.invalid", time.Hour, true, "trusted", "deploy", "")
	for _, id := range []string{"1", "2", "4", "6"} {
		add("hidden"+id, id, id, "hidden"+id+".invalid", time.Hour, true, "trusted", "deploy", "")
	}
	exec(`INSERT INTO monitored_endpoints(id,name,host,port,protocol,sni,interval_seconds,thresholds,paused,next_probe_ms)
 VALUES('m','@monitor','monitor.invalid',443,'tls','',3600,'[]',0,0),('empty','Pending','empty.invalid',443,'tls','',3600,'[]',1,0)`)
	for _, id := range []string{"old", "current", "failed", "expected"} {
		exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
  VALUES(?, 'monitor_probe', ?, 'monitored_endpoint','m','succeeded',0,0,0)`, id, id)
	}
	exec(`INSERT INTO monitor_observations(endpoint_id,job_id,revision,checked_ms,status,fingerprint,facts,chain_pem,expected_version_id)
 VALUES('m','old',2,?1,'observed','old','{}','',NULL),
 ('m','current',1,?1,'observed','omitted-fp','{"chainResult":"trusted","nameMatches":true,"serial":"omitted-serial"}','omitted-chain',NULL),
 ('m','failed',1,?1,'needs_attention','','{}','',NULL),
 ('m','expected',1,?1,'observed','omitted-wrong','{"chainResult":"trusted","nameMatches":true}','','0-0')`, store.Ms(now.Add(-time.Hour)))
	h := s.Handler()
	scoped := store.User{ID: "reader", Role: string(authz.Scoped), TeamGrants: []store.TeamGrant{{TeamID: "a", Access: authz.TeamRead}}}
	global := store.User{ID: "viewer", Role: string(authz.Viewer)}
	request := func(user store.User, query string, status int) *httptest.ResponseRecorder {
		t.Helper()
		c := ctx
		if user.ID != "" {
			c = context.WithValue(ctx, mcpCallerKey{}, user)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(c, http.MethodGet, "https://console.invalid/api/v1/reports/certificates?view=history&"+query, nil))
		body := rec.Body.String()
		if rec.Code != status || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: %d %s", query, rec.Code, body)
		}
		if strings.Contains(body, "omitted-") || strings.Contains(body, "hidden6.invalid") || strings.Contains(body, "other-team.invalid") || strings.Contains(body, "rollback.invalid") {
			t.Fatalf("unexpected evidence %s", body)
		}
		if user.ID == "reader" && (strings.Contains(body, "hidden") || strings.Contains(body, "monitor.invalid") || strings.Contains(body, "empty.invalid")) {
			t.Fatalf("team leak %s", body)
		}
		if status != 200 && (rec.Header().Get("Content-Disposition") != "" || strings.Contains(body, "edge.invalid") || strings.Contains(body, "synthetic")) {
			t.Fatalf("failure disclosed data %s", body)
		}
		return rec
	}
	const period = "from=2026-01-01&to=2026-01-01T12:00:00Z&format="
	request(store.User{}, period+"csv", 401)
	request(store.User{ID: "none", Role: string(authz.Scoped)}, period+"html", 403)
	request(store.User{ID: "none", Role: string(authz.Scoped)}, period+"csv", 403)
	request(store.User{ID: "restricted", Role: string(authz.Requester), TeamGrants: scoped.TeamGrants}, period+"csv", 403)
	for _, q := range []string{"", "format=json", "format=csv&from=bad", "format=csv&to=bad", "format=html&from=2024-01-01", "format=csv&from=2026-02-01&to=2026-02-02", "format=csv&from=2026-01-01&to=2026-01-01", period + "csv&from=2026-01-01"} {
		request(scoped, q, 400)
	}
	html := request(scoped, period+"html", 200)
	if !strings.Contains(html.Body.String(), "Retained checks (5)</strong> · Passed 2 · Failed 2 · Unknown 1 · Services without checks 1") {
		t.Fatal("print summary does not match scoped evidence")
	}
	if html.Header().Get("Content-Type") != "text/html; charset=utf-8" || !strings.Contains(html.Body.String(), "&lt;script&gt;") || !strings.Contains(html.Body.String(), "50.00%") || !strings.Contains(html.Body.String(), "No checks") || !strings.Contains(html.Body.String(), "cannot establish uptime") {
		t.Fatal(html.Body.String())
	}
	read := func(rec *httptest.ResponseRecorder) [][]string {
		t.Helper()
		if rec.Header().Get("Content-Disposition") != `attachment; filename="vernimp-live-checks.csv"` || rec.Header().Get("Content-Type") != "text/csv; charset=utf-8" {
			t.Fatal(rec.Header())
		}
		rows, err := csv.NewReader(rec.Body).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	rows := read(request(scoped, period+"csv", 200))
	if len(rows) != 7 || rows[1][4] != "' =<script>alert(1)</script>, test" || strings.Join(rows[1][9:17], ",") != "5,2,2,1,1,50.00,2026-01-01T04:00:00Z,2026-01-01T12:00:00Z" ||
		rows[2][19] != "Mismatch" || rows[2][20] != "trusted" || rows[4][18] != "No leaf" || rows[5][18] != "Unknown" || rows[6][14] != "" || rows[6][18] != "No checks" || rows[6][7] != "other.invalid" {
		t.Fatalf("history %v", rows)
	}
	all := read(request(global, period+"csv", 200))
	var monitors int
	for _, row := range all[1:] {
		if row[2] == "Monitor" && row[3] == "m" {
			monitors++
			if row[4] != "'@monitor" || strings.Join(row[9:15], ",") != "3,1,2,1,0,33.33" {
				t.Fatal(row)
			}
		}
	}
	if monitors != 3 {
		t.Fatal(all)
	}
	// A sub-millisecond boundary must not round the excluded sample back in.
	part := read(request(scoped, "format=csv&from=2026-01-01T00:00:00.000001Z&to=2026-01-01T02:00:00.000001Z", 200))
	if len(part) != 3 || part[1][17] != "2026-01-01T02:00:00Z" || part[1][14] != "0.00" {
		t.Fatal(part)
	}
	defaults := read(request(scoped, "format=csv", 200))
	if defaults[1][0] != "2025-12-02T12:00:00.001Z" || defaults[1][1] != "2026-01-01T12:00:00.001Z" {
		t.Fatal(defaults)
	}
	var events int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action='report.export.requested' AND actor='reader'
 AND object_id='history' AND json_extract(detail,'$.format') IN ('csv','html')
 AND json_extract(detail,'$.from')='2026-01-01T00:00:00Z' AND json_extract(detail,'$.to')='2026-01-01T12:00:00Z'`).Scan(&events); err != nil || events != 2 {
		t.Fatalf("audit %d %v", events, err)
	}
	// The range includes no future time even when the operator chooses tomorrow.
	clipped := read(request(scoped, "format=csv&from=2026-01-01&to=2026-01-02", 200))
	if clipped[1][1] != defaults[1][1] {
		t.Fatal(clipped)
	}
	// A check that VERNIMP refused to make is no failed check of the service.
	exec("UPDATE monitor_observations SET cause_code='discovery_scan_refused' WHERE job_id='failed'")
	if refused := request(global, period+"csv", 200).Body.String(); slices.ContainsFunc(strings.Split(refused, "\n"), func(line string) bool {
		return strings.Contains(line, ",Monitor,") && strings.Contains(line, "No leaf")
	}) {
		t.Errorf("a refused check counts as a failure:\n%s", refused)
	}
	exec("UPDATE monitor_observations SET cause_code='' WHERE job_id='failed'")
	// Missing or unreadable data must not produce a partial export.
	exec("UPDATE monitor_observations SET facts='invalid' WHERE job_id='current'")
	request(global, period+"html", 500)
	request(global, period+"csv", 500)
	request(scoped, period+"csv", 200)
	exec("UPDATE monitor_observations SET facts='{}' WHERE job_id='current'")
	// A large hidden history must not consume the team's allowance. Generate
	// samples in SQLite so this also exercises the production query limit.
	exec(`WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<50001)
		INSERT INTO observations(id,deployment_id,binding_id,host,port,sni,checked_ms)
		SELECT 'bulk-'||i,'1','1','hidden.invalid',443,'',? FROM n`, store.Ms(now.Add(-time.Hour)))
	request(global, period+"csv", 400)
	request(scoped, period+"html", 200)
	exec(`CREATE TRIGGER reject_export BEFORE INSERT ON audit_log WHEN NEW.action='report.export.requested'
 BEGIN SELECT RAISE(ABORT,'synthetic audit failure'); END`)
	for _, format := range []string{"html", "csv"} {
		request(scoped, period+format, 500)
	}
}
