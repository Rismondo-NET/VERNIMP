package httpapi

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestConversionOtherSessions(t *testing.T) {
	s := sessionServer(t)
	s.Log = slog.New(slog.DiscardHandler)
	s.TenantConversion = func(context.Context, store.User, string, string, string, vault.Secret) ConversionCheck {
		return ConversionCheck{Reason: ConversionOtherSessions, Blockers: []ConversionBlocker{{Code: "other_sessions"}}}
	}
	h := s.Handler()
	clk := s.Clock.(*clock.Fake)
	login := func() *http.Cookie {
		t.Helper()
		w := sessionRequest(h, "POST", "/api/v1/session", sessionLogin, nil, "")
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
		return w.Result().Cookies()[0]
	}
	login()
	clk.Advance(authn.SessionLifetime)
	login()
	clk.Advance(authn.SessionIdle + time.Second)
	keep := login()
	csrf := authn.CSRFToken(keep.Value)
	read := func(n int) string {
		t.Helper()
		w := sessionRequest(h, "GET", conversionPath, "", keep, "")
		var result struct {
			Revision      string
			OtherSessions []authn.ConversionSession
		}
		sessionOK(t, json.Unmarshal(w.Body.Bytes(), &result))
		rows := result.OtherSessions
		if w.Code != 200 || len(result.Revision) != 64 || len(rows) != n || !rows[n-1].Idle ||
			rows[n-1].Name != "owner" || rows[n-1].Source != "local" || (n > 1 && rows[0].Idle) {
			t.Fatal("wrong unexpired session list")
		}
		return result.Revision
	}
	post := func(revision, header string, want int) {
		t.Helper()
		body := store.JSONString(map[string]string{"revision": revision, "ownPassword": "fixture session password"})
		if got := sessionRequest(h, "POST", conversionPath+"/sign-out-others", body, keep, header).Code; got != want {
			t.Fatalf("sign-out status %d, want %d", got, want)
		}
	}
	rev := read(1)
	post(rev, "", 403)
	other := login()
	post(rev, csrf, 409)
	rev = read(2)
	db := s.Auth.DB.SQL()
	_, err := db.ExecContext(t.Context(), `CREATE TRIGGER reject_signout BEFORE INSERT ON audit_log
		WHEN NEW.action='session.others_signed_out' BEGIN SELECT RAISE(ABORT,'audit refused'); END`)
	sessionOK(t, err)
	post(rev, csrf, 500)
	if read(2) != rev {
		t.Fatal("failed audit changed sessions")
	}
	_, err = db.ExecContext(t.Context(), "DROP TRIGGER reject_signout")
	sessionOK(t, err)
	post(rev, csrf, 204)
	if _, err := s.Auth.Authenticate(t.Context(), other.Value); err != authn.ErrSession {
		t.Fatal("other browser still signed in")
	}
	_, err = s.Auth.Authenticate(t.Context(), keep.Value)
	sessionOK(t, err)
	var count int
	sessionOK(t, db.QueryRowContext(t.Context(), `SELECT count(*) FROM audit_log WHERE action='session.others_signed_out'
		AND detail='{"count":2}' AND actor=object_id AND outcome='ok'`).Scan(&count))
	if count != 1 {
		t.Fatal("incorrect sign-out audit")
	}
}

func TestConsoleConversion(t *testing.T) {
	s := sessionServer(t)
	h := s.Handler()
	login := sessionRequest(h, "POST", "/api/v1/session", sessionLogin, nil, "")
	if login.Code != 200 {
		t.Fatal(login.Code)
	}
	cookie := login.Result().Cookies()[0]
	csrf := authn.CSRFToken(cookie.Value)
	calls := 0
	s.TenantConversion = func(_ context.Context, user store.User, token, source, name string, pw vault.Secret) ConversionCheck {
		if token != cookie.Value || user.Username != "owner" {
			t.Fatal("unbound approver")
		}
		if name == "" {
			return ConversionCheck{Reason: ConversionReady}
		}
		calls++
		if name != "Amber" || string(pw.Reveal()) != "fixture session password" {
			t.Fatal("wrong confirmation")
		}
		return ConversionCheck{Reason: ConversionAccepted}
	}
	if w := sessionRequest(h, "GET", conversionPath, "", cookie, ""); w.Code != 200 {
		t.Fatalf("preflight %d", w.Code)
	}
	const body = `{"name":"Amber","password":"fixture session password","acknowledged":true}`
	if w := sessionRequest(h, "POST", conversionPath, body, cookie, ""); w.Code != 403 {
		t.Fatalf("csrf %d", w.Code)
	}
	if w := sessionRequest(h, "POST", conversionPath, `{"name":"Amber","password":"fixture session password"}`, cookie, csrf); w.Code != 400 {
		t.Fatalf("acknowledgement %d", w.Code)
	}
	if calls != 0 {
		t.Fatal("started before confirmation")
	}
	if w := sessionRequest(h, "POST", conversionPath, body, cookie, csrf); w.Code != 202 || calls != 1 {
		t.Fatalf("confirmation %d calls %d", w.Code, calls)
	}
}

// Everything in the way arrives at once, in the check and in a refused order.
func TestConversionBlockers(t *testing.T) {
	s := sessionServer(t)
	h := s.Handler()
	login := sessionRequest(h, "POST", "/api/v1/session", sessionLogin, nil, "")
	cookie := login.Result().Cookies()[0]
	blockers := []ConversionBlocker{
		{Code: "work_pending", Title: "Work is still running.", Action: "Wait for it.", Link: "#jobs",
			Objects: []ConversionObject{{Label: "Running job: deploy", Link: "#jobs/j"}}, More: true},
		{Code: "other_sessions", Title: "Other sessions are signed in.", Action: "Sign them out."},
	}
	s.TenantConversion = func(context.Context, store.User, string, string, string, vault.Secret) ConversionCheck {
		return ConversionCheck{Blockers: blockers}.Done()
	}
	read := func(w *httptest.ResponseRecorder, code int) {
		t.Helper()
		var got struct {
			Ready    bool
			Reason   string
			Blockers []ConversionBlocker
		}
		sessionOK(t, json.Unmarshal(w.Body.Bytes(), &got))
		if w.Code != code || got.Ready || got.Reason != "work_pending" || !reflect.DeepEqual(got.Blockers, blockers) {
			t.Fatalf("status %d, reason %q, blockers %v", w.Code, got.Reason, got.Blockers)
		}
	}
	read(sessionRequest(h, "GET", conversionPath, "", cookie, ""), 200)
	const body = `{"name":"Amber","password":"fixture session password","acknowledged":true}`
	read(sessionRequest(h, "POST", conversionPath, body, cookie, authn.CSRFToken(cookie.Value)), 409)
	s.TenantConversion = nil
	if w := sessionRequest(h, "GET", conversionPath, "", cookie, ""); w.Code != 200 || !strings.Contains(w.Body.String(), "managed_service_required") {
		t.Fatalf("server without the service: %d", w.Code)
	}
}
