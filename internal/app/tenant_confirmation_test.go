package app

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// directoryAnswers holds, for each running test, how its fixture directory
// answers a departure. The conversion tests run in parallel.
var directoryAnswers sync.Map

// checkTenantApproval gives an approval as a converted Microsoft administrator
// in an added tenant, over the console's own routes.
func checkTenantApproval(t *testing.T, live *App, session authn.Session) {
	t.Helper()
	ctx := t.Context()
	cell := live.API.SessionCell(ctx, session.ActiveTenantID).Service.DB.SQL()
	ca := store.NewID("ca")
	splitCheck(t, store.CreateCAProfile(ctx, cell, store.CAProfile{ID: ca, Name: "Confirmation check", DirectoryURL: "https://ca.example.test/directory", Environment: store.EnvLab}))
	origin, err := url.Parse(live.API.SignIn.RedirectURI)
	splitCheck(t, err)
	handler := live.API.Handler()
	send := func(method, path, media, body string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://"+origin.Host+path, strings.NewReader(body))
		r.Header.Set("Content-Type", media)
		for _, c := range cookies {
			r.AddCookie(c)
		}
		if media == "application/json" {
			r.Header.Set(httpapi.CSRFHeader, session.CSRF)
			r.Header.Set(httpapi.TenantHeader, session.ActiveTenantID)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	own := &http.Cookie{Name: httpapi.CookieName, Value: session.Token}
	call := func(want int, method, path string, body any) map[string]any {
		t.Helper()
		raw, err := json.Marshal(body)
		splitCheck(t, err)
		w := send(method, path, "application/json", string(raw), own)
		if w.Code != want {
			t.Fatalf("%s %s: got %d want %d: %s", method, path, w.Code, want, w.Body)
		}
		var out map[string]any
		splitCheck(t, json.Unmarshal(w.Body.Bytes(), &out))
		return out
	}
	approval := func(reason, flow string) map[string]any {
		body := map[string]any{"kind": "single_use", "action": "issue", "reason": reason, "objects": []map[string]string{{"type": "ca_profile", "id": ca}}}
		if flow != "" {
			body["reauthId"] = flow
		}
		return body
	}
	const path = "/api/v1/approvals"
	splitCheck(t, store.SetConfirmAgain(ctx, cell, "always"))
	call(400, "POST", path, approval("routine", ""))
	// confirm goes to Microsoft for one change and comes back with the answer.
	confirm := func(path string, body any) string {
		t.Helper()
		raw, err := json.Marshal(body)
		splitCheck(t, err)
		w := send("POST", path, "application/json", string(raw), own)
		if w.Code != 200 {
			t.Fatalf("confirmation departure: %d %s", w.Code, w.Body)
		}
		var left struct{ ReauthID, URL string }
		splitCheck(t, json.Unmarshal(w.Body.Bytes(), &left))
		departure := authn.Departure{FlowID: left.ReauthID, URL: left.URL}
		for _, c := range w.Result().Cookies() {
			if c.Name == authn.SignInCookie {
				departure.Cookie = c.Value
			}
		}
		if status := call(200, "GET", "/api/v1/auth/flows/"+left.ReauthID, nil); status["status"] != "pending" {
			t.Fatalf("flow before the answer: %v", status["status"])
		}
		respond, ok := directoryAnswers.Load(t)
		if !ok {
			t.Fatal("no fixture directory")
		}
		in := respond.(func(authn.Departure, error) authn.Callback)(departure, nil)
		form := url.Values{"state": {in.State}, "code": {in.Code}}
		if in.SAMLResponse != "" {
			form = url.Values{"RelayState": {in.State}, "SAMLResponse": {in.SAMLResponse}}
		}
		w = send("POST", authn.SignInCallbackPath, "application/x-www-form-urlencoded", form.Encode(), &http.Cookie{Name: authn.SignInCookie, Value: in.Cookie})
		if w.Code != 303 || w.Header().Get("Location") != "/?flow="+left.ReauthID {
			t.Fatalf("return from Microsoft: %d %s", w.Code, w.Header().Get("Location"))
		}
		if status := call(200, "GET", "/api/v1/auth/flows/"+left.ReauthID, nil); status["status"] != "confirmed" {
			t.Fatalf("flow after the answer: %v", status)
		}
		return left.ReauthID
	}
	flow := confirm(path+"/reauth", approval("routine", ""))
	call(403, "POST", path, approval("something else", flow))
	created := call(201, "POST", path, approval("routine", flow))
	call(403, "POST", path, approval("routine", flow))
	var joined, copies int
	splitCheck(t, cell.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM audit_log WHERE action='approval.created' AND object_id=?
		AND json_extract(detail,'$.authentication')='entra' AND json_extract(detail,'$.confirmationId')<>''),
		(SELECT count(*) FROM users WHERE id=? AND role='admin' AND idp_subject<>'' AND password_hash='')`, created["id"], session.User.ID).Scan(&joined, &copies))
	if joined != 1 || copies != 1 {
		t.Fatalf("journal rows %d, account copies %d", joined, copies)
	}

	// A period for production certificates, which belongs to the tenant: the
	// confirmation fits this policy and works once.
	const cleanup = "/api/v1/cleanup"
	kept := map[string]any{"keyDays": nil, "recordDays": nil}
	policy := func(days int) map[string]any {
		return map[string]any{"lab": kept, "staging": kept, "production": map[string]any{"keyDays": days, "recordDays": nil}}
	}
	retention := func(days int) map[string]any {
		return map[string]any{"policy": policy(days), "review": call(200, "POST", cleanup+"/review", map[string]any{"policy": policy(days)})["review"]}
	}
	flow = confirm(cleanup+"/reauth", retention(45))
	call(403, "PUT", cleanup, map[string]any{"certificates": retention(44), "reauthId": flow})
	call(200, "PUT", cleanup, map[string]any{"certificates": retention(45), "reauthId": flow})
	call(403, "PUT", cleanup, map[string]any{"certificates": retention(46), "reauthId": flow})
	splitCheck(t, cell.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM audit_log WHERE action='retention.policy.changed' AND json_extract(detail,'$.authentication')='entra'
		AND json_extract(detail,'$.confirmationId')<>''), (SELECT count(*) FROM approvals WHERE action='expired_retention' AND state='active')`).Scan(&joined, &copies))
	if joined != 1 || copies != 1 {
		t.Fatalf("retention: %d journal rows, %d approvals", joined, copies)
	}

	// The same administrator adds a local account. The proof fits this name and
	// role only, works once and is recorded on both sides.
	account := func(name, flow string) map[string]any {
		return map[string]any{"username": name, "password": "invented-password-1", "role": "viewer", "reauthId": flow}
	}
	const users = "/api/v1/users"
	call(400, "POST", users, account("tenant-viewer", ""))
	flow = confirm("/api/v1/auth/reauth", map[string]any{"action": "user.create", "username": "tenant-viewer", "role": "viewer"})
	call(403, "POST", users, account("tenant-other", flow))
	added := call(201, "POST", users, account("tenant-viewer", flow))
	call(403, "POST", users, account("tenant-third", flow))
	// The tenant names the confirmation; the platform event is joined to it.
	var pair string
	splitCheck(t, cell.QueryRowContext(ctx, `SELECT json_extract(detail,'$.correlationId') FROM audit_log WHERE action='user.created' AND object_id=?
		AND outcome='ok' AND json_extract(detail,'$.authentication')='entra' AND json_extract(detail,'$.confirmationId')<>''`, added["id"]).Scan(&pair))
	for name, db := range map[string]*sql.DB{"platform": live.API.Auth.DB.SQL(), "tenant": cell} {
		var rows int
		splitCheck(t, db.QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action='user.created' AND object_id=? AND outcome='ok'
			AND json_extract(detail,'$.correlationId')=?`, added["id"], pair).Scan(&rows))
		if rows != 1 || pair == "" {
			t.Fatalf("%s journal has %d rows for the new account", name, rows)
		}
	}
}
