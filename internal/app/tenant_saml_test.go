package app

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/idfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Exercise the actual supervised restart with both generations, the platform
// password, the configured HTTPS host and the browser route inventory.
func checkTenantSAML(t *testing.T, a *App, password, target string) {
	t.Helper()
	ctx := t.Context()
	secret := vault.SecretString(password)
	defer secret.Zero()
	admin, err := a.Auth.Login(ctx, "admin", secret, "192.0.2.77")
	splitCheck(t, err)
	if a.API.SignIn == nil || a.API.SplitSAML == nil {
		t.Fatal("tenant sign-in was not bound")
	}
	origin := strings.TrimSuffix(a.API.SignIn.RedirectURI, authn.SignInCallbackPath)
	handler := a.API.Handler()
	directory, subject, group := idfixture.UUID(94), idfixture.UUID(95), idfixture.UUID(96)
	idp := samldouble.New(t, directory, a.API.Clock.Now())
	const path = "/api/v1/tenants/saml"
	status := func(version int64, active bool) {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, "GET", origin+path, nil)
		req.Header.Set(httpapi.TenantHeader, admin.ActiveTenantID)
		req.AddCookie(&http.Cookie{Name: httpapi.CookieName, Value: admin.Token})
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		var got struct {
			Version  int64
			Active   bool
			Callback string
		}
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &got) != nil || got.Version != version || got.Active != active || got.Callback != a.API.SignIn.RedirectURI {
			t.Fatal("incorrect configuration readback")
		}
	}
	status(0, false)
	writeConfig := func(input map[string]any, want int) {
		t.Helper()
		body, err := json.Marshal(input)
		splitCheck(t, err)
		req := httptest.NewRequestWithContext(ctx, "POST", origin+path, strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		req.Header.Set(httpapi.TenantHeader, admin.ActiveTenantID)
		req.Header.Set(httpapi.CSRFHeader, admin.CSRF)
		req.AddCookie(&http.Cookie{Name: httpapi.CookieName, Value: admin.Token})
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != want {
			t.Fatalf("SAML configuration returned %d, want %d", res.Code, want)
		}
	}
	config := func(version int64, disable bool, credential string, want int) {
		t.Helper()
		input := map[string]any{"password": credential, "expectedVersion": version, "disable": disable}
		if !disable {
			input["tenantId"] = directory
			input["entityId"] = "https://audience.example.test"
			input["signingCertificate"] = idp.CertificatePEM()
			input["groups"] = []authn.TenantSAMLGroup{{Group: group, Target: target}, {Group: idfixture.UUID(97), Target: "platform"}}
		}
		writeConfig(input, want)
	}
	config(0, false, password+"-incorrect", 401)
	status(0, false)
	config(0, false, password, 200)
	config(0, false, password, 409)
	status(1, true)
	attempt := 0
	exchange := func(subject, group string, allow bool) *http.Cookie {
		t.Helper()
		attempt++
		start := httptest.NewRecorder()
		handler.ServeHTTP(start, httptest.NewRequestWithContext(ctx, "GET", origin+authn.SignInStartPath, nil))
		if start.Code != 303 || len(start.Result().Cookies()) != 1 {
			t.Fatalf("sign-in attempt %d, start %d, no binding", attempt, start.Code)
		}
		request := samldouble.ParseRequest(t, start.Header().Get("Location"))
		assertion := idp.Response(t, samldouble.Login{RequestID: request.ID, EntityID: request.Issuer, ACS: request.ACS, IssueInstant: a.API.Clock.Now(), ObjectID: subject, Name: "Guest", Groups: []string{group}, SignBoth: true})
		callback := func(extra string) *http.Cookie {
			t.Helper()
			form := url.Values{"RelayState": {request.RelayState}, "SAMLResponse": {assertion}}
			req := httptest.NewRequestWithContext(ctx, "POST", origin+authn.SignInCallbackPath, strings.NewReader(form.Encode()+extra))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.AddCookie(start.Result().Cookies()[0])
			res := httptest.NewRecorder()
			handler.ServeHTTP(res, req)
			if res.Code != 303 {
				t.Fatalf("callback response %d", res.Code)
			}
			if res.Header().Get("Location") == "/?problem="+authn.ProblemBusy {
				t.Fatal("login rate limit masked the callback outcome")
			}
			for _, cookie := range res.Result().Cookies() {
				if cookie.Name == httpapi.CookieName && cookie.Value != "" {
					if !cookie.Secure || !cookie.HttpOnly || res.Header().Get("Location") != "/" {
						t.Fatal("invalid session handoff")
					}
					return cookie
				}
			}
			return nil
		}
		if callback("&code=extra") != nil {
			t.Fatal("mixed callback accepted")
		}
		guest := callback("")
		if (guest != nil) != allow {
			t.Fatalf("unexpected signed callback outcome at attempt %d", attempt)
		}
		if callback("") != nil {
			t.Fatal("replayed callback accepted")
		}
		return guest
	}
	login := func(subject, group string) *http.Cookie {
		t.Helper()
		return exchange(subject, group, true)
	}
	// Work in another tenant does not reach a viewer of this one. Running and
	// unresolved work there must not lock the viewer out, while identity
	// evidence, the state-change fence and platform-wide grants stay strict.
	var other, mine *App
	for _, cell := range a.splitCells {
		switch string(cell.ID) {
		case a.initialPair.tenant:
			other = cell
		case target:
			mine = cell
		}
	}
	if other == nil || mine == nil || other == mine {
		t.Fatal("expected a separate tenant")
	}
	change := func(query string, args ...any) {
		t.Helper()
		result, err := other.DB.SQL().ExecContext(ctx, query, args...)
		splitCheck(t, err)
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			t.Fatal("unexpected change to the other tenant")
		}
	}
	clk := a.API.Clock.(*clock.Fake)
	blocked := func(subject, group string) {
		t.Helper()
		exchange(subject, group, false)
		// Refill the ordinary per-source budget after each rejected flow.
		clk.Advance(time.Minute)
	}
	const work = `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
		VALUES('login-test','test','login-test','host','test','running',10,1,1)`
	_, err = mine.DB.SQL().ExecContext(ctx, work)
	splitCheck(t, err)
	blocked(subject, group)
	_, err = mine.DB.SQL().ExecContext(ctx, "DELETE FROM jobs WHERE id='login-test'")
	splitCheck(t, err)
	change(work)
	change(`INSERT INTO steps(job_id,seq,name,state,idempotency_key,outcome,next_run_ms)
		VALUES('login-test',0,'check','unknown','login-test/check','unknown',10)`)
	if other.drainedForHandoff(ctx, false) {
		t.Fatal("unresolved work must still block suspension")
	}
	// A platform-wide grant reaches the busy tenant: refused before commit.
	blocked(idfixture.UUID(98), idfixture.UUID(97))
	var registered int
	splitCheck(t, a.Platform.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM main.users WHERE CAST(idp_subject AS TEXT)=?`, idfixture.UUID(98)).Scan(&registered))
	if registered != 0 {
		t.Fatal("a platform-wide grant committed while another tenant had unresolved work")
	}
	if !other.stateChange.TryLock() {
		t.Fatal("fixture: the other tenant is busy")
	}
	blocked(subject, group)
	other.stateChange.Unlock()
	// An unrelated tenant must still prove that the identity is absent. Even a
	// disabled account with the same directory identity there blocks entry.
	change(`INSERT INTO users(id,username,password_hash,role,disabled,created_ms,idp_tenant,idp_subject)
		VALUES('usr_login_test','login-test','','viewer',1,1,?,?)`, directory, subject)
	blocked(subject, group)
	change(`DELETE FROM users WHERE id='usr_login_test'`)
	entries := func(c *App) (n int) {
		t.Helper()
		splitCheck(t, c.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM main.audit_log WHERE action='session.tenant_entered'`).Scan(&n))
		return n
	}
	otherBefore, targetBefore := entries(other), entries(mine)
	guest := login(subject, group)
	change(`DELETE FROM steps WHERE job_id='login-test' AND state='unknown'`)
	change(`DELETE FROM jobs WHERE id='login-test' AND state='running'`)
	user, session, err := a.Auth.AuthenticateSession(ctx, guest.Value)
	splitCheck(t, err)
	if !authn.IsSplitSAMLUser(user) || user.Role != "viewer" || session.PlatformAdmin || session.ActiveTenantID != target || len(session.TenantIDs) != 1 {
		t.Fatal("unbound guest")
	}
	var sessions int
	splitCheck(t, a.Platform.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM main.sessions WHERE CAST(user_id AS TEXT)=?`, user.ID).Scan(&sessions))
	if sessions != 1 || entries(other) != otherBefore || entries(mine) != targetBefore+1 {
		t.Fatal("sign-in did not create exactly one session in its own tenant")
	}
	read := func(endpoint, tab string, want int) {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, "GET", origin+"/api/v1/"+endpoint, nil)
		req.AddCookie(guest)
		req.Header.Set(httpapi.TenantHeader, tab)
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != want {
			t.Fatalf("%s status %d, want %d", endpoint, res.Code, want)
		}
		if endpoint == "session" && !strings.Contains(res.Body.String(), `"tenantDirectoryReadOnly":true`) {
			t.Fatal("missing directory read restriction")
		}
	}
	read("session", target, 200)
	read("certificates", target, 200)
	if a.initialPair.tenant == target {
		t.Fatal("missing independent tenant")
	}
	read("certificates", a.initialPair.tenant, 409)
	read("tenants", target, 403)
	read("hosts", target, 403)
	post := func(endpoint, tab, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, "POST", origin+"/api/v1/"+endpoint, strings.NewReader(body))
		req.AddCookie(guest)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		req.Header.Set(httpapi.TenantHeader, tab)
		req.Header.Set(httpapi.CSRFHeader, authn.CSRFToken(guest.Value))
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != want {
			t.Fatalf("POST %s status %d, want %d", endpoint, res.Code, want)
		}
		return res
	}
	post("session/switch", target, `{"tenantId":"`+a.initialPair.tenant+`"}`, 404)
	read("certificates", target, 200)
	read("certificates?include=binding_ids", target, 403)
	read("certificates/fixture?include=destinations", target, 403)
	checkSupervisedViewerHTTP(t, a, origin, guest.Value, user.ID, target)
	viewer := login(subject, group)
	guest = login(idfixture.UUID(98), idfixture.UUID(97))
	_, all, err := a.Auth.AuthenticateSession(ctx, guest.Value)
	splitCheck(t, err)
	if !all.PlatformAdmin || len(all.TenantIDs) != 2 {
		t.Fatal("missing platform scope")
	}
	read("session", all.ActiveTenantID, 200)
	read("tenants", all.ActiveTenantID, 200)
	read("tenants/saml", all.ActiveTenantID, 403)
	read("hosts", all.ActiveTenantID, 403)
	read("certificates", all.ActiveTenantID, 200)
	read("certificates?include=archived", all.ActiveTenantID, 403)
	post("certificates", all.ActiveTenantID, "{}", 403)
	post("tenants/saml", all.ActiveTenantID, `{"disable":true,"expectedVersion":1}`, 403)
	status(1, true)
	for _, op := range []string{"create", "rename", "retention", "state", "restore"} {
		post("tenants/"+op, all.ActiveTenantID, "{}", 403)
	}
	// A returning administrator can have a remembered tenant. The new
	// directory identity starts in the first eligible tenant by ID.
	// Exercise a real switch even when they happen to start together.
	switchTo := func(id string) {
		t.Helper()
		old := guest.Value
		res := post("session/switch", all.ActiveTenantID, `{"tenantId":"`+id+`"}`, 200)
		for _, cookie := range res.Result().Cookies() {
			if cookie.Name == httpapi.CookieName {
				guest = cookie
			}
		}
		if guest.Value == "" || guest.Value == old || !guest.HttpOnly || !guest.Secure {
			t.Fatal("switch did not rotate the secure session cookie")
		}
		if _, _, err := a.Auth.AuthenticateSession(ctx, old); err != authn.ErrSession {
			t.Fatal("old directory session survived the switch")
		}
		u, bound, err := a.Auth.AuthenticateSession(ctx, guest.Value)
		splitCheck(t, err)
		if !authn.IsSplitSAMLUser(u) || !bound.PlatformAdmin || bound.ActiveTenantID != id || len(bound.TenantIDs) != 2 {
			t.Fatal("wrong directory identity or assignment after switch")
		}
		read("certificates", all.ActiveTenantID, 409)
		all = bound
		read("session", id, 200)
	}
	if all.ActiveTenantID == admin.ActiveTenantID {
		other := all.TenantIDs[0]
		if other == admin.ActiveTenantID {
			other = all.TenantIDs[1]
		}
		switchTo(other)
	}
	switchTo(admin.ActiveTenantID)
	cell := a.API.SessionCell(ctx, all.ActiveTenantID)
	q := cell.Service.DB.SQL()
	ca := store.CAProfile{ID: store.NewID("ca"), Name: "Synthetic issuer", Environment: store.EnvStaging, DirectoryURL: "https://ca.example.test/directory", Created: a.API.Clock.Now()}
	splitCheck(t, store.CreateCAProfile(ctx, q, ca))
	makeCert := func(label string) string {
		id := store.NewID("crt")
		splitCheck(t, store.CreateCertificate(ctx, q, store.Certificate{ID: id, Name: label, Names: []string{label + ".example.test"}, CAProfileID: ca.ID, KeyPolicy: "ecdsa-p256", Environment: store.EnvStaging, RenewBeforeDays: 30, Created: a.API.Clock.Now(), DNSProfileIDs: []string{}, ACMEPreauthorizedOnly: true}))
		return id
	}
	orig, rev := makeCert("original"), makeCert("revision")
	_, err = q.ExecContext(ctx, `INSERT INTO certificate_revisions(original_id,revision_id) VALUES(?,?)`, orig, rev)
	splitCheck(t, err)
	detail := func(token string, local bool) {
		t.Helper()
		w := guestRequest(t, ctx, handler, origin, token)("GET", "certificates/"+orig, all.ActiveTenantID, "", 200)
		var data struct {
			ID            string
			RevisionLinks []struct{ ID string }
			Actions       map[string]struct{ Allowed bool }
		}
		splitCheck(t, json.Unmarshal(w.Body.Bytes(), &data))
		action, ok := data.Actions["issue"]
		if data.ID != orig || !ok || action.Allowed != local {
			t.Fatal("wrong issue permission")
		}
		if local && (len(data.RevisionLinks) != 1 || data.RevisionLinks[0].ID != rev) {
			t.Fatal("local admin did not see revision")
		}
		if !local && (len(data.RevisionLinks) != 0 || strings.Contains(w.Body.String(), rev)) {
			t.Fatal("admin-only revision exposed")
		}
	}
	detail(admin.Token, true)
	detail(guest.Value, false)
	// A verified loss of assignment revokes the viewer. An explicit local
	// recovery must never revive a cookie or silently grant a different role.
	clk.Advance(time.Minute)
	exchange(subject, idfixture.UUID(99), false)
	directoryAdmin := guest
	guest = viewer
	read("certificates", target, 401)
	guest = directoryAdmin
	read("session", all.ActiveTenantID, 200)
	unlock := map[string]any{"password": password, "expectedVersion": 1, "tenantId": directory, "unlockSubject": subject}
	writeConfig(unlock, 200)
	status(2, true)
	writeConfig(unlock, 409)
	read("certificates", all.ActiveTenantID, 401)
	guest = viewer
	read("certificates", target, 401)
	clk.Advance(time.Minute)
	guest = login(subject, group)
	recovered, authority, err := a.Auth.AuthenticateSession(ctx, guest.Value)
	splitCheck(t, err)
	if recovered.ID != user.ID || recovered.Role != "viewer" || authority.ActiveTenantID != target || authority.PlatformAdmin {
		t.Fatal("unlock changed the original identity or grant")
	}
	read("certificates", target, 200)
	clk.Advance(time.Minute)
	release := holdRestored(t, a, mine, other)
	viewer = login(subject, group)
	guest = login(idfixture.UUID(98), idfixture.UUID(97))
	release()
	_, all, err = a.Auth.AuthenticateSession(ctx, guest.Value)
	splitCheck(t, err)
	if !all.PlatformAdmin {
		t.Fatal("directory administrator lost its independent assignment")
	}
	config(2, true, password, 200)
	status(3, false)
	read("certificates", all.ActiveTenantID, 401)
	guest = viewer
	read("certificates", target, 401)
}

// An unrelated cell keeps appending while sign-in reads it. Accept a snapshot
// that extends the earlier live head and stays in the live chain; a reached
// cell must not move at all, and no foreign or older chain is accepted.
func TestCellSnapshotHeadAdvance(t *testing.T) {
	ctx := t.Context()
	open := func(name string) (*store.DB, *audit.Writer) {
		path := filepath.Join(t.TempDir(), name)
		dbfixture.Seed(t, path)
		db, err := store.Open(ctx, path)
		splitCheck(t, err)
		t.Cleanup(func() { _ = db.Close() })
		w := audit.New(db, clock.NewFake(time.Unix(1_700_000_000, 0)))
		for i := range 2 {
			splitCheck(t, w.Append(ctx, audit.Event{Actor: "system", Action: "test.work", ObjectType: "job", ObjectID: name, Detail: map[string]any{"i": i}}))
		}
		return db, w
	}
	db, w := open("cell.db")
	_, foreign := open("foreign.db")
	before, err := w.Head(ctx)
	splitCheck(t, err)
	splitCheck(t, w.Append(ctx, audit.Event{Actor: "system", Action: "test.work", ObjectType: "job", ObjectID: "advance"}))
	elsewhere, err := foreign.Head(ctx)
	splitCheck(t, err)
	r, err := store.OpenReadOnly(ctx, db.Path())
	splitCheck(t, err)
	var actual audit.Head
	splitCheck(t, r.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		if actual, err = splitSnapshotHead(ctx, tx); err != nil || actual.Seq != before.Seq+1 {
			t.Fatal("snapshot did not see the appended row")
		}
		if !cellSnapshotHead(ctx, tx, before, actual, false) || !cellSnapshotHead(ctx, tx, actual, actual, true) {
			t.Fatal("a current snapshot was refused")
		}
		if cellSnapshotHead(ctx, tx, before, actual, true) {
			t.Fatal("a reached cell moved between the live head and the snapshot")
		}
		ahead := actual
		ahead.Seq++
		if cellSnapshotHead(ctx, tx, ahead, actual, false) || cellSnapshotHead(ctx, tx, elsewhere, actual, false) || cellSnapshotHead(ctx, tx, audit.Head{}, actual, false) {
			t.Fatal("an older snapshot or a foreign chain was accepted")
		}
		return nil
	}))
	splitCheck(t, r.Close())
	splitCheck(t, w.Append(ctx, audit.Event{Actor: "system", Action: "test.work", ObjectType: "job", ObjectID: "after"}))
	if w.CheckAnchor(ctx, actual.Seq, actual.Hash) != nil || foreign.CheckAnchor(ctx, actual.Seq, actual.Hash) == nil {
		t.Fatal("live chain containment is wrong")
	}
}
