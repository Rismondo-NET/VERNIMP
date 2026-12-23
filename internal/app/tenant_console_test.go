package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/setupguide"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type conversionCatalog struct{ next *updates.Candidate }

func (c conversionCatalog) Latest(context.Context, string, vault.Secret) (*updates.Candidate, error) {
	return c.next, nil
}

func TestConsoleOrder(t *testing.T) { consoleOrderCase(t, "", false) }
func TestConsoleEntra(t *testing.T) {
	for _, protocol := range []string{store.SignInProtocolOIDC, store.SignInProtocolSAML} {
		t.Run(protocol, func(t *testing.T) { t.Parallel(); consoleOrderCase(t, protocol, false) })
		t.Run(protocol+"-initiator", func(t *testing.T) { t.Parallel(); consoleOrderCase(t, protocol, true) })
	}
}

func consoleOrderCase(t *testing.T, protocol string, directory bool) {
	convertInstallation(t, conversionShape{protocol: protocol, directory: directory})
}

const ldapSubject = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa" // of the person in ldapdouble

type conversionShape struct {
	protocol            string
	directory           bool // a directory administrator converts, not a local one
	rich                bool // months of use, see seedRichInstallation
	previousCertificate bool
	switchedOff         bool // directory sign-in was used and then switched off
	large               bool // a database above 64 MiB
	ldap                bool // a removed LDAP connection left an account behind
}

func convertInstallation(t *testing.T, shape conversionShape) {
	protocol, directory := shape.protocol, shape.directory
	ctx := t.Context()
	password := store.NewID("test")
	site := newSeededSite(t)
	bootstrap := tokenLine.FindStringSubmatch(site.mustInit())[1]
	var a *App
	if shape.rich {
		site.cfg.AllowedHosts = append(site.cfg.AllowedHosts, richConsole)
		site.cfg.WorkerListen, site.cfg.LabNetworks = "127.0.0.1:0", []string{"10.31.0.0/24"}
		opt := constructionOptions(site)
		opt.Version = "test"
		var err error
		a, err = New(ctx, site.cfg, opt)
		splitCheck(t, err)
	} else {
		a = site.open()
	}
	defer func() {
		if a != nil {
			_ = a.Close()
		}
	}()
	u := a.Service.Updates
	next := &updates.Candidate{Version: "0.1.38", ReleaseID: 11, AssetID: 22, Size: 100, Commit: strings.Repeat("a", 40), Digest: strings.Repeat("b", 64)}
	u.Source, u.Repository, u.Version, u.Dir = conversionCatalog{next}, "example/checks", "0.1.36", t.TempDir()
	inbox := filepath.Join(u.Dir, updates.Inbox)
	splitCheck(t, os.Mkdir(inbox, 0700))
	pw := vault.SecretString(password)
	defer pw.Zero()
	_, err := a.Auth.Bootstrap(ctx, vault.SecretString(bootstrap), "admin", pw)
	splitCheck(t, err)
	splitCheck(t, u.Check(ctx, "system:update", true))
	session, err := a.Auth.Login(ctx, "admin", pw, splitLoginSource)
	splitCheck(t, err)
	// Migration must preserve the identity referenced by historical events,
	// without giving a retired account any membership or credentials.
	old, err := a.Auth.CreateUser(ctx, session.User.ID, "former", pw, authz.Admin)
	splitCheck(t, err)
	_, err = a.Auth.ChangeLocal(ctx, session.User, session.Token, authn.RetireAccount, old.ID, "", vault.Secret{}, func(*sql.Tx, bool) error { return nil })
	splitCheck(t, err)
	_, err = a.Auth.CreateUser(ctx, session.User.ID, "reader", pw, authz.Viewer)
	splitCheck(t, err)
	_, err = a.Auth.CreateUser(ctx, session.User.ID, "alternate", pw, authz.Admin)
	splitCheck(t, err)
	login, err := a.Auth.Login(ctx, "alternate", pw, splitLoginSource)
	splitCheck(t, err)
	if protocol == "" {
		if got := a.checkConsoleOrder(ctx, site.cfg, session.Token, &consoleOrder{Admin: session.User.ID}, vault.Secret{}); got.Reason != "other_sessions" {
			t.Fatalf("concurrent session: %+v", got)
		}
		// Expiration does not append a sign-out. The older session can still
		// exist or be removed when its browser returns after the idle limit.
		other, e := a.Auth.Login(ctx, "admin", pw, splitLoginSource)
		splitCheck(t, e)
		site.clk.Advance(authn.SessionLifetime + time.Second)
		if _, e = a.Auth.Authenticate(ctx, other.Token); e != authn.ErrSession {
			t.Fatal("expired session accepted")
		}
		session, err = a.Auth.Login(ctx, "admin", pw, splitLoginSource)
		splitCheck(t, err)
	} else {
		splitCheck(t, a.Auth.Logout(ctx, login.Token, login.User.ID))
	}
	if shape.ldap {
		// The connection was removed; the account stays for the history.
		splitCheck(t, store.CreateUser(ctx, a.DB.SQL(), store.User{ID: store.NewID("usr"), Username: "ldap:" + ldapSubject, Role: "admin", Created: site.clk.Now(),
			IDPTenant: store.LDAPIdentityTenant, IDPSubject: ldapSubject, DisplayName: "sample@example.test", IDPLogin: "sample@example.test"}))
	}
	var after func(*App) *authn.Session
	var start func() (*authn.Session, string)
	if protocol != "" {
		after, start = conversionDirectory(t, a, session.User, session.Token, protocol)
	}
	var off store.SignInSettings
	if shape.switchedOff {
		splitCheck(t, a.API.SignIn.Deactivate(ctx, session.User.ID))
		after = nil
		off, err = store.GetSignInSettings(ctx, a.DB.SQL())
		splitCheck(t, err)
	}
	guide := setupguide.Progress{DB: a.DB, Audit: a.Audit, Clock: site.clk}
	_, err = guide.Change(ctx, session.User.ID, 0, "show")
	splitCheck(t, err)
	// Exercise the real persistent request and audit encodings, with only
	// the privileged installer and catalog replaced by synthetic inputs.
	for _, action := range []string{"prepare", "install"} {
		splitCheck(t, u.Request(ctx, session.User.ID, action, next.Version, next.ReleaseID))
		path := filepath.Join(inbox, updates.RequestFile)
		raw, e := os.ReadFile(path)
		splitCheck(t, e)
		req, e := updates.ParseRequest(raw)
		splitCheck(t, e)
		splitCheck(t, os.Remove(path))
		s := updates.Status{RequestID: req.ID, State: updates.Prepared, Installed: u.Version, Candidate: next, ChangedAt: site.clk.Now()}
		if action == "install" {
			_, e = backup.Create(ctx, backup.CreateOptions{Database: site.cfg.Database, Out: t.TempDir(), KEKFile: site.cfg.KEKFile, ServerVersion: u.Version, Clock: site.clk})
			splitCheck(t, e)
			s.State, s.Installed = updates.Complete, next.Version
			u.Source, u.Version = conversionCatalog{}, next.Version
		}
		raw, e = updates.MarshalStatus(s, nil)
		splitCheck(t, e)
		splitCheck(t, os.WriteFile(filepath.Join(u.Dir, updates.StatusFile), raw, 0600))
		splitCheck(t, u.RecordOutcome(ctx))
	}
	var rich *richInstallation
	if shape.rich {
		rich = seedRichInstallation(t, a, session.User)
		if shape.large {
			_, err = a.DB.SQL().ExecContext(ctx, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<75)
				INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms,last_error)
				SELECT 'large-'||i,'inspect_host','large-'||i,'worker_host','x','failed',0,1,1,hex(randomblob(450000)) FROM n`)
			splitCheck(t, err)
		}
	}
	if shape.previousCertificate {
		leavePreviousCertificate(t, a)
	}
	splitCheck(t, a.Auth.Logout(ctx, session.Token, session.User.ID))
	credential := pw
	if directory {
		admin, id := start()
		session = *admin
		credential = vault.SecretString(id)
		defer credential.Zero()
	} else {
		session, err = a.Auth.Login(ctx, "admin", pw, splitLoginSource)
		splitCheck(t, err)
		if protocol == "" {
			// The kept browser stays the proof, whoever signed in after it.
			// Only the reviewed sign-out decides that it is the last one.
			for _, name := range []string{"admin", "alternate"} {
				site.clk.Advance(time.Second)
				_, err = a.Auth.Login(ctx, name, pw, splitLoginSource)
				splitCheck(t, err)
				rows, rev, err := a.Auth.OtherConversionSessions(ctx, session.User, session.Token)
				splitCheck(t, err)
				if len(rows) != 1 || rows[0].Name != name {
					t.Fatal("wrong session list")
				}
				splitCheck(t, a.Auth.SignOutOthers(ctx, session.User, session.Token, rev, "", true))
				splitCheck(t, u.Check(ctx, session.User.ID, false))
				if got := a.checkConsoleOrder(ctx, site.cfg, session.Token, &consoleOrder{Admin: session.User.ID}, vault.Secret{}); got.Reason != "ready" {
					t.Fatalf("kept session: %+v", got)
				}
			}
			site.clk.Advance(time.Second)
			session, err = a.Auth.Login(ctx, "admin", pw, splitLoginSource)
			splitCheck(t, err)
			wrong := vault.SecretString(store.NewID("wrong"))
			defer wrong.Zero()
			if err := a.Auth.Reauthenticate(ctx, session.User, wrong, splitLoginSource); err != authn.ErrCredentials {
				t.Fatal("wrong password accepted")
			}
			_, rev, err := a.Auth.OtherConversionSessions(ctx, session.User, session.Token)
			splitCheck(t, err)
			splitCheck(t, a.Auth.SignOutOthers(ctx, session.User, session.Token, rev, "", true))
		}
	}
	site.clk.Advance(time.Second)
	splitCheck(t, u.Check(ctx, session.User.ID, false))
	order := consoleOrder{Admin: session.User.ID, Version: "0.1.38", Name: "Amber", Source: splitLoginSource, Issued: site.clk.Now().UnixMilli()}
	if reason := a.checkConsoleOrder(ctx, site.cfg, session.Token, &order, credential); reason.Reason != "ready" {
		t.Fatalf("combined check: %+v", reason)
	}
	if directory {
		// Four minutes into a five-minute proof, a fresh two-minute order
		// must be refused before the service is taken offline.
		splitCheck(t, a.DB.Tx(ctx, func(tx *sql.Tx) error {
			deadline := site.clk.Now().Add(4*time.Minute + consoleOrderLifetime)
			if a.Auth.CheckSpentTenantConversion(ctx, tx, session.User, session.Token, order.Name, string(credential.Reveal()), deadline) == nil {
				t.Fatal("confirmation expires during conversion")
			}
			return nil
		}))
	}
	id := "update_1234567890abcdef1234567890abcdef"
	packet, err := order.seal(a.Platform.Vault, id, session.Token, credential)
	splitCheck(t, err)
	err = a.Close()
	a = nil
	splitCheck(t, err)
	if rich != nil {
		rich.capture(t, site.cfg.Database)
	}
	if shape.large {
		info, err := os.Stat(site.cfg.Database)
		splitCheck(t, err)
		if info.Size() <= 64<<20 {
			t.Fatalf("the database has only %d bytes", info.Size())
		}
	}
	cold := coldTestDir(t)
	called := false
	run := func(instance string, c LocalConversion, token string, confirm func(splitrecovery.Plan) (vault.Secret, error)) error {
		called = true
		if instance != order.Installation || c.Name != "Amber" || token != session.Token || c.Admin != session.User.ID {
			t.Fatal("different confirmation")
		}
		plan := splitrecovery.Plan{IntentRef: splitrecovery.IntentRef{InstallationID: instance}, AdminID: c.Admin, ServerVersion: order.Version, TenantName: c.Name, H0: order.Head, DeadlineMS: c.Deadline.UnixMilli()}
		p, e := confirm(plan)
		defer p.Zero()
		if e != nil || string(p.Reveal()) != string(credential.Reveal()) || c.directory != directory {
			t.Fatal("confirmation refused")
		}
		for name, change := range map[string]func(*splitrecovery.Plan){
			"older history":   func(p *splitrecovery.Plan) { p.H0.Seq-- },
			"administrator":   func(p *splitrecovery.Plan) { p.AdminID = old.ID },
			"tenant name":     func(p *splitrecovery.Plan) { p.TenantName = "Other" },
			"server version":  func(p *splitrecovery.Plan) { p.ServerVersion = "0.1.0" },
			"installation":    func(p *splitrecovery.Plan) { p.InstallationID = store.NewID("inst") },
			"longer approval": func(p *splitrecovery.Plan) { p.DeadlineMS++ },
		} {
			other := plan
			change(&other)
			if _, e = confirm(other); e == nil {
				t.Fatalf("accepted a plan with another %s", name)
			}
		}
		opt := constructionOptions(site)
		opt.Version = order.Version
		l := TenantLaunch{Version: opt.Version, Installation: instance, Attempt: coldTestDir(t), State: coldTestDir(t), Records: coldTestDir(t), External: coldTestDir(t), First: coldTestDir(t)}
		for _, path := range []string{filepath.Join(l.Attempt, "backup"), filepath.Join(l.State, "reserved"), filepath.Join(l.State, "restart")} {
			splitCheck(t, os.Mkdir(path, 0700))
		}
		var retained TenantLaunch
		start := func(scope context.Context, attempt string) (io.WriteCloser, io.ReadCloser, func() error, error) {
			reader, input := io.Pipe()
			output, writer := io.Pipe()
			done := make(chan error, 1)
			go func() {
				err := retained.WriteConversion(scope, site.cfg, site.clk, opt.Version, attempt, reader, writer)
				_ = reader.Close()
				_ = writer.Close()
				done <- err
			}()
			return input, output, func() error { return <-done }, nil
		}
		splitCheck(t, l.ProvisionAndConvert(ctx, site.cfg, opt, c, token, confirm, start, func(bound TenantLaunch) error { retained = bound; return nil }))
		splitCheck(t, retained.CheckFirst(ctx, site.cfg, site.clk))
		if rich != nil {
			rich.checkConverted(t, site.cfg.Database)
		}
		opt.Split = true
		live, e := retained.open(ctx, site.cfg, opt)
		splitCheck(t, e)
		defer func() {
			if live != nil {
				splitCheck(t, live.Close())
			}
		}()
		members, e := store.ListTenantMembers(ctx, live.Platform.DB.SQL(), store.PlatformTarget)
		splitCheck(t, e)
		if len(members) != 2 {
			t.Fatal("expected only the two active local administrators")
		}
		if shape.ldap {
			u, e := store.GetUserByIdentity(ctx, live.Platform.DB.SQL(), store.LDAPIdentityTenant, ldapSubject)
			splitCheck(t, e)
			if u.IDPLogin != "sample@example.test" {
				t.Fatal("the LDAP account changed or has access")
			}
			if n := textRows(t, ctx, live.Platform.DB.SQL(), `SELECT user_id FROM tenant_members WHERE user_id=?`, u.ID); len(n) != 0 {
				t.Fatal("the LDAP account belongs to a tenant")
			}
			connectLDAPAgain(t, live, password, u.ID)
		}
		if shape.switchedOff {
			kept, e := store.GetSignInSettings(ctx, live.Platform.DB.SQL())
			splitCheck(t, e)
			if kept.Active || !reflect.DeepEqual(kept, off) {
				t.Fatal("a directory that was switched off changed")
			}
			if _, e = live.API.SignIn.StartConvertedSignIn(ctx); e == nil {
				t.Fatal("a directory that was switched off accepts sign-ins")
			}
			_, e = live.Auth.Login(ctx, "alternate", pw, splitLoginSource)
			splitCheck(t, e)
			rich.checkRunning(t, live)
		}
		if rich != nil && after == nil && !shape.switchedOff {
			rich.checkRunning(t, live)
		}
		if after != nil {
			if live.API.SplitSAML != nil {
				t.Fatal("guest policy can replace the converted directory")
			}
			if rich != nil {
				rich.checkRunning(t, live)
			}
			first := after(live)
			splitCheck(t, live.Auth.Logout(ctx, first.Token, first.User.ID))
			added := checkMigratedAdmin(t, live, password, first.ActiveTenantID)
			pending := after(live)
			if pending.ActiveTenantID != first.ActiveTenantID {
				t.Fatal("entered a tenant before reload")
			}
			splitCheck(t, live.Auth.Logout(ctx, pending.Token, pending.User.ID))
			current := live
			live = nil // serve owns shutdown through the supervised stop
			retained.First, retained.Previous = "", stopWithPreparedTenant(t, current, retained.storage(site.cfg), opt)
			live, e = retained.open(ctx, site.cfg, opt)
			splitCheck(t, e)
			if current.managedFor(richConsole) == nil != (rich == nil) {
				t.Fatal("the running server did not load the console certificate")
			}
			if rich != nil {
				rich.checkRunning(t, live)
			}
			second := after(live)
			switched, e := live.Auth.SwitchTenant(ctx, second.Token, second.ActiveTenantID, added)
			splitCheck(t, e)
			for _, cell := range live.splitCells {
				if string(cell.ID) == added {
					_, e = cell.DB.SQL().ExecContext(ctx, `INSERT INTO idempotent_answers(actor,route,key,request_hash,status,response,created_ms)
						VALUES(?,?,?,?,200,'{}',?)`, switched.User.ID, "example", store.NewID("key"), strings.Repeat("a", 64), site.clk.Now().UnixMilli())
					splitCheck(t, e)
				}
			}
			checkTenantApproval(t, live, switched)
			splitCheck(t, live.Auth.Logout(ctx, switched.Token, switched.User.ID))
			again := after(live)
			if again.ActiveTenantID != added {
				t.Fatal("lost access to the second tenant after activity")
			}
			splitCheck(t, live.Auth.Logout(ctx, again.Token, again.User.ID))
			checkSignInOnHold(t, live, after, added)
			admin, e := live.Auth.Login(ctx, "alternate", pw, splitLoginSource)
			splitCheck(t, e)
			if admin.ActiveTenantID == added {
				admin, e = live.Auth.SwitchTenant(ctx, admin.Token, added, first.ActiveTenantID)
				splitCheck(t, e)
			}
			site.clk.Advance(time.Second)
			splitCheck(t, live.Auth.BeginTenantSuspension(ctx, admin.Token, first.ActiveTenantID, added, live.suspendTenant))
			if active := after(live); active.ActiveTenantID != first.ActiveTenantID || len(active.TenantIDs) != 1 {
				t.Fatal("suspended tenant affected active tenant access")
			}
		}
		return nil
	}
	submit := func(ctx context.Context, key string) (bool, error) {
		return WithConsoleOrder(ctx, site.cfg, site.clk, order.Version, key, cold, packet, run)
	}
	if started, e := submit(ctx, id[:len(id)-1]+"0"); e == nil || started || called {
		t.Fatal("accepted a different request")
	}
	for _, refusal := range []error{ErrNotAdmitted, errAdmissionUnknown} {
		invoked := false
		started, e := WithConsoleOrder(ctx, site.cfg, site.clk, order.Version, id, coldTestDir(t), packet,
			func(string, LocalConversion, string, func(splitrecovery.Plan) (vault.Secret, error)) error {
				invoked = true
				return refusal
			})
		if !invoked || e == nil || started != (refusal == errAdmissionUnknown) {
			t.Fatal("wrong recovery decision", refusal)
		}
	}
	if started, e := submit(ctx, id); e != nil || !started || !called {
		t.Fatal("stopped handoff refused", e)
	}
}
func conversionDirectory(t *testing.T, a *App, u store.User, token, protocol string) (func(*App) *authn.Session, func() (*authn.Session, string)) {
	ctx := t.Context()
	f := a.API.SignIn
	clk := f.Service.Clock
	opts := authn.EntraOptions{Protocol: protocol}
	var roles *store.EntraRoles
	group := entradouble.Admin.ObjectID
	var oidc *entradouble.Double
	var saml *samldouble.IdP
	client := ""
	if protocol == store.SignInProtocolSAML {
		saml = samldouble.New(t, entradouble.Tenant, clk.Now())
		roles = &store.EntraRoles{GroupMapping: true, Groups: []store.GroupRole{{Group: group, DisplayName: "Directory admins", Role: "admin"}}}
		opts.SAMLEntityID = "https://console.example.test/issuer"
		opts.SAMLSigningCertificate = saml.CertificatePEM()
	} else {
		oidc = entradouble.Start(t, clk, entradouble.Options{})
		client = entradouble.Client
		f.Provider.Test = oidc.Network()
		oidc.RegisterRedirect(f.RedirectURI)
	}
	splitCheck(t, f.Configure(ctx, u.ID, entradouble.Tenant, client, store.LocalSignInAll, store.DefaultSessionMinutes, roles, opts))
	if oidc != nil {
		splitCheck(t, f.Prepare(ctx, u.ID))
		cfg, e := f.Settings(ctx)
		splitCheck(t, e)
		splitCheck(t, oidc.RegisterCertificate([]byte(cfg.PendingCertificatePEM)))
	}
	respond := func(start authn.Departure, e error) authn.Callback {
		splitCheck(t, e)
		cb := authn.Callback{Cookie: start.Cookie, Source: splitLoginSource}
		if oidc != nil {
			form, e := oidc.Authorize(start.URL, entradouble.Admin)
			splitCheck(t, e)
			cb.State, cb.Code = form.Get("state"), form.Get("code")
		} else {
			req := samldouble.ParseRequest(t, start.URL)
			cb.State = req.RelayState
			cb.SAMLResponse = saml.Response(t, samldouble.Login{RequestID: req.ID, EntityID: req.Issuer, ACS: req.ACS, IssueInstant: clk.Now(), ObjectID: entradouble.Admin.ObjectID, Groups: []string{group}})
		}
		return cb
	}
	directoryAnswers.Store(t, respond)
	t.Cleanup(func() { directoryAnswers.Delete(t) })
	arrive := func(out authn.Arrival, err error) *authn.Session {
		t.Helper()
		splitCheck(t, err)
		if out.Problem != "" {
			t.Fatal("directory refusal", out.Problem)
		}
		return out.Session
	}
	arrive(f.Complete(ctx, respond(f.StartTest(ctx, u, token))))
	splitCheck(t, f.Activate(ctx, u.ID))
	before := arrive(f.Complete(ctx, respond(f.StartSignIn(ctx))))
	if before == nil {
		t.Fatal("missing initial session")
	}
	other := arrive(f.Complete(ctx, respond(f.StartSignIn(ctx))))
	splitCheck(t, a.Auth.Logout(ctx, before.Token, before.User.ID))
	splitCheck(t, a.Auth.Logout(ctx, other.Token, other.User.ID))
	firstExchange := true
	start := func() (*authn.Session, string) {
		previous := arrive(f.Complete(ctx, respond(f.StartSignIn(ctx))))
		clk.(*clock.Fake).Advance(time.Second)
		admin := arrive(f.Complete(ctx, respond(f.StartSignIn(ctx))))
		if admin == nil {
			t.Fatal("missing conversion session")
		}
		// Use the real console endpoints. Substitute only the privileged socket.
		origin, err := url.Parse(f.RedirectURI)
		splitCheck(t, err)
		handoffs := 0
		var flow struct{ ReauthID, URL string }
		blocked := true
		a.API.TenantConversion = func(_ context.Context, operator store.User, session, source, name string, credential vault.Secret) httpapi.ConversionCheck {
			if operator.ID != admin.User.ID || session != admin.Token {
				t.Fatal("wrong approver")
			}
			if name == "" {
				if blocked {
					return httpapi.ConversionCheck{Reason: "other_sessions", Blockers: []httpapi.ConversionBlocker{{Code: "other_sessions"}}}
				}
				return httpapi.ConversionCheck{Reason: "ready"}
			}
			if name != "Amber" || string(credential.Reveal()) != flow.ReauthID {
				t.Fatal("wrong confirmation")
			}
			handoffs++
			return httpapi.ConversionCheck{Reason: "accepted"}
		}
		handler := a.API.Handler()
		request := func(path, body string, want int) *httptest.ResponseRecorder {
			t.Helper()
			r := httptest.NewRequest("POST", "https://"+origin.Host+"/api/v1/"+path, strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			r.AddCookie(&http.Cookie{Name: httpapi.CookieName, Value: admin.Token})
			r.Header.Set(httpapi.CSRFHeader, admin.CSRF)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != want {
				t.Fatalf("%s: got %d want %d", path, w.Code, want)
			}
			return w
		}
		confirm := func(body string) authn.Departure {
			w := request("auth/reauth", body, 200)
			splitCheck(t, json.Unmarshal(w.Body.Bytes(), &flow))
			d := authn.Departure{FlowID: flow.ReauthID, URL: flow.URL}
			for _, cookie := range w.Result().Cookies() {
				if cookie.Name == authn.SignInCookie {
					d.Cookie = cookie.Value
				}
			}
			arrive(f.Complete(ctx, respond(d, nil)))
			return d
		}
		list, revision, err := a.Auth.OtherConversionSessions(ctx, admin.User, admin.Token)
		splitCheck(t, err)
		if len(list) != 1 || list[0].Source != authn.SourceDirectory {
			t.Fatal("missing other Entra login")
		}
		if oidc != nil {
			cb := respond(f.StartConfirmation(ctx, authn.PurposeAdministration, admin.User, admin.Token, authn.SignOutOthersRequest(revision)))
			cb.Code, cb.Error = "", "access_denied"
			out, err := f.Complete(ctx, cb)
			splitCheck(t, err)
			if out.Problem != "sign_in_cancelled" {
				t.Fatal("expected cancelled confirmation")
			}
		}
		stale := confirm(store.JSONString(authn.SignOutOthersRequest(revision)))
		staleBody := store.JSONString(map[string]string{"revision": revision, "reauthId": stale.FlowID})
		blocked = false
		request("tenant-conversion/sign-out-others", staleBody, 409)
		blocked = true
		request("tenant-conversion/sign-out-others", staleBody, 403)
		if _, err := a.Auth.Authenticate(ctx, previous.Token); err != nil {
			t.Fatal("stale confirmation ended another session")
		}
		proof := confirm(store.JSONString(authn.SignOutOthersRequest(revision)))
		if a.Auth.SpendTenantConversion(ctx, admin.User, admin.Token, "Amber", proof.FlowID) == nil {
			t.Fatal("sign-out authorized conversion")
		}
		request("tenant-conversion/sign-out-others", store.JSONString(map[string]string{"revision": revision, "reauthId": proof.FlowID}), 204)
		poll := httptest.NewRequest("GET", "https://"+origin.Host+"/api/v1/session", nil)
		poll.AddCookie(&http.Cookie{Name: httpapi.CookieName, Value: previous.Token})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, poll)
		if w.Code != 401 {
			t.Fatal("other session survived")
		}
		blocked = false
		d := confirm(`{"action":"convert_tenants","name":"Amber","acknowledged":true}`)
		if a.Auth.SpendTenantConversion(ctx, admin.User, token, "Amber", d.FlowID) == nil {
			t.Fatal("wrong session accepted")
		}
		body := store.JSONString(map[string]any{"name": "Amber", "acknowledged": true, "reauthId": flow.ReauthID})
		request("tenant-conversion", `{"name":"Amber","acknowledged":true,"password":"invalid"}`, 400)
		if a.Auth.SpendTenantConversion(ctx, admin.User, admin.Token, "Other", d.FlowID) == nil {
			t.Fatal("different tenant name accepted")
		}
		request("tenant-conversion", body, 202)
		if a.Auth.SpendTenantConversion(ctx, admin.User, admin.Token, "Amber", d.FlowID) == nil {
			t.Fatal("replayed conversion")
		}
		if handoffs != 1 {
			t.Fatal("wrong handoff count")
		}
		return admin, d.FlowID
	}
	return func(live *App) *authn.Session {
		t.Helper()
		fed := live.API.SignIn
		if oidc != nil {
			fed.Provider.Test = oidc.Network()
			if firstExchange {
				firstExchange = false
				oidc.Set(entradouble.Faults{WrongKey: true})
				bad, _ := live.API.ConvertedSignIn(ctx, respond(fed.StartConvertedSignIn(ctx)))
				if bad.Session != nil || bad.Problem == "" {
					t.Fatal("invalid OIDC signature did not fail verification")
				}
				// A platform event can commit during the token exchange.
				// No cell may be locked until the identity has been verified.
				observed := make(chan bool, 1)
				oidc.Set(entradouble.Faults{Claims: func(map[string]any) {
					cell := live.splitCells[0]
					if !cell.stateChange.TryLock() {
						observed <- false
						return
					}
					cell.stateChange.Unlock()
					observed <- live.Platform.Audit.Append(ctx, audit.Event{Actor: "system", Action: "test.concurrent", ObjectType: "platform", ObjectID: "platform"}) == nil
				}})
				defer func() {
					oidc.Set(entradouble.Faults{})
					select {
					case ok := <-observed:
						if !ok {
							t.Error("provider exchange blocked platform activity")
						}
					default:
						t.Error("provider exchange not observed")
					}
				}()
			}
		}
		cb := respond(fed.StartConvertedSignIn(ctx))
		now := arrive(live.API.ConvertedSignIn(ctx, cb))
		if now == nil || now.User.ID != before.User.ID || !now.PlatformAdmin || now.ActiveTenantID == "" || now.User.Role != "admin" {
			t.Fatal("lost directory identity or admin access")
		}
		origin := strings.TrimSuffix(fed.RedirectURI, authn.SignInCallbackPath)
		request := guestRequest(t, ctx, live.API.Handler(), origin, now.Token)
		request("GET", "session", "", "", 200)
		request("GET", "tenants", now.ActiveTenantID, "", 200)
		request("GET", "certificates", now.ActiveTenantID, "", 200)
		if replay, _ := live.API.ConvertedSignIn(ctx, cb); replay.Session != nil {
			t.Fatal("accepted replay")
		}
		return now
	}, start
}
