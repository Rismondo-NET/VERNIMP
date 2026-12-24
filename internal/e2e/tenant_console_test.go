package e2e_test

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/vernimpconsole"
	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// sharedConsoleSite is an installation with tenants whose console listens, so
// that a delivery to it is verified as in a running installation. The test
// drives the work of the tenants itself.
type sharedConsoleSite struct {
	*tenantSite
	opt    app.Options
	listen net.Listener
	stop   func()

	ca, cert, connection, consumer, binding string
}

func newSharedConsoleSite(t *testing.T) *sharedConsoleSite {
	t.Helper()
	w, opt := cellWorld(t)
	w.cfg.AllowedHosts = append(w.cfg.AllowedHosts, consoleName)
	w.cfg.LabNetworks, w.cfg.DeviceAllowCIDRs = []string{"127.0.0.1/32"}, []string{"127.0.0.2/32"}
	opt.Adapters, opt.LoopbackForTests = adapters.NewRegistry(fortios.New(), vernimpconsole.New()), true
	s := &sharedConsoleSite{tenantSite: &tenantSite{w, t, nil}, opt: opt}
	s.start()
	return s
}

func (s *sharedConsoleSite) start() {
	s.t.Helper()
	var err error
	if s.listen == nil {
		s.listen = listenConsole(s.t)
	} else {
		s.listen, err = net.Listen("tcp", s.world.cfg.Listen)
		cellOK(s.t, err)
	}
	s.world.cfg.Listen = s.listen.Addr().String()
	a, err := app.New(s.ctx, s.world.cfg, s.opt)
	cellOK(s.t, err)
	s.a, s.world.app = a, a
	for _, id := range []string{"alpha", "beta"} {
		a.API.SessionCell(s.ctx, id).Service.UpdateWork = func() (func(), bool) { return nil, false }
	}
	s.stop = s.runConsoleOn(s.listen).stop
}

// work runs what the first tenant has to do until ok.
func (s *sharedConsoleSite) work(what string, ok func() bool) {
	s.t.Helper()
	svc := s.a.API.SessionCell(s.ctx, "alpha").Service
	for range 120 {
		if ok() {
			return
		}
		if err := svc.Schedule(s.ctx); err != nil {
			s.t.Fatal("schedule:", err)
		}
		if _, err := svc.Engine.Tick(s.ctx); err != nil {
			s.t.Fatal("tick:", err)
		}
		svc.Engine.Wait()
		s.clk.Advance(20 * time.Second)
	}
	jobs, err := svc.Engine.Jobs(s.ctx)
	cellOK(s.t, err)
	for _, j := range jobs {
		s.t.Logf("job %s of %s: %s %s", j.Kind, j.SubjectID, j.State, j.LastError)
	}
	s.t.Fatal("did not happen: " + what)
}

func (s *sharedConsoleSite) shown() string {
	for _, n := range s.a.ConsoleNames(s.ctx) {
		if n.Name == consoleName && n.Certificate == "managed" {
			return n.Fingerprint
		}
	}
	return ""
}

func (s *sharedConsoleSite) versions() int {
	return s.count(s.cell("alpha"), `SELECT count(*) FROM versions WHERE certificate_id=?`, s.cert)
}

func (s *sharedConsoleSite) latest() (version, fingerprint string) {
	cellOK(s.t, s.cell("alpha").QueryRowContext(s.ctx, `SELECT id,fingerprint FROM versions WHERE certificate_id=? ORDER BY created_ms DESC,rowid DESC LIMIT 1`, s.cert).Scan(&version, &fingerprint))
	return version, fingerprint
}

func (s *sharedConsoleSite) platformCount(query string, args ...any) int {
	return s.count(s.a.Platform.DB.SQL(), query, args...)
}

// refused checks that only the missing platform role is in the way.
func (s *sharedConsoleSite) refused(c cellClient, method, path string, body any) {
	s.t.Helper()
	code, out := c.status(s.t, method, path, body)
	var answer struct{ Cause struct{ Code string } }
	_ = json.Unmarshal([]byte(out), &answer)
	if code != http.StatusForbidden || answer.Cause.Code != "platform_admin_needed" {
		s.t.Errorf("%s %s: got %d %.200s, want a refusal that names the platform administrator", method, path, code, out)
	}
}

func (s *sharedConsoleSite) endpoint() map[string]any {
	return map[string]any{"host": "127.0.0.1", "port": s.listen.Addr().(*net.TCPAddr).Port, "sni": consoleName}
}

func (s *sharedConsoleSite) pairing() map[string]any {
	return map[string]any{"certificateId": s.cert, "kind": vernimpconsole.KindName, "params": map[string]string{vernimpconsole.ParamName: consoleName}, "endpoints": []any{s.endpoint()}}
}

// firewall pairs a device of the first tenant with the same certificate.
func (s *sharedConsoleSite) firewall(c cellClient) (binding string) {
	s.t.Helper()
	d := s.world.ensureDev()
	conn := id(s.world, c.must(s.t, 201, "POST", "/api/v1/connection-profiles", map[string]any{"name": "firewall-1", "adapter": fortios.Type, "host": d.Host, "port": d.Port,
		"environment": "lab", "pins": []string{d.FactoryPin()}, "token": d.Token, "allowLoopback": true}))
	consumer := id(s.world, c.must(s.t, 201, "POST", "/api/v1/consumers", map[string]any{"name": "firewall-1", "adapter": fortios.Type, "connectionProfileId": conn, "environment": "lab"}))
	ref := approval.PairRef(fortios.KindAdminServerCert, nil)
	s.allow(c, approval.ActionPair, [2]string{"certificate", s.cert}, [2]string{"consumer", consumer}, [2]string{ref.Type, ref.ID})
	binding = id(s.world, c.must(s.t, 201, "POST", "/api/v1/consumers/"+consumer+"/bindings", map[string]any{"certificateId": s.cert, "kind": fortios.KindAdminServerCert,
		"endpoints": []any{map[string]any{"host": d.Host, "port": d.ServicePort, "sni": "vpn.example.test"}}}))
	c.must(s.t, 202, "POST", "/api/v1/consumers/"+consumer+"/deploy", map[string]any{"bindingId": binding})
	return binding
}

// places are the other places of the console certificate on the page.
func (s *sharedConsoleSite) places() string {
	s.t.Helper()
	certificates := objects(cellLogin(s.t, s.a.API.Handler()).must(s.t, 200, "GET", sharedNames, nil)["consoleCertificates"])
	if len(certificates) != 1 {
		s.t.Fatalf("%v", certificates)
	}
	out := []string{}
	for _, p := range objects(certificates[0]["places"]) {
		out = append(out, fmt.Sprint(p["bindingId"], " ", p["name"], " ", p["takenOver"]))
	}
	return strings.Join(out, ", ")
}

func (s *sharedConsoleSite) renew() {
	s.t.Helper()
	var end int64
	cellOK(s.t, s.cell("alpha").QueryRow(`SELECT max(not_after_ms) FROM versions WHERE certificate_id=?`, s.cert).Scan(&end))
	s.clk.Advance(store.T(end).Sub(s.clk.Now()) - 5*24*time.Hour)
	before := s.versions()
	s.work("the unattended renewal reaches the console", func() bool { _, f := s.latest(); return s.versions() == before+1 && s.shown() == f })
	s.settle()
}

func (s *sharedConsoleSite) allowPairing(c cellClient) {
	s.t.Helper()
	ref := approval.PairRef(vernimpconsole.KindName, map[string]string{vernimpconsole.ParamName: consoleName})
	s.allow(c, approval.ActionPair, [2]string{"certificate", s.cert}, [2]string{"consumer", s.consumer}, [2]string{ref.Type, ref.ID})
}

// issue has the tenant's administrator order a certificate for the console.
func (s *sharedConsoleSite) issue(c cellClient) {
	s.t.Helper()
	s.ca = id(s.world, c.must(s.t, 201, "POST", issuingCAsPath, map[string]any{"name": "Own issuer", "environment": "lab"}))
	s.cert = id(s.world, c.must(s.t, 201, "POST", "/api/v1/certificates", map[string]any{"name": "Portal", "names": []string{consoleName}, "caProfileId": s.ca, "environment": "lab", "keyPolicy": "ecdsa-p256"}))
	c.must(s.t, 202, "POST", "/api/v1/certificates/"+s.cert+"/issue", nil)
	s.work("the first version", func() bool { return s.versions() == 1 })
}

// pair has a platform administrator put the certificate on the console.
func (s *sharedConsoleSite) pair(c cellClient) {
	s.t.Helper()
	s.connect(c)
	s.binding = id(s.world, c.must(s.t, 201, "POST", "/api/v1/consumers/"+s.consumer+"/bindings", s.pairing()))
	s.present(c)
}

// connect prepares the console as a place.
func (s *sharedConsoleSite) connect(c cellClient) {
	s.t.Helper()
	s.connection = id(s.world, c.must(s.t, 201, "POST", "/api/v1/connection-profiles", map[string]any{"name": "this server", "adapter": vernimpconsole.Type, "environment": "lab", "allowLoopback": true}))
	s.consumer = id(s.world, c.must(s.t, 201, "POST", "/api/v1/consumers", map[string]any{"name": "console", "adapter": vernimpconsole.Type, "connectionProfileId": s.connection, "environment": "lab"}))
	s.allowPairing(c)
}

func (s *sharedConsoleSite) present(c cellClient) {
	s.t.Helper()
	c.must(s.t, 202, "POST", "/api/v1/consumers/"+s.consumer+"/deploy", map[string]any{"bindingId": s.binding})
	_, want := s.latest()
	s.work("the console serves the certificate", func() bool { return s.shown() == want })
}

func (s *sharedConsoleSite) settle() {
	s.t.Helper()
	s.work("the deliveries end", func() bool {
		return s.count(s.cell("alpha"), `SELECT count(*) FROM jobs WHERE state IN ('queued','running')`) == 0
	})
}

// The certificate that every tenant's console shows belongs to the first
// tenant. Its administrator alone changes nothing about it.
func TestTenantConsoleCertificateNeedsPlatformAdministrator(t *testing.T) {
	s := newSharedConsoleSite(t)
	tenant := s.person("tenant-only", map[string]authz.Role{"alpha": authz.Admin}, "alpha")
	platform := s.person("installer", map[string]authz.Role{"alpha": authz.Admin, store.PlatformTarget: authz.Admin}, "alpha")
	s.issue(tenant)

	s.refused(tenant, "POST", "/api/v1/connection-profiles", map[string]any{"name": "mine", "adapter": vernimpconsole.Type, "environment": "lab", "allowLoopback": true})
	s.pair(platform)
	s.settle()
	version, served := s.latest()
	if n := s.platformCount(`SELECT count(*) FROM audit_log WHERE action='console_certificate.selected' AND object_id=? AND actor=? AND json_extract(detail,'$.fingerprint')=? AND json_extract(detail,'$.tenant')='alpha'`,
		consoleName, s.userID("installer"), served); n != 1 {
		t.Errorf("the platform's history has %d entries of the selection, want 1 that names who asked for it", n)
	}
	if n := s.platformCount(`SELECT count(*) FROM audit_log WHERE action='console_certificate.permitted' AND object_id=? AND actor=?`, s.binding, s.userID("installer")); n != 1 {
		t.Errorf("the platform's history has %d entries of the permission", n)
	}

	var delivery, job string
	cellOK(t, s.cell("alpha").QueryRow(`SELECT id,job_id FROM deployments WHERE consumer_id=?`, s.consumer).Scan(&delivery, &job))
	certificate, consumer := "/api/v1/certificates/"+s.cert, "/api/v1/consumers/"+s.consumer
	for _, page := range []string{certificate, consumer} {
		if tenant.must(t, 200, "GET", page, nil)["platformAdminNeeded"] != true || platform.must(t, 200, "GET", page, nil)["platformAdminNeeded"] != nil {
			t.Errorf("%s does not say beforehand whose changes are refused", page)
		}
	}
	// What only reads stays with the tenant's administrator.
	if r := tenant.request(t, "POST", certificate+"/versions/"+version+"/bundle", map[string]any{"format": "certificate"}); r.Code != 200 || !strings.Contains(r.Body.String(), "BEGIN CERTIFICATE") || strings.Contains(r.Body.String(), "PRIVATE KEY") {
		t.Errorf("the public certificate: %d", r.Code)
	}
	for _, r := range []struct {
		method, path string
		body         any
	}{
		{"POST", certificate + "/force-renew", nil},
		{"POST", certificate + "/issue", nil},
		{"PUT", certificate + "/paused", map[string]any{"paused": true}},
		{"PUT", certificate + "/archived", map[string]any{"archived": true}},
		{"PUT", certificate + "/renewal-timing", map[string]any{"renewBeforeDays": 1}},
		{"POST", certificate + "/deletion", map[string]any{"password": adminPassword}},
		{"DELETE", consumer, nil},
		{"PUT", consumer + "/paused", map[string]any{"paused": true}},
		{"PUT", consumer + "/name", map[string]any{"name": "other"}},
		{"POST", consumer + "/deploy", map[string]any{"bindingId": s.binding}},
		{"POST", consumer + "/rollback", map[string]any{}},
		{"DELETE", consumer + "/bindings/" + s.binding, nil},
		{"PUT", consumer + "/bindings/" + s.binding + "/endpoints", map[string]any{"endpoints": []any{s.endpoint()}}},
		{"POST", consumer + "/bindings", s.pairing()},
		{"DELETE", "/api/v1/connection-profiles/" + s.connection, nil},
		{"POST", "/api/v1/deployments/" + delivery + "/rollback", map[string]any{}},
		{"POST", "/api/v1/deployments/" + delivery + "/retry", map[string]any{}},
		{"POST", "/api/v1/jobs/" + job + "/retry", map[string]any{}},
		{"POST", "/api/v1/approvals", map[string]any{"kind": "single_use", "action": "export-key", "reason": "mine", "objects": []any{map[string]string{"type": "certificate", "id": s.cert}}}},
		{"DELETE", "/api/v1/ca-profiles/" + s.ca, nil},
		{"POST", certificate + "/versions/" + version + "/bundle", map[string]any{"format": "pfx", "typedName": "Portal", "password": adminPassword}},
		{"POST", certificate + "/versions/" + version + "/bundle", map[string]any{"format": "key", "typedName": "Portal", "password": adminPassword}},
		// An identifier hidden behind an escape is still the same text.
		{"POST", "/api/v1/approvals", json.RawMessage(`{"kind":"single_use","action":"deploy","reason":"mine","objects":[{"type":"certificate","id":"\u0063` + s.cert[1:] + `"}]}`)},
	} {
		s.refused(tenant, r.method, r.path, r.body)
	}
	// Everything else of the same tenant stays with its administrator, also
	// with the same CA.
	other := id(s.world, tenant.must(t, 201, "POST", "/api/v1/certificates", map[string]any{"name": "Shop", "names": []string{"shop.example.test"}, "caProfileId": s.ca, "environment": "lab", "keyPolicy": "ecdsa-p256"}))
	tenant.must(t, 202, "POST", "/api/v1/certificates/"+other+"/issue", nil)
	s.settle()
	if s.shown() != served {
		t.Error("the console serves another certificate after requests that were refused")
	}

	// A platform administrator takes out the key as before.
	s.allow(platform, approval.ActionExportKey, [2]string{"certificate", s.cert}, [2]string{"version", version})
	if r := platform.request(t, "POST", certificate+"/versions/"+version+"/bundle", map[string]any{"format": "pfx", "typedName": "Portal", "password": adminPassword}); r.Code != 200 || r.Body.Len() == 0 {
		t.Errorf("a platform administrator cannot take out the key: %d %.200s", r.Code, r.Body.String())
	}

	// Without the pairing the certificate stays the platform's while the console
	// presents it. After that it is the tenant's again. Its key was the
	// console's and stays closed until the certificate ends.
	s.want(platform, 204, "DELETE", consumer+"/bindings/"+s.binding, nil)
	s.refused(tenant, "PUT", certificate+"/paused", map[string]any{"paused": true})
	cellOK(t, store.DeleteConsoleSelection(s.ctx, s.cell("alpha"), consoleName))
	s.want(tenant, 204, "PUT", certificate+"/paused", map[string]any{"paused": true})
	s.allow(tenant, approval.ActionExportKey, [2]string{"certificate", s.cert}, [2]string{"version", version})
	s.refused(tenant, "POST", certificate+"/versions/"+version+"/bundle", map[string]any{"format": "key", "typedName": "Portal", "password": adminPassword})
}

// A job runs with the authority of whoever asked for it at the time it runs.
// The renewal that nobody asks for has the authority of the pairing.
func TestTenantConsoleCertificateJobs(t *testing.T) {
	s := newSharedConsoleSite(t)
	installer := map[string]authz.Role{"alpha": authz.Admin, store.PlatformTarget: authz.Admin}
	first := s.person("installer", installer, "alpha")
	s.issue(first)
	s.pair(first)
	s.settle()
	_, served := s.latest()

	// The role ends between the request and the job.
	second := s.person("second", installer, "alpha")
	second.must(t, 202, "POST", "/api/v1/certificates/"+s.cert+"/force-renew", nil)
	_, err := s.a.Platform.DB.SQL().Exec(`DELETE FROM tenant_members WHERE target='platform' AND user_id=?`, s.userID("second"))
	cellOK(t, err)
	waits := func() bool {
		return s.count(s.cell("alpha"), `SELECT count(*) FROM jobs WHERE state='needs_attention' AND cause_code='platform_admin_needed'`) == 1
	}
	s.work("the job waits", waits)
	if s.versions() != 1 || s.shown() != served {
		t.Error("a job of somebody without the role changed the certificate of the console")
	}
	var waiting string
	cellOK(t, s.cell("alpha").QueryRow(`SELECT id FROM jobs WHERE cause_code='platform_admin_needed'`).Scan(&waiting))
	s.refused(second, "POST", "/api/v1/jobs/"+waiting+"/retry", map[string]any{})
	if code, out := first.status(t, "POST", "/api/v1/jobs/"+waiting+"/retry", map[string]any{}); code/100 != 2 {
		t.Fatalf("a platform administrator cannot start it again: %d %s", code, out)
	}
	s.work("the console serves the new version", func() bool { _, f := s.latest(); return s.versions() == 2 && s.shown() == f })
	s.settle()

	// The account that paired it is gone. The renewal goes on.
	owner := cellLogin(t, s.a.API.Handler())
	s.want(owner, 200, "POST", tenantUsers+"/"+s.userID("installer")+"/disable", map[string]any{"ownPassword": adminPassword})
	s.renew()
	if n := s.platformCount(`SELECT count(*) FROM audit_log WHERE action='console_certificate.selected' AND actor NOT LIKE 'usr_%' AND json_extract(detail,'$.permittedBy')=?`, s.userID("installer")); n != 2 {
		// The delivery after the retried renewal, and the whole renewal later.
		t.Errorf("%d unattended selections name who had permitted them", n)
	}
}

// The platform's history shows what the console was given: nothing that did not
// happen, and later what could not be written at once.
func TestTenantConsoleCertificateHistory(t *testing.T) {
	s := newSharedConsoleSite(t)
	installer := s.person("installer", map[string]authz.Role{"alpha": authz.Admin, store.PlatformTarget: authz.Admin}, "alpha")
	s.issue(installer)
	history := func() int {
		return s.platformCount(`SELECT count(*) FROM audit_log WHERE action='console_certificate.selected'`)
	}
	run := func(db *sql.DB, statement string) {
		t.Helper()
		_, err := db.Exec(statement)
		cellOK(t, err)
	}
	run(s.a.Platform.DB.SQL(), `CREATE TRIGGER stop_history BEFORE INSERT ON audit_log WHEN NEW.action='console_certificate.selected' BEGIN SELECT RAISE(ABORT,'no space'); END`)
	s.pair(installer)
	s.settle()
	if history() != 0 {
		t.Fatal("the trigger did not stop the entry")
	}
	run(s.a.Platform.DB.SQL(), `DROP TRIGGER stop_history`)
	s.renew()
	if n := history(); n != 2 {
		t.Errorf("%d entries, want the late one and the new one", n)
	}
	_, served := s.latest()
	run(s.cell("alpha"), `CREATE TRIGGER stop_selection BEFORE UPDATE ON console_selections BEGIN SELECT RAISE(ABORT,'no space'); END`)
	installer = installer.enter(t, "/api/v1/session", map[string]string{"username": "installer", "password": adminPassword})
	installer.must(t, 202, "POST", "/api/v1/certificates/"+s.cert+"/force-renew", nil)
	s.work("the selection fails", func() bool {
		return s.count(s.cell("alpha"), `SELECT count(*) FROM jobs WHERE kind='deploy' AND state='needs_attention'`) > 0
	})
	if n := history(); n != 2 || s.shown() != served {
		t.Errorf("%d entries after a selection that did not happen", n)
	}
}

// The keys of the console go to no place that a platform administrator has not
// seen, and to none whose permit they removed.
func TestTenantConsoleCertificatePlaces(t *testing.T) {
	s := newSharedConsoleSite(t)
	tenant := s.person("tenant-only", map[string]authz.Role{"alpha": authz.Admin}, "alpha")
	installer := s.person("installer", map[string]authz.Role{"alpha": authz.Admin, store.PlatformTarget: authz.Admin}, "alpha")
	s.issue(tenant)
	firewall := s.firewall(tenant)
	s.settle()
	delivered := func() bool { _, f := s.latest(); return s.dev.ServedFingerprint() == f }
	if !delivered() {
		t.Fatal("the certificate of the tenant did not reach the tenant's firewall")
	}

	s.connect(installer)
	bindings, pairing := "/api/v1/consumers/"+s.consumer+"/bindings", s.pairing()
	if code, out := installer.status(t, "POST", bindings, pairing); code != 409 || !strings.Contains(out, "also delivered to firewall-1") {
		t.Fatalf("a place that nobody confirmed: %d %s", code, out)
	}
	if n := s.platformCount(`SELECT count(*) FROM console_permits`); n != 0 {
		t.Errorf("%d permits after a refused pairing", n)
	}
	pairing["otherPlaces"] = []string{firewall}
	s.binding = id(s.world, installer.must(t, 201, "POST", bindings, pairing))
	s.present(installer)
	if got := s.places(); got != firewall+" firewall-1 false" {
		t.Errorf("the page shows %q", got)
	}
	s.renew()
	if !delivered() {
		t.Error("the renewal did not reach the confirmed place")
	}

	// Without the permit nothing new arrives there; the console goes on.
	owner := cellLogin(t, s.a.API.Handler())
	s.want(owner, 404, "PUT", consolePlaces+"bnd_unknown", map[string]any{"keep": true})
	s.want(owner, 404, "PUT", consolePlaces+s.binding, map[string]any{"keep": false})
	s.want(owner, 200, "PUT", consolePlaces+firewall, map[string]any{"keep": false})
	if n := s.platformCount(`SELECT count(*) FROM audit_log WHERE action='console_certificate.permit_ended' AND object_id=? AND actor=?`, firewall, s.userID("admin")); n != 1 || s.places() != "" {
		t.Errorf("%d entries, places %q", n, s.places())
	}
	had := s.dev.ServedFingerprint()
	s.renew()
	if s.dev.ServedFingerprint() != had {
		t.Error("a new key of the console reached a place without a permit")
	}
}

// forgetPermits restarts as the first start after the update.
func (s *sharedConsoleSite) forgetPermits() {
	s.t.Helper()
	for _, table := range []string{"console_permits", "console_keys", "listener_names", "shared_console_adoption"} {
		_, err := s.a.Platform.DB.SQL().Exec(`DELETE FROM ` + table)
		cellOK(s.t, err)
	}
	s.stop()
	cellOK(s.t, s.a.Close())
	s.start()
}

// An installation that already used such a certificate before this version.
func TestTenantConsoleCertificateAfterUpdate(t *testing.T) {
	s := newSharedConsoleSite(t)
	installer := s.person("installer", map[string]authz.Role{"alpha": authz.Admin, store.PlatformTarget: authz.Admin}, "alpha")
	s.issue(installer)
	s.pair(installer)
	firewall := s.firewall(installer)
	s.settle()
	version, served := s.latest()
	s.forgetPermits()
	if s.shown() != served {
		t.Fatal("the console lost its certificate with the update")
	}
	tenant := s.person("tenant-only", map[string]authz.Role{"alpha": authz.Admin}, "alpha")
	s.refused(tenant, "PUT", "/api/v1/certificates/"+s.cert+"/paused", map[string]any{"paused": true})
	s.refused(tenant, "POST", "/api/v1/certificates/"+s.cert+"/versions/"+version+"/bundle", map[string]any{"format": "key", "typedName": "Portal", "password": adminPassword})
	// The renewal still reaches both places. The other one is named until a
	// platform administrator has decided about it.
	s.renew()
	if _, f := s.latest(); s.dev.ServedFingerprint() != f {
		t.Error("the renewal stopped at a place that had the certificate before the update")
	}
	if n := s.platformCount(`SELECT count(*) FROM audit_log WHERE action='console_certificate.permitted' AND actor='system:upgrade'`); n != 2 {
		t.Errorf("%d permissions were taken over, want 2", n)
	}
	open := func() int {
		return s.platformCount(`SELECT count(*) FROM alerts WHERE state='open' AND condition='console_certificate_places' AND message LIKE '%firewall-1%'`)
	}
	if got := s.places(); got != firewall+" firewall-1 true" || open() != 1 {
		t.Errorf("places %q, %d notices", got, open())
	}
	s.want(cellLogin(t, s.a.API.Handler()), 200, "PUT", consolePlaces+firewall, map[string]any{"keep": true})
	if got := s.places(); got != firewall+" firewall-1 false" || open() != 0 {
		t.Errorf("after the decision: places %q, %d notices", got, open())
	}
	if strings.Contains(s.world.logs.String(), "cannot be opened") {
		t.Error("a certificate of the console was not opened")
	}
}

// A certificate that the console still presents after its pairing is gone, on
// the day of the update: it stays protected, and nobody is asked about places
// that the page does not show.
func TestTenantConsoleCertificateServedWithoutPairing(t *testing.T) {
	s := newSharedConsoleSite(t)
	installer := s.person("installer", map[string]authz.Role{"alpha": authz.Admin, store.PlatformTarget: authz.Admin}, "alpha")
	s.issue(installer)
	s.pair(installer)
	firewall := s.firewall(installer)
	s.settle()
	s.want(installer, 204, "DELETE", "/api/v1/consumers/"+s.consumer+"/bindings/"+s.binding, nil)
	_, served := s.latest()
	s.forgetPermits()
	if s.shown() != served {
		t.Fatal("the console lost its certificate with the update")
	}
	tenant := s.person("tenant-only", map[string]authz.Role{"alpha": authz.Admin}, "alpha")
	s.refused(tenant, "PUT", "/api/v1/certificates/"+s.cert+"/paused", map[string]any{"paused": true})
	if n := s.platformCount(`SELECT count(*) FROM console_permits WHERE binding_id=?`, firewall); n != 1 {
		t.Errorf("%d permits for the other place, whose deliveries must go on", n)
	}
	if n := s.platformCount(`SELECT count(*) FROM alerts WHERE state='open' AND condition='console_certificate_places'`); n != 0 {
		t.Error("a notice asks about places that no page shows")
	}
}
