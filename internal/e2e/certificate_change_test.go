package e2e_test

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

func init() {
	minimumRole["POST /api/v1/certificates/{id}/change/review"] = "admin"
	minimumRole["POST /api/v1/certificates/{id}/change/reauth"] = "admin"
	minimumRole["POST /api/v1/certificates/{id}/change"] = "admin"
}

func changeOf(w *world, names []string) map[string]any {
	return map[string]any{"caProfileId": w.caID, "dnsProfileIds": []string{w.dnsID}, "names": names, "keyPolicy": "ecdsa-p256"}
}

// change reviews and confirms new names the way the page does.
func (w *world) change(c *client, status int, names []string) map[string]any {
	w.t.Helper()
	path, draft := "/api/v1/certificates/"+w.certID+"/change", changeOf(w, names)
	plan := c.must(200, "POST", path+"/review", draft)
	return c.must(status, "POST", path, map[string]any{"change": draft, "review": plan["review"], "ownPassword": adminPassword})
}

func (w *world) latestNames() []string {
	w.t.Helper()
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(w.t, err)
	leaf, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
	backupOK(w.t, err)
	names := slices.Clone(leaf[0].DNSNames)
	slices.Sort(names)
	return names
}

// One confirmation is all a person gives: the same certificate is issued with
// the new names, serves the same places and renews by itself with them.
func TestChangedNamesServeTheSamePlacesAndRenew(t *testing.T) {
	w := productionWorld(t, options{})
	c := w.admin()
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	before := w.standing(c, 0, "renew", "deliver")
	w.issue()
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	path := "/api/v1/certificates/" + w.certID
	old := w.get(path)

	next := []string{"fw.lab.example.test", "portal.lab.example.test", "vpn.lab.example.test"}
	draft := changeOf(w, next)
	plan := c.must(200, "POST", path+"/change/review", draft)
	w.expect(plan, "production", true)
	w.expect(plan, "renews", true)
	places := objects(plan["places"])
	if len(places) != 1 || places[0]["uncovered"] != nil || places[0]["problem"] != nil {
		t.Fatalf("places: %v", places)
	}
	body := map[string]any{"change": draft, "review": plan["review"]}
	w.askAgain("always")
	c.must(400, "POST", path+"/change", body)
	c.must(403, "POST", path+"/change", with(body, "ownPassword", "wrong"))
	c.must(202, "POST", path+"/change", with(body, "ownPassword", adminPassword))
	c.must(409, "POST", path+"/change", with(body, "ownPassword", adminPassword))
	during := w.get(path)
	if !reflect.DeepEqual(during["names"], old["names"]) || !reflect.DeepEqual(during["pendingChange"].(map[string]any)["names"], []any{next[0], next[1], next[2]}) {
		t.Fatalf("while it is ordered: %v, %v", during["names"], during["pendingChange"])
	}

	w.drive()
	after := w.get(path)
	if after["pendingChange"] != nil || !reflect.DeepEqual(after["names"], []any{next[0], next[1], next[2]}) || !slices.Equal(w.latestNames(), next) {
		t.Fatalf("after: %v %v\n%s", after["names"], w.latestNames(), w.jobs())
	}
	w.expect(w.deployment(), "stage", "verified")
	w.expect(w.deployment(), "versionNumber", 2.0)
	w.expect(after, "verifiedBindings", old["totalBindings"])
	if all := objects(w.get("/api/v1/certificates")["certificates"]); len(all) != 1 {
		t.Fatalf("%d certificates, want the one that was changed", len(all))
	}
	if kept := w.approvals(c)[id(w, before)]; kept["status"] == "active" {
		t.Fatalf("the approval for the old names is still in force: %v", kept)
	}

	w.clk.Advance(70 * 24 * time.Hour)
	w.drive()
	w.expect(w.get(path), "currentVersion", 3.0)
	w.expect(w.deployment(), "stage", "verified")
	w.expect(w.deployment(), "versionNumber", 3.0)
	if !slices.Equal(w.latestNames(), next) {
		t.Fatalf("the renewal went back to %v", w.latestNames())
	}
}

// Without a new certificate nothing has changed, and the renewal goes on.
func TestRefusedChangeLeavesTheCertificateAsItWas(t *testing.T) {
	w := productionWorld(t, options{})
	c := w.admin()
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	w.standing(c, 0, "renew", "deliver")
	w.issue()
	w.drive()
	path := "/api/v1/certificates/" + w.certID
	old, served := w.get(path), w.latestNames()

	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.RespondRejected})
	started := w.change(c, 202, []string{"portal.lab.example.test"})
	w.drive()
	stopped := w.get(path)
	for _, field := range []string{"names", "versions", "currentVersion", "verifiedBindings", "standing"} {
		if !reflect.DeepEqual(old[field], stopped[field]) {
			t.Errorf("%s changed: %v", field, stopped[field])
		}
	}
	pending, _ := stopped["pendingChange"].(map[string]any)
	if pending == nil || pending["jobId"] != started["jobId"] {
		t.Fatalf("the page does not show the change that stopped: %v\n%s", pending, w.jobs())
	}

	w.expect(stopped["trouble"].(map[string]any), "kind", "change")
	w.expect(stopped["next"].(map[string]any), "kind", "renew")

	w.clk.Advance(70 * 24 * time.Hour)
	w.drive()
	w.expect(w.get(path), "currentVersion", 2.0)
	if left := w.get(path)["pendingChange"]; left != nil {
		t.Errorf("the page still shows the change: %v", left)
	}
	if !slices.Equal(w.latestNames(), served) {
		t.Fatalf("renewed as %v", w.latestNames())
	}
}

// Closing the order that stopped is all it takes to give the change up.
func TestClosedChangeLeavesNothingBehind(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	c := w.issue()
	w.drive()
	path := "/api/v1/certificates/" + w.certID
	old := w.get(path)
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.RespondUnavailable, Times: 500})
	job := w.change(c, 202, []string{"portal.lab.example.test"})["jobId"].(string)
	w.drive()
	w.expect(w.get(path)["pendingChange"].(map[string]any), "state", "needs_attention")
	c = w.admin()
	c.must(200, "POST", "/api/v1/jobs/"+job+"/close", map[string]any{"outcome": "none"})
	after := w.get(path)
	if after["pendingChange"] != nil || !reflect.DeepEqual(old["names"], after["names"]) || !slices.Equal(w.openAlerts(), []string{"backup_stale"}) {
		t.Fatalf("left behind: %v %v %v", after["pendingChange"], after["names"], w.openAlerts())
	}
	w.requireSound()
}

// An order from before a change would bring the old names back.
func TestOrderFromBeforeAChangeIsNotRetried(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	c := w.issue()
	w.drive()
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.RespondRejected})
	first := w.change(c, 202, []string{"portal.lab.example.test"})["jobId"].(string)
	w.drive()
	w.change(w.admin(), 202, []string{"vpn.lab.example.test"})
	w.drive()
	w.admin().must(409, "POST", "/api/v1/jobs/"+first+"/retry", nil)
	w.drive()
	if !slices.Equal(w.latestNames(), []string{"vpn.lab.example.test"}) {
		t.Fatalf("issued as %v", w.latestNames())
	}
}

// The names that a CA refused for the first order are corrected the same way.
func TestNamesOfACertificateNeverIssuedCanBeChanged(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.RespondRejected})
	c := w.issue()
	w.drive()
	w.expect(w.get("/api/v1/certificates/"+w.certID), "currentVersion", 0.0)
	w.change(c, 202, []string{"portal.lab.example.test"})
	w.drive()
	if !slices.Equal(w.latestNames(), []string{"portal.lab.example.test"}) {
		t.Fatalf("issued as %v\n%s", w.latestNames(), w.jobs())
	}
}

// Who changes a certificate decides again about a place that still waits for
// its first delivery: the one confirmation covers that place as well.
func TestChangeDeliversToAPlaceThatWaitsForItsFirstDelivery(t *testing.T) {
	w := productionWorld(t, options{})
	c := w.admin()
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	w.standing(c, 0, "renew", "deliver")
	w.issue()
	w.drive()
	waiting := w.pairAndDeliver(c, map[string]any{"kind": fortios.KindAuthCert,
		"endpoints": []map[string]any{{"host": w.dev.Host, "port": w.dev.AuthPort, "sni": "auth.lab.example.test"}}})
	var given string
	backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT id FROM approvals WHERE action=? AND state='active'`, approval.ActionFirstDelivery).Scan(&given))
	c.must(200, "POST", approvals+"/"+given+"/revoke", w.approvalRevokeBody(given))
	w.drive()
	if w.dev.Calls(fortiosdouble.CallAnyBind) != 1 {
		t.Fatal("the place got its first delivery without an approval")
	}
	w.change(w.admin(), 202, []string{"fw.lab.example.test", "auth.lab.example.test"})
	w.drive()
	if now := w.fingerprint(); w.probe(w.dev.AuthPort).ServedLeafFingerprint != now || w.probe(w.dev.Port).ServedLeafFingerprint != now {
		t.Fatalf("not at both places\n%s", w.jobs())
	}
	b, err := store.GetBinding(w.ctx, w.app.DB.SQL(), waiting)
	backupOK(t, err)
	if b.FirstDelivery != "" || w.firstDeliveryApprovals("active") != 0 {
		t.Fatalf("the place still waits: %q", b.FirstDelivery)
	}
}

// One system that refuses the certificate keeps nobody else from getting it.
func TestChangedNamesReachTheOtherSystemsWhenOneFails(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	first := w.bindKind(fortios.KindAdminServerCert, nil, []endpoint{{w.dev.Port, "fw.lab.example.test"}})
	other := fortiosdouble.Start(t)
	c := w.admin()
	conn := id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{"name": "second fw", "adapter": fortios.Type,
		"host": other.Host, "port": other.Port, "environment": "lab", "pins": []string{other.FactoryPin()}, "token": other.Token, "allowLoopback": true}))
	consumer := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "second fw", "adapter": fortios.Type, "connectionProfileId": conn, "environment": "lab"}))
	w.approvePair(c, w.certID, consumer, fortios.KindAdminServerCert, nil)
	second := id(w, c.must(201, "POST", "/api/v1/consumers/"+consumer+"/bindings", map[string]any{"certificateId": w.certID, "kind": fortios.KindAdminServerCert,
		"endpoints": []map[string]any{{"host": other.Host, "port": other.Port, "sni": "fw.lab.example.test"}}}))
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	w.standingFor(c, 0, []string{first, second}, "renew", "deliver")
	w.issue()
	w.drive()
	before := w.fingerprint()

	w.dev.SetFaults(fortiosdouble.Faults{BindFails: true})
	w.change(w.admin(), 202, []string{"fw.lab.example.test"})
	w.drive()
	if now := w.fingerprint(); now == before || other.ServedFingerprint() != now || w.probe(w.dev.Port).ServedLeafFingerprint != before {
		t.Fatalf("the healthy system serves %s, the failing one %s\n%s", other.ServedFingerprint(), w.probe(w.dev.Port).ServedLeafFingerprint, w.jobs())
	}
	if !slices.Contains(w.openAlerts(), "deploy_failed") {
		t.Fatal("the system that failed asks for nobody", w.openAlerts())
	}
	w.dev.SetFaults(fortiosdouble.Faults{})
	c = w.admin()
	c.must(202, "POST", "/api/v1/deployments/"+id(w, deliveryOf(w, w.consumerID))+"/retry", nil)
	w.drive()
	if w.probe(w.dev.Port).ServedLeafFingerprint != w.fingerprint() {
		t.Fatalf("not delivered after the retry\n%s", w.jobs())
	}
}

// Typed names keep their subject, and the CA and key type change with them.
func TestChangeKeepsTheSubjectAndMovesCAAndKey(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	ca := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "First issuer", "environment": "lab"}))
	next := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Second issuer", "environment": "lab"}))
	policy := map[string]any{"name": "TLS subject", "extendedKeyUsages": []string{"server_auth"}, "keyUsages": []string{"digital_signature"},
		"keyPolicies": []string{"ecdsa-p256", "rsa-3072"}, "sanTypes": []string{"dns", "ip"}, "validityDays": 30, "subjectFields": map[string]string{"O": "required"}}
	tpl := id(w, c.must(201, "POST", "/api/v1/ca-profiles/"+ca+"/templates", policy))
	nextTpl := id(w, c.must(201, "POST", "/api/v1/ca-profiles/"+next+"/templates", policy))
	path := "/api/v1/certificates"
	cert := id(w, c.must(201, "POST", path, map[string]any{"name": "Typed", "caProfileId": ca, "templateId": tpl, "keyPolicy": "ecdsa-p256", "commonName": "old.example.test",
		"subject": map[string]string{"organization": "Example"},
		"sans":    []map[string]string{{"type": "dns", "value": "old.example.test"}, {"type": "ip", "value": "192.0.2.3"}}}))
	path += "/" + cert
	c.must(202, "POST", path+"/issue", nil)
	w.drive()
	old := w.get(path)
	change := map[string]any{"caProfileId": next, "templateId": nextTpl, "keyPolicy": "rsa-3072", "commonName": "old.example.test",
		"sans": []map[string]string{{"type": "dns", "value": "new.example.test"}, {"type": "ip", "value": "192.0.2.4"}}}
	c.must(400, "POST", path+"/change/review", change)
	change["commonName"] = "new.example.test"
	plan := c.must(200, "POST", path+"/change/review", change)
	w.expect(plan, "production", false)
	w.expect(plan, "issuer", "Second issuer")
	c.must(202, "POST", path+"/change", map[string]any{"change": change, "review": plan["review"]})
	w.drive()
	after := w.get(path)
	if !reflect.DeepEqual(after["names"], []any{"new.example.test", "192.0.2.4"}) || !reflect.DeepEqual(after["subject"], old["subject"]) {
		t.Fatalf("identity: %v %v\n%s", after["names"], after["subject"], w.jobs())
	}
	for field, want := range map[string]any{"commonName": "new.example.test", "caProfileId": next, "keyPolicy": "rsa-3072", "currentVersion": 2.0} {
		w.expect(after, field, want)
	}
	versions := objects(after["versions"])
	w.expect(versions[1], "caProfileId", ca)
	w.expect(versions[0], "caProfileId", nil)
	// An order from before the change would bring back what it changed.
	var first string
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT id FROM jobs WHERE kind='issue' AND subject_id=? ORDER BY rowid LIMIT 1`, cert).Scan(&first))
	w.exec(`UPDATE jobs SET state='needs_attention' WHERE id=?`, first)
	if err := c.must(409, "POST", "/api/v1/jobs/"+first+"/retry", nil)["error"].(string); !strings.Contains(err, "Renew it instead") {
		t.Fatal(err)
	}
}

// The approval for renewal goes on only in the name of somebody who may still
// give it.
func TestStandingApprovalEndsWithItsAdministrator(t *testing.T) {
	w := productionWorld(t, options{})
	c := w.admin()
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	before := id(w, w.standing(c, 0, "renew", "deliver"))
	w.issue()
	w.drive()
	w.change(w.admin(), 202, []string{"fw.lab.example.test", "vpn.lab.example.test"})
	if err := w.driveUntil(func() bool { return w.versionCount() == 2 }); err != nil {
		t.Fatal(err)
	}
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(t, err)
	w.exec(`UPDATE users SET role='viewer'`)
	backupOK(t, w.app.Service.Approvals.KeepStanding(w.ctx, v))
	if n := w.count(`SELECT count(*) FROM approvals WHERE kind='standing'`); n != 1 {
		t.Fatalf("%d standing approvals, want the ended one", n)
	}
	w.exec(`UPDATE users SET role='admin'`)
	backupOK(t, w.app.Service.Approvals.KeepStanding(w.ctx, v))
	backupOK(t, w.app.Service.Approvals.KeepStanding(w.ctx, v))
	if n := w.count(`SELECT count(*) FROM approvals WHERE kind='standing' AND superseded_by='' AND id<>?`, before); n != 1 {
		t.Fatalf("%d standing approvals for the new names, want one", n)
	}
}

func TestDirectoryAdministratorConfirmsAChange(t *testing.T) { exerciseCertificateChange(t) }

func exerciseCertificateChange(t *testing.T) *world {
	t.Helper()
	w := productionWorld(t, options{noBinding: true})
	w.singleUse(w.admin(), "issue", [2]string{"certificate", w.certID})
	w.issue()
	w.drive()
	d := activateDirectory(w)
	c, _ := w.directorySignIn(d, entradouble.Admin)
	path := "/api/v1/certificates/" + w.certID + "/change"
	draft := changeOf(w, []string{"fw.lab.example.test"})
	body := map[string]any{"change": draft, "review": c.must(200, "POST", path+"/review", draft)["review"]}
	other := changeOf(w, []string{"vpn.lab.example.test"})
	proof, _ := confirm(w, d, c, path+"/reauth", body, entradouble.Admin)
	c.must(403, "POST", path, map[string]any{"change": other, "review": c.must(200, "POST", path+"/review", other)["review"], "reauthId": proof})
	proof, _ = confirm(w, d, c, path+"/reauth", body, entradouble.Admin)
	c.must(202, "POST", path, with(body, "reauthId", proof))
	w.drive()
	if !slices.Equal(w.latestNames(), []string{"fw.lab.example.test"}) {
		t.Fatalf("issued as %v\n%s", w.latestNames(), w.jobs())
	}
	return w
}

func TestCertificateChangeStaysInItsTenant(t *testing.T) {
	s := newTenantSite(t)
	alpha := cellLogin(t, s.a.API.Handler())
	configureAlpha(t, s.world, s.a, alpha)
	beta := s.person("beta-admin", map[string]authz.Role{"beta": authz.Admin}, "beta")
	path := "/api/v1/certificates/" + s.certID + "/change"
	draft := map[string]any{"caProfileId": s.caID, "dnsProfileIds": []string{s.dnsID}, "names": []string{"fw.lab.example.test"}, "keyPolicy": "ecdsa-p256"}
	s.want(beta, 404, "POST", path+"/review", draft)
	plan := alpha.must(t, 200, "POST", path+"/review", draft)
	body := map[string]any{"change": draft, "review": plan["review"], "ownPassword": adminPassword}
	s.want(beta, 404, "POST", path, body)
	alpha.must(t, 202, "POST", path, body)
	const ordered = `SELECT count(*) FROM audit_log WHERE action='certificate.change_ordered'`
	if s.count(s.cell("alpha"), ordered) != 1 || s.count(s.cell("beta"), ordered) != 0 || s.count(s.a.DB.SQL(), ordered) != 0 {
		t.Fatal("the change is not in the tenant's journal alone")
	}
}
