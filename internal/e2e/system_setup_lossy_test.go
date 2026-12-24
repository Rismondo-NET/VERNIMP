package e2e_test

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/flytimp"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/kubernetes"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/packetfence"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/flytimpdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/kubernetesdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/packetfencedouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

// flytimpSetupWorld has a connected FLYTIMP console and a wildcard certificate
// that VERNIMP renews and that covers its name. Nothing is paired.
func flytimpSetupWorld(t *testing.T) flytimpWorld {
	t.Helper()
	w := flytimpWorld{world: setupWorld(t)}
	w.certID = w.mustCert("Company wildcard", []string{"*.example.test"}, w.dnsID)
	w.issued()
	w.d = flytimpdouble.Start(t, w.clk, "packages.example.test")
	w.install()
	w.connID = id(w.world, w.admin().must(201, "POST", "/api/v1/connection-profiles", map[string]any{
		"name": "Package console", "adapter": flytimp.Type, "environment": "lab", "host": w.d.Host, "port": w.d.Port,
		"pins": []string{w.d.CurrentPin()}, "token": w.d.Credential, "allowLoopback": true,
	}))
	return w
}

func (w flytimpWorld) consolePlan() map[string]any {
	return map[string]any{"places": []map[string]any{{"kind": flytimp.KindConsole}}, "certificateId": w.certID, "names": []string{"packages.example.test"}, "unattended": true}
}

// From the saved connection to the certificate seen live, and then a renewal
// without a person.
func TestSystemSetupReplacesACertificateItCannotBringBack(t *testing.T) {
	w := flytimpSetupWorld(t)
	setup, _ := w.draftSetup(w.admin(), w.consolePlan())
	w.runSetup(w.admin(), setup)
	w.drive()
	out := w.get(setups + "/" + setup)
	if out["state"] != "finished" || w.d.CurrentFingerprint() != w.fingerprint() {
		t.Fatalf("the setup stopped: %v\n%s", setupStep(out, "place", 0), w.jobs())
	}
	w.expectStep(out, "place", 0, "seen", "", "")
	renewForRotation(w.world)
	w.drive()
	if w.versionCount() != 2 || w.d.CurrentFingerprint() != w.fingerprint() || w.d.Counts().Installs != 2 {
		t.Fatalf("the renewal waited for a person: %+v\n%s", w.d.Counts(), w.jobs())
	}
}

// standingOf0142 gives the newest standing approval the actions it could have in
// 0.1.42 without a destination. The API refuses that now.
func (w *world) standingOf0142(actions ...string) {
	w.t.Helper()
	w.exec(`UPDATE approvals SET actions=? WHERE rowid=(SELECT MAX(rowid) FROM approvals WHERE kind='standing')`, store.JSONString(actions))
}

// productionConsole is a production wildcard certificate without a version and a
// connected console with a consumer, as the owner had them.
func productionConsole(t *testing.T) flytimpWorld {
	t.Helper()
	w := flytimpWorld{world: setupWorld(t)}
	c := w.admin()
	w.certID = id(w.world, c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "Company wildcard", "names": []string{"*.example.test"}, "caProfileId": w.caID,
		"dnsProfileIds": []string{w.dnsID}, "environment": "production"}))
	w.d = flytimpdouble.Start(t, w.clk, "packages.example.test")
	w.install()
	w.connID = id(w.world, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{
		"name": "Package console", "adapter": flytimp.Type, "environment": "lab", "host": w.d.Host, "port": w.d.Port,
		"pins": []string{w.d.CurrentPin()}, "token": w.d.Credential, "allowLoopback": true,
	}))
	w.consumerID = id(w.world, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "Package console", "adapter": flytimp.Type, "connectionProfileId": w.connID}))
	return w
}

// saveAndDeliver chooses "deliver" for a new place, the way the console does: it
// reads what the approval has to name, gives it, and saves. A refusal that names
// a certificate that is lost is agreed to with its token.
func (w *world) saveAndDeliver(c *client, kind string, params map[string]string) string {
	w.t.Helper()
	if params == nil {
		params = map[string]string{}
	}
	need := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "pair", "certificateId": w.certID, "consumerId": w.consumerID,
		"bindingKind": kind, "bindingParams": params, "firstDelivery": true})
	w.approve(c, map[string]any{"kind": "single_use", "action": "pair", "objects": need["named"]})
	path := "/api/v1/consumers/" + w.consumerID + "/bindings"
	body := map[string]any{"certificateId": w.certID, "kind": kind, "params": params, "firstDelivery": "automatic"}
	status, out := c.do("POST", path, body, nil)
	if status == 409 {
		if n := w.count(`SELECT count(*) FROM bindings WHERE first_delivery='automatic'`); n != 0 {
			w.t.Fatal("a delivery nobody agreed to was saved")
		}
		body["confirmReplaced"] = lostEvidence(w, out)["confirm"]
		status, out = c.do("POST", path, body, nil)
	}
	if status != 201 {
		w.t.Fatalf("save and deliver: %d %v", status, out)
	}
	return id(w, out)
}

func lostEvidence(w *world, refusal map[string]any) map[string]any {
	w.t.Helper()
	why, _ := refusal["cause"].(map[string]any)
	evidence, _ := why["evidence"].(map[string]any)
	if why["code"] != "lossy_rollback_acknowledgement_required" || evidence["confirm"] == nil || evidence["replaced"] == nil {
		w.t.Fatalf("the refusal does not say what is lost: %v", refusal)
	}
	return evidence
}

func (w *world) waitingFor(binding string) map[string]any {
	w.t.Helper()
	waiting, _ := w.bindingView(w.consumerID, binding)["waiting"].(map[string]any)
	return waiting
}

// The exact order of the owner: the place is saved with "deliver", unattended
// renewal is approved before anything was delivered, then the order. The order
// takes hours and VERNIMP starts again in between. Nobody is asked again.
func TestFirstDeliveryInTheOrderOfTheOwner(t *testing.T) {
	w := productionConsole(t)
	c := w.admin()
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.RespondUnavailable, Times: 6})
	binding := w.saveAndDeliver(c, flytimp.KindConsole, nil)
	// The approval of the delivery says how the person confirmed the pairing it follows from.
	if n := w.count(`SELECT COUNT(*) FROM audit_log d JOIN audit_log p ON p.action='approval.created' AND p.object_id=json_extract(d.detail,'$.from_approval')
		WHERE d.action='approval.created' AND json_extract(d.detail,'$.action')=? AND json_extract(p.detail,'$.action')='pair' AND json_extract(d.detail,'$.authentication')='password'
		AND json_type(d.detail,'$.authenticated_ms')='integer' AND json_extract(d.detail,'$.authenticated_ms')=json_extract(p.detail,'$.authenticated_ms')
		AND json_extract(d.detail,'$.authentication_reused') IS json_extract(p.detail,'$.authentication_reused')`, approval.ActionFirstDelivery); n != 1 {
		t.Fatalf("%d audit entries of a first delivery name the confirmation", n)
	}
	if got := w.waitingFor(binding); got["action"] != "order" {
		t.Fatalf("without an order the place says %v", got)
	}
	status, out := c.do("POST", approvals, map[string]any{"kind": "standing", "certificateId": w.certID, "bindingIds": []string{}, "actions": []string{"renew", "deliver"},
		"scopeHash": w.standingScopeHash(c, w.certID), "password": adminPassword}, nil)
	if status != 400 || !strings.Contains(fmt.Sprint(out["error"]), "at least one destination") {
		t.Fatalf("a standing approval to deliver nowhere: %d %v", status, out)
	}
	w.approve(c, map[string]any{"kind": "standing", "certificateId": w.certID, "bindingIds": []string{}, "actions": []string{"renew"}})
	w.approve(c, map[string]any{"kind": "single_use", "action": "issue", "objects": []map[string]any{{"type": "certificate", "id": w.certID}}})
	started := w.clk.Now()
	w.issue()
	backupOK(t, w.app.Service.Schedule(w.ctx))
	if _, err := w.app.Engine.Tick(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(3 * time.Hour)
	w.restart()
	w.install()
	w.drive()
	if w.clk.Now().Sub(started) < 3*time.Hour || w.d.CurrentFingerprint() != w.fingerprint() || w.d.Counts().Installs != 1 {
		t.Fatalf("the approved delivery did not follow the order: %v\n%s", w.waitingFor(binding), w.jobs())
	}
	if n := w.count(`SELECT count(*) FROM approvals WHERE action=? AND state='used'`, approval.ActionFirstDelivery); n != 1 || w.waitingFor(binding) != nil {
		t.Fatalf("%d first delivery approvals were used", n)
	}
	for _, a := range w.approverAlerts() {
		t.Fatalf("an alert is open: %v", a)
	}
}

// Data as 0.1.42 left it: "deliver" was saved without its approval, unattended
// renewal names no place, and the certificate has been issued. The place says
// that it waits for a person, and one setup does the rest: the approval that names
// the place covers its first delivery and every renewal.
func TestFirstDeliveryLeftWaitingByAnOlderVersion(t *testing.T) {
	w := productionConsole(t)
	c := w.admin()
	w.approvePair(c, w.certID, w.consumerID, flytimp.KindConsole, nil)
	binding := id(w.world, c.must(201, "POST", "/api/v1/consumers/"+w.consumerID+"/bindings", map[string]any{"certificateId": w.certID, "kind": flytimp.KindConsole, "firstDelivery": "hold"}))
	w.exec(`UPDATE bindings SET first_delivery='automatic' WHERE id=?`, binding)
	w.approve(c, map[string]any{"kind": "standing", "certificateId": w.certID, "bindingIds": []string{}, "actions": []string{"renew"}})
	w.standingOf0142("deliver", "renew")
	w.approve(c, map[string]any{"kind": "single_use", "action": "issue", "objects": []map[string]any{{"type": "certificate", "id": w.certID}}})
	w.issue()
	w.drive()
	waiting := w.waitingFor(binding)
	if problem, _ := waiting["problem"].(map[string]any); waiting["state"] != "person" || waiting["action"] != "approve" || problem["message"] != "The first delivery needs your approval." {
		t.Fatalf("the place does not say what it waits for: %v", waiting)
	}
	alert := w.alertFor("approval_missing")
	if text := fmt.Sprint(alert["message"]); text != "Approve the first delivery of Company wildcard to Package console." || strings.Contains(text, w.certID) {
		t.Fatalf("the alert reads: %s", text)
	}

	setup, draft := w.draftSetup(c, w.consolePlan())
	review := reviewOf(draft)
	if got := checkActions(review); !slices.Equal(got, []string{"standing"}) || len(objects(review["problems"])) != 0 {
		t.Fatalf("the review of the waiting place: %v %v", got, review["problems"])
	}
	w.runSetup(c, setup)
	w.drive()
	if out := w.get(setups + "/" + setup); out["state"] != "finished" || w.d.CurrentFingerprint() != w.fingerprint() {
		t.Fatalf("the waiting place was not served: %v\n%s", setupStep(out, "place", 0), w.jobs())
	}
	w.expect(w.alertFor("approval_missing"), "state", "closed")

	// Two months later nobody is there.
	w.clk.Advance(w.versions()[0].NotAfter.Sub(w.clk.Now()) - 5*24*time.Hour)
	w.drive()
	if w.versionCount() != 2 || w.d.CurrentFingerprint() != w.fingerprint() {
		t.Fatalf("the renewal waited for a person\n%s", w.jobs())
	}
}

// What an approval of a first delivery does not survive, and what is said then.
func TestFirstDeliveryApprovalEnds(t *testing.T) {
	for name, tt := range map[string]struct {
		change func(w flytimpWorld)
		says   string
	}{
		"the certificate changed": {func(w flytimpWorld) {
			w.exec(`UPDATE certificates SET names='["*.example.test","shop.example.test"]' WHERE id=?`, w.certID)
		}, "The certificate was changed after its first delivery was approved. Approve it again."},
		"revoked": {func(w flytimpWorld) {
			for id, a := range w.approvals(w.admin()) {
				if a["action"] == approval.ActionFirstDelivery {
					w.admin().must(200, "POST", approvals+"/"+id+"/revoke", w.approvalRevokeBody(id))
				}
			}
		}, "The approval of the first delivery was revoked."},
	} {
		t.Run(name, func(t *testing.T) {
			w := productionConsole(t)
			c := w.admin()
			binding := w.saveAndDeliver(c, flytimp.KindConsole, nil)
			w.approve(c, map[string]any{"kind": "single_use", "action": "issue", "objects": []map[string]any{{"type": "certificate", "id": w.certID}}})
			tt.change(w)
			w.issue()
			w.drive()
			waiting := w.waitingFor(binding)
			if problem, _ := waiting["problem"].(map[string]any); waiting["action"] != "approve" || problem["message"] != tt.says || w.d.Counts().Installs != 0 {
				t.Fatalf("the place says %v after %d installations\n%s", waiting, w.d.Counts().Installs, w.jobs())
			}
		})
	}
}

// Someone replaces the certificate of the system between the confirmation and the
// delivery. Nothing is written, the new facts are shown, and one confirmation
// goes on.
func TestSystemSetupShowsACertificateThatChangedAfterTheReview(t *testing.T) {
	w := flytimpSetupWorld(t)
	c := w.admin()
	setup, draft := w.draftSetup(c, w.consolePlan())
	seen := replacesOf(draft)
	if seen["issuer"] == "" || seen["notAfter"] == nil || seen["fingerprint"] != w.d.CurrentFingerprint() {
		t.Fatalf("the review does not name the certificate that is lost: %v", seen)
	}
	w.runSetup(c, setup)
	w.d.Replace(t)
	w.drive()
	out := w.readSetup(c, setup)
	w.expectStep(out, "place", 0, "person", "confirm", "lossy_rollback_acknowledgement_required")
	if w.d.Counts().Installs != 0 || replacesOf(out)["fingerprint"] != w.d.CurrentFingerprint() || replacesOf(out)["fingerprint"] == seen["fingerprint"] {
		t.Fatalf("after the change: %+v, %v", w.d.Counts(), replacesOf(out))
	}
	c.must(409, "POST", setups+"/"+setup+"/continue", seenRevision(draft))
	w.runSetup(w.admin(), setup)
	w.drive()
	if out = w.get(setups + "/" + setup); out["state"] != "finished" || w.d.CurrentFingerprint() != w.fingerprint() {
		t.Fatalf("the new confirmation did not go on: %v\n%s", setupStep(out, "place", 0), w.jobs())
	}
	for _, e := range objects(w.get("/api/v1/audit")["entries"]) {
		if e["action"] == "system_setup.confirmed" {
			return
		}
	}
	t.Fatal("the second confirmation is not in the audit log")
}

func replacesOf(out map[string]any) map[string]any {
	lost, _ := objects(reviewOf(out)["places"])[0]["replaces"].(map[string]any)
	return lost
}

// Whoever does not agree has changed nothing: a draft that is not started, and a
// request without the token.
func TestFirstDeliveryWithoutTheAgreementChangesNothing(t *testing.T) {
	w := flytimpSetupWorld(t)
	c := w.admin()
	w.draftSetup(c, w.consolePlan())
	w.consumerID = id(w.world, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "Package console", "adapter": flytimp.Type, "connectionProfileId": w.connID}))
	w.approvePair(c, w.certID, w.consumerID, flytimp.KindConsole, nil)
	status, out := c.do("POST", "/api/v1/consumers/"+w.consumerID+"/bindings", map[string]any{"certificateId": w.certID, "kind": flytimp.KindConsole, "firstDelivery": "automatic"}, nil)
	if status != 409 {
		t.Fatalf("saved without the agreement: %d %v", status, out)
	}
	lostEvidence(w.world, out)
	w.drive()
	if w.count(`SELECT count(*) FROM bindings`) != 0 || w.d.Counts().Installs != 0 || w.d.CurrentFingerprint() != w.d.FactoryFingerprint() {
		t.Fatal("something was changed without the agreement")
	}
}

// A delivery that stopped because nobody agreed names the place to agree at. The
// agreement goes with a new delivery of the same version, and nothing is ordered.
func TestStoppedDeliveryGoesOnWithTheAgreement(t *testing.T) {
	w := newFLYTIMP(t)
	c := w.admin()
	base := "/api/v1/consumers/" + w.consumerID
	c.must(202, "POST", base+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	w.drive()
	dep := w.ended("needs_attention", "lossy_rollback_acknowledgement_required", w.d.FactoryFingerprint())
	failure := w.get("/api/v1/deployments/" + dep.ID)["failure"].(map[string]any)
	if evidence := failure["evidence"].(map[string]any); evidence["consumerId"] != w.consumerID || evidence["binding"] != w.bindingID || strings.Contains(fmt.Sprint(failure["summary"]), "Preview") {
		t.Fatalf("the stop does not lead to the agreement: %v", failure)
	}
	preview := c.must(200, "POST", base+"/preview", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	c.must(202, "POST", base+"/deploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1, "lossyRollbackAcknowledgements": preview["lossyRollbackAcknowledgements"]})
	w.drive()
	w.verified(1, 1)
	if w.versionCount() != 1 {
		t.Fatal("the agreement ordered another certificate")
	}
}

// The notice comes from the manifest. The same flow carries every target that
// has one.
func TestSystemSetupReplacesByTheManifestOfTheTarget(t *testing.T) {
	for name, start := range map[string]func(t *testing.T) (w *world, place map[string]any, served func() string){
		"kubernetes": func(t *testing.T) (*world, map[string]any, func() string) {
			w := kubernetesWorld{world: newWorld(t)}
			w.configure(options{noBinding: true})
			w.issue()
			w.drive()
			w.d = kubernetesdouble.Start(t, w.clk)
			w.d.AllowSecret(k8sNamespace, k8sSecret, false)
			w.install()
			w.connID = id(w.world, w.admin().must(201, "POST", "/api/v1/connection-profiles", kubernetesConnection(w.d)))
			w.d.PutCertificate(k8sNamespace, k8sSecret, func(_, _, _ map[string]any) {})
			return w.world, map[string]any{"kind": kubernetes.KindTLSSecret, "params": map[string]string{kubernetes.ParamNamespace: k8sNamespace, kubernetes.ParamSecret: k8sSecret}}, w.held
		},
		"packetfence": func(t *testing.T) (*world, map[string]any, func() string) {
			w, _, d := packetFenceFixture(t, "lab")
			return w, map[string]any{"kind": packetfence.KindHTTP, "endpoints": []map[string]any{{"host": "127.0.0.1", "port": d.PortalPort, "sni": packetfencedouble.DNSName}}},
				func() string { return w.probe(d.PortalPort).ServedLeafFingerprint }
		},
	} {
		t.Run(name, func(t *testing.T) {
			w, place, served := start(t)
			c := w.admin()
			before := served()
			setup, draft := w.draftSetup(c, map[string]any{"places": []map[string]any{place}, "certificateId": w.certID, "unattended": true})
			if lost := replacesOf(draft); lost["fingerprint"] != before || lost["notice"] == "" {
				t.Fatalf("the review does not name what is lost (%s): %v", before, lost)
			}
			w.runSetup(c, setup)
			w.drive()
			if out := w.get(setups + "/" + setup); out["state"] != "finished" || served() != w.fingerprint() {
				t.Fatalf("the setup stopped: %v\n%s", setupStep(out, "place", 0), w.jobs())
			}
		})
	}
}

// secretSetup is a connected cluster with an issued certificate, and the plan
// that puts it, or a new one, into the secret.
func secretSetup(t *testing.T) (w kubernetesWorld, c *client, plan func(option string, existing bool) map[string]any) {
	t.Helper()
	w = kubernetesWorld{world: newWorld(t)}
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	w.d = kubernetesdouble.Start(t, w.clk)
	w.d.AllowSecret(k8sNamespace, k8sSecret, true)
	w.install()
	c = w.admin()
	w.connID = id(w.world, c.must(201, "POST", "/api/v1/connection-profiles", kubernetesConnection(w.d)))
	return w, c, func(option string, existing bool) map[string]any {
		params := map[string]string{kubernetes.ParamNamespace: k8sNamespace, kubernetes.ParamSecret: k8sSecret, kubernetes.OptionMissing: option}
		place := map[string]any{"kind": kubernetes.KindTLSSecret, "params": params}
		if existing {
			return map[string]any{"places": []map[string]any{place}, "certificateId": w.certID, "unattended": true}
		}
		return w.newPlan(place)
	}
}

func (w *world) orders() int { return w.count(`SELECT count(*) FROM jobs WHERE kind='issue'`) }

// A secret nobody may change is named before anything is ordered. One that holds
// the certificate already needs no change.
func TestSystemSetupNamesASecretThatMayNotBeChanged(t *testing.T) {
	w, c, plan := secretSetup(t)
	locked := func(object, _, _ map[string]any) { object["immutable"] = true }
	w.d.PutCertificate(k8sNamespace, k8sSecret, locked)
	orders := w.orders()
	reads := func() (n int) {
		for _, r := range w.d.Requests() {
			if strings.HasSuffix(r, "/secrets/"+k8sSecret) {
				n++
			}
		}
		return n
	}
	before := reads()
	problems := objects(c.must(200, "POST", setups+"/check", w.setupBody(plan("stop", false)))["problems"])
	if len(problems) != 1 || problems[0]["place"] != float64(0) || problems[0]["code"] != cause.KubernetesSecretImmutable {
		t.Fatalf("the immutable secret is not named at its place: %v", problems)
	}
	if n := reads() - before; n != 1 {
		t.Fatalf("one review read the secret %d times", n)
	}
	w.d.PutCertificate(k8sNamespace, k8sSecret, nil)
	setup, _ := w.draftSetup(c, plan("stop", true))
	w.runSetup(c, setup)
	w.drive()
	w.d.Put(k8sNamespace, k8sSecret, func(object, _, data map[string]any) {
		for _, key := range []string{"tls.crt", "tls.key"} {
			data[key] = base64.StdEncoding.EncodeToString(w.d.Data(k8sNamespace, k8sSecret, key))
		}
		locked(object, nil, nil)
	})
	if _, _, err := w.app.Deployer.Replaced(w.ctx, w.connID, w.certID, adapters.Binding{Kind: kubernetes.KindTLSSecret, Params: map[string]string{kubernetes.ParamNamespace: k8sNamespace, kubernetes.ParamSecret: k8sSecret}}); err != nil {
		t.Fatalf("a secret that needs no change is refused: %v", err)
	}
	if w.orders() != orders {
		t.Fatal("something was ordered")
	}
}

// A system that does not answer stops the review at its place, with what to check.
func TestSystemSetupSaysWhatToCheckWhenTheSystemDoesNotAnswer(t *testing.T) {
	w, c, plan := secretSetup(t)
	w.d.PutCertificate(k8sNamespace, k8sSecret, nil)
	w.d.SetFaults(kubernetesdouble.Faults{Failing: 100})
	problems := objects(c.must(200, "POST", setups+"/check", w.setupBody(plan("stop", false)))["problems"])
	if len(problems) != 1 || problems[0]["place"] != float64(0) || problems[0]["code"] != cause.DeviceUnreachable || !strings.Contains(fmt.Sprint(problems[0]["message"]), "Check the address of the connection") {
		t.Fatalf("the way out is not named: %v", problems)
	}
	w.d.SetFaults(kubernetesdouble.Faults{})
	if problems := objects(c.must(200, "POST", setups+"/check", w.setupBody(plan("stop", false)))["problems"]); len(problems) != 0 {
		t.Fatalf("a second try is refused: %v", problems)
	}
}

// The place is read once more before the first order.
func TestSystemSetupReadsThePlaceBeforeTheOrder(t *testing.T) {
	w, c, plan := secretSetup(t)
	w.d.PutCertificate(k8sNamespace, k8sSecret, nil)
	setup, draft := w.draftSetup(c, plan("stop", false))
	orders := w.orders()
	refused := func(words string, seen map[string]any) {
		t.Helper()
		out := c.must(409, "POST", setups+"/"+setup+"/continue", seenRevision(seen))
		if !strings.Contains(fmt.Sprint(out["error"]), words) {
			t.Fatalf("refused with %v, want %s", out, words)
		}
		if w.orders() != orders || w.readSetup(c, setup)["state"] != "draft" {
			t.Fatal("the setup started")
		}
	}
	now := w.d.PutCertificate(k8sNamespace, k8sSecret, nil)
	refused("Review it again", draft)
	if draft = w.readSetup(c, setup); replacesOf(draft)["fingerprint"] != now {
		t.Fatalf("the review does not show what is there now: %v", replacesOf(draft))
	}
	w.d.Delete(k8sNamespace, k8sSecret)
	refused("does not exist. Create it, or let VERNIMP create it", draft)
	w.d.PutCertificate(k8sNamespace, k8sSecret, nil)
	refused("Review it again", draft)
	w.runSetup(c, setup)
	w.drive()
	if out := w.get(setups + "/" + setup); out["state"] != "finished" || w.orders() != orders+1 {
		t.Fatalf("the setup stopped: %v\n%s", setupStep(out, "place", 0), w.jobs())
	}
}

// What the target would refuse is said before anything is saved or ordered, at
// the place it is about. The choice under that place then carries it through.
func TestSystemSetupCreatesAMissingSecret(t *testing.T) {
	w, c, plan := secretSetup(t)
	problems := objects(c.must(200, "POST", setups+"/check", w.setupBody(plan("stop", true)))["problems"])
	if len(problems) != 1 || problems[0]["place"] != float64(0) || problems[0]["code"] != cause.KubernetesSecretMissing {
		t.Fatalf("the missing secret is not named at its place: %v", problems)
	}
	create := plan("create", true)
	if problems := objects(c.must(200, "POST", setups+"/check", w.setupBody(create))["problems"]); len(problems) != 0 {
		t.Fatalf("the choice did not solve it: %v", problems)
	}
	setup, draft := w.draftSetup(c, create)
	if lost := replacesOf(draft); lost["fingerprint"] != "" || lost["notice"] != "" {
		t.Fatalf("the review says that something is lost: %v", lost)
	}
	if said := objects(reviewOf(draft)["places"])[0]["options"].(map[string]any); said["If missing"] != "Create the secret" {
		t.Fatalf("the review shows the choice as %v", said)
	}
	w.d.PutCertificate(k8sNamespace, k8sSecret, nil)
	_, there := w.draftSetup(c, create)
	if said := objects(reviewOf(there)["places"])[0]["options"].(map[string]any); len(said) != 0 {
		t.Fatalf("the review speaks of a missing secret that is there: %v", said)
	}
	w.d.Delete(k8sNamespace, k8sSecret)
	setup, _ = w.draftSetup(c, create)
	w.runSetup(c, setup)
	w.drive()
	if out := w.get(setups + "/" + setup); out["state"] != "finished" || w.held() != w.fingerprint() {
		t.Fatalf("the setup stopped: %v\n%s", setupStep(out, "place", 0), w.jobs())
	}
}

// signedByHand is a production certificate that a person signs. It returns what
// answers the open request.
func (w *world) signedByHand(c *client) func() {
	w.t.Helper()
	w.certID = id(w, c.must(201, "POST", "/api/v1/certificates/manual", map[string]any{"name": "By hand", "names": []string{"packages.example.test"}, "keyPolicy": "rsa-3072", "environment": "production"}))
	requests := "/api/v1/certificates/" + w.certID + "/manual"
	return func() {
		w.t.Helper()
		request := requests + "/requests/" + c.must(200, "GET", requests, nil)["pending"].(map[string]any)["id"].(string)
		raw, _ := monitorBinary(w.t, c, "GET", request, nil)
		block, _ := pem.Decode(raw)
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			w.t.Fatal(err)
		}
		c.must(201, "POST", request, map[string]any{"certificatePem": signMonitorTestRequest(w.t, w.clk.Now(), csr), "acknowledgeUntrusted": true})
	}
}

// A certificate that a person has signed goes the same way. VERNIMP cannot order
// it, so it is offered and not chosen, and every upload is delivered by itself.
func TestSystemSetupDeliversACertificateSignedByHand(t *testing.T) {
	w := flytimpSetupWorld(t)
	c := w.admin()
	c.must(204, "PUT", "/api/v1/certificates/"+w.certID+"/archived", map[string]any{"archived": true, "confirmName": "Company wildcard"})
	upload := w.signedByHand(c)
	upload()
	check := c.must(200, "POST", setups+"/check", map[string]any{"connectionProfileId": w.connID, "plan": map[string]any{"places": []any{}, "names": []string{"packages.example.test"}, "unattended": true}})
	existing := objects(check["existing"])
	if len(existing) != 1 || existing[0]["id"] != w.certID || existing[0]["signedByHand"] != true || check["certificateId"] != "" {
		t.Fatalf("the certificate is not offered as it is: %v", check)
	}
	setup, _ := w.draftSetup(c, w.consolePlan())
	w.runSetup(c, setup)
	w.drive()
	if out := w.get(setups + "/" + setup); out["state"] != "finished" || w.d.CurrentFingerprint() != w.fingerprint() {
		t.Fatalf("the setup stopped: %v\n%s", setupStep(out, "place", 0), w.jobs())
	}
	c.must(200, "POST", "/api/v1/certificates/"+w.certID+"/manual/requests", nil)
	upload()
	w.drive()
	if w.d.CurrentFingerprint() != w.fingerprint() || w.d.Counts().Installs != 2 {
		t.Fatalf("the next upload waited for a person: %+v\n%s", w.d.Counts(), w.jobs())
	}
}
