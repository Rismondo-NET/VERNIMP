package e2e_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// The Windows certificate store (LocalMachine\My) is a place that takes no
// parameters and no endpoints. Its delivery is import_pfx plus the agent's
// managed-leaf read-back; it never reaches "verified" and no service is bound.

const storeKind = workerchan.WindowsStoreBinding

// storePair pairs cert with the store of consumer cn. It shows that the pairing
// is refused without an approval naming the host, then pairs.
func (w *workerDelivery) storePair(cn, cert string) string {
	w.t.Helper()
	c := w.admin()
	path := "/api/v1/consumers/" + cn + "/bindings"
	body := map[string]any{"certificateId": cert, "kind": storeKind, "params": map[string]string{}, "endpoints": []map[string]any{}}
	c.must(403, "POST", path, body)
	p := approval.PairRef(storeKind, map[string]string{})
	w.singleUse(c, approval.ActionPair, [2]string{"certificate", cert}, [2]string{"consumer", cn}, [2]string{p.Type, p.ID}, [2]string{"worker_host", w.worker.ID})
	return id(w.world, c.must(201, "POST", path, body))
}

// storeSetup is a Windows host, one certificate and its store pairing. The host
// stays in inspect mode unless deliver is set.
func storeSetup(t *testing.T, production, deliver bool) *workerDelivery {
	t.Helper()
	o := worldOptions{workers: true, noDev: true}
	if production {
		o.labNetworks = []string{"127.0.0.1/32"}
		o.productionDevices = []string{"127.0.0.2/32"}
		o.loopback = true
	}
	w := newWorldWith(t, o)
	s := workerServer(t, w)
	env := "lab"
	if production {
		env = "production"
	}
	d := pendingWorker(t, w, s, "store.example.test", env)
	c := w.admin()
	if production {
		w.singleUse(c, approval.ActionConfirmWorker, [2]string{"worker_host", d.ID})
	}
	conn := activateWorker(t, w, d)
	d.PayloadVersion = "1.1.23"
	_, status, err := d.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	w.caID = id(w, c.must(201, "POST", "/api/v1/ca-profiles", map[string]any{"name": "store CA", "directoryUrl": w.ca.DirectoryURL, "environment": "lab", "tlsRootsPem": w.ca.TLSRootsPEM, "issuerRootsPem": w.ca.IssuerRootPEM, "allowLoopback": true}))
	w.dnsID = w.labDNS("store DNS", "example.test")
	w.certID = w.mustCert("store certificate", []string{"store.lab.example.test"}, w.dnsID)
	cn := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]string{"name": "store target", "adapter": hostagent.Type, "connectionProfileId": conn, "environment": env}))
	wd := &workerDelivery{world: w, worker: d, listener: s, connection: conn, consumer: cn}
	path := "/api/v1/consumers/" + cn + "/bindings"
	// No endpoint and no parameter is accepted for the store, approved or not.
	p := approval.PairRef(storeKind, map[string]string{})
	w.singleUse(c, approval.ActionPair, [2]string{"certificate", w.certID}, [2]string{"consumer", cn}, [2]string{p.Type, p.ID}, [2]string{"worker_host", d.ID})
	refused := c.must(400, "POST", path, map[string]any{"certificateId": w.certID, "kind": storeKind,
		"endpoints": []map[string]any{{"host": d.Source, "port": 443, "sni": "store.lab.example.test"}}})
	w.expectCause(refused["cause"], cause.BindingReadBackOnly, "warning")
	c.must(400, "POST", path, map[string]any{"certificateId": w.certID, "kind": storeKind, "params": map[string]string{"store": "Root"}, "endpoints": []map[string]any{}})
	wd.binding = id(w, c.must(201, "POST", path, map[string]any{"certificateId": w.certID, "kind": storeKind, "params": map[string]string{}, "endpoints": []map[string]any{}}))
	if production {
		w.bindingID = wd.binding
	}
	if deliver {
		if production {
			w.singleUse(c, approval.ActionEnableWorkerDelivery, [2]string{"worker_host", d.ID})
		}
		c.must(200, "POST", "/api/v1/hosts/"+d.ID+"/mode", map[string]string{"mode": "deliver"})
	}
	return wd
}

// depOf is the newest deployment of cert to the store consumer.
func (w *workerDelivery) depOf(cert string) store.Deployment {
	w.t.Helper()
	all, err := store.ListDeployments(w.ctx, w.app.DB.SQL(), w.consumer)
	backupOK(w.t, err)
	var out store.Deployment
	for _, d := range all {
		if d.CertificateID == cert && (out.ID == "" || d.Created.After(out.Created)) {
			out = d
		}
	}
	return out
}

func (w *workerDelivery) storeEnded(cert string) func() bool {
	return func() bool {
		s := w.depOf(cert).State
		return s == engine.JobNeedsAttention || s == "succeeded" || s == "rolled_back" || s == "failed"
	}
}

// storeOps returns every operation offered to the host, decoded.
func (w *workerDelivery) storeOps() []workerchan.Operation {
	w.t.Helper()
	rows, err := w.app.DB.SQL().Query(`SELECT operation FROM worker_operations ORDER BY offered_ms, rowid`)
	backupOK(w.t, err)
	defer rows.Close()
	var out []workerchan.Operation
	for rows.Next() {
		var raw string
		backupOK(w.t, rows.Scan(&raw))
		if strings.Contains(raw, storeKind) {
			w.t.Fatalf("the store place reached the wire: %s", raw)
		}
		var o workerchan.Operation
		if err := json.Unmarshal([]byte(raw), &o); err != nil {
			w.t.Fatalf("operation %q: %v", raw, err)
		}
		out = append(out, o)
	}
	backupOK(w.t, rows.Err())
	return out
}

// expectStoreOnly fails when anything but import_pfx and inventory was offered:
// no bind, no read_binding and no service selection.
func (w *workerDelivery) expectStoreOnly() {
	w.t.Helper()
	for _, o := range w.storeOps() {
		switch o.Kind {
		case workerchan.ImportPFX:
		case workerchan.Inventory:
			if len(o.Bindings) != 0 {
				w.t.Fatalf("a store read-back named selectors: %+v", o.Bindings)
			}
		default:
			w.t.Fatalf("store-only delivery offered %s: %+v", o.Kind, o)
		}
	}
	if w.worker.Writes[workerchan.Bind] != 0 {
		t := w.worker.Writes
		w.t.Fatalf("a service was bound: %v", t)
	}
}

// expectBound checks what the console says about a finished store delivery.
func (w *workerDelivery) expectBound(d store.Deployment) {
	w.t.Helper()
	if d.State != "succeeded" || d.Stage != "bound" || d.Bound.IsZero() || !d.Verified.IsZero() || d.Imported.IsZero() {
		w.t.Fatalf("store delivery: state=%s stage=%s bound=%v verified=%v failure=%s\n%s", d.State, d.Stage, d.Bound, d.Verified, d.FailureCode, w.jobs())
	}
	places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), d.ID)
	backupOK(w.t, err)
	if len(places) != 1 || places[0].Kind != storeKind || places[0].State != store.BindBound || places[0].ConfiguredFP != d.ObjectName ||
		len(places[0].Endpoints) != 0 || places[0].Replaces != "" || places[0].ReplacesFingerprint != "" {
		w.t.Fatalf("store place: %+v", places)
	}
	view := w.admin().must(200, "GET", "/api/v1/deployments/"+d.ID, nil)
	w.expect(view, "stage", "bound")
	place := w.places(view)[storeKind]
	if place == nil {
		w.t.Fatalf("console shows no store place: %v", view)
	}
	w.expect(place, "state", "bound")
	w.expect(place, "readBackOnly", true)
	w.expect(place, "verifiable", false)
	w.expect(place, "configuredFingerprint", d.ObjectName)
	if eps := objects(view["endpoints"]); len(eps) != 0 {
		w.t.Fatalf("store delivery shows endpoints: %v", eps)
	}
	if !w.worker.Stored(d.ObjectName) {
		w.t.Fatal("the host does not hold the delivered leaf with its key")
	}
}

func TestWindowsStoreDeliveryImportsAndEndsAtBound(t *testing.T) {
	w := storeSetup(t, false, true)
	w.worker.Faults = workerdouble.Faults{ReplayArtifact: true, RepeatReport: true}
	w.issue()
	var pw, token string
	w.run(func() bool {
		if l := w.worker.Last; l.Operation.Kind == workerchan.ImportPFX {
			pw, token = l.Operation.Password, l.Operation.Token
		}
		return w.storeEnded(w.certID)()
	})
	d := w.depOf(w.certID)
	w.expectBound(d)
	w.expectStoreOnly()
	if w.worker.Writes[workerchan.ImportPFX] != 1 || w.worker.ReplayStatus != 409 {
		t.Fatalf("writes %v, artifact replay status %d", w.worker.Writes, w.worker.ReplayStatus)
	}
	var reads int
	for _, k := range w.worker.Trace {
		if k == workerchan.Inventory {
			reads++
		}
	}
	if reads < 2 {
		t.Fatalf("no managed-key read-back after the import: %v", w.worker.Trace)
	}
	if pw == "" || token == "" {
		t.Fatal("test did not see the import credentials")
	}
	// Redeploying an already stored leaf writes nothing.
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumer+"/redeploy", map[string]any{"bindingId": w.binding, "versionNumber": 1})
	first := d.ID
	w.run(func() bool { d := w.depOf(w.certID); return d.ID != first && w.storeEnded(w.certID)() })
	w.expectBound(w.depOf(w.certID))
	if w.worker.Writes[workerchan.ImportPFX] != 1 {
		t.Fatalf("redeploy reimported: %v", w.worker.Writes)
	}
	w.expectStoreOnly()
	// Nothing to restore in a store: a rollback is refused and writes nothing.
	ops := len(w.storeOps())
	status, out := w.admin().do("POST", "/api/v1/consumers/"+w.consumer+"/rollback", map[string]any{"bindingId": w.binding}, nil)
	if status < 400 {
		w.run(w.storeEnded(w.certID))
	}
	if len(w.storeOps()) != ops || w.depOf(w.certID).State != "succeeded" {
		t.Fatalf("store rollback: status %d %v, operations %d -> %d, state %s", status, out, ops, len(w.storeOps()), w.depOf(w.certID).State)
	}
	if status != 409 {
		t.Errorf("store rollback answered %d, want 409 (nothing to restore): %v", status, out)
	}
	// Secrets and the internal slot key stay out of every public surface.
	w.admin().must(200, "GET", "/api/v1/consumers/"+w.consumer, nil)
	w.admin().must(200, "GET", "/api/v1/hosts/"+w.worker.ID+"/inventory", nil)
	w.leaks(pw, token)
	if strings.Contains(w.answers.String(), "$certificate") {
		t.Error("the store slot key appears in an API answer")
	}
	for _, secret := range []string{pw, token} {
		var count int
		err := w.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM (
			SELECT response AS text FROM idempotent_answers UNION ALL SELECT cause_evidence FROM jobs
			UNION ALL SELECT failure_evidence FROM deployments UNION ALL SELECT operation FROM worker_operations
			UNION ALL SELECT result FROM worker_operations) WHERE instr(text,?)>0`, secret).Scan(&count)
		if err != nil || count != 0 {
			t.Fatalf("worker secret retained in public state: rows=%d err=%v", count, err)
		}
	}
	var n int
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM secrets WHERE purpose='worker-pfx-password'`).Scan(&n))
	if n != 0 {
		t.Fatalf("password kept after delivery: %d", n)
	}
}

func TestWindowsStorePairingRules(t *testing.T) {
	w := storeSetup(t, false, true)
	c := w.admin()
	first := w.certID
	path := "/api/v1/consumers/" + w.consumer + "/bindings"
	none := map[string]any{"certificateId": first, "kind": storeKind, "params": map[string]string{}, "endpoints": []map[string]any{}}
	// The same certificate twice in the same store is refused, approved or not,
	// from this consumer and from another one on the same host.
	p := approval.PairRef(storeKind, map[string]string{})
	w.singleUse(c, approval.ActionPair, [2]string{"certificate", first}, [2]string{"consumer", w.consumer}, [2]string{p.Type, p.ID}, [2]string{"worker_host", w.worker.ID})
	c.must(409, "POST", path, none)
	other := id(w.world, c.must(201, "POST", "/api/v1/consumers", map[string]string{"name": "other store target", "adapter": hostagent.Type, "connectionProfileId": w.connection, "environment": "lab"}))
	w.singleUse(c, approval.ActionPair, [2]string{"certificate", first}, [2]string{"consumer", other}, [2]string{p.Type, p.ID}, [2]string{"worker_host", w.worker.ID})
	c.must(409, "POST", "/api/v1/consumers/"+other+"/bindings", none)
	// A distinct certificate shares the store.
	second := w.mustCert("second store certificate", []string{"second.lab.example.test"}, w.dnsID)
	secondBinding := w.storePair(w.consumer, second)
	// An endpoint cannot be added to a store pairing afterwards.
	refused := c.must(400, "PUT", path+"/"+secondBinding+"/endpoints", map[string]any{"endpoints": []map[string]any{{"host": w.worker.Source, "port": 443, "sni": "second.lab.example.test"}}})
	w.expectCause(refused["cause"], cause.BindingReadBackOnly, "warning")
	bindings, err := store.ListBindings(w.ctx, w.app.DB.SQL(), w.consumer, second)
	backupOK(t, err)
	if len(bindings) != 1 || len(bindings[0].Params) != 0 || len(bindings[0].Endpoints) != 0 {
		t.Fatalf("second store pairing: %+v", bindings)
	}
	// Both certificates are delivered; the first stays in the store.
	c.must(202, "POST", "/api/v1/certificates/"+first+"/issue", nil)
	w.run(w.storeEnded(first))
	w.expectBound(w.depOf(first))
	c.must(202, "POST", "/api/v1/certificates/"+second+"/issue", nil)
	w.run(w.storeEnded(second))
	w.expectBound(w.depOf(second))
	if !w.worker.Stored(w.depOf(first).ObjectName) || w.worker.Writes[workerchan.ImportPFX] != 2 || w.worker.StoredCount() != 2 {
		t.Fatalf("the store did not keep both certificates: writes %v, stored %d", w.worker.Writes, w.worker.StoredCount())
	}
	w.expectStoreOnly()
	if strings.Contains(w.answers.String(), "$certificate") {
		t.Error("the store slot key appears in an API answer")
	}
}

// A renewal goes to the same store, leaves the previous leaf there and binds no
// service.
func TestWindowsStoreRenewalUsesTheSameStore(t *testing.T) {
	w := storeSetup(t, false, true)
	w.issue()
	w.run(w.storeEnded(w.certID))
	first := w.depOf(w.certID)
	w.expectBound(first)
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.run(func() bool { return w.depOf(w.certID).ID != first.ID && w.storeEnded(w.certID)() })
	renewed := w.depOf(w.certID)
	w.expectBound(renewed)
	if renewed.ObjectName == first.ObjectName {
		t.Fatal("the renewal delivered the old leaf")
	}
	if !w.worker.Stored(first.ObjectName) || w.worker.Writes[workerchan.ImportPFX] != 2 {
		t.Fatalf("renewal: previous kept %v, writes %v", w.worker.Stored(first.ObjectName), w.worker.Writes)
	}
	places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), renewed.ID)
	backupOK(t, err)
	if len(places) != 1 || places[0].BindingID != w.binding {
		t.Fatalf("renewal went to another place: %+v", places)
	}
	w.expectStoreOnly()
}

// An import the host says succeeded but whose leaf the agent does not report as
// its own with a matching key is never bound; once the host holds it, a retry
// imports again and ends at bound.
func TestWindowsStoreUnconfirmedImportIsNotBound(t *testing.T) {
	w := storeSetup(t, false, true)
	w.worker.Faults.Lie = workerchan.ImportPFX
	w.issue()
	w.run(func() bool { return len(w.storeOps()) > 0 && w.depOf(w.certID).ID != "" })
	for range 3000 {
		if w.storeEnded(w.certID)() {
			break
		}
		if _, err := w.step(); err != nil {
			t.Fatalf("step: %v\n%s", err, w.jobs())
		}
		if err := w.worker.Once(w.ctx); err != nil {
			t.Fatalf("worker: %v", err)
		}
		w.clk.Advance(30 * time.Second)
	}
	d := w.depOf(w.certID)
	if d.State != engine.JobNeedsAttention || d.Stage == "bound" || d.Stage == "verified" || !d.Bound.IsZero() || !d.Verified.IsZero() {
		t.Fatalf("unconfirmed import: state=%s stage=%s failure=%s\n%s", d.State, d.Stage, d.FailureCode, w.jobs())
	}
	if w.worker.Stored(d.ObjectName) {
		t.Fatal("setup: the double holds the leaf")
	}
	t.Logf("parked: failure=%q last=%q", d.FailureCode, d.LastError)
	places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), d.ID)
	backupOK(t, err)
	if len(places) != 1 || places[0].State == store.BindBound {
		t.Fatalf("store place after an unconfirmed import: %+v", places)
	}
	w.expectStoreOnly()
	w.worker.Faults = workerdouble.Faults{}
	w.retry()
	w.run(w.storeEnded(w.certID))
	w.expectBound(w.depOf(w.certID))
	w.expectStoreOnly()
}

// A leaf deleted from the store after delivery is imported again on redeploy,
// not taken as present.
func TestWindowsStoreRedeployAfterTheLeafWasRemoved(t *testing.T) {
	w := storeSetup(t, false, true)
	w.issue()
	w.run(w.storeEnded(w.certID))
	d := w.depOf(w.certID)
	w.expectBound(d)
	w.worker.Forget(d.ObjectName)
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumer+"/redeploy", map[string]any{"bindingId": w.binding, "versionNumber": 1})
	w.run(func() bool { return w.depOf(w.certID).ID != d.ID && w.storeEnded(w.certID)() })
	w.expectBound(w.depOf(w.certID))
	if w.worker.Writes[workerchan.ImportPFX] != 2 {
		t.Fatalf("redeploy after removal: writes %v", w.worker.Writes)
	}
	w.expectStoreOnly()
}

// Switching to inspect mode as delivery starts parks it before any host call.
// switching to deliver and retrying delivers.
func TestWindowsStoreHonoursInspectMode(t *testing.T) {
	w := storeSetup(t, false, false)
	host := "/api/v1/hosts/" + w.worker.ID
	job := w.admin().must(202, "POST", host+"/inspect", nil)["jobId"].(string)
	w.run(func() bool {
		j, err := w.app.Engine.Job(w.ctx, job)
		backupOK(t, err)
		return j.State == engine.JobSucceeded
	})
	for _, item := range objects(w.admin().must(200, "GET", host+"/inventory", nil)["bindings"]) {
		if item["binding"].(map[string]any)["kind"] == storeKind {
			t.Fatalf("inspection read the store as a selection: %v", item)
		}
	}
	w.expectStoreOnly()
	inspected := len(w.storeOps())
	w.admin().must(200, "POST", host+"/mode", map[string]string{"mode": "deliver"})
	flipToInspect(w, "flip_when_running", `AFTER UPDATE ON jobs WHEN NEW.kind='deploy' AND NEW.state='running'`)
	w.issue()
	w.run(w.storeEnded(w.certID))
	if d := w.depOf(w.certID); d.State != engine.JobNeedsAttention || d.FailureCode != cause.HostInspectOnly {
		t.Fatalf("inspect host: state=%s failure=%s", d.State, d.FailureCode)
	}
	if n := len(w.storeOps()); n != inspected || w.worker.Writes[workerchan.ImportPFX] != 0 {
		t.Fatalf("operations offered to an inspect host: %d -> %d, writes %v", inspected, n, w.worker.Writes)
	}
	if _, err := w.app.DB.SQL().Exec("DROP TRIGGER flip_when_running"); err != nil {
		t.Fatal(err)
	}
	w.admin().must(200, "POST", host+"/mode", map[string]string{"mode": "deliver"})
	w.retry()
	w.run(w.storeEnded(w.certID))
	w.expectBound(w.depOf(w.certID))
	w.expectStoreOnly()
}

// A production store needs the pairing approval naming the host, delivery
// enabled by approval, and a delivery approval; without the last nothing is
// imported.
func TestWindowsStoreProductionNeedsApproval(t *testing.T) {
	w := storeSetup(t, true, true)
	w.issue()
	for range 200 {
		if _, err := w.step(); err != nil {
			t.Fatalf("step: %v\n%s", err, w.jobs())
		}
		if err := w.worker.Once(w.ctx); err != nil {
			t.Fatal(err)
		}
		w.clk.Advance(2 * time.Second)
	}
	for _, o := range w.storeOps() {
		if o.Kind == workerchan.ImportPFX {
			t.Fatalf("a production import was offered without a delivery approval\n%s", w.jobs())
		}
	}
	if w.worker.Writes[workerchan.ImportPFX] != 0 {
		t.Fatalf("production import without approval: %v", w.worker.Writes)
	}
	t.Logf("without approval: deployment=%q state=%q failure=%q alerts=%v", w.depOf(w.certID).ID, w.depOf(w.certID).State, w.depOf(w.certID).FailureCode, w.openAlerts())

	w2 := storeSetup(t, true, true)
	w2.standing(w2.admin(), 90, approval.ActionDeliver)
	w2.issue()
	w2.run(w2.storeEnded(w2.certID))
	w2.expectBound(w2.depOf(w2.certID))
	w2.expectStoreOnly()
}
