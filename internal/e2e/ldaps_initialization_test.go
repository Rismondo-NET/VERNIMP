package e2e_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// The first setup of an LDAPS binding over the console API, with the real
// handler, the worker channel on mTLS and the agent double: a read-only
// preflight, its result, a read-only preview, and the start under a fresh
// single-use approval that the job spends. The DC's name resolves to a lab
// address, but nothing listens on its port 636 (a privileged port on a test
// runner), so these tests also show that nothing but an observation of the
// server's own probe marks a binding verified.

const ldapsDC = "agent.lab.example.test"

type ldapsInit struct {
	*workerDelivery
	version store.Version
	path    string // /api/v1/consumers/{id}/bindings/{bindingId}
	dc      *dcResolver
}

// dcResolver resolves the DC's name to the lab loopback address and every
// other name as before.
type dcResolver struct {
	calls atomic.Int32
	next  netguard.Resolver
}

func (r *dcResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if host == ldapsDC {
		r.calls.Add(1)
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	if r.next != nil {
		return r.next.LookupNetIP(ctx, network, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}

// ldapsInitSetup enrolls a Windows agent that runs the first setup, issues a
// certificate for the DC before anything is paired (so no ordinary delivery
// runs), pairs the LDAPS binding and lets the host deliver. The DC's NTDS
// store is empty, nothing is served on 636 and the local consent is given.
func ldapsInitSetup(t *testing.T) *ldapsInit {
	t.Helper()
	w := newWorldWith(t, worldOptions{workers: true, noDev: true})
	s := workerServer(t, w)
	d := pendingWorker(t, w, s, ldapsDC, "lab")
	conn := activateWorker(t, w, d)
	d.PayloadVersion = "1.1.31"
	_, status, err := d.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	c := w.admin()
	w.caID = id(w, c.must(201, "POST", "/api/v1/ca-profiles", map[string]any{"name": "worker test CA", "directoryUrl": w.ca.DirectoryURL, "environment": "lab",
		"tlsRootsPem": w.ca.TLSRootsPEM, "issuerRootsPem": w.ca.IssuerRootPEM, "allowLoopback": true}))
	w.dnsID = w.labDNS("worker DNS", "example.test")
	w.certID = w.mustCert("DC certificate", []string{ldapsDC}, w.dnsID)
	cn := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]string{"name": "domain controller", "adapter": hostagent.Type, "connectionProfileId": conn, "environment": "lab"}))
	l := &ldapsInit{workerDelivery: &workerDelivery{world: w, worker: d, listener: s, connection: conn, consumer: cn}}
	w.issue()
	l.run(func() bool {
		all, err := store.ListVersions(w.ctx, w.app.DB.SQL(), w.certID)
		backupOK(t, err)
		if len(all) > 0 {
			l.version = all[0]
		}
		return len(all) > 0
	})
	b := ldapsFor(ldapsDC)
	p := approval.PairRef(b.Kind, b.Params)
	w.singleUse(c, approval.ActionPair, [2]string{"certificate", w.certID}, [2]string{"consumer", cn}, [2]string{p.Type, p.ID}, [2]string{"worker_host", d.ID})
	l.binding = id(w, c.must(201, "POST", "/api/v1/consumers/"+cn+"/bindings", map[string]any{"certificateId": w.certID, "kind": b.Kind, "params": b.Params, "endpoints": []any{}}))
	w.bindingID, w.consumerID = l.binding, cn
	c.must(200, "POST", "/api/v1/hosts/"+d.ID+"/mode", map[string]string{"mode": "deliver"})
	l.path = "/api/v1/consumers/" + cn + "/bindings/" + l.binding
	// One guard for the console's checks and the delivery's probe.
	if w.app.Service.Guard != w.app.Deployer.Guard {
		t.Fatal("the console and the delivery use different network guards")
	}
	l.dc = &dcResolver{next: w.app.Service.Guard.Resolver}
	w.app.Service.Guard.Resolver = l.dc
	d.SetLDAPS(&workerdouble.LDAPS{DC: ldapsDC, Consent: true})
	return l
}

func (l *ldapsInit) jobState(id string) string {
	l.t.Helper()
	j, err := l.app.Engine.Job(l.ctx, id)
	backupOK(l.t, err)
	return j.State
}

func settled(state string) bool {
	return state == engine.JobSucceeded || state == engine.JobFailed || state == engine.JobNeedsAttention || state == engine.JobCancelled
}

// preflight runs one preflight for version (or none) to its report and
// returns what the console reads.
func (l *ldapsInit) preflight(c *client, version string) map[string]any {
	l.t.Helper()
	body := map[string]any{}
	if version != "" {
		body["versionId"] = version
	}
	out := c.must(202, "POST", l.path+"/preflights", body)
	job := str(out["jobId"])
	if out["status"] != "waiting" || out["offer"] != nil {
		l.t.Fatalf("a queued preflight: %v", out)
	}
	l.run(func() bool { return settled(l.jobState(job)) })
	return c.must(200, "GET", l.path+"/preflights/"+job, nil)
}

func offerOf(t *testing.T, view map[string]any) map[string]any {
	t.Helper()
	offer, _ := view["offer"].(map[string]any)
	if offer == nil {
		t.Fatalf("the preflight offers no first setup: %v", view)
	}
	return map[string]any{"preflight": offer["preflight"], "versionId": offer["versionId"], "mode": offer["mode"], "baseline": offer["baseline"]}
}

func startBody(in map[string]any, reason string) map[string]any {
	out := with(in, "reason", reason)
	out["password"] = adminPassword
	return out
}

func blockerCodes(p map[string]any) []string {
	var codes []string
	for _, b := range objects(p["blockers"]) {
		codes = append(codes, str(b["code"])+": "+str(b["message"]))
	}
	return codes
}

func (l *ldapsInit) wantBlocked(c *client, in map[string]any, contains string) {
	l.t.Helper()
	p := c.must(200, "POST", l.path+"/initialization/preview", in)
	if p["ready"] != false || !strings.Contains(strings.Join(blockerCodes(p), "\n"), contains) {
		l.t.Fatalf("preview not blocked by %q: ready=%v %v", contains, p["ready"], blockerCodes(p))
	}
	out := c.must(409, "POST", l.path+"/initialization", startBody(in, "blocked start"))
	all, _ := json.Marshal(out)
	if !strings.Contains(string(all), contains) {
		l.t.Fatalf("start refusal does not name %q: %s", contains, all)
	}
}

// initializationApprovals counts the approvals of first setups by state.
func (l *ldapsInit) initializationApprovals() map[string]int {
	l.t.Helper()
	rows, err := l.app.DB.SQL().QueryContext(l.ctx, `SELECT state FROM approvals WHERE action=?`, approval.ActionInitializeBinding)
	backupOK(l.t, err)
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var s string
		backupOK(l.t, rows.Scan(&s))
		out[s]++
	}
	return out
}

func (l *ldapsInit) wantNothingWritten() {
	l.t.Helper()
	if n := l.worker.Writes[workerchan.InitializeBinding] + l.worker.Writes[workerchan.ImportPFX] + l.worker.Writes[workerchan.Bind]; n != 0 {
		l.t.Fatalf("the host was written: %v", l.worker.Writes)
	}
	for _, kind := range l.worker.Trace {
		if kind == workerchan.InitializeBinding || kind == workerchan.ImportPFX || kind == workerchan.Bind {
			l.t.Fatalf("the host was offered %s: %v", kind, l.worker.Trace)
		}
	}
	if n := len(l.worker.LDAPSState().NTDS); n != 0 {
		l.t.Fatalf("the NTDS store holds %d entries", n)
	}
}

// initializeOperations are the initialize_binding operations the host was
// offered, as the server journalled them.
func (l *ldapsInit) initializeOperations() []workerchan.Operation {
	l.t.Helper()
	rows, err := l.app.DB.SQL().QueryContext(l.ctx, `SELECT operation FROM worker_operations WHERE json_extract(operation,'$.kind')=?`, workerchan.InitializeBinding)
	backupOK(l.t, err)
	defer rows.Close()
	var out []workerchan.Operation
	for rows.Next() {
		var raw string
		backupOK(l.t, rows.Scan(&raw))
		var o workerchan.Operation
		backupOK(l.t, json.Unmarshal([]byte(raw), &o))
		out = append(out, o)
	}
	return out
}

func (l *ldapsInit) observations(deployment string) []store.Observation {
	l.t.Helper()
	obs, err := store.ListObservations(l.ctx, l.app.DB.SQL(), deployment)
	backupOK(l.t, err)
	return obs
}

// runToTheProbe runs the started job until this server probed the DC.
func (l *ldapsInit) runToTheProbe(job, deployment string) {
	l.t.Helper()
	l.run(func() bool { return len(l.observations(deployment)) > 0 || settled(l.jobState(job)) })
}

// wantPinnedNotVerified: the binding is pinned to fp on the host, and since
// this server could not observe it on the wire, nothing says verified.
func (l *ldapsInit) wantPinnedNotVerified(c *client, deployment, fp string) {
	l.t.Helper()
	if got := l.worker.LDAPSState().NTDS; len(got) != 1 || got[0] != fp {
		l.t.Fatalf("NTDS store: %v, want exactly %s", got, fp)
	}
	obs := l.observations(deployment)
	if len(obs) == 0 {
		l.t.Fatalf("the server never probed the DC\n%s", l.jobs())
	}
	for _, o := range obs {
		if o.FingerprintMatch || o.Host != ldapsDC || o.Port != 636 {
			l.t.Fatalf("observation of an unreachable DC: %+v", o)
		}
	}
	view := c.must(200, "GET", "/api/v1/deployments/"+deployment, nil)
	if view["verifiedAt"] != nil || view["stage"] == "verified" || view["state"] == "succeeded" {
		l.t.Fatalf("a binding nobody observed is shown verified: %v", view)
	}
	for _, p := range objects(view["bindings"]) {
		if p["state"] == store.BindVerified {
			l.t.Fatalf("place verified without an observation: %v", p)
		}
	}
}

func otherFingerprint(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

// first_activation: the NTDS store is empty, nothing is served and nothing in
// the machine store could be selected. The job imports the approved version
// (the host does not hold it), pins it into the empty store, and probes; an
// existing standing approval of the certificate is never used for it.
func TestLDAPSFirstActivationOverTheAPI(t *testing.T) {
	l := ldapsInitSetup(t)
	c := l.admin()
	standing := l.standing(c, 60, "renew")

	view := l.preflight(c, l.version.ID)
	as, _ := view["assessment"].(map[string]any)
	if view["status"] != "observed" || as["state"] != "first_activation" || as["needsImport"] != true || as["localConsent"] != true ||
		view["stale"] != false || view["superseded"] != false {
		t.Fatalf("preflight: %v", view)
	}
	facts, _ := view["facts"].(map[string]any)
	if probe, _ := facts["probe"].(map[string]any); probe["outcome"] != workerchan.ProbeClosedWithoutCertificate {
		t.Fatalf("facts: %v", facts)
	}
	l.wantNothingWritten()
	in := offerOf(t, view)
	if in["mode"] != "first_activation" || in["baseline"] != "" || in["versionId"] != l.version.ID {
		t.Fatalf("offer: %v", in)
	}

	p := c.must(200, "POST", l.path+"/initialization/preview", in)
	eps := objects(p["endpoints"])
	if p["ready"] != true || p["needsImport"] != true || p["target"] != l.version.Fingerprint || p["pins"] != l.version.Fingerprint ||
		len(eps) != 1 || eps[0]["host"] != ldapsDC || eps[0]["port"] != float64(636) {
		t.Fatalf("preview: %v", p)
	}
	l.wantNothingWritten()
	if n := l.initializationApprovals(); len(n) != 0 {
		t.Fatalf("the preview gave an approval: %v", n)
	}

	request := with(startBody(in, "first LDAPS certificate of the DC"), "requestKey", "first-activation")
	started := c.must(201, "POST", l.path+"/initialization", request)
	job, _ := started["job"].(map[string]any)
	dep, _ := started["deployment"].(map[string]any)
	if job["kind"] != "initialize_binding" || started["approvalId"] == id(l.world, standing) || job["approvalId"] != started["approvalId"] {
		t.Fatalf("started: %v", started)
	}
	// If the first response was lost, the operator needs the existing job.
	// A repeated start cannot create another approval or run another setup.
	repeated := c.must(409, "POST", l.path+"/initialization", request)
	message := str(repeated["error"])
	if !strings.Contains(message, str(job["id"])) || strings.Contains(strings.ToLower(message), "preflight again") {
		t.Fatalf("repeated start should point to the existing job: %s", message)
	}
	if n := l.initializationApprovals(); n[approval.StateUsed] != 1 || len(n) != 1 {
		t.Fatalf("approvals of the first setup: %v", n)
	}
	l.runToTheProbe(str(job["id"]), str(dep["id"]))
	if l.worker.Writes[workerchan.ImportPFX] != 1 || l.worker.Writes[workerchan.InitializeBinding] != 1 || l.worker.Writes[workerchan.Bind] != 0 {
		t.Fatalf("writes: %v (trace %v)", l.worker.Writes, l.worker.Trace)
	}
	ops := l.initializeOperations()
	if len(ops) != 1 || ops[0].Initialize != workerchan.InitializeFirstActivation || ops[0].Previous == nil || *ops[0].Previous != "" ||
		ops[0].Fingerprint != l.version.Fingerprint {
		t.Fatalf("initialize operations: %+v", ops)
	}
	l.wantPinnedNotVerified(c, str(dep["id"]), l.version.Fingerprint)

	// The preflight was spent by the write that followed it: it starts
	// nothing a second time, and the standing approval stayed as it was.
	out := c.must(409, "POST", l.path+"/initialization", startBody(in, "again"))
	if !strings.Contains(str(out["error"]), "superseded") && !strings.Contains(str(out["error"]), "managed") {
		t.Fatalf("a second start: %v", out)
	}
	for _, a := range objects(c.must(200, "GET", "/api/v1/approvals", nil)["approvals"]) {
		if a["id"] == id(l.world, standing) && a["state"] != approval.StateActive {
			t.Fatalf("the standing approval changed: %v", a)
		}
	}
}

// adopt_served: Windows already serves a leaf of LocalMachine\My on 636 with
// an empty NTDS store, and that leaf is the version. The job pins exactly that
// leaf (previous == pinned == served), imports nothing and changes no key. A
// served leaf that is not the version is never adopted, and the operator
// cannot switch the target by naming another mode or baseline.
func TestLDAPSAdoptServedOverTheAPI(t *testing.T) {
	l := ldapsInitSetup(t)
	c := l.admin()
	served := l.version.Fingerprint

	// Served is another leaf: nothing to adopt for this version.
	other := otherFingerprint("served by someone else")
	l.worker.UpdateLDAPS(func(m *workerdouble.LDAPS) {
		m.Selected, m.Leaves[other] = other, workerdouble.EligibleLeaf(other, false)
	})
	view := l.preflight(c, l.version.ID)
	if as, _ := view["assessment"].(map[string]any); as["state"] != "pin_current" || offerOf(t, view)["mode"] != "pin_current" {
		t.Fatalf("a served leaf other than the version: %v", view)
	}
	forged := map[string]any{"preflight": view["preflight"], "versionId": l.version.ID, "mode": "adopt_served", "baseline": other}
	l.wantBlocked(c, forged, "established pin_current")
	l.wantBlocked(c, with(forged, "baseline", served), "")
	c.must(400, "POST", l.path+"/initialization/preview", with(forged, "mode", "first_activation"))

	if n := l.initializationApprovals(); len(n) != 0 {
		t.Fatalf("approvals for a different served certificate: %v", n)
	}
	l.wantNothingWritten()

	// Served is the version.
	l.worker.UpdateLDAPS(func(m *workerdouble.LDAPS) {
		delete(m.Leaves, other)
		m.Selected, m.Leaves[served] = served, workerdouble.EligibleLeaf(served, false)
	})
	view = l.preflight(c, l.version.ID)
	in := offerOf(t, view)
	if as, _ := view["assessment"].(map[string]any); as["state"] != "adopt_served" || as["needsImport"] != false || in["baseline"] != served {
		t.Fatalf("adoption preflight: %v", view)
	}
	// The intent is explicit: what the preflight established, nothing else.
	l.wantBlocked(c, with(with(in, "mode", "first_activation"), "baseline", ""), "established adopt_served")
	p := c.must(200, "POST", l.path+"/initialization/preview", in)
	if p["ready"] != true || p["needsImport"] != false || p["pins"] != served {
		t.Fatalf("preview: %v", p)
	}
	started := c.must(201, "POST", l.path+"/initialization", startBody(in, "pin what the DC serves"))
	job, _ := started["job"].(map[string]any)
	dep, _ := started["deployment"].(map[string]any)
	l.runToTheProbe(str(job["id"]), str(dep["id"]))
	for _, kind := range l.worker.Trace {
		if kind == workerchan.ImportPFX || kind == workerchan.Bind {
			t.Fatalf("an adoption was offered %s: %v", kind, l.worker.Trace)
		}
	}
	ops := l.initializeOperations()
	if len(ops) != 1 || ops[0].Initialize != workerchan.InitializeAdoptServed || ops[0].Previous == nil || *ops[0].Previous != served ||
		ops[0].Fingerprint != served || l.worker.Writes[workerchan.InitializeBinding] != 1 {
		t.Fatalf("initialize operations: %+v, writes %v", ops, l.worker.Writes)
	}
	l.wantPinnedNotVerified(c, str(dep["id"]), served)
}

// Everything that must stop a first setup stops it before anything reaches
// the host and before an approval is given: missing rights, an old agent, no
// local consent, no eligible state, an unclear selection, a host that only
// inspects, a hold, a stale or superseded preflight, and a confirmation that
// is not fresh.
func TestLDAPSFirstSetupRefusals(t *testing.T) {
	l := ldapsInitSetup(t)
	c := l.admin()
	operator, viewer := l.user("operator"), l.user("viewer")

	// An old agent: nothing is queued.
	l.worker.PayloadVersion = "1.1.23"
	_, status, err := l.worker.Poll(l.ctx)
	wantWorkerStatus(t, 204, status, err)
	out := c.must(409, "POST", l.path+"/preflights", map[string]any{"versionId": l.version.ID})
	l.expectCause(out["cause"], "binding_initialize_agent_unsupported", "warning")
	l.worker.PayloadVersion = "1.1.31"
	_, status, err = l.worker.Poll(l.ctx)
	wantWorkerStatus(t, 204, status, err)

	// No local consent: the preflight says so, the start refuses with the cause.
	l.worker.UpdateLDAPS(func(m *workerdouble.LDAPS) { m.Consent = false })
	view := l.preflight(c, l.version.ID)
	if as, _ := view["assessment"].(map[string]any); as["localConsent"] != false {
		t.Fatalf("consent: %v", view)
	}
	in := offerOf(t, view)
	l.wantBlocked(c, in, "worker_initialize_consent_required")
	l.worker.UpdateLDAPS(func(m *workerdouble.LDAPS) { m.Consent = true })

	// Rights: a global administrator only.
	view = l.preflight(c, l.version.ID)
	in = offerOf(t, view)
	operator.must(403, "POST", l.path+"/preflights", map[string]any{"versionId": l.version.ID})
	viewer.must(200, "GET", l.path+"/preflights/"+str(view["jobId"]), nil)
	for _, u := range []*client{operator, viewer} {
		u.must(403, "POST", l.path+"/initialization/preview", in)
		u.must(403, "POST", l.path+"/initialization", startBody(in, "not mine"))
	}

	// Where VERNIMP asks every time, an old request to use the session is no
	// confirmation.
	l.askAgain("always")
	c.must(400, "POST", l.path+"/initialization", with(with(in, "reason", "session"), "confirmWithSession", true))
	c.must(403, "POST", l.path+"/initialization", with(with(in, "reason", "wrong"), "password", "not the password"))
	c.must(400, "POST", l.path+"/initialization", startBody(with(in, "reason", ""), ""))

	// Holds and modes.
	c.must(204, "PUT", "/api/v1/consumers/"+l.consumer+"/paused", map[string]any{"paused": true})
	l.wantBlocked(c, in, "is paused")
	c.must(204, "PUT", "/api/v1/consumers/"+l.consumer+"/paused", map[string]any{"paused": false})
	c.must(200, "POST", "/api/v1/hosts/"+l.worker.ID+"/mode", map[string]string{"mode": "inspect"})
	l.wantBlocked(c, in, "only inspects")
	c.must(200, "POST", "/api/v1/hosts/"+l.worker.ID+"/mode", map[string]string{"mode": "deliver"})

	// A wrong target: a version this preflight did not evaluate.
	c.must(400, "POST", l.path+"/initialization/preview", with(in, "versionId", "ver_none"))

	// Changed before the confirmation: a newer preflight shows candidates in
	// the machine store. The reviewed one starts nothing, the new one offers
	// nothing.
	candidate := otherFingerprint("a certificate Windows could select")
	l.worker.UpdateLDAPS(func(m *workerdouble.LDAPS) { m.Leaves[candidate] = workerdouble.EligibleLeaf(candidate, false) })
	newer := l.preflight(c, l.version.ID)
	if as, _ := newer["assessment"].(map[string]any); as["reason"] != workerchan.ReasonCandidatesPresent || newer["offer"] != nil {
		t.Fatalf("changed host: %v", newer)
	}
	l.wantBlocked(c, in, "is newer")
	l.wantBlocked(c, with(in, "preflight", newer["preflight"]), workerchan.ReasonCandidatesPresent)
	l.worker.UpdateLDAPS(func(m *workerdouble.LDAPS) { delete(m.Leaves, candidate) })

	// An unclear selection: two entries in the NTDS store.
	l.worker.UpdateLDAPS(func(m *workerdouble.LDAPS) { m.NTDS = []string{otherFingerprint("a"), otherFingerprint("b")} })
	unclear := l.preflight(c, l.version.ID)
	if as, _ := unclear["assessment"].(map[string]any); as["reason"] != workerchan.ReasonStoreAmbiguous || unclear["offer"] != nil {
		t.Fatalf("unclear selection: %v", unclear)
	}
	l.wantBlocked(c, with(in, "preflight", unclear["preflight"]), workerchan.ReasonStoreAmbiguous)
	l.worker.UpdateLDAPS(func(m *workerdouble.LDAPS) { m.NTDS = nil })

	// Stale: older than an hour.
	view = l.preflight(c, l.version.ID)
	in = offerOf(t, view)
	l.clk.Advance(approval.InitializeObservationMaxAge + time.Minute)
	c = l.admin() // the session ended meanwhile
	stale := c.must(200, "GET", l.path+"/preflights/"+str(view["jobId"]), nil)
	if stale["stale"] != true || stale["offer"] != nil {
		t.Fatalf("stale preflight: %v", stale)
	}
	l.wantBlocked(c, in, "older than")

	if n := l.initializationApprovals(); len(n) != 0 {
		t.Fatalf("a refused first setup left approvals: %v", n)
	}
	l.wantNothingWritten()
}

// A first setup whose write was made but whose report was lost is read back,
// not written again; and a host that changed between the start and the job's
// own read is left alone.
func TestLDAPSFirstSetupInterruptedAndChanged(t *testing.T) {
	t.Run("lost report", func(t *testing.T) {
		l := ldapsInitSetup(t)
		c := l.admin()
		in := offerOf(t, l.preflight(c, l.version.ID))
		l.worker.Faults.DropReport = workerchan.InitializeBinding
		started := c.must(201, "POST", l.path+"/initialization", startBody(in, "first setup"))
		job, _ := started["job"].(map[string]any)
		dep, _ := started["deployment"].(map[string]any)
		l.run(func() bool { return l.worker.Writes[workerchan.InitializeBinding] == 1 })
		l.worker.Faults = workerdouble.Faults{}
		l.runToTheProbe(str(job["id"]), str(dep["id"]))
		if l.worker.Writes[workerchan.InitializeBinding] != 1 || l.worker.Writes[workerchan.ImportPFX] != 1 {
			t.Fatalf("a lost report was answered by a second write: %v", l.worker.Writes)
		}
		l.wantPinnedNotVerified(c, str(dep["id"]), l.version.Fingerprint)
	})
	t.Run("changed after the start", func(t *testing.T) {
		l := ldapsInitSetup(t)
		c := l.admin()
		in := offerOf(t, l.preflight(c, l.version.ID))
		started := c.must(201, "POST", l.path+"/initialization", startBody(in, "first setup"))
		job, _ := started["job"].(map[string]any)
		other := otherFingerprint("selected meanwhile")
		l.worker.UpdateLDAPS(func(m *workerdouble.LDAPS) {
			m.Selected, m.Leaves[other] = other, workerdouble.EligibleLeaf(other, false)
		})
		l.run(func() bool { return settled(l.jobState(str(job["id"]))) })
		if st := l.jobState(str(job["id"])); st == engine.JobSucceeded {
			t.Fatalf("the job succeeded on a changed host\n%s", l.jobs())
		}
		l.wantNothingWritten()
		if obs := l.observations(str(started["deployment"].(map[string]any)["id"])); len(obs) != 0 {
			t.Fatalf("a first setup that wrote nothing was probed as if done: %+v", obs)
		}
	})
}

// An ordinary delivery never sets up a binding: with the NTDS store empty it
// reads once, parks with that reason and offers the host neither a preflight
// nor an initialization, nor the key.
func TestLDAPSOrdinaryDeliveryNeverInitializes(t *testing.T) {
	l := ldapsInitSetup(t)
	c := l.admin()
	from := len(l.worker.Trace)
	c.must(202, "POST", "/api/v1/consumers/"+l.consumer+"/deploy", map[string]any{"bindingId": l.binding})
	l.run(l.ended)
	j, err := l.app.Engine.Job(l.ctx, l.dep().JobID)
	backupOK(t, err)
	if j.State != engine.JobNeedsAttention || j.CauseCode != "binding_ldaps_store_empty" {
		t.Fatalf("ordinary delivery: %s %s\n%s", j.State, j.CauseCode, l.jobs())
	}
	for _, kind := range l.worker.Trace[from:] {
		if kind != workerchan.Inventory {
			t.Fatalf("an ordinary delivery offered %s: %v", kind, l.worker.Trace[from:])
		}
	}
	l.wantNothingWritten()
}

// ldapsInitializationRoutes are the routes of the first setup of a binding.
var ldapsInitializationRoutes = []string{
	"POST /api/v1/consumers/{id}/bindings/{bindingId}/preflights",
	"GET /api/v1/consumers/{id}/bindings/{bindingId}/preflights/{jobId}",
	"POST /api/v1/consumers/{id}/bindings/{bindingId}/initialization/preview",
	"POST /api/v1/consumers/{id}/bindings/{bindingId}/initialization/reauth",
	"POST /api/v1/consumers/{id}/bindings/{bindingId}/initialization",
}

// exerciseLDAPSInitialization runs one first setup confirmed by a Microsoft
// administrator's fresh sign-in: every route of the first setup succeeds.
func exerciseLDAPSInitialization(t *testing.T) *ldapsInit {
	t.Helper()
	l := ldapsInitSetup(t)
	d := activateDirectory(l.world)
	external, _ := l.directorySignIn(d, entradouble.Admin)
	in := offerOf(t, l.preflight(external, l.version.ID))
	external.must(200, "POST", l.path+"/initialization/preview", in)
	body := with(in, "reason", "first LDAPS certificate of the DC")
	// A Microsoft user confirms with a fresh sign-in, never with a password.
	external.must(400, "POST", l.path+"/initialization", with(body, "password", adminPassword))
	reauthID, _ := confirm(l.world, d, external, l.path+"/initialization/reauth", body, entradouble.Admin)
	// The sign-in confirms exactly this request: another reason is another one.
	external.must(403, "POST", l.path+"/initialization", with(with(body, "reason", "something else"), "reauthId", reauthID))
	started := external.must(201, "POST", l.path+"/initialization", with(body, "reauthId", reauthID))
	if job, _ := started["job"].(map[string]any); job["kind"] != "initialize_binding" {
		t.Fatalf("started: %v", started)
	}
	return l
}

func TestLDAPSFirstSetupConfirmedByAMicrosoftSignIn(t *testing.T) {
	l := exerciseLDAPSInitialization(t)
	for _, key := range ldapsInitializationRoutes {
		if !l.exercised[key] {
			t.Errorf("%s did not succeed", key)
		}
	}
}
