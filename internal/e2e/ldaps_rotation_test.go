package e2e_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"

	"math/big"

	"net/netip"
	"strconv"
	"strings"

	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// Ordinary LDAPS rotation on a domain controller whose NTDS store already
// selects exactly one leaf (X). A delivery of a new leaf Y for the same
// controller runs the regular delivery path, never a first setup: plan read,
// a second read of the live selection in the import step right before the key
// leaves, one import, one bind from X to Y, read-back, and the server's own TLS
// probe of the controller's LDAPS port.
//
// The real adapter must first plan TCP 636 for the controller. Only the test
// registry substitutes the ephemeral port of the double's live TLS listener.

const rotDC = "agent.lab.example.test"

// rotResolver resolves the controller's name, and nothing else, to addr.
type rotResolver struct {
	addr         netip.Addr
	asked, other atomic.Int32
}

func (r *rotResolver) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	if host != rotDC {
		r.other.Add(1)
		return nil, errors.New("the rotation test resolves only the domain controller's name")
	}
	r.asked.Add(1)
	return []netip.Addr{r.addr}, nil
}

type rotationAdapter struct {
	*hostagent.Adapter
	port int
}

func (a *rotationAdapter) Plan(ctx context.Context, target adapters.Target, request adapters.Request, bindings []adapters.Binding) (adapters.Plan, error) {
	plan, err := a.Adapter.Plan(ctx, target, request, bindings)
	if err != nil {
		return plan, err
	}
	if len(plan.Places) != 1 || plan.Places[0].Endpoint == nil || *plan.Places[0].Endpoint != (adapters.Endpoint{Host: rotDC, Port: 636, SNI: rotDC}) {
		return adapters.Plan{}, errors.New("expected exactly one LDAPS endpoint on the controller's name and port 636")
	}
	plan.Places[0].Endpoint.Port = a.port
	return plan, nil
}

// rotLeaf is a synthetic controller leaf, generated now, signed by a fresh
// test-only issuer. It carries the controller's name and server
// authentication, as a leaf in the NTDS store does.
func rotLeaf(t *testing.T, now time.Time, label string) tls.Certificate {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	backupOK(t, err)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "rotation test issuer " + label},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	backupOK(t, err)
	ca, err := x509.ParseCertificate(caDER)
	backupOK(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	backupOK(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: rotDC},
		DNSNames: []string{rotDC}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(60 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &key.PublicKey, caKey)
	backupOK(t, err)
	leaf, err := x509.ParseCertificate(der)
	backupOK(t, err)
	return tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: key, Leaf: leaf}
}

type rotation struct {
	*workerDelivery
	place    adapters.Binding
	x        string // fingerprint of the baseline selection
	resolver *rotResolver

	grant string // the standing approval of a production rotation
}

// rotSetup is a host in deliver mode with one LDAPS pairing whose NTDS store
// selects X, the LDAPS port of the controller, and, for production, a standing
// approval of delivery for that one pairing.
func rotSetup(t *testing.T, production bool) *rotation {
	t.Helper()
	place := ldapsFor(rotDC)
	w := workerSetupBinding(t, production, place)
	x := rotLeaf(t, w.clk.Now(), "baseline")
	w.worker.Seed(place, x)
	r := &rotation{workerDelivery: w, place: place, x: pki.Fingerprint(x.Leaf)}
	w.app.Deployer.Adapters = adapters.NewRegistry(&rotationAdapter{Adapter: hostagent.New(), port: w.probePort})
	r.resolver = &rotResolver{addr: netip.MustParseAddr(w.worker.Source)}
	guard := *w.app.Deployer.Guard // keeps the world's loopback seam as it is
	guard.Resolver = r.resolver
	w.app.Deployer.Guard = &guard
	if production {
		r.grant = id(w.world, w.standing(w.admin(), 90, approval.ActionDeliver))
	}
	return r
}

// rotOp is one operation offered to the host, as the channel recorded it.
type rotOp struct {
	workerchan.Operation
	key, state, status, result string
	prefix                     string
	index                      int
	leased                     bool
}

func (r *rotation) ops() []rotOp {
	r.t.Helper()
	rows, err := r.app.DB.SQL().Query(`SELECT call_key,operation,state,reported_status,result,lease<>'' FROM worker_operations WHERE host_id=? ORDER BY rowid`, r.worker.ID)
	backupOK(r.t, err)
	defer rows.Close()
	var out []rotOp
	for rows.Next() {
		var o rotOp
		var raw string
		backupOK(r.t, rows.Scan(&o.key, &raw, &o.state, &o.status, &o.result, &o.leased))
		if err := json.Unmarshal([]byte(raw), &o.Operation); err != nil {
			r.t.Fatalf("decode operation: %v", err)
		}
		// call key: <job>/<step>/<attempt...>/<index>/<suffix>; the prefix is the step attempt.
		parts := strings.Split(o.key, "/")
		if len(parts) == 7 {
			o.prefix = strings.Join(parts[:5], "/")
			o.index, _ = strconv.Atoi(parts[5])
		}
		out = append(out, o)
	}
	backupOK(r.t, rows.Err())
	return out
}

func (r *rotation) dumpOps() string {
	var b strings.Builder
	for i, o := range r.ops() {
		prev := "<nil>"
		if o.Previous != nil {
			prev = *o.Previous
		}
		b.WriteString(strings.Join([]string{"#" + strconv.Itoa(i), o.Kind, "fp=" + rotShort(o.Fingerprint), "prev=" + rotShort(prev),
			"bindings=" + strconv.Itoa(len(o.Bindings)), "state=" + o.state, "status=" + o.status, "key=" + o.key}, " "))
		b.WriteString("\n")
	}
	return b.String()
}

func rotShort(fp string) string {
	if len(fp) > 12 {
		return fp[:12]
	}
	return fp
}

// selection is what an inventory reported for the LDAPS place.
func (r *rotation) selection(o rotOp) []string {
	r.t.Helper()
	var inv workerchan.InventoryResult
	if err := json.Unmarshal([]byte(o.result), &inv); err != nil {
		r.t.Fatalf("inventory result %q: %v", o.result, err)
	}
	var out []string
	want := r.place.Key()
	for _, s := range inv.Bindings {
		if (adapters.Binding{Kind: s.Binding.Kind, Params: s.Binding.Params}).Key() == want {
			out = append(out, s.Fingerprint)
		}
	}
	return out
}

// namesOnlyLDAPS: an inventory for fingerprint fp that names exactly the
// controller's LDAPS place.
func (r *rotation) namesOnlyLDAPS(o rotOp, fp string) bool {
	return o.Kind == workerchan.Inventory && o.Fingerprint == fp && len(o.Bindings) == 1 &&
		o.Bindings[0].Kind == workerchan.LDAPSBinding && len(o.Bindings[0].Params) == 1 && o.Bindings[0].Params["dc_fqdn"] == rotDC
}

// noFirstSetup fails when anything of a first setup appeared: an operation, a
// job or an approval.
func (r *rotation) noFirstSetup() {
	r.t.Helper()
	for _, o := range r.ops() {
		if o.Kind == workerchan.PreflightBinding || o.Kind == workerchan.InitializeBinding || o.Kind == workerchan.RemoveOld {
			r.t.Fatalf("the rotation offered %s:\n%s", o.Kind, r.dumpOps())
		}
	}
	var jobs, approvals int
	backupOK(r.t, r.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM jobs WHERE json_extract(params,'$.action')=?`, approval.ActionInitializeBinding).Scan(&jobs))
	backupOK(r.t, r.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM approvals WHERE action=? OR actions LIKE ?`, approval.ActionInitializeBinding, "%"+approval.ActionInitializeBinding+"%").Scan(&approvals))
	if jobs != 0 || approvals != 0 {
		r.t.Fatalf("a first setup was started: %d jobs, %d approvals", jobs, approvals)
	}
}

// wantGrant: a production delivery acts under the standing approval; a lab one
// needs none.
func (r *rotation) wantGrant(jobID string) {
	r.t.Helper()
	j, err := r.app.Engine.Job(r.ctx, jobID)
	backupOK(r.t, err)
	if j.ApprovalID != r.grant {
		r.t.Fatalf("delivery approval %q, want %q", j.ApprovalID, r.grant)
	}
	var state string
	if r.grant != "" {
		backupOK(r.t, r.app.DB.SQL().QueryRow(`SELECT state FROM approvals WHERE id=?`, r.grant).Scan(&state))
		if state != "active" {
			r.t.Fatalf("the standing approval is %s", state)
		}
	}
}

func (r *rotation) oneVersion() store.Version {
	r.t.Helper()
	versions, err := store.ListVersions(r.ctx, r.app.DB.SQL(), r.certID)
	backupOK(r.t, err)
	if len(versions) != 1 {
		r.t.Fatalf("%d versions issued, want exactly one", len(versions))
	}
	return versions[0]
}

func TestLDAPSRotationOnAnExistingNTDSSelection(t *testing.T) {
	for _, env := range []struct {
		name       string
		production bool
	}{{"lab", false}, {"production_standing_approval", true}} {
		t.Run(env.name, func(t *testing.T) {
			t.Run("rotates_and_verifies", func(t *testing.T) { rotRotates(t, env.production) })
			t.Run("parks_without_key_when_selection_changes", func(t *testing.T) { rotParks(t, env.production) })
		})
	}
}

func rotRotates(t *testing.T, production bool) {
	r := rotSetup(t, production)
	// The artifact is fetched a second time after the import: the channel
	// must refuse it (single use).
	r.worker.Faults.ReplayArtifact = true
	r.issue()
	r.run(r.ended)

	d := r.dep()
	y := r.oneVersion().Fingerprint
	if y == r.x || d.ObjectName != y {
		t.Fatalf("new leaf %s, baseline %s, delivery object %s", y, r.x, d.ObjectName)
	}
	if d.State != "succeeded" || d.Stage != "verified" || d.Imported.IsZero() || d.Bound.IsZero() || d.Verified.IsZero() {
		t.Fatalf("delivery: state=%s stage=%s failure=%s %v\n%s\n%s", d.State, d.Stage, d.FailureCode, d.FailureEvidence, r.dumpOps(), r.jobs())
	}
	r.noFirstSetup()

	// What the host was asked, in order.
	ops := r.ops()
	var imports, binds []int
	for i, o := range ops {
		switch o.Kind {
		case workerchan.ImportPFX:
			imports = append(imports, i)
		case workerchan.Bind:
			binds = append(binds, i)
		}
	}
	if len(imports) != 1 || len(binds) != 1 {
		t.Fatalf("%d imports and %d binds offered, want one each:\n%s", len(imports), len(binds), r.dumpOps())
	}
	imp := ops[imports[0]]
	if imp.Fingerprint != y || !imp.leased || imp.state != "reported" || imp.status != "ok" || imp.Binding != nil || len(imp.Bindings) != 0 {
		t.Fatalf("unexpected import:\n%s", r.dumpOps())
	}
	// The plan read: the first operation, naming Y and the LDAPS place,
	// answered with X as the only selection.
	if !r.namesOnlyLDAPS(ops[0], y) || ops[0].status != "ok" {
		t.Fatalf("the first operation is not the plan read of the LDAPS place:\n%s", r.dumpOps())
	}
	if got := r.selection(ops[0]); len(got) != 1 || got[0] != r.x {
		t.Fatalf("plan read selection %v, want only %s", got, r.x)
	}
	// The second, current read: in the import's own step attempt, right
	// before it, after the plan read, answered ok with X still selected.
	if imports[0] < 2 {
		t.Fatalf("missing checks before import:\n%s", r.dumpOps())
	}
	live := ops[imports[0]-1]
	if !r.namesOnlyLDAPS(live, y) || live.prefix == "" || live.prefix != imp.prefix ||
		live.index >= imp.index || live.prefix == ops[0].prefix || !live.leased || live.state != "reported" || live.status != "ok" {
		t.Fatalf("no current read of the LDAPS place in the import's step right before it:\n%s", r.dumpOps())
	}
	if got := r.selection(live); len(got) != 1 || got[0] != r.x {
		t.Fatalf("live read selection %v, want only %s", got, r.x)
	}
	// The bind changes exactly the LDAPS place from X to Y.
	bind := ops[binds[0]]
	if binds[0] < imports[0] || bind.Fingerprint != y || bind.Previous == nil || *bind.Previous != r.x || bind.Binding == nil ||
		bind.Binding.Kind != workerchan.LDAPSBinding || bind.Binding.Params["dc_fqdn"] != rotDC || bind.status != "ok" {
		t.Fatalf("unexpected bind:\n%s", r.dumpOps())
	}
	// After the bind the host is only read.
	for _, o := range ops[binds[0]+1:] {
		if o.Kind != workerchan.ReadBinding && o.Kind != workerchan.Inventory {
			t.Fatalf("after the bind the host was offered %s:\n%s", o.Kind, r.dumpOps())
		}
	}
	for _, o := range ops[:imports[0]] {
		if o.Kind != workerchan.Inventory {
			t.Fatalf("before the import the host was offered %s:\n%s", o.Kind, r.dumpOps())
		}
	}

	// The exact order: plan read; in the import step the current read,
	// the import and the managed-leaf read-back; in the bind step the
	// read-backs, the selection read, the bind, and the same reads again.
	want := []string{workerchan.Inventory,
		workerchan.Inventory, workerchan.ImportPFX, workerchan.Inventory,
		workerchan.Inventory, workerchan.ReadBinding, workerchan.Bind, workerchan.Inventory, workerchan.ReadBinding}
	got := make([]string, len(ops))
	for i, o := range ops {
		got[i] = o.Kind
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("operations %v, want %v:\n%s", got, want, r.dumpOps())
	}
	// The selection read before the bind sees X, the one after it Y.
	reads := map[int]string{5: r.x, 8: y}
	for i, fp := range reads {
		o := ops[i]
		var rr workerchan.ReadResult
		if o.Binding == nil || o.Binding.Kind != workerchan.LDAPSBinding || o.Binding.Params["dc_fqdn"] != rotDC ||
			json.Unmarshal([]byte(o.result), &rr) != nil || rr.Fingerprint == nil || *rr.Fingerprint != fp {
			t.Fatalf("read_binding #%d: %+v result %s, want %s", i, o.Binding, o.result, fp)
		}
	}

	// The host: one import, one bind, the artifact refused a second time.
	if r.worker.Writes[workerchan.ImportPFX] != 1 || r.worker.Writes[workerchan.Bind] != 1 || r.worker.ReplayStatus != 409 {
		t.Fatalf("host writes %v, artifact replay %d", r.worker.Writes, r.worker.ReplayStatus)
	}
	if !r.worker.Stored(y) {
		t.Fatal("the host does not hold Y with its key")
	}

	// The recorded plan and read-back of the place.
	places, err := store.ListDeploymentBindings(r.ctx, r.app.DB.SQL(), d.ID)
	backupOK(t, err)
	wantEP := store.Endpoint{Host: rotDC, Port: r.probePort, SNI: rotDC}
	if len(places) != 1 || places[0].Kind != workerchan.LDAPSBinding || places[0].ReplacesFingerprint != r.x || places[0].Replaces != r.x ||
		len(places[0].Previous) != 1 || places[0].Previous[0] != r.x || places[0].ConfiguredFP != y ||
		len(places[0].Endpoints) != 1 || places[0].Endpoints[0] != wantEP {
		t.Fatalf("place: %+v", places)
	}

	// The server's live observation of the listener, through the controller's
	// name only, with trust reported on its own.
	if r.resolver.asked.Load() == 0 || r.resolver.other.Load() != 0 {
		t.Fatalf("probe: resolved %d (other names %d)", r.resolver.asked.Load(), r.resolver.other.Load())
	}
	view := r.get("/api/v1/deployments/" + d.ID)
	r.expect(view, "stage", "verified")
	eps := objects(view["endpoints"])
	if len(eps) != 1 {
		t.Fatalf("endpoints in the console: %v", view["endpoints"])
	}
	ep := eps[0]
	if ep["host"] != rotDC || ep["port"] != float64(r.probePort) || ep["sni"] != rotDC {
		t.Fatalf("endpoint: %v", ep)
	}
	r.expect(ep, "fingerprintMatch", true)
	r.expect(ep, "nameMatch", true)
	r.expect(ep, "chainResult", "trusted")
	r.expect(ep, "servedFingerprint", y)
	r.expect(ep, "configuredFingerprint", y)
	r.wantGrant(d.JobID)
}

// The selection changes between the plan read and the import: the current
// read in the import step finds Z, neither X (planned) nor Y. The delivery
// parks before the import; the host is never offered the key, nothing is
// written, nothing is reissued, and no first setup is started.
func rotParks(t *testing.T, production bool) {
	r := rotSetup(t, production)
	z := rotLeaf(t, r.clk.Now(), "changed")
	zfp := pki.Fingerprint(z.Leaf)
	r.issue()
	flipped := false
	r.run(func() bool {
		// After the host answered the plan read, an administrator selects
		// another certificate on the controller.
		if !flipped && countKind(r.workerDelivery, 0, workerchan.Inventory) == 1 {
			r.worker.Seed(r.place, z)
			flipped = true
		}
		return r.ended()
	})
	if !flipped {
		t.Fatal("the plan read never came")
	}

	d := r.dep()
	y := r.oneVersion().Fingerprint
	j, err := r.app.Engine.Job(r.ctx, d.JobID)
	backupOK(t, err)
	if j.State != engine.JobNeedsAttention || j.CauseCode != cause.AgentBindingPreviousMismatch {
		t.Fatalf("delivery job: state=%s cause=%s\n%s", j.State, j.CauseCode, r.dumpOps())
	}
	if d.Stage == "bound" || d.Stage == "verified" || !d.Imported.IsZero() || !d.Bound.IsZero() || !d.Verified.IsZero() {
		t.Fatalf("delivery: %+v", d)
	}
	r.noFirstSetup()

	ops := r.ops()
	if len(ops) != 2 || !r.namesOnlyLDAPS(ops[0], y) || !r.namesOnlyLDAPS(ops[1], y) || ops[0].prefix == ops[1].prefix {
		t.Fatalf("want exactly the plan read and the current read, in different steps:\n%s", r.dumpOps())
	}
	if got := r.selection(ops[0]); len(got) != 1 || got[0] != r.x {
		t.Fatalf("plan read %v, want %s", got, r.x)
	}
	if got := r.selection(ops[1]); len(got) != 1 || got[0] != zfp || ops[1].status != "ok" {
		t.Fatalf("current read %v (%s), want %s", got, ops[1].status, zfp)
	}
	// No key left: no import was offered, leased or fetched.
	for kind, n := range r.worker.Writes {
		if n != 0 {
			t.Fatalf("the host received %d %s writes", n, kind)
		}
	}
	for _, k := range r.worker.Trace {
		if k != workerchan.Inventory {
			t.Fatalf("the host was offered %s: %v", k, r.worker.Trace)
		}
	}
	if r.worker.Stored(y) {
		t.Fatal("the host holds Y")
	}
	var artifacts int
	backupOK(t, r.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM worker_operations WHERE artifact_digest IS NOT NULL OR password_secret_id IS NOT NULL`).Scan(&artifacts))
	if artifacts != 0 {
		t.Fatalf("%d operations carry an artifact", artifacts)
	}
	places, err := store.ListDeploymentBindings(r.ctx, r.app.DB.SQL(), d.ID)
	backupOK(t, err)
	if len(places) != 1 || places[0].ReplacesFingerprint != r.x || places[0].State == store.BindBound || places[0].ConfiguredFP == y {
		t.Fatalf("place: %+v", places)
	}
	ev := d.FailureEvidence
	if ev["planned"] != r.x || ev["served"] != zfp {
		t.Fatalf("evidence: %v", ev)
	}
	if open, condition := openAlerts(r.workerDelivery); open != 1 {
		t.Fatalf("%d open alerts (%q), want one", open, condition)
	}
	view := r.get("/api/v1/deployments/" + d.ID)
	r.expectCause(view["failure"], cause.AgentBindingPreviousMismatch, "error")
	r.wantGrant(d.JobID)
}
