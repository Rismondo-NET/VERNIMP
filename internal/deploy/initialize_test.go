package deploy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/tlsprobe"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// The first setup of a binding, end to end on the real engine, the real
// approval service and the real probe, against a synthetic target: a place
// on a device that serves TLS on a loopback port and keeps, like a domain
// controller's NTDS store, at most one pinned certificate. Nothing here is a
// real host.

const (
	synthType = "synthinit"
	synthKind = "svc"
	synthName = "svc.lab.test"
)

type pendingInit struct {
	mode, pins string
	recovering bool
}

// synthPlace is the synthetic target. Writes follow a script, one entry per
// Initialize call; an empty script behaves like a correct agent.
type synthPlace struct {
	mu         sync.Mutex
	certs      map[string]tls.Certificate
	pinned     string // pinned in the place
	unpinned   string // served without a pin (picked on its own)
	candidates []string
	imported   map[string]bool
	consent    bool
	pending    *pendingInit
	// autoServe: an import makes the target serve the new leaf on its own.
	autoServe bool
	script    []string
	readErrs  []error
	reports   map[int]workerchan.FailureReason
	attempt   func() int
	ops       []string
	port      int
	// otherFP is what the place serves after "return-changed".
	otherFP string
}

func (p *synthPlace) op(name string) {
	p.ops = append(p.ops, name)
}

func (p *synthPlace) count(name string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, o := range p.ops {
		if o == name {
			n++
		}
	}
	return n
}

func (p *synthPlace) serving() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pinned != "" {
		return p.pinned
	}
	return p.unpinned
}

func (p *synthPlace) LastFailure(_ context.Context, _ string, attempt int, step, kind string) (workerchan.FailureReason, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if step != stepInitialize || kind != workerchan.InitializeBinding {
		return workerchan.FailureReason{}, fmt.Errorf("unexpected history %s %s", step, kind)
	}
	return p.reports[attempt], nil
}

type synthAdapter struct{ p *synthPlace }

func (synthAdapter) Manifest() adapters.Manifest {
	return adapters.Manifest{Type: synthType, BindingKinds: []adapters.BindingKind{{Kind: synthKind, Params: []string{"name"}, EndpointFromTarget: true, Initialization: true}},
		Capabilities: adapters.Capabilities{InProcess: true, CanRollback: true}}
}
func (synthAdapter) CheckBinding(adapters.Binding) error { return nil }
func (synthAdapter) Identity(context.Context, adapters.Target) (string, error) {
	return "synthetic-device", nil
}
func (synthAdapter) Inventory(context.Context, adapters.Target) (adapters.Inventory, error) {
	return adapters.Inventory{}, errors.New("not used")
}
func (synthAdapter) Plan(context.Context, adapters.Target, adapters.Request, []adapters.Binding) (adapters.Plan, error) {
	return adapters.Plan{}, errors.New("ordinary delivery must not run")
}
func (synthAdapter) Stage(_ context.Context, _ adapters.Target, r adapters.Request) (string, error) {
	return r.Fingerprint, nil
}
func (a synthAdapter) Import(_ context.Context, _ adapters.Target, r adapters.Request, _ string) error {
	a.p.mu.Lock()
	defer a.p.mu.Unlock()
	a.p.op("import")
	a.p.imported[r.Fingerprint] = true
	if a.p.autoServe && a.p.pinned == "" {
		a.p.unpinned = r.Fingerprint
	}
	return nil
}
func (synthAdapter) ChainPresent(context.Context, adapters.Target, adapters.Request) (bool, error) {
	return true, nil
}
func (synthAdapter) ImportChain(context.Context, adapters.Target, adapters.Request) error { return nil }
func (a synthAdapter) Bind(context.Context, adapters.Target, adapters.Binding, adapters.Change) error {
	a.p.mu.Lock()
	defer a.p.mu.Unlock()
	a.p.op("bind")
	return errors.New("an ordinary bind must not run")
}
func (a synthAdapter) ReadBack(_ context.Context, _ adapters.Target, name string, _ []adapters.Binding) (adapters.State, error) {
	a.p.mu.Lock()
	defer a.p.mu.Unlock()
	return adapters.State{ObjectExists: a.p.imported[name], ObjectFingerprint: name}, nil
}
func (a synthAdapter) Rollback(context.Context, adapters.Target, []adapters.Binding, map[string]adapters.Change) error {
	a.p.mu.Lock()
	defer a.p.mu.Unlock()
	a.p.op("rollback")
	return errors.New("a rollback must not run")
}

func (synthAdapter) InitializationKind(b adapters.Binding) bool { return b.Kind == synthKind }
func (a synthAdapter) InitializationEndpoint(adapters.Binding) (adapters.Endpoint, bool) {
	return adapters.Endpoint{Host: "127.0.0.1", Port: a.p.port, SNI: synthName}, true
}
func (a synthAdapter) CheckInitialization(context.Context, adapters.Target, adapters.Binding, adapters.Request, adapters.Initialization) error {
	return nil
}

func (a synthAdapter) ReadInitialization(_ context.Context, _ adapters.Target, b adapters.Binding, i adapters.Initialization) (adapters.InitializationFacts, error) {
	p := a.p
	p.mu.Lock()
	defer p.mu.Unlock()
	p.op("read")
	if len(p.readErrs) > 0 {
		err := p.readErrs[0]
		p.readErrs = p.readErrs[1:]
		if err != nil {
			return adapters.InitializationFacts{}, err
		}
	}
	f := adapters.InitializationFacts{Evidence: map[string]any{"binding": b.Key()}}
	switch {
	case p.pending != nil:
		f.Pending, f.PendingMode, f.PendingPins = true, p.pending.mode, p.pending.pins
		f.Reason, f.Settled = cause.InitializePending, true
	case p.pinned != "":
		if p.pinned == i.Pins() {
			f.Done = true
		} else {
			f.Reason, f.Settled = cause.InitializeAlreadySelected, true
		}
	case !p.consent:
		f.Reason, f.Settled = cause.InitializeConsentRequired, true
	case p.unpinned != "":
		if i.Target != p.unpinned {
			f.Reason, f.Settled = cause.PreflightServedNotTarget, true
		} else {
			f.Mode, f.Baseline = adapters.InitializeAdoptServed, p.unpinned
		}
	default:
		for _, c := range p.candidates {
			if c != i.Target || !p.imported[c] {
				f.Reason, f.Settled = cause.PreflightCandidatesPresent, true
				return f, nil
			}
		}
		f.Mode, f.NeedsImport = adapters.InitializeFirstActivation, !p.imported[i.Target]
	}
	return f, nil
}

func (a synthAdapter) Initialize(_ context.Context, _ adapters.Target, _ adapters.Binding, i adapters.Initialization) error {
	p := a.p
	p.mu.Lock()
	defer p.mu.Unlock()
	p.op("initialize")
	step := ""
	if len(p.script) > 0 {
		step, p.script = p.script[0], p.script[1:]
	}
	report := func(reason string) error {
		p.reports[p.attempt()] = workerchan.FailureReason{Reason: reason}
		return remote.Errorf(remote.Unknown, "the worker could not complete a typed operation; read back before repeating a change")
	}
	lost := remote.Errorf(remote.Unknown, "the worker lease outcome is unknown; read back before repeating a change")
	pin := func() {
		p.pinned, p.unpinned, p.pending = i.Pins(), "", nil
	}
	switch step {
	case "lost": // written, the answer lost
		pin()
		return lost
	case "lost-before": // never reached the target
		return lost
	case "interrupted": // intent recorded and entry written, then the lease ended
		p.pending = &pendingInit{mode: i.Mode, pins: i.Pins()}
		return lost
	case "revert": // not served: the agent removed its entry and showed it
		return report(cause.InitializeReverted)
	case "unproven": // the agent could not show that its entry is gone
		p.pending = &pendingInit{mode: i.Mode, pins: i.Pins(), recovering: true}
		return report(cause.InitializeRecoveryUnproven)
	case "return-same": // own entry removed, the place reads as approved, but the agent could not show it
		p.reports[p.attempt()] = workerchan.FailureReason{Reason: cause.InitializeReturnUnproven, Detail: "unknown"}
		return remote.Errorf(remote.Unknown, "the worker could not complete a typed operation; read back before repeating a change")
	case "return-changed": // own entry removed, something else is served now
		p.unpinned = p.otherFP
		p.reports[p.attempt()] = workerchan.FailureReason{Reason: cause.InitializeReturnUnproven, Detail: "changed"}
		return remote.Errorf(remote.Unknown, "the worker could not complete a typed operation; read back before repeating a change")
	case "write-failed":
		return report(cause.InitializeWriteFailed)
	case "prestate":
		return report(cause.InitializePrestateChanged)
	}
	// A correct agent: the same request resumes an unfinished setup.
	if p.pending != nil {
		if p.pending.mode != i.Mode || p.pending.pins != i.Pins() {
			return report(cause.InitializePending)
		}
		if p.pending.recovering {
			p.pending = nil
			return report(cause.InitializeReverted)
		}
	}
	pin()
	return nil
}

var (
	_ adapters.Adapter            = synthAdapter{}
	_ adapters.BindingInitializer = synthAdapter{}
)

type fakePreflights struct {
	mu   sync.Mutex
	byID map[string]approval.PreflightEvidence
}

func (f *fakePreflights) Preflight(_ context.Context, _ store.Querier, id string) (approval.PreflightEvidence, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.byID[id]
	if !ok {
		return e, approval.ErrNoPreflight
	}
	e.Params = maps.Clone(e.Params)
	return e, nil
}

type initWorld struct {
	t          *testing.T
	ctx        context.Context
	db         *store.DB
	clk        *clock.Fake
	eng        *engine.Engine
	d          *Deployer
	approvals  *approval.Service
	preflights *fakePreflights
	place      *synthPlace
	fp         map[string]string // name -> fingerprint
	lastJob    string
}

func testLeaf(t *testing.T, now time.Time, serial int64, eku ...x509.ExtKeyUsage) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: synthName}, DNSNames: []string{synthName},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour), ExtKeyUsage: eku, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, leaf
}

// newInitWorld stores, in the lab: a certificate with two versions ("served",
// which the place may serve unpinned, and "target"), a consumer on a device
// whose worker host is active and delivers, the binding of the place, and an
// administrator. The place serves TLS on a loopback port.
func newInitWorld(t *testing.T) *initWorld {
	t.Helper()
	ctx := t.Context()
	// A copy of the migrated empty schema: these cases do not test migrations.
	path := filepath.Join(t.TempDir(), "init.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	now := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	clk := clock.NewFake(now)
	aud := audit.New(db, clk)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng := engine.New(db, clk, aud, log)
	eng.Concurrency = 1 // each pass runs to its end inside Tick
	pf := &fakePreflights{byID: map[string]approval.PreflightEvidence{}}
	apv := &approval.Service{DB: db, Clock: clk, Audit: aud, Preflights: pf}
	w := &initWorld{t: t, ctx: ctx, db: db, clk: clk, eng: eng, approvals: apv, preflights: pf, fp: map[string]string{}}
	w.place = &synthPlace{certs: map[string]tls.Certificate{}, imported: map[string]bool{}, consent: true,
		reports: map[int]workerchan.FailureReason{}, attempt: w.attempt}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	w.place.port = ln.Addr().(*net.TCPAddr).Port
	srv := tls.NewListener(ln, &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		fp := w.place.serving()
		w.place.mu.Lock()
		defer w.place.mu.Unlock()
		if c, ok := w.place.certs[fp]; ok && fp != "" {
			return &c, nil
		}
		return nil, errors.New("nothing is served")
	}})
	go func() {
		for {
			c, err := srv.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = c.(*tls.Conn).Handshake()
				c.Close()
			}()
		}
	}()

	lab, err := netguard.ParseAddressList([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	w.d = &Deployer{DB: db, Clock: clk, Audit: aud, Log: log, Jobs: eng, Approvals: apv, Pauses: eng,
		Adapters:     adapters.NewRegistry(synthAdapter{w.place}),
		Environments: authz.Environments{LabDevices: lab, LoopbackForTests: true},
		Guard:        &netguard.Guard{}, Prober: &tlsprobe.Prober{Now: clk.Now, Timeout: 5 * time.Second},
		Local: w.place, initReports: w.place}
	eng.Register(KindInitialize, w.d.InitializationHandler())
	eng.Register(KindRollback, w.d.RollbackHandler())

	q := db.SQL()
	must := w.must
	must(store.CreateUser(ctx, q, store.User{ID: "admin", Username: "admin", Role: string(authz.Admin), Created: now}))
	must(store.CreateCAProfile(ctx, q, store.CAProfile{ID: "ca", Name: "Lab CA", Source: store.CASourceManual, Environment: store.EnvLab, Created: now}))
	must(store.CreateCertificate(ctx, q, store.Certificate{ID: "cert", Name: "svc", Names: []string{synthName}, CAProfileID: "ca",
		Environment: store.EnvLab, KeyPolicy: "ecdsa-p256", Created: now}))
	must(store.CreateConnectionProfile(ctx, q, store.ConnectionProfile{ID: "conn", Name: "device", Adapter: synthType, Host: "127.0.0.1",
		Port: w.place.port, Environment: store.EnvLab, AllowLoopback: true, Created: now}))
	must(store.CreateConsumer(ctx, q, store.Consumer{ID: "cons", Name: "device", Adapter: synthType, ConnectionProfileID: "conn", Environment: store.EnvLab, Created: now}))
	must(store.CreateBinding(ctx, q, store.Binding{ID: "bind", ConsumerID: "cons", ConnectionProfileID: "conn", CertificateID: "cert", Kind: synthKind,
		Params: map[string]string{"name": synthName}, Created: now}))
	_, err = q.ExecContext(ctx, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,connection_id,mode,expires_ms) VALUES(?,?,?,?,?,'active',?,?,?,'deliver',?)`,
		"host", synthName, "127.0.0.1", store.EnvLab, "ff", store.Ms(now), []byte{1}, "conn", store.Ms(now.Add(365*24*time.Hour)))
	must(err)
	for i, name := range []string{"served", "target", "other"} {
		eku := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		cert, leaf := testLeaf(t, now, int64(i+1), eku...)
		fp := pki.Fingerprint(leaf)
		w.fp[name] = fp
		w.place.certs[fp] = cert
		must(store.CreateVersion(ctx, q, store.Version{ID: "ver_" + name, CertificateID: "cert", OrderID: "order_" + name,
			LeafPEM: string(pki.EncodeCertificatesPEM(leaf)), KeySecretID: "key_" + name, Fingerprint: fp,
			NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter, Serial: strconv.Itoa(i + 1), Created: now}))
	}
	w.place.otherFP = w.fp["other"]
	return w
}

func (w *initWorld) must(err error) {
	w.t.Helper()
	if err != nil {
		w.t.Fatal(err)
	}
}

func (w *initWorld) attempt() int {
	if w.lastJob == "" {
		return 0
	}
	j, err := w.eng.Job(context.WithoutCancel(w.ctx), w.lastJob)
	if err != nil {
		return -1
	}
	return j.Attempt
}

// preflight records what an explicit preflight established for target.
func (w *initWorld) preflight(mode, baseline, target string) string {
	w.preflights.mu.Lock()
	defer w.preflights.mu.Unlock()
	id := fmt.Sprintf("wop_%04d", len(w.preflights.byID)+1)
	w.preflights.byID[id] = approval.PreflightEvidence{HostID: "host", Kind: synthKind, Params: map[string]string{"name": synthName},
		Target: target, Mode: mode, Baseline: baseline, ObservedAt: w.clk.Now()}
	return id
}

// approve gives the single-use approval of one first setup, as an
// administrator who has just confirmed, and returns the request to submit.
func (w *initWorld) approve(mode, version string) InitializationRequest {
	w.t.Helper()
	target := w.fp[version]
	baseline := ""
	if mode == approval.InitializeAdoptServed {
		baseline = target
	}
	init := approval.BindingInitialization{Observation: w.preflight(mode, baseline, target), Mode: mode, Baseline: baseline, Target: target}
	sc := approval.InitializeBindingScope("cert", "ver_"+version, "cons", "host", "bind", init)
	ctx := approval.WithConfirmation(w.ctx, authn.Confirmation{Method: "password", At: w.clk.Now()}, func(context.Context, store.Querier) error { return nil })
	if _, err := w.approvals.CreateInitializeBinding(ctx, "admin", "first setup", 0, sc); err != nil {
		w.t.Fatal(err)
	}
	return InitializationRequest{BindingID: "bind", VersionID: "ver_" + version, WorkerHost: "host", Initialization: init, Actor: "admin",
		RequestKey: "req_" + mode + "_" + version}
}

func (w *initWorld) submit(r InitializationRequest) (store.Deployment, engine.Job, error) {
	var dep store.Deployment
	var job engine.Job
	err := w.db.Tx(w.ctx, func(tx *sql.Tx) error {
		var err error
		dep, job, _, err = w.d.SubmitInitialization(w.ctx, tx, w.eng, r)
		return err
	})
	if err == nil {
		w.lastJob = job.ID
	}
	return dep, job, err
}

// run drives the job to a final state, moving the clock over every wait.
func (w *initWorld) run(id string) engine.Job {
	w.t.Helper()
	for range 200 {
		w.must(w.eng.RunDue(w.ctx))
		j, err := w.eng.Job(w.ctx, id)
		w.must(err)
		switch j.State {
		case engine.JobSucceeded, engine.JobFailed, engine.JobNeedsAttention:
			return j
		}
		if j.NextRun.After(w.clk.Now()) {
			w.clk.Advance(j.NextRun.Sub(w.clk.Now()))
		} else {
			w.clk.Advance(time.Second)
		}
	}
	j, _ := w.eng.Job(w.ctx, id)
	steps, _ := w.eng.Steps(w.ctx, id)
	w.t.Fatalf("the job did not finish: %s %s %q next %v now %v steps %+v ops %v", j.State, j.CauseCode, j.LastError, j.NextRun, w.clk.Now(), steps, w.place.ops)
	return engine.Job{}
}

func (w *initWorld) deployment(id string) (store.Deployment, []store.DeploymentBinding) {
	w.t.Helper()
	dep, err := store.GetDeployment(w.ctx, w.db.SQL(), id)
	w.must(err)
	places, err := store.ListDeploymentBindings(w.ctx, w.db.SQL(), id)
	w.must(err)
	return dep, places
}

func (w *initWorld) observations(id string) []store.Observation {
	obs, err := store.ListObservations(w.ctx, w.db.SQL(), id)
	w.must(err)
	return obs
}

func (w *initWorld) wantOps(want ...string) {
	w.t.Helper()
	w.place.mu.Lock()
	defer w.place.mu.Unlock()
	if !slices.Equal(w.place.ops, want) {
		w.t.Fatalf("operations %v, want %v", w.place.ops, want)
	}
}

func wantVerified(t *testing.T, w *initWorld, dep store.Deployment, places []store.DeploymentBinding, fp string) {
	t.Helper()
	if dep.State != StateSucceeded || dep.Stage != "verified" || len(places) != 1 || places[0].State != store.BindVerified || places[0].ConfiguredFP != fp {
		t.Fatalf("deployment %s/%s places %+v", dep.State, dep.Stage, places)
	}
	obs := w.observations(dep.ID)
	if len(obs) == 0 {
		t.Fatal("verified without an observation")
	}
	last := obs[len(obs)-1]
	if !last.FingerprintMatch || last.ServedLeafFP != fp || last.Purpose != "deploy" {
		t.Fatalf("observation %+v", last)
	}
	// Fingerprint and trust are separate facts: the self-signed test leaf is
	// served as expected, and its chain is not trusted.
	if last.ChainResult == tlsprobe.ChainOK {
		t.Fatalf("an untrusted test chain was recorded as %s", last.ChainResult)
	}
}

// Adoption pins exactly the leaf that is served now: no import, one write,
// then the place is read back and probed by this server.
func TestInitializationAdoptsTheServedLeafWithoutImport(t *testing.T) {
	t.Parallel()
	w := newInitWorld(t)
	w.place.unpinned = w.fp["served"]
	dep, job, err := w.submit(w.approve(approval.InitializeAdoptServed, "served"))
	w.must(err)
	if j := w.run(job.ID); j.State != engine.JobSucceeded {
		t.Fatalf("job %s: %s %s", j.State, j.CauseCode, j.LastError)
	}
	w.wantOps("read", "read", "initialize", "read")
	dep, places := w.deployment(dep.ID)
	wantVerified(t, w, dep, places, w.fp["served"])
	if w.place.pinned != w.fp["served"] || len(w.place.imported) != 0 {
		t.Fatalf("pinned %s imported %v", w.place.pinned, w.place.imported)
	}
	if !slices.Equal(places[0].Previous, []string{w.fp["served"]}) || places[0].Replaces != w.fp["served"] {
		t.Fatalf("place %+v", places[0])
	}
	if first, err := IsInitialization(w.ctx, w.db.SQL(), dep); err != nil || !first {
		t.Fatalf("IsInitialization %v %v", first, err)
	}
}

// A first activation imports the target, then pins it over nothing, then
// this server observes it served.
func TestInitializationFirstActivationImportsThenPins(t *testing.T) {
	t.Parallel()
	w := newInitWorld(t)
	dep, job, err := w.submit(w.approve(approval.InitializeFirstActivation, "target"))
	w.must(err)
	if j := w.run(job.ID); j.State != engine.JobSucceeded {
		t.Fatalf("job %s: %s %s", j.State, j.CauseCode, j.LastError)
	}
	w.wantOps("read", "read", "import", "read", "initialize", "read")
	dep, places := w.deployment(dep.ID)
	wantVerified(t, w, dep, places, w.fp["target"])
	if len(places[0].Previous) != 0 || places[0].Replaces != "" {
		t.Fatalf("a first activation replaces nothing: %+v", places[0])
	}
	if dep.Imported.IsZero() {
		t.Fatal("the import is not recorded")
	}
	// Not rolled back, ever: the rollback handler refuses before anything.
	spec := RollbackSpec(dep, store.DeviceLockKey(store.ConnectionProfile{ID: "conn"}), 1, "admin", approval.ActionRollback)
	rb, _, err := w.eng.Submit(w.ctx, spec)
	w.must(err)
	if j := w.run(rb.ID); j.State != engine.JobNeedsAttention || j.CauseCode != cause.InitializeNoRollback {
		t.Fatalf("rollback %s %s", j.State, j.CauseCode)
	}
	if w.place.count("rollback") != 0 || w.place.count("bind") != 0 {
		t.Fatalf("ops %v", w.place.ops)
	}
}

// The approval is spent by the job and allows nothing else: the same request
// returns the same job, another request for the place is refused and no second
// job exists.
func TestInitializationIsAdmittedOnceAndIdempotent(t *testing.T) {
	t.Parallel()
	w := newInitWorld(t)
	r := w.approve(approval.InitializeFirstActivation, "target")
	dep, job, err := w.submit(r)
	w.must(err)
	again, j2, err := w.submit(r)
	if err != nil || again.ID != dep.ID || j2.ID != job.ID {
		t.Fatalf("repeat: %v %s %s", err, again.ID, j2.ID)
	}
	other := r
	other.RequestKey = "another"
	if _, _, err := w.submit(other); !errors.Is(err, approval.ErrRequired) && !errors.Is(err, approval.ErrUnavailable) {
		t.Fatalf("a second job under one approval: %v", err)
	}
	var jobs int
	w.must(w.db.SQL().QueryRowContext(w.ctx, `SELECT COUNT(*) FROM jobs WHERE kind = ?`, KindInitialize).Scan(&jobs))
	if jobs != 1 {
		t.Fatalf("%d initialization jobs", jobs)
	}
	// A version other than the approved one is refused before admission.
	wrong := r
	wrong.RequestKey, wrong.VersionID = "wrong", "ver_other"
	if _, _, err := w.submit(wrong); !errors.Is(err, approval.ErrInvalid) {
		t.Fatalf("another version: %v", err)
	}
	// An adoption of a leaf other than the served one is refused outright.
	swap := r
	swap.RequestKey = "swap"
	swap.Initialization.Mode, swap.Initialization.Baseline = approval.InitializeAdoptServed, w.fp["served"]
	if _, _, err := w.submit(swap); !errors.Is(err, ErrInitializationRefused) || cause.Of(err).Code != cause.InitializeAdoptOtherLeaf {
		t.Fatalf("adopt another leaf: %v", err)
	}
	if len(w.place.ops) != 0 {
		t.Fatalf("the target was contacted: %v", w.place.ops)
	}
}

// A place that changed since the approval is not written: the key does not
// leave, and nothing is pinned.
func TestInitializationRefusesAChangedPlaceBeforeAnyWrite(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		change func(w *initWorld)
		code   string
	}{
		{"now serves a leaf", func(w *initWorld) { w.place.unpinned = w.fp["other"] }, cause.PreflightServedNotTarget},
		{"now pins a leaf", func(w *initWorld) { w.place.pinned = w.fp["other"] }, cause.InitializeAlreadySelected},
		{"another candidate", func(w *initWorld) { w.place.candidates = []string{w.fp["other"]} }, cause.PreflightCandidatesPresent},
		{"consent withdrawn", func(w *initWorld) { w.place.consent = false }, cause.InitializeConsentRequired},
		{"another setup pending", func(w *initWorld) {
			w.place.pending = &pendingInit{mode: approval.InitializeFirstActivation, pins: w.fp["other"]}
		}, cause.InitializePending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newInitWorld(t)
			_, job, err := w.submit(w.approve(approval.InitializeFirstActivation, "target"))
			w.must(err)
			tc.change(w)
			j := w.run(job.ID)
			if j.State != engine.JobNeedsAttention || j.CauseCode != tc.code {
				t.Fatalf("job %s %s %s", j.State, j.CauseCode, j.LastError)
			}
			if w.place.count("import") != 0 || w.place.count("initialize") != 0 {
				t.Fatalf("ops %v", w.place.ops)
			}
		})
	}
}

// The place is read again right before the key leaves, and again before the
// write. A target that started serving the imported leaf on its own is not
// pinned under a first activation's approval.
func TestInitializationRereadsBetweenImportAndWrite(t *testing.T) {
	t.Parallel()
	w := newInitWorld(t)
	w.place.autoServe = true
	_, job, err := w.submit(w.approve(approval.InitializeFirstActivation, "target"))
	w.must(err)
	j := w.run(job.ID)
	if j.State != engine.JobNeedsAttention || j.CauseCode != cause.InitializeStateChanged || j.CauseEvidence["observed"] != approval.InitializeAdoptServed {
		t.Fatalf("job %s %s %v", j.State, j.CauseCode, j.CauseEvidence)
	}
	w.wantOps("read", "read", "import", "read")
}

// A read that cannot observe the place is not "nothing there": it waits for
// the bounded retry and then succeeds without a second write.
func TestInitializationRetriesAnUnobservedRead(t *testing.T) {
	t.Parallel()
	w := newInitWorld(t)
	unobserved := cause.With(remote.Errorf(remote.Retryable, "the worker could not complete the preflight"), "binding_ldaps_dc_unavailable", nil)
	w.place.readErrs = []error{unobserved, unobserved}
	_, job, err := w.submit(w.approve(approval.InitializeFirstActivation, "target"))
	w.must(err)
	if j := w.run(job.ID); j.State != engine.JobSucceeded {
		t.Fatalf("job %s %s", j.State, j.CauseCode)
	}
	if w.place.count("initialize") != 1 || w.place.count("import") != 1 {
		t.Fatalf("ops %v", w.place.ops)
	}
}

// Unknown outcomes are read back before anything is sent again.
func TestInitializationReconcilesUnknownOutcomes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		script      []string
		state       string
		code        string
		initializes int
		pinned      string
		placeState  string
	}{
		// Written, answer lost: the read-back shows it done; nothing is sent again.
		{"lost answer", []string{"lost"}, engine.JobSucceeded, "", 1, "target", store.BindVerified},
		// Never reached the target: the place still shows the approved state.
		{"lost before", []string{"lost-before"}, engine.JobSucceeded, "", 2, "target", store.BindVerified},
		// The target recorded this very setup as unfinished: the same write resumes it.
		{"interrupted", []string{"interrupted"}, engine.JobSucceeded, "", 2, "target", store.BindVerified},
		// Nothing was added: sent again within the bounded attempts.
		{"write failed once", []string{"write-failed"}, engine.JobSucceeded, "", 2, "target", store.BindVerified},
		// Not served, the target removed its entry and showed it: the job ends.
		{"reverted", []string{"revert"}, engine.JobNeedsAttention, cause.InitializeReverted, 1, "", store.BindRestored},
		// The agent wrote nothing because the place changed.
		{"prestate", []string{"prestate"}, engine.JobNeedsAttention, cause.InitializePrestateChanged, 1, "", store.BindPlanned},
		// The removal of its own entry is not shown: a person looks first.
		{"recovery unproven", []string{"unproven"}, engine.JobNeedsAttention, cause.InitializeRecoveryUnproven, 1, "", store.BindWriting},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newInitWorld(t)
			w.place.script = slices.Clone(tc.script)
			dep, job, err := w.submit(w.approve(approval.InitializeFirstActivation, "target"))
			w.must(err)
			j := w.run(job.ID)
			if j.State != tc.state || j.CauseCode != tc.code {
				t.Fatalf("job %s %s %s", j.State, j.CauseCode, j.LastError)
			}
			if n := w.place.count("initialize"); n != tc.initializes {
				t.Fatalf("%d initializing writes, want %d: %v", n, tc.initializes, w.place.ops)
			}
			if want := w.fp[tc.pinned]; w.place.pinned != want {
				t.Fatalf("pinned %q, want %q", w.place.pinned, want)
			}
			if w.place.count("import") != 1 || w.place.count("bind") != 0 || w.place.count("rollback") != 0 {
				t.Fatalf("ops %v", w.place.ops)
			}
			_, places := w.deployment(dep.ID)
			if len(places) != 1 || places[0].State != tc.placeState {
				t.Fatalf("places %+v", places)
			}
		})
	}
}

// The agent removed its own entry and closed its record, but it could not show
// the place as it was before (binding_ldaps_initialize_return_unproven). Whether
// the place now reads as approved (same selection) or shows something else
// (changed selection), the job parks with that cause: the place is never
// recorded as restored, nothing is pinned, and nothing is sent again, not even
// after an operator retry of the same job.
func TestInitializationParksAReturnItCannotProve(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{approval.InitializeFirstActivation, approval.InitializeAdoptServed} {
		for _, step := range []string{"return-same", "return-changed"} {
			t.Run(mode+"/"+step, func(t *testing.T) {
				w := newInitWorld(t)
				version, imports := "target", 1
				if mode == approval.InitializeAdoptServed {
					w.place.unpinned, version, imports = w.fp["served"], "served", 0
				}
				w.place.script = []string{step}
				dep, job, err := w.submit(w.approve(mode, version))
				w.must(err)
				check := func(when string) {
					t.Helper()
					j, err := w.eng.Job(w.ctx, job.ID)
					w.must(err)
					if j.State != engine.JobNeedsAttention || j.CauseCode != cause.InitializeReturnUnproven {
						t.Fatalf("%s: job %s %s %s", when, j.State, j.CauseCode, j.LastError)
					}
					if n := w.place.count("initialize"); n != 1 {
						t.Fatalf("%s: %d initializing writes, want 1: %v", when, n, w.place.ops)
					}
					if w.place.pinned != "" || w.place.count("bind") != 0 || w.place.count("rollback") != 0 || w.place.count("import") != imports {
						t.Fatalf("%s: pinned %q ops %v", when, w.place.pinned, w.place.ops)
					}
					d, places := w.deployment(dep.ID)
					if len(places) != 1 || places[0].State != store.BindWriting || places[0].ConfiguredFP != "" {
						t.Fatalf("%s: places %+v", when, places)
					}
					if d.State == StateSucceeded || d.Stage == "verified" || d.Stage == "bound" {
						t.Fatalf("%s: deployment %s/%s", when, d.State, d.Stage)
					}
					if j.CauseEvidence["hostDetail"] == nil || j.CauseEvidence["observed"] == nil {
						t.Fatalf("%s: evidence %v", when, j.CauseEvidence)
					}
					if len(w.observations(dep.ID)) != 0 {
						t.Fatalf("%s: observed although nothing was set up", when)
					}
				}
				w.run(job.ID)
				check("first run")
				// An operator retry of the same job reads the place and still
				// sends nothing: a new preflight and approval are needed.
				sc, err := InitializationScope(w.ctx, w.db.SQL(), job)
				w.must(err)
				_, err = w.eng.RetryWith(w.ctx, job.ID, "admin", func(ctx context.Context, tx *sql.Tx, j engine.Job) (string, error) {
					return w.approvals.CheckRetry(ctx, tx, j, sc)
				})
				w.must(err)
				w.run(job.ID)
				check("retry")
			})
		}
	}
}

// After an unproven recovery an operator retry of the same job, under its own
// approval, resumes exactly that recovery on the target; it never pins anew.
func TestInitializationRetryResumesAnUnprovenRecovery(t *testing.T) {
	t.Parallel()
	w := newInitWorld(t)
	w.place.script = []string{"unproven"}
	_, job, err := w.submit(w.approve(approval.InitializeFirstActivation, "target"))
	w.must(err)
	if j := w.run(job.ID); j.State != engine.JobNeedsAttention {
		t.Fatalf("job %s %s", j.State, j.CauseCode)
	}
	sc, err := InitializationScope(w.ctx, w.db.SQL(), job)
	w.must(err)
	_, err = w.eng.RetryWith(w.ctx, job.ID, "admin", func(ctx context.Context, tx *sql.Tx, j engine.Job) (string, error) {
		return w.approvals.CheckRetry(ctx, tx, j, sc)
	})
	w.must(err)
	j := w.run(job.ID)
	if j.State != engine.JobNeedsAttention || j.CauseCode != cause.InitializeReverted {
		t.Fatalf("retry %s %s %s", j.State, j.CauseCode, j.LastError)
	}
	if w.place.pending != nil || w.place.pinned != "" || w.place.count("initialize") != 2 {
		t.Fatalf("pending %+v pinned %q ops %v", w.place.pending, w.place.pinned, w.place.ops)
	}
}

// The gate rebuilds the approved scope from the job before every step: a host
// that stopped delivering, a revoked version or a changed pairing stops the
// job before anything is sent.
func TestInitializationGateStopsBeforeContact(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		change func(w *initWorld)
	}{
		{"host inspect only", func(w *initWorld) {
			_, err := w.db.SQL().ExecContext(w.ctx, `UPDATE worker_hosts SET mode='inspect' WHERE id='host'`)
			w.must(err)
		}},
		{"host suspended", func(w *initWorld) {
			_, err := w.db.SQL().ExecContext(w.ctx, `UPDATE worker_hosts SET suspension_reason='x' WHERE id='host'`)
			w.must(err)
		}},
		{"binding moved to another certificate", func(w *initWorld) {
			w.must(store.CreateCertificate(w.ctx, w.db.SQL(), store.Certificate{ID: "cert2", Name: "svc2", Names: []string{synthName},
				CAProfileID: "ca", Environment: store.EnvLab, KeyPolicy: "ecdsa-p256", Created: w.clk.Now()}))
			_, err := w.db.SQL().ExecContext(w.ctx, `UPDATE bindings SET certificate_id='cert2' WHERE id='bind'`)
			w.must(err)
		}},
		{"host identity expired", func(w *initWorld) {
			_, err := w.db.SQL().ExecContext(w.ctx, `UPDATE worker_hosts SET expires_ms=0 WHERE id='host'`)
			w.must(err)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newInitWorld(t)
			_, job, err := w.submit(w.approve(approval.InitializeFirstActivation, "target"))
			w.must(err)
			tc.change(w)
			j := w.run(job.ID)
			if j.State == engine.JobSucceeded {
				t.Fatalf("job succeeded")
			}
			if len(w.place.ops) != 0 {
				t.Fatalf("the target was contacted: %v", w.place.ops)
			}
		})
	}
}

// The operator flow names the first setup by the scope it reviewed: the check
// returns where the place is verified, the scope must still name the
// binding's certificate and consumer, and the approval is spent with exactly
// that scope by a job that then runs as any other first setup.
func TestInitializationsByScope(t *testing.T) {
	t.Parallel()
	w := newInitWorld(t)
	w.place.unpinned = w.fp["served"]
	r := w.approve(approval.InitializeAdoptServed, "served")
	sc := approval.InitializeBindingScope("cert", r.VersionID, "cons", "host", "bind", r.Initialization)
	byScope := w.d.Initializations()
	endpoints, err := byScope.CheckInitialization(w.ctx, w.db.SQL(), sc)
	w.must(err)
	if want := (store.Endpoint{Host: "127.0.0.1", Port: w.place.port, SNI: synthName}); len(endpoints) != 1 || endpoints[0] != want {
		t.Fatalf("endpoints %+v", endpoints)
	}
	other := approval.InitializeBindingScope("cert", r.VersionID, "another", "host", "bind", r.Initialization)
	if _, err := byScope.CheckInitialization(w.ctx, w.db.SQL(), other); !errors.Is(err, approval.ErrInvalid) {
		t.Fatalf("another consumer: %v", err)
	}
	if _, err := byScope.CheckInitialization(w.ctx, w.db.SQL(), approval.Scope{Action: approval.ActionDeliver, Bindings: []string{"bind"}}); !errors.Is(err, approval.ErrInvalid) {
		t.Fatalf("a delivery scope: %v", err)
	}
	var job engine.Job
	w.must(w.db.Tx(w.ctx, func(tx *sql.Tx) error {
		var err error
		_, job, _, err = byScope.SubmitInitialization(w.ctx, tx, w.eng, sc, "admin", "by-scope")
		return err
	}))
	if j := w.run(job.ID); j.State != engine.JobSucceeded {
		t.Fatalf("job %s %s %s", j.State, j.CauseCode, j.LastError)
	}
	var used string
	w.must(w.db.SQL().QueryRowContext(w.ctx, `SELECT used_by FROM approvals WHERE action=?`, approval.ActionInitializeBinding).Scan(&used))
	if used != job.ID {
		t.Fatalf("approval used by %q, job %s", used, job.ID)
	}
	w.wantOps("read", "read", "initialize", "read")
}
