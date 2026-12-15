package workerchan

// Regression tests for the lease contract of a first setup (0.1.27): under
// the single-use approval of an initialize_binding job the channel offers and
// leases only what the reviewed intent covers. The real channel, the real
// approval.Service and the channel's own journal in SQLite; synthetic
// fingerprints only, no keys and no hosts.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var (
	iscX = strings.Repeat("4", 64) // served baseline
	iscY = strings.Repeat("5", 64) // approved version
	iscZ = strings.Repeat("6", 64) // unrelated leaf
)

var iscPoll = AgentPoll{Supported: true, WindowsPayloadVersion: bindingInitializationPayload}

type iscWorld struct {
	t   *testing.T
	ctx context.Context
	c   *Channel
	p   Peer
	eng *engine.Engine
	svc *approval.Service
	clk *clock.Fake
	n   int
}

func newISCWorld(t *testing.T) *iscWorld {
	t.Helper()
	c, clk, p := newTestChannel(t)
	supportingHost(t, c, bindingInitializationPayload)
	eng := engine.New(c.DB, clk, c.Audit, slog.New(slog.NewTextHandler(io.Discard, nil)))
	eng.Concurrency = 1
	eng.Register(PreflightJobKind, c.PreflightHandler())
	svc := &approval.Service{DB: c.DB, Clock: clk, Audit: c.Audit, Preflights: c}
	c.Approvals = svc
	w := &iscWorld{t: t, ctx: t.Context(), c: c, p: p, eng: eng, svc: svc, clk: clk}
	if err := store.CreateUser(w.ctx, c.DB.SQL(), store.User{ID: "admin", Username: "admin", Role: string(authz.Admin), Created: clk.Now()}); err != nil {
		t.Fatal(err)
	}
	for id, fp := range map[string]string{"ver_x": iscX, "ver_y": iscY, "ver_z": iscZ} {
		w.exec(`INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms)
			VALUES(?,'crt_test',?,'','','',?,?,?,'01',?)`, id, "ord_"+id, fp, store.Ms(clk.Now().Add(-time.Hour)), store.Ms(clk.Now().Add(90*24*time.Hour)), store.Ms(clk.Now()))
	}
	return w
}

func (w *iscWorld) exec(q string, args ...any) {
	w.t.Helper()
	if _, err := w.c.DB.SQL().ExecContext(w.ctx, q, args...); err != nil {
		w.t.Fatal(err)
	}
}

func iscServed(served, target string) PreflightResult {
	p := PreflightResult{Probe: LDAPSProbe{Outcome: ProbeCertificate, Fingerprint: served}, NTDS: NTDSStoreFacts{State: StoreRead},
		Machine: MachineStoreFacts{State: StoreRead, Count: 1, Candidates: []LeafFacts{*leaf(served, false)}}, Served: leaf(served, false), Consent: true}
	switch target {
	case "":
	case served:
		p.Target = leaf(served, false)
	default:
		p.Target = absent(target)
	}
	return p
}

func iscNothing(target string) PreflightResult {
	p := PreflightResult{Probe: LDAPSProbe{Outcome: ProbeClosedWithoutCertificate}, NTDS: NTDSStoreFacts{State: StoreRead},
		Machine: MachineStoreFacts{State: StoreRead}, Consent: true}
	if target != "" {
		p.Target = absent(target)
	}
	return p
}

// preflight runs one explicit preflight job through the channel and returns
// the operation ID of the reported preflight.
func (w *iscWorld) preflight(target string, facts PreflightResult) string {
	w.t.Helper()
	w.n++
	if _, _, err := w.c.SubmitPreflight(w.ctx, w.eng, w.p.id, *ldaps(), target, "admin", fmt.Sprintf("isc%d", w.n)); err != nil {
		w.t.Fatal(err)
	}
	if err := w.eng.RunDue(w.ctx); err != nil {
		w.t.Fatal(err)
	}
	l := w.lease()
	if l.Operation.Kind != PreflightBinding || l.Operation.Fingerprint != target {
		w.t.Fatalf("preflight lease %+v", l)
	}
	w.report(l, facts)
	w.clk.Advance(5 * time.Second)
	if err := w.eng.RunDue(w.ctx); err != nil {
		w.t.Fatal(err)
	}
	return l.ID
}

func (w *iscWorld) lease() Lease {
	w.t.Helper()
	l, err := w.c.PollBinary(w.ctx, w.p, "1.0.0", "", iscPoll)
	if err != nil {
		w.t.Fatalf("poll: %v", err)
	}
	return l
}

func (w *iscWorld) report(l Lease, facts any) {
	w.t.Helper()
	body, _ := json.Marshal(facts)
	if err := w.c.Report(w.ctx, w.p, Report{ID: l.ID, Lease: l.Lease, Status: "ok", Result: body}); err != nil {
		w.t.Fatal(err)
	}
}

func (w *iscWorld) give(sc approval.Scope) error {
	ctx := approval.WithConfirmation(w.ctx, authn.Confirmation{Method: "password", At: w.c.Clock.Now()},
		func(context.Context, store.Querier) error { return nil })
	_, err := w.svc.CreateInitializeBinding(ctx, "admin", "first LDAPS setup", 0, sc)
	return err
}

func iscScope(version string, init approval.BindingInitialization) approval.Scope {
	return approval.InitializeBindingScope("crt_test", version, "cn_test", "wrk_test", "bnd_ldaps", init)
}

// startJob does in one transaction what deploy.SubmitInitialization does: the
// deployment, the initialize_binding job and the admission that spends the
// approval; then it records the place as the job's check step does.
func (w *iscWorld) startJob(sc approval.Scope) string {
	w.t.Helper()
	job, dep := "job_isc", "dep_isc"
	params, _ := json.Marshal(map[string]string{"deployment": dep, "action": approval.ActionInitializeBinding,
		InitializationParam: sc.Initialization.Ref().ID, InitializationBindingParam: "bnd_ldaps", "worker_host": "wrk_test"})
	err := w.c.DB.Tx(w.ctx, func(tx *sql.Tx) error {
		now := store.Ms(w.c.Clock.Now())
		if _, err := tx.ExecContext(w.ctx, `INSERT INTO deployments(id,version_id,consumer_id,certificate_id,job_id,created_ms,updated_ms) VALUES(?,?,'cn_test','crt_test',?,?,?)`,
			dep, sc.Version, job, now, now); err != nil {
			return err
		}
		apv, err := w.svc.Admit(w.ctx, tx, sc, "admin", job)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(w.ctx, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,params,next_run_ms,created_ms,updated_ms,approval_id)
			VALUES(?,'initialize_binding',?,'deployment',?,'running',?,0,0,0,?)`, job, job, dep, string(params), apv)
		return err
	})
	if err != nil {
		w.t.Fatalf("admission: %v", err)
	}
	previous := "[]"
	if sc.Initialization.Baseline != "" {
		previous = `["` + sc.Initialization.Baseline + `"]`
	}
	w.exec(`INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,params,previous,replaces,replaces_fp,state) VALUES(?,'ldaps/dc.lab.example','bnd_ldaps','ldaps','{"dc_fqdn":"dc.lab.example"}',?,?,?,'planned')`,
		dep, previous, sc.Initialization.Baseline, sc.Initialization.Baseline)
	return job
}

func (w *iscWorld) adoptJob() string {
	w.t.Helper()
	obs := w.preflight(iscX, iscServed(iscX, iscX))
	sc := iscScope("ver_x", approval.BindingInitialization{Observation: obs, Mode: approval.InitializeAdoptServed, Baseline: iscX, Target: iscX})
	if err := w.give(sc); err != nil {
		w.t.Fatalf("adoption approval: %v", err)
	}
	return w.startJob(sc)
}

func (w *iscWorld) activationJob() string {
	w.t.Helper()
	obs := w.preflight(iscY, iscNothing(iscY))
	sc := iscScope("ver_y", approval.BindingInitialization{Observation: obs, Mode: approval.InitializeFirstActivation, Target: iscY})
	if err := w.give(sc); err != nil {
		w.t.Fatalf("first activation approval: %v", err)
	}
	return w.startJob(sc)
}

// offer asks the channel, as a step of the job, for one operation: nil when
// it was offered (the engine waits for the agent), the refusal otherwise.
func (w *iscWorld) offer(job string, o Operation, step string, index int) error {
	_, err := w.c.call(w.ctx, "con_test", o, engine.ExternalCall{JobID: job, Step: step, JobAttempt: 1, Attempt: 1, Index: index})
	var wait *engine.Wait
	if errors.As(err, &wait) {
		return nil
	}
	return err
}

func (w *iscWorld) journaled(job string) int {
	w.t.Helper()
	var n int
	if err := w.c.DB.SQL().QueryRow(`SELECT count(*) FROM worker_operations WHERE job_id=?`, job).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

func iscBind(fp, previous string) Operation {
	return Operation{Kind: Bind, Binding: ldaps(), Fingerprint: fp, Previous: str(previous)}
}

func iscInit(mode, fp, previous string) Operation {
	return Operation{Kind: InitializeBinding, Binding: ldaps(), Fingerprint: fp, Previous: str(previous), Initialize: mode}
}

// foreign are operations no first setup covers, whatever its intent: writes
// of ordinary delivery, removals, and reads of anything but the job's place,
// target or baseline.
func iscForeign() map[string]Operation {
	other := Binding{Kind: LDAPSBinding, Params: map[string]string{"dc_fqdn": "dc2.lab.example"}}
	return map[string]Operation{
		"bind X over X":                 iscBind(iscX, iscX),
		"bind Y over X":                 iscBind(iscY, iscX),
		"bind Y over none":              iscBind(iscY, ""),
		"remove_old":                    {Kind: RemoveOld, Binding: ldaps(), Fingerprint: iscZ, Current: iscX, Previous: str(iscX)},
		"inventory of Z":                {Kind: Inventory, Fingerprint: iscZ},
		"inventory of another place":    {Kind: Inventory, Bindings: []Binding{other}},
		"read_binding of another place": {Kind: ReadBinding, Binding: &other},
		"preflight of Z":                {Kind: PreflightBinding, Binding: ldaps(), Fingerprint: iscZ},
		"look-only preflight":           {Kind: PreflightBinding, Binding: ldaps()},
		"read_binding of the place":     {Kind: ReadBinding, Binding: ldaps()},
		"inventory without a leaf":      {Kind: Inventory},
		"inventory of Y with the place": {Kind: Inventory, Fingerprint: iscY, Bindings: []Binding{*ldaps()}},
	}
}

func iscForeignFor(mode string) map[string]Operation {
	ops := iscForeign()
	if mode == InitializeAdoptServed {
		ops["import of the baseline"] = Operation{Kind: ImportPFX, Fingerprint: iscX}
		ops["import of another leaf"] = Operation{Kind: ImportPFX, Fingerprint: iscY}
		ops["initialize as first activation"] = iscInit(InitializeFirstActivation, iscX, "")
		ops["inventory of X"] = Operation{Kind: Inventory, Fingerprint: iscX}
		ops["inventory of Y"] = Operation{Kind: Inventory, Fingerprint: iscY}
	} else {
		ops["import of another leaf"] = Operation{Kind: ImportPFX, Fingerprint: iscZ}
		ops["initialize Z over none"] = iscInit(InitializeFirstActivation, iscZ, "")
		ops["initialize as adoption"] = iscInit(InitializeAdoptServed, iscY, iscY)
		ops["inventory of X"] = Operation{Kind: Inventory, Fingerprint: iscX}
	}
	return ops
}

func (w *iscWorld) open(job string) int {
	w.t.Helper()
	var n int
	if err := w.c.DB.SQL().QueryRow(`SELECT count(*) FROM worker_operations WHERE job_id=? AND state IN ('offered','leased')`, job).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

// Whatever a step asks under the first setup's approval, the agent is never
// leased an operation the reviewed intent does not cover, on any poll.
func TestInitializationJobLeasesNothingOutsideItsIntent(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{InitializeAdoptServed, InitializeFirstActivation} {
		for name, op := range iscForeignFor(mode) {
			t.Run(mode+"/"+name, func(t *testing.T) {
				w := newISCWorld(t)
				job := w.adoptJob
				if mode == InitializeFirstActivation {
					job = w.activationJob
				}
				id := job()
				_ = w.offer(id, op, "initialize", 1) // refused, or offered and withdrawn below
				for range 3 {
					if l := w.lease(); l.ID != "" {
						t.Fatalf("%s leased under the first setup's approval: %+v", name, l.Operation)
					}
				}
				if n := w.open(id); n != 0 {
					t.Fatalf("%s: %d operations still open", name, n)
				}
			})
		}
	}
}

func TestInitializationJobLeasesExactlyItsIntent(t *testing.T) {
	t.Parallel()
	t.Run("adopt_served", func(t *testing.T) {
		w := newISCWorld(t)
		job := w.adoptJob()
		if err := w.offer(job, Operation{Kind: PreflightBinding, Binding: ldaps(), Fingerprint: iscX}, "initialize", 1); err != nil {
			t.Fatalf("in-job preflight: %v", err)
		}
		if l := w.lease(); l.Operation.Kind != PreflightBinding || l.Operation.Fingerprint != iscX {
			t.Fatalf("in-job preflight lease %+v", l)
		} else {
			w.report(l, iscServed(iscX, iscX))
		}
		if err := w.offer(job, iscInit(InitializeAdoptServed, iscX, iscX), "initialize", 2); err != nil {
			t.Fatalf("pin X over X: %v", err)
		}
		l := w.lease()
		if l.Operation.Kind != InitializeBinding || l.Operation.Fingerprint != iscX || *l.Operation.Previous != iscX ||
			l.Operation.Initialize != InitializeAdoptServed || !l.BindingInitialization {
			t.Fatalf("pin lease %+v", l)
		}
		// A repeated poll while the lease runs hands out nothing else.
		if again := w.lease(); again.ID != "" {
			t.Fatalf("second lease %+v", again.Operation)
		}
	})
	t.Run("first_activation", func(t *testing.T) {
		w := newISCWorld(t)
		job := w.activationJob()
		if err := w.offer(job, Operation{Kind: PreflightBinding, Binding: ldaps(), Fingerprint: iscY}, "import", 1); err != nil {
			t.Fatal(err)
		}
		w.report(w.lease(), iscNothing(iscY))
		if err := w.offer(job, Operation{Kind: ImportPFX, Fingerprint: iscY}, "import", 2); err != nil {
			t.Fatalf("import of the approved target after a current read: %v", err)
		}
		l := w.lease()
		if l.Operation.Kind != ImportPFX || l.Operation.Fingerprint != iscY {
			t.Fatalf("import lease %+v", l)
		}
		w.report(l, map[string]any{})
		// The read-back of the import (deploy.imported): an inventory of Y.
		if err := w.offer(job, Operation{Kind: Inventory, Fingerprint: iscY}, "import", 3); err != nil {
			t.Fatalf("read-back of the import: %v", err)
		}
		if l := w.lease(); l.Operation.Kind != Inventory || l.Operation.Fingerprint != iscY || len(l.Operation.Bindings) != 0 {
			t.Fatalf("read-back lease %+v", l)
		}
	})
}

// An offer journaled before the lease rule existed (an upgrade from 0.1.26,
// or a step that asked anyway) is never leased: every poll authorizes it
// again and withdraws it.
func TestInitializationJobWithdrawsForeignOffersAtEveryPoll(t *testing.T) {
	t.Parallel()
	for name, op := range iscForeignFor(InitializeAdoptServed) {
		t.Run(name, func(t *testing.T) {
			w := newISCWorld(t)
			job := w.adoptJob()
			raw, _ := json.Marshal(op)
			w.exec(`INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,offered_ms) VALUES('wop_old',?,'wrk_test',?,'dep_isc','offered',?,?)`,
				job+"/1/initialize/1/false/1/old", job, string(raw), store.Ms(w.c.Clock.Now()))
			for range 3 {
				if l := w.lease(); l.ID != "" {
					t.Fatalf("leased a foreign offer: %+v", l.Operation)
				}
			}
			var state, lease string
			if err := w.c.DB.SQL().QueryRow(`SELECT state,lease FROM worker_operations WHERE id='wop_old'`).Scan(&state, &lease); err != nil {
				t.Fatal(err)
			}
			if state == "offered" || state == "leased" || lease != "" {
				t.Fatalf("foreign offer is %s (lease %q)", state, lease)
			}
			// The intent itself is still offered and leased afterwards.
			if err := w.offer(job, iscInit(InitializeAdoptServed, iscX, iscX), "initialize", 2); err != nil {
				t.Fatal(err)
			}
			if l := w.lease(); l.Operation.Kind != InitializeBinding || l.Operation.Fingerprint != iscX {
				t.Fatalf("intent after withdrawal: %+v", l)
			}
		})
	}
}

// The shapes initializationScope admits, including an adoption that names
// another version Y for a later rotation: it pins X over X and nothing else.
func TestInitializationScopeAdmitsOnlyTheReviewedShapes(t *testing.T) {
	t.Parallel()
	place := *ldaps()
	other := Binding{Kind: LDAPSBinding, Params: map[string]string{"dc_fqdn": "dc2.lab.example"}}
	adopt := approval.BindingInitialization{Observation: "wop_pre", Mode: InitializeAdoptServed, Baseline: iscX, Target: iscX}
	adoptLater := approval.BindingInitialization{Observation: "wop_pre", Mode: InitializeAdoptServed, Baseline: iscX, Target: iscY}
	first := approval.BindingInitialization{Observation: "wop_pre", Mode: InitializeFirstActivation, Target: iscY}
	h := identity{Host: Host{ID: "wrk_test", WindowsPayloadVersion: bindingInitializationPayload, AgentUpdateSupported: true}}
	bindings := []store.Binding{{ID: "bnd_ldaps", Kind: LDAPSBinding, Params: place.Params}}
	for _, tc := range []struct {
		name string
		init approval.BindingInitialization
		op   Operation
		ok   bool
	}{
		{"adopt pins X over X", adopt, iscInit(InitializeAdoptServed, iscX, iscX), true},
		// Adopting X while naming another version Y is not supported in this
		// release (see .tools/final-027/ldaps/contract.md): nothing is admitted.
		{"adopt with later target never pins X over X", adoptLater, iscInit(InitializeAdoptServed, iscX, iscX), false},
		{"adopt with later target never pins Y", adoptLater, iscInit(InitializeAdoptServed, iscY, iscY), false},
		{"adopt with later target never pins Y over X", adoptLater, iscInit(InitializeAdoptServed, iscY, iscX), false},
		{"adopt with later target never reads for the target", adoptLater, Operation{Kind: PreflightBinding, Binding: &place, Fingerprint: iscY}, false},
		{"adopt never preflights the baseline when the target differs", adoptLater, Operation{Kind: PreflightBinding, Binding: &place, Fingerprint: iscX}, false},
		{"adopt never imports the target", adoptLater, Operation{Kind: ImportPFX, Fingerprint: iscY}, false},
		{"adopt never imports the baseline", adopt, Operation{Kind: ImportPFX, Fingerprint: iscX}, false},
		{"first activation imports the target", first, Operation{Kind: ImportPFX, Fingerprint: iscY}, true},
		{"first activation never imports another leaf", first, Operation{Kind: ImportPFX, Fingerprint: iscZ}, false},
		{"first activation pins Y over none", first, iscInit(InitializeFirstActivation, iscY, ""), true},
		{"first activation never pins over a leaf", first, iscInit(InitializeFirstActivation, iscY, iscX), false},
		{"other place", first, Operation{Kind: InitializeBinding, Binding: &other, Fingerprint: iscY, Previous: str(""), Initialize: InitializeFirstActivation}, false},
		{"no previous", first, Operation{Kind: InitializeBinding, Binding: &place, Fingerprint: iscY, Initialize: InitializeFirstActivation}, false},
		{"ordinary bind of the pin", adopt, iscBind(iscX, iscX), false},
		{"ordinary bind of the target", first, iscBind(iscY, ""), false},
		{"remove_old", adopt, Operation{Kind: RemoveOld, Binding: &place, Fingerprint: iscZ, Current: iscX, Previous: str(iscX)}, false},
		{"read_binding of the place", adopt, Operation{Kind: ReadBinding, Binding: &place}, false},
		{"read_binding of another place", adopt, Operation{Kind: ReadBinding, Binding: &other}, false},
		{"read-back of the import", first, Operation{Kind: Inventory, Fingerprint: iscY}, true},
		{"inventory of the baseline", adopt, Operation{Kind: Inventory, Fingerprint: iscX}, false},
		{"inventory with the place", first, Operation{Kind: Inventory, Fingerprint: iscY, Bindings: []Binding{place}}, false},
		{"inventory of another leaf", first, Operation{Kind: Inventory, Fingerprint: iscZ}, false},
		{"inventory of another place", first, Operation{Kind: Inventory, Fingerprint: iscY, Bindings: []Binding{other}}, false},
	} {
		j := engine.Job{Params: map[string]string{"action": approval.ActionInitializeBinding, InitializationParam: tc.init.Ref().ID, InitializationBindingParam: "bnd_ldaps"}}
		_, err := initializationScope(j, h, tc.op, "crt", "ver", "cn", bindings)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v, want admitted=%v", tc.name, err, tc.ok)
		}
	}
}
