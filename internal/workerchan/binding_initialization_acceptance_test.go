package workerchan

// Independent integration acceptance of the first setup of an LDAPS binding
// (0.1.27): the real worker channel is the approval service's PreflightSource,
// preflights are leased and reported through the channel's own journal in
// SQLite, and the approval is created, admitted and gated by the real
// approval.Service. Synthetic fingerprints only; no keys, no hosts.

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
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var (
	accX = strings.Repeat("1", 64) // served baseline
	accY = strings.Repeat("2", 64) // requested target, another leaf
	accZ = strings.Repeat("3", 64) // unrelated leaf
)

type acc struct {
	t   *testing.T
	ctx context.Context
	c   *Channel
	clk *clock.Fake
	p   Peer
	eng *engine.Engine
	svc *approval.Service
	n   int
}

func newAcc(t *testing.T) *acc {
	t.Helper()
	c, clk, p := newTestChannel(t)
	supportingHost(t, c, "1.1.31")
	eng := engine.New(c.DB, clk, c.Audit, slog.New(slog.NewTextHandler(io.Discard, nil)))
	eng.Concurrency = 1
	eng.Register(PreflightJobKind, c.PreflightHandler())
	svc := &approval.Service{DB: c.DB, Clock: clk, Audit: c.Audit, Preflights: c}
	c.Approvals = svc
	a := &acc{t: t, ctx: t.Context(), c: c, clk: clk, p: p, eng: eng, svc: svc}
	q := c.DB.SQL()
	for _, u := range []store.User{
		{ID: "admin", Username: "admin", Role: string(authz.Admin)},
		{ID: "operator", Username: "operator", Role: string(authz.Operator)},
	} {
		u.Created = clk.Now()
		if err := store.CreateUser(a.ctx, q, u); err != nil {
			t.Fatal(err)
		}
	}
	for id, fp := range map[string]string{"ver_x": accX, "ver_y": accY, "ver_z": accZ} {
		a.exec(`INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms)
			VALUES(?,'crt_test',?,'','','',?,?,?,'01',?)`, id, "ord_"+id, fp, store.Ms(clk.Now().Add(-time.Hour)), store.Ms(clk.Now().Add(90*24*time.Hour)), store.Ms(clk.Now()))
	}
	return a
}

func (a *acc) exec(q string, args ...any) {
	a.t.Helper()
	if _, err := a.c.DB.SQL().ExecContext(a.ctx, q, args...); err != nil {
		a.t.Fatal(err)
	}
}

var accPoll = AgentPoll{Supported: true, WindowsPayloadVersion: "1.1.31"}

// Facts as the agent would report them.

func servedX(target string) PreflightResult {
	p := PreflightResult{Probe: LDAPSProbe{Outcome: ProbeCertificate, Fingerprint: accX}, NTDS: NTDSStoreFacts{State: StoreRead},
		Machine: MachineStoreFacts{State: StoreRead, Count: 1, Candidates: []LeafFacts{*leaf(accX, false)}}, Served: leaf(accX, false), Consent: true}
	switch target {
	case "":
	case accX:
		p.Target = leaf(accX, false)
	default:
		p.Target = absent(target)
	}
	return p
}

// uniqueNTDS: one NTDS entry, and it is what port 636 serves.
func uniqueNTDS(target string) PreflightResult {
	p := servedX(target)
	p.NTDS = NTDSStoreFacts{State: StoreRead, Count: 1, Entries: []NTDSEntry{{Fingerprint: accX, HasKey: true}}}
	return p
}

func nothingServed(target string, candidates ...*LeafFacts) PreflightResult {
	p := PreflightResult{Probe: LDAPSProbe{Outcome: ProbeClosedWithoutCertificate}, NTDS: NTDSStoreFacts{State: StoreRead},
		Machine: MachineStoreFacts{State: StoreRead, Count: len(candidates)}, Consent: true}
	for _, c := range candidates {
		p.Machine.Candidates = append(p.Machine.Candidates, *c)
	}
	if target != "" {
		p.Target = absent(target)
	}
	return p
}

// preflight runs one explicit preflight job through the channel: submitted,
// leased by the agent double, reported, and the job finished.
func (a *acc) preflight(target string, facts PreflightResult) string {
	a.t.Helper()
	return a.preflightReport(target, "ok", facts)
}

func (a *acc) preflightReport(target, status string, facts PreflightResult) string {
	a.t.Helper()
	a.n++
	if _, _, err := a.c.SubmitPreflight(a.ctx, a.eng, a.p.id, *ldaps(), target, "admin", fmt.Sprintf("acc%d", a.n)); err != nil {
		a.t.Fatal(err)
	}
	if err := a.eng.RunDue(a.ctx); err != nil {
		a.t.Fatal(err)
	}
	lease, err := a.c.PollBinary(a.ctx, a.p, "1.0.0", "", accPoll)
	if err != nil || lease.Operation.Kind != PreflightBinding || lease.Operation.Fingerprint != target {
		a.t.Fatalf("preflight lease %+v: %v", lease, err)
	}
	body, _ := json.Marshal(facts)
	if status != "ok" {
		body = []byte(`{"reason":"binding_ldaps_probe_unavailable"}`)
	}
	if err := a.c.Report(a.ctx, a.p, Report{ID: lease.ID, Lease: lease.Lease, Status: status, Result: body}); err != nil {
		a.t.Fatal(err)
	}
	a.clk.Advance(5 * time.Second)
	if err := a.eng.RunDue(a.ctx); err != nil {
		a.t.Fatal(err)
	}
	return lease.ID
}

func (a *acc) confirmed() context.Context {
	return approval.WithConfirmation(a.ctx, authn.Confirmation{Method: "password", At: a.clk.Now()},
		func(context.Context, store.Querier) error { return nil })
}

func accScope(version string, init approval.BindingInitialization) approval.Scope {
	return approval.InitializeBindingScope("crt_test", version, "cn_test", "wrk_test", "bnd_ldaps", init)
}

func (a *acc) give(sc approval.Scope) (approval.Approval, error) {
	return a.svc.CreateInitializeBinding(a.confirmed(), "admin", "first LDAPS setup", 0, sc)
}

const accPlaceParams = `{"dc_fqdn":"dc.lab.example"}`

// startJob does in one transaction what deploy.SubmitInitialization does (the
// deploy package cannot be imported from here): the deployment, the
// initialize_binding job and the admission that spends the approval. The place
// is then recorded as the job's check step records it.
func (a *acc) startJob(sc approval.Scope) (string, string) {
	a.t.Helper()
	job, dep := "job_init", "dep_init"
	params, _ := json.Marshal(map[string]string{"deployment": dep, "action": approval.ActionInitializeBinding,
		InitializationParam: sc.Initialization.Ref().ID, InitializationBindingParam: "bnd_ldaps", "worker_host": "wrk_test"})
	var apv string
	err := a.c.DB.Tx(a.ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(a.ctx, `INSERT INTO deployments(id,version_id,consumer_id,certificate_id,job_id,created_ms,updated_ms) VALUES(?,?,'cn_test','crt_test',?,?,?)`,
			dep, sc.Version, job, store.Ms(a.clk.Now()), store.Ms(a.clk.Now())); err != nil {
			return err
		}
		var err error
		if apv, err = a.svc.Admit(a.ctx, tx, sc, "admin", job); err != nil {
			return err
		}
		_, err = tx.ExecContext(a.ctx, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,params,next_run_ms,created_ms,updated_ms,approval_id)
			VALUES(?,'initialize_binding',?,'deployment',?,'running',?,0,0,0,?)`, job, job, dep, string(params), apv)
		return err
	})
	if err != nil {
		a.t.Fatalf("admission: %v", err)
	}
	previous := "[]"
	if sc.Initialization.Baseline != "" {
		previous = `["` + sc.Initialization.Baseline + `"]`
	}
	a.exec(`INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,params,previous,replaces,replaces_fp,state) VALUES(?,'ldaps/dc.lab.example','bnd_ldaps','ldaps',?,?,?,?,'planned')`,
		dep, accPlaceParams, previous, sc.Initialization.Baseline, sc.Initialization.Baseline)
	return job, apv
}

// offer asks the channel, as a step of the job, for one operation. It returns
// the call's error (nothing offered) or the operation's ID once offered.
func (a *acc) offer(job string, o Operation, step string, index int) error {
	_, err := a.c.call(a.ctx, "con_test", o, engine.ExternalCall{JobID: job, Step: step, JobAttempt: 1, Attempt: 1, Index: index})
	var wait *engine.Wait
	if errors.As(err, &wait) {
		return nil // offered; waiting for the agent
	}
	return err
}

// lease polls once as the agent double and returns what it was handed.
func (a *acc) lease() Lease {
	a.t.Helper()
	l, err := a.c.PollBinary(a.ctx, a.p, "1.0.0", "", accPoll)
	if err != nil {
		a.t.Fatalf("poll: %v", err)
	}
	return l
}

func (a *acc) report(l Lease, facts any) {
	a.t.Helper()
	body, _ := json.Marshal(facts)
	if err := a.c.Report(a.ctx, a.p, Report{ID: l.ID, Lease: l.Lease, Status: "ok", Result: body}); err != nil {
		a.t.Fatal(err)
	}
}

func (a *acc) offeredCount(kind string) int {
	var n int
	if err := a.c.DB.SQL().QueryRow(`SELECT count(*) FROM worker_operations WHERE json_extract(operation,'$.kind')=? AND state IN ('offered','leased','reported')`, kind).Scan(&n); err != nil {
		a.t.Fatal(err)
	}
	return n
}

func bindOp(fp, previous string) Operation {
	return Operation{Kind: Bind, Binding: ldaps(), Fingerprint: fp, Previous: str(previous)}
}

func initOp(mode, fp, previous string) Operation {
	return Operation{Kind: InitializeBinding, Binding: ldaps(), Fingerprint: fp, Previous: str(previous), Initialize: mode}
}

// ---------------------------------------------------------------------------
// 1. adopt_served with a baseline X other than the requested target Y.

// A preflight for Y while X is served can only establish preparation.
// An adoption for X == X needs X to be a version of the certificate.
func TestAcceptanceAdoptWithOtherTargetHasNoPositivePath(t *testing.T) {
	t.Parallel()
	a := newAcc(t)
	// Preflight asked about Y while X is served.
	obsY := a.preflight(accY, servedX(accY))
	rec, err := ReadPreflight(a.ctx, a.c.DB.SQL(), obsY)
	if err != nil || rec.Assessment.State != PreflightPinCurrent || rec.Assessment.Baseline != accX {
		t.Fatalf("preflight X served, target Y: %+v %v", rec.Assessment, err)
	}
	e, err := a.c.Preflight(a.ctx, a.c.DB.SQL(), obsY)
	if err != nil || e.Mode != approval.InitializePinCurrent || e.Baseline != accX || e.Target != accY {
		t.Fatalf("evidence for X served / target Y: %+v %v", e, err)
	}
	adoptXY := approval.BindingInitialization{Observation: obsY, Mode: approval.InitializeAdoptServed, Baseline: accX, Target: accY}
	if _, err := a.give(accScope("ver_y", adoptXY)); !errors.Is(err, approval.ErrInvalid) {
		t.Fatalf("approval adopt X / target Y on real evidence: %v", err)
	}
	// A look-only preflight sees X as adoptable but evaluated no target.
	obsLook := a.preflight("", servedX(""))
	if rec, _ := ReadPreflight(a.ctx, a.c.DB.SQL(), obsLook); rec.Assessment.State != PreflightAdoptServed || rec.Assessment.Baseline != accX {
		t.Fatalf("look-only assessment %+v", rec.Assessment)
	}
	if e, _ := a.c.Preflight(a.ctx, a.c.DB.SQL(), obsLook); e.Mode != "" {
		t.Fatalf("a look-only preflight became evidence: %+v", e)
	}
	for _, init := range []approval.BindingInitialization{
		{Observation: obsLook, Mode: approval.InitializeAdoptServed, Baseline: accX, Target: accY},
		{Observation: obsLook, Mode: approval.InitializeAdoptServed, Baseline: accX, Target: accX},
	} {
		v := "ver_y"
		if init.Target == accX {
			v = "ver_x"
		}
		if _, err := a.give(accScope(v, init)); !errors.Is(err, approval.ErrInvalid) {
			t.Errorf("approval on a look-only preflight %s/%s: %v", init.Baseline[:2], init.Target[:2], err)
		}
	}
	// The only adoption the channel's evidence supports: target == baseline,
	// and X must be a version of the certificate (ver_x here).
	obsX := a.preflight(accX, servedX(accX))
	if e, _ := a.c.Preflight(a.ctx, a.c.DB.SQL(), obsX); e.Mode != approval.InitializeAdoptServed || e.Baseline != accX || e.Target != accX {
		t.Fatalf("evidence for X served / target X: %+v", e)
	}
	a.exec(`DELETE FROM versions WHERE id='ver_x'`)
	if _, err := a.give(accScope("ver_x", approval.BindingInitialization{Observation: obsX, Mode: approval.InitializeAdoptServed, Baseline: accX, Target: accX})); err == nil {
		t.Fatal("an adoption was approved for a served leaf that is no version of the certificate")
	}
}

// ---------------------------------------------------------------------------
// 2. adopt_served X: what the lease contract lets the job do.

func (a *acc) adoptJob() (string, approval.Scope) {
	a.t.Helper()
	obs := a.preflight(accX, servedX(accX))
	sc := accScope("ver_x", approval.BindingInitialization{Observation: obs, Mode: approval.InitializeAdoptServed, Baseline: accX, Target: accX})
	apv, err := a.give(sc)
	if err != nil {
		a.t.Fatalf("adoption approval: %v", err)
	}
	if !sc.Initialization.Selects(accX, accX) || sc.Initialization.Selects(accY, accX) || sc.Initialization.Pins() != accX {
		a.t.Fatal("Pins/Selects of the adoption")
	}
	job, used := a.startJob(sc)
	if used != apv.ID {
		a.t.Fatalf("admitted under %q, want %q", used, apv.ID)
	}
	return job, sc
}

func TestAcceptanceAdoptLeasesOnlyThePinOfTheBaseline(t *testing.T) {
	t.Parallel()
	a := newAcc(t)
	job, _ := a.adoptJob()
	// The one write the intent allows: pin X over X.
	if err := a.offer(job, initOp(InitializeAdoptServed, accX, accX), "initialize", 1); err != nil {
		t.Fatalf("pin X over X not offered: %v", err)
	}
	l := a.lease()
	if l.Operation.Kind != InitializeBinding || l.Operation.Fingerprint != accX || *l.Operation.Previous != accX || !l.BindingInitialization {
		t.Fatalf("adoption lease %+v", l)
	}
	a.report(l, map[string]any{})
	// The operation shape itself refuses an adoption of another leaf.
	if err := initOp(InitializeAdoptServed, accY, accX).Validate(); err == nil {
		t.Fatal("initialize_binding adopt Y over X validates")
	}
}

func TestAcceptanceAdoptNeverImportsAKey(t *testing.T) {
	t.Parallel()
	a := newAcc(t)
	job, _ := a.adoptJob()
	// Even right after a current in-job preflight of the place for the target.
	if err := a.offer(job, Operation{Kind: PreflightBinding, Binding: ldaps(), Fingerprint: accX}, "import", 1); err != nil {
		t.Fatalf("in-job preflight not offered: %v", err)
	}
	l := a.lease()
	if l.Operation.Kind != PreflightBinding {
		t.Fatalf("in-job preflight lease %+v", l)
	}
	a.report(l, servedX(accX))
	for _, fp := range []string{accX, accY} {
		// Refused when the step asks, before anything is journaled.
		err := a.offer(job, Operation{Kind: ImportPFX, Fingerprint: fp}, "import", 2)
		if err == nil || remote.KindOf(err) != remote.Terminal {
			t.Errorf("import of %s under an adoption: %v", fp[:2], err)
		}
	}
	if n := a.offeredCount(ImportPFX); n != 0 {
		t.Fatalf("%d imports offered under an adoption", n)
	}
	// The in-job preflight is not evidence for another approval.
	if _, err := a.c.Preflight(a.ctx, a.c.DB.SQL(), l.ID); !errors.Is(err, approval.ErrNoPreflight) {
		t.Fatalf("an in-job preflight is approval evidence: %v", err)
	}
}

// Both reads are for the same host, binding and target. Only the standalone
// preflight may carry names. An unsolicited report must leave the lease intact.
func TestServedNamesOnlyOnStandalonePreflight(t *testing.T) {
	t.Parallel()
	a := newAcc(t)
	facts := servedX(accX)
	facts.ServedNames = &LDAPSNames{FriendlyName: "Directory service", DNSNames: []string{"dc.lab.example"}}
	obs := a.preflight(accX, facts)
	rec, err := ReadPreflight(a.ctx, a.c.DB.SQL(), obs)
	if err != nil || rec.Result.ServedNames == nil || rec.Result.ServedNames.FriendlyName != facts.ServedNames.FriendlyName {
		t.Fatalf("standalone preflight lost display names: %v", err)
	}
	job, _ := a.adoptJob()
	if err := a.offer(job, Operation{Kind: PreflightBinding, Binding: ldaps(), Fingerprint: accX}, "check", 1); err != nil {
		t.Fatal(err)
	}
	l := a.lease()
	if l.Operation.Kind != PreflightBinding || l.Features() != WorkerFeatures+", "+LDAPSSelectServedFeature+", "+BindingInitializationFeature {
		t.Errorf("internal preflight features %q", l.Features())
	}
	body, err := json.Marshal(facts)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.c.Report(a.ctx, a.p, Report{ID: l.ID, Lease: l.Lease, Status: "ok", Result: body}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("internal preflight accepted unsolicited names: %v", err)
	}
	var state, result string
	if err := a.c.DB.SQL().QueryRowContext(a.ctx, `SELECT state,result FROM worker_operations WHERE id=? AND delivery_id IS NOT NULL`, l.ID).Scan(&state, &result); err != nil || state != "leased" || result != "" {
		t.Fatalf("rejected report changed journal state %q or stored a result: %v", state, err)
	}
	facts.ServedNames = nil
	a.report(l, facts)
	if _, err := a.c.Preflight(a.ctx, a.c.DB.SQL(), l.ID); !errors.Is(err, approval.ErrNoPreflight) {
		t.Fatalf("internal check must never grant first-setup authority: %v", err)
	}
}

// Contract: under the adoption's approval Y is never bound and X never
// replaced. Selects() says so; the channel must hold the job to it.
func TestAcceptanceAdoptJobIsNeverLeasedAnOrdinaryBind(t *testing.T) {
	t.Parallel()
	for name, op := range map[string]Operation{
		"bind Y over X": bindOp(accY, accX),
		"bind X over X": bindOp(accX, accX),
		"bind Y over -": bindOp(accY, ""),
	} {
		t.Run(name, func(t *testing.T) {
			a := newAcc(t)
			// Even X over X: the pin is carried by initialize_binding only.
			job, _ := a.adoptJob()
			_ = a.offer(job, op, "initialize", 1)
			l := a.lease()
			if l.ID != "" && l.Operation.Kind == Bind {
				t.Fatalf("the channel leased %s (%s over %q) under the adoption's single-use approval", l.Operation.Kind, l.Operation.Fingerprint[:2], *l.Operation.Previous)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// 3. first_activation: only the explicitly approved target.

func (a *acc) activationJob() (string, approval.Scope) {
	a.t.Helper()
	obs := a.preflight(accY, nothingServed(accY))
	if e, _ := a.c.Preflight(a.ctx, a.c.DB.SQL(), obs); e.Mode != approval.InitializeFirstActivation || e.Baseline != "" || e.Target != accY {
		a.t.Fatalf("first activation evidence %+v", e)
	}
	sc := accScope("ver_y", approval.BindingInitialization{Observation: obs, Mode: approval.InitializeFirstActivation, Target: accY})
	if _, err := a.give(sc); err != nil {
		a.t.Fatalf("first activation approval: %v", err)
	}
	job, _ := a.startJob(sc)
	return job, sc
}

func TestAcceptanceFirstActivationOnlyTheApprovedTarget(t *testing.T) {
	t.Parallel()
	a := newAcc(t)
	// Another version on the same evidence is refused.
	{
		obs := a.preflight(accY, nothingServed(accY))
		if _, err := a.give(accScope("ver_z", approval.BindingInitialization{Observation: obs, Mode: approval.InitializeFirstActivation, Target: accZ})); !errors.Is(err, approval.ErrInvalid) {
			t.Fatalf("first activation of Z on a preflight of Y: %v", err)
		}
	}
	// A candidate Windows could select on its own: no first activation.
	{
		obs := a.preflight(accY, nothingServed(accY, leaf(accX, false)))
		if _, err := a.give(accScope("ver_y", approval.BindingInitialization{Observation: obs, Mode: approval.InitializeFirstActivation, Target: accY})); !errors.Is(err, approval.ErrInvalid) {
			t.Fatalf("first activation with a selectable candidate: %v", err)
		}
	}
	job, sc := a.activationJob()
	if !sc.Initialization.Selects(accY, "") || sc.Initialization.Selects(accZ, "") || sc.Initialization.Selects(accY, accX) {
		t.Fatal("Selects of the first activation")
	}
	// No import before a current in-job read.
	if err := a.offer(job, Operation{Kind: ImportPFX, Fingerprint: accY}, "import", 1); err == nil {
		t.Fatal("import of Y without a current read")
	}
	// Read, then import Y: admitted. Import Z after the same read: refused.
	if err := a.offer(job, Operation{Kind: PreflightBinding, Binding: ldaps(), Fingerprint: accY}, "import", 2); err != nil {
		t.Fatal(err)
	}
	l := a.lease()
	a.report(l, nothingServed(accY))
	if err := a.offer(job, Operation{Kind: ImportPFX, Fingerprint: accZ}, "import", 3); err == nil || remote.KindOf(err) != remote.Terminal {
		t.Fatalf("import of Z after a read for Y: %v", err)
	}
	if err := a.offer(job, Operation{Kind: ImportPFX, Fingerprint: accY}, "import", 4); err != nil {
		t.Fatalf("import of Y after a current read: %v", err)
	}
	// A preflight for another target is never leased under the job.
	if _, err := a.c.DB.SQL().Exec(`UPDATE worker_operations SET state='unknown' WHERE json_extract(operation,'$.kind')='import_pfx'`); err != nil {
		t.Fatal(err)
	}
	if err := a.offer(job, Operation{Kind: PreflightBinding, Binding: ldaps(), Fingerprint: accZ}, "import2", 1); err == nil || remote.KindOf(err) != remote.Terminal {
		t.Fatalf("a preflight for Z was offered under the activation of Y: %v", err)
	}
	if l := a.lease(); l.ID != "" {
		t.Fatalf("a preflight for Z was leased under the activation of Y: %+v", l.Operation)
	}
	// The pin: Y over nothing, and nothing else.
	if err := a.offer(job, initOp(InitializeFirstActivation, accZ, ""), "initialize", 1); err == nil || remote.KindOf(err) != remote.Terminal {
		t.Fatalf("initialize Z was offered under the activation of Y: %v", err)
	}
	if l := a.lease(); l.ID != "" {
		t.Fatalf("initialize Z leased under the activation of Y: %+v", l.Operation)
	}
	if err := a.offer(job, initOp(InitializeFirstActivation, accY, ""), "initialize", 2); err != nil {
		t.Fatal(err)
	}
	if l := a.lease(); l.Operation.Kind != InitializeBinding || l.Operation.Fingerprint != accY || *l.Operation.Previous != "" {
		t.Fatalf("initialize Y over nothing: %+v", l)
	}
}

// ---------------------------------------------------------------------------
// 4. Which preflights an approval accepts.

func TestAcceptancePreflightKinds(t *testing.T) {
	t.Parallel()
	adopt := func(obs string) approval.Scope {
		return accScope("ver_x", approval.BindingInitialization{Observation: obs, Mode: approval.InitializeAdoptServed, Baseline: accX, Target: accX})
	}
	t.Run("failed report", func(t *testing.T) {
		a := newAcc(t)
		obs := a.preflightReport(accX, "failed", PreflightResult{})
		if _, err := a.give(adopt(obs)); !errors.Is(err, approval.ErrInvalid) {
			t.Fatalf("approval on a failed preflight: %v", err)
		}
	})
	t.Run("older than an hour", func(t *testing.T) {
		a := newAcc(t)
		obs := a.preflight(accX, servedX(accX))
		a.exec(`UPDATE worker_hosts SET expires_ms=?`, store.Ms(a.clk.Now().Add(365*24*time.Hour)))
		a.clk.Advance(approval.InitializeObservationMaxAge + time.Minute)
		_, err := a.give(adopt(obs))
		if !errors.Is(err, approval.ErrUnavailable) || !strings.Contains(err.Error(), "older than") {
			t.Fatalf("approval on an old preflight: %v", err)
		}
	})
	t.Run("superseded before approval", func(t *testing.T) {
		a := newAcc(t)
		obs := a.preflight(accX, servedX(accX))
		a.preflight("", servedX(""))
		if _, err := a.give(adopt(obs)); !errors.Is(err, approval.ErrUnavailable) || !strings.Contains(err.Error(), "superseded") {
			t.Fatalf("approval on a superseded preflight: %v", err)
		}
	})
	t.Run("superseded by the job's own read resumes, a restore does not", func(t *testing.T) {
		a := newAcc(t)
		job, sc := a.adoptJob()
		if err := a.offer(job, Operation{Kind: PreflightBinding, Binding: ldaps(), Fingerprint: accX}, "check", 1); err != nil {
			t.Fatal(err)
		}
		a.report(a.lease(), servedX(accX))
		j, err := engine.JobIn(a.ctx, a.c.DB.SQL(), job)
		if err != nil {
			t.Fatal(err)
		}
		if id, err := a.svc.Check(a.ctx, a.c.DB.SQL(), j, sc); err != nil || id != j.ApprovalID {
			t.Fatalf("own job after its own read: %q %v", id, err)
		}
		// A new approval on the same, now superseded preflight is refused.
		if _, err := a.give(sc); err == nil {
			t.Fatal("a second approval on the superseded preflight")
		}
		a.clk.Advance(time.Second)
		if err := a.c.Audit.Append(a.ctx, audit.Event{Actor: "system", Action: "backup.restored"}); err != nil {
			t.Fatal(err)
		}
		var parked *engine.Parked
		if _, err := a.svc.Check(a.ctx, a.c.DB.SQL(), j, sc); !errors.As(err, &parked) {
			t.Fatalf("the job ran on a preflight older than a restore: %v", err)
		}
		if l := func() Lease {
			_ = a.offer(job, initOp(InitializeAdoptServed, accX, accX), "initialize", 1)
			return a.lease()
		}(); l.ID != "" {
			t.Fatalf("leased after a restore: %+v", l.Operation)
		}
	})
	t.Run("retry window", func(t *testing.T) {
		a := newAcc(t)
		job, sc := a.adoptJob()
		j, _ := engine.JobIn(a.ctx, a.c.DB.SQL(), job)
		if _, err := a.svc.CheckRetry(a.ctx, a.c.DB.SQL(), j, sc); err != nil {
			t.Fatalf("retry inside the window: %v", err)
		}
		a.exec(`UPDATE worker_hosts SET expires_ms=?`, store.Ms(a.clk.Now().Add(365*24*time.Hour)))
		a.clk.Advance(approval.RetryWindow + time.Minute)
		var parked *engine.Parked
		if _, err := a.svc.CheckRetry(a.ctx, a.c.DB.SQL(), j, sc); !errors.As(err, &parked) {
			t.Fatalf("retry after the window: %v", err)
		}
	})
}

// ---------------------------------------------------------------------------
// 5. A unique, live-confirmed NTDS selection is an ordinary rotation.

func TestAcceptanceUniqueNTDSSelectionStaysOrdinaryRotation(t *testing.T) {
	t.Parallel()
	a := newAcc(t)
	obs := a.preflight(accX, uniqueNTDS(accX))
	rec, err := ReadPreflight(a.ctx, a.c.DB.SQL(), obs)
	if err != nil || rec.Assessment.State != PreflightRotation || rec.Assessment.Baseline != accX {
		t.Fatalf("unique NTDS selection: %+v %v", rec.Assessment, err)
	}
	if e, _ := a.c.Preflight(a.ctx, a.c.DB.SQL(), obs); e.Mode != "" {
		t.Fatalf("a rotation became first-setup evidence: %+v", e)
	}
	if _, err := a.give(accScope("ver_x", approval.BindingInitialization{Observation: obs, Mode: approval.InitializeAdoptServed, Baseline: accX, Target: accX})); !errors.Is(err, approval.ErrInvalid) {
		t.Fatalf("a first setup approved for an existing unique selection: %v", err)
	}
	// Ordinary delivery to the never-managed binding needs nothing of the
	// first setup (lab: no approval at all).
	n, err := a.svc.Need(a.ctx, a.c.DB.SQL(), approval.Scope{Action: approval.ActionDeliver, Certificate: "crt_test", Consumer: "cn_test",
		Connection: "con_test", WorkerHost: "wrk_test", Bindings: []string{"bnd_ldaps"}})
	if err != nil || n.Required != "none" {
		t.Fatalf("ordinary delivery to an unmanaged unique selection: %+v %v", n, err)
	}
	// The import gate of ordinary delivery admits Y over the read X.
	inv := InventoryResult{Bindings: []Selection{{Binding: *ldaps(), Fingerprint: accX}}}
	raw, _ := json.Marshal(inv)
	places := []store.DeploymentBinding{{Kind: LDAPSBinding, Params: ldaps().Params, ReplacesFingerprint: accX}}
	if err := admitsRotation(places, accY, string(raw)); err != nil {
		t.Fatalf("rotation import gate: %v", err)
	}
	places[0].ReplacesFingerprint = ""
	if err := admitsRotation(places, accY, string(raw)); err == nil {
		t.Fatal("rotation import without a recorded baseline")
	}
}

// ---------------------------------------------------------------------------
// 6. Authorization and audit of the approval.

func TestAcceptanceAuthorizationAndAudit(t *testing.T) {
	t.Parallel()
	a := newAcc(t)
	obs := a.preflight(accX, servedX(accX))
	sc := accScope("ver_x", approval.BindingInitialization{Observation: obs, Mode: approval.InitializeAdoptServed, Baseline: accX, Target: accX})
	if _, err := a.svc.CreateInitializeBinding(a.confirmed(), "operator", "x", 0, sc); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("operator: %v", err)
	}
	if _, err := a.svc.CreateInitializeBinding(a.ctx, "admin", "x", 0, sc); !errors.Is(err, approval.ErrInvalid) {
		t.Fatalf("no confirmation: %v", err)
	}
	if _, err := a.svc.Create(a.ctx, "admin", approval.CreateInput{Kind: approval.SingleUse, CertificateID: "crt_test", BindingIDs: []string{"bnd_ldaps"},
		Actions: []string{approval.ActionInitializeBinding}}); err == nil {
		t.Fatal("a generic single-use approval for the first setup")
	}
	apv, err := a.give(sc)
	if err != nil {
		t.Fatal(err)
	}
	_, used := a.startJob(sc)
	for _, action := range []string{"approval.created", "approval.used"} {
		var detail string
		if err := a.c.DB.SQL().QueryRow(`SELECT detail FROM audit_log WHERE action=? AND object_id=?`, action, apv.ID).Scan(&detail); err != nil {
			t.Fatalf("%s: %v", action, err)
		}
		if !strings.Contains(detail, approval.BindingInitializationType) || !strings.Contains(detail, accX) || !strings.Contains(detail, obs) {
			t.Errorf("%s does not name the reviewed preflight and baseline: %s", action, detail)
		}
	}
	if used != apv.ID {
		t.Fatal("spent approval")
	}
}

// The same contract for a first activation: Y is selected only by its
// initialize_binding, never by an ordinary bind under the same approval.
func TestAcceptanceActivationJobIsNeverLeasedAnOrdinaryBind(t *testing.T) {
	t.Parallel()
	a := newAcc(t)
	job, _ := a.activationJob()
	_ = a.offer(job, bindOp(accY, ""), "initialize", 1)
	if l := a.lease(); l.ID != "" && l.Operation.Kind == Bind {
		t.Fatalf("the channel leased bind (%s over %q) under the activation's single-use approval", l.Operation.Fingerprint[:2], *l.Operation.Previous)
	}
}

func TestLDAPSRoleOnlySelectsServedCertificate(t *testing.T) {
	granted := true
	p := PreflightResult{Probe: LDAPSProbe{Outcome: ProbeCertificate}, CanSelectServed: &granted}
	if !p.SetupAllowed(PreflightPinCurrent) || !p.SetupAllowed(PreflightAdoptServed) || p.SetupAllowed(PreflightFirstActivation) {
		t.Fatal("selection must be limited to the currently served leaf")
	}
	granted, p.Consent = false, true
	if p.SetupAllowed(PreflightPinCurrent) || p.SetupAllowed(PreflightAdoptServed) {
		t.Fatal("local setup consent cannot override a missing LDAPS role")
	}
	p.CanSelectServed = nil
	if !p.SetupAllowed(PreflightPinCurrent) {
		t.Fatal("legacy consent was lost")
	}
	p.Consent = false
	if p.SetupAllowed(PreflightPinCurrent) {
		t.Fatal("old agents still require local consent")
	}
}
