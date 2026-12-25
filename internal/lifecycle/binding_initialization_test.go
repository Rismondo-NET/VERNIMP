package lifecycle

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func init() {
	registerActionRoles(map[string]authz.Action{
		"PreflightBinding":             authz.Manage,
		"BindingPreflight":             authz.Read,
		"PreviewBindingInitialization": authz.Manage,
		"StartBindingInitialization":   authz.Manage,
	})
}

var (
	initServed = strings.Repeat("a1", 32)
	initTarget = strings.Repeat("b2", 32)
)

const initDC = "dc01.lab.example.test"

// initTestAdapter is a target type whose "ldaps" places can be set up for the
// first time. Only InitializationKind is called by lifecycle.
type initTestAdapter struct{ adapters.Adapter }

func (initTestAdapter) Manifest() adapters.Manifest {
	return adapters.Manifest{Type: "inittest", BindingKinds: []adapters.BindingKind{{Kind: "ldaps", Params: []string{"dc_fqdn"}, EndpointFromTarget: true}}}
}
func (initTestAdapter) InitializationKind(b adapters.Binding) bool { return b.Kind == "ldaps" }
func (initTestAdapter) InitializationEndpoint(b adapters.Binding) (adapters.Endpoint, bool) {
	return adapters.Endpoint{Host: b.Params["dc_fqdn"], Port: 636, SNI: b.Params["dc_fqdn"]}, b.Params["dc_fqdn"] != ""
}
func (initTestAdapter) CheckInitialization(context.Context, adapters.Target, adapters.Binding, adapters.Request, adapters.Initialization) error {
	return nil
}
func (initTestAdapter) ReadInitialization(context.Context, adapters.Target, adapters.Binding, adapters.Initialization) (adapters.InitializationFacts, error) {
	return adapters.InitializationFacts{}, nil
}
func (initTestAdapter) Initialize(context.Context, adapters.Target, adapters.Binding, adapters.Initialization) error {
	return nil
}

// fakeInitializations is the delivery side as deploy-contract.md describes
// it: a deployment and an initialize_binding job whose admission spends the
// approval with exactly the scope.
type fakeInitializations struct {
	s         *Service
	endpoints []store.Endpoint
	checkErr  error
	// submitErr refuses the submission before anything is written, as the
	// delivery side refuses a first setup it cannot run.
	submitErr error
	// admitScope, when set, is the scope admission is asked for instead.
	admitScope func(approval.Scope) approval.Scope
	// inTx runs in the start's transaction after admission, before failAfter.
	inTx      func(context.Context, *sql.Tx)
	failAfter error
	mu        sync.Mutex
	scopes    []approval.Scope
}

func (f *fakeInitializations) CheckInitialization(_ context.Context, _ store.Querier, sc approval.Scope) ([]store.Endpoint, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.scopes = append(f.scopes, sc)
	return f.endpoints, f.checkErr
}

func (f *fakeInitializations) SubmitInitialization(ctx context.Context, tx *sql.Tx, eng *engine.Engine, sc approval.Scope, actor, key string) (store.Deployment, engine.Job, bool, error) {
	if f.submitErr != nil {
		return store.Deployment{}, engine.Job{}, false, f.submitErr
	}
	admitted := sc
	if f.admitScope != nil {
		admitted = f.admitScope(sc)
	}
	now := f.s.Clock.Now()
	dep := store.Deployment{ID: "dep_init_" + key, VersionID: sc.Version, ConsumerID: sc.Consumer, CertificateID: sc.Certificate, Mode: "deploy", Created: now, Updated: now}
	if err := store.CreateDeployment(ctx, tx, dep); err != nil && !errors.Is(err, store.ErrConflict) {
		return dep, engine.Job{}, false, err
	}
	job, created, err := eng.SubmitTx(ctx, tx, engine.JobSpec{Kind: "initialize_binding", IdempotencyKey: "initialize:" + key, SubjectType: "deployment",
		SubjectID: dep.ID, LockKey: "connection:conn", Actor: actor, Params: map[string]string{
			deploy.ParamDeployment: dep.ID, "action": approval.ActionInitializeBinding, workerchan.InitializationParam: sc.Initialization.Ref().ID,
			workerchan.InitializationBindingParam: sc.Bindings[0], initializationHostParam: sc.WorkerHost},
		Admit: func(ctx context.Context, tx *sql.Tx, jobID string) (string, error) {
			return f.s.Approvals.Admit(ctx, tx, admitted, actor, jobID)
		}})
	if err != nil {
		return dep, job, false, err
	}
	if f.inTx != nil {
		f.inTx(ctx, tx)
	}
	if f.failAfter != nil {
		return dep, job, false, f.failAfter
	}
	_, err = tx.ExecContext(ctx, `UPDATE deployments SET job_id=? WHERE id=? AND job_id=''`, job.ID, dep.ID)
	dep.JobID = job.ID
	return dep, job, created, err
}

// idleInitialization is a registered handler for the job kind of the
// deliver side; the tests never run its steps.
type idleInitialization struct{}

func (idleInitialization) Steps(engine.Job) []engine.Step                 { return nil }
func (idleInitialization) Gate(context.Context, engine.Job, string) error { return nil }
func (idleInitialization) Rejected(context.Context, engine.Job, string, *remote.Error) error {
	return nil
}
func (idleInitialization) Finished(context.Context, engine.Job, string, error) error { return nil }
func (idleInitialization) Retrying(context.Context, *sql.Tx, engine.Job) ([]string, error) {
	return nil, nil
}

type initFixture struct {
	t     *testing.T
	db    *store.DB
	clk   *clock.Fake
	s     *Service
	init  *fakeInitializations
	ops   int
	hosts int
}

func newInitFixture(t *testing.T) *initFixture {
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
	clk := clock.NewFake(time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC))
	aud := audit.New(db, clk)
	devices, err := netguard.ParseAddressList([]string{"10.10.0.0/16"})
	if err != nil {
		t.Fatal(err)
	}
	envs, err := authz.Environments{LabDevices: devices}.Validated()
	if err != nil {
		t.Fatal(err)
	}
	channel := &workerchan.Channel{DB: db, Audit: aud, Clock: clk}
	s := &Service{DB: db, Clock: clk, Audit: aud, Engine: engine.New(db, clk, aud, nil), Adapters: adapters.NewRegistry(initTestAdapter{}),
		Environments: envs, Workers: channel, Guard: &netguard.Guard{}, Deployer: &deploy.Deployer{DB: db, Environments: envs},
		Approvals: &approval.Service{DB: db, Clock: clk, Audit: aud, Preflights: channel}, Issuer: &acme.Issuer{DB: db, Clock: clk, Audit: aud}}
	s.Engine.Register("initialize_binding", idleInitialization{})
	f := &initFixture{t: t, db: db, clk: clk, s: s}
	f.init = &fakeInitializations{s: s, endpoints: []store.Endpoint{{Host: "10.10.0.10", Port: 636, SNI: initDC}}}
	s.Initializations = f.init
	q := db.SQL()
	for _, u := range []store.User{
		{ID: "admin", Username: "admin", Role: string(authz.Admin)},
		{ID: "admin2", Username: "admin2", Role: string(authz.Admin)},
		{ID: "demoted", Username: "demoted", Role: string(authz.Operator)},
	} {
		u.Created = clk.Now()
		f.must(store.CreateUser(ctx, q, u))
	}
	f.must(store.CreateCAProfile(ctx, q, store.CAProfile{ID: "ca", Name: "Lab CA", Environment: store.EnvLab, Created: clk.Now()}))
	f.must(store.CreateCertificate(ctx, q, store.Certificate{ID: "cert", Name: "dc01", Names: []string{initDC}, CAProfileID: "ca",
		Environment: store.EnvLab, KeyPolicy: "ecdsa-p256", Created: clk.Now()}))
	f.must(store.CreateConnectionProfile(ctx, q, store.ConnectionProfile{ID: "conn", Name: "dc01", Adapter: "inittest", Host: initDC, Port: 443,
		Environment: store.EnvLab, Created: clk.Now()}))
	f.must(store.CreateConsumer(ctx, q, store.Consumer{ID: "cons", Name: "DC01", Adapter: "inittest", ConnectionProfileID: "conn", Environment: store.EnvLab, Created: clk.Now()}))
	f.must(store.CreateBinding(ctx, q, store.Binding{ID: "bind", ConsumerID: "cons", ConnectionProfileID: "conn", CertificateID: "cert", Kind: "ldaps",
		Params: map[string]string{"dc_fqdn": initDC}, Created: clk.Now()}))
	for _, v := range []struct{ id, fp string }{{"ver_served", initServed}, {"ver_new", initTarget}} {
		f.must(store.CreateVersion(ctx, q, store.Version{ID: v.id, CertificateID: "cert", OrderID: "order_" + v.id, LeafPEM: "-", ChainPEM: "-",
			KeySecretID: "key", Fingerprint: v.fp, NotBefore: clk.Now().Add(-30 * 24 * time.Hour), NotAfter: clk.Now().Add(60 * 24 * time.Hour), Serial: "01", Created: clk.Now()}))
	}
	f.host("10.10.0.10", "")
	return f
}

func (f *initFixture) must(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *initFixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.db.SQL().ExecContext(f.t.Context(), query, args...); err != nil {
		f.t.Fatal(err)
	}
}

// host (re)creates the delivering worker host of the device, with a payload
// that runs the first setup.
func (f *initFixture) host(address, reviewed string) {
	f.t.Helper()
	f.exec(`DELETE FROM worker_hosts`)
	method := ""
	if reviewed != "" {
		method = "adoption"
	}
	f.exec(`INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,connection_id,mode,expires_ms,windows_payload_version,reviewed_address,enrollment_method)
		VALUES('host',?,?,'lab',?,'active',?,x'01','conn','deliver',?,'1.1.31',?,?)`, initDC, address, strings.Repeat("cd", 32),
		store.Ms(f.clk.Now()), store.Ms(f.clk.Now().Add(365*24*time.Hour)), reviewed, method)
}

func (f *initFixture) as(id string, role authz.Role) Acting { return f.s.As(Actor{ID: id, Role: role}) }
func (f *initFixture) admin() Acting                        { return f.as("admin", authz.Admin) }

// confirmed carries a confirmation made just now, as the console's
// re-authentication gives it.
func (f *initFixture) confirmed(ctx context.Context) context.Context {
	return approval.WithConfirmation(ctx, authn.Confirmation{Method: "password", At: f.clk.Now()}, func(context.Context, store.Querier) error { return nil })
}

func adoptFacts() workerchan.PreflightResult {
	leaf := workerchan.LeafFacts{Fingerprint: initServed, Present: true, HasKey: true, KeyUsable: true, NamesDC: true, ValidNow: true, Usage: workerchan.UsageServerAuth}
	return workerchan.PreflightResult{
		Probe:   workerchan.LDAPSProbe{Outcome: workerchan.ProbeCertificate, Fingerprint: initServed},
		NTDS:    workerchan.NTDSStoreFacts{State: workerchan.StoreRead},
		Machine: workerchan.MachineStoreFacts{State: workerchan.StoreRead, Count: 1, Candidates: []workerchan.LeafFacts{leaf}},
		Served:  &leaf, Target: &leaf, Consent: true}
}

func activationFacts() workerchan.PreflightResult {
	return workerchan.PreflightResult{
		Probe:   workerchan.LDAPSProbe{Outcome: workerchan.ProbeClosedWithoutCertificate},
		NTDS:    workerchan.NTDSStoreFacts{State: workerchan.StoreRead},
		Machine: workerchan.MachineStoreFacts{State: workerchan.StoreRead},
		Target:  &workerchan.LeafFacts{Fingerprint: initTarget}, Consent: true}
}

// preflight runs the preflight action and has the agent report facts. It
// returns the view the operator reads afterwards.
func (f *initFixture) preflight(version string, facts *workerchan.PreflightResult) BindingPreflightView {
	f.t.Helper()
	ctx := f.t.Context()
	v, err := f.admin().PreflightBinding(ctx, "cons", "bind", BindingPreflightInput{VersionID: version})
	f.must(err)
	if v.Status != PreflightWaiting || v.JobState != engine.JobQueued {
		f.t.Fatalf("a submitted preflight is %s/%s, want waiting/queued", v.Status, v.JobState)
	}
	if facts == nil {
		return v
	}
	f.report(v.JobID, v.Target, *facts)
	v, err = f.admin().BindingPreflight(ctx, "cons", "bind", v.JobID)
	f.must(err)
	return v
}

// report stores what the agent reported for the preflight job.
func (f *initFixture) report(jobID, target string, facts workerchan.PreflightResult) string {
	f.t.Helper()
	f.ops++
	id := fmt.Sprintf("wop_pf%03d", f.ops)
	op, _ := json.Marshal(workerchan.Operation{Kind: workerchan.PreflightBinding, Binding: &workerchan.Binding{Kind: "ldaps", Params: map[string]string{"dc_fqdn": initDC}}, Fingerprint: target})
	result, _ := json.Marshal(facts)
	f.exec(`INSERT INTO worker_operations(id,call_key,host_id,job_id,state,operation,result,reported_status,offered_ms,lease,expires_ms)
		VALUES(?,?,'host',?,'reported',?,?,'ok',?,'lease',0)`, id, "key_"+id, jobID, string(op), string(result), store.Ms(f.clk.Now()))
	f.exec(`UPDATE jobs SET state='succeeded' WHERE id=?`, jobID)
	return id
}

func (f *initFixture) approvals() map[string]int {
	f.t.Helper()
	rows, err := f.db.SQL().QueryContext(f.t.Context(), `SELECT state FROM approvals WHERE action=?`, approval.ActionInitializeBinding)
	f.must(err)
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var state string
		f.must(rows.Scan(&state))
		out[state]++
	}
	return out
}

func (f *initFixture) jobs() int {
	var n int
	f.must(f.db.SQL().QueryRowContext(f.t.Context(), `SELECT COUNT(*) FROM jobs WHERE kind='initialize_binding'`).Scan(&n))
	return n
}

func input(v BindingPreflightView) BindingInitializationInput {
	return BindingInitializationInput{Preflight: v.Offer.Preflight, VersionID: v.Offer.VersionID, Mode: v.Offer.Mode, Baseline: v.Offer.Baseline}
}

func start(in BindingInitializationInput, key string) BindingInitializationStart {
	return BindingInitializationStart{BindingInitializationInput: in, Reason: "take over LDAPS on DC01", RequestKey: key}
}

func TestAnAdoptionRunsFromPreflightToOneSpentApproval(t *testing.T) {
	t.Parallel()
	f := newInitFixture(t)
	ctx := t.Context()
	v := f.preflight("ver_served", ptr(adoptFacts()))
	if v.Status != PreflightObserved || v.Assessment.State != workerchan.PreflightAdoptServed || v.Offer == nil {
		t.Fatalf("observed preflight: %+v", v)
	}
	if v.Offer.Mode != approval.InitializeAdoptServed || v.Offer.Baseline != initServed || v.Offer.Target != initServed || v.Offer.VersionID != "ver_served" {
		t.Fatalf("offer = %+v", v.Offer)
	}
	p, err := f.admin().PreviewBindingInitialization(ctx, "cons", "bind", input(v))
	f.must(err)
	if !p.Ready || len(p.Blockers) != 0 || p.Pins != initServed || p.NeedsImport || !p.LocalConsent || len(p.Endpoints) != 1 || len(p.Named) != 6 {
		t.Fatalf("preview = %+v", p)
	}
	if f.approvals()[approval.StateActive] != 0 || f.jobs() != 0 {
		t.Fatal("a preview gave an approval or started a job")
	}
	got, err := f.admin().StartBindingInitialization(f.confirmed(ctx), "cons", "bind", start(input(v), "k1"))
	f.must(err)
	a, err := f.s.Approvals.Get(ctx, f.db.SQL(), got.ApprovalID)
	f.must(err)
	if a.State != approval.StateUsed || a.UsedBy != got.Job.ID || got.Job.ApprovalID != a.ID || a.Kind != approval.SingleUse || a.CreatedBy != "admin" {
		t.Fatalf("approval %+v for job %+v", a, got.Job)
	}
	if n := f.approvals(); n[approval.StateUsed] != 1 || len(n) != 1 || f.jobs() != 1 {
		t.Fatalf("approvals %v, jobs %d", n, f.jobs())
	}
	// The same first setup again: the place is reserved by the running job.
	_, err = f.admin().StartBindingInitialization(f.confirmed(ctx), "cons", "bind", start(input(v), "k2"))
	if err == nil || f.jobs() != 1 || f.approvals()[approval.StateActive] != 0 {
		t.Fatalf("a second start: %v, jobs %d, approvals %v", err, f.jobs(), f.approvals())
	}
}

func TestAFirstActivationNeedsTheImportAndTheExplicitMode(t *testing.T) {
	t.Parallel()
	f := newInitFixture(t)
	ctx := t.Context()
	v := f.preflight("ver_new", ptr(activationFacts()))
	if v.Offer == nil || v.Offer.Mode != approval.InitializeFirstActivation || v.Offer.Baseline != "" || !v.Assessment.NeedsImport {
		t.Fatalf("view = %+v", v)
	}
	// The operator cannot turn a first activation into an adoption.
	wrong := input(v)
	wrong.Mode, wrong.Baseline = approval.InitializeAdoptServed, initTarget
	p, err := f.admin().PreviewBindingInitialization(ctx, "cons", "bind", wrong)
	f.must(err)
	if p.Ready {
		t.Fatal("an adoption was offered on a first activation's evidence")
	}
	p, err = f.admin().PreviewBindingInitialization(ctx, "cons", "bind", input(v))
	f.must(err)
	if !p.Ready || !p.NeedsImport || p.Pins != initTarget {
		t.Fatalf("preview = %+v", p)
	}
	_, err = f.admin().StartBindingInitialization(f.confirmed(ctx), "cons", "bind", start(input(v), "k1"))
	f.must(err)
}

func TestUnclearOrRefusingPreflightsOfferNothing(t *testing.T) {
	t.Parallel()
	cases := map[string]func(*workerchan.PreflightResult){
		// An empty NTDS store and a timeout: nothing is known about what is served.
		"timeout": func(p *workerchan.PreflightResult) {
			*p = activationFacts()
			p.Probe = workerchan.LDAPSProbe{Outcome: workerchan.ProbeUnknown}
		},
		// An empty NTDS store with a machine-store candidate: Windows may select it.
		"candidate": func(p *workerchan.PreflightResult) {
			*p = activationFacts()
			p.Machine = workerchan.MachineStoreFacts{State: workerchan.StoreRead, Count: 1, Candidates: []workerchan.LeafFacts{{Fingerprint: initServed,
				Present: true, HasKey: true, NamesDC: true, ValidNow: true, Usage: workerchan.UsageAny}}}
		},
		"store unreadable": func(p *workerchan.PreflightResult) {
			*p = activationFacts()
			p.NTDS = workerchan.NTDSStoreFacts{State: workerchan.StoreUnavailable}
		},
		"pending": func(p *workerchan.PreflightResult) {
			*p = activationFacts()
			p.Pending = &workerchan.PendingInitialization{Mode: approval.InitializeFirstActivation, Fingerprint: initTarget, Phase: workerchan.PendingWritten}
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			f := newInitFixture(t)
			facts := activationFacts()
			change(&facts)
			v := f.preflight("ver_new", &facts)
			if v.Status != PreflightObserved || v.Offer != nil || v.Assessment.Reason == "" || v.Assessment.Sentence == "" {
				t.Fatalf("view = %+v", v)
			}
			in := BindingInitializationInput{Preflight: v.Preflight, VersionID: "ver_new", Mode: approval.InitializeFirstActivation}
			p, err := f.admin().PreviewBindingInitialization(t.Context(), "cons", "bind", in)
			f.must(err)
			if p.Ready || len(p.Blockers) == 0 {
				t.Fatalf("preview = %+v", p)
			}
			if _, err := f.admin().StartBindingInitialization(f.confirmed(t.Context()), "cons", "bind", start(in, "k")); err == nil {
				t.Fatal("started on unclear evidence")
			}
			if n := f.approvals(); len(n) != 0 || f.jobs() != 0 {
				t.Fatalf("approvals %v, jobs %d", n, f.jobs())
			}
		})
	}
}

func TestPreflightRequiresTheNTDSKeyLinkBeforeRotation(t *testing.T) {
	t.Parallel()
	f := newInitFixture(t)
	facts := adoptFacts()
	facts.NTDS = workerchan.NTDSStoreFacts{State: workerchan.StoreRead, Count: 1,
		Entries: []workerchan.NTDSEntry{{Fingerprint: initServed, HasKey: false}}}
	v := f.preflight("ver_served", &facts)
	if v.Status != PreflightObserved || v.Offer != nil || v.Assessment.State != workerchan.PreflightRefused ||
		v.Assessment.Reason != workerchan.ReasonNTDSKeyMissing || !strings.Contains(v.Assessment.Sentence, "NTDS Personal") ||
		v.Facts.NTDS.Entries[0].HasKey || !v.Facts.Served.KeyUsable {
		t.Fatalf("the matching certificate still needs its NTDS key link: %+v", v.Assessment)
	}
	in := BindingInitializationInput{Preflight: v.Preflight, VersionID: v.VersionID, Mode: approval.InitializeAdoptServed, Baseline: initServed}
	if _, err := f.admin().StartBindingInitialization(f.confirmed(t.Context()), "cons", "bind", start(in, "k")); err == nil {
		t.Fatal("a missing NTDS key link allowed a new adoption")
	}
	facts.NTDS.Entries[0].HasKey = true
	again := f.preflight("ver_served", &facts)
	if again.Assessment.State != workerchan.PreflightRotation || again.Offer != nil || len(f.approvals()) != 0 || f.jobs() != 0 {
		t.Fatal("only a rotation should be indicated after the read-only recheck")
	}
}

func TestTheStartRevalidatesEverythingAndLeavesNoApproval(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		change func(*initFixture, *BindingInitializationStart, context.Context) context.Context
		want   func(error) bool
	}{
		"no confirmation": {func(f *initFixture, _ *BindingInitializationStart, ctx context.Context) context.Context {
			return t.Context()
		},
			func(err error) bool { return errors.Is(err, approval.ErrInvalid) }},
		"sign-in that ran out": {func(f *initFixture, _ *BindingInitializationStart, ctx context.Context) context.Context {
			return approval.WithConfirmation(t.Context(), authn.Confirmation{Method: "password", At: f.clk.Now(), Reused: true}, func(context.Context, store.Querier) error { return authn.ErrConfirmAgain })
		}, func(err error) bool { return errors.Is(err, authn.ErrConfirmAgain) }},
		"mcp": {func(f *initFixture, _ *BindingInitializationStart, ctx context.Context) context.Context {
			return approval.WithMCPToken(ctx, "mcp_tok", string(authz.Admin))
		},
			func(err error) bool { return errors.Is(err, approval.ErrInitializeBindingMCP) }},
		"no local consent": {func(f *initFixture, in *BindingInitializationStart, ctx context.Context) context.Context {
			facts := adoptFacts()
			facts.Consent = false
			in.Preflight = f.report(f.preflight("ver_served", nil).JobID, initServed, facts)
			return ctx
		}, func(err error) bool { return causes.Of(err).Code == causes.InitializeConsentRequired }},
		"stale": {func(f *initFixture, _ *BindingInitializationStart, ctx context.Context) context.Context {
			f.clk.Advance(approval.InitializeObservationMaxAge + time.Minute)
			return f.confirmed(t.Context())
		}, func(err error) bool { return err != nil && strings.Contains(err.Error(), "older than") }},
		"newer preflight": {func(f *initFixture, _ *BindingInitializationStart, ctx context.Context) context.Context {
			f.preflight("ver_served", nil)
			return ctx
		}, func(err error) bool { return err != nil && strings.Contains(err.Error(), "is newer") }},
		"superseded by a write": {func(f *initFixture, _ *BindingInitializationStart, ctx context.Context) context.Context {
			f.exec(`INSERT INTO worker_operations(id,call_key,host_id,job_id,state,operation,offered_ms,lease) VALUES('wop_write','key_write','host',
				(SELECT id FROM jobs LIMIT 1),'reported','{"kind":"import_pfx","fingerprint":"` + initTarget + `"}',0,'lease')`)
			return ctx
		}, func(err error) bool { return err != nil && strings.Contains(err.Error(), "superseded") }},
		"inspect only": {func(f *initFixture, _ *BindingInitializationStart, ctx context.Context) context.Context {
			f.exec(`UPDATE worker_hosts SET mode='inspect'`)
			return ctx
		}, func(err error) bool {
			return errors.Is(err, ErrConflict) && strings.Contains(err.Error(), "only inspects")
		}},
		"paused consumer": {func(f *initFixture, _ *BindingInitializationStart, ctx context.Context) context.Context {
			f.exec(`UPDATE consumers SET paused=1`)
			return ctx
		}, func(err error) bool { return err != nil && strings.Contains(err.Error(), "paused") }},
		"other version": {func(f *initFixture, in *BindingInitializationStart, ctx context.Context) context.Context {
			in.VersionID = "ver_new"
			return ctx
		}, func(err error) bool { return err != nil && strings.Contains(err.Error(), "did not evaluate") }},
		"other mode": {func(f *initFixture, in *BindingInitializationStart, ctx context.Context) context.Context {
			in.Mode, in.Baseline = approval.InitializeFirstActivation, ""
			return ctx
		}, func(err error) bool { return err != nil && strings.Contains(err.Error(), "established adopt_served") }},
		"endpoint outside the device networks": {func(f *initFixture, _ *BindingInitializationStart, ctx context.Context) context.Context {
			f.init.endpoints = []store.Endpoint{{Host: "203.0.113.5", Port: 636, SNI: initDC}}
			return ctx
		}, func(err error) bool { return causes.Of(err).Code == causes.EndpointNotAllowed }},
		"delivery side refuses": {func(f *initFixture, _ *BindingInitializationStart, ctx context.Context) context.Context {
			f.init.checkErr = refusal(conflictf, causes.InitializeLeafUsage, map[string]any{"binding": "bind"})
			return ctx
		}, func(err error) bool { return causes.Of(err).Code == causes.InitializeLeafUsage }},
		"account demoted since sign-in": {func(f *initFixture, _ *BindingInitializationStart, ctx context.Context) context.Context {
			f.exec(`UPDATE users SET role='operator' WHERE id='admin'`)
			return ctx
		}, func(err error) bool { return errors.Is(err, authz.ErrRole) }},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newInitFixture(t)
			v := f.preflight("ver_served", ptr(adoptFacts()))
			in := start(input(v), "k")
			ctx := c.change(f, &in, f.confirmed(t.Context()))
			_, err := f.admin().StartBindingInitialization(ctx, "cons", "bind", in)
			if !c.want(err) {
				t.Fatalf("start: %v", err)
			}
			if n := f.approvals(); n[approval.StateActive] != 0 || n[approval.StateUsed] != 0 || f.jobs() != 0 {
				t.Fatalf("approvals %v, jobs %d", n, f.jobs())
			}
		})
	}
}

func TestOnlyAGlobalAdministratorStarts(t *testing.T) {
	t.Parallel()
	f := newInitFixture(t)
	v := f.preflight("ver_served", ptr(adoptFacts()))
	teamAdmin := f.s.As(Actor{ID: "admin2", Role: authz.Scoped, Teams: []store.TeamGrant{{TeamID: "team", Access: authz.TeamManage}}})
	for _, who := range []Acting{teamAdmin, f.as("admin2", authz.Operator), f.as("admin2", authz.Viewer)} {
		if _, err := who.StartBindingInitialization(f.confirmed(t.Context()), "cons", "bind", start(input(v), "k")); !errors.Is(err, authz.ErrRole) {
			t.Fatalf("%+v: %v", who.who, err)
		}
		if _, err := who.PreflightBinding(t.Context(), "cons", "bind", BindingPreflightInput{}); !errors.Is(err, authz.ErrRole) {
			t.Fatalf("%+v preflight: %v", who.who, err)
		}
	}
	// The session says administrator, the account no longer is one.
	_, err := f.as("demoted", authz.Admin).StartBindingInitialization(f.confirmed(t.Context()), "cons", "bind", start(input(v), "k"))
	if !errors.Is(err, authz.ErrRole) || f.jobs() != 0 || len(f.approvals()) != 0 {
		t.Fatalf("demoted: %v, approvals %v", err, f.approvals())
	}
}

// auditTrail reads every audit row as stored, chain hashes included.
func (f *initFixture) auditTrail() []string {
	f.t.Helper()
	rows, err := f.db.SQL().QueryContext(f.t.Context(), `SELECT seq,action,object_id,prev_hash,hash FROM audit_log ORDER BY seq`)
	f.must(err)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var seq int64
		var action, object, prev, hash string
		f.must(rows.Scan(&seq, &action, &object, &prev, &hash))
		out = append(out, fmt.Sprintf("%d %s %s %s %s", seq, action, object, prev, hash))
	}
	f.must(rows.Err())
	return out
}

// auditActions counts audit rows by action.
func (f *initFixture) auditActions() map[string]int {
	f.t.Helper()
	rows, err := f.db.SQL().QueryContext(f.t.Context(), `SELECT action FROM audit_log`)
	f.must(err)
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var action string
		f.must(rows.Scan(&action))
		out[action]++
	}
	return out
}

func (f *initFixture) verifiedAudit() {
	f.t.Helper()
	v, err := f.s.Audit.Verify(f.t.Context())
	if err != nil || !v.OK {
		f.t.Fatalf("audit chain: %+v, %v", v, err)
	}
}

// A start that fails after the approval was given leaves no approval at all,
// active, revoked or spent, no job, no delivery and no audit row, and changes
// no earlier audit row: the approval, its spending and their audit rows are in
// one transaction that does not commit. Nothing is left to revoke, and the
// next start of the place is not blocked.
func TestAFailedStartLeavesNoApprovalAndNoAuditRow(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		set  func(*initFixture)
		want func(error) bool
		// given: the approval existed in the transaction before it failed.
		given bool
	}{
		"failure after admission, before commit": {func(f *initFixture) {
			f.init.failAfter = errors.New("synthetic failure after admission")
		}, func(err error) bool { return err != nil && strings.Contains(err.Error(), "synthetic") }, true},
		"the delivery side refuses the submission": {func(f *initFixture) {
			f.init.submitErr = refusal(conflictf, causes.InitializeLeafUsage, map[string]any{"binding": "bind"})
		}, func(err error) bool { return causes.Of(err).Code == causes.InitializeLeafUsage }, false},
		"admission refuses another first setup": {func(f *initFixture) {
			f.init.admitScope = func(sc approval.Scope) approval.Scope {
				sc.Version, sc.Initialization.Target = "ver_new", initTarget
				return sc
			}
		}, func(err error) bool {
			return errors.Is(err, approval.ErrInvalid) || errors.Is(err, approval.ErrRequired)
		}, false},
		"the confirmation's session ended before the transaction": {func(f *initFixture) {}, func(err error) bool {
			return err != nil && strings.Contains(err.Error(), "session ended")
		}, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newInitFixture(t)
			v := f.preflight("ver_served", ptr(adoptFacts()))
			c.set(f)
			var lastSeq int64
			var inTx struct {
				approvals map[string]int
				audit     []string
			}
			f.init.inTx = func(ctx context.Context, tx *sql.Tx) {
				inTx.approvals = map[string]int{}
				rows, err := tx.QueryContext(ctx, `SELECT state FROM approvals WHERE action=?`, approval.ActionInitializeBinding)
				f.must(err)
				for rows.Next() {
					var state string
					f.must(rows.Scan(&state))
					inTx.approvals[state]++
				}
				f.must(errors.Join(rows.Err(), rows.Close()))
				rows, err = tx.QueryContext(ctx, `SELECT action FROM audit_log WHERE seq>? ORDER BY seq`, lastSeq)
				f.must(err)
				for rows.Next() {
					var action string
					f.must(rows.Scan(&action))
					inTx.audit = append(inTx.audit, action)
				}
				f.must(errors.Join(rows.Err(), rows.Close()))
			}
			before := f.auditTrail()
			f.must(f.db.SQL().QueryRow(`SELECT COALESCE(MAX(seq),0) FROM audit_log`).Scan(&lastSeq))
			ctx := f.confirmed(t.Context())
			if strings.Contains(name, "session ended") {
				ctx = approval.WithConfirmation(t.Context(), authn.Confirmation{Method: "password", At: f.clk.Now()},
					func(context.Context, store.Querier) error { return errors.New("the confirmation's session ended") })
			}
			_, err := f.admin().StartBindingInitialization(ctx, "cons", "bind", start(input(v), "k"))
			if !c.want(err) {
				t.Fatalf("start: %v", err)
			}
			if c.given {
				// The approval really was given and spent before the failure.
				if inTx.approvals[approval.StateUsed] != 1 || strings.Join(inTx.audit, ",") != "approval.created,approval.used,job.submitted" {
					t.Fatalf("in the transaction: approvals %v, audit %v", inTx.approvals, inTx.audit)
				}
			}
			var deployments int
			f.must(f.db.SQL().QueryRow(`SELECT COUNT(*) FROM deployments`).Scan(&deployments))
			if n := f.approvals(); len(n) != 0 || f.jobs() != 0 || deployments != 0 {
				t.Fatalf("left behind: approvals %v, jobs %d, deliveries %d", n, f.jobs(), deployments)
			}
			if after := f.auditTrail(); !slices.Equal(after, before) {
				t.Fatalf("audit changed:\nbefore %v\nafter  %v", before, after)
			}
			f.verifiedAudit()
			// Nothing blocks the next start of the same place.
			f.init.failAfter, f.init.submitErr, f.init.admitScope, f.init.inTx = nil, nil, nil, nil
			got, err := f.admin().StartBindingInitialization(f.confirmed(t.Context()), "cons", "bind", start(input(v), "k"))
			f.must(err)
			if n := f.approvals(); n[approval.StateUsed] != 1 || len(n) != 1 || f.jobs() != 1 || got.Job.ApprovalID != got.ApprovalID {
				t.Fatalf("restart: approvals %v, jobs %d, %+v", n, f.jobs(), got)
			}
			if after := f.auditTrail(); len(after) <= len(before) || !slices.Equal(after[:len(before)], before) {
				t.Fatal("the restart changed earlier audit rows")
			}
			if a := f.auditActions(); a["approval.revoked"] != 0 || a["approval.created"] != 1 || a["approval.used"] != 1 {
				t.Fatalf("audit actions %v", a)
			}
			f.verifiedAudit()
		})
	}
}

func TestConcurrentStartsSpendOneApproval(t *testing.T) {
	t.Parallel()
	f := newInitFixture(t)
	v := f.preflight("ver_served", ptr(adoptFacts()))
	prior := f.auditActions()
	var wg sync.WaitGroup
	errs := make([]error, 6)
	for k := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			who := "admin"
			if k%2 == 1 {
				who = "admin2"
			}
			_, errs[k] = f.as(who, authz.Admin).StartBindingInitialization(f.confirmed(t.Context()), "cons", "bind", start(input(v), fmt.Sprintf("k%d", k)))
		}()
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		if err == nil {
			ok++
		}
	}
	if n := f.approvals(); ok != 1 || n[approval.StateUsed] != 1 || len(n) != 1 || f.jobs() != 1 {
		t.Fatalf("%d started, approvals %v, jobs %d: %v", ok, n, f.jobs(), errs)
	}
	// The losers gave nothing that was committed: one approval was created
	// and spent, none revoked, and the chain is whole.
	if a := f.auditActions(); a["approval.created"] != 1 || a["approval.used"] != 1 || a["approval.revoked"] != 0 || a["job.submitted"] != prior["job.submitted"]+1 {
		t.Fatalf("audit actions %v", a)
	}
	f.verifiedAudit()
}

func TestAReviewedAddressGivesNoRightToProbe(t *testing.T) {
	t.Parallel()
	f := newInitFixture(t)
	// Adopted from a network in no configured environment.
	f.host("10.99.0.7", "10.99.0.7")
	_, err := f.admin().PreflightBinding(t.Context(), "cons", "bind", BindingPreflightInput{VersionID: "ver_served"})
	if causes.Of(err).Code != causes.EndpointNotAllowed || !strings.Contains(err.Error(), "does not let this server probe") {
		t.Fatalf("preflight on a reviewed-only host: %v", err)
	}
	var n int
	f.must(f.db.SQL().QueryRow(`SELECT COUNT(*) FROM jobs`).Scan(&n))
	if n != 0 {
		t.Fatal("a preflight job was queued")
	}
}

func TestAnAgentWithoutTheFirstSetupIsRefusedBeforeAnythingIsQueued(t *testing.T) {
	t.Parallel()
	f := newInitFixture(t)
	f.exec(`UPDATE worker_hosts SET windows_payload_version='1.1.30'`)
	_, err := f.admin().PreflightBinding(t.Context(), "cons", "bind", BindingPreflightInput{})
	if causes.Of(err).Code != causes.InitializeAgentUnsupported {
		t.Fatalf("preflight: %v", err)
	}
}

// startedJob starts an adoption and parks its job as the deliver side would.
func (f *initFixture) startedJob() engine.Job {
	f.t.Helper()
	v := f.preflight("ver_served", ptr(adoptFacts()))
	got, err := f.admin().StartBindingInitialization(f.confirmed(f.t.Context()), "cons", "bind", start(input(v), "k"))
	f.must(err)
	f.exec(`UPDATE jobs SET state='needs_attention',last_error='synthetic stop' WHERE id=?`, got.Job.ID)
	return got.Job
}

func TestAFirstSetupResumesOnlyUnderItsOwnApproval(t *testing.T) {
	t.Parallel()
	f := newInitFixture(t)
	ctx := t.Context()
	job := f.startedJob()
	teamAdmin := f.s.As(Actor{ID: "admin2", Role: authz.Scoped, Teams: []store.TeamGrant{{TeamID: "team", Access: authz.TeamManage}}})
	if _, err := teamAdmin.Retry(ctx, job.ID); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("team admin retry: %v", err)
	}
	if _, err := f.as("admin2", authz.Operator).Retry(ctx, job.ID); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("operator retry: %v", err)
	}
	if _, err := f.admin().Retry(approval.WithMCPToken(ctx, "mcp_tok", string(authz.Admin)), job.ID); !errors.Is(err, approval.ErrInitializeBindingMCP) {
		t.Fatalf("MCP retry: %v", err)
	}
	if _, err := f.s.retry(ctx, "system", job, nil); err == nil {
		t.Fatal("the system resumed a first setup")
	}
	if _, err := f.as("demoted", authz.Admin).Retry(ctx, job.ID); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("demoted retry: %v", err)
	}
	retried, err := f.admin().Retry(ctx, job.ID)
	f.must(err)
	if retried.State != engine.JobQueued || retried.ApprovalID != job.ApprovalID {
		t.Fatalf("retried = %+v", retried)
	}
	// Past the retry window, no approval resumes it, and none can be given.
	f.exec(`UPDATE jobs SET state='needs_attention' WHERE id=?`, job.ID)
	f.clk.Advance(approval.RetryWindow + time.Minute)
	_, err = f.admin().Retry(ctx, job.ID)
	if err == nil || !strings.Contains(err.Error(), "resumes only under the approval it was started with") {
		t.Fatalf("late retry: %v", err)
	}
	var retryApprovals int
	f.must(f.db.SQL().QueryRow(`SELECT COUNT(*) FROM approvals WHERE action=?`, approval.ActionRetry).Scan(&retryApprovals))
	if retryApprovals != 0 {
		t.Fatal("a retry approval was involved")
	}
}

func TestAFirstSetupIsNeverTheTargetOfARollback(t *testing.T) {
	t.Parallel()
	f := newInitFixture(t)
	job := f.startedJob()
	dep, err := store.GetDeployment(t.Context(), f.db.SQL(), job.SubjectID)
	f.must(err)
	first, err := initializationDelivery(t.Context(), f.db.SQL(), dep)
	if err != nil || !first {
		t.Fatalf("initializationDelivery = %v, %v", first, err)
	}
	for _, id := range []string{"", "bind"} {
		if f.s.RollbackAvailable(t.Context(), store.Binding{ID: id, ConsumerID: "cons", CertificateID: "cert"}) {
			t.Fatal("the console offers a rollback of a first setup")
		}
	}
	f.exec(`UPDATE deployments SET state='needs_attention' WHERE id=?`, dep.ID)
	if f.s.DeploymentRollbackAvailable(t.Context(), dep) {
		t.Fatal("the delivery view offers a rollback of a first setup")
	}
	consumer, err := store.GetConsumer(t.Context(), f.db.SQL(), "cons")
	f.must(err)
	cert, err := store.GetCertificate(t.Context(), f.db.SQL(), "cert")
	f.must(err)
	if _, err := f.s.deploymentRollbackScope(t.Context(), f.db.SQL(), approval.ActionRollback, consumer, cert, dep); causes.Of(err).Code != causes.InitializeNoRollback {
		t.Fatalf("rollback scope of a first setup: %v", err)
	}
	if _, _, err := f.s.scopeAndRetryJob(t.Context(), ApprovalQuestion{Action: approval.ActionRetry, JobID: job.ID}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a retry approval was offered for a first setup: %v", err)
	}
	sc, err := f.s.jobScope(t.Context(), job)
	f.must(err)
	if sc.Action != approval.ActionInitializeBinding || sc.WorkerHost != "host" || len(sc.Bindings) != 1 || sc.Bindings[0] != "bind" || sc.Initialization.Baseline != initServed {
		t.Fatalf("job scope = %+v", sc)
	}
}

func TestAPreflightOfAnotherBindingIsNotReadHere(t *testing.T) {
	t.Parallel()
	f := newInitFixture(t)
	v := f.preflight("", nil)
	f.must(store.CreateBinding(t.Context(), f.db.SQL(), store.Binding{ID: "bind2", ConsumerID: "cons", ConnectionProfileID: "conn", CertificateID: "cert",
		Kind: "ldaps", Params: map[string]string{"dc_fqdn": "dc02.lab.example.test"}, Created: f.clk.Now()}))
	if _, err := f.admin().BindingPreflight(t.Context(), "cons", "bind2", v.JobID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("read through another binding: %v", err)
	}
	if v.Target != "" || v.Offer != nil {
		t.Fatalf("a look-only preflight offers: %+v", v)
	}
}

func ptr[T any](v T) *T { return &v }
