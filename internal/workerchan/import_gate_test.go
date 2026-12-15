package workerchan

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// gateFixture is a running delivery of fpA (replacing fpB) to one place on the
// real channel database: an LDAPS binding, or an RDGW one that needs no read.
type gateFixture struct {
	t     *testing.T
	c     *Channel
	clk   *clock.Fake
	p     Peer
	place Binding
}

var (
	gateImport = Operation{Kind: ImportPFX, Fingerprint: fpA}
	gateCheck  = Operation{Kind: Inventory, Fingerprint: fpA, Bindings: []Binding{*ldaps()}}
)

func newGateFixture(t *testing.T, place Binding) *gateFixture {
	t.Helper()
	c, clk, p := newTestChannel(t)
	c.Approvals = &approval.Service{DB: c.DB, Clock: clk, Audit: c.Audit}
	f := &gateFixture{t: t, c: c, clk: clk, p: p, place: place}
	f.exec(`UPDATE versions SET not_after_ms=?,fingerprint=? WHERE id='ver_test'`, store.Ms(clk.Now().Add(30*24*time.Hour)), fpA)
	db := c.DB.SQL()
	if err := store.CreateBinding(t.Context(), db, store.Binding{ID: "bnd_place", ConsumerID: "cn_test", ConnectionProfileID: "con_test",
		CertificateID: "crt_test", Kind: place.Kind, Params: place.Params, Created: clk.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateDeploymentBinding(t.Context(), db, store.DeploymentBinding{DeploymentID: "dep_test", Key: bindingKey(place),
		BindingID: "bnd_place", Kind: place.Kind, Params: place.Params, Replaces: fpB, ReplacesFingerprint: fpB}); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *gateFixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.c.DB.SQL().ExecContext(f.t.Context(), q, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *gateFixture) count(q string, args ...any) int {
	f.t.Helper()
	var n int
	if err := f.c.DB.SQL().QueryRowContext(f.t.Context(), q, args...).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// call is the engine's call idx of the import step in attempt.
func (f *gateFixture) call(attempt, idx int, o Operation) (json.RawMessage, error) {
	return f.c.call(f.t.Context(), "con_test", o, engine.ExternalCall{JobID: "job_test", Step: "import", Attempt: attempt, Index: idx})
}

func (f *gateFixture) wantWait(attempt, idx int, o Operation) {
	f.t.Helper()
	var wait *engine.Wait
	if _, err := f.call(attempt, idx, o); !errors.As(err, &wait) {
		f.t.Fatalf("call %d/%d %s: want a wait, got %v", attempt, idx, o.Kind, err)
	}
}

func (f *gateFixture) wantRetryable(attempt, idx int, o Operation) {
	f.t.Helper()
	before := f.count(`SELECT count(*) FROM worker_operations`)
	if _, err := f.call(attempt, idx, o); remote.KindOf(err) != remote.Retryable {
		f.t.Fatalf("call %d/%d %s: want a retryable refusal, got %v", attempt, idx, o.Kind, err)
	}
	if after := f.count(`SELECT count(*) FROM worker_operations`); after != before {
		f.t.Fatalf("a refused import was offered: %d operations, was %d", after, before)
	}
}

func (f *gateFixture) poll() Lease {
	f.t.Helper()
	l, err := f.c.Poll(f.t.Context(), f.p, "1")
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { l.Password.Zero(); l.ArtifactToken.Zero() })
	return l
}

func (f *gateFixture) wantLease(kind string) Lease {
	f.t.Helper()
	l := f.poll()
	if l.Operation.Kind != kind || l.ID == "" {
		f.t.Fatalf("want a %s lease, got %+v", kind, l.Operation)
	}
	if (kind == ImportPFX) != (len(l.ArtifactToken.Reveal()) != 0) {
		f.t.Fatalf("%s lease artifact token present=%t", kind, len(l.ArtifactToken.Reveal()) != 0)
	}
	return l
}

func (f *gateFixture) wantIdle() {
	f.t.Helper()
	if l := f.poll(); l.ID != "" || len(l.ArtifactToken.Reveal()) != 0 {
		f.t.Fatalf("leased %s, want nothing", l.Operation.Kind)
	}
}

func (f *gateFixture) reportServed(l Lease, served string) {
	f.t.Helper()
	raw, _ := json.Marshal(InventoryResult{Certificates: []Installed{}, Bindings: []Selection{{Binding: *ldaps(), Fingerprint: served}}})
	if err := f.c.Report(f.t.Context(), f.p, Report{ID: l.ID, Lease: l.Lease, Status: "ok", Result: raw}); err != nil {
		f.t.Fatal(err)
	}
}

// keyLeases counts every lease that carried a key: import_pfx leases.
func (f *gateFixture) keyLeases() int {
	return f.count(`SELECT count(*) FROM audit_log WHERE action='worker.operation_leased' AND json_extract(detail,'$.kind')='import_pfx'`)
}

// legacyImport stores the import an earlier release offered as call 1 of the
// import step, before the read existed.
func (f *gateFixture) legacyImport(state, lease string, expires time.Time, status, result string) string {
	f.t.Helper()
	raw, _ := json.Marshal(gateImport)
	key := fmt.Sprintf("job_test/0/import/1/false/1/%x", sha256.Sum256(raw))
	f.exec(`INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,offered_ms,lease,expires_ms,reported_status,result)
		VALUES('wop_legacy',?,'wrk_test','job_test','dep_test',?,?,?,?,?,?,?)`, key, state, string(raw), store.Ms(f.clk.Now().Add(-time.Hour)), lease, store.Ms(expires), status, result)
	return key
}

func (f *gateFixture) wantWithdrawn(id string) {
	f.t.Helper()
	var state, key, lease string
	if err := f.c.DB.SQL().QueryRow(`SELECT state,call_key,lease FROM worker_operations WHERE id=?`, id).Scan(&state, &key, &lease); err != nil {
		f.t.Fatal(err)
	}
	if state != "unknown" || lease != "" || key[len(key)-len("/withdrawn/"+id):] != "/withdrawn/"+id {
		f.t.Fatalf("offer %s: state=%s lease=%q key=%s", id, state, lease, key)
	}
	if f.count(`SELECT count(*) FROM audit_log WHERE action='worker.offer_withdrawn' AND json_extract(detail,'$.operation')=?`, id) != 1 {
		f.t.Fatalf("withdrawal of %s was not audited once", id)
	}
	if f.count(`SELECT count(*) FROM worker_operations WHERE id=? AND (artifact_digest IS NOT NULL OR password_secret_id IS NOT NULL)`, id) != 0 {
		f.t.Fatalf("withdrawn offer %s kept credentials", id)
	}
}

// currentRun is the import step of 0.1.27 from its read on: read, import, and
// the lease that hands the key over.
func (f *gateFixture) currentRun(attempt int) Lease {
	f.t.Helper()
	f.wantWait(attempt, 1, gateCheck)
	f.reportServed(f.wantLease(Inventory), fpB)
	if _, err := f.call(attempt, 1, gateCheck); err != nil {
		f.t.Fatalf("replayed read: %v", err)
	}
	f.wantWait(attempt, 2, gateImport)
	return f.wantLease(ImportPFX)
}

func TestLegacyImportOfferIsNotLeasedBeforeTheFirstEnginePass(t *testing.T) {
	t.Parallel()
	f := newGateFixture(t, *ldaps())
	f.legacyImport("offered", "", time.Time{}, "", "")
	// Poll first: the oldest offer is the old import, and no read admits it.
	f.wantIdle()
	f.wantWithdrawn("wop_legacy")
	if f.keyLeases() != 0 {
		t.Fatal("the old import was leased")
	}
	// The engine then runs the step as this release orders it.
	f.currentRun(1)
	if n := f.keyLeases(); n != 1 {
		t.Fatalf("%d key handovers, want 1", n)
	}
}

func TestLegacyImportOfferIsNotLeasedAfterTheEngineOffersTheRead(t *testing.T) {
	t.Parallel()
	f := newGateFixture(t, *ldaps())
	f.legacyImport("offered", "", time.Time{}, "", "")
	// Engine first: the read is offered under the same step attempt, so the
	// prefix invalidation leaves the old import in place. It is still older.
	f.wantWait(1, 1, gateCheck)
	if f.count(`SELECT count(*) FROM worker_operations WHERE state='offered'`) != 2 {
		t.Fatal("want the old import and the read on offer")
	}
	f.wantIdle()
	f.wantWithdrawn("wop_legacy")
	f.reportServed(f.wantLease(Inventory), fpB)
	f.wantWait(1, 2, gateImport)
	f.wantLease(ImportPFX)
	if n := f.keyLeases(); n != 1 {
		t.Fatalf("%d key handovers, want 1", n)
	}
}

func TestLegacyImportOutcomeStandsAtItsNewPosition(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		state, status, result string
		expires               time.Duration
		want                  func(json.RawMessage, error) bool
	}{
		"reported success": {"reported", "ok", `{}`, -time.Minute, func(r json.RawMessage, err error) bool { return err == nil && string(r) == `{}` }},
		"refusal": {"reported", "failed", `{}`, -time.Minute, func(_ json.RawMessage, err error) bool {
			return err != nil && err.Error() == reportedOperationFailure(ImportPFX, `{}`).Error()
		}},
		"unknown outcome": {"unknown", "", "", -time.Minute, func(_ json.RawMessage, err error) bool { return remote.KindOf(err) == remote.Unknown }},
	} {
		t.Run(name, func(t *testing.T) {
			f := newGateFixture(t, *ldaps())
			f.legacyImport(tc.state, "lease_old", f.clk.Now().Add(tc.expires), tc.status, tc.result)
			f.wantWait(1, 1, gateCheck)
			f.reportServed(f.wantLease(Inventory), fpB)
			if r, err := f.call(1, 2, gateImport); !tc.want(r, err) {
				t.Fatalf("import at its new position: %s %v", r, err)
			}
			if f.count(`SELECT count(*) FROM worker_operations WHERE json_extract(operation,'$.kind')='import_pfx'`) != 1 || f.keyLeases() != 0 {
				t.Fatal("the import was offered or leased again")
			}
			f.wantIdle()
		})
	}
}

func TestRunningLegacyImportLeaseIsKeptAndNotRepeated(t *testing.T) {
	t.Parallel()
	f := newGateFixture(t, *ldaps())
	f.legacyImport("leased", "lease_old", f.clk.Now().Add(LeaseDuration), "", "")
	// The read waits for the running lease; nothing is offered beside it.
	f.wantWait(1, 1, gateCheck)
	if f.count(`SELECT count(*) FROM worker_operations`) != 1 {
		t.Fatal("an operation was offered beside a running lease")
	}
	if err := f.c.Report(t.Context(), f.p, Report{ID: "wop_legacy", Lease: "lease_old", Status: "ok", Result: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	f.wantWait(1, 1, gateCheck)
	f.reportServed(f.wantLease(Inventory), fpB)
	if r, err := f.call(1, 2, gateImport); err != nil || string(r) != `{}` {
		t.Fatalf("the reported import was not this call: %s %v", r, err)
	}
	if f.keyLeases() != 0 {
		t.Fatal("the key was handed over again")
	}
}

func TestGatedImportIsNotOfferedWithoutARead(t *testing.T) {
	t.Parallel()
	f := newGateFixture(t, *ldaps())
	f.wantRetryable(1, 1, gateImport)
	// A read that failed, or one of another leaf, admits nothing either.
	f.wantWait(1, 1, gateCheck)
	l := f.wantLease(Inventory)
	if err := f.c.Report(t.Context(), f.p, Report{ID: l.ID, Lease: l.Lease, Status: "failed", Result: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	f.wantRetryable(1, 2, gateImport)
	other := Operation{Kind: Inventory, Fingerprint: fpC, Bindings: []Binding{*ldaps()}}
	f.wantWait(2, 1, other)
	f.reportServed(f.wantLease(Inventory), fpB)
	f.wantRetryable(2, 2, gateImport)
	// A place serving neither the leaf nor what the plan replaces.
	f.wantWait(3, 1, gateCheck)
	f.reportServed(f.wantLease(Inventory), fpC)
	f.wantRetryable(3, 2, gateImport)
	if f.keyLeases() != 0 {
		t.Fatal("a key was handed over")
	}
}

func TestReplayedReadKeepsTheImportItAdmitted(t *testing.T) {
	t.Parallel()
	f := newGateFixture(t, *ldaps())
	f.wantWait(1, 1, gateCheck)
	f.reportServed(f.wantLease(Inventory), fpB)
	f.wantWait(1, 2, gateImport)
	// A later engine pass replays the read from the journal, then reaches
	// the import that is still on offer.
	for range 3 {
		if _, err := f.call(1, 1, gateCheck); err != nil {
			t.Fatal(err)
		}
		f.wantWait(1, 2, gateImport)
	}
	if f.count(`SELECT count(*) FROM worker_operations WHERE json_extract(operation,'$.kind')='import_pfx' AND state='offered'`) != 1 {
		t.Fatal("the replay changed the import offer")
	}
	f.wantLease(ImportPFX)
}

func TestImportOfferedBeforeASilenceReadsAgain(t *testing.T) {
	t.Parallel()
	f := newGateFixture(t, *ldaps())
	f.wantWait(1, 1, gateCheck)
	f.reportServed(f.wantLease(Inventory), fpB)
	f.wantWait(1, 2, gateImport)
	var offered string
	if err := f.c.DB.SQL().QueryRow(`SELECT id FROM worker_operations WHERE json_extract(operation,'$.kind')='import_pfx'`).Scan(&offered); err != nil {
		t.Fatal(err)
	}
	// The host is silent for longer than the read admits an import.
	f.clk.Advance(ImportCheckValidity + time.Second)
	if err := f.c.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.wantIdle()
	f.wantWithdrawn(offered)
	// The engine's replay of the old read no longer admits the import.
	if _, err := f.call(1, 1, gateCheck); err != nil {
		t.Fatal(err)
	}
	f.wantRetryable(1, 2, gateImport)
	// The next attempt reads again and hands the key over once.
	f.currentRun(2)
	if n := f.keyLeases(); n != 1 {
		t.Fatalf("%d key handovers, want 1", n)
	}
}

func TestImportLeaseRechecksPlanWritesAndRestore(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T) *gateFixture {
		f := newGateFixture(t, *ldaps())
		f.wantWait(1, 1, gateCheck)
		f.reportServed(f.wantLease(Inventory), fpB)
		f.wantWait(1, 2, gateImport)
		return f
	}
	importID := func(f *gateFixture) string {
		var id string
		if err := f.c.DB.SQL().QueryRow(`SELECT id FROM worker_operations WHERE json_extract(operation,'$.kind')='import_pfx'`).Scan(&id); err != nil {
			f.t.Fatal(err)
		}
		return id
	}
	t.Run("plan changed", func(t *testing.T) {
		f := setup(t)
		f.exec(`UPDATE deployment_bindings SET replaces=?,replaces_fp=?`, fpC, fpC)
		id := importID(f)
		f.wantIdle()
		f.wantWithdrawn(id)
	})
	t.Run("write leased after the read", func(t *testing.T) {
		f := setup(t)
		f.clk.Advance(time.Second)
		raw, _ := json.Marshal(Operation{Kind: Bind, Binding: ldaps(), Fingerprint: fpC, Previous: str(fpB)})
		f.exec(`INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,offered_ms,lease,expires_ms,reported_status,result)
			VALUES('wop_other','other','wrk_test','job_test','dep_test','reported',?,?,'lease_other',?,'ok','{}')`, string(raw), store.Ms(f.clk.Now()), store.Ms(f.clk.Now().Add(LeaseDuration)))
		id := importID(f)
		f.wantIdle()
		f.wantWithdrawn(id)
	})
	t.Run("agent update after the read", func(t *testing.T) {
		f := setup(t)
		f.exec(`INSERT INTO worker_agent_updates(id,host_id,release,version,sha256,previous_version,automatic,state,created_ms,updated_ms,lease)
			VALUES('wau_test','wrk_test','r','1.0.1',?,'1',0,'succeeded',?,?,'lease_update')`, fpC, store.Ms(f.clk.Now()), store.Ms(f.clk.Now()))
		id := importID(f)
		f.wantIdle()
		f.wantWithdrawn(id)
	})
	t.Run("restore after the read", func(t *testing.T) {
		f := setup(t)
		f.clk.Advance(time.Second)
		if err := f.c.Audit.Append(t.Context(), audit.Event{Actor: "admin", Action: "backup.restored", ObjectType: "instance", ObjectID: "i"}); err != nil {
			t.Fatal(err)
		}
		id := importID(f)
		f.wantIdle()
		f.wantWithdrawn(id)
	})
	t.Run("current", func(t *testing.T) {
		f := setup(t)
		f.clk.Advance(ImportCheckValidity - time.Second)
		f.wantLease(ImportPFX)
	})
}

func TestArtifactRequestRechecksTheRead(t *testing.T) {
	t.Parallel()
	f := newGateFixture(t, *ldaps())
	l := f.currentRun(1)
	// The gate admits the request; the empty fixture leaf stops it later.
	if _, err := f.c.Artifact(t.Context(), f.p, l.ID, l.Lease, l.ArtifactToken); errors.Is(err, ErrConflict) || errors.Is(err, ErrLease) || err == nil {
		t.Fatalf("a current read refused the artifact: %v", err)
	}
	f.clk.Advance(time.Second)
	if err := f.c.Audit.Append(t.Context(), audit.Event{Actor: "admin", Action: "backup.restored", ObjectType: "instance", ObjectID: "i"}); err != nil {
		t.Fatal(err)
	}
	if data, err := f.c.Artifact(t.Context(), f.p, l.ID, l.Lease, l.ArtifactToken); len(data) != 0 || !errors.Is(err, ErrConflict) {
		t.Fatalf("artifact after the read went stale: %v", err)
	}
}

func TestConcurrentPollsLeaseTheAdmittedImportOnce(t *testing.T) {
	t.Parallel()
	f := newGateFixture(t, *ldaps())
	f.wantWait(1, 1, gateCheck)
	f.reportServed(f.wantLease(Inventory), fpB)
	f.wantWait(1, 2, gateImport)
	var wg sync.WaitGroup
	leases := make([]Lease, 4)
	errs := make([]error, len(leases))
	for i := range leases {
		wg.Go(func() { leases[i], errs[i] = f.c.Poll(t.Context(), f.p, "1") })
	}
	wg.Wait()
	got := 0
	for i, l := range leases {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		if l.ID != "" {
			got++
		}
		l.Password.Zero()
		l.ArtifactToken.Zero()
	}
	if got != 1 || f.keyLeases() != 1 {
		t.Fatalf("%d leases, %d key handovers; want one", got, f.keyLeases())
	}
}

func TestImportWithoutAnLDAPSPlaceIsUnchanged(t *testing.T) {
	t.Parallel()
	f := newGateFixture(t, Binding{Kind: "rdgw", Params: map[string]string{}})
	// Call 1 is the import, as in every release; nothing reads first.
	f.wantWait(1, 1, gateImport)
	f.wantLease(ImportPFX)
	// An import from before the upgrade is leased as it always was.
	g := newGateFixture(t, Binding{Kind: "rdgw", Params: map[string]string{}})
	g.legacyImport("offered", "", time.Time{}, "", "")
	g.wantLease(ImportPFX)
}

func TestNarrowingToInspectionKeepsPreflights(t *testing.T) {
	t.Parallel()
	f := newGateFixture(t, *ldaps())
	for id, o := range map[string]Operation{"wop_pre": {Kind: PreflightBinding, Binding: ldaps()}, "wop_inv": gateCheck, "wop_imp": gateImport} {
		raw, _ := json.Marshal(o)
		f.exec(`INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,offered_ms) VALUES(?,?,'wrk_test','job_test','dep_test','offered',?,0)`, id, id, string(raw))
	}
	if _, err := f.c.SetMode(t.Context(), "admin", f.p.id, ModeInspect, nil); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"wop_pre": "offered", "wop_inv": "offered", "wop_imp": "unknown"} {
		if n := f.count(`SELECT count(*) FROM worker_operations WHERE id=? AND state=?`, id, want); n != 1 {
			t.Errorf("%s is not %s after narrowing", id, want)
		}
	}
}

// First setup: a preflight of the job's binding is the read.

func firstActivationFacts(served bool) string {
	probe := `{"outcome":"closed_without_certificate"}`
	extra := ""
	if served {
		probe = `{"outcome":"certificate","fingerprint":"` + fpB + `"}`
		extra = `"served":{"fingerprint":"` + fpB + `","present":true,"has_key":true,"key_usable":true,"names_dc":true,"valid_now":true,"usage":"server_auth","managed":false},`
	}
	return `{"probe":` + probe + `,"ntds":{"state":"absent","count":0},"machine":{"state":"read","count":0},` + extra +
		`"target":{"fingerprint":"` + fpA + `","present":false,"has_key":false,"key_usable":false,"names_dc":false,"valid_now":false,"usage":"","managed":false},"consent":true}`
}

func TestFirstSetupImportNeedsACurrentFirstActivationPreflight(t *testing.T) {
	t.Parallel()
	pre := Operation{Kind: PreflightBinding, Binding: ldaps(), Fingerprint: fpA}
	first := approval.BindingInitialization{Observation: "wop_explicit", Mode: InitializeFirstActivation, Target: fpA}
	adopt := approval.BindingInitialization{Observation: "wop_explicit", Mode: InitializeAdoptServed, Baseline: fpA, Target: fpA}
	setup := func(t *testing.T, init approval.BindingInitialization) *gateFixture {
		f := newGateFixture(t, *ldaps())
		f.exec(`UPDATE worker_hosts SET agent_update_supported=1,windows_payload_version='1.1.31',agent_version='1.0.0'`)
		f.exec(`UPDATE jobs SET params=json_object('action',?,?,?,?,'bnd_place') WHERE id='job_test'`,
			approval.ActionInitializeBinding, InitializationParam, init.Ref().ID, InitializationBindingParam)
		return f
	}
	// seed stores a reported read at call 1 and the import at call 2.
	seed := func(f *gateFixture, read Operation, result string) {
		raw, _ := json.Marshal(read)
		now := f.clk.Now()
		f.exec(`INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,offered_ms,lease,expires_ms,reported_status,result)
			VALUES('wop_read','job_test/0/init/1/false/1/x','wrk_test','job_test','dep_test','reported',?,?,'lease_read',?,'ok',?)`, string(raw), store.Ms(now), store.Ms(now.Add(LeaseDuration)), result)
		imp, _ := json.Marshal(gateImport)
		f.exec(`INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,offered_ms)
			VALUES('wop_imp','job_test/0/init/1/false/2/y','wrk_test','job_test','dep_test','offered',?,?)`, string(imp), store.Ms(now))
	}
	check := func(f *gateFixture) error {
		var err error
		txErr := f.c.DB.Tx(f.t.Context(), func(tx *sql.Tx) error {
			r, e := scanOp(tx.QueryRowContext(f.t.Context(), `SELECT `+opCols+` FROM worker_operations WHERE id='wop_imp'`))
			if e != nil {
				return e
			}
			imp, e := importAt(f.t.Context(), tx, r, gateImport)
			if e != nil {
				return e
			}
			err = f.c.checkImport(f.t.Context(), tx, imp, f.clk.Now())
			return nil
		})
		if txErr != nil {
			f.t.Fatal(txErr)
		}
		return err
	}
	t.Run("current first activation", func(t *testing.T) {
		f := setup(t, first)
		seed(f, pre, firstActivationFacts(false))
		if err := check(f); err != nil {
			t.Fatal(err)
		}
		f.clk.Advance(ImportCheckValidity + time.Second)
		if err := check(f); !errors.Is(err, errImportCheck) {
			t.Fatalf("a stale preflight admitted the import: %v", err)
		}
	})
	for name, tc := range map[string]struct {
		init   approval.BindingInitialization
		read   Operation
		result string
	}{
		"adopt imports nothing": {adopt, pre, firstActivationFacts(false)},
		"something is served":   {first, pre, firstActivationFacts(true)},
		"another target":        {first, Operation{Kind: PreflightBinding, Binding: ldaps(), Fingerprint: fpC}, firstActivationFacts(false)},
		"an inventory instead": {first, gateCheck, func() string {
			raw, _ := json.Marshal(InventoryResult{Certificates: []Installed{}, Bindings: []Selection{{Binding: *ldaps(), Fingerprint: fpB}}})
			return string(raw)
		}()},
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t, tc.init)
			seed(f, tc.read, tc.result)
			if err := check(f); !errors.Is(err, errImportCheck) {
				t.Fatalf("admitted: %v", err)
			}
		})
	}
	t.Run("the job offers its preflight and no import before it", func(t *testing.T) {
		f := setup(t, first)
		call := func(idx int, o Operation) error {
			_, err := f.c.call(t.Context(), "con_test", o, engine.ExternalCall{JobID: "job_test", Step: "init", Attempt: 1, Index: idx})
			return err
		}
		if err := call(1, gateImport); remote.KindOf(err) != remote.Retryable {
			t.Fatalf("import without a preflight: %v", err)
		}
		var wait *engine.Wait
		if err := call(1, pre); !errors.As(err, &wait) {
			t.Fatalf("the job's preflight was not offered: %v", err)
		}
		// Not another binding's, nor in an ordinary delivery.
		other := ldaps()
		other.Params["dc_fqdn"] = "dc2.lab.example"
		h := identity{Host: Host{ID: "wrk_test", WindowsPayloadVersion: "1.1.31", AgentUpdateSupported: true}}
		bindings := []store.Binding{{ID: "bnd_place", Kind: LDAPSBinding, Params: map[string]string{"dc_fqdn": "dc.lab.example"}}}
		j := engine.Job{Params: map[string]string{"action": approval.ActionInitializeBinding, InitializationParam: first.Ref().ID, InitializationBindingParam: "bnd_place"}}
		for _, o := range []Operation{{Kind: PreflightBinding, Binding: other, Fingerprint: fpA}, {Kind: PreflightBinding, Binding: ldaps(), Fingerprint: fpC}, {Kind: PreflightBinding, Binding: ldaps()}} {
			if _, err := initializationScope(j, h, o, "crt", "ver", "cn", bindings); !errors.Is(err, ErrConflict) {
				t.Errorf("preflight %+v admitted: %v", o, err)
			}
		}
		if _, err := initializationScope(j, h, pre, "crt", "ver", "cn", bindings); err != nil {
			t.Errorf("the job's own preflight: %v", err)
		}
	})
}
