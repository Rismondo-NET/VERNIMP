package hostagent

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

const (
	testDC     = "dc01.corp.example"
	servedLeaf = "aa"
	newLeaf    = "bb"
)

// hostReport is the error the worker channel returns for a read the host
// reported as failed with a known reason: the same shape as
// workerchan.reportedOperationFailure (a remote Unknown carrying the reason
// as its cause, with hostReason as evidence).
func hostReport(reason string) error {
	return cause.With(remote.Errorf(remote.Unknown, "the worker could not complete a typed operation; read back before repeating a change"),
		reason, map[string]any{"hostReason": reason})
}

// scriptedDC is an enrolled domain controller whose reads answer from a
// script; it records every operation the adapter sends.
type scriptedDC struct {
	ops []workerchan.Operation
	// readErr, when set, is how every inventory read from the failFrom-th
	// on (counted from 0) ends.
	readErr  error
	failFrom int
	reads    int
	// served is the leaf the inventory reports for every selection asked.
	served string
}

func (h *scriptedDC) Call(_ context.Context, _ string, op workerchan.Operation) (json.RawMessage, error) {
	h.ops = append(h.ops, op)
	switch op.Kind {
	case workerchan.Inventory:
		h.reads++
		if h.readErr != nil && h.reads > h.failFrom {
			return nil, h.readErr
		}
		r := workerchan.InventoryResult{Certificates: []workerchan.Installed{}}
		for _, b := range op.Bindings {
			r.Bindings = append(r.Bindings, workerchan.Selection{Binding: b, Fingerprint: h.served})
		}
		raw, _ := json.Marshal(r)
		return raw, nil
	case workerchan.ImportPFX, workerchan.Bind:
		return json.RawMessage(`{}`), nil
	}
	return nil, remote.Errorf(remote.Terminal, "unexpected operation %s", op.Kind)
}

func (h *scriptedDC) OutboundHost(context.Context, string) (workerchan.Host, error) {
	return workerchan.Host{ID: "wh", Hostname: testDC, State: "active", AgentVersion: "1.4.0"}, nil
}

func (h *scriptedDC) kinds() []string {
	out := make([]string, len(h.ops))
	for i, op := range h.ops {
		out[i] = op.Kind
	}
	return out
}

func rotation() adapters.Request {
	return adapters.Request{Fingerprint: newLeaf, Bundle: pki.Bundle{Leaf: &x509.Certificate{DNSNames: []string{testDC}}}}
}

var deterministic = []string{
	"binding_ldaps_store_empty", "binding_ldaps_store_ambiguous", "binding_ldaps_selection_uncertain", "binding_ldaps_initialize_pending",
}

// binding_ldaps_dc_unavailable is also a stopped NTDS service: it keeps the
// bounded retry, see settledSelection.
var transient = []string{"binding_ldaps_probe_unavailable", "binding_ldaps_store_unavailable", "binding_ldaps_dc_unavailable"}

// A read the host refuses for a reason only a person can change parks the
// plan on the first report, with the agent's reason as the stable code and a
// fixed sentence. Nothing but the one inventory read reaches the host.
func TestPlanParksSettledLDAPSRefusalOnTheFirstReport(t *testing.T) {
	t.Parallel()
	for _, reason := range deterministic {
		t.Run(reason, func(t *testing.T) {
			h := &scriptedDC{readErr: hostReport(reason)}
			_, err := New().Plan(t.Context(), adapters.Target{ConnectionID: "con", External: h}, rotation(), []adapters.Binding{ldaps(testDC)})
			code, ev := parkedCode(t, err)
			if code != reason || ev["hostReason"] != reason || ev["binding"] != ldaps(testDC).Key() {
				t.Fatalf("code %q evidence %v", code, ev)
			}
			if !slices.Equal(h.kinds(), []string{workerchan.Inventory}) {
				t.Fatalf("operations: %v", h.kinds())
			}
			if s := err.Error(); s == "" || s != cause.Sentence(cause.Cause{Code: reason, Evidence: ev}, false) {
				t.Fatalf("reason is not the fixed sentence: %q", s)
			}
		})
	}
}

// A failed probe of port 636 or an unopened store can pass by itself: the
// plan returns the channel's error unchanged, so the engine keeps its bounded
// retry and the cause the host gave.
func TestPlanKeepsTransientLDAPSReadsRetryable(t *testing.T) {
	t.Parallel()
	for _, reason := range transient {
		t.Run(reason, func(t *testing.T) {
			sent := hostReport(reason)
			h := &scriptedDC{readErr: sent}
			_, err := New().Plan(t.Context(), adapters.Target{ConnectionID: "con", External: h}, rotation(), []adapters.Binding{ldaps(testDC)})
			var parked *engine.Parked
			if err != sent || errors.As(err, &parked) || remote.KindOf(err) != remote.Unknown || cause.Of(err).Code != reason {
				t.Fatalf("got %v (%T)", err, err)
			}
		})
	}
}

// Only a reported LDAPS reason parks. A wait, another reason and an error
// without a host report are returned as they are.
func TestSettledReadLeavesOtherErrorsAlone(t *testing.T) {
	t.Parallel()
	wait := &engine.Wait{Reason: "waiting for the worker operation report"}
	other := hostReport("binding_site_missing")
	plain := remote.Errorf(remote.Unknown, "the worker lease outcome is unknown; read back before repeating a change")
	foreign := cause.With(remote.Errorf(remote.Terminal, "x"), "binding_ldaps_store_empty", nil)
	for _, err := range []error{wait, other, plain, foreign, nil} {
		if got := settledRead(err, []adapters.Binding{ldaps(testDC)}); got != err {
			t.Fatalf("%v became %v", err, got)
		}
	}
}

func TestEmptyNTDSStoreSentenceDoesNotClaimLDAPSIsOff(t *testing.T) {
	t.Parallel()
	s := cause.Sentence(cause.Cause{Code: "binding_ldaps_store_empty"}, false)
	for _, claim := range []string{"initial", "not configured", "no LDAPS", "LDAPS is off.", "Configure"} {
		if strings.Contains(s, claim) {
			t.Fatalf("sentence claims %q: %s", claim, s)
		}
	}
	// It says that a certificate may still be served, in whichever words.
	if !(strings.Contains(s, "does not show that LDAPS is off") || strings.Contains(s, "may still serve")) || !strings.Contains(s, "port 636") {
		t.Fatalf("sentence: %s", s)
	}
}

func storeOnly() adapters.Binding {
	return adapters.Binding{Kind: workerchan.WindowsStoreBinding, Params: map[string]string{}}
}

func iisSite() adapters.Binding {
	return adapters.Binding{Kind: "iis", Params: map[string]string{"site": "Default Web Site", "ip": "*", "port": "443", "hostname": ""}}
}

func plannedFrom(bindings []adapters.Binding, replaces string) []adapters.Place {
	out := make([]adapters.Place, len(bindings))
	for i, b := range bindings {
		out[i] = adapters.Place{Key: b.Key(), Current: []string{replaces}, Replaces: replaces, ReplacesFingerprint: replaces}
	}
	return out
}

func TestLiveSelectionsBeforeImport(t *testing.T) {
	t.Parallel()
	mixed := []adapters.Binding{ldaps(testDC), storeOnly(), iisSite()}
	for _, tc := range []struct {
		name     string
		bindings []adapters.Binding
		host     scriptedDC
		wantOps  int
		wantCode string
		check    func(*testing.T, error)
	}{
		{name: "store only asks nothing", bindings: []adapters.Binding{storeOnly()}, wantOps: 0},
		{name: "service without LDAPS asks nothing", bindings: []adapters.Binding{iisSite(), storeOnly()}, wantOps: 0},
		{name: "planned leaf still served", bindings: mixed, host: scriptedDC{served: servedLeaf}, wantOps: 1},
		{name: "new leaf already served", bindings: mixed, host: scriptedDC{served: newLeaf}, wantOps: 1},
		{name: "another leaf served now", bindings: mixed, host: scriptedDC{served: "cc"}, wantOps: 1, wantCode: cause.AgentBindingPreviousMismatch,
			check: func(t *testing.T, err error) {
				_, ev := parkedCode(t, err)
				if ev["planned"] != servedLeaf || ev["served"] != "cc" || ev["binding"] != ldaps(testDC).Key() {
					t.Fatalf("evidence %v", ev)
				}
			}},
		{name: "store emptied since the plan", bindings: mixed, host: scriptedDC{readErr: hostReport("binding_ldaps_store_empty")}, wantOps: 1,
			wantCode: "binding_ldaps_store_empty"},
		{name: "probe failed", bindings: mixed, host: scriptedDC{readErr: hostReport("binding_ldaps_probe_unavailable")}, wantOps: 1,
			check: func(t *testing.T, err error) {
				var parked *engine.Parked
				if errors.As(err, &parked) || remote.KindOf(err) != remote.Retryable || cause.Of(err).Code != "binding_ldaps_probe_unavailable" {
					t.Fatalf("got %v", err)
				}
			}},
		{name: "waiting for the report", bindings: mixed, host: scriptedDC{readErr: &engine.Wait{Reason: "waiting"}}, wantOps: 1,
			check: func(t *testing.T, err error) {
				var wait *engine.Wait
				if !errors.As(err, &wait) {
					t.Fatalf("got %v", err)
				}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := tc.host
			err := New().CheckLiveSelections(t.Context(), adapters.Target{ConnectionID: "con", External: &h}, rotation(), tc.bindings, plannedFrom(tc.bindings, servedLeaf))
			if len(h.ops) != tc.wantOps {
				t.Fatalf("operations: %v", h.kinds())
			}
			for _, op := range h.ops {
				// Read-only, and only the LDAPS selector: the store is never a
				// wire selector and the IIS selection is not asked again.
				if op.Kind != workerchan.Inventory || len(op.Bindings) != 1 || op.Bindings[0].Kind != workerchan.LDAPSBinding || op.Fingerprint != newLeaf {
					t.Fatalf("operation %+v", op)
				}
			}
			switch {
			case tc.check != nil:
				if tc.wantCode != "" {
					if code, _ := parkedCode(t, err); code != tc.wantCode {
						t.Fatalf("code %q", code)
					}
				}
				tc.check(t, err)
			case tc.wantCode != "":
				if code, _ := parkedCode(t, err); code != tc.wantCode {
					t.Fatalf("code %q", code)
				}
			case err != nil:
				t.Fatal(err)
			}
		})
	}
}

// rotationJob drives the adapter through a real engine the way a delivery
// does: plan, then the import behind the live check, then the bind.
type rotationJob struct {
	target   adapters.Target
	bindings []adapters.Binding
	planned  []adapters.Place
	finished error
}

func (j *rotationJob) Steps(engine.Job) []engine.Step {
	return []engine.Step{
		{Name: "plan", Do: func(ctx context.Context, _ engine.Job) error {
			p, err := New().Plan(ctx, j.target, rotation(), j.bindings)
			j.planned = p.Places
			return err
		}},
		{Name: "import", Do: func(ctx context.Context, _ engine.Job) error {
			if err := New().CheckLiveSelections(ctx, j.target, rotation(), j.bindings, j.planned); err != nil {
				return err
			}
			return New().Import(ctx, j.target, rotation(), newLeaf)
		}},
		{Name: "bind", Do: func(ctx context.Context, _ engine.Job) error {
			for i, b := range j.bindings {
				if err := New().Bind(ctx, j.target, b, adapters.Change{From: j.planned[i].Replaces, To: newLeaf}); err != nil {
					return err
				}
			}
			return nil
		}},
	}
}

func (*rotationJob) Gate(context.Context, engine.Job, string) error { return nil }
func (*rotationJob) Rejected(context.Context, engine.Job, string, *remote.Error) error {
	return nil
}
func (j *rotationJob) Finished(_ context.Context, _ engine.Job, _ string, cause error) error {
	j.finished = cause
	return nil
}
func (*rotationJob) Retrying(context.Context, *sql.Tx, engine.Job) ([]string, error) { return nil, nil }

func runRotation(t *testing.T, h *scriptedDC) (engine.Job, *rotationJob, int) {
	t.Helper()
	ctx := t.Context()
	// A copy of the migrated empty schema: these cases do not test migrations.
	path := filepath.Join(t.TempDir(), "engine.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	clk := clock.NewFake(time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	e := engine.New(db, clk, audit.New(db, clk), slog.New(slog.NewTextHandler(io.Discard, nil)))
	job := &rotationJob{target: adapters.Target{ConnectionID: "con", External: h}, bindings: []adapters.Binding{ldaps(testDC)}}
	e.Concurrency = 1
	e.Random = func() float64 { return 0.5 }
	e.Register("ldaps-rotation", job)
	submitted, _, err := e.Submit(ctx, engine.JobSpec{Kind: "ldaps-rotation", IdempotencyKey: "rotation"})
	if err != nil {
		t.Fatal(err)
	}
	passes := 0
	for range 50 {
		if err := e.RunDue(ctx); err != nil {
			t.Fatal(err)
		}
		passes++
		got, err := e.Job(ctx, submitted.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.State != engine.JobQueued && got.State != engine.JobRunning {
			return got, job, passes
		}
		clk.Advance(time.Hour)
	}
	t.Fatal("the job did not end")
	return engine.Job{}, nil, 0
}

// Through the engine: a settled refusal ends the job on its first pass with
// the agent's reason, after one read and without any import or bind.
func TestEngineParksSettledLDAPSRefusalWithoutImport(t *testing.T) {
	t.Parallel()
	for _, reason := range deterministic {
		t.Run(reason, func(t *testing.T) {
			h := &scriptedDC{readErr: hostReport(reason)}
			got, _, passes := runRotation(t, h)
			if got.State != engine.JobNeedsAttention || got.CauseCode != reason || passes != 1 {
				t.Fatalf("state %s cause %s after %d passes", got.State, got.CauseCode, passes)
			}
			if !slices.Equal(h.kinds(), []string{workerchan.Inventory}) {
				t.Fatalf("operations: %v", h.kinds())
			}
		})
	}
}

// A transient refusal keeps the bounded retry: the same read is repeated up
// to the engine's limit, then parks with the host's cause, and still no
// import or bind is offered.
func TestEngineRetriesTransientLDAPSReadThenParks(t *testing.T) {
	t.Parallel()
	for _, reason := range transient {
		t.Run(reason, func(t *testing.T) {
			h := &scriptedDC{readErr: hostReport(reason)}
			got, _, _ := runRotation(t, h)
			reads := h.kinds()
			if got.State != engine.JobNeedsAttention || got.CauseCode != reason || len(reads) != engine.DefaultPolicy.MaxAttempts {
				t.Fatalf("state %s cause %s, operations %v", got.State, got.CauseCode, reads)
			}
			if slices.ContainsFunc(reads, func(k string) bool { return k != workerchan.Inventory }) {
				t.Fatalf("a write was offered: %v", reads)
			}
		})
	}
}

// The ordinary rotation is unchanged apart from the one read before the
// import: plan read, live read, import, bind.
func TestEngineRotationSucceedsWithTheLiveReadBeforeImport(t *testing.T) {
	t.Parallel()
	h := &scriptedDC{served: servedLeaf}
	got, job, _ := runRotation(t, h)
	want := []string{workerchan.Inventory, workerchan.Inventory, workerchan.ImportPFX, workerchan.Bind}
	if got.State != engine.JobSucceeded || job.finished != nil || !slices.Equal(h.kinds(), want) {
		t.Fatalf("state %s (%v), operations %v", got.State, job.finished, h.kinds())
	}
	bind := h.ops[3]
	if bind.Previous == nil || *bind.Previous != servedLeaf || bind.Fingerprint != newLeaf {
		t.Fatalf("bind %+v", bind)
	}
}

// A job whose plan saw an eligible controller and whose import runs after the
// NTDS store emptied (a resumed or older job) parks at the live read: the
// private key is never offered.
func TestEngineImportStopsWhenTheControllerChangedAfterThePlan(t *testing.T) {
	t.Parallel()
	for _, reason := range deterministic {
		t.Run(reason, func(t *testing.T) {
			h := &scriptedDC{served: servedLeaf, readErr: hostReport(reason), failFrom: 1}
			got, _, passes := runRotation(t, h)
			if got.State != engine.JobNeedsAttention || got.CauseCode != reason || passes != 1 ||
				!slices.Equal(h.kinds(), []string{workerchan.Inventory, workerchan.Inventory}) {
				t.Fatalf("state %s cause %s after %d passes, operations %v", got.State, got.CauseCode, passes, h.kinds())
			}
		})
	}
	// A transient read before the import retries the import step without an
	// import, then parks with the host's cause.
	h := &scriptedDC{served: servedLeaf, readErr: hostReport("binding_ldaps_probe_unavailable"), failFrom: 1}
	got, _, _ := runRotation(t, h)
	if got.State != engine.JobNeedsAttention || got.CauseCode != "binding_ldaps_probe_unavailable" ||
		slices.Contains(h.kinds(), workerchan.ImportPFX) || len(h.kinds()) != 1+engine.DefaultPolicy.MaxAttempts {
		t.Fatalf("state %s cause %s, operations %v", got.State, got.CauseCode, h.kinds())
	}
}

// Rollback binds the previous leaf back and reads nothing first: the live
// check belongs to the import only.
func TestRollbackIsNotHeldByTheLiveCheck(t *testing.T) {
	t.Parallel()
	h := &scriptedDC{readErr: hostReport("binding_ldaps_store_empty")}
	b := ldaps(testDC)
	err := New().Rollback(t.Context(), adapters.Target{ConnectionID: "con", External: h}, []adapters.Binding{b},
		map[string]adapters.Change{b.Key(): {From: newLeaf, To: servedLeaf}})
	if err != nil || !slices.Equal(h.kinds(), []string{workerchan.Bind}) {
		t.Fatalf("rollback: %v, operations %v", err, h.kinds())
	}
}
