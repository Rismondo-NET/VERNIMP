package deploy

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

func TestResolveServiceApplyObserveOnlyDecisions(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		observe    bool
		resolution *ApplyResolution
		allowed    bool
	}{
		{name: "plain retry", observe: true, allowed: true},
		{name: "check again", observe: true, resolution: &ApplyResolution{Intent: "intent", Decision: "check_again"}, allowed: true},
		{name: "stale intent", observe: true, resolution: &ApplyResolution{Intent: "stale", Decision: "check_again"}},
		{name: "observe confirm refused", observe: true, resolution: &ApplyResolution{Intent: "intent", Decision: "confirm_restarted"}},
		{name: "observe restart refused", observe: true, resolution: &ApplyResolution{Intent: "intent", Decision: "restart_again"}},
		{name: "stop cannot use ordinary retry", observe: true, resolution: &ApplyResolution{Intent: "intent", Decision: StopWaitingForActivation, Reason: "test"}},
		{name: "active restart needs decision"},
		{name: "active restart cannot check again", resolution: &ApplyResolution{Intent: "intent", Decision: "check_again"}},
	}
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "apply.db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	clk := clock.NewFake(clock.Real().Now())
	d := &Deployer{DB: db, Clock: clk, Audit: audit.New(db, clk)}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tx, err := db.SQL().BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err := tx.ExecContext(ctx, `PRAGMA defer_foreign_keys=ON`); err != nil {
				t.Fatal(err)
			}
			if err := store.CreateDeployment(ctx, tx, store.Deployment{ID: "delivery", State: StateNeedsAttention, LastError: "parked"}); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO service_apply_journal
				(intent_id,job_id,binding_id,selection,state,intended_ms) VALUES ('intent','job','binding','target','intended',0)`); err != nil {
				t.Fatal(err)
			}
			j := engine.Job{ID: "job", Kind: Kind, SubjectID: "delivery", State: engine.JobNeedsAttention, CauseCode: cause.ServiceApplyUnknown,
				CauseEvidence: map[string]any{"observeOnly": tt.observe, "applyIntent": "intent", "bindingId": "binding"}}
			if err := d.ResolveServiceApply(ctx, tx, j, "operator", tt.resolution); (err == nil) != tt.allowed {
				t.Fatalf("allowed=%t, got %v", tt.allowed, err)
			}
			dep, err := store.GetDeployment(ctx, tx, j.SubjectID)
			if err != nil || (dep.State == StatePending) != tt.allowed {
				t.Fatalf("unexpected deployment state: %s (%v)", dep.State, err)
			}
			intent, err := readServiceApply(ctx, tx, j.ID, "binding")
			if err != nil || intent.state != "intended" {
				t.Fatalf("retry changed the reservation: %+v (%v)", intent, err)
			}
		})
	}
}

func TestReleaseServiceApplyRecordsOnlyObservedConfiguration(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "apply-readback.db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	clk := clock.NewFake(at.Add(time.Minute))
	d := &Deployer{DB: db, Clock: clk, Audit: audit.New(db, clk)}
	for _, tt := range []struct {
		name, fingerprint, want string
		empty                   bool
		wantAt                  time.Time
	}{
		{name: "unknown fingerprint", want: "last", wantAt: at},
		{name: "confirmed empty", empty: true, wantAt: clk.Now()},
		{name: "reported fingerprint", fingerprint: "current", want: "current", wantAt: clk.Now()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			tx, err := db.SQL().BeginTx(ctx, nil)
			must(err)
			defer tx.Rollback()
			_, err = tx.ExecContext(ctx, `PRAGMA defer_foreign_keys=ON`)
			must(err)
			must(store.CreateDeployment(ctx, tx, store.Deployment{ID: "delivery", State: StateNeedsAttention}))
			p := store.DeploymentBinding{DeploymentID: "delivery", BindingID: "binding", Key: "place", State: store.BindWriting,
				ConfiguredFP: "last", ConfiguredRead: at}
			must(store.CreateDeploymentBinding(ctx, tx, p))
			_, err = tx.ExecContext(ctx, `INSERT INTO service_apply_journal
				(intent_id,job_id,binding_id,selection,state,intended_ms) VALUES ('intent','job','binding','target','intended',0)`)
			must(err)
			j := engine.Job{ID: "job", SubjectID: p.DeploymentID}
			intent, err := readServiceApply(ctx, tx, j.ID, p.BindingID)
			must(err)
			st := adapters.State{Fingerprints: map[string]string{p.Key: tt.fingerprint}, EmptySelections: map[string]bool{p.Key: tt.empty}}
			evidence := map[string]any{"observeOnly": true}
			must(d.releaseServiceApply(ctx, tx, j, p, intent, st, evidence, cause.ServiceApplyNotActivated, "system", ""))
			got, err := store.ListDeploymentBindings(ctx, tx, p.DeploymentID)
			must(err)
			if len(got) != 1 || got[0].ConfiguredFP != tt.want || !got[0].ConfiguredRead.Equal(tt.wantAt) || got[0].State != store.BindBound {
				t.Fatalf("release stored %+v, want %q at %s and a bound place", got, tt.want, tt.wantAt)
			}
			value, known := evidence["configuredFingerprint"]
			if known != (tt.fingerprint != "" || tt.empty) || (known && value != tt.fingerprint) {
				t.Fatalf("release evidence: %v", evidence)
			}
		})
	}
}

type manifestApplyMode struct {
	adapters.BindingApplyAdapter
	observe bool
}

func (a manifestApplyMode) Manifest() adapters.Manifest {
	return adapters.Manifest{Capabilities: adapters.Capabilities{ApplyObserveOnly: a.observe}}
}

type bindingApplyMode struct{ manifestApplyMode }

func (bindingApplyMode) ApplyObserveOnly(b adapters.Binding) bool {
	return b.Params["profile"] == "observe"
}

func TestServiceApplyEvidenceUsesManifestAndBindingMode(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		adapter adapters.BindingApplyAdapter
		profile string
		want    bool
	}{
		{"manifest", manifestApplyMode{observe: true}, "", true},
		{"binding overrides to observe", bindingApplyMode{manifestApplyMode{observe: false}}, "observe", true},
		{"binding overrides to restart", bindingApplyMode{manifestApplyMode{observe: true}}, "restart", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := adapters.Binding{Params: map[string]string{"profile": tt.profile}}
			evidence := serviceApplyEvidence(tt.adapter, b, "binding", "intent")
			if (evidence["observeOnly"] == true) != tt.want || evidence["applyIntent"] != "intent" || evidence["bindingId"] != "binding" {
				t.Fatalf("incorrect mode evidence: %v", evidence)
			}
		})
	}
}
