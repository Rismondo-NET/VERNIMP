package lifecycle

import (
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func init() {
	registerActionRoles(map[string]authz.Action{
		"SystemSetups": authz.Read, "SystemSetup": authz.Read, "SetupApprovalInput": authz.Manage, "CheckSystemSetup": authz.Manage, "SaveSystemSetup": authz.Manage,
		"ContinueSystemSetup": authz.Manage, "RemoveSystemSetup": authz.Manage, "KnownCertificates": authz.Manage,
	})
}

func TestSuggestedCA(t *testing.T) {
	ca := func(id, env string) store.CAProfile { return store.CAProfile{ID: id, Environment: env} }
	for name, c := range map[string]struct {
		connection string
		usable     []store.CAProfile
		want       string
	}{
		"none":                         {store.EnvProduction, nil, ""},
		"staging before production":    {store.EnvProduction, []store.CAProfile{ca("p", store.EnvProduction), ca("s", store.EnvStaging)}, "s"},
		"the only one is production":   {store.EnvProduction, []store.CAProfile{ca("p", store.EnvProduction)}, "p"},
		"a lab system uses the lab CA": {store.EnvLab, []store.CAProfile{ca("s", store.EnvStaging), ca("l", store.EnvLab)}, "l"},
		"two of a kind are a choice":   {store.EnvProduction, []store.CAProfile{ca("a", store.EnvStaging), ca("b", store.EnvStaging), ca("p", store.EnvProduction)}, ""},
	} {
		if got := suggestedCA(c.usable, c.connection).ID; got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestFreeName(t *testing.T) {
	long := strings.Repeat("long-name.", 12)
	for _, c := range []struct {
		want string
		used []string
		name string
	}{
		{"fw.example.test", nil, "fw.example.test"},
		{"fw.example.test", []string{"FW.example.test"}, "fw.example.test 2"},
		{"fw.example.test", []string{"fw.example.test", "fw.example.test 2"}, "fw.example.test 3"},
		{" *.example.test ", nil, "example.test"},
		{"\u00e9\u4e2d", nil, "System"},
	} {
		if got := freeName(c.want, c.used); got != c.name {
			t.Errorf("freeName(%q) = %q, want %q", c.want, got, c.name)
		}
	}
	first := freeName(long, nil)
	second := freeName(long, []string{first})
	if len(first) > 64 || len(second) > 64 || first == second || checkName(first) != nil || checkName(second) != nil {
		t.Errorf("long names: %q, %q", first, second)
	}
}

// The scheduler reads a setup again once it has the lock: a person may have
// finished or removed it while the scheduler waited.
func TestScheduledSetupIsReadAgainUnderTheLock(t *testing.T) {
	r := newConsumerRemoval(t)
	setup := store.SystemSetup{ID: "sup_1", AuthorID: "usr_gone", ConnectionProfileID: "connection", State: store.SetupOpen, Created: r.clk.Now(), Updated: r.clk.Now(),
		Plan: store.SetupPlan{Names: []string{"a.example.test"}, Places: []store.SetupPlace{{Kind: "any"}}}}
	r.must(store.CreateSystemSetup(t.Context(), r.db.SQL(), setup))
	finished := setup
	finished.State = store.SetupFinished
	for _, c := range []struct {
		name   string
		change func() error
	}{
		{"finished", func() error { return store.UpdateSystemSetup(t.Context(), r.db.SQL(), finished) }},
		{"removed", func() error {
			return r.db.Tx(t.Context(), func(tx *sql.Tx) error { return store.DeleteSystemSetup(t.Context(), tx, "sup_1") })
		}},
	} {
		unlock, err := r.s.lockSetups(t.Context(), "connection")
		r.must(err)
		done := make(chan error)
		go func() { done <- r.s.scheduleSystemSetup(t.Context(), setup) }()
		r.must(c.change())
		unlock()
		r.must(<-done)
		if now, err := store.GetSystemSetup(t.Context(), r.db.SQL(), "sup_1"); err == nil && store.JSONString(now) != store.JSONString(finished) {
			t.Fatalf("%s: the scheduler went on with what it had read before: %+v", c.name, now)
		}
	}
}

// A delivery that waits for the maintenance window is not at work.
func TestSetupStepWaitsForTheWindow(t *testing.T) {
	step := func(state, code string, evidence map[string]any) SetupStep {
		st := SetupStep{Key: SetupStepPlace, State: SetupWaiting}
		setupJob(&st, engine.Job{ID: "job", State: state, CauseCode: code, CauseEvidence: evidence})
		return st
	}
	opens := time.Date(2026, 3, 1, 2, 0, 0, 0, time.UTC)
	if st := step(engine.JobQueued, causes.DeliveryWindowClosed, map[string]any{"opensAt": opens.Format(time.RFC3339)}); st.State != SetupWaiting || st.OpensAt == nil || !st.OpensAt.Equal(opens) || st.Problem != nil {
		t.Errorf("closed: %+v", st)
	}
	if st := step(engine.JobQueued, causes.DeliveryWindowClosed, map[string]any{"windowTooShort": true}); st.State != SetupPerson || st.Problem == nil || !strings.Contains(st.Problem.Message, "Make it longer") {
		t.Errorf("too short: %+v", st)
	}
	if st := step(engine.JobQueued, causes.DeviceUnreachable, nil); st.State != SetupWorking {
		t.Errorf("another wait: %+v", st)
	}
}
