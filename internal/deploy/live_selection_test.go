package deploy

import (
	"context"
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// liveFixture records what it is asked before the import and answers with err.
type liveFixture struct {
	adapters.Adapter
	err      error
	asked    int
	bindings []adapters.Binding
	planned  []adapters.Place
}

func (a *liveFixture) CheckLiveSelections(_ context.Context, _ adapters.Target, _ adapters.Request, b []adapters.Binding, p []adapters.Place) error {
	a.asked++
	a.bindings, a.planned = b, p
	return a.err
}

func TestImportAsksForLiveSelectionsWithThePlan(t *testing.T) {
	t.Parallel()
	places := []store.DeploymentBinding{
		{Key: "ldaps?dc_fqdn=dc01.corp.example", Kind: "ldaps", Params: map[string]string{"dc_fqdn": "dc01.corp.example"},
			Previous: []string{"old"}, Replaces: "old", ReplacesFingerprint: "old"},
		{Key: "windows_store", Kind: "windows_store", Params: map[string]string{}},
	}
	a := &liveFixture{}
	if err := checkLiveSelectionsBeforeImport(t.Context(), a, adapters.Target{}, adapters.Request{Fingerprint: "new"}, places); err != nil {
		t.Fatal(err)
	}
	if a.asked != 1 || len(a.bindings) != 2 || a.bindings[0].Params["dc_fqdn"] != "dc01.corp.example" ||
		a.planned[0].Key != places[0].Key || a.planned[0].ReplacesFingerprint != "old" || a.planned[1].ReplacesFingerprint != "" {
		t.Fatalf("asked %d with %v / %v", a.asked, a.bindings, a.planned)
	}

	// The adapter's refusal is the import step's result, unchanged.
	refusal := &engine.Parked{Code: "binding_ldaps_store_empty", Reason: "x"}
	a = &liveFixture{err: refusal}
	if err := checkLiveSelectionsBeforeImport(t.Context(), a, adapters.Target{}, adapters.Request{}, places); !errors.Is(err, refusal) {
		t.Fatalf("got %v", err)
	}

	// Nothing planned asks nothing; an adapter without the check is not asked.
	a = &liveFixture{}
	if err := checkLiveSelectionsBeforeImport(t.Context(), a, adapters.Target{}, adapters.Request{}, nil); err != nil || a.asked != 0 {
		t.Fatalf("asked %d: %v", a.asked, err)
	}
	if err := checkLiveSelectionsBeforeImport(t.Context(), struct{ adapters.Adapter }{}, adapters.Target{}, adapters.Request{}, places); err != nil {
		t.Fatal(err)
	}
}
