package deploy

import (
	"context"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// liveSelectionCheck is an adapter whose target can make a planned place
// ineligible after the plan, which only a fresh read of the target shows. The
// adapter decides which places need the read; it writes nothing.
type liveSelectionCheck interface {
	CheckLiveSelections(ctx context.Context, t adapters.Target, req adapters.Request, bindings []adapters.Binding, planned []adapters.Place) error
}

// checkLiveSelectionsBeforeImport asks the adapter, right before the import
// that sends the private key, whether the places still are what the plan
// recorded. A job resumed long after its plan, or planned by an earlier
// release, stops here instead of handing the key to a target that changed.
func checkLiveSelectionsBeforeImport(ctx context.Context, a adapters.Adapter, t adapters.Target, req adapters.Request, places []store.DeploymentBinding) error {
	live, ok := a.(liveSelectionCheck)
	if !ok || len(places) == 0 {
		return nil
	}
	planned := make([]adapters.Place, len(places))
	for i, p := range places {
		planned[i] = adapters.Place{Key: p.Key, Current: p.Previous, Replaces: p.Replaces, ReplacesFingerprint: p.ReplacesFingerprint}
	}
	return live.CheckLiveSelections(ctx, t, req, selections(places), planned)
}
