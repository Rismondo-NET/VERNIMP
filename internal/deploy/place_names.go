package deploy

import (
	"context"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
)

// checkPlacesBeforeImport asks the adapter again, right before the import that
// sends the private key, whether every planned place can take this leaf on
// this target. A job planned before the adapter could tell, or resumed after
// the target or the pairing changed, stops here instead of at the host.
func checkPlacesBeforeImport(ctx context.Context, a adapters.Adapter, t adapters.Target, req adapters.Request, places []adapters.Binding) error {
	target, checksTarget := a.(adapters.TargetBindingCheck)
	names, checksNames := a.(adapters.PlaceNameCheck)
	for _, b := range places {
		if checksTarget {
			if err := target.CheckTargetBinding(ctx, t, b); err != nil {
				return err
			}
		}
		if checksNames {
			if err := names.CheckPlaceNames(b, "", adapters.LeafNames(req.Bundle.Leaf)); err != nil {
				return err
			}
		}
	}
	return nil
}
