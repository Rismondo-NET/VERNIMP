package deploy

import (
	"context"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (d *Deployer) checkImportPlacement(ctx context.Context, s subject) error {
	if s.ver.ImportRestriction == "" {
		return nil
	}
	var bindings []store.Binding
	if s.dep.Mode != ModeImport {
		var err error
		bindings, err = store.ListBindings(ctx, d.DB.SQL(), s.consumer.ID, s.ver.CertificateID)
		if err != nil {
			return err
		}
	}
	err := store.CheckImportedVersionPlacement(ctx, d.DB.SQL(), s.ver, bindings, s.places)
	if errors.Is(err, store.ErrDiscoveryImportPlacement) {
		why := cause.Cause{Code: cause.DiscoveryImportRestricted}
		return &engine.Parked{Code: why.Code, Reason: cause.Sentence(why, false)}
	}
	return err
}
