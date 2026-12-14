package httpapi

import (
	"context"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// placeProblem asks the adapter whether a pairing, as it is stored, names a
// place its target and certificate can serve. The answer is shown with the
// binding so an operator can correct it; nothing is changed for it. The name
// of an enrolled host is compared only for viewers who may see the host's
// connection.
func (s *Server) placeProblem(ctx context.Context, adapter adapters.Adapter, consumer store.Consumer, b store.Binding, cert store.Certificate) (*causeView, error) {
	checker, ok := adapter.(adapters.PlaceNameCheck)
	if !ok {
		return nil, nil
	}
	var target string
	if adapter.Manifest().Capabilities.AsyncExternalActor && authz.VisibleOwner(ctx, "") {
		var err error
		if target, err = workerchan.ConnectionHostname(ctx, s.db(), consumer.ConnectionProfileID); err != nil {
			return nil, err
		}
	}
	var names []string
	if len(cert.Names) > 0 {
		names = slices.Clone(cert.Names)
	}
	if err := checker.CheckPlaceNames(adapters.Binding{Kind: b.Kind, Params: b.Params}, target, names); err != nil {
		return newCause(cause.Of(err), false, "error"), nil
	}
	return nil, nil
}
