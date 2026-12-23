package httpapi

import (
	"context"
	"maps"
	"net/http"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// closedTenants returns why each closed tenant is not open. The start of the
// service, and a tenant that cannot end withdrawn access (cannotFollow in
// internal/app), record it as an open platform alert.
func closedTenants(ctx context.Context, platform store.Querier) (map[string]string, error) {
	alerts, err := store.ListAlertsByState(ctx, platform, "open")
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, a := range alerts {
		if a.ObjectType == "tenant" && a.Condition == cause.TenantUnavailable {
			out[a.ObjectID] = a.Message
		}
	}
	return out, nil
}

// closedTenantIDs names the closed tenants to a platform administrator: their
// alert is in the platform database, which no page of a tenant reads.
func (s *Server) closedTenantIDs(ctx context.Context, tenant authn.TenantSession) []string {
	if !s.splitEdge() || !tenant.PlatformAdmin {
		return nil
	}
	closed, err := closedTenants(ctx, s.platformDB())
	if err != nil {
		s.Log.Error("cannot read the closed tenants") // a sign-in must not fail on it
		return nil
	}
	return slices.Sorted(maps.Keys(closed))
}

// tenantUnavailable answers for a tenant without a running cell. The caller
// must have a role in it. Only platform administrators get the reason: it
// concerns files on the server.
func (s *Server) tenantUnavailable(c *call, id string) (int, any, error) {
	closed, err := closedTenants(c.r.Context(), s.platformDB())
	if err != nil {
		return failed(err)
	}
	reason, ok := closed[id]
	if !ok {
		return http.StatusServiceUnavailable, map[string]string{"error": "This tenant is not available."}, nil
	}
	if !c.tenant.PlatformAdmin {
		reason = "Its data could not be verified, opened or changed. Contact a platform administrator."
	}
	return http.StatusServiceUnavailable, map[string]string{"code": "tenant_closed", "error": reason}, nil
}
