package httpapi

import "testing"

// closedInTenants lists every session route of a tenant's own data that tenant
// mode still refuses, and why. A route leaves this list when its handler has
// been read with both databases in mind (tenantHandled, agentAdminPath). A new
// route that crosses fails here until its owner decides.
var closedInTenants = map[string]string{
	"GET /api/v1/backup-status":             ofThePlatform,
	"GET /api/v1/updates/expiry-warnings":   ofThePlatform,
	"PUT /api/v1/settings/metrics":          ofThePlatform,
	"POST /api/v1/settings/metrics-token":   ofThePlatform,
	"DELETE /api/v1/settings/metrics-token": ofThePlatform,
}

const (
	ofThePlatform = "one state for the whole installation; the provider's, not a customer's"
)

func TestClosedTenantRoutes(t *testing.T) {
	known := map[string]route{}
	for _, rt := range new(Server).routes() {
		key := rt.method + " " + rt.path
		known[key] = rt
		if rt.scope != scopeTenant || rt.via != viaSession || rt.public {
			continue
		}
		reason, listed := closedInTenants[key]
		switch open := splitRoute(rt); {
		case !open && !listed:
			t.Errorf("%s is closed in tenant mode. Read its handler: if every write stays in the tenant's database or is handed over, open it in route_scope.go (tenantHandled); otherwise list it here with the reason", key)
		case open && listed:
			t.Errorf("%s is open in tenant mode but listed as closed: %s", key, reason)
		}
	}
	for key, reason := range closedInTenants {
		if _, ok := known[key]; !ok || reason == "" {
			t.Errorf("%s: no such route, or no reason", key)
		}
	}
	for key, how := range tenantHandled {
		rt, ok := known[key]
		if _, crosses := crossings[key]; !ok || !crosses || how == "" || rt.scope != scopeTenant || rt.via != viaSession || rt.public {
			t.Errorf("%s: only an inventoried crossing of a tenant session route can be handled, with a sentence on how", key)
		}
	}
}
