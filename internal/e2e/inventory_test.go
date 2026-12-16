package e2e_test

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type endpointChecks map[string]func(*world, *client)

var (
	beforeSignOut = endpointChecks{}
	afterSignOut  = endpointChecks{}
)

func registerEndpointChecks(checks endpointChecks, area string, run func(*world, *client)) {
	if _, exists := checks[area]; exists {
		panic(fmt.Sprintf("duplicate endpoint checks for %q", area))
	}
	checks[area] = run
}

// TestEveryEndpointAnswers succeeds on every route at least once; each answer
// and accepted request is validated against api/openapi.yaml by the client.
func TestEveryEndpointAnswers(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	c := exerciseCoreEndpoints(t, w)
	for _, area := range slices.Sorted(maps.Keys(beforeSignOut)) {
		beforeSignOut[area](w, c)
	}
	original, err := store.GetConsumer(w.ctx, w.app.DB.SQL(), w.consumerID)
	if err != nil {
		t.Fatal(err)
	}
	unused := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "Unused destination", "connectionProfileId": original.ConnectionProfileID, "adapter": original.Adapter}))
	c.must(204, "PUT", "/api/v1/consumers/"+unused+"/name", map[string]any{"name": "Unused destination renamed", "currentName": "Unused destination"})
	windowPath := "/api/v1/consumers/" + unused + "/delivery-window"
	c.must(200, "GET", windowPath+"?days=daily&startUtc=18%3A00&endUtc=20%3A00", nil)
	c.must(204, "PUT", windowPath, map[string]any{"current": "off", "days": "daily", "startUtc": "18:00", "endUtc": "20:00"})
	c.must(204, "PUT", windowPath, map[string]any{"current": "daily 18:00-20:00", "days": "off", "startUtc": "", "endUtc": ""})
	c.must(204, "DELETE", "/api/v1/consumers/"+unused, nil)
	// Last of the consumer routes: the pairing ends, nothing is written.
	writes := len(w.dev.Writes())
	w.admin().must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+w.bindingID, nil)
	w.admin().must(204, "PUT", "/api/v1/certificates/"+w.certID+"/archived", map[string]any{"archived": true, "confirmName": "lab wildcard"})
	if len(w.dev.Writes()) != writes {
		t.Error("removing a binding wrote to the device")
	}
	c.must(204, "DELETE", "/api/v1/session", nil)
	for _, area := range slices.Sorted(maps.Keys(afterSignOut)) {
		afterSignOut[area](w, nil)
	}
	// Other routes replace the adapter registry, so the parked upload needs a
	// separate world. Run it last because Pebble's DNS handler is process-wide.
	upload, admin, _, dep := parkedEntraUpload(t, false)
	admin.must(200, "POST", "/api/v1/deployments/"+dep.ID+"/upload-resolution", map[string]any{"bindingId": upload.bindingID})
	const uploadRoute = "POST /api/v1/deployments/{id}/upload-resolution"
	w.exercised[uploadRoute] = upload.exercised[uploadRoute]
	// Retiring needs a stopped delivery left without a place, in its own world.
	orphan, dep2 := orphanedParkedDelivery(t)
	orphan.admin().must(200, "POST", "/api/v1/deployments/"+dep2["id"].(string)+"/retire", nil)
	const retireRoute = "POST /api/v1/deployments/{id}/retire"
	w.exercised[retireRoute] = orphan.exercised[retireRoute]
	// Archive needs a completed delivery, unlike retirement.
	archived := newWorld(t)
	archived.configure(options{})
	archived.issue()
	archived.drive()
	ac := archived.admin()
	target := "/api/v1/consumers/" + archived.consumerID
	name := archived.get(target)["name"]
	ac.must(204, "DELETE", target+"/bindings/"+archived.bindingID, nil)
	ac.must(204, "POST", target+"/archive", map[string]any{"name": name})
	const archiveRoute = "POST /api/v1/consumers/{id}/archive"
	w.exercised[archiveRoute] = archived.exercised[archiveRoute]
	stopped, paired := approvalParkedAfterPlanning(t)
	stopped.admin().must(200, "POST", "/api/v1/deployments/"+paired["id"].(string)+"/stop", nil)
	const stopRoute = "POST /api/v1/deployments/{id}/stop"
	w.exercised[stopRoute] = stopped.exercised[stopRoute]
	// A separate DNS double simulates an uncertain removal and its later review.
	cleanup := exerciseDNSCleanup(t)
	const cleanupRoute = "POST /api/v1/dns-profiles/{id}/test-cleanup"
	w.exercised[cleanupRoute] = cleanup.exercised[cleanupRoute]
	// The first setup of a binding needs an agent that runs it, in its own world.
	ldaps := exerciseLDAPSInitialization(t)
	for _, key := range ldapsInitializationRoutes {
		w.exercised[key] = ldaps.exercised[key]
	}

	for _, r := range httpapi.Routes() {
		if strings.HasPrefix(r.Path, "/worker/") {
			continue
		} // separate worker listener
		if key := r.Method + " " + r.Path; !w.exercised[key] {
			t.Errorf("%s never succeeded in this test", key)
		}
	}
}
