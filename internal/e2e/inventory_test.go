package e2e_test

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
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

	for _, r := range httpapi.Routes() {
		if strings.HasPrefix(r.Path, "/worker/") {
			continue
		} // separate worker listener
		if key := r.Method + " " + r.Path; !w.exercised[key] {
			t.Errorf("%s never succeeded in this test", key)
		}
	}
}
