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
	certificate := "/api/v1/certificates/" + w.certID
	c.must(204, "PUT", certificate+"/name", map[string]any{"name": "lab wildcard renamed", "currentName": "lab wildcard"})
	c.must(204, "PUT", certificate+"/name", map[string]any{"name": "lab wildcard", "currentName": "lab wildcard renamed"})
	c.must(200, "GET", "/api/v1/search?q=lab", nil)
	days := w.get(certificate)["renewBeforeDays"]
	c.must(204, "PUT", certificate+"/renewal-timing", map[string]any{"renewBeforeDays": 20, "currentRenewBeforeDays": days})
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
	revokePath, revokeBody := acmeRevokeRequest(archived)
	ac.must(200, "POST", revokePath, revokeBody)
	w.exercised[acmeRevokeRoute] = archived.exercised[acmeRevokeRoute]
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

	// Deleting for good needs an archived certificate and its own confirmation.
	deleted := exerciseCertificateDeletion(t)
	for _, key := range certificateDeletionRoutes {
		w.exercised[key] = deleted.exercised[key]
	}

	switched := exerciseBindingSwitch(t)
	for _, key := range []string{
		"POST /api/v1/consumers/{id}/bindings/{bindingId}/switch-preview",
		"PUT /api/v1/consumers/{id}/bindings/{bindingId}/certificate",
	} {
		w.exercised[key] = switched.exercised[key]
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

func exerciseBindingSwitch(t *testing.T) *world {
	t.Helper()
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	replacement := w.certID
	c := w.admin()
	w.certID = id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "Original definition", "names": []string{"fw.lab.example.test", "vpn.lab.example.test"}, "caProfileId": w.caID, "dnsProfileId": w.dnsID, "environment": "lab", "keyPolicy": "ecdsa-p256"}))
	w.bind(nil)
	writes := len(w.dev.Writes())
	path := "/api/v1/consumers/" + w.consumerID + "/bindings/" + w.bindingID
	preview := c.must(200, "POST", path+"/switch-preview", map[string]any{"certificateId": replacement})
	question := map[string]any{"action": "pair", "consumerId": w.consumerID, "certificateId": replacement, "bindingId": w.bindingID, "versionId": preview["versionId"]}
	need := c.must(200, "POST", approvals+"/preview", question)
	w.approve(c, map[string]any{"kind": "single_use", "action": "pair", "reason": "Switch this service", "objects": need["named"]})
	changed := id(w, c.must(200, "PUT", path+"/certificate", map[string]any{"certificateId": replacement, "reviewToken": preview["reviewToken"]}))
	bindings := objects(w.get("/api/v1/consumers/" + w.consumerID)["bindings"])
	if len(bindings) != 1 || bindings[0]["id"] != changed || changed == w.bindingID || bindings[0]["certificateId"] != replacement || bindings[0]["switchPending"] != true || len(w.dev.Writes()) != writes {
		t.Fatal("the reviewed switch must replace just the pairing and wait for delivery")
	}
	return w
}
