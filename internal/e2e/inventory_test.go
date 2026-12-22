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

	// Moving every certificate of a CA needs production ones and a directory.
	reissued := exerciseCAReissue(t)
	for _, key := range caReissueRoutes {
		w.exercised[key] = reissued.exercised[key]
	}

	// So does erasing the keys of versions that expired long ago.
	const expiredRoute = "POST /api/v1/certificates/{id}/expired-keys/erase"
	directory := exerciseADCSDirectory(t)
	for _, key := range []string{"GET /api/v1/hosts/{id}/adcs-directory", "POST /api/v1/hosts/{id}/adcs-directory"} {
		w.exercised[key] = directory.exercised[key]
	}
	w.exercised[expiredRoute] = exerciseExpiredKeyErasure(t).exercised[expiredRoute]
	w.exercised[cleanupReauthRoute] = exerciseCleanupReauth(t).exercised[cleanupReauthRoute]

	// An email is sent again only after an unknown or a failed outcome.
	const sendAgain = "POST /api/v1/customer-reports/{id}/send-again"
	w.exercised[sendAgain] = exerciseReportEmailRepeat(t).exercised[sendAgain]

	switched := exerciseBindingSwitch(t)
	for _, key := range []string{
		"POST /api/v1/consumers/{id}/bindings/{bindingId}/switch-preview",
		"PUT /api/v1/consumers/{id}/bindings/{bindingId}/certificate",
	} {
		w.exercised[key] = switched.exercised[key]
	}

	// Devices sign with the wall clock, so SCEP needs worlds of its own.
	for _, scep := range []*world{exerciseSCEP(t), exerciseSCEPGrant(t), exerciseSCEPIntune(t), exerciseSCEPADCS(t), exerciseEST(t)} {
		for key := range scep.exercised {
			if strings.Contains(key, "/scep-profiles") || strings.Contains(key, " /scep/") || strings.Contains(key, "/est/") || strings.HasSuffix(key, "/registration-certificates") {
				w.exercised[key] = true
			}
		}
	}

	// Preparation belongs only to this fixture, never to a combined world.
	const tenantSwitch = "POST /api/v1/session/switch"
	w.exercised[tenantSwitch] = exerciseTenantSession(t).exercised[tenantSwitch]
	const create = "POST " + tenantCreateURL
	w.exercised[create] = exerciseTenantCreate(t).exercised[create]
	stateKey := "POST " + tenantStateURL
	w.exercised[stateKey] = exerciseTenantState(t).exercised[stateKey]
	saml := exerciseTenantSAMLConfiguration(t)
	for _, key := range []string{"GET " + tenantSAMLURL, "POST " + tenantSAMLURL} {
		w.exercised[key] = saml.exercised[key]
	}
	tenantLDAP := exerciseTenantLDAP(t)
	for _, key := range tenantLDAPRoutes {
		w.exercised[key] = tenantLDAP.exercised[key]
	}
	registry := exerciseTenantRegistry(t)
	for _, key := range []string{"GET /api/v1/tenants", "POST /api/v1/tenants/rename", "POST /api/v1/tenants/retention", "POST /api/v1/tenants/restore", "POST " + networksURL, "POST " + networksReviewURL} {
		w.exercised[key] = registry.exercised[key]
	}
	installation := exerciseInstallationAlerts(t)
	for _, key := range installationRoutes {
		w.exercised[key] = installation.exercised[key]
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

func exerciseTenantSession(t *testing.T) *world {
	t.Helper()
	w := newWorld(t)
	w.bootstrapAdmin(w.newClient())
	q := w.app.DB.SQL()
	if err := store.SetDatabaseRole(w.ctx, q, store.DatabaseRole{Role: "combined"}, store.DatabaseRole{Role: "platform", Preparing: true}); err != nil {
		t.Fatal(err)
	}
	if err := w.app.Auth.PrepareTenantAccess(w.ctx, "first", "First"); err != nil {
		t.Fatal(err)
	}
	version, err := store.SchemaVersion(w.ctx, q)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateTenant(w.ctx, q, store.Tenant{ID: "second", Name: "Second", SchemaVersion: version, Created: w.clk.Now()}); err != nil {
		t.Fatal(err)
	}
	c := w.admin()
	status, out := c.do("POST", "/api/v1/session/switch", map[string]string{"tenantId": "second"}, map[string]string{httpapi.TenantHeader: "first"})
	if status != 200 || out["activeTenantId"] != "second" {
		t.Fatalf("switch did not enter second tenant: status %d", status)
	}
	status, out = c.do("GET", "/api/v1/session", nil, map[string]string{httpapi.TenantHeader: "first"})
	if status != 409 || out["code"] != "tenant_changed" {
		t.Fatalf("stale page: status %d", status)
	}
	status, out = c.do("GET", "/api/v1/session", nil, nil)
	if status != 200 || out["activeTenantId"] != "second" {
		t.Fatalf("session did not retain second tenant: status %d", status)
	}
	// Return to the projected cell, so that a valid create would otherwise
	// succeed. Use the current CSRF token and vary only the tab assertion.
	c.csrf, _ = out["csrfToken"].(string)
	status, out = c.do("POST", "/api/v1/session/switch", map[string]string{"tenantId": "first"}, map[string]string{httpapi.TenantHeader: "second"})
	if status != 200 || out["activeTenantId"] != "first" {
		t.Fatalf("return to first: status %d", status)
	}
	c.csrf, _ = out["csrfToken"].(string)
	body := w.caBody("Fixture profile", nil)
	status, out = c.do("POST", "/api/v1/ca-profiles", body, map[string]string{httpapi.TenantHeader: "second"})
	if status != 409 || out["code"] != "tenant_changed" {
		t.Fatalf("stale create: status %d", status)
	}
	profiles, err := store.ListCAProfiles(w.ctx, q)
	if err != nil || len(profiles) != 0 {
		t.Fatal("expected no profiles after stale create")
	}
	status, _ = c.do("POST", "/api/v1/ca-profiles", body, map[string]string{httpapi.TenantHeader: "first"})
	if status != 201 {
		t.Fatalf("current create: status %d", status)
	}
	return w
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
