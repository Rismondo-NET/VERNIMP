package e2e_test

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/cloudflaredouble"
)

// Certificates from before the environment floor can still carry a lower label.
func (w *world) markLegacyLabCertificate(id string) {
	w.t.Helper()
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE certificates SET environment='lab' WHERE id=?`, id); err != nil {
		w.t.Fatal(err)
	}
}

// Production by derivation: nothing here is labelled production by a test
// except what an operator must label. The CA directory is production because it
// is not in the lab networks, and the device because its address is in the
// production list. Loopback is reachable through the test seam only.
func TestObjectsThatAreProductionByDerivationNeedApprovalsEndToEnd(t *testing.T) {
	w := newWorldWith(t, worldOptions{
		loopback: true, labNetworks: []string{"10.0.0.0/8"}, productionDevices: []string{"127.0.0.0/8"},
		productionDNS: true, stagingZones: []string{"example.test"},
	})
	w.cf.AddZone("example.test")
	w.mirror()
	w.serveZones("example.test")
	c := w.admin()

	// The CA profile: a label of lab is refused, and without a label it is
	// production.
	caBody := map[string]any{"name": "derived ca", "directoryUrl": w.ca.DirectoryURL, "tlsRootsPem": w.ca.TLSRootsPEM, "issuerRootsPem": w.ca.IssuerRootPEM}
	labelled := map[string]any{"environment": "lab"}
	for k, v := range caBody {
		labelled[k] = v
	}
	if status, out := c.do("POST", "/api/v1/ca-profiles", labelled, nil); status == 201 {
		t.Fatalf("a CA directory outside the lab networks was accepted as lab: %v", out)
	}
	w.caID = id(w, c.must(201, "POST", "/api/v1/ca-profiles", caBody))
	var derived map[string]any
	for _, p := range objects(c.must(200, "GET", "/api/v1/ca-profiles", nil)["caProfiles"]) {
		if p["id"] == w.caID {
			derived = p
		}
	}
	w.expect(derived, "environment", "production")

	// A lab DNS profile could not reach the doubles because their addresses
	// are outside the lab networks. The loopback test seam models a public
	// staging DNS API independently of the production-derived CA.
	w.dnsID = id(w, c.must(201, "POST", "/api/v1/dns-profiles", map[string]any{"name": "staging dns", "provider": "cloudflare",
		"environment": "staging", "zones": []string{"example.test"},
		"credential": map[string]any{"api_token": cloudflaredouble.Token}}))
	w.certID = id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "derived", "names": []string{"*.lab.example.test", "lab.example.test"},
		"caProfileId": w.caID, "dnsProfileId": w.dnsID, "keyPolicy": "ecdsa-p256"}))
	w.markLegacyLabCertificate(w.certID)

	// The device: a host in the production list is production, and a lab label
	// for it is refused.
	conn := map[string]any{"name": "prod fw", "adapter": fortios.Type, "host": w.dev.Host, "port": w.dev.Port,
		"pins": []string{w.dev.FactoryPin()}, "token": w.dev.Token}
	lab := map[string]any{"environment": "lab", "allowLoopback": true}
	for k, v := range conn {
		lab[k] = v
	}
	if status, out := c.do("POST", "/api/v1/connection-profiles", lab, nil); status == 201 {
		t.Fatalf("a device in the production list was accepted as lab: %v", out)
	}
	conn["environment"] = "production"
	w.connID = id(w, c.must(201, "POST", "/api/v1/connection-profiles", conn))
	w.consumerID = id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "prod fw", "adapter": fortios.Type,
		"connectionProfileId": w.connID, "environment": "production"}))
	w.bind([]endpoint{{w.dev.Port, "fw.lab.example.test"}})

	// Issuing reaches the CA: it needs an approval because of the CA profile.
	w.refusedFor(c, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil, "single-use")
	need := c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "issue", "certificateId": w.certID})
	w.expect(need, "production", true)
	if objs := stringsOf(need["productionObjects"]); len(objs) == 0 || !strings.Contains(strings.Join(objs, " "), w.caID) {
		t.Errorf("the production objects do not include the CA profile: %v", need["productionObjects"])
	}
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	if w.versionCount() != 1 {
		t.Fatalf("not issued\n%s", w.jobs())
	}
	if w.hasDeployment() {
		t.Fatalf("the certificate reached a device in the production list with no approval for it\n%s", w.jobs())
	}
	// Delivering to that device is refused until an approval names it, and the
	// device is not touched meanwhile.
	deploy := map[string]any{"bindingId": w.bindingID}
	w.refusedFor(c, "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", deploy, "deliver")
	need = c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "deliver", "certificateId": w.certID, "consumerId": w.consumerID, "bindingId": w.bindingID})
	w.expect(need, "production", true)
	w.standingFor(c, 60*24, []string{w.bindingID}, "renew", "deliver")
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", deploy)
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
}
