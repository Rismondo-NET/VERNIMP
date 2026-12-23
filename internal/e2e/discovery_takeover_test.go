package e2e_test

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/discovery"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

// servedAt records a certificate with these names at an address of the inventory.
func (w *world) servedAt(host string, port int, serial int64, names ...string) string {
	w.t.Helper()
	key, err := pki.GenerateKey(pki.ECDSAP256)
	backupOK(w.t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "Factory default"},
		NotBefore: w.clk.Now().Add(-time.Hour), NotAfter: w.clk.Now().Add(60 * 24 * time.Hour)}
	for _, name := range names {
		if ip := net.ParseIP(name); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, name)
		}
	}
	leaf := signDiscoveryCertificate(w.t, tpl, tpl, key, key)
	x, err := w.app.Service.Discovery.Record(w.ctx, discovery.Observation{SourceID: discovery.NetworkSource,
		Place: "tls://" + net.JoinHostPort(host, strconv.Itoa(port)), Host: host, Port: port, Protocol: "tls", Served: true,
		Certificates: []*x509.Certificate{leaf}})
	backupOK(w.t, err)
	return x.ID
}

func causeCode(out map[string]any) string {
	why, _ := out["cause"].(map[string]any)
	return str(why["code"])
}

// A factory certificate names an address and a name outside every zone. The
// refusal says which names are in the way, and a claim can choose others.
func TestTakeoverChoosesItsNames(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	c := w.admin()
	sighting := w.servedAt("127.0.0.1", 443, 51, "gateway.factory.test", "backup.factory.test", "192.0.2.10", "gw.lab.example.test")
	path := discoveryAPI + "/sightings/" + sighting
	claim := map[string]any{"name": "Gateway", "environment": "lab", "caProfileId": w.caID, "dnsProfileIds": []string{w.dnsID}}

	out := c.must(400, "POST", path+"/claim", claim)
	if msg := str(out["error"]); causeCode(out) != "discovery_claim_names" || !strings.Contains(msg, "192.0.2.10") || strings.Contains(msg, "factory.test") {
		t.Fatalf("an address in the certificate: %v", out)
	}
	claim["names"] = []string{"gateway.factory.test", "backup.factory.test", "gw.lab.example.test"}
	out = c.must(400, "POST", path+"/claim", claim)
	if msg := str(out["error"]); causeCode(out) != "discovery_claim_dns" ||
		msg != "No DNS provider covers gateway.factory.test, backup.factory.test. Untick them or choose another provider." {
		t.Fatalf("names outside the zones: %v", out)
	}
	if n := w.count("SELECT count(*) FROM discovery_claims"); n != 0 {
		t.Fatalf("a refused claim left %d claims", n)
	}

	// One name of the certificate and a new one.
	claim["names"] = []string{"gw.lab.example.test", "vpn.lab.example.test"}
	made := c.must(201, "POST", path+"/claim", claim)
	certificate := str(made["certificateId"])
	names := w.get("/api/v1/certificates/" + certificate)["names"].([]any)
	if len(names) != 2 || made["certificateName"] != "Gateway" {
		t.Fatalf("the certificate has the names %v: %v", names, made)
	}
	// It has other names than the served one. The inventory still says who took it over.
	got := w.get(path)
	match := got["match"].(map[string]any)
	if match["status"] != "candidate" || match["rule"] != "claim" || str(got["claim"].(map[string]any)["certificateName"]) != "Gateway" {
		t.Fatalf("the sighting after the claim: %v", got)
	}
	other := discoveryAPI + "/sightings/" + w.servedAt("127.0.0.1", 444, 53, "other.lab.example.test") + "/claim"
	claim["names"] = []string{"other.lab.example.test"}
	if out := c.must(409, "POST", other, claim); !strings.Contains(str(out["error"]), "a certificate called Gateway already exists. Choose another name") {
		t.Fatalf("a taken name: %v", out)
	}
	claim["name"], claim["names"] = "Again", []string{"gw.lab.example.test", "vpn.lab.example.test"}
	if out := c.must(409, "POST", path+"/claim", claim); !strings.Contains(str(out["error"]), "Gateway already manages this certificate") {
		t.Fatalf("a second claim: %v", out)
	}

	// Once that certificate is archived the sighting can be taken over again.
	w.certID = certificate
	w.archive(c, 204)
	if got := w.get(path)["claim"].(map[string]any); got["archived"] != true {
		t.Fatalf("the claim of an archived certificate: %v", got)
	}
	if again := c.must(201, "POST", path+"/claim", claim); again["certificateId"] == certificate {
		t.Fatalf("the second claim returned the archived certificate: %v", again)
	}
}

// A draft plans a delivery and keeps its consumer in use. The refusal names the
// certificate, and removing the draft frees the consumer.
func TestDraftIsRemovedAndFreesItsConsumer(t *testing.T) { exerciseDraftRemoval(t) }

func exerciseDraftRemoval(t *testing.T) *world {
	t.Helper()
	w := newWorld(t)
	w.configure(options{noBinding: true})
	c := w.admin()
	sighting := w.servedAt(w.dev.Host, w.dev.Port, 52, "claimed.lab.example.test")
	path := discoveryAPI + "/sightings/" + sighting
	draft := path + "/claim/draft"
	c.must(404, "DELETE", draft, nil)
	c.must(201, "POST", path+"/claim", map[string]any{"name": "Claimed gateway", "environment": "lab", "caProfileId": w.caID,
		"dnsProfileIds": []string{w.dnsID}, "draft": map[string]any{"consumerId": w.consumerID, "kind": fortios.KindAdminServerCert}})

	detail := w.get("/api/v1/consumers/" + w.consumerID)
	drafts := objects(detail["discoveryDrafts"])
	if len(drafts) != 1 || drafts[0]["sightingId"] != sighting || drafts[0]["certificateName"] != "Claimed gateway" {
		t.Fatalf("the consumer does not lead to the draft: %v", detail["discoveryDrafts"])
	}
	if r := w.removal(c); r["allowed"] != false || !strings.Contains(str(r["reason"]), "1 discovery draft") {
		t.Fatalf("removal with a draft: %v", r)
	}
	w.consumerRemovalRefused(c, `the draft for certificate "Claimed gateway" plans a delivery to it`, "choose Remove draft")

	w.user("operator").must(403, "DELETE", draft, nil)
	c.must(204, "DELETE", draft, nil)
	c.must(204, "DELETE", draft, nil) // again: there is nothing left to remove
	if n := w.auditActions()["discovery.draft.removed"]; n != 1 {
		t.Fatalf("the removal was audited %d times", n)
	}
	claim := w.get(path)["claim"].(map[string]any)
	if claim["draft"] != nil || claim["certificateName"] != "Claimed gateway" {
		t.Fatalf("the claim after removing its draft: %v", claim)
	}
	if r := w.removal(c); r["allowed"] != true {
		t.Fatalf("removal without the draft: %v", r)
	}
	c.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID, nil)
	return w
}

// A monitored endpoint puts what it reads into the inventory, so its
// certificate can be taken over without a scan of the same address.
func TestMonitoredEndpointLeadsToATakeover(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	c := setScanAllowlist(w, "127.0.0.1/32")
	cert := discoveryCertificate(t, w.clk.Now())
	var down atomic.Bool
	listener := listenForDiscovery(t, cert, func(net.Conn) error {
		if down.Load() {
			return errTestEndpointSilent
		}
		return nil
	}, nil)
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(listener.port))
	add := func(name, sni string) string {
		return discoveryAPI + "/monitored-endpoints/" + str(c.must(201, "POST", discoveryAPI+"/monitored-endpoints",
			map[string]any{"address": address, "name": name, "sni": sni})["id"])
	}
	plain, named := add("Printer", ""), add("Printer by name", "scan.example.test")
	if got := w.get(plain)["endpoint"].(map[string]any); got["servedSightingId"] != nil {
		t.Fatalf("an endpoint that was never read has a sighting: %v", got)
	}
	w.drive()

	sightingOf := func(path string) map[string]any {
		t.Helper()
		endpoint := w.get(path)["endpoint"].(map[string]any)
		return w.get(discoveryAPI + "/sightings/" + str(endpoint["servedSightingId"]))
	}
	first, second := sightingOf(plain), sightingOf(named)
	if first["fingerprint"] != pki.Fingerprint(cert.Leaf) || first["host"] != "127.0.0.1" || first["port"] != float64(listener.port) || first["sni"] != nil {
		t.Fatalf("the sighting of the endpoint: %v", first)
	}
	// Another TLS name is another place: the server can answer it differently.
	if second["id"] == first["id"] || second["sni"] != "scan.example.test" || !strings.Contains(str(second["place"]), "scan.example.test") {
		t.Fatalf("the sighting of the endpoint with a TLS name: %v", second)
	}
	if n := len(objects(w.get(discoveryAPI + "/sightings")["items"])); n != 2 {
		t.Fatalf("the inventory has %d sightings, want 2", n)
	}

	// Another check of the same certificate changes the time, not the record.
	w.clk.Advance(7 * time.Hour)
	w.drive()
	if again := sightingOf(plain); again["id"] != first["id"] || again["lastSeen"] == first["lastSeen"] || again["firstSeen"] != first["firstSeen"] {
		t.Fatalf("the second check: %v", again)
	}
	// An endpoint that no longer answers still leads to what it served last.
	down.Store(true)
	w.clk.Advance(7 * time.Hour)
	w.drive()
	endpoint := w.get(plain)["endpoint"].(map[string]any)
	if endpoint["latest"].(map[string]any)["status"] == "observed" || endpoint["servedSightingId"] != first["id"] {
		t.Fatalf("the unreachable endpoint: %v", endpoint)
	}
}

// After a rollback everything is settled as well: the consumer can leave the
// inventory and its history stays. A rollback without an outcome holds it.
func TestConsumerLeavesTheInventoryAfterARollback(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	w.clk.Advance(time.Hour)
	c := w.admin()
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": w.bindingID})
	w.drive()
	states := []string{}
	for _, d := range objects(w.get("/api/v1/deployments?consumer=" + w.consumerID)["deployments"]) {
		states = append(states, str(d["state"]))
	}
	if !slices.Contains(states, "rolled_back") {
		t.Fatalf("no delivery was rolled back: %v", states)
	}
	c.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+w.bindingID, nil)
	path := "/api/v1/consumers/" + w.consumerID
	name := w.get(path)["name"]

	w.exec(`UPDATE deployment_bindings SET state='restoring' WHERE deployment_id IN (SELECT id FROM deployments WHERE state='rolled_back')`)
	if r := w.removal(c); !strings.Contains(str(r["reason"]), "not all of them settled") {
		t.Fatalf("removal with an open rollback: %v", r)
	}
	c.must(409, "POST", path+"/archive", map[string]any{"name": name})

	w.exec(`UPDATE deployment_bindings SET state='restored' WHERE state='restoring'`)
	c.must(204, "POST", path+"/archive", map[string]any{"name": name})
	c.must(404, "GET", path, nil)
}
