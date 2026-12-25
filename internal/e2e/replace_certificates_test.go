package e2e_test

import (
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

const replacePath = "/api/v1/ca-reissues"

// selection is a replacement by its ID, and its only certificate.
func (w *world) selection(id any) (run, item map[string]any) {
	w.t.Helper()
	run = w.get(replacePath + "/" + id.(string))["reissue"].(map[string]any)
	return run, objects(run["items"])[0]
}

// A selected production certificate gets new keys at its own CA. A restart does
// not repeat the order, and the old certificate stays valid.
func TestReplaceSelectedCertificate(t *testing.T) {
	w := productionWorld(t, options{})
	c := w.admin()
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()

	choice := map[string]any{"certificateIds": []string{w.certID}}
	w.user("operator").must(403, "POST", replacePath+"/review", choice)
	if none := c.must(200, "POST", replacePath+"/review", map[string]any{"certificateIds": []string{}}); len(objects(none["items"])) != 0 {
		t.Fatalf("an empty selection is %d certificates", len(objects(none["items"])))
	}
	review := c.must(200, "POST", replacePath+"/review", choice)
	w.expect(objects(review["items"])[0], "production", true)
	body := reissueBody(review, "", "")
	w.askAgain("always")
	c.must(400, "POST", replacePath, body)
	orders := w.ca.Requests(pebbletest.PathNewOrder)
	id := c.must(200, "POST", replacePath, with(body, "ownPassword", adminPassword))["reissue"].(map[string]any)["id"]
	_, item := w.selection(id)
	w.expect(item, "state", "waiting")
	state := replacePath + "/" + id.(string) + "/state"
	c.must(400, "POST", state, map[string]any{"state": "paused", "tryAgain": true})
	c.must(200, "POST", state, map[string]any{"state": "running", "tryAgain": true})
	if _, err := w.step(); err != nil {
		t.Fatal(err)
	}
	w.restart()
	w.drive()
	if n := w.ca.Requests(pebbletest.PathNewOrder) - orders; n != 1 {
		t.Fatalf("%d orders for one certificate", n)
	}
	run, item := w.selection(id)
	w.expect(run, "state", "finished")
	w.expect(item, "state", "done")
	w.user("viewer").must(200, "GET", replacePath+"/"+id.(string), nil)
	c.must(409, "POST", state, map[string]any{"state": "running", "tryAgain": true})
	if w.ca.Requests("/revoke-cert") != 0 {
		t.Fatal("the replacement revoked something")
	}
	old := item["old"].(map[string]any)
	w.expect(old, "state", "valid")
	w.expect(old, "revocable", true)
}

// The old certificate of a VERNIMP CA is revoked as any other version. Until the
// CA has published it, the replacement says so.
func TestReplacementFollowsTheOldCertificate(t *testing.T) {
	w, caID, leaf := boundIssuingLeaf(t)
	c := w.admin()
	body := reissueBody(c.must(200, "POST", replacePath+"/review", map[string]any{"certificateIds": []string{w.certID}}), "", "")
	run := c.must(200, "POST", replacePath, with(body, "ownPassword", adminPassword))["reissue"].(map[string]any)["id"]
	_, item := w.selection(run)
	w.expect(item, "old", nil)
	w.drive()
	expect := func(state string, revocable bool, unpublished string) {
		t.Helper()
		_, item := w.selection(run)
		old := item["old"].(map[string]any)
		w.expect(old, "versionId", leaf.ID)
		w.expect(old, "state", state)
		w.expect(old, "revocable", revocable)
		w.expect(old, "unpublishedCaId", unpublished)
	}
	expect("valid", true, "")
	revokeDeliveryLeaf(w, caID, leaf)
	expect("revoked", false, caID)
	w.drive()
	expect("revoked", false, "")
}

var replacementRoutes = []string{
	"GET /api/v1/ca-reissues",
	"POST /api/v1/ca-reissues",
	"POST /api/v1/ca-reissues/review",
	"POST /api/v1/ca-reissues/reauth",
	"GET /api/v1/ca-reissues/{id}",
}

func TestDirectoryAdministratorReplacesCertificates(t *testing.T) { exerciseReplacement(t) }

// A directory administrator confirms the start by signing in again.
func exerciseReplacement(t *testing.T) *world {
	t.Helper()
	w := productionWorld(t, options{})
	admin := w.admin()
	w.singleUse(admin, "issue", [2]string{"certificate", w.certID})
	w.issue()
	w.drive()
	d := activateDirectory(w)
	c, _ := w.directorySignIn(d, entradouble.Admin)
	body := reissueBody(c.must(200, "POST", replacePath+"/review", map[string]any{"keyPolicy": "rsa-3072"}), "", "rsa-3072")
	proof, _ := confirm(w, d, c, replacePath+"/reauth", body, entradouble.Admin)
	// The proof is for this selection, not for the certificates of the CA.
	c.must(403, "POST", reissuePath(w.caID), with(body, "reauthId", proof))
	proof, _ = confirm(w, d, c, replacePath+"/reauth", body, entradouble.Admin)
	id := c.must(200, "POST", replacePath, with(body, "reauthId", proof))["reissue"].(map[string]any)["id"].(string)
	w.drive()
	_, item := w.selection(id)
	w.expect(item, "state", "done")
	if n := len(objects(c.must(200, "GET", replacePath, nil)["reissues"])); n != 1 {
		t.Fatalf("the list shows %d replacements", n)
	}
	return w
}

// The one decision also covers an order at a VERNIMP CA in production.
func TestProductionCertificateOfAVERNIMPCAIsReplaced(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	c := w.admin()
	caID := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Production replacement test", "environment": "production"}))
	activation, _ := approveRootActivation(w, c, caID, map[string]any{})
	c.must(200, "POST", issuingCAsPath+"/"+caID+"/activate", activation)
	w.certID = id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{
		"name": "Production leaf", "caProfileId": caID, "names": []string{"svc.lab.example.test"}, "keyPolicy": "ecdsa-p256", "environment": "production",
	}))
	w.bind([]endpoint{{w.dev.Port, "svc.lab.example.test"}})
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	body := reissueBody(c.must(200, "POST", replacePath+"/review", map[string]any{"certificateIds": []string{w.certID}}), "", "")
	run := c.must(200, "POST", replacePath, with(body, "ownPassword", adminPassword))["reissue"].(map[string]any)["id"]
	w.drive()
	_, item := w.selection(run)
	w.expect(item, "state", "done")
}

func TestTenantReplacesOnlyItsCertificates(t *testing.T) {
	s := newTenantSite(t)
	alpha := cellLogin(t, s.a.API.Handler())
	configureAlpha(t, s.world, s.a, alpha)
	now := s.clk.Now()
	cellOK(t, store.CreateVersion(s.ctx, s.cell("alpha"), store.Version{ID: "ver_first", CertificateID: s.certID, OrderID: "order", LeafPEM: "-", ChainPEM: "-",
		KeySecretID: "key", Fingerprint: "first", Serial: "01", NotBefore: now, NotAfter: now.Add(90 * 24 * time.Hour), Created: now}))
	beta := s.person("beta-admin", map[string]authz.Role{"beta": authz.Admin}, "beta")
	if n := len(objects(beta.must(t, 200, "POST", replacePath+"/review", map[string]any{"certificateIds": []string{s.certID}})["items"])); n != 0 {
		t.Fatalf("beta reviews %d certificates of alpha", n)
	}
	body := reissueBody(alpha.must(t, 200, "POST", replacePath+"/review", map[string]any{}), "", "")
	s.want(beta, 404, "POST", replacePath, body)
	id := alpha.must(t, 200, "POST", replacePath, body)["reissue"].(map[string]any)["id"].(string)
	s.want(beta, 404, "GET", replacePath+"/"+id, nil)
	s.want(beta, 404, "POST", replacePath+"/"+id+"/state", map[string]any{"state": "stopped"})
	if n := len(objects(beta.must(t, 200, "GET", replacePath, nil)["reissues"])); n != 0 {
		t.Fatalf("beta sees %d replacements of alpha", n)
	}
	if n := len(objects(alpha.must(t, 200, "GET", replacePath, nil)["reissues"])); n != 1 {
		t.Fatalf("alpha sees %d of its replacements", n)
	}
	s.want(alpha, 200, "POST", replacePath+"/"+id+"/state", map[string]any{"state": "stopped"})
}
