package e2e_test

import (
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestArchiveCertificate(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	c := w.admin()
	path := "/api/v1/certificates/" + w.certID
	archive := path + "/archived"
	body := map[string]any{"archived": true, "confirmName": "lab wildcard"}
	operator := w.user("operator")
	operator.must(403, "PUT", archive, body)
	c.must(400, "PUT", archive, map[string]any{"archived": true, "confirmName": "Lab wildcard"})
	c.must(400, "PUT", archive, map[string]any{"confirmName": "lab wildcard"})
	w.issue()
	c.must(409, "PUT", archive, body)
	w.drive()
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "certificate", w.certID, "expiring", "Near expiry"); err != nil {
		t.Fatal(err)
	}
	ca, dev := w.outbound()
	c.must(204, "PUT", archive, body)
	c.must(204, "PUT", archive, body)
	const list = "/api/v1/certificates"
	operator.must(403, "GET", list+"?include=archived", nil)
	for _, url := range []string{list, list + "?include=binding_ids", "/api/v1/reports/certificates"} {
		if certs := objects(c.must(200, "GET", url, nil)["certificates"]); len(certs) != 0 {
			t.Fatalf("archived certificate still in %s", url)
		}
	}
	all := objects(c.must(200, "GET", list+"?include=archived", nil)["certificates"])
	if len(all) != 1 || all[0]["id"] != w.certID || all[0]["archived"] != true {
		t.Fatal("administrator cannot find archived certificate")
	}
	c.must(409, "PUT", path+"/paused", map[string]bool{"paused": false})
	c.must(409, "POST", path+"/force-renew", nil)
	c.must(409, "POST", "/api/v1/consumers/"+w.consumerID+"/bindings", map[string]any{"certificateId": w.certID, "kind": fortios.KindAdminServerCert})
	if items := objects(c.must(200, "GET", discoveryAPI+"/managed", nil)["items"]); len(items) != 0 {
		t.Fatal("archived certificate still in managed discovery inventory")
	}
	if got := c.must(200, "GET", path, nil); got["paused"] != true || got["archived"] != true {
		t.Fatal("archived certificate missing pause or archive state")
	}
	w.clk.Advance(v.NotAfter.Sub(w.clk.Now()) + time.Hour)
	if err := w.app.Service.Schedule(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.drive()
	c = w.admin()
	if renewalAlert(w, "expiring") != nil {
		t.Fatal("archived inventory still requests renewal attention")
	}
	c.must(409, "POST", path+"/issue", nil)
	c.must(204, "PUT", archive, map[string]any{"archived": false, "confirmName": "lab wildcard"})
	if got := c.must(200, "GET", path, nil); got["paused"] != true || got["archived"] == true {
		t.Fatal("restore resumed scheduling or failed to clear archive state")
	}
	if certs := objects(c.must(200, "GET", list, nil)["certificates"]); len(certs) != 1 || certs[0]["id"] != w.certID {
		t.Fatal("restored certificate missing in active list")
	}
	c.must(204, "PUT", path+"/paused", map[string]bool{"paused": false})
	if actual, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID); err != nil || v.ID != actual.ID || v.KeySecretID != actual.KeySecretID || w.versionCount() != 1 {
		t.Fatalf("restore lost the issued version or its key reference: %v", err)
	}
	if actions := w.auditActions(); actions["certificate.archived"] != 1 || actions["certificate.restored"] != 1 {
		t.Fatal("expected one audit event per change")
	}
	if ca2, dev2 := w.outbound(); ca2 != ca || dev2 != dev {
		t.Fatal("archive or restore contacted the CA or a device")
	}
}

func TestArchiveCertificateManualRequests(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	manual := c.must(201, "POST", "/api/v1/certificates/manual", map[string]any{"name": "Manual certificate", "names": []string{"manual.example.test"}, "keyPolicy": "ecdsa-p256", "environment": "lab"})
	path := "/api/v1/certificates/" + manual["id"].(string)
	pending := c.must(200, "GET", path+"/manual", nil)["pending"].(map[string]any)
	body := map[string]any{"archived": true, "confirmName": "Manual certificate"}
	c.must(409, "PUT", path+"/archived", body)
	c.must(204, "DELETE", path+"/manual/requests/"+pending["id"].(string), nil)
	c.must(204, "PUT", path+"/archived", body)
	c.must(409, "POST", path+"/manual/requests", nil)
}

func TestArchiveCertificatePortalRequests(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin, requester := w.admin(), w.user("requester")
	w.user("scoped")
	team := portalTeam(w, admin)
	path := "/api/v1/certificates/" + w.certID
	admin.must(204, "PUT", path+"/owner-team", map[string]string{"teamId": team})
	renew := map[string]string{"type": "renew", "certificateId": w.certID}
	request := id(w, requester.must(201, "POST", "/api/v1/requests", renew))
	body := map[string]any{"archived": true, "confirmName": "lab wildcard"}
	admin.must(409, "PUT", path+"/archived", body)
	admin.must(200, "POST", "/api/v1/requests/"+request+"/reject", map[string]any{"reason": "Replaced."})
	admin.must(204, "PUT", path+"/archived", body)
	requester.must(404, "POST", "/api/v1/requests", renew)
	options := objects(requester.must(200, "GET", "/api/v1/requests/options", nil)["teams"])
	if len(options) != 1 || len(objects(options[0]["certificates"])) != 0 {
		t.Fatal("archived certificate offered for a new request")
	}
}

func TestArchiveCertificateRequiresNoBindings(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.admin().must(409, "PUT", "/api/v1/certificates/"+w.certID+"/archived", map[string]any{"archived": true, "confirmName": "lab wildcard"})
	w.issue()
}
