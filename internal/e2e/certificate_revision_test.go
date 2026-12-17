package e2e_test

import (
	"reflect"
	"testing"
)

func init() {
	minimumRole["POST /api/v1/certificates/{id}/revisions/preview"] = "admin"
	minimumRole["POST /api/v1/certificates/{id}/revisions"] = "admin"
	registerEndpointChecks(beforeSignOut, "Certificate revisions", func(w *world, c *client) {
		path := "/api/v1/certificates/" + w.certID + "/revisions"
		draft := revisionDraft(w)
		plan := c.must(200, "POST", path+"/preview", draft)
		c.must(201, "POST", path, map[string]any{"definition": draft, "review": plan["review"]})
	})
}

func revisionDraft(w *world) map[string]any {
	return map[string]any{"name": "Revised lab certificate", "ownerTeamId": "", "environment": "lab", "caProfileId": w.caID,
		"dnsProfileIds": []string{w.dnsID}, "names": []string{"fw.lab.example.test"}, "keyPolicy": "ecdsa-p256", "renewBeforeDays": 75}
}

func TestCertificateRevisionAPI(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	c := w.admin()
	original := "/api/v1/certificates/" + w.certID
	before := w.get(original)
	ca, device := w.outbound()
	path := original + "/revisions"
	draft := revisionDraft(w)
	c.must(400, "POST", path, map[string]any{"definition": draft})
	outside := revisionDraft(w)
	outside["renewBeforeDays"] = 10
	c.must(400, "POST", path+"/preview", outside)
	plan := c.must(200, "POST", path+"/preview", draft)
	impacts := objects(plan["bindings"])
	if len(impacts) != 1 || impacts[0]["receivesKey"] != true || !reflect.DeepEqual(impacts[0]["uncovered"], []any{"vpn.lab.example.test"}) {
		t.Fatalf("binding review: %+v", impacts)
	}
	body := map[string]any{"definition": draft, "review": plan["review"]}
	w.exec(`CREATE TRIGGER refuse_revision BEFORE INSERT ON audit_log WHEN NEW.action='certificate.revision_prepared'
        BEGIN SELECT RAISE(ABORT,'audit storage unavailable'); END`)
	c.must(500, "POST", path, body)
	w.exec("DROP TRIGGER refuse_revision")
	if w.get(original)["revisionLinks"] != nil {
		t.Fatal("failed audit left revision link")
	}
	key := map[string]string{"Idempotency-Key": "save-revision"}
	status, result := c.do("POST", path, body, key)
	if status != 201 {
		t.Fatalf("save: %d %v", status, result)
	}
	replay, again := c.do("POST", path, body, key)
	if replay != 201 || again["id"] != result["id"] || w.auditActions()["certificate.revision_prepared"] != 1 {
		t.Fatal("revision replay failed")
	}
	revision := w.get("/api/v1/certificates/" + id(w, result))
	if revision["paused"] != true || revision["totalBindings"] != float64(0) || objects(revision["revisionLinks"])[0]["id"] != w.certID {
		t.Fatalf("revision: %+v", revision)
	}
	after := w.get(original)
	for _, field := range []string{"versions", "totalBindings", "verifiedBindings", "paused", "names", "renewBeforeDays"} {
		if !reflect.DeepEqual(before[field], after[field]) {
			t.Errorf("%s changed", field)
		}
	}
	viewer := w.user("viewer")
	if viewer.must(200, "GET", original, nil)["revisionLinks"] != nil {
		t.Fatal("viewer received administrator links")
	}
	if nowCA, nowDevice := w.outbound(); ca != nowCA || device != nowDevice {
		t.Fatal("revision contacted the CA or target")
	}
}

func TestCertificateRevisionTypedSANs(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	ca := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Lab issuer", "environment": "lab"}))
	const path = "/api/v1/certificates"
	in := map[string]any{"name": "Typed", "caProfileId": ca, "environment": "lab", "ownerTeamId": "", "keyPolicy": "ecdsa-p256", "renewBeforeDays": 0,
		"commonName": "old.example.test", "sans": []map[string]string{{"type": "dns", "value": "old.example.test"}, {"type": "ip", "value": "192.0.2.3"}}}
	source := id(w, c.must(201, "POST", path, in))
	route := path + "/" + source + "/revisions"
	in["name"] = "Next"
	in["sans"] = []map[string]string{{"type": "dns", "value": "new.example.test"}, {"type": "ip", "value": "192.0.2.4"}}
	c.must(400, "POST", route+"/preview", in)
	in["commonName"] = "new.example.test"
	plan := c.must(200, "POST", route+"/preview", in)
	next := id(w, c.must(201, "POST", route, map[string]any{"definition": in, "review": plan["review"]}))
	got := w.get(path + "/" + next)
	if !reflect.DeepEqual(got["names"], []any{"new.example.test", "192.0.2.4"}) || got["commonName"] != in["commonName"] {
		t.Fatalf("identity: %v", got)
	}
}
