package e2e_test

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
)

// deliveredThenArchived is a lab certificate that was issued and delivered,
// lost its binding and was archived.
func deliveredThenArchived(t *testing.T) (*world, *client, string) {
	t.Helper()
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	c := w.admin()
	c.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+w.bindingID, nil)
	path := "/api/v1/certificates/" + w.certID
	c.must(204, "PUT", path+"/archived", map[string]any{"archived": true, "confirmName": "lab wildcard"})
	return w, c, path
}

func deletionBody(c *client, path string) map[string]any {
	plan := c.must(200, "GET", path+"/deletion", nil)
	return map[string]any{"review": plan["review"], "typedName": plan["name"], "password": adminPassword}
}

func (w *world) certificateKeys() int {
	return w.count(`SELECT count(*) FROM secrets WHERE purpose='certificate-key'`)
}

func TestDeletingAnArchivedCertificate(t *testing.T) {
	w, c, path := deliveredThenArchived(t)
	ca, device := w.outbound()
	version, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	if err != nil || w.certificateKeys() == 0 {
		t.Fatalf("fixture: %v", err)
	}
	plan := c.must(200, "GET", path+"/deletion", nil)
	versions := objects(plan["versions"])
	if len(versions) != 1 || versions[0]["fingerprint"] != version.Fingerprint || versions[0]["valid"] != true || len(objects(plan["holds"])) != 0 {
		t.Fatalf("preview: %v", plan)
	}
	body := deletionBody(c, path)

	// Rights: only a global administrator, in a console session.
	team := id(w, c.must(201, "POST", "/api/v1/teams", map[string]any{"name": "Operations",
		"memberSources": []map[string]any{{"source": "local", "principal": teamMember(w), "access": "manage"}}}))
	c.must(204, "PUT", path+"/owner-team", map[string]any{"teamId": team})
	for _, role := range []string{"viewer", "operator", "scoped", "requester"} {
		u := w.user(role)
		for _, request := range [][2]string{{"GET", path + "/deletion"}, {"POST", path + "/deletion"}, {"POST", path + "/deletion/reauth"}} {
			var in any
			if request[0] == "POST" {
				in = with(body, "password", userPassword)
			}
			u.must(403, request[0], request[1], in)
		}
	}
	bare := *c
	bare.csrf = ""
	bare.must(403, "POST", path+"/deletion", body)

	// The owner changed since the review, then the name, then the password.
	c.must(409, "POST", path+"/deletion", body)
	body = deletionBody(c, path)
	c.must(400, "POST", path+"/deletion", with(body, "typedName", "another certificate"))
	c.must(403, "POST", path+"/deletion", with(body, "password", "not the password"))
	withoutPassword := with(body, "password", "")
	if status, _ := c.do("POST", path+"/deletion", withoutPassword, nil); status != 400 && status != 403 {
		t.Fatalf("without a confirmation: %d", status)
	}

	// An active approval holds it, and the refusal says where to go. Nobody is
	// asked to confirm first.
	grant := id(w, w.singleUse(c, "export_key", [2]string{"certificate", w.certID}, [2]string{"version", version.ID}))
	refused := c.must(409, "POST", path+"/deletion", with(body, "password", "not the password"))
	if text, _ := refused["error"].(string); !strings.Contains(text, "An active approval names it. Revoke it under Approvals") {
		t.Fatalf("refusal: %v", refused)
	}
	c.must(200, "POST", approvals+"/"+grant+"/revoke", w.approvalRevokeBody(grant))

	// A failure in the last step leaves everything as it was.
	keys := w.certificateKeys()
	w.exec(`CREATE TRIGGER fail BEFORE INSERT ON audit_log WHEN NEW.action='certificate.deleted' BEGIN SELECT RAISE(ABORT,'no audit'); END`)
	c.must(500, "POST", path+"/deletion", body)
	w.exec(`DROP TRIGGER fail`)
	if got := c.must(200, "GET", path, nil); got["name"] != "lab wildcard" || got["deleted"] != nil || w.certificateKeys() != keys {
		t.Fatalf("a failed deletion left traces: %v", got)
	}

	c.must(204, "POST", path+"/deletion", body)
	if n := w.certificateKeys(); n != 0 {
		t.Fatalf("%d private keys are left", n)
	}
	// The history stays readable on every path that led to it.
	got := c.must(200, "GET", path, nil)
	w.expect(got, "deleted", true)
	w.expect(got, "name", "lab wildcard (deleted)")
	if left := objects(got["versions"]); len(left) != 1 || left[0]["fingerprint"] != version.Fingerprint {
		t.Fatalf("versions: %v", got["versions"])
	}
	deliveries := objects(c.must(200, "GET", "/api/v1/deployments", nil)["deployments"])
	if len(deliveries) != 1 || deliveries[0]["certificateName"] != "lab wildcard (deleted)" {
		t.Fatalf("deliveries: %v", deliveries)
	}
	w.expect(c.must(200, "GET", "/api/v1/deployments/"+deliveries[0]["id"].(string), nil), "certificateName", "lab wildcard (deleted)")
	c.must(200, "GET", approvals, nil)
	c.must(200, "GET", "/api/v1/audit", nil)
	for _, list := range []string{"/api/v1/certificates", "/api/v1/certificates?include=archived", "/api/v1/reports/certificates"} {
		if certs := objects(c.must(200, "GET", list, nil)["certificates"]); len(certs) != 0 {
			t.Fatalf("deleted certificate in %s", list)
		}
	}
	w.expect(c.must(200, "GET", "/api/v1/audit/verify", nil), "ok", true)
	if n := w.auditActions()["certificate.deleted"]; n != 1 {
		t.Fatalf("%d deletion events", n)
	}

	// Nothing brings it back or uses it, and its name is free.
	c.must(409, "GET", path+"/deletion", nil)
	c.must(409, "POST", path+"/deletion", body)
	c.must(409, "PUT", path+"/archived", map[string]any{"archived": false, "confirmName": "lab wildcard (deleted)"})
	// The name it had says the same, and so do pausing and a new approval.
	c.must(409, "PUT", path+"/archived", map[string]any{"archived": false, "confirmName": "lab wildcard"})
	c.must(409, "PUT", path+"/paused", map[string]any{"paused": true})
	for _, approvalBody := range []map[string]any{
		{"kind": "single_use", "action": "certificate_delete", "password": adminPassword, "objects": []map[string]any{{"type": "certificate", "id": w.certID}}},
		{"kind": "single_use", "action": "issue", "password": adminPassword, "objects": []map[string]any{{"type": "certificate", "id": w.certID}}},
		{"kind": "standing", "certificateId": w.certID, "scopeHash": "invented", "actions": []string{"renew"}, "reason": "planned", "password": adminPassword},
	} {
		// A standing approval is refused as for a certificate that never existed.
		msg, _ := c.must(400, "POST", approvals, approvalBody)["error"].(string)
		if !strings.Contains(msg, "deleted permanently") && !strings.Contains(msg, "unknown certificate") {
			t.Fatalf("%v %v: refused for another reason: %s", approvalBody["kind"], approvalBody["action"], msg)
		}
	}
	c.must(409, "PUT", path+"/name", map[string]any{"name": "Back", "currentName": "lab wildcard (deleted)"})
	c.must(409, "POST", path+"/issue", nil)
	// The page says why it cannot order another version: not "restore it".
	for _, action := range []string{"issue", "forceRenew"} {
		if a := w.get(path)["actions"].(map[string]any)[action].(map[string]any); a["allowed"] != false || !strings.Contains(a["reason"].(string), "deleted permanently") {
			t.Fatalf("%s on a deleted certificate: %v", action, a)
		}
	}
	next := c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "lab wildcard", "names": []string{"*.lab.example.test"},
		"caProfileId": w.caID, "dnsProfileId": w.dnsID, "environment": "lab"})
	if next["id"] == w.certID {
		t.Fatal("the new certificate took the old identity")
	}
	if n, m := w.outbound(); n != ca || m != device {
		t.Fatal("the deletion contacted the CA or a device")
	}
	// The scheduler and a restart work with what is left.
	if err := w.app.Service.Schedule(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.restart()
	w.expect(w.get(path), "deleted", true)
}

func teamMember(w *world) string {
	w.user("scoped")
	return w.userID("scoped-user")
}

func TestDeletingACertificateThatIsNotArchived(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	c := w.admin()
	path := "/api/v1/certificates/" + w.certID
	plan := c.must(200, "GET", path+"/deletion", nil)
	if holds := objects(plan["holds"]); len(holds) != 1 || holds[0]["kind"] != "not_archived" {
		t.Fatalf("holds: %v", plan["holds"])
	}
	c.must(409, "POST", path+"/deletion", deletionBody(c, path))
	c.must(404, "GET", "/api/v1/certificates/cert_missing/deletion", nil)
	w.expect(w.get(path), "name", "lab wildcard")
}

// In production the deletion spends a single-use approval for this certificate.
func TestDeletingAProductionCertificateNeedsItsApproval(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	c := w.admin()
	path := "/api/v1/certificates/" + w.certID
	c.must(204, "PUT", path+"/archived", map[string]any{"archived": true, "confirmName": w.get(path)["name"]})
	body := deletionBody(c, path)
	refused := c.must(403, "POST", path+"/deletion", body)
	if text, _ := refused["error"].(string); !strings.Contains(text, "approval") {
		t.Fatalf("refusal: %v", refused)
	}
	question := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "certificate_delete", "certificateId": w.certID})
	if question["required"] != "single_use" {
		t.Fatalf("preview: %v", question)
	}
	c.must(400, "POST", approvals, map[string]any{"kind": "single_use", "action": "certificate_delete", "password": adminPassword,
		"objects": []map[string]any{{"type": "certificate", "id": w.certID}, {"type": "ca_profile", "id": w.caID}}})
	grant := id(w, w.singleUse(c, "certificate_delete", [2]string{"certificate", w.certID}))
	c.must(204, "POST", path+"/deletion", body)
	if used := w.approvals(c)[grant]; used["state"] != "used" {
		t.Fatalf("approval afterwards: %v", used)
	}
}

// A directory administrator confirms by signing in for exactly this deletion.
func TestDirectoryConfirmationOfADeletionIsBoundToIt(t *testing.T) {
	w, d, c, _ := approvalWorld(t)
	path := "/api/v1/certificates/" + w.certID
	c.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+w.bindingID, nil)
	c.must(204, "PUT", path+"/archived", map[string]any{"archived": true, "confirmName": "lab wildcard"})
	body := deletionBody(c, path)
	delete(body, "password")
	c.must(400, "POST", path+"/deletion/reauth", with(body, "typedName", "another"))
	c.must(409, "POST", path+"/deletion/reauth", with(body, "review", "an earlier preview"))
	proof, _ := confirm(w, d, c, path+"/deletion/reauth", body, entradouble.Admin)
	c.must(204, "PUT", path+"/name", map[string]any{"name": "Renamed since", "currentName": "lab wildcard"})
	changed := deletionBody(c, path)
	delete(changed, "password")
	c.must(403, "POST", path+"/deletion", with(changed, "reauthId", proof))
	proof, _ = confirm(w, d, c, path+"/deletion/reauth", changed, entradouble.Admin)
	c.must(204, "POST", path+"/deletion", with(changed, "reauthId", proof))
}

// A version issued by a VERNIMP CA can still be revoked from what is left of a
// deleted certificate, by the name the console shows.
func TestAVersionOfADeletedCertificateCanStillBeRevoked(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	c := w.admin()
	caID := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Deletion test CA", "environment": "lab"}))
	v, leaf := issueFromCA(w, caID, "Short lived")
	path := "/api/v1/certificates/" + v.CertificateID
	c.must(204, "PUT", path+"/archived", map[string]any{"archived": true, "confirmName": "Short lived"})
	c.must(204, "POST", path+"/deletion", deletionBody(c, path))
	shown := c.must(200, "GET", path, nil)["name"].(string)
	revocations := issuingCAsPath + "/" + caID + "/revocations"
	c.must(202, "POST", revocations, map[string]any{"versionId": v.ID, "reasonCode": 4, "typedName": shown})
	w.drive()
	published := objects(w.get(revocations)["revocations"])
	if len(published) != 1 || published[0]["crlStatus"] != "published" {
		t.Fatalf("revocations: %v", published)
	}
	_, _, list := issuingGeneration(w, caID+"-g1")
	if len(list.RevokedCertificateEntries) != 1 || list.RevokedCertificateEntries[0].SerialNumber.Cmp(leaf.SerialNumber) != 0 {
		t.Fatal("the CRL does not list the version of the deleted certificate")
	}
}

var certificateDeletionRoutes = []string{
	"GET /api/v1/certificates/{id}/deletion",
	"POST /api/v1/certificates/{id}/deletion/reauth",
	"POST /api/v1/certificates/{id}/deletion",
}

// exerciseCertificateDeletion succeeds once on each deletion route, with a
// directory administrator, because only that confirmation uses the reauth route.
func exerciseCertificateDeletion(t *testing.T) *world {
	t.Helper()
	w, d, c, _ := approvalWorld(t)
	path := "/api/v1/certificates/" + w.certID
	c.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+w.bindingID, nil)
	c.must(204, "PUT", path+"/archived", map[string]any{"archived": true, "confirmName": "lab wildcard"})
	body := deletionBody(c, path)
	delete(body, "password")
	proof, _ := confirm(w, d, c, path+"/deletion/reauth", body, entradouble.Admin)
	c.must(204, "POST", path+"/deletion", with(body, "reauthId", proof))
	return w
}
