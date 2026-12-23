package e2e_test

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
)

// removal reads the remove action of one consumer's detail.
func (w *world) removal(c *client) map[string]any {
	w.t.Helper()
	actions, _ := c.must(200, "GET", "/api/v1/consumers/"+w.consumerID, nil)["actions"].(map[string]any)
	remove, _ := actions["remove"].(map[string]any)
	if remove == nil {
		w.t.Fatalf("the consumer detail has no remove action: %v", actions)
	}
	return remove
}

// The detail of a consumer says whether it can be removed and what holds it,
// as counts, before anyone tries; DELETE still decides.
func TestConsumerDetailShowsRemovalEligibility(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	admin := w.admin()

	held := w.removal(admin)
	if held["allowed"] != false || str(held["reason"]) != "Remove its binding first." {
		t.Fatalf("removal of a paired consumer: %v", held)
	}
	for _, role := range []string{"viewer", "operator"} {
		if r := w.removal(w.user(role)); r["allowed"] != false || r["reason"] != "Only an administrator can remove a consumer." {
			t.Fatalf("%s sees removal %v", role, r)
		}
	}
	// A list that reuses the consumer detail does not check every row.
	cert := admin.must(200, "GET", "/api/v1/certificates/"+w.certID+"?include=destinations", nil)
	for _, d := range objects(cert["destinations"]) {
		if _, present := d["actions"].(map[string]any)["remove"]; present {
			t.Fatalf("certificate destinations carry a removal check: %v", d["actions"])
		}
	}

	admin.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+w.bindingID, nil)
	if r := w.removal(admin); r["allowed"] != true {
		t.Fatalf("removal of an unused consumer: %v", r)
	}
	admin.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID, nil)
}

func TestConsumerDetailShowsDeliveryHistoryKeepsIt(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
	admin := w.admin()
	// The binding is all that has to go. The deliveries do not hold it.
	if r := w.removal(admin); r["allowed"] != false || str(r["reason"]) != "Remove its binding first. Its delivery history is kept." {
		t.Fatalf("removal with a binding and a settled delivery: %v", r)
	}
	admin.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+w.bindingID, nil)
	r := w.removal(admin)
	reason := str(r["reason"])
	if r["allowed"] != false || !strings.Contains(reason, "Remove it from inventory; its delivery history is kept") || strings.Contains(reason, "binding") {
		t.Fatalf("removal with delivery history: %v", r)
	}
	w.consumerRemovalRefused(admin, "a delivery to it is recorded")
}

// A standing approval stores its scope, not a list of objects. The consumer
// detail stays readable with one present, and still answers about removal.
func TestConsumerDetailReadableWithAStandingApproval(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	admin := w.admin()
	w.standing(admin, 60, "renew")
	// The count is read, not given up on: the binding is what holds it.
	if r := w.removal(admin); r["allowed"] != false || !strings.Contains(str(r["reason"]), "1 binding") {
		t.Fatalf("removal with a binding and a standing approval: %v", r)
	}
}

// A consumer nothing uses can be removed while an unrelated standing approval
// is active: its scope record is no list of objects and names no consumer, so
// neither the detail nor DELETE may fail on it. An active approval that does
// name the consumer still holds it.
func TestUnusedConsumerRemovableBesideAnUnrelatedStandingApproval(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	admin := w.admin()
	w.standing(admin, 60, "renew")
	admin.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+w.bindingID, nil)

	// An active single-use approval naming the consumer holds it, in the
	// detail and on DELETE, beside the standing one.
	named := w.singleUse(admin, approval.ActionPair, [2]string{"certificate", w.certID}, [2]string{"consumer", w.consumerID})
	if r := w.removal(admin); r["allowed"] != false || !strings.Contains(str(r["reason"]), "1 active approval") {
		t.Fatalf("removal with an approval naming the consumer: %v", r)
	}
	w.consumerRemovalRefused(admin, "an active approval names it")
	admin.must(200, "POST", "/api/v1/approvals/"+id(w, named)+"/revoke", w.approvalRevokeBody(id(w, named)))

	if r := w.removal(admin); r["allowed"] != true || str(r["reason"]) != "" {
		t.Fatalf("removal of an unused consumer beside a standing approval: %v", r)
	}
	admin.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID, nil)
	admin.must(404, "GET", "/api/v1/consumers/"+w.consumerID, nil)
	// The standing approval is untouched by the removal.
	for _, a := range objects(admin.must(200, "GET", "/api/v1/approvals", nil)["approvals"]) {
		if a["kind"] == "standing" && a["state"] == "revoked" {
			t.Fatalf("removing the consumer revoked the standing approval: %v", a)
		}
	}
}

func TestArchiveOnlyAfterSettledDelivery(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	d := w.deployment()
	w.expect(d, "state", "succeeded")
	c := w.admin()
	path := "/api/v1/consumers/" + w.consumerID
	before := w.get(path)
	body := map[string]any{"name": before["name"]}
	c.must(409, "POST", path+"/archive", body)
	c.must(204, "DELETE", path+"/bindings/"+w.bindingID, nil)
	ca, device := w.outbound()
	w.user("operator").must(403, "POST", path+"/archive", body)
	c.must(409, "POST", path+"/archive", map[string]any{"name": "stale"})
	view := w.get(path)
	archive, _ := view["actions"].(map[string]any)["archive"].(map[string]any)
	w.expect(archive, "allowed", true)
	w.consumerRemovalRefused(c, "a delivery to it is recorded")

	// A stale preview cannot authorize discarding the connection when a
	// late operation has an uncertain outcome. Even a successful job is
	// insufficient evidence until the operation itself is accounted for.
	planReads(w, d)
	w.exec(`UPDATE worker_operations SET operation='{"kind":"bind"}',lease='lease_pending',expires_ms=1
		WHERE id='op_unleased_read'`)
	c.must(409, "POST", path+"/archive", body)
	w.expect(w.get(path), "name", before["name"])
	// The same narrow rule as platform updates permits a plan read
	// invalidated before it was ever leased. A malformed key still blocks.
	w.exec(`UPDATE worker_operations SET operation='{"kind":"inventory"}',lease='',expires_ms=0
		WHERE id='op_unleased_read'`)
	c.must(409, "POST", path+"/archive", body)
	w.exec(`UPDATE worker_operations SET call_key=? WHERE id='op_unleased_read'`, d["jobId"].(string)+"/1/plan/5/false/0/"+strings.Repeat("a", 64))
	w.exec(`CREATE TRIGGER refuse_archive_audit BEFORE INSERT ON audit_log WHEN NEW.action='consumer.archived'
		BEGIN SELECT RAISE(ABORT,'audit storage unavailable'); END`)
	c.must(500, "POST", path+"/archive", body)
	w.expect(w.get(path), "name", before["name"])
	w.exec(`DROP TRIGGER refuse_archive_audit`)
	c.must(204, "POST", path+"/archive", body)
	c.must(404, "GET", path, nil)
	c.must(404, "POST", path+"/archive", body)
	history := w.get("/api/v1/deployments/" + id(w, d))
	w.expect(history, "consumerRemoved", true)
	w.expect(history, "consumerName", before["name"])
	w.expect(history, "state", "succeeded")
	var protected int
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT count(*) FROM archived_consumer_holds h
		JOIN versions v ON v.fingerprint=h.fingerprint JOIN deployments d ON d.version_id=v.id
		WHERE d.consumer_id=? AND h.connection_id=?`, w.consumerID, before["connectionProfileId"]).Scan(&protected); err != nil || protected != 1 {
		t.Fatalf("shared certificate cleanup lost its hold: %d, %v", protected, err)
	}
	if w.auditActions()["consumer.archived"] != 1 {
		t.Fatal("missing archive event")
	}
	if x, y := w.outbound(); ca != x || device != y {
		t.Fatal("archive reached an external system")
	}
}
