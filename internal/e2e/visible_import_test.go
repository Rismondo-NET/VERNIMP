package e2e_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// The warning is a fact of the setup review, never a new approval object.
func TestVisibleImportApprovals(t *testing.T) {
	w := workerSetupBinding(t, false, heldIIS)
	c := w.admin()
	place := map[string]any{"kind": "iis", "params": map[string]string{"site": "Second", "ip": "*", "port": "8443", "hostname": "agent.lab.example.test"},
		"endpoints": []map[string]any{{"host": w.worker.Source, "port": 8443, "sni": "agent.lab.example.test"}}}
	plan := map[string]any{"places": []map[string]any{place}, "certificateId": w.certID, "unattended": true}
	setup := id(w.world, c.must(201, "POST", setups, map[string]any{"connectionProfileId": w.connection, "plan": plan}))
	draft := w.readSetup(c, setup)
	preview := func(action string) map[string]any {
		t.Helper()
		return c.must(200, "POST", approvals+"/preview", map[string]any{"action": action, "certificateId": w.certID, "consumerId": w.consumer})
	}
	standing, single := preview("standing"), preview("deliver")
	for _, v := range []any{reviewOf(draft)["deliveryNotices"], objects(standing["bindings"])[0]["deliveryNotice"], single["deliveryNotices"]} {
		if !strings.Contains(fmt.Sprint(v), "not known") {
			t.Errorf("missing inspection was silent: %v", v)
		}
	}
	w.worker.Discovery = &workerchan.Discovery{Coverage: map[string]string{
		"personal_store": "read", "iis": "read", "http_sys": "read", "rdgw": "absent", "rdp_listener": "absent",
		"winrm_https": "absent", "ldaps": "absent", "sstp": "absent", "rds_role": "absent",
	}, Uses: []workerchan.CertificateUse{}, Services: []workerchan.ServiceCertificates{
		{Service: "exchange", State: "read", Uses: []workerchan.ServiceUseSeen{}, Plan: []workerchan.PlannedService{
			{ID: "00000000-0000-0000-0000-000000000001", Kind: "front", Name: "Private label", Ports: []int{25, 587, 717}, Certificates: []string{}},
		}},
	}}
	job := c.must(202, "POST", "/api/v1/hosts/"+w.worker.ID+"/inspect", nil)["jobId"].(string)
	w.run(func() bool {
		j, err := w.app.Engine.Job(w.ctx, job)
		backupOK(t, err)
		return j.State == engine.JobSucceeded
	})
	counts := func() [4]int {
		return [4]int{w.count("SELECT COUNT(*) FROM approvals"), w.count("SELECT COUNT(*) FROM bindings"),
			w.count("SELECT COUNT(*) FROM worker_operations"), w.count("SELECT COUNT(*) FROM deployments")}
	}
	before := counts()
	change := func(names ...string) string {
		t.Helper()
		view := c.must(200, "POST", "/api/v1/certificates/"+w.certID+"/change/review", changeOf(w.world, names))
		return fmt.Sprint(view["deliveryNotices"])
	}
	if !strings.Contains(change("agent.lab.example.test", "web.lab.example.test"), "SMTP") || strings.Contains(change("web.lab.example.test"), "SMTP") {
		t.Error("change review did not use the proposed names")
	}
	next, direct := preview("standing"), preview("deliver")
	pair := map[string]any{"action": "pair", "certificateId": w.certID, "consumerId": w.consumer,
		"bindingKind": place["kind"], "bindingParams": place["params"]}
	if note := c.must(200, "POST", approvals+"/preview", pair)["deliveryNotices"]; note != nil {
		t.Errorf("pairing without delivery: %v", note)
	}
	pair["firstDelivery"] = true
	first := c.must(200, "POST", approvals+"/preview", pair)
	w.expect(next, "scopeHash", standing["scopeHash"])
	if fmt.Sprint(direct["named"]) != fmt.Sprint(single["named"]) {
		t.Fatal("the inspection changed the objects of the approval")
	}
	for _, v := range []any{reviewOf(w.readSetup(c, setup))["deliveryNotices"], objects(next["bindings"])[0]["deliveryNotice"], direct["deliveryNotices"], first["deliveryNotices"]} {
		if text := fmt.Sprint(v); !strings.Contains(text, "25, 587, 717") || strings.Contains(text, "Private label") {
			t.Errorf("wrong services in review: %v", v)
		}
	}
	c.must(409, "POST", setups+"/"+setup+"/continue", seenRevision(draft))
	w.expect(w.readSetup(c, setup), "state", "draft")
	c.must(204, "DELETE", setups+"/"+setup, nil)
	if counts() != before {
		t.Fatal("review, refused revision or cancellation changed an approval, place or delivery")
	}

	// A team sees the warning for its own system, without the mail services of
	// a computer whose inventory it cannot open.
	manager := w.user("scoped")
	team := scopedReviewTeam(w.world, c, "Web", false)
	for _, owned := range []string{"/api/v1/certificates/" + w.certID, "/api/v1/consumers/" + w.consumer} {
		c.must(204, "PUT", owned+"/owner-team", map[string]any{"teamId": team})
	}
	manager.must(403, "GET", "/api/v1/hosts/"+w.worker.ID+"/inventory", nil)
	question := map[string]any{"action": "deliver", "certificateId": w.certID, "consumerId": w.consumer}
	text := fmt.Sprint(manager.must(200, "POST", approvals+"/preview", question)["deliveryNotices"])
	if !strings.Contains(text, "If Exchange runs") || strings.Contains(text, "SMTP") || strings.Contains(text, "587") {
		t.Errorf("notice for a team: %s", text)
	}

	// A stored inspection that cannot be read warns like a missing one.
	for _, broken := range []string{`{"discovery":`, `{"discovery":{"services":"none"}}`} {
		w.exec("UPDATE worker_observations SET result=? WHERE kind=?", broken, workerchan.Inventory)
		for _, v := range []any{preview("deliver")["deliveryNotices"], objects(preview("standing")["bindings"])[0]["deliveryNotice"]} {
			if !strings.Contains(fmt.Sprint(v), "not known") {
				t.Errorf("unreadable inspection: %v", v)
			}
		}
	}
}
