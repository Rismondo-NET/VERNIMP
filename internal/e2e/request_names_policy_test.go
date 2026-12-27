package e2e_test

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
)

// F109: the names that the CA allows can narrow between a renewal request and
// its approval. The approval refuses it with the name, spends no approval and
// orders nothing. A request that the CA still allows is approved, and the order
// asks the same question once more.
func TestPortalRenewalRefusedAtApprovalWhenTheCANarrowed(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	c, requester := w.admin(), w.user("requester")
	w.user("scoped")
	caID := w.productionCA(c, "Example Servers CA", nil)
	w.caID, w.certID = caID, w.policyCertificate(c, caID, "Intranet", "intranet.lab.example.test")
	c.must(204, "PUT", "/api/v1/certificates/"+w.certID+"/owner-team", map[string]any{"teamId": portalTeam(w, c)})
	request := "/api/v1/requests/" + id(w, requester.must(201, "POST", "/api/v1/requests", map[string]any{"type": "renew", "certificateId": w.certID}))
	orders := func() int { return w.count(`SELECT count(*) FROM jobs WHERE kind='issue' AND state<>'succeeded'`) }
	grants := func() int { return w.count(`SELECT count(*) FROM approvals`) }
	approve := func(status int) map[string]any {
		t.Helper()
		version := c.must(200, "GET", request, nil)["policyVersion"]
		return c.must(status, "POST", request+"/approve", map[string]any{"ownPassword": adminPassword, "policyVersion": version})
	}

	w.changePolicy(c, caID, map[string]any{"allowedNamePatterns": []string{"other.lab.example.test"}})
	before, beforeOrders := grants(), orders()
	refused := approve(400)
	why, _ := refused["cause"].(map[string]any)
	if text := refused["error"].(string); why["code"] != cause.CANamesNotAllowed || !strings.Contains(text, "intranet.lab.example.test") {
		t.Fatalf("the refusal does not name the name: %v", refused)
	}
	if grants() != before || orders() != beforeOrders {
		t.Fatalf("an approval or an order was made: %d approvals instead of %d, %d orders instead of %d", grants(), before, orders(), beforeOrders)
	}
	if state := c.must(200, "GET", request, nil)["state"]; state != "submitted" {
		t.Fatalf("the request is %v", state)
	}

	// Allowed again, the same request is approved. Narrowed after the approval,
	// the order refuses the name itself.
	w.changePolicy(c, caID, map[string]any{"allowedNamePatterns": []string{"*.lab.example.test"}})
	approve(200)
	w.changePolicy(c, caID, map[string]any{"allowedNamePatterns": []string{"other.lab.example.test"}})
	w.drive()
	jobs, err := w.app.Engine.JobsOf(w.ctx, "issue", w.certID)
	if err != nil || len(jobs) != 1 || jobs[0].State != engine.JobSucceeded {
		t.Fatalf("an order went ahead: %+v, %v\n%s", jobs, err, w.jobs())
	}
	if got := c.must(200, "GET", request, nil); got["state"] != "failed" || !strings.Contains(got["reason"].(string), "no longer allows a requested name") {
		t.Fatalf("the request is %v: %v", got["state"], got["reason"])
	}
}
