package e2e_test

import (
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
)

const renewalDefaultPath = "/api/v1/policy/renewal-default"

func init() {
	registerEndpointChecks(beforeSignOut, "default renewal time", func(_ *world, c *client) {
		c.must(200, "GET", renewalDefaultPath+"?sharePercent=50", nil)
		c.must(200, "PUT", renewalDefaultPath, shareChange(0, 50))
		c.must(200, "PUT", renewalDefaultPath, shareChange(50, 0))
	})
}

func shareChange(current, next int) map[string]any {
	return map[string]any{"currentSharePercent": current, "sharePercent": next}
}

// The default moves a certificate, the review before it changes nothing and
// the scheduler orders at the new time.
func TestDefaultRenewalTimeMovesTheSchedule(t *testing.T) {
	w := newWorld(t)
	w.ca.DisableARI()
	w.configure(options{})
	w.issue()
	w.drive()
	c := w.admin()
	path := "/api/v1/certificates/" + w.certID
	before := w.get(path)
	w.expect(before, "renewalSource", "fraction")

	review := w.get(renewalDefaultPath + "?sharePercent=50")
	w.expect(review, "certificates", 1.0)
	w.expect(review, "earlier", 1.0)
	w.expect(review, "dueNow", 0.0)
	w.expect(w.get(path), "renewalStartsAt", before["renewalStartsAt"])
	c.must(400, "GET", renewalDefaultPath, nil)
	c.must(400, "GET", renewalDefaultPath+"?sharePercent=80", nil)
	w.user("operator").must(403, "GET", renewalDefaultPath+"?sharePercent=50", nil)
	w.user("operator").must(403, "PUT", renewalDefaultPath, shareChange(0, 50))
	c.must(400, "PUT", renewalDefaultPath, map[string]any{"sharePercent": 50})

	c.must(200, "PUT", renewalDefaultPath, shareChange(0, 50))
	c.must(409, "PUT", renewalDefaultPath, shareChange(0, 40))
	w.expect(w.get("/api/v1/policy"), "renewalSharePercent", 50.0)
	// A script reads the policy, changes one setting and sends everything back.
	policy := w.get("/api/v1/policy")
	c.must(204, "PUT", "/api/v1/policy", with(policy, "approvalNoticeDays", 9))
	c.must(400, "PUT", "/api/v1/policy", with(policy, "renewalSharePercent", 40))
	w.expect(w.get("/api/v1/policy"), "renewalSharePercent", 50.0)
	after := w.get(path)
	w.expect(after, "renewalSource", "default")
	w.expect(after, "renewalSharePercent", 50.0)
	starts, err := time.Parse(time.RFC3339, after["renewalStartsAt"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if n := w.auditActions()["policy.renewal_default_changed"]; n != 1 {
		t.Fatalf("want one audit event, got %d", n)
	}
	w.clk.Set(starts.Add(-time.Hour))
	scheduleRenewal(w)
	if n := len(w.jobsOfKind("issue")); n != 1 {
		t.Fatalf("%d orders before the default time", n)
	}
	w.clk.Set(starts.Add(time.Minute))
	scheduleRenewal(w)
	if n := len(w.jobsOfKind("issue")); n != 2 {
		t.Fatalf("%d orders at the default time, want the renewal as the second", n)
	}
}

func TestTenantDefaultRenewalTime(t *testing.T) {
	s := newTenantSite(t)
	customer := s.person("customer", map[string]authz.Role{"alpha": authz.Admin}, "alpha")
	s.want(customer, 200, "PUT", renewalDefaultPath, shareChange(0, 30))
	const set = `SELECT count(*) FROM policy WHERE renewal_share=30`
	if s.count(s.cell("alpha"), set) != 1 || s.count(s.cell("beta"), set) != 0 || s.count(s.a.DB.SQL(), set) != 0 {
		t.Fatal("the default is not the tenant's alone")
	}
	s.want(s.person("operator", map[string]authz.Role{"alpha": authz.Operator}, "alpha"), 403, "PUT", renewalDefaultPath, shareChange(30, 0))
}
