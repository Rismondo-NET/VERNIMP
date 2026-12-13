package e2e_test

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cacatalogue"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/caadouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

func TestCAAOrderPreflight(t *testing.T) {
	for _, mode := range []string{"forbidden", "forbidden with existing authorizations", "lookup failure"} {
		t.Run(mode, func(t *testing.T) {
			addr := caadouble.Start(t, map[string][]string{
				"example.test.": {"example.test. 1 IN CAA 0 issue \"different.test\""},
			}, mode == "lookup failure")
			w := newWorld(t)
			w.configure(options{})
			draft := map[string]any{"names": []string{"*.lab.example.test"}, "dnsProfileIds": []string{w.dnsID}, "caProfileId": w.caID}
			if mode == "forbidden with existing authorizations" {
				w.certID = preauthorizedCertificate(w, "*.lab.example.test")
				delete(draft, "dnsProfileIds")
				draft["acmePreauthorizedOnly"] = true
			}
			w.app.Issuer.Resolver.Recursive = []string{addr}
			w.app.Issuer.Catalogue = cacatalogue.Catalogue{{ID: "test-ca", DirectoryURL: w.ca.DirectoryURL, CAAIssuers: []string{"pebble.test"}}}
			calls := w.ca.Requests("")
			w.issue()
			w.drive()
			if mode == "lookup failure" {
				if got := w.ca.Requests(pebbletest.PathNewOrder); got != 1 {
					t.Fatalf("CAA warning should leave issuance to the CA, orders=%d", got)
				}
				var warnings int
				err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT count(*) FROM audit_log WHERE action='acme.caa.unchecked' AND object_id=?`, w.certID).Scan(&warnings)
				if err != nil || warnings == 0 {
					t.Fatalf("expected the lookup warning to be recorded, got %d err=%v", warnings, err)
				}
				return
			}
			if got := w.ca.Requests(""); got != calls {
				t.Fatalf("CAA refusal called the CA %d times", got-calls)
			}
			var state, code string
			err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT state,cause_code FROM jobs WHERE subject_id=?`, w.certID).Scan(&state, &code)
			if err != nil || state != "needs_attention" || code != "caa_forbidden" {
				t.Fatalf("state=%s cause=%s err=%v", state, code, err)
			}
			c := w.admin()
			plans := []map[string]any{
				c.must(200, "GET", "/api/v1/certificates/"+w.certID+"/dns-plan", nil),
				c.must(200, "POST", "/api/v1/dns-plan", draft),
			}
			for _, plan := range plans {
				if got := objects(plan["caa"]); len(got) == 0 || got[0]["status"] != "forbidden" {
					t.Fatalf("CAA block missing from DNS plan: %v", got)
				}
			}
		})
	}
}
