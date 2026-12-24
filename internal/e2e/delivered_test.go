package e2e_test

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
)

// A place counts as delivered once a delivery ended there. Saving it or failing
// at it does not make it one, and a later failure does not take it away.
func TestPlaceIsDeliveredOnlyAfterADelivery(t *testing.T) {
	w := setupWorld(t)
	c := w.admin()
	expect := func(want bool) {
		t.Helper()
		bindings := objects(w.get("/api/v1/consumers/" + w.ids(`SELECT id FROM consumers`)[0])["bindings"])
		if len(bindings) != 1 || bindings[0]["delivered"] != want {
			t.Fatalf("want delivered %v: %v\n%s", want, bindings, w.jobs())
		}
	}
	w.dev.SetFaults(fortiosdouble.Faults{BindFails: true})
	setup, _ := w.draftSetup(c, w.newPlan(adminPlace(w)))
	w.runSetup(c, setup)
	expect(false)
	w.drive()
	if got := w.setupNeeds(setup); got != "repair" {
		t.Fatalf("the setup needs %v\n%s", got, w.jobs())
	}
	expect(false)

	w.dev.SetFaults(fortiosdouble.Faults{})
	job, _ := setupStep(w.readSetup(c, setup), "place", 0)["jobId"].(string)
	c.must(202, "POST", "/api/v1/jobs/"+job+"/retry", nil)
	w.drive()
	w.expect(w.readSetup(c, setup), "state", "finished")
	expect(true)

	w.dev.SetFaults(fortiosdouble.Faults{BindFails: true})
	c.must(202, "POST", "/api/v1/certificates/"+w.ids(`SELECT id FROM certificates`)[0]+"/force-renew", nil)
	w.drive()
	expect(true)
}

// A place without a delivery says so, also one saved by an earlier version. Only
// the place that the certificate was taken over from has it anyway.
func TestPlaceSaysWhereItsCertificateCameFrom(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	from := w.bindKind(fortios.KindAdminServerCert, nil, []endpoint{{port: w.dev.Port}})
	w.bindKind(fortios.KindAuthCert, nil, []endpoint{{port: w.dev.ServicePort}})
	importExpiredDiscoveryFixture(t, w)
	for _, b := range objects(w.get("/api/v1/consumers/" + w.consumerID)["bindings"]) {
		if b["delivered"] != false || b["firstDelivery"] != nil || b["deployment"] != nil || (b["imported"] == true) != (b["id"] == from) {
			t.Fatalf("the place says %v", b)
		}
	}
}
