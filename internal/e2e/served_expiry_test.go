package e2e_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestManagedProbeTracksExpiryOfUnmanagedServedLeaf(t *testing.T) {
	w := newWorld(t)
	binding := w.authOnly(endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	w.issue()
	w.drive()
	dep := w.deploymentFor(w.consumerID)
	// Only the portal was changed. The management listener still serves
	// the device's factory leaf, which is not a version of this certificate.
	foreign, err := pki.ParseCertificatesPEM([]byte(w.dev.FactoryCertPEM()))
	backupOK(t, err)
	expires := foreign[0].NotAfter
	want := expires.UTC().Format(time.RFC3339)
	w.setEndpoints(binding, endpoint{w.dev.Port, "auth.lab.example.test"})
	seen := objects(w.probeBinding(binding)["endpoints"])[0]
	w.expect(seen, "servedFingerprint", w.dev.FactoryFingerprint())
	w.expect(seen, "fingerprintMatch", false)
	if slices.Contains(w.openAlerts(), "live_expiring") {
		t.Fatal("foreign leaf has nearly a year remaining")
	}
	w.clk.Set(expires.Add(-10 * 24 * time.Hour))
	seen = objects(w.probeBinding(binding)["endpoints"])[0]
	if !slices.Contains(w.openAlerts(), "live_expiring") {
		t.Fatal("missing near-expiry warning for an unmanaged leaf served on the binding")
	}
	w.expect(seen, "servedNotAfter", want)
	w.expect(seen, "fingerprintMatch", false)
	w.expect(seen, "nameMatch", false)
	alerts, err := store.ListAlerts(w.ctx, w.app.DB.SQL())
	backupOK(t, err)
	found := false
	for _, alert := range alerts {
		if alert.Condition == "live_expiring:"+binding && strings.Contains(alert.Message, want) {
			found = true
		}
	}
	if !found {
		t.Fatal("expiry warning does not name the actual served leaf's expiry")
	}
	w.restart()
	w.expect(objects(w.bindingView(w.consumerID, binding)["endpoints"])[0], "servedNotAfter", want)
	d := w.get("/api/v1/deployments/" + dep.ID)
	history := objects(d["observations"])
	w.expect(history[len(history)-1], "servedNotAfter", want)
	w.setEndpoints(binding, endpoint{closedPort(t), "auth.lab.example.test"})
	absent := objects(w.probeBinding(binding)["endpoints"])[0]
	if absent["servedNotAfter"] != nil || absent["servedFingerprint"] != nil {
		t.Fatal("unobserved leaf inherited a prior observation")
	}
}
