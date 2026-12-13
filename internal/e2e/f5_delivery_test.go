package e2e_test

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/f5"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/f5double"
)

func bigIPTarget(t *testing.T, environment string) (*world, *f5double.Double, string) {
	t.Helper()
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	d := f5double.Start(t, w.clk)
	networkTarget(w, f5.New(), d.Port, d.Credential, d.Pin, environment)
	binding := w.bindKind(f5.KindClientSSL, map[string]string{f5.ParamProfile: f5double.Site}, []endpoint{{d.ProbePort, "site.example.test"}})
	return w, d, binding
}

func TestF5DeliveryResumesAndRestoresProfile(t *testing.T) {
	w, d, binding := bigIPTarget(t, "lab")
	c := w.admin()
	path := "/api/v1/consumers/" + w.consumerID
	body := map[string]any{"bindingId": binding, "versionNumber": 1}
	c.must(200, "POST", path+"/preview", body)
	c.must(200, "GET", path, nil)
	if !strings.Contains(w.answers.String(), "uploads stay on the BIG-IP device") || !strings.Contains(w.answers.String(), "uploads stay on the device") ||
		!strings.Contains(w.answers.String(), "/Tenant/vip-east") || !strings.Contains(w.answers.String(), "/Tenant/apps/vip-west") {
		t.Fatalf("preview or binding panel payload omitted BIG-IP evidence")
	}
	before := d.CurrentFingerprint()
	d.SetFaults(f5double.Faults{LoseUpload: true, LoseInstall: true, LosePatch: true})
	c.must(202, "POST", path+"/redeploy", body)
	w.drive()
	got := w.deploymentFor(w.consumerID)
	if got.State != deploy.StateSucceeded || got.Stage != "verified" || w.probe(d.ProbePort).ServedLeafFingerprint != w.fingerprint() {
		t.Fatalf("BIG-IP delivery = %s/%s\n%s", got.State, got.Stage, w.jobs())
	}
	if d.Count("install") != 3 || d.Count("upload") != 4 || d.Count("patch") != 1 ||
		d.Count("save") != 1 || d.Count("overwrite") != 0 || d.Count("upload-read") != 0 {
		t.Fatalf("incorrect BIG-IP writes: uploads=%d installs=%d patches=%d saves=%d overwrites=%d", d.Count("upload"), d.Count("install"), d.Count("patch"), d.Count("save"), d.Count("overwrite"))
	}
	c.must(202, "POST", path+"/rollback", map[string]any{"bindingId": binding})
	w.drive()
	if w.deploymentFor(w.consumerID).State != deploy.StateRolledBack || w.probe(d.ProbePort).ServedLeafFingerprint != before ||
		d.Count("patch") != 2 || d.Count("save") != 2 || d.Count("install") != 3 {
		t.Fatalf("rollback did not restore and save the old certKeyChain\n%s", w.jobs())
	}
	if strings.Contains(w.logs.String(), d.Credential) || strings.Contains(w.answers.String(), d.Credential) {
		t.Fatal("BIG-IP credential reached the logs or API")
	}
}

func TestF5DeliveryRejectsKeyAndParksUnknownSave(t *testing.T) {
	for _, tc := range []struct {
		name          string
		faults        f5double.Faults
		expectedSaves int
		expectedCause string
		expectedState string
	}{
		{"reject key", f5double.Faults{RejectKey: true}, 0, "device_refused", deploy.StateFailed},
		{"unknown save", f5double.Faults{LoseSave: true}, 1, "service_apply_unknown", deploy.StateNeedsAttention},
		{"accepted save without confirmation", f5double.Faults{AcceptSave: true}, 1, "service_apply_unknown", deploy.StateNeedsAttention},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, d, binding := bigIPTarget(t, "lab")
			w.setPolicy(false)
			d.SetFaults(tc.faults)
			w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": binding, "versionNumber": 1})
			w.drive()
			got := w.deploymentFor(w.consumerID)
			if got.State != tc.expectedState || d.Count("save") != tc.expectedSaves ||
				tc.expectedCause != "" && got.FailureCode != tc.expectedCause {
				t.Fatalf("expected a parked BIG-IP delivery and %d save(s), got %s (%s) and %d\n%s", tc.expectedSaves, got.State, got.FailureCode, d.Count("save"), w.jobs())
			}
		})
	}
}

func TestF5ProductionGate(t *testing.T) {
	w, d, binding := bigIPTarget(t, "production")
	w.refusedFor(w.admin(), "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": binding, "versionNumber": 1}, "deliver")
	if d.Count("upload") != 0 || d.Count("patch") != 0 {
		t.Fatal("production refusal allowed a BIG-IP write")
	}
}

func TestF5IdentityChangeStopsDelivery(t *testing.T) {
	w, d, binding := bigIPTarget(t, "lab")
	c := w.admin()
	path := "/api/v1/consumers/" + w.consumerID
	body := map[string]any{"bindingId": binding, "versionNumber": 1}
	c.must(200, "POST", path+"/preview", body)
	d.ChangeIdentity()
	c.must(202, "POST", path+"/redeploy", body)
	w.drive()
	if d.Count("upload") != 0 || d.Count("patch") != 0 || w.deploymentFor(w.consumerID).FailureCode != "device_identity_changed" {
		t.Fatalf("replacement BIG-IP device was not refused\n%s", w.jobs())
	}
}

func TestF5IncompleteVirtualProfilesRefusePreview(t *testing.T) {
	w, d, binding := bigIPTarget(t, "lab")
	d.SetFaults(f5double.Faults{IncompleteVirtualProfiles: true})
	resp := w.admin().must(502, "POST", "/api/v1/consumers/"+w.consumerID+"/preview", map[string]any{"bindingId": binding, "versionNumber": 1})
	message, _ := resp["error"].(string)
	if !strings.Contains(message, "incomplete profile list") || !strings.Contains(message, "/Tenant/vip-east") {
		t.Fatalf("preview did not explain unavailable virtual server profile references: %v", resp)
	}
}
