package e2e_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/netscaler"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/netscalerdouble"
)

func netScalerTarget(t *testing.T, environment string) (*world, *netscalerdouble.Double, string) {
	t.Helper()
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	d := netscalerdouble.Start(t, w.clk)
	networkTarget(w, netscaler.New(), d.Port, d.Credential, d.Pin, environment)
	binding := w.bindKind(netscaler.KindCertKey, map[string]string{netscaler.ParamName: netscalerdouble.Site}, []endpoint{{d.ProbePort, "site.example.test"}})
	return w, d, binding
}

func TestNetScalerDeliveryResumesAndRestoresFiles(t *testing.T) {
	w, d, binding := netScalerTarget(t, "lab")
	c := w.admin()
	path := "/api/v1/consumers/" + w.consumerID
	body := map[string]any{"bindingId": binding, "versionNumber": 1}
	preview := c.must(200, "POST", path+"/preview", body)
	rendered, err := json.Marshal(preview)
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{"vip-east", "vip-west", "backend-service"} {
		if !strings.Contains(string(rendered), ref) {
			t.Fatalf("preview omitted certkey reference %q", ref)
		}
	}
	before := d.CurrentFingerprint()
	d.SetFaults(netscalerdouble.Faults{LoseUpload: true, LoseUpdate: true, LoseLink: true, LoseSave: true, ObjectEnvelope: true})
	c.must(202, "POST", path+"/redeploy", body)
	w.drive()
	got := w.deploymentFor(w.consumerID)
	if got.State != deploy.StateSucceeded || got.Stage != "verified" || w.probe(d.ProbePort).ServedLeafFingerprint != w.fingerprint() {
		t.Fatalf("NetScaler delivery = %s/%s\n%s", got.State, got.Stage, w.jobs())
	}
	if d.Count("update") != 1 || d.Count("save") != 1 || d.Count("link") != 1 || d.Count("upload") != 4 {
		t.Fatalf("replayed or missing NetScaler writes: uploads=%d updates=%d links=%d saves=%d", d.Count("upload"), d.Count("update"), d.Count("link"), d.Count("save"))
	}
	c.must(202, "POST", path+"/rollback", map[string]any{"bindingId": binding})
	w.drive()
	if w.deploymentFor(w.consumerID).State != deploy.StateRolledBack || w.probe(d.ProbePort).ServedLeafFingerprint != before ||
		d.Count("update") != 2 || d.Count("save") != 2 || d.Count("unlink") != 1 {
		t.Fatalf("rollback did not restore and save the old file references\n%s", w.jobs())
	}
	if strings.Contains(w.logs.String(), d.Credential) || strings.Contains(w.answers.String(), d.Credential) {
		t.Fatal("NetScaler credential reached the logs or API")
	}
}

func TestNetScalerDeliveryRejectsKeyAndParksUnknownSave(t *testing.T) {
	for _, tc := range []struct {
		name          string
		faults        netscalerdouble.Faults
		expectedSaves int
		expectedCause string
		expectedState string
	}{
		{"reject key", netscalerdouble.Faults{RejectKey: true}, 0, "device_refused", deploy.StateFailed},
		{"unknown save", netscalerdouble.Faults{LoseSave: true, NoSaveEvidence: true}, 1, "service_apply_unknown", deploy.StateNeedsAttention},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, d, binding := netScalerTarget(t, "lab")
			w.setPolicy(false)
			d.SetFaults(tc.faults)
			w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": binding, "versionNumber": 1})
			w.drive()
			got := w.deploymentFor(w.consumerID)
			if got.State != tc.expectedState || d.Count("save") != tc.expectedSaves ||
				tc.expectedCause != "" && got.FailureCode != tc.expectedCause {
				t.Fatalf("expected a parked NetScaler delivery and %d save(s), got %s (%s) and %d\n%s", tc.expectedSaves, got.State, got.FailureCode, d.Count("save"), w.jobs())
			}
		})
	}
}

func TestNetScalerProductionGate(t *testing.T) {
	w, d, binding := netScalerTarget(t, "production")
	w.refusedFor(w.admin(), "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": binding, "versionNumber": 1}, "deliver")
	if d.Count("upload") != 0 || d.Count("update") != 0 {
		t.Fatal("production refusal allowed a NetScaler write")
	}
}

func TestNetScalerIdentityChangeStopsDelivery(t *testing.T) {
	w, d, binding := netScalerTarget(t, "lab")
	c := w.admin()
	path := "/api/v1/consumers/" + w.consumerID
	body := map[string]any{"bindingId": binding, "versionNumber": 1}
	c.must(200, "POST", path+"/preview", body)
	d.ChangeIdentity()
	c.must(202, "POST", path+"/redeploy", body)
	w.drive()
	if d.Count("upload") != 0 || d.Count("update") != 0 || w.deploymentFor(w.consumerID).FailureCode != "device_identity_changed" {
		t.Fatalf("replacement NetScaler device was not refused\n%s", w.jobs())
	}
}

func TestNetScalerRedeployAfterChainFailure(t *testing.T) {
	w, d, binding := netScalerTarget(t, "lab")
	c := w.admin()
	path := "/api/v1/consumers/" + w.consumerID
	body := map[string]any{"bindingId": binding, "versionNumber": 1}
	d.SetFaults(netscalerdouble.Faults{RejectCA: true})
	c.must(202, "POST", path+"/redeploy", body)
	w.drive()
	if got := w.deploymentFor(w.consumerID); got.State != deploy.StateFailed || d.Count("update") != 0 {
		t.Fatalf("first delivery did not stop at CA creation: %s\n%s", got.State, w.jobs())
	}
	d.SetFaults(netscalerdouble.Faults{})
	c.must(200, "POST", path+"/preview", body)
	c.must(202, "POST", path+"/redeploy", body)
	w.drive()
	if got := w.deploymentFor(w.consumerID); got.State != deploy.StateSucceeded || got.Stage != "verified" || d.Count("update") != 1 || d.Count("upload") != 4 {
		t.Fatalf("redeploy did not resume staged NetScaler files: %s/%s\n%s", got.State, got.Stage, w.jobs())
	}
}

func TestNetScalerRenewalRollbackWithAddedReference(t *testing.T) {
	w, d, binding := netScalerTarget(t, "lab")
	c := w.admin()
	path := "/api/v1/consumers/" + w.consumerID
	body := map[string]any{"bindingId": binding, "versionNumber": 1}
	c.must(202, "POST", path+"/redeploy", body)
	w.drive()
	first := d.CurrentFingerprint()
	if w.deploymentFor(w.consumerID).State != deploy.StateSucceeded || first != w.fingerprint() {
		t.Fatalf("first delivery failed\n%s", w.jobs())
	}
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	second := d.CurrentFingerprint()
	if w.deploymentFor(w.consumerID).State != deploy.StateSucceeded || second == first || second != w.fingerprint() {
		t.Fatalf("renewal bind failed\n%s", w.jobs())
	}
	d.SetFaults(netscalerdouble.Faults{ExtraReference: true, RemoveReference: true, LoseUpdate: true, LoseSave: true})
	c.must(202, "POST", path+"/rollback", map[string]any{"bindingId": binding})
	w.drive()
	if w.deploymentFor(w.consumerID).State != deploy.StateRolledBack || d.CurrentFingerprint() != first ||
		d.Count("update") != 3 || d.Count("save") != 3 {
		t.Fatalf("rollback state=%s, first fingerprint restored=%v, updates=%d, saves=%d\n%s", w.deploymentFor(w.consumerID).State, d.CurrentFingerprint() == first, d.Count("update"), d.Count("save"), w.jobs())
	}
	var raw string
	err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT prior_evidence FROM service_apply_journal
		WHERE binding_id = ? ORDER BY seq DESC LIMIT 1`, binding).Scan(&raw)
	if err != nil {
		t.Fatal(err)
	}
	var evidence struct {
		Planned []string `json:"plannedReferences"`
		Current []string `json:"currentReferences"`
		Added   []string `json:"addedReferences"`
		Removed []string `json:"removedReferences"`
	}
	if err := json.Unmarshal([]byte(raw), &evidence); err != nil {
		t.Fatalf("invalid rollback evidence: %v", err)
	}
	if !slices.Contains(evidence.Planned, "SSL virtual server vip-east") || !slices.Contains(evidence.Current, "SSL virtual server vip-new") ||
		!slices.Equal(evidence.Added, []string{"SSL virtual server vip-new"}) || !slices.Equal(evidence.Removed, []string{"SSL virtual server vip-east"}) {
		t.Fatalf("rollback evidence did not record reference changes: %+v", evidence)
	}
}

func TestNetScalerProfileReferenceDuringDelivery(t *testing.T) {
	w, d, binding := netScalerTarget(t, "lab")
	c := w.admin()
	path := "/api/v1/consumers/" + w.consumerID
	body := map[string]any{"bindingId": binding, "versionNumber": 1}
	old := d.CurrentFingerprint()
	d.SetFaults(netscalerdouble.Faults{OtherReferenceAfterLink: true, LoseLink: true, LoseSave: true})
	c.must(202, "POST", path+"/redeploy", body)
	w.drive()
	got := w.deploymentFor(w.consumerID)
	if got.State != deploy.StateSucceeded || got.Stage != "verified" || w.probe(d.ProbePort).ServedLeafFingerprint != w.fingerprint() ||
		d.Count("update") != 1 || d.Count("save") != 1 {
		t.Fatalf("mid-delivery SSL profile prevented reconciliation, save or verification\n%s", w.jobs())
	}
	var raw string
	err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT prior_evidence FROM service_apply_journal
		WHERE binding_id = ? ORDER BY seq DESC LIMIT 1`, binding).Scan(&raw)
	if err != nil || !strings.Contains(raw, "SSL profile ssl-extra") || !strings.Contains(raw, "plannedReferences") {
		t.Fatalf("delivery evidence omitted observed SSL-profile reference: %v", err)
	}
	c.must(202, "POST", path+"/rollback", map[string]any{"bindingId": binding})
	w.drive()
	if w.deploymentFor(w.consumerID).State != deploy.StateRolledBack || d.CurrentFingerprint() != old ||
		d.Count("update") != 2 || d.Count("save") != 2 {
		t.Fatalf("mid-delivery SSL profile prevented rollback\n%s", w.jobs())
	}
}
