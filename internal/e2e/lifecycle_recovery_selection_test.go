package e2e_test

import (
	"context"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

// The normal path reads the service only to verify the result. A second
// handshake would mean that a restore check ran without a restore.
func verifyOrdinaryDelivery(w *world, before int, want string) {
	w.t.Helper()
	w.expect(w.deployment(), "stage", "verified")
	if got := w.dev.AuthHandshakes() - before; got != 1 {
		w.t.Fatalf("expected just the verification, got %d handshakes", got)
	}
	if w.probe(w.dev.AuthPort).ServedLeafFingerprint != want {
		w.t.Fatal("the service did not switch to the chosen certificate")
	}
}

func TestLifecycleRecoveryPurchasedLeaf(t *testing.T) {
	w := newWorld(t)
	w.bindingID = w.authOnly(endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	purchased := w.dev.InstallAuthCertificate(t, "*.lab.example.test", "lab.example.test")
	before := w.dev.AuthHandshakes()
	w.issue()
	w.drive()
	v := renewalVersion(w)
	if !purchased.NotAfter.After(v.NotAfter) {
		t.Fatal("expected a longer-lived purchased certificate")
	}
	verifyOrdinaryDelivery(w, before, v.Fingerprint)
}

func TestLifecycleRecoveryScheduledDelivery(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	w.bindingID = w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	_, archive := w.copyBackup()
	live := w.dev.InstallAuthCertificate(t, "*.lab.example.test", "lab.example.test")
	w.restoreFrom(archive)
	releaseRecovery(w)
	w.admin().must(204, "PUT", "/api/v1/consumers/"+w.consumerID+"/paused", map[string]bool{"paused": false})
	w.drive()
	w.expect(w.deployment(), "state", "needs_attention")
	if w.probe(w.dev.AuthPort).ServedLeafFingerprint != pki.Fingerprint(live) {
		t.Fatal("a fresh scheduler job overlooked an archived version")
	}
	before := w.dev.AuthHandshakes()
	w.admin().must(202, "POST", certificatesURL+w.certID+"/force-renew", nil)
	w.drive()
	if w.versionCount() != 2 || !live.NotAfter.After(renewalVersion(w).NotAfter) {
		t.Fatal("expected a fresh shorter-lived version")
	}
	verifyOrdinaryDelivery(w, before, w.fingerprint())
}

// A recovery point writes this marker in the tenant's own journal without
// imposing the consumer pauses of a full archive restore.
func TestLifecycleRecoveryTenantMarker(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	w.bindingID = w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	normal, _ := renewalAt(w)
	live := w.dev.InstallAuthCertificate(t, "*.lab.example.test", "lab.example.test")
	// Only a tenant's own database holds recovery points.
	w.app.Deployer.ClaimDevice = func(context.Context, string, string) error { return nil }
	backupOK(t, w.app.Audit.Append(w.ctx, audit.Event{Actor: "system", Action: "tenant.restored", ObjectType: "tenant", ObjectID: "test-tenant"}))
	w.drive()
	w.expect(w.deployment(), "state", "needs_attention")
	if at, view := renewalAt(w); !at.Equal(normal) || view["renewalAfterRestore"] != nil || w.probe(w.dev.AuthPort).ServedLeafFingerprint != pki.Fingerprint(live) {
		t.Fatal("tenant recovery must protect selection without delaying renewal")
	}
}

func TestLifecycleRecoveryOrdinaryReplacement(t *testing.T) {
	for _, action := range []string{"switch", "revocation"} {
		t.Run(action, func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{noBinding: true})
			c := w.admin()
			ca := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "First issuer", "environment": "lab", "leafValidityDays": 90}))
			original, _ := issueFromCA(w, ca, "Original")
			w.certID = original.CertificateID
			w.bindingID = w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "svc.lab.example.test"}})
			c.must(204, "PUT", certificatesURL+w.certID+"/paused", map[string]bool{"paused": false})
			w.drive()
			w.expect(w.deployment(), "stage", "verified")
			if w.probe(w.dev.AuthPort).ServedLeafFingerprint != original.Fingerprint {
				t.Fatal("missing original selection")
			}
			before := w.dev.AuthHandshakes()
			if action == "revocation" {
				revokeDeliveryLeaf(w, ca, original)
				c.must(202, "POST", certificatesURL+w.certID+"/force-renew", nil)
			} else {
				nextCA := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Second issuer", "environment": "lab", "leafValidityDays": 30}))
				replacement, _ := issueFromCA(w, nextCA, "Replacement")
				w.certID = replacement.CertificateID
				c.must(204, "PUT", certificatesURL+w.certID+"/paused", map[string]bool{"paused": false})
				consumer := "/api/v1/consumers/" + w.consumerID
				path := consumer + "/bindings/" + w.bindingID
				preview := c.must(200, "POST", path+"/switch-preview", map[string]any{"certificateId": w.certID})
				need := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "pair", "consumerId": w.consumerID, "certificateId": w.certID, "bindingId": w.bindingID, "versionId": replacement.ID})
				w.approve(c, map[string]any{"kind": "single_use", "action": "pair", "reason": "Switch this service", "objects": need["named"]})
				w.bindingID = id(w, c.must(200, "PUT", path+"/certificate", map[string]any{"certificateId": w.certID, "reviewToken": preview["reviewToken"]}))
				b := w.bindingView(w.consumerID, w.bindingID)
				review := map[string]any{"versionId": replacement.ID, "previousDeploymentId": "", "bindingSwitch": true, "bindings": []any{b["reviewToken"]}}
				c.must(202, "POST", consumer+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1, "review": review})
			}
			w.drive()
			v := renewalVersion(w)
			if v.Fingerprint == original.Fingerprint || v.NotAfter.After(original.NotAfter) {
				t.Fatal("expected an equal or shorter-lived replacement")
			}
			verifyOrdinaryDelivery(w, before, v.Fingerprint)
		})
	}
}
