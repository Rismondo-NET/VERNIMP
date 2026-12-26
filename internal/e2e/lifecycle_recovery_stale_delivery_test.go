package e2e_test

import (
	"strings"
	"testing"
)

// The archive has a renewal ready for delivery. The original installation
// finishes that job, then issues and delivers another certificate.
func TestLifecycleRecoveryStaleDelivery(t *testing.T) {
	w := newWorld(t)
	w.bindingID = w.authOnly(endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	dueOnDevice(w)
	backupOK(t, w.driveUntil(func() bool { return w.versionCount() == 2 }))
	scheduleRenewal(w)
	_, archive := w.copyBackup()
	w.drive()
	checkRenewalCalls(w, 2)
	w.admin().must(202, "POST", certificatesURL+w.certID+"/force-renew", nil)
	w.drive()
	live := w.probe(w.dev.AuthPort).ServedLeafFingerprint
	if live != w.fingerprint() || w.versionCount() != 3 {
		t.Fatal("the third version never reached the listener")
	}
	w.restoreFrom(archive)
	p := "/api/v1/consumers/" + w.consumerID
	w.admin().must(200, "POST", p+"/preview", map[string]any{"bindingId": w.bindingID})
	releaseRecovery(w)
	w.admin().must(204, "PUT", p+"/paused", map[string]bool{"paused": false})
	w.drive()
	d := w.deployment()
	w.expect(d, "state", "needs_attention")
	a := recoveryAlert(w, w.consumerID, "deploy_failed:"+w.certID)
	w.restart()
	w.drive()
	if got := w.probe(w.dev.AuthPort).ServedLeafFingerprint; got != live || got == w.fingerprint() {
		t.Fatal("an archived job replaced the newer certificate")
	}
	if a != recoveryAlert(w, w.consumerID, "deploy_failed:"+w.certID) || !strings.Contains(w.jobs(), live[:16]) || !strings.Contains(w.jobs(), w.fingerprint()[:16]) {
		t.Fatal("the same warning must identify both leaves")
	}
	// A new, deliberate submission after the comparison is different from
	// retrying the job that survived in the archive.
	w.admin().must(202, "POST", p+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 2})
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	if w.probe(w.dev.AuthPort).ServedLeafFingerprint != w.fingerprint() || w.versionCount() != 2 {
		t.Fatal("the operator could not deliver the chosen archived version")
	}
}
