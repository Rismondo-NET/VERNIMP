package e2e_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

func releaseRecovery(w *world) {
	w.t.Helper()
	w.admin().must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true})
}

// The archive remembers only the intent. The original installation finishes
// the same order and delivers it before the administrator restores the archive.
func TestLifecycleRecoveryRestoreFinalize(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	dueOnDevice(w)
	w.app.Engine.Crash = func(kind, name string, at engine.CrashPoint) bool {
		return kind == "issue" && name == "finalize" && at == engine.AfterIntent
	}
	if err := w.driveUntil(nil); !errors.Is(err, engine.ErrCrashed) {
		t.Fatalf("interruption before finalizing: %v", err)
	}
	_, archive := w.copyBackup()
	w.restart()
	w.drive()
	checkRenewalCalls(w, 2)
	live := w.probe(w.dev.Port).ServedLeafFingerprint
	writes := len(w.dev.Writes())
	if live != w.fingerprint() {
		t.Fatal("renewal did not reach the listener after the backup")
	}
	w.restoreFrom(archive)
	if w.versionCount() != 1 || w.fingerprint() == live {
		t.Fatal("archive already has the newer version")
	}
	releaseRecovery(w)
	backupOK(t, w.driveUntil(func() bool { return w.versionCount() == 2 }))
	for range 3 {
		_, err := w.step()
		backupOK(t, err)
	}
	checkRenewalCalls(w, 2)
	if w.fingerprint() != live || w.probe(w.dev.Port).ServedLeafFingerprint != live || len(w.dev.Writes()) != writes {
		t.Fatal("restore must collect the same leaf without rewriting the paused target")
	}
}

func TestLifecycleRecoveryRestoreApproval(t *testing.T) {
	// Only the certificate carries the production flag. Both peers are lab doubles.
	w := productionWorld(t, options{noBinding: true})
	c := w.admin()
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	grant := id(w, w.standingFor(c, 0, nil, "renew", "retry"))
	w.issue()
	w.drive()
	at, _ := renewalAt(w)
	w.clk.Set(at)
	scheduleRenewal(w)
	job := w.jobsOfKind("issue")[0]
	w.expect(job, "approvalId", grant)
	w.expect(job, "state", "queued")
	_, archive := w.copyBackup()
	w.admin().must(200, "POST", approvals+"/"+grant+"/revoke", w.approvalRevokeBody(grant))
	w.restoreFrom(archive)
	releaseRecovery(w)
	w.drive()
	w.expect(w.approvals(w.admin())[grant], "state", "revoked")
	w.expect(w.get("/api/v1/jobs/"+id(w, job)), "state", "needs_attention")
	if w.ca.Requests(pebbletest.PathNewOrder) != 1 || w.versionCount() != 1 || !slices.Contains(w.openAlerts(), "approval_missing") {
		t.Fatalf("renewal did not wait for new approval: %v\n%s", w.openAlerts(), w.jobs())
	}
	newGrant := id(w, w.standingFor(w.admin(), 0, nil, "renew", "retry"))
	w.drive()
	checkRenewalCalls(w, 2)
	w.expect(w.jobsOfKind("issue")[0], "approvalId", newGrant)
	if slices.Contains(w.openAlerts(), "approval_missing") {
		t.Fatal("fresh approval did not clear the warning")
	}
}
