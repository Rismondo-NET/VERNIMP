package e2e_test

import (
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestIssuingParkedForceRenewResumesAfterCARotation(t *testing.T) {
	w := newWorld(t)
	caID := id(w, w.admin().must(201, "POST", issuingCAsPath, map[string]any{
		"name": "Root for parked force renewal", "environment": "lab", "caValidityDays": 44, "leafValidityDays": 30,
	}))
	g, _, _ := issuingGeneration(w, caID+"-g1")
	w.clk.Set(g.NotAfter.Add(-24 * 24 * time.Hour))
	leaf, _ := issueFromCA(w, caID, "Leaf waiting for a CA rotation")
	w.certID = leaf.CertificateID
	path := "/api/v1/certificates/" + w.certID
	w.admin().must(204, "PUT", path+"/paused", map[string]any{"paused": false})
	w.clk.Set(g.NotAfter)
	w.drive()
	jobs, err := w.app.Engine.Jobs(w.ctx)
	backupOK(t, err)
	var scheduledID string
	for _, job := range jobs {
		if job.SubjectID == w.certID && job.Params["action"] == "renew" && job.State == engine.JobNeedsAttention {
			scheduledID = job.ID
			break
		}
	}
	if scheduledID == "" {
		t.Fatal("wanted a scheduled renewal parked at CA expiry")
	}
	forcedID := w.admin().must(202, "POST", path+"/force-renew", nil)["jobId"].(string)
	w.drive()
	scheduled, err := w.app.Engine.Job(w.ctx, scheduledID)
	backupOK(t, err)
	forced, err := w.app.Engine.Job(w.ctx, forcedID)
	backupOK(t, err)
	if scheduled.State != engine.JobCancelled || forced.State != engine.JobNeedsAttention ||
		forced.CauseCode != "issuing_ca_expiring" || w.versionCount() != 1 {
		t.Fatalf("wanted the force job to take over and park, got scheduled %s, forced %s (%s), %d versions",
			scheduled.State, forced.State, forced.LastError, w.versionCount())
	}

	w.admin().must(200, "POST", issuingCAsPath+"/"+caID+"/renewal", map[string]any{"expectedGeneration": 1})
	w.drive()
	forced, err = w.app.Engine.Job(w.ctx, forcedID)
	backupOK(t, err)
	if forced.State != engine.JobSucceeded {
		t.Fatalf("wanted the original force job to resume after rotation, got %s: %s", forced.State, forced.LastError)
	}
	replacement, err := store.GetVersionByOrder(w.ctx, w.app.DB.SQL(), forcedID)
	backupOK(t, err)
	if !replacement.NotAfter.After(leaf.NotAfter) || w.versionCount() != 2 {
		t.Fatal("the resumed force job did not issue exactly one replacement")
	}
}
