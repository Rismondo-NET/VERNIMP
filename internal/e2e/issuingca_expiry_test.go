package e2e_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestIssuingLeafRenewalStopsAtChainExpiry(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	caID := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{
		"name": "Short-lived test root", "environment": "lab", "caValidityDays": 44, "leafValidityDays": 30, "expiryNoticeDays": 35,
	}))
	// The alert must also work for a self-signed root without any managed leaves.
	g, _, _ := issuingGeneration(w, caID+"-g1")
	alert := func() map[string]any {
		var found map[string]any
		for _, row := range objects(w.get("/api/v1/alerts")["alerts"]) {
			if row["objectId"] == caID && row["condition"] == "issuing_ca_expiring" {
				if found != nil {
					t.Fatal("duplicate CA expiry alert")
				}
				found = row
			}
		}
		return found
	}
	w.clk.Set(g.NotAfter.Add(-35 * 24 * time.Hour))
	w.drive()
	first := alert()
	if first == nil || first["state"] != "open" {
		t.Errorf("configured CA expiry notice did not open: %v", first)
	}

	// Start at day 9, then get a clamped replacement at day 29.
	admin = w.admin()
	w.certID = id(w, admin.must(201, "POST", "/api/v1/certificates", map[string]any{
		"name": "Leaf near chain expiry", "caProfileId": caID, "names": []string{"svc.lab.example.test"},
		"keyPolicy": "ecdsa-p256",
	}))
	admin.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	for at := w.clk.Now().Add(time.Hour); at.Before(g.NotAfter.Add(-time.Hour)); at = at.Add(3 * time.Hour) {
		w.clk.Set(at)
		w.drive()
	}
	signCount := func() int {
		var count int
		backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT COUNT(*) FROM journal WHERE job_id IN
			(SELECT id FROM jobs WHERE subject_id=?) AND step='sign' AND event='intent'`, w.certID).Scan(&count))
		return count
	}
	before := signCount()
	for at := g.NotAfter.Add(-10 * time.Minute); !at.After(g.NotAfter); at = at.Add(5 * time.Second) {
		w.clk.Set(at)
		w.drive()
	}
	if count := w.versionCount(); count != 2 || signCount() != before || before != 3 {
		t.Errorf("wanted two leaves and one parked signing attempt, got %d versions and %d sign steps (%d before the final minutes)",
			count, signCount(), before)
	}
	found := false
	jobs, err := w.app.Engine.Jobs(w.ctx)
	backupOK(t, err)
	for _, j := range jobs {
		if j.SubjectID == w.certID && j.State == "needs_attention" && j.CauseCode == "issuing_ca_expiring" && strings.Contains(j.LastError, g.NotAfter.Format(time.RFC3339)) {
			found = strings.Contains(j.LastError, "Short-lived test root")
		}
	}
	if !found {
		t.Error("wanted a parked renewal that names the CA and its expiry")
	}
	admin = w.admin()
	admin.must(200, "POST", issuingCAsPath+"/"+caID+"/renewal", map[string]any{"expectedGeneration": 1})
	if row := alert(); row == nil || row["state"] != "closed" || first == nil || row["id"] != first["id"] {
		t.Errorf("activation did not close the original alert: %v", row)
	}
	w.drive()
	if count := w.versionCount(); count != 3 {
		t.Errorf("wanted renewal to resume under the new generation, got %d versions", count)
	}
}

func TestIssuingLeafRefusesReplacementWithSameExpiry(t *testing.T) {
	w := newWorld(t)
	caID := id(w, w.admin().must(201, "POST", issuingCAsPath, map[string]any{
		"name": "Clamping test root", "environment": "lab", "caValidityDays": 44, "leafValidityDays": 30,
	}))
	g, _, _ := issuingGeneration(w, caID+"-g1")
	w.clk.Set(g.NotAfter.Add(-24 * 24 * time.Hour))
	admin := w.admin()
	w.certID = id(w, admin.must(201, "POST", "/api/v1/certificates", map[string]any{
		"name": "Leaf clamped to chain expiry", "caProfileId": caID, "names": []string{"svc.lab.example.test"},
		"keyPolicy": "ecdsa-p256", "renewBeforeDays": 7,
	}))
	admin.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	issued, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(t, err)
	if !issued.NotAfter.Equal(g.NotAfter) {
		t.Fatal("first leaf did not use the chain's expiry")
	}
	w.clk.Set(g.NotAfter.Add(-7 * 24 * time.Hour))
	w.drive()
	jobs, err := w.app.Engine.Jobs(w.ctx)
	backupOK(t, err)
	for _, job := range jobs {
		if job.SubjectID == issued.CertificateID && job.Params["action"] == "renew" {
			if job.State != engine.JobNeedsAttention || job.CauseCode != "issuing_ca_expiring" ||
				!strings.Contains(job.LastError, "would not extend") || w.versionCount() != 1 {
				t.Fatalf("wanted a parked refusal of equal expiry and one version, got %s: %s (%d versions)", job.State, job.LastError, w.versionCount())
			}
			return
		}
	}
	t.Fatal("the scheduler did not attempt renewal")
}

func TestIssuingForceRenewReplacesRevokedLeafAtChainEnd(t *testing.T) {
	for _, tc := range []struct {
		name     string
		daysLeft int
	}{{"same expiry", 70}, {"below renewal headroom", 5}} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{noBinding: true})
			caID := id(w, w.admin().must(201, "POST", issuingCAsPath, map[string]any{
				"name": "Compromised leaf test CA", "environment": "lab", "caValidityDays": 400, "leafValidityDays": 90,
			}))
			g, _, _ := issuingGeneration(w, caID+"-g1")
			w.clk.Set(g.NotAfter.Add(-80 * 24 * time.Hour))
			leaf, _ := issueFromCA(w, caID, "Leaf with a compromised key")
			w.certID = leaf.CertificateID
			w.bind([]endpoint{{w.dev.Port, "svc.lab.example.test"}})
			w.admin().must(204, "PUT", "/api/v1/certificates/"+w.certID+"/paused", map[string]any{"paused": false})
			w.drive()
			w.expect(w.deployment(), "stage", "verified")

			w.clk.Set(g.NotAfter.Add(-time.Duration(tc.daysLeft) * 24 * time.Hour))
			revokeDeliveryLeaf(w, caID, leaf)
			jobID := w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)["jobId"].(string)
			w.drive()
			job, err := w.app.Engine.Job(w.ctx, jobID)
			backupOK(t, err)
			if job.State != engine.JobSucceeded {
				t.Fatalf("wanted force renewal of the revoked leaf to succeed, got %s: %s", job.State, job.LastError)
			}
			replacement, err := store.GetVersionByOrder(w.ctx, w.app.DB.SQL(), jobID)
			backupOK(t, err)
			if replacement.Serial == leaf.Serial || replacement.KeySecretID == leaf.KeySecretID ||
				!replacement.NotAfter.Equal(leaf.NotAfter) || w.versionCount() != 2 {
				t.Fatal("wanted a new version and key with the same chain-limited expiry")
			}
			w.expect(w.deployment(), "stage", "verified")
			if served := w.probe(w.dev.Port).ServedLeafFingerprint; served != replacement.Fingerprint {
				t.Fatalf("device serves %s, wanted the replacement %s", served, replacement.Fingerprint)
			}
		})
	}
}

func TestIssuingScheduledRenewalCanReplaceRevokedLeafOrChangeNamesAndKey(t *testing.T) {
	for _, change := range []string{"revocation", "names", "key policy"} {
		t.Run(change, func(t *testing.T) {
			w := newWorld(t)
			caID := id(w, w.admin().must(201, "POST", issuingCAsPath, map[string]any{
				"name": "Replacement test CA", "environment": "lab", "caValidityDays": 44, "leafValidityDays": 30,
			}))
			g, _, _ := issuingGeneration(w, caID+"-g1")
			w.clk.Set(g.NotAfter.Add(-24 * 24 * time.Hour))
			leaf, _ := issueFromCA(w, caID, "Leaf with replacement requested")
			w.certID = leaf.CertificateID
			switch change {
			case "revocation":
				revokeDeliveryLeaf(w, caID, leaf)
			case "names":
				_, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE certificates SET names=? WHERE id=?`, `["other.lab.example.test"]`, w.certID)
				backupOK(t, err)
			case "key policy":
				_, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE certificates SET key_policy='rsa-3072' WHERE id=?`, w.certID)
				backupOK(t, err)
			}
			w.admin().must(204, "PUT", "/api/v1/certificates/"+w.certID+"/paused", map[string]any{"paused": false})
			w.clk.Set(g.NotAfter.Add(-5 * 24 * time.Hour))
			w.drive()
			newest, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
			backupOK(t, err)
			if newest.ID == leaf.ID || !newest.NotAfter.Equal(leaf.NotAfter) || w.versionCount() != 2 {
				t.Fatalf("wanted one chain-limited replacement for %s, got %d versions", change, w.versionCount())
			}
		})
	}
}

func TestIssuingLeafRefusesInsufficientRenewalHeadroom(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	caID := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{
		"name": "Root close to expiry", "environment": "lab", "caValidityDays": 11, "leafValidityDays": 10,
	}))
	g, _, _ := issuingGeneration(w, caID+"-g1")
	w.clk.Set(g.NotAfter.Add(-4 * 24 * time.Hour))
	admin = w.admin()
	w.certID = id(w, admin.must(201, "POST", "/api/v1/certificates", map[string]any{
		"name": "Leaf with five days headroom", "caProfileId": caID, "names": []string{"svc.lab.example.test"},
		"keyPolicy": "ecdsa-p256", "renewBeforeDays": 5,
	}))
	job := admin.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)["jobId"].(string)
	w.drive()
	got, err := w.app.Engine.Job(w.ctx, job)
	backupOK(t, err)
	if got.State != "needs_attention" || got.CauseCode != "issuing_ca_expiring" ||
		!strings.Contains(got.LastError, "Root close to expiry") || !strings.Contains(got.LastError, g.NotAfter.Format(time.RFC3339)) {
		t.Errorf("wanted a parked headroom refusal naming the CA and expiry, got %s %s %s", got.State, got.CauseCode, got.LastError)
	}
	if _, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID); err != store.ErrNotFound {
		t.Errorf("refused certificate has a version: %v", err)
	}
}
