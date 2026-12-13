package e2e_test

import (
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func issuingAlert(w *world, objectID, condition string) map[string]any {
	w.t.Helper()
	for _, row := range objects(w.get("/api/v1/alerts")["alerts"]) {
		if row["objectId"] == objectID && row["condition"] == condition {
			return row
		}
	}
	return nil
}

func TestIssuingRetirementClosesCAExpiryAlertAndWarnsItsCertificates(t *testing.T) {
	w := newWorld(t)
	caID := id(w, w.admin().must(201, "POST", issuingCAsPath, map[string]any{
		"name": "Retiring CA", "environment": "lab", "caValidityDays": 90, "leafValidityDays": 30,
	}))
	g, _, _ := issuingGeneration(w, caID+"-g1")
	w.clk.Set(g.NotAfter.Add(-25 * 24 * time.Hour))
	leaf, _ := issueFromCA(w, caID, "Leaf of retiring CA")
	before := issuingAlert(w, caID, "issuing_ca_expiring")
	if before["state"] != "open" {
		t.Fatalf("wanted an expiry alert before retirement: %v", before)
	}
	backupOK(t, w.app.DB.Tx(w.ctx, func(tx *sql.Tx) error {
		return store.RetireIssuingCAGeneration(w.ctx, tx, caID, w.clk.Now(), 7*24*time.Hour)
	}))
	w.certID = leaf.CertificateID
	w.admin().must(204, "PUT", "/api/v1/certificates/"+w.certID+"/paused", map[string]any{"paused": false})
	w.clk.Set(g.NotAfter.Add(-time.Hour))
	w.drive()
	if row := issuingAlert(w, caID, "issuing_ca_expiring"); row["state"] != "closed" || row["id"] != before["id"] {
		t.Errorf("retirement did not close the original CA expiry alert: %v", row)
	}
	if row := issuingAlert(w, leaf.CertificateID, "issuing_ca_retired"); row["state"] != "open" || row["objectType"] != "certificate" {
		t.Errorf("the certificate did not get its own retirement alert: %v", row)
	}
	jobs, err := w.app.Engine.Jobs(w.ctx)
	backupOK(t, err)
	for _, job := range jobs {
		if job.SubjectID == leaf.CertificateID && job.Params["action"] == "renew" {
			t.Errorf("the scheduler tried to renew against the retired CA: %s (%s)", job.ID, job.State)
		}
	}
	_, _, list := issuingGeneration(w, caID+"-g1")
	if !list.NextUpdate.After(w.clk.Now()) {
		t.Fatal("wanted CRL publication for the remaining lifetime of the leaf")
	}
}

func TestIssuingExpiryChecksOtherCAsAfterBadPolicy(t *testing.T) {
	w := newWorld(t)
	makeCA := func(name string) string {
		return id(w, w.admin().must(201, "POST", issuingCAsPath, map[string]any{
			"name": name, "environment": "lab", "caValidityDays": 90, "leafValidityDays": 30,
		}))
	}
	broken, healthy := makeCA("Expiry isolation A"), makeCA("Expiry isolation B")
	if healthy < broken {
		broken, healthy = healthy, broken // check the damaged profile first
	}
	var policy string
	q := w.app.DB.SQL()
	backupOK(t, q.QueryRowContext(w.ctx, `SELECT policy FROM issuing_ca_profiles WHERE ca_profile_id=?`, broken).Scan(&policy))
	setPolicy := func(value string) {
		_, err := q.ExecContext(w.ctx, `UPDATE issuing_ca_profiles SET policy=? WHERE ca_profile_id=?`, value, broken)
		backupOK(t, err)
	}
	setPolicy("{")
	g, _, _ := issuingGeneration(w, healthy+"-g1")
	w.clk.Set(g.NotAfter.Add(-25 * 24 * time.Hour))
	if err := w.app.Service.Schedule(w.ctx); err == nil || !strings.Contains(err.Error(), "policy") {
		t.Errorf("expected a reported policy error, got %v", err)
	}
	if row := issuingAlert(w, healthy, "issuing_ca_expiring"); row["state"] != "open" {
		t.Errorf("the later healthy CA did not get its expiry alert: %v", row)
	}
	if row := issuingAlert(w, broken, "issuing_ca_expiry_check_failed"); row["state"] != "open" || row["objectType"] != "ca_profile" {
		t.Errorf("the damaged CA did not get its own alert: %v", row)
	}
	setPolicy(policy)
	backupOK(t, w.app.Service.Schedule(w.ctx))
	if row := issuingAlert(w, broken, "issuing_ca_expiry_check_failed"); row["state"] != "closed" {
		t.Errorf("the CA alert stayed open after policy repair: %v", row)
	}
	if row := issuingAlert(w, broken, "issuing_ca_expiring"); row["state"] != "open" {
		t.Errorf("the repaired CA did not get its expiry alert: %v", row)
	}
}
