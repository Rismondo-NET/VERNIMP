package e2e_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestIssuingCRLRefreshFailureUpdatesAndClosesAnAlert(t *testing.T) {
	w := newWorld(t)
	caID := id(w, w.admin().must(201, "POST", issuingCAsPath, map[string]any{"name": "CRL alert test", "environment": "lab"}))
	g, _, _ := issuingGeneration(w, caID+"-g1")
	key, err := store.GetSecret(w.ctx, w.app.DB.SQL(), g.KeySecretID)
	backupOK(t, err)
	_, err = w.app.DB.SQL().ExecContext(w.ctx, `UPDATE secrets SET ciphertext=zeroblob(length(ciphertext)) WHERE id=?`, g.KeySecretID)
	backupOK(t, err)
	readAlert := func() map[string]any {
		t.Helper()
		var found []map[string]any
		for _, row := range objects(w.get("/api/v1/alerts")["alerts"]) {
			if row["condition"] == "crl_publication_failed" {
				found = append(found, row)
			}
		}
		if len(found) != 1 {
			t.Fatalf("want exactly one CRL publication alert, got %v", found)
		}
		return found[0]
	}
	w.clk.Set(g.CRLRefresh.Add(time.Second))
	if err := w.app.Service.Schedule(w.ctx); err == nil {
		t.Fatal("wanted a signing failure")
	}
	first := readAlert()
	w.expect(first, "state", "open")
	if !strings.Contains(first["message"].(string), "cannot open the issuing CA key") {
		t.Fatalf("alert did not give the CRL failure's cause: %v", first)
	}
	w.clk.Set(g.CRLNext.Add(-time.Hour))
	if err := w.app.Service.Schedule(w.ctx); err == nil {
		t.Fatal("wanted a repeated signing failure")
	}
	urgent := readAlert()
	if urgent["id"] != first["id"] || !strings.Contains(urgent["message"].(string), "expires within 24 hours") {
		t.Fatalf("imminent expiry must update the existing alert: %v", urgent)
	}
	_, err = w.app.DB.SQL().ExecContext(w.ctx, `UPDATE secrets SET ciphertext=? WHERE id=?`, key.Sealed.Ciphertext, g.KeySecretID)
	backupOK(t, err)
	w.clk.Advance(2 * time.Minute)
	w.drive()
	w.expect(readAlert(), "state", "closed")
}
