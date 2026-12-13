package e2e_test

import (
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
)

func hostMode(w *workerDelivery) string {
	w.t.Helper()
	var mode string
	backupOK(w.t, w.app.DB.SQL().QueryRow(`SELECT mode FROM worker_hosts WHERE id=?`, w.worker.ID).Scan(&mode))
	return mode
}

// A restore, acknowledgement and reinstatement must not bring a production host
// back in delivery (review of M5-S2, finding 4): the backup said `deliver`, an
// operator withdrew it afterwards, and the person who confirms the key is not
// asked about delivery. The host returns in inspect, and delivery needs the
// approval that names it again.
func TestRestoreAndReinstateNeverBringBackDelivery(t *testing.T) {
	w := workerSetup(t, true)
	path := "/api/v1/hosts/" + w.worker.ID
	if hostMode(w) != "deliver" {
		t.Fatalf("setup: host mode %s", hostMode(w))
	}
	_, archive := w.copyBackup()
	w.user("operator").must(200, "POST", path+"/mode", map[string]string{"mode": "inspect"})
	w.close()
	w.cfg.Database = filepath.Join(t.TempDir(), "restored.sqlite")
	_, err := (&lifecycle.Service{}).As(lifecycle.Actor{ID: "cli", Role: authz.Admin}).Restore(w.ctx, backup.RestoreOptions{Database: w.cfg.Database, KEKFile: w.cfg.KEKFile, From: archive, Clock: w.clk})
	backupOK(t, err)
	w.open()
	w.worker.URL = workerServer(t, w.world).URL
	c := w.admin()
	if mode := hostMode(w); mode != "inspect" {
		t.Fatalf("the restored host is in %s, want inspect: the backup's mode is not the operators' decision since", mode)
	}
	c.must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true})
	// A backup from before the mode existed is classified by migration 0011,
	// which may say deliver for a host with a verified delivery; reinstating
	// must not carry that into the live record either.
	if _, err := w.app.DB.SQL().Exec(`UPDATE worker_hosts SET mode='deliver' WHERE id=?`, w.worker.ID); err != nil {
		t.Fatal(err)
	}
	w.singleUse(c, approval.ActionConfirmWorker, [2]string{"worker_host", w.worker.ID})
	got := c.must(200, "POST", path+"/reinstate", map[string]string{"fingerprint": w.worker.Fingerprint()})
	w.expect(got, "state", "active")
	w.expect(got, "mode", "inspect")
	if mode := hostMode(w); mode != "inspect" {
		t.Fatalf("reinstatement left the host in %s", mode)
	}
	c.must(403, "POST", path+"/mode", map[string]string{"mode": "deliver"}) // production: the approval is needed again
	w.singleUse(c, approval.ActionEnableWorkerDelivery, [2]string{"worker_host", w.worker.ID})
	w.expect(c.must(200, "POST", path+"/mode", map[string]string{"mode": "deliver"}), "mode", "deliver")
}
