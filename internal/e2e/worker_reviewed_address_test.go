package e2e_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
)

// adoptUnassigned adopts a host from the unassigned address into environment
// with the single-use approval that names both, and lets it claim and poll.
func adoptUnassigned(t *testing.T, w *world, name, environment string) *workerdouble.Double {
	t.Helper()
	s := workerServer(t, w)
	admin := w.admin()
	d := newWorkerDouble(t, w, s, name)
	d.Source = unassignedSource
	status, err := d.Adopt(w.ctx)
	wantWorkerStatus(t, http.StatusAccepted, status, err)
	w.singleUse(admin, approval.ActionConfirmWorker, [2]string{"worker_host", d.ID}, [2]string{approval.AdoptionEnvironmentType, environment})
	admin.must(200, "POST", "/api/v1/hosts/"+d.ID+"/confirm", map[string]string{"fingerprint": d.Fingerprint(), "environment": environment})
	refillBootstrap(w)
	status, err = d.Claim(w.ctx)
	wantWorkerStatus(t, http.StatusOK, status, err)
	_, status, err = d.Poll(w.ctx)
	wantWorkerStatus(t, http.StatusNoContent, status, err)
	return d
}

func setHostMode(w *world, c *client, id, mode string) (int, map[string]any) {
	w.t.Helper()
	return c.do("POST", "/api/v1/hosts/"+id+"/mode", map[string]string{"mode": mode}, nil)
}

// Before the fix the mode change checked only the environment's device
// networks, which a host adopted from an unassigned network is never in.
func TestAReviewedAddressHostEntersDeliveryWithTheApprovalItsEnvironmentNeeds(t *testing.T) {
	t.Run("lab", func(t *testing.T) {
		w := unassignedWorld(t)
		d := adoptUnassigned(t, w, "deliver.unassigned.test", "lab")
		w.user("operator").must(403, "POST", "/api/v1/hosts/"+d.ID+"/mode", map[string]string{"mode": "deliver"})
		h := w.admin().must(200, "POST", "/api/v1/hosts/"+d.ID+"/mode", map[string]string{"mode": "deliver"})
		if h["mode"] != "deliver" || h["environment"] != "lab" || h["reviewedAddress"] != unassignedSource {
			t.Fatalf("host after enabling delivery: %v", h)
		}
		_, status, err := d.Poll(w.ctx)
		wantWorkerStatus(t, http.StatusNoContent, status, err)
	})
	t.Run("production", func(t *testing.T) {
		w := unassignedWorld(t)
		d := adoptUnassigned(t, w, "deliver-prod.unassigned.test", "production")
		admin := w.admin()
		path := "/api/v1/hosts/" + d.ID + "/mode"
		w.refusedFor(admin, "POST", path, map[string]string{"mode": "deliver"}, "production")
		if h := hostView(t, w, d.ID); h["mode"] != "inspect" {
			t.Fatalf("a refused mode change changed the mode: %v", h["mode"])
		}
		w.singleUse(admin, approval.ActionEnableWorkerDelivery, [2]string{"worker_host", d.ID})
		if h := admin.must(200, "POST", path, map[string]string{"mode": "deliver"}); h["mode"] != "deliver" {
			t.Fatalf("host after enabling delivery: %v", h)
		}
		if w.count(`SELECT COUNT(*) FROM audit_log WHERE action='worker.mode_changed' AND object_id=? AND json_extract(detail,'$.to')='deliver'`, d.ID) != 1 {
			t.Fatal("enabling delivery was not audited once")
		}
	})
}

// The reviewed association holds only for the same address while it belongs
// to no environment: delivery and reinstatement are refused once a network
// claims it, and nothing about the host changes. (The schema keeps a reviewed
// address equal to the host's address; see migration 0070's test.)
func TestAReviewedAddressHostIsRefusedOnAChangedNetwork(t *testing.T) {
	t.Run("delivery after a network claims the address", func(t *testing.T) {
		w := unassignedWorld(t)
		d := adoptUnassigned(t, w, "claimed.unassigned.test", "lab")
		w.cfg.DeviceAllowCIDRs = []string{"127.0.0.2/32", unassignedSource + "/32"}
		w.restart()
		status, out := setHostMode(w, w.admin(), d.ID, "deliver")
		if status != http.StatusForbidden || !strings.Contains(str(out["error"]), "now belongs to the configured production device addresses") {
			t.Fatalf("delivery on a claimed address: %d %v", status, out)
		}
		if h := hostView(t, w, d.ID); h["mode"] != "inspect" {
			t.Fatalf("mode after the refusal: %v", h["mode"])
		}
	})
	t.Run("reinstatement", func(t *testing.T) {
		w := unassignedWorld(t)
		d := adoptUnassigned(t, w, "restored.unassigned.test", "lab")
		w.exec(`UPDATE worker_hosts SET suspension_reason='host_suspended_after_restore' WHERE id=?`, d.ID)
		w.cfg.DeviceAllowCIDRs = []string{"127.0.0.2/32", unassignedSource + "/32"}
		w.restart()
		admin := w.admin()
		reinstate := "/api/v1/hosts/" + d.ID + "/reinstate"
		status, _ := admin.do("POST", reinstate, map[string]string{"fingerprint": d.Fingerprint()}, nil)
		if status != http.StatusForbidden {
			t.Fatalf("reinstating on a claimed address: status %d, want 403", status)
		}
		if h := hostView(t, w, d.ID); h["state"] == "active" {
			t.Fatal("a refused reinstatement reinstated the host")
		}
		// The same address, back in no environment: reinstated, in inspect.
		w.cfg.DeviceAllowCIDRs = []string{"127.0.0.2/32"}
		w.restart()
		admin = w.admin()
		h := admin.must(200, "POST", reinstate, map[string]string{"fingerprint": d.Fingerprint()})
		if h["state"] != "active" || h["mode"] != "inspect" {
			t.Fatalf("reinstated host: %v", h)
		}
		admin.must(200, "POST", "/api/v1/hosts/"+d.ID+"/mode", map[string]string{"mode": "deliver"})
	})
}
