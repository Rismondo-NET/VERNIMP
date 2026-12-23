package e2e_test

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
)

const sessionPath = "/api/v1/session"

func adoptionRequest(host, environment string) map[string]any {
	objects := []map[string]string{{"type": "worker_host", "id": host}}
	if environment != "" {
		objects = append(objects, map[string]string{"type": approval.AdoptionEnvironmentType, "id": environment})
	}
	return map[string]any{"kind": "single_use", "action": approval.ActionConfirmWorker, "objects": objects}
}

func pendingUnassigned(t *testing.T, w *world, name string) (*workerdouble.Double, string) {
	t.Helper()
	s := workerServer(t, w)
	d := newWorkerDouble(t, w, s, name)
	d.Source = unassignedSource
	status, err := d.Adopt(w.ctx)
	wantWorkerStatus(t, 202, status, err)
	refillBootstrap(w)
	return d, d.ID
}

// The preview answers for every environment an unassigned request can be
// adopted into, and refuses a stale choice once the network is configured.
func TestUnassignedAdoptionPreviewInEveryEnvironment(t *testing.T) {
	w := unassignedWorld(t)
	d, host := pendingUnassigned(t, w, "preview.unassigned.test")
	c := w.admin()
	question := func(env string) map[string]any {
		return map[string]any{"action": approval.ActionConfirmWorker, "workerHostId": host, "adoptionEnvironment": env}
	}
	for _, env := range []string{"lab", "staging", "production"} {
		p := c.must(200, "POST", approvals+"/preview", question(env))
		if p["covered"] != false || p["required"] != "single_use" || (p["production"] == true) != (env == "production") {
			t.Fatalf("%s preview: %v", env, p)
		}
	}
	c.must(400, "POST", approvals+"/preview", question("nowhere"))
	c.must(400, "POST", approvals+"/preview", map[string]any{"action": approval.ActionConfirmWorker, "workerHostId": host})

	c.must(201, "POST", approvals, adoptionRequest(host, "staging"))
	for env, covered := range map[string]bool{"lab": false, "staging": true, "production": false} {
		if p := c.must(200, "POST", approvals+"/preview", question(env)); (p["covered"] == true) != covered {
			t.Fatalf("%s preview after a staging approval: %v", env, p)
		}
	}

	// The address becomes part of a configured network: the chosen
	// environment is stale. The approval does not adopt the host and is not
	// spent.
	w.cfg.DeviceAllowCIDRs = []string{"127.0.0.2/32", unassignedSource + "/32"}
	w.restart()
	c = w.admin()
	c.must(409, "POST", "/api/v1/hosts/"+host+"/confirm", map[string]string{"fingerprint": d.Fingerprint(), "environment": "staging"})
	if w.count(`SELECT COUNT(*) FROM approvals WHERE action=? AND state='active'`, approval.ActionConfirmWorker) != 1 {
		t.Fatal("a stale adoption spent its approval")
	}
	if h := hostView(t, w, host); h["state"] == "active" {
		t.Fatalf("stale adoption admitted the host: %v", h)
	}
}
