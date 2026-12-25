package e2e_test

import (
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// Adoption from a network in no configured environment: the request waits as
// unassigned, an administrator chooses the environment at adoption with a
// single-use approval that names the host and that environment, and only that
// host, from that one address, may then use the worker channel.

const unassignedSource = "127.0.0.4"

func unassignedWorld(t *testing.T) *world {
	t.Helper()
	return newWorldWith(t, worldOptions{labNetworks: []string{"127.0.0.1/32"}, stagingDevices: []string{"127.0.0.3/32"}, productionDevices: []string{"127.0.0.2/32"}, loopback: true, workers: true, noCA: true, noDev: true})
}

func TestUnassignedAdoptionNamesHostAndEnvironment(t *testing.T) {
	w := unassignedWorld(t)
	s := workerServer(t, w)
	admin, operator := w.admin(), w.user("operator")
	d := newWorkerDouble(t, w, s, "edge.unassigned.test")
	d.Source = unassignedSource
	status, err := d.Adopt(w.ctx)
	wantWorkerStatus(t, 202, status, err)

	h := hostView(t, w, d.ID)
	if h["unassigned"] != true || h["environment"] != "" || h[fieldEnrollmentMethod] != "adoption" || h["address"] != unassignedSource {
		t.Fatalf("unassigned request view: %v", h)
	}
	if code := str(h["matchCode"]); code != workerchan.MatchCode(d.Fingerprint()) || len(code) != 19 {
		t.Fatalf("match code %q", code)
	}
	if str(h["reviewedAddress"]) != "" {
		t.Fatal("a pending request already carries a reviewed address")
	}
	wantPendingWithoutCertificate(t, w, d)

	path := "/api/v1/hosts/" + d.ID + "/confirm"
	operator.must(403, "POST", path, map[string]string{"fingerprint": d.Fingerprint(), "environment": "lab"})
	// An environment has to be chosen, and it has to be one of the three.
	admin.must(400, "POST", path, map[string]string{"fingerprint": d.Fingerprint()})
	status, _ = admin.do("POST", path, map[string]string{"fingerprint": d.Fingerprint(), "environment": "nowhere"}, nil)
	wantRefusal(t, "unknown environment", status)
	// Every environment needs a named approval, lab included.
	w.refusedFor(admin, "POST", path, map[string]string{"fingerprint": d.Fingerprint(), "environment": "lab"}, "adoption_environment")
	// An approval that names only the host does not cover the choice of environment.
	w.singleUse(admin, approval.ActionConfirmWorker, [2]string{"worker_host", d.ID})
	w.refusedFor(admin, "POST", path, map[string]string{"fingerprint": d.Fingerprint(), "environment": "lab"}, "adoption_environment")
	// An approval for lab does not cover production.
	w.singleUse(admin, approval.ActionConfirmWorker, [2]string{"worker_host", d.ID}, [2]string{approval.AdoptionEnvironmentType, "lab"})
	w.refusedFor(admin, "POST", path, map[string]string{"fingerprint": d.Fingerprint(), "environment": "production"}, "production")
	// The exact observed key: a stale or other fingerprint is refused and spends nothing.
	admin.must(409, "POST", path, map[string]string{"fingerprint": strings.Repeat("0", 64), "environment": "lab"})
	refillBootstrap(w)
	wantPendingWithoutCertificate(t, w, d)

	preview := admin.must(200, "POST", approvals+"/preview", map[string]any{"action": approval.ActionConfirmWorker, "workerHostId": d.ID, "adoptionEnvironment": "lab"})
	if preview["covered"] != true || preview["production"] == true {
		t.Fatalf("preview of the lab adoption: %v", preview)
	}
	admin.must(400, "POST", approvals+"/preview", map[string]any{"action": approval.ActionConfirmWorker, "workerHostId": d.ID})

	adopted := admin.must(200, "POST", path, map[string]string{"fingerprint": d.Fingerprint(), "environment": "lab"})
	if adopted["environment"] != "lab" || adopted["state"] != "active" || adopted["mode"] != "inspect" || adopted["unassigned"] == true || adopted["reviewedAddress"] != unassignedSource {
		t.Fatalf("adopted host: %v", adopted)
	}
	if w.count(`SELECT COUNT(*) FROM audit_log WHERE action='worker.confirmed' AND object_id=? AND json_extract(detail,'$.environment')='lab' AND json_extract(detail,'$.reviewed_address')=?`, d.ID, unassignedSource) != 1 {
		t.Fatal("adoption audit does not record the environment and the reviewed address")
	}
	// The reviewed association lets exactly this host work from exactly this address.
	status, err = d.Claim(w.ctx)
	wantWorkerStatus(t, 200, status, err)
	_, status, err = d.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	// Adoption is Inspect only. Delivery is its own action.
	if h := hostView(t, w, d.ID); h["mode"] != "inspect" {
		t.Fatalf("adopted host mode %v", h["mode"])
	}
	d.Source = "127.0.0.5"
	_, status, err = d.Poll(w.ctx)
	wantWorkerStatus(t, 403, status, err)
	d.Source = unassignedSource

	// Another key under the same name from the same address is a separate
	// request: it gets nothing from the adopted host's association.
	refillBootstrap(w)
	twin := newWorkerDouble(t, w, s, "edge.unassigned.test")
	twin.Source = unassignedSource
	status, err = twin.Adopt(w.ctx)
	wantWorkerStatus(t, 202, status, err)
	if twin.ID == d.ID {
		t.Fatal("same name reused the adopted host")
	}
	if h := hostView(t, w, twin.ID); h["unassigned"] != true || str(h["reviewedAddress"]) != "" {
		t.Fatalf("second request under the same name: %v", h)
	}
	wantPendingWithoutCertificate(t, w, twin)
	// The lab approval was spent on the first host.
	w.refusedFor(admin, "POST", "/api/v1/hosts/"+twin.ID+"/confirm", map[string]string{"fingerprint": twin.Fingerprint(), "environment": "lab"}, "adoption_environment")

	// The global device policy did not change: a prepared enrollment for the
	// unassigned address is still refused.
	status, _ = admin.do("POST", "/api/v1/hosts/enrolments", map[string]string{"hostname": "other.unassigned.test", "address": unassignedSource, "environment": "lab"}, nil)
	wantRefusal(t, "prepared enrollment for an unassigned address", status)
}

func TestUnassignedAdoptionIntoProductionNeedsAProductionApproval(t *testing.T) {
	w := unassignedWorld(t)
	s := workerServer(t, w)
	admin := w.admin()
	d := newWorkerDouble(t, w, s, "prod.unassigned.test")
	d.Source = unassignedSource
	status, err := d.Adopt(w.ctx)
	wantWorkerStatus(t, 202, status, err)
	path := "/api/v1/hosts/" + d.ID + "/confirm"
	body := map[string]string{"fingerprint": d.Fingerprint(), "environment": "production"}
	preview := admin.must(200, "POST", approvals+"/preview", map[string]any{"action": approval.ActionConfirmWorker, "workerHostId": d.ID, "adoptionEnvironment": "production"})
	if preview["production"] != true {
		t.Fatalf("production adoption preview: %v", preview)
	}
	w.refusedFor(admin, "POST", path, body, "production")
	w.singleUse(admin, approval.ActionConfirmWorker, [2]string{"worker_host", d.ID}, [2]string{approval.AdoptionEnvironmentType, "production"})
	h := admin.must(200, "POST", path, body)
	if h["environment"] != "production" || h["mode"] != "inspect" {
		t.Fatalf("production adoption: %v", h)
	}
	status, err = d.Claim(w.ctx)
	wantWorkerStatus(t, 200, status, err)
}

// Confirming the adoption approval with the sign-in needs its own choice;
// see host_adoption_confirmation_test.go.

func TestUnassignedAdoptionHasItsOwnOffSwitchAndLimits(t *testing.T) {
	w := unassignedWorld(t)
	s := workerServer(t, w)
	admin := w.admin()
	waiting := newWorkerDouble(t, w, s, "waiting.unassigned.test")
	waiting.Source = unassignedSource
	status, err := waiting.Adopt(w.ctx)
	wantWorkerStatus(t, 202, status, err)

	// At most four outstanding unassigned requests from one address.
	for i := 0; i < 3; i++ {
		refillBootstrap(w)
		more := newWorkerDouble(t, w, s, "more.unassigned.test")
		more.Source = unassignedSource
		status, err := more.Adopt(w.ctx)
		wantWorkerStatus(t, 202, status, err)
	}
	refillBootstrap(w)
	over := newWorkerDouble(t, w, s, "over.unassigned.test")
	over.Source = unassignedSource
	status, err = over.Adopt(w.ctx)
	wantWorkerStatus(t, 409, status, err)

	w.cfg.DisableUnassignedWorkerAdoption = true
	w.restart()
	s = workerServer(t, w)
	admin = w.admin()
	if admin.must(200, "GET", "/api/v1/hosts", nil)["unassignedAdoptionDisabled"] != true {
		t.Fatal("Hosts does not report that unassigned adoption is off")
	}
	refillBootstrap(w)
	refused := newWorkerDouble(t, w, s, "refused.unassigned.test")
	refused.Source = "127.0.0.6"
	status, err = refused.Adopt(w.ctx)
	wantWorkerStatus(t, 403, status, err)
	// A request made before the switch can no longer be adopted, even with an approval.
	w.singleUse(admin, approval.ActionConfirmWorker, [2]string{"worker_host", waiting.ID}, [2]string{approval.AdoptionEnvironmentType, "lab"})
	admin.must(409, "POST", "/api/v1/hosts/"+waiting.ID+"/confirm", map[string]string{"fingerprint": waiting.Fingerprint(), "environment": "lab"})
	// Adoption from a configured network is unaffected.
	refillBootstrap(w)
	known := newWorkerDouble(t, w, s, "known.lab.test")
	status, err = known.Adopt(w.ctx)
	wantWorkerStatus(t, 202, status, err)
	if h := hostView(t, w, known.ID); h["environment"] != "lab" || h["unassigned"] == true {
		t.Fatalf("known network adoption: %v", h)
	}
}

// A network configured after adoption derives the environment again: the
// reviewed association never overrides it.
func TestReviewedAddressYieldsToAConfiguredNetwork(t *testing.T) {
	w := unassignedWorld(t)
	s := workerServer(t, w)
	admin := w.admin()
	d := newWorkerDouble(t, w, s, "moved.unassigned.test")
	d.Source = unassignedSource
	status, err := d.Adopt(w.ctx)
	wantWorkerStatus(t, 202, status, err)

	// A request whose network becomes configured before adoption is not adopted
	// into a chosen environment.
	w.cfg.DeviceAllowCIDRs = []string{"127.0.0.2/32", unassignedSource + "/32"}
	w.restart()
	s = workerServer(t, w)
	admin = w.admin()
	w.singleUse(admin, approval.ActionConfirmWorker, [2]string{"worker_host", d.ID}, [2]string{approval.AdoptionEnvironmentType, "lab"})
	admin.must(409, "POST", "/api/v1/hosts/"+d.ID+"/confirm", map[string]string{"fingerprint": d.Fingerprint(), "environment": "lab"})

	w.cfg.DeviceAllowCIDRs = []string{"127.0.0.2/32"}
	w.restart()
	s = workerServer(t, w)
	admin = w.admin()
	admin.must(200, "POST", "/api/v1/hosts/"+d.ID+"/confirm", map[string]string{"fingerprint": d.Fingerprint(), "environment": "lab"})
	d.URL = s.URL
	refillBootstrap(w)
	status, err = d.Claim(w.ctx)
	wantWorkerStatus(t, 200, status, err)
	_, status, err = d.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)

	// Production now claims the address: the lab host may not continue there.
	w.cfg.DeviceAllowCIDRs = []string{"127.0.0.2/32", unassignedSource + "/32"}
	w.restart()
	s = workerServer(t, w)
	d.URL = s.URL
	_, status, err = d.Poll(w.ctx)
	wantWorkerStatus(t, 403, status, err)
}

// The device addresses decide where a waiting computer belongs, also when they
// change after it asked and between the dialog and the confirmation.
func TestAWaitingComputerIsConfirmedWhereItsAddressIsListedNow(t *testing.T) {
	w := unassignedWorld(t)
	s := workerServer(t, w)
	d := newWorkerDouble(t, w, s, "later.lab.test")
	d.Source = unassignedSource
	status, err := d.Adopt(w.ctx)
	wantWorkerStatus(t, 202, status, err)
	path := "/api/v1/hosts/" + d.ID + "/confirm"
	in := func(env string) map[string]string {
		return map[string]string{"fingerprint": d.Fingerprint(), "environment": env}
	}
	is := func(when, env string, unassigned bool) {
		t.Helper()
		if h := hostView(t, w, d.ID); h["environment"] != env || (h["unassigned"] == true) != unassigned || h["state"] != "pending" {
			t.Fatalf("%s: %v", when, h)
		}
	}

	// Production lists the address: it is shown so and needs an approval.
	w.cfg.DeviceAllowCIDRs = []string{"127.0.0.2/32", unassignedSource + "/32"}
	w.restart()
	workerServer(t, w)
	admin := w.admin()
	is("in production", "production", false)
	w.refusedFor(admin, "POST", path, in("production"), "production")

	// The dialog said production, and then no environment lists the address:
	// this is a choice again, which the approval for the computer alone does
	// not allow.
	w.singleUse(admin, approval.ActionConfirmWorker, [2]string{"worker_host", d.ID})
	w.cfg.DeviceAllowCIDRs = []string{"127.0.0.2/32"}
	w.restart()
	workerServer(t, w)
	admin = w.admin()
	is("in no environment", "", true)
	w.refusedFor(admin, "POST", path, in("production"), "adoption_environment")

	// The dialog let a person choose, and then lab lists the address. The
	// channel decides in its transaction, whatever was read before it.
	w.cfg.LabNetworks = append(w.cfg.LabNetworks, unassignedSource+"/32")
	w.restart()
	s = workerServer(t, w)
	admin = w.admin()
	is("in lab", "lab", false)
	admin.must(409, "POST", path, in("staging"))
	workers := w.app.Service.Workers
	if _, err := workers.Confirm(w.ctx, "admin", d.ID, d.Fingerprint(), "worker", "staging", func(*sql.Tx, workerchan.Host) error {
		t.Error("a stale choice was offered for admission")
		return nil
	}); !errors.Is(err, workerchan.ErrSource) {
		t.Fatalf("a stale choice in the transaction: %v", err)
	}
	is("after the refusals", "lab", false)

	h := admin.must(200, "POST", path, in("lab"))
	if h["environment"] != "lab" || h["state"] != "active" || h["mode"] != "inspect" || h["unassigned"] == true || str(h["reviewedAddress"]) != "" {
		t.Fatalf("confirmed where the address is listed: %v", h)
	}
	if w.count(`SELECT COUNT(*) FROM worker_hosts WHERE id=? AND environment='lab' AND environment_unassigned=0`, d.ID) != 1 ||
		w.count(`SELECT COUNT(*) FROM audit_log WHERE action='worker.confirmed' AND object_id=? AND json_extract(detail,'$.environment')='lab'`, d.ID) != 1 {
		t.Fatal("the environment of the address is not recorded")
	}
	d.URL = s.URL
	refillBootstrap(w)
	status, err = d.Claim(w.ctx)
	wantWorkerStatus(t, 200, status, err)
}
