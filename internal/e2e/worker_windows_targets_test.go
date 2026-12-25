package e2e_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

type unavailableDC struct{ calls atomic.Int32 }

func (d *unavailableDC) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	d.calls.Add(1)
	return nil, errors.New("test DC is unreachable")
}

func TestWindowsWorkerTargetsIISModeNeedsPayload(t *testing.T) {
	for _, mode := range []string{workerchan.IISSSLModeIP, workerchan.IISSSLModeSNI} {
		t.Run(mode, func(t *testing.T) {
			w := workerSetup(t, false)
			c := w.admin()
			binding := adapters.Binding{Kind: "iis", Params: map[string]string{
				"site": "Default Web Site", "ip": "*", "port": "4443", "hostname": "agent.lab.example.test", workerchan.IISSSLModeOption: mode,
			}}
			bindings, err := store.ListBindings(w.ctx, w.app.DB.SQL(), w.consumer, w.certID)
			backupOK(t, err)
			body := map[string]any{"certificateId": w.certID, "kind": binding.Kind, "params": binding.Params, "endpoints": bindings[0].Endpoints}
			path := "/api/v1/consumers/" + w.consumer + "/bindings"
			pollVersion := func(version string) {
				w.worker.PayloadVersion = version
				_, status, err := w.worker.Poll(w.ctx)
				wantWorkerStatus(t, 204, status, err)
			}
			pollVersion("1.1.22")
			w.expectCause(c.must(409, "POST", path, body)["cause"], "binding_iis_payload_required", "warning")
			pollVersion("1.1.23")
			p := approval.PairRef(binding.Kind, binding.Params)
			w.singleUse(c, approval.ActionPair, [2]string{"certificate", w.certID}, [2]string{"consumer", w.consumer},
				[2]string{p.Type, p.ID}, [2]string{"worker_host", w.worker.ID})
			c.must(201, "POST", path, body)
			w.worker.ClearSelection(binding)
			// A service running an older payload omits the header altogether.
			pollVersion("")
			host := "/api/v1/hosts/" + w.worker.ID
			inspect := c.must(202, "POST", host+"/inspect", nil)["jobId"].(string)
			w.run(func() bool {
				j, err := w.app.Engine.Job(w.ctx, inspect)
				backupOK(t, err)
				return j.State == engine.JobSucceeded
			})
			found := false
			for _, item := range objects(c.must(200, "GET", host+"/inventory", nil)["bindings"]) {
				b := item["binding"].(map[string]any)
				if b["kind"] == "iis" {
					found = true
					if b["params"].(map[string]any)[workerchan.IISSSLModeOption] != nil {
						t.Fatal("an older worker received the explicit IIS mode")
					}
				}
			}
			if !found {
				t.Fatal("inspection omitted the IIS binding")
			}
			w.issue()
			w.run(w.ended)
			j, err := w.app.Engine.Job(w.ctx, w.dep().JobID)
			backupOK(t, err)
			if j.State != engine.JobNeedsAttention || j.CauseCode != "binding_iis_payload_required" || w.worker.Writes[workerchan.ImportPFX] != 0 || w.worker.Writes[workerchan.Bind] != 0 {
				t.Fatalf("old worker delivery state %s, cause %s, writes %v", j.State, j.CauseCode, w.worker.Writes)
			}
			pollVersion("1.1.23")
			w.retry()
			w.run(func() bool { return w.dep().State == "succeeded" })
			if w.worker.Writes[workerchan.ImportPFX] != 1 || w.worker.Writes[workerchan.Bind] != 2 {
				t.Fatalf("upgraded worker delivery writes %v", w.worker.Writes)
			}
		})
	}
}

// Every Exchange server has *:443 and 127.0.0.1:443. An address that only the
// computer itself reaches is read back, never verified by what another address
// serves, and it does not keep the delivery from ending.
func TestWindowsWorkerTargetsLoopbackIsReadBack(t *testing.T) {
	w := workerSetup(t, false)
	local := adapters.Binding{Kind: "iis", Params: map[string]string{"site": "Default Web Site", "ip": "127.0.0.1", "port": "4443", "hostname": ""}}
	bindings, err := store.ListBindings(w.ctx, w.app.DB.SQL(), w.consumer, w.certID)
	backupOK(t, err)
	body := map[string]any{"certificateId": w.certID, "kind": local.Kind, "params": local.Params, "endpoints": bindings[0].Endpoints}
	w.expectCause(w.admin().must(400, "POST", "/api/v1/consumers/"+w.consumer+"/bindings", body)["cause"], "binding_read_back_only", "warning")
	delete(body, "endpoints")
	w.pairService(w.consumer, local, body)
	w.worker.Seed(local, discoveryCertificate(t, w.clk.Now()))
	w.issue()
	w.run(func() bool { return w.dep().State == engine.JobSucceeded })
	states := map[string]string{}
	places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), w.dep().ID)
	backupOK(t, err)
	for _, p := range places {
		states[p.Params["ip"]] = p.State
	}
	if states["127.0.0.1"] != store.BindBound || states[bindings[0].Params["ip"]] != store.BindVerified {
		t.Fatalf("places %v", states)
	}

	// Before the update that takes the address away, a live check of it could
	// open an alert. Nothing else would close it again.
	reconcile := func(want string) {
		t.Helper()
		for range 2 {
			backupOK(t, w.app.Service.ReconcileBindingAlerts(w.ctx))
			w.expect(w.alertFor("not_serving"), "state", want)
		}
	}
	saw := func(ip string, match bool) {
		t.Helper()
		seen, err := store.ListObservations(w.ctx, w.app.DB.SQL(), w.dep().ID)
		backupOK(t, err)
		o := seen[0] // of the place that is probed
		o.ID, o.FingerprintMatch = store.NewID("obs"), match
		for _, p := range places {
			if p.Params["ip"] == ip {
				o.BindingID = p.BindingID
			}
		}
		backupOK(t, store.CreateObservation(w.ctx, w.app.DB.SQL(), o))
	}
	backupOK(t, w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "consumer", w.consumer, "not_serving:"+w.certID, "Something else than a live check."))
	reconcile("open")
	saw("127.0.0.1", false)
	saw(bindings[0].Params["ip"], false)
	reconcile("open")
	saw(bindings[0].Params["ip"], true)
	reconcile("closed")
}

// Another application on HTTP.sys, from the refusal on an older agent to the
// verified delivery.
func TestWindowsWorkerTargetsHTTPSysApp(t *testing.T) {
	binding := adapters.Binding{Kind: workerchan.HTTPSysAppBinding, Params: map[string]string{
		"address": "0.0.0.0", "port": "4443", "app_id": "7f3c1a52-0b6e-4d18-9c47-2a5d8e6b9f10",
	}}
	w := workerSetup(t, false)
	c := w.admin()
	w.worker.Seed(binding, discoveryCertificate(t, w.clk.Now()))
	bindings, err := store.ListBindings(w.ctx, w.app.DB.SQL(), w.consumer, w.certID)
	backupOK(t, err)
	body := map[string]any{"certificateId": w.certID, "kind": binding.Kind, "params": binding.Params, "endpoints": bindings[0].Endpoints}
	path := "/api/v1/consumers/" + w.consumer + "/bindings"
	poll := func(version, report, extra string) {
		t.Helper()
		w.worker.PayloadVersion, w.worker.RoleReport, w.worker.ExtraRoles = version, report, extra
		_, status, err := w.worker.Poll(w.ctx)
		wantWorkerStatus(t, 204, status, err)
	}
	const local = "local:iis+rdgw+rdp_listener"
	poll("1.1.39", local, "")
	w.expectCause(c.must(409, "POST", path, body)["cause"], "binding_http_sys_app_payload_required", "warning")
	poll("1.1.40", local, "http_sys_app")
	if got := c.must(200, "GET", "/api/v1/hosts/"+w.worker.ID, nil)["windows_role_report"]; got != "local:http_sys_app+iis+rdgw+rdp_listener" {
		t.Fatalf("role report %v", got)
	}
	p := approval.PairRef(binding.Kind, binding.Params)
	w.singleUse(c, approval.ActionPair, [2]string{"certificate", w.certID}, [2]string{"consumer", w.consumer},
		[2]string{p.Type, p.ID}, [2]string{"worker_host", w.worker.ID})
	c.must(201, "POST", path, body)
	w.issue()
	w.run(func() bool { return w.dep().State == "succeeded" })
	if w.worker.Writes[workerchan.Bind] != 2 {
		t.Fatalf("delivery writes %v", w.worker.Writes)
	}
}

// A SQL Server instance: refused on an older agent, delivered with a key in
// the classic provider, and verified inside the TDS handshake.
func TestWindowsWorkerTargetsSQLServer(t *testing.T) {
	binding := adapters.Binding{Kind: workerchan.SQLServerBinding, Params: map[string]string{"instance": "PROD01"}}
	w := workerSetup(t, false)
	c := w.admin()
	w.worker.Seed(binding, discoveryCertificate(t, w.clk.Now()))
	bindings, err := store.ListBindings(w.ctx, w.app.DB.SQL(), w.consumer, w.certID)
	backupOK(t, err)
	body := map[string]any{"certificateId": w.certID, "kind": binding.Kind, "params": binding.Params, "endpoints": bindings[0].Endpoints}
	path := "/api/v1/consumers/" + w.consumer + "/bindings"
	poll := func(version, services string) {
		t.Helper()
		w.worker.PayloadVersion, w.worker.RoleReport, w.worker.ServiceRoles = version, "local:iis+rdgw+rdp_listener", services
		_, status, err := w.worker.Poll(w.ctx)
		wantWorkerStatus(t, 204, status, err)
	}
	poll("1.1.40", "")
	w.expectCause(c.must(409, "POST", path, body)["cause"], "binding_service_payload_required", "warning")
	// The host's own rules never allow it, whatever they report.
	poll("1.1.41", "sql_server")
	const report = "local:iis+rdgw+rdp_listener+sql_server"
	host := "/api/v1/hosts/" + w.worker.ID
	if got := c.must(200, "GET", host, nil)["windows_role_report"]; got != report {
		t.Fatalf("role report %v", got)
	}
	if got, _ := c.must(409, "POST", path, body)["error"].(string); !strings.Contains(got, "may not be changed on the computer yet") {
		t.Fatalf("local consent only: %q", got)
	}
	// The choice in the console does, together with the roles of the other binding.
	const roles = "iis+rdgw+rdp_listener"
	w.singleUse(c, approval.ActionEnableWorkerDelivery, [2]string{"worker_host", w.worker.ID}, [2]string{approval.WindowsRoleType, "iis"},
		[2]string{approval.WindowsRoleType, "rdgw"}, [2]string{approval.WindowsRoleType, "rdp_listener"}, [2]string{approval.WindowsRoleType, "sql_server"})
	c.must(200, "POST", host+"/windows-roles", map[string]string{"roles": roles + "+sql_server", "previous": "", "report": report})
	w.worker.RoleReport, w.worker.ServiceRoles = "managed:"+roles, "sql_server"
	_, status, err := w.worker.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	// RD Gateway can use an ECDSA certificate, SQL Server cannot. The pairing is refused
	// before an approval is spent, so the certificate stays deliverable to RD Gateway.
	w.expectCause(c.must(409, "POST", path, body)["cause"], "binding_service_key_type", "warning")
	_, err = w.app.DB.SQL().ExecContext(w.ctx, "UPDATE certificates SET key_policy='rsa-3072' WHERE id=?", w.certID)
	backupOK(t, err)
	// SQL Server can hold a change, which stops a whole delivery. It never shares a consumer,
	// whichever binding comes first, and the refusal spends no approval.
	w.expectCause(c.must(409, "POST", path, body)["cause"], "binding_needs_own_consumer", "warning")
	other := id(w.world, c.must(201, "POST", "/api/v1/consumers", map[string]string{
		"name": "sql consumer", "adapter": hostagent.Type, "connectionProfileId": w.connection, "environment": "lab"}))
	path = "/api/v1/consumers/" + other + "/bindings"
	p := approval.PairRef(binding.Kind, binding.Params)
	w.singleUse(c, approval.ActionPair, [2]string{"certificate", w.certID}, [2]string{"consumer", other},
		[2]string{p.Type, p.ID}, [2]string{"worker_host", w.worker.ID})
	c.must(201, "POST", path, body)
	w.expectCause(c.must(409, "POST", path, map[string]any{"certificateId": w.certID, "kind": "rdp_listener", "params": map[string]string{}, "endpoints": body["endpoints"]})["cause"],
		"binding_needs_own_consumer", "warning")
	// SQL Server holds an earlier change. RD Gateway gets the certificate all the same.
	w.worker.Hold(binding)
	w.issue()
	job := func(consumer string) engine.Job {
		all, err := store.ListDeployments(w.ctx, w.app.DB.SQL(), consumer)
		backupOK(t, err)
		if len(all) == 0 {
			return engine.Job{}
		}
		j, err := w.app.Engine.Job(w.ctx, all[0].JobID)
		backupOK(t, err)
		return j
	}
	w.run(func() bool {
		return job(w.consumer).State == engine.JobSucceeded && job(other).State == engine.JobNeedsAttention
	})
	w.worker.ReleaseHolds()
	c.must(202, "POST", "/api/v1/jobs/"+job(other).ID+"/retry", nil)
	w.run(func() bool { return w.worker.Writes[workerchan.Bind] == 2 })
	for _, offer := range w.worker.Offers {
		if strings.Contains(offer.Features, workerchan.LegacyKeyFeature) != (offer.Kind == workerchan.ImportPFX) {
			t.Fatalf("%s offered %q", offer.Kind, offer.Features)
		}
	}
}

// serviceConsumer gives the binding its role and a consumer of its own on the
// host of the setup, and returns both the consumer and the body of its pairing.
func (w *workerDelivery) serviceConsumer(binding adapters.Binding, payload string) (string, map[string]any) {
	w.t.Helper()
	c := w.admin()
	w.worker.Seed(binding, discoveryCertificate(w.t, w.clk.Now()))
	const roles, report = "iis+rdgw+rdp_listener", "local:iis+rdgw+rdp_listener"
	w.worker.PayloadVersion, w.worker.RoleReport = payload, report
	_, status, err := w.worker.Poll(w.ctx)
	wantWorkerStatus(w.t, 204, status, err)
	all := strings.Split(roles+"+"+binding.Kind, "+")
	slices.Sort(all)
	objects := [][2]string{{"worker_host", w.worker.ID}}
	for _, role := range all {
		objects = append(objects, [2]string{approval.WindowsRoleType, role})
	}
	w.singleUse(c, approval.ActionEnableWorkerDelivery, objects...)
	c.must(200, "POST", "/api/v1/hosts/"+w.worker.ID+"/windows-roles", map[string]string{"roles": strings.Join(all, "+"), "previous": "", "report": report})
	w.worker.RoleReport, w.worker.ServiceRoles = "managed:"+roles, binding.Kind
	_, status, err = w.worker.Poll(w.ctx)
	wantWorkerStatus(w.t, 204, status, err)
	_, err = w.app.DB.SQL().ExecContext(w.ctx, "UPDATE certificates SET key_policy='rsa-3072' WHERE id=?", w.certID)
	backupOK(w.t, err)
	bindings, err := store.ListBindings(w.ctx, w.app.DB.SQL(), w.consumer, w.certID)
	backupOK(w.t, err)
	body := map[string]any{"certificateId": w.certID, "kind": binding.Kind, "params": binding.Params, "endpoints": bindings[0].Endpoints}
	if binding.Kind == workerchan.NPSBinding {
		w.expectCause(c.must(400, "POST", "/api/v1/consumers/"+w.consumer+"/bindings", body)["cause"], "binding_read_back_only", "warning")
		delete(body, "endpoints")
	}
	w.expectCause(c.must(409, "POST", "/api/v1/consumers/"+w.consumer+"/bindings", body)["cause"], "binding_needs_own_consumer", "warning")
	other := id(w.world, c.must(201, "POST", "/api/v1/consumers", map[string]string{
		"name": "service consumer", "adapter": hostagent.Type, "connectionProfileId": w.connection, "environment": "lab"}))
	return other, body
}

func (w *workerDelivery) pairService(consumer string, binding adapters.Binding, body map[string]any) {
	w.t.Helper()
	p := approval.PairRef(binding.Kind, binding.Params)
	w.singleUse(w.admin(), approval.ActionPair, [2]string{"certificate", w.certID}, [2]string{"consumer", consumer},
		[2]string{p.Type, p.ID}, [2]string{"worker_host", w.worker.ID})
	w.admin().must(201, "POST", "/api/v1/consumers/"+consumer+"/bindings", body)
}

func (w *workerDelivery) consumerJob(consumer string) engine.Job {
	w.t.Helper()
	all, err := store.ListDeployments(w.ctx, w.app.DB.SQL(), consumer)
	backupOK(w.t, err)
	if len(all) == 0 {
		return engine.Job{}
	}
	j, err := w.app.Engine.Job(w.ctx, all[0].JobID)
	backupOK(w.t, err)
	return j
}

// The agent holds a change of one service. Everything else on the host is delivered.
func TestWindowsWorkerTargetsHeldServiceStopsOnlyItself(t *testing.T) {
	for _, binding := range []adapters.Binding{
		{Kind: workerchan.ManagementServiceBinding, Params: map[string]string{}},
		{Kind: workerchan.FederationProxyBinding, Params: map[string]string{}},
		{Kind: workerchan.ReportingServicesBinding, Params: map[string]string{"instance": "SSRS"}},
	} {
		t.Run(binding.Kind, func(t *testing.T) {
			w := workerSetup(t, false)
			other, body := w.serviceConsumer(binding, "1.1.41")
			w.pairService(other, binding, body)
			w.worker.Hold(binding)
			w.issue()
			w.run(func() bool {
				return w.consumerJob(w.consumer).State == engine.JobSucceeded && w.consumerJob(other).State == engine.JobNeedsAttention
			})
			if w.worker.Writes[workerchan.Bind] != 1 {
				t.Fatalf("writes %v", w.worker.Writes)
			}
			w.worker.ReleaseHolds()
			w.admin().must(202, "POST", "/api/v1/jobs/"+w.consumerJob(other).ID+"/retry", nil)
			w.run(func() bool { return w.worker.Writes[workerchan.Bind] == 2 })
		})
	}
}

// A network policy: refused on an older agent and with an address to check,
// waiting while its service does not run, then delivered and never called verified.
func TestWindowsWorkerTargetsNetworkPolicy(t *testing.T) {
	binding := adapters.Binding{Kind: workerchan.NPSBinding, Params: map[string]string{"policy": "Büro & Gast"}}
	w := workerSetup(t, false)
	other, body := w.serviceConsumer(binding, "1.1.46")
	path := "/api/v1/consumers/" + other + "/bindings"
	w.worker.PayloadVersion = "1.1.44"
	_, status, err := w.worker.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	w.expectCause(w.admin().must(409, "POST", path, body)["cause"], "binding_service_payload_required", "warning")
	w.worker.PayloadVersion = "1.1.46"
	_, status, err = w.worker.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	w.pairService(other, binding, body)
	w.worker.Hold(binding)
	w.issue()
	w.run(func() bool {
		return w.consumerJob(w.consumer).State == engine.JobSucceeded && w.consumerJob(other).State == engine.JobNeedsAttention
	})
	w.worker.ReleaseHolds()
	w.admin().must(202, "POST", "/api/v1/jobs/"+w.consumerJob(other).ID+"/retry", nil)
	w.run(func() bool { return w.consumerJob(other).State == engine.JobSucceeded })
	all, err := store.ListDeployments(w.ctx, w.app.DB.SQL(), other)
	backupOK(t, err)
	if all[0].Stage != "bound" {
		t.Fatalf("stage %q", all[0].Stage)
	}
}

// npsDelivery is a delivery to one network policy whose first change ended with a
// reason after the write. The other system on the host has its certificate.
type npsDelivery struct {
	*workerDelivery
	binding        adapters.Binding
	system, former string
	writes         int
}

func npsEnds(t *testing.T, reason string) npsDelivery {
	t.Helper()
	w := npsDelivery{workerDelivery: workerSetup(t, false), binding: adapters.Binding{Kind: workerchan.NPSBinding, Params: map[string]string{"policy": "Büro & Gast"}}}
	system, body := w.serviceConsumer(w.binding, "1.1.46")
	w.system = system
	w.pairService(system, w.binding, body)
	w.former = w.worker.Selected(w.binding)
	w.worker.BindEnds = reason
	w.issue()
	w.run(func() bool {
		return w.consumerJob(w.consumer).State == engine.JobSucceeded && w.latest().State == engine.JobNeedsAttention
	})
	w.writes = w.worker.Writes[workerchan.Bind]
	if w.writes != 2 || w.worker.Selected(w.binding) == w.former {
		t.Fatalf("%d writes, the policy has %s", w.writes, w.worker.Selected(w.binding))
	}
	return w
}

func (w npsDelivery) latest() store.Deployment {
	w.t.Helper()
	all, err := store.ListDeployments(w.ctx, w.app.DB.SQL(), w.system)
	backupOK(w.t, err)
	if len(all) == 0 {
		return store.Deployment{}
	}
	return all[0]
}

// waits lets eight hours pass. Nothing is written, and the delivery stays with
// its cause until a person decides.
func (w npsDelivery) waits(code, selected string) store.Deployment {
	w.t.Helper()
	w.steps(24, 20*time.Minute)
	d := w.latest()
	if got := w.worker.Selected(w.binding); d.State != engine.JobNeedsAttention || d.FailureCode != code || got != selected || w.worker.Writes[workerchan.Bind] != w.writes {
		w.t.Fatalf("%s, cause %s, %d writes instead of %d, the policy has %s instead of %s", d.State, d.FailureCode, w.worker.Writes[workerchan.Bind], w.writes, got, selected)
	}
	return d
}

func (w npsDelivery) checkAgain(job, state string) store.Deployment {
	w.t.Helper()
	w.admin().must(202, "POST", "/api/v1/jobs/"+job+"/retry", nil)
	w.run(func() bool {
		j := w.job(job)
		return w.latest().State == state && j.State != engine.JobQueued && j.State != engine.JobRunning
	})
	return w.latest()
}

func (w npsDelivery) job(id string) engine.Job {
	w.t.Helper()
	j, err := w.app.Engine.Job(w.ctx, id)
	backupOK(w.t, err)
	return j
}

// After a change of a network policy that did not end well, nothing is written
// until a person decides: not when the service runs again, and not when somebody
// has selected the former certificate by hand.
func TestWindowsWorkerTargetsNetworkPolicyServerWaitsForAPerson(t *testing.T) {
	const notRunning, differs = "binding_nps_not_running", "binding_nps_differs"
	const stopped = cause.NetworkPolicyServerStopped
	t.Run("the service stopped", func(t *testing.T) {
		w := npsEnds(t, cause.NetworkPolicyServerStopped)
		after := w.worker.Selected(w.binding)
		d := w.waits(stopped, after)
		if d.Stage == "bound" || d.RollbackJobID != "" {
			t.Fatalf("stage %q, roll back %q", d.Stage, d.RollbackJobID)
		}
		w.worker.Stopped = false
		w.waits(stopped, after)
		if d = w.checkAgain(d.JobID, "succeeded"); d.Stage != "bound" || w.worker.Writes[workerchan.Bind] != w.writes {
			t.Fatalf("stage %q, %d writes", d.Stage, w.worker.Writes[workerchan.Bind])
		}
		// A roll back that ends the same way waits as well.
		w.worker.BindEnds = cause.NetworkPolicyServerStopped
		w.admin().must(202, "POST", "/api/v1/deployments/"+d.ID+"/rollback", nil)
		w.run(func() bool { return w.latest().State == engine.JobNeedsAttention })
		w.writes++
		w.worker.Stopped = false
		d = w.waits(w.latest().FailureCode, w.former)
		if said := cause.Sentence(cause.Cause{Code: d.FailureCode, Evidence: d.FailureEvidence}, false); d.FailureCode != stopped || strings.Contains(said, "could not restore") {
			t.Fatalf("roll back: cause %s: %s", d.FailureCode, said)
		}
		w.checkAgain(d.RollbackJobID, "rolled_back")
	})
	t.Run("the former certificate was selected by hand", func(t *testing.T) {
		w := npsEnds(t, cause.NetworkPolicyServerStopped)
		w.worker.Select(w.binding, w.former)
		w.worker.Stopped = false
		d := w.waits(stopped, w.former)
		w.checkAgain(d.JobID, "succeeded")
		if w.worker.Writes[workerchan.Bind] != w.writes+1 || w.worker.Selected(w.binding) == w.former {
			t.Fatalf("Check again: %d writes, the policy has %s", w.worker.Writes[workerchan.Bind], w.worker.Selected(w.binding))
		}
	})
	t.Run("and kept with a roll back", func(t *testing.T) {
		w := npsEnds(t, cause.NetworkPolicyServerStopped)
		w.worker.Select(w.binding, w.former)
		w.worker.Stopped = false
		d := w.latest()
		bindings, err := store.ListBindings(w.ctx, w.app.DB.SQL(), w.system, w.certID)
		backupOK(t, err)
		place := "/api/v1/consumers/" + w.system + "/bindings/" + bindings[0].ID
		// The place can go once the delivery that wrote it is settled.
		w.admin().must(409, "DELETE", place, nil)
		w.admin().must(202, "POST", "/api/v1/deployments/"+d.ID+"/rollback", nil)
		w.run(func() bool { return w.latest().State == "rolled_back" })
		if w.worker.Writes[workerchan.Bind] != w.writes || w.worker.Selected(w.binding) != w.former {
			t.Fatalf("%d writes, the policy has %s", w.worker.Writes[workerchan.Bind], w.worker.Selected(w.binding))
		}
		w.admin().must(204, "DELETE", place, nil)
	})
	t.Run("after Check again while the service was still stopped", func(t *testing.T) {
		w := npsEnds(t, cause.NetworkPolicyServerStopped)
		if d := w.checkAgain(w.latest().JobID, engine.JobNeedsAttention); d.FailureCode != notRunning || w.job(d.JobID).Attempt != 1 {
			t.Fatalf("cause %s", d.FailureCode)
		}
		w.worker.Select(w.binding, w.former)
		w.worker.Stopped = false
		w.waits(notRunning, w.former)
	})
	t.Run("a held change was repaired by hand", func(t *testing.T) {
		w := npsEnds(t, differs)
		w.waits(differs, w.worker.Selected(w.binding))
		w.worker.Select(w.binding, w.former)
		w.worker.ReleaseHolds()
		w.waits(differs, w.former)
	})
}

// npsDone is a delivery whose import the agent has just reported done. The
// server has not read the policy since.
func npsDone(t *testing.T) npsDelivery {
	t.Helper()
	w := npsDelivery{workerDelivery: workerSetup(t, false), binding: adapters.Binding{Kind: workerchan.NPSBinding, Params: map[string]string{"policy": "Büro & Gast"}}, writes: 2}
	system, body := w.serviceConsumer(w.binding, "1.1.46")
	w.system = system
	w.pairService(system, w.binding, body)
	w.former = w.worker.Selected(w.binding)
	w.issue()
	w.run(func() bool { return w.worker.Selected(w.binding) != w.former })
	return w
}

// settled lets both systems finish, with no other write than the ones expected.
func (w npsDelivery) settled() {
	w.t.Helper()
	w.run(func() bool {
		return w.latest().State == "succeeded" && w.consumerJob(w.consumer).State == engine.JobSucceeded
	})
	if w.worker.Writes[workerchan.Bind] != w.writes {
		w.t.Fatalf("%d writes instead of %d", w.worker.Writes[workerchan.Bind], w.writes)
	}
}

func (w *npsDelivery) renew() {
	w.t.Helper()
	before := w.worker.Selected(w.binding)
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.run(func() bool { return w.worker.Selected(w.binding) != before })
	w.writes += 2
	w.settled()
}

// One decision of a person is one import, also when the agent reported it done:
// a certificate that somebody selected by hand after it stays.
func TestWindowsWorkerTargetsNetworkPolicyServerImportsOnce(t *testing.T) {
	const replaced, notRunning = "binding_nps_replaced", "binding_nps_not_running"
	recovered := func(w npsDelivery, code, selected string) {
		w.t.Helper()
		w.worker.Stopped = true
		w.steps(60, 2*time.Second)
		w.worker.Select(w.binding, selected)
		w.worker.Stopped = false
		w.steps(60, 2*time.Second)
		w.waits(code, selected)
	}
	t.Run("the service stopped before the next read", func(t *testing.T) {
		w := npsDone(t)
		delivered := w.worker.Selected(w.binding)
		recovered(w, notRunning, w.former)
		// Check again is a decision of a person, and again one import.
		w.admin().must(202, "POST", "/api/v1/jobs/"+w.latest().JobID+"/retry", nil)
		w.run(func() bool { return w.worker.Selected(w.binding) == delivered })
		w.writes++
		recovered(w, notRunning, w.former)
		w.checkAgain(w.latest().JobID, "succeeded")
		if w.worker.Writes[workerchan.Bind] != w.writes+1 || w.worker.Selected(w.binding) != delivered {
			t.Fatalf("Check again: %d writes, the policy has %s", w.worker.Writes[workerchan.Bind], w.worker.Selected(w.binding))
		}
	})
	t.Run("changed back at once", func(t *testing.T) {
		w := npsDone(t)
		w.worker.Select(w.binding, w.former)
		w.steps(60, 2*time.Second)
		w.waits(replaced, w.former)
	})
	t.Run("delivery, renewal, roll back and the next renewal", func(t *testing.T) {
		w := npsDone(t)
		w.settled()
		first := w.worker.Selected(w.binding)
		w.renew()
		w.admin().must(202, "POST", "/api/v1/deployments/"+w.latest().ID+"/rollback", nil)
		w.run(func() bool { return w.latest().State == "rolled_back" })
		if w.writes++; w.worker.Writes[workerchan.Bind] != w.writes || w.worker.Selected(w.binding) != first {
			t.Fatalf("roll back: %d writes instead of %d, the policy has %s", w.worker.Writes[workerchan.Bind], w.writes, w.worker.Selected(w.binding))
		}
		w.renew()
	})
	for name, change := range map[string]func(npsDelivery, string){
		"a roll back, and the service stopped": func(w npsDelivery, selected string) { recovered(w, notRunning, selected) },
		"a roll back, changed back at once": func(w npsDelivery, selected string) {
			w.worker.Select(w.binding, selected)
			w.steps(60, 2*time.Second)
			w.waits(replaced, selected)
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := npsDone(t)
			w.settled()
			// The former certificate is one that VERNIMP delivered.
			w.former = w.worker.Selected(w.binding)
			w.renew()
			delivered := w.worker.Selected(w.binding)
			w.admin().must(202, "POST", "/api/v1/deployments/"+w.latest().ID+"/rollback", nil)
			w.run(func() bool { return w.worker.Selected(w.binding) == w.former })
			w.writes++
			change(w, delivered)
			w.checkAgain(w.latest().RollbackJobID, "rolled_back")
			if w.worker.Writes[workerchan.Bind] != w.writes+1 || w.worker.Selected(w.binding) != w.former {
				t.Fatalf("Check again: %d writes, the policy has %s", w.worker.Writes[workerchan.Bind], w.worker.Selected(w.binding))
			}
		})
	}
}

// readsAfterWrite counts the questions to the agent about the policy since its last import.
func (w npsDelivery) readsAfterWrite() int {
	w.t.Helper()
	var n int
	backupOK(w.t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT COUNT(*) FROM worker_operations
		WHERE json_extract(operation,'$.kind')='read_binding' AND json_extract(operation,'$.binding.kind')='nps'
		AND rowid>(SELECT MAX(rowid) FROM worker_operations WHERE json_extract(operation,'$.kind')='bind' AND json_extract(operation,'$.binding.kind')='nps')`).Scan(&n))
	return n
}

// After an import, the first answer that only a person can settle ends the
// attempt. The agent is not asked again and again, and the alert is there at once.
func TestWindowsWorkerTargetsNetworkPolicyServerStopsAtTheFirstAnswer(t *testing.T) {
	const differs = "binding_nps_differs"
	parks := func(w npsDelivery, reads int) store.Deployment {
		w.t.Helper()
		since := w.clk.Now()
		w.run(func() bool { return w.latest().State == engine.JobNeedsAttention })
		d := w.latest()
		if n, took := w.readsAfterWrite(), w.clk.Now().Sub(since); d.FailureCode != differs || n != reads || took > time.Minute {
			w.t.Fatalf("cause %s after %s, %d reads instead of %d", d.FailureCode, took, n, reads)
		}
		if n := w.count(`SELECT COUNT(*) FROM alerts WHERE object_type='consumer' AND object_id=? AND state='open'`, w.system); n != 1 {
			w.t.Fatalf("%d alerts", n)
		}
		return d
	}
	t.Run("to the import", func(t *testing.T) {
		if w := npsEnds(t, differs); w.readsAfterWrite() != 0 || w.latest().FailureCode != differs {
			t.Fatalf("cause %s, %d reads", w.latest().FailureCode, w.readsAfterWrite())
		}
	})
	t.Run("to the read after it", func(t *testing.T) {
		w := npsDone(t)
		w.worker.Hold(w.binding)
		d := parks(w, 1)
		// Check again asks once more, and that answer counts too.
		w.checkAgain(d.JobID, engine.JobNeedsAttention)
		if n := w.readsAfterWrite(); n != 2 {
			t.Fatalf("Check again: %d reads", n)
		}
		w.worker.ReleaseHolds()
		w.checkAgain(d.JobID, "succeeded")
		if w.worker.Writes[workerchan.Bind] != w.writes {
			t.Fatalf("%d writes", w.worker.Writes[workerchan.Bind])
		}
	})
	t.Run("to the read after a roll back", func(t *testing.T) {
		w := npsDone(t)
		w.settled()
		w.admin().must(202, "POST", "/api/v1/deployments/"+w.latest().ID+"/rollback", nil)
		w.run(func() bool { return w.worker.Selected(w.binding) == w.former })
		w.worker.Hold(w.binding)
		d := parks(w, 1)
		w.worker.ReleaseHolds()
		w.checkAgain(d.RollbackJobID, "rolled_back")
	})
}

// The certificate is selected before the change, and the service does not run:
// that is no finished delivery. An inspection still ends and says it.
func TestWindowsWorkerTargetsNetworkPolicySelectedWhileStopped(t *testing.T) {
	binding := adapters.Binding{Kind: workerchan.NPSBinding, Params: map[string]string{"policy": "Büro & Gast"}}
	w := npsDelivery{workerDelivery: workerSetup(t, false), binding: binding}
	system, body := w.serviceConsumer(binding, "1.1.46")
	w.system = system
	w.pairService(system, binding, body)
	w.issue()
	w.run(func() bool {
		if w.worker.Writes[workerchan.ImportPFX] == 1 && !w.worker.Stopped {
			w.worker.Select(binding, w.worker.Last.Operation.Fingerprint)
			w.worker.Stopped = true
		}
		return w.consumerJob(w.consumer).State == engine.JobSucceeded && slices.Contains([]string{"succeeded", engine.JobNeedsAttention}, w.latest().State)
	})
	w.writes = 1
	selected := w.worker.Selected(binding)
	d := w.waits("binding_nps_not_running", selected)
	host := "/api/v1/hosts/" + w.worker.ID
	inspect := w.admin().must(202, "POST", host+"/inspect", nil)["jobId"].(string)
	var j engine.Job
	w.run(func() bool {
		var err error
		j, err = w.app.Engine.Job(w.ctx, inspect)
		backupOK(t, err)
		return j.State != engine.JobQueued && j.State != engine.JobRunning
	})
	seen := w.admin().must(200, "GET", host+"/inventory", nil)
	if held := objects(seen["held"]); j.State != engine.JobSucceeded || len(held) != 1 || held[0]["held"].(map[string]any)["reason"] != "binding_nps_not_running" ||
		len(objects(seen["inventory"].(map[string]any)["result"].(map[string]any)["certificates"])) == 0 {
		t.Fatalf("inspection %s %s, held %v", j.State, j.CauseCode, held)
	}
	w.worker.Stopped = false
	w.waits("binding_nps_not_running", selected)
	if w.checkAgain(d.JobID, "succeeded"); w.worker.Writes[workerchan.Bind] != 1 {
		t.Fatalf("%d writes", w.worker.Writes[workerchan.Bind])
	}
}

// "Add a certificate" with two network policies: one review, a system for each
// policy, and an end without a live check.
func TestSystemSetupWithTwoNetworkPolicies(t *testing.T) {
	policy := func(name string) adapters.Binding {
		return adapters.Binding{Kind: workerchan.NPSBinding, Params: map[string]string{"policy": name}}
	}
	w := workerSetup(t, false)
	w.serviceConsumer(policy("Staff Wi-Fi"), "1.1.46")
	w.worker.Seed(policy("Gäste & Büro"), discoveryCertificate(t, w.clk.Now()))
	w.issue()
	w.run(func() bool { return w.consumerJob(w.consumer).State == engine.JobSucceeded })
	c := w.admin()
	conn := c.must(200, "GET", "/api/v1/consumers/"+w.consumer, nil)["connectionProfileId"]
	places := []map[string]any{{"kind": "nps", "params": map[string]string{"policy": "Staff Wi-Fi"}}, {"kind": "nps", "params": map[string]string{"policy": "Gäste & Büro"}}}
	setup := id(w.world, c.must(201, "POST", setups, map[string]any{"connectionProfileId": conn, "plan": map[string]any{"places": places, "certificateId": w.certID, "unattended": true}}))
	w.runSetup(c, setup)
	w.run(func() bool { return w.readSetup(c, setup)["state"] == "finished" })
	if w.worker.Writes[workerchan.Bind] != 3 {
		t.Fatalf("writes %v", w.worker.Writes)
	}
	names := []string{}
	for _, consumer := range objects(c.must(200, "GET", "/api/v1/consumers", nil)["consumers"]) {
		if name := consumer["name"].(string); strings.Contains(name, "Network Policy Server") {
			names = append(names, name[strings.Index(name, "Network"):])
		}
	}
	// The first policy took the system that stood empty.
	if !slices.Equal(names, []string{"Network Policy Server Gaeste Buero"}) {
		t.Fatalf("systems %q", names)
	}
}

// mailPort answers as a receive connector does: STARTTLS first, then what the
// agent of this test presents.
func (w *workerDelivery) mailPort() int {
	w.t.Helper()
	l, err := net.Listen("tcp", net.JoinHostPort(w.worker.Source, "0"))
	backupOK(w.t, err)
	w.t.Cleanup(func() { _ = l.Close() })
	hello := lineNegotiation("220 mail.example.test\r\n", [2]string{"EHLO vernimp.invalid\r\n", "250-local\r\n250 STARTTLS\r\n"}, [2]string{"STARTTLS\r\n", "220 Go ahead\r\n"})
	behind := net.JoinHostPort(w.worker.Source, strconv.Itoa(w.probePort))
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if hello(conn) != nil {
					return
				}
				back, err := net.Dial("tcp", behind)
				if err != nil {
					return
				}
				defer back.Close()
				go func() { _, _ = io.Copy(back, conn); _ = back.Close() }()
				_, _ = io.Copy(conn, back)
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

// The mail services of Exchange: refused on an older agent, waiting while a
// service would lose its certificate, then delivered and seen live. The way back
// is to a certificate that VERNIMP never delivered: the agent only hid it.
func TestWindowsWorkerTargetsExchange(t *testing.T) {
	binding := adapters.Binding{Kind: workerchan.ExchangeBinding, Params: map[string]string{}}
	w := workerSetup(t, false)
	system, body := w.serviceConsumer(binding, "1.1.48")
	before := w.worker.Selected(binding)
	binding.Params[workerchan.ExchangeReplacesOption] = before
	body["params"] = binding.Params
	body["endpoints"] = []store.Endpoint{{Host: w.worker.Source, Port: w.mailPort(), SNI: "agent.lab.example.test"}}
	path := "/api/v1/consumers/" + system + "/bindings"
	poll := func(payload string) {
		t.Helper()
		w.worker.PayloadVersion = payload
		_, status, err := w.worker.Poll(w.ctx)
		wantWorkerStatus(t, 204, status, err)
	}
	poll("1.1.47")
	w.expectCause(w.admin().must(409, "POST", path, body)["cause"], "binding_service_payload_required", "warning")
	poll("1.1.48")
	w.pairService(system, binding, body)
	// The other system of this computer waits: its import would be the same one.
	_, err := w.app.DB.SQL().ExecContext(w.ctx, "UPDATE consumers SET paused=1 WHERE id=?", w.consumer)
	backupOK(t, err)
	// A connector names another issuer: the agent does not even import it.
	w.worker.ExchangeRefuses, w.worker.ExchangeNames = "binding_exchange_named", "Default Frontend EX1 (port 25), send connector Outbound"
	w.issue()
	w.run(func() bool { return w.consumerJob(system).State == engine.JobNeedsAttention })
	job := w.consumerJob(system)
	if job.CauseCode != "binding_exchange_named" || !strings.Contains(job.LastError, "Connectors: Default Frontend EX1 (port 25), send connector Outbound.") || w.worker.Writes[workerchan.ImportPFX] != 0 {
		t.Fatalf("%s: %s, writes %v", job.CauseCode, job.LastError, w.worker.Writes)
	}
	c := w.admin()
	w.worker.ExchangeRefuses, w.worker.ExchangeNames = "binding_exchange_loses", "receive connector Client Frontend EX1 (port 587)"
	c.must(202, "POST", "/api/v1/jobs/"+job.ID+"/retry", nil)
	w.run(func() bool {
		return w.consumerJob(system).CauseCode == "binding_exchange_loses" && w.consumerJob(system).State == engine.JobNeedsAttention
	})
	job = w.consumerJob(system)
	if job.CauseCode != "binding_exchange_loses" || !strings.Contains(job.LastError, "Client Frontend EX1 (port 587)") || w.worker.Selected(binding) != before {
		t.Fatalf("%s: %s", job.CauseCode, job.LastError)
	}
	w.worker.ExchangeRefuses = ""
	c.must(202, "POST", "/api/v1/jobs/"+job.ID+"/retry", nil)
	w.run(func() bool { return w.consumerJob(system).State == engine.JobSucceeded })
	latest := func() store.Deployment {
		t.Helper()
		all, err := store.ListDeployments(w.ctx, w.app.DB.SQL(), system)
		backupOK(t, err)
		return all[0]
	}
	if d := latest(); d.Stage != "verified" {
		t.Fatalf("stage %q", d.Stage)
	}
	if got := w.worker.ImportReplaces; got == nil || *got != before {
		t.Errorf("the import did not say what it replaces: %v", got)
	}
	c.must(202, "POST", "/api/v1/deployments/"+latest().ID+"/rollback", nil)
	w.run(func() bool { return latest().State == "rolled_back" })
	if w.worker.Selected(binding) != before {
		t.Error("the certificate from before did not come back")
	}
}

// The review of the first setup names the certificate that is replaced, who uses
// it by the settings of Exchange, which of its names are gone, and which services
// can move by themselves. A later inspection does not change what a person reads,
// but nothing starts before the review shows what is there now, and nothing is
// reviewed without the complete list.
func TestSystemSetupReplacesTheCertificateOfExchange(t *testing.T) {
	w := workerSetup(t, false)
	binding := adapters.Binding{Kind: workerchan.ExchangeBinding, Params: map[string]string{}}
	w.serviceConsumer(binding, "1.1.48")
	old := w.worker.Selected(binding)
	n := 0
	service := func(kind, name string, ports []int, fp string) workerchan.PlannedService {
		n++
		return workerchan.PlannedService{ID: fmt.Sprintf("00000000-0000-0000-0000-%012d", n), Kind: kind, Name: name, Ports: ports, Moves: kind == "hub", Certificates: []string{fp}}
	}
	inspected := func(plan ...workerchan.PlannedService) {
		t.Helper()
		n++
		id := fmt.Sprintf("wop_plan_%d", n)
		r := workerchan.InventoryResult{Bindings: []workerchan.Selection{}, Certificates: []workerchan.Installed{{Fingerprint: old, NotAfter: w.clk.Now().Add(time.Hour),
			Details: &workerchan.CertificateDetails{CommonName: "Mail", Issuer: "Example CA", DNSNames: []string{"agent.lab.example.test", "old.example.test"}}}},
			Discovery: &workerchan.Discovery{Coverage: map[string]string{}, Uses: []workerchan.CertificateUse{}, Services: []workerchan.ServiceCertificates{{Service: "exchange", State: "read", Uses: []workerchan.ServiceUseSeen{}, Plan: plan}}}}
		for _, q := range []string{`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) SELECT ?1,'inspect',?1,'host',?2,'succeeded',0,0,0 WHERE ?3!=''`,
			`INSERT INTO worker_operations(id,call_key,host_id,job_id,state,operation,offered_ms) SELECT ?1,?1,?2,?1,'reported','{}',0 WHERE ?3!=''`,
			`INSERT INTO worker_observations(operation_id,host_id,job_id,observed_ms,kind,binding,result) SELECT ?1,?2,job_id,0,'inventory','',?3 FROM worker_operations WHERE id=?1`} {
			_, err := w.app.DB.SQL().ExecContext(w.ctx, q, id, w.worker.ID, store.JSONString(r))
			backupOK(t, err)
		}
	}
	front, hub, send := service("front", "Default Frontend EX1", []int{25}, old), service("hub", "Relay", []int{2600}, strings.Repeat("b", 64)), service("send", "Outbound", []int{}, old)
	send.Named = true
	c := w.admin()
	place := map[string]any{"kind": binding.Kind, "params": map[string]string{workerchan.ExchangeReplacesOption: old}, "endpoints": []map[string]any{{"host": w.worker.Source, "port": w.mailPort(), "sni": "agent.lab.example.test"}}}
	plan := map[string]any{"connectionProfileId": w.connection, "plan": map[string]any{"places": []map[string]any{place}, "certificateId": w.certID, "unattended": true}}
	for want, services := range map[string][]workerchan.PlannedService{"setup_services_unread": nil, "setup_certificate_unused": {hub}} {
		inspected(services...)
		out := c.must(200, "POST", setups+"/check", map[string]any{"connectionProfileId": w.connection, "plan": plan["plan"]})
		if !strings.Contains(fmt.Sprint(out["problems"]), want) {
			t.Errorf("%s: %v", want, out["problems"])
		}
		c.must(409, "POST", setups, plan)
	}
	inspected(front, hub, send)
	setup := id(w.world, c.must(201, "POST", setups, plan))
	read := func() (map[string]any, string) {
		review := reviewOf(w.readSetup(c, setup))
		facts, _, _ := strings.Cut(review["revision"].(string), ".")
		return review, facts
	}
	review, facts := read()
	at := review["places"].([]any)[0].(map[string]any)
	before, _ := at["before"].(map[string]any)
	words := func(list any) (out []string) {
		for _, one := range list.([]any) {
			s := one.(map[string]any)
			out = append(out, fmt.Sprint(s["kind"], " ", s["name"], " ", s["ports"], " ", s["named"]))
		}
		return out
	}
	if got := fmt.Sprintf("%v %q %q %v %v", review["missingNames"], words(before["usedBy"]), words(before["canChange"]), before["issuer"], at["options"]); got !=
		`[old.example.test] ["front Default Frontend EX1 [25] false" "send Outbound [] true"] ["hub Relay [2600] false"] Example CA map[]` {
		t.Fatal(got)
	}
	// A connector without the name in its settings, another one with the same name,
	// and a change of the send connector alone: each is another review.
	unnamed, twin, moved := send, front, send
	unnamed.Named, twin.ID, moved.Certificates = false, "00000000-0000-0000-0000-999999999999", []string{strings.Repeat("b", 64)}
	for name, services := range map[string][]workerchan.PlannedService{"name removed": {front, hub, unnamed}, "another connector": {twin, hub, send}, "send connector": {front, hub, moved}} {
		inspected(services...)
		if _, now := read(); now != facts {
			t.Fatalf("%s: an inspection changed the review", name)
		}
		review, _ := read()
		w.expectCause(c.must(409, "POST", setups+"/"+setup+"/continue", map[string]any{"revision": review["revision"]})["cause"], "setup_changed", "warning")
		inspected(front, hub, send)
		review, _ = read()
		w.expectCause(c.must(409, "POST", setups+"/"+setup+"/continue", map[string]any{"revision": review["revision"]})["cause"], "setup_changed", "warning")
	}
	if _, now := read(); now != facts {
		t.Fatal("the same report gives another review")
	}
	w.issue()
	w.runSetup(c, setup)
	w.run(func() bool { return w.readSetup(c, setup)["state"] == "finished" })
	if w.worker.Selected(binding) == old {
		t.Fatal("nothing was delivered")
	}
}

// An AD FS farm: refused on an older agent and without its own host in the list,
// waiting without a write while another server has no certificate, then delivered.
func TestWindowsWorkerTargetsFederationFarm(t *testing.T) {
	binding := adapters.Binding{Kind: workerchan.FederationBinding, Params: map[string]string{"nodes": "agent.lab.example.test,fs2.lab.example.test"}}
	w := workerSetup(t, false)
	c := w.admin()
	other, body := w.serviceConsumer(binding, "1.1.43")
	path := "/api/v1/consumers/" + other + "/bindings"
	poll := func(version string) {
		t.Helper()
		w.worker.PayloadVersion = version
		_, status, err := w.worker.Poll(w.ctx)
		wantWorkerStatus(t, 204, status, err)
	}
	poll("1.1.42")
	w.expectCause(c.must(409, "POST", path, body)["cause"], "binding_service_payload_required", "warning")
	poll("1.1.43")
	body["params"] = map[string]string{"nodes": "fs2.lab.example.test"}
	w.expectCause(c.must(409, "POST", path, body)["cause"], "binding_adfs_host_missing", "warning")
	body["params"] = binding.Params
	c.must(403, "POST", path, body) // an approval names every server
	w.pairService(other, binding, body)
	// A server that does not answer is no reason to call the farm current or to give up.
	w.worker.FarmUnreadable = true
	w.issue()
	w.run(func() bool { return w.consumerJob(other).CauseCode == "binding_adfs_farm_unreadable" })
	if j := w.consumerJob(other); j.State != engine.JobQueued {
		t.Fatalf("a server does not answer: state %s", j.State)
	}
	w.worker.FarmUnreadable, w.worker.FarmWaits = false, "fs2.lab.example.test"
	w.run(func() bool { return w.consumerJob(other).CauseCode == "binding_adfs_node_not_ready" })
	written := 0 // the other delivery to this host, which may run before or after
	if w.consumerJob(w.consumer).State == engine.JobSucceeded {
		written = 1
	}
	if j := w.consumerJob(other); j.State != engine.JobQueued || w.worker.Writes[workerchan.Bind] != written {
		t.Fatalf("waiting for another server: state %s, writes %v", j.State, w.worker.Writes)
	}
	// Twice the time of the lease is over before the write. The change is ordered again.
	w.worker.FarmWaits, w.worker.SlowBinds = "", 2
	w.run(func() bool {
		return w.consumerJob(other).State == engine.JobSucceeded && w.consumerJob(w.consumer).State == engine.JobSucceeded
	})
	if w.worker.Writes[workerchan.Bind] != 2 || w.worker.SlowBinds != 0 {
		t.Fatalf("writes %v, slow %d", w.worker.Writes, w.worker.SlowBinds)
	}
}

// farmServer enrolls another server of the farm, with settings of its own.
func (w *workerDelivery) farmServer(name, environment, mode string) {
	w.t.Helper()
	key := store.NewID("key")
	_, err := w.app.DB.SQL().ExecContext(w.ctx, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,mode,created_ms,receipt_digest,csr)
		VALUES(?,?,'192.0.2.9',?,?,'active',?,?,?,?)`, store.NewID("wrk"), name, environment, key, mode, store.Ms(w.clk.Now()), key, []byte("x"))
	backupOK(w.t, err)
}

// A delivery waits for another server of the farm, and in that time the server
// becomes one that may not be changed through this host. Nothing is written.
func TestWindowsWorkerTargetsFarmServerProtectedDuringTheWait(t *testing.T) {
	binding := adapters.Binding{Kind: workerchan.FederationBinding, Params: map[string]string{"nodes": "agent.lab.example.test,fs2.lab.example.test"}}
	for name, tc := range map[string]struct{ hostname, environment, mode, code string }{
		"production":   {"fs2.lab.example.test", "production", workerchan.ModeDeliver, "binding_adfs_node_restricted"},
		"inspect_only": {"fs2.lab.example.test", "lab", "inspect", "binding_adfs_node_restricted"},
		"short_name":   {"fs2", "lab", workerchan.ModeDeliver, "binding_adfs_node_short_name"},
	} {
		t.Run(name, func(t *testing.T) {
			w := workerSetup(t, false)
			other, body := w.serviceConsumer(binding, "1.1.43")
			w.pairService(other, binding, body)
			w.worker.FarmWaits = "fs2.lab.example.test"
			w.issue()
			w.run(func() bool { return w.consumerJob(other).CauseCode == "binding_adfs_node_not_ready" })
			w.farmServer(tc.hostname, tc.environment, tc.mode)
			w.worker.FarmWaits = ""
			w.run(func() bool {
				return w.consumerJob(other).State == engine.JobNeedsAttention && w.consumerJob(w.consumer).State == engine.JobSucceeded
			})
			if code := w.consumerJob(other).CauseCode; code != tc.code || w.worker.Writes[workerchan.Bind] != 1 {
				t.Fatalf("cause %s, writes %v", code, w.worker.Writes)
			}
			all, err := store.ListDeployments(w.ctx, w.app.DB.SQL(), other)
			backupOK(t, err)
			if all[0].State != "needs_attention" || all[0].RollbackJobID != "" || all[0].FailureCode != tc.code {
				t.Fatalf("delivery %s, rollback %q, cause %s", all[0].State, all[0].RollbackJobID, all[0].FailureCode)
			}
		})
	}
}

// A server became protected after the farm was changed. The rollback writes
// nothing, says what is in place now, and goes on when the server allows it.
func TestWindowsWorkerTargetsFarmRollbackWaitsForTheProtectedServer(t *testing.T) {
	binding := adapters.Binding{Kind: workerchan.FederationBinding, Params: map[string]string{"nodes": "agent.lab.example.test,fs2.lab.example.test"}}
	w := workerSetup(t, false)
	c := w.admin()
	other, body := w.serviceConsumer(binding, "1.1.43")
	w.pairService(other, binding, body)
	w.issue()
	w.run(func() bool {
		return w.consumerJob(other).State == engine.JobSucceeded && w.consumerJob(w.consumer).State == engine.JobSucceeded
	})
	written := w.worker.Writes[workerchan.Bind]
	w.farmServer("fs2.lab.example.test", "lab", "inspect")
	deployment := func() store.Deployment {
		all, err := store.ListDeployments(w.ctx, w.app.DB.SQL(), other)
		backupOK(t, err)
		return all[0]
	}
	c.must(202, "POST", "/api/v1/deployments/"+deployment().ID+"/rollback", nil)
	w.run(func() bool { return deployment().State == "needs_attention" })
	d := deployment()
	if d.FailureCode != "binding_adfs_node_restricted" || d.FailureEvidence["restore"] != true || w.worker.Writes[workerchan.Bind] != written {
		t.Fatalf("cause %s %v, writes %v", d.FailureCode, d.FailureEvidence, w.worker.Writes)
	}
	alert := ""
	for _, a := range objects(c.must(200, "GET", "/api/v1/alerts", nil)["alerts"]) {
		if a["objectId"] == other {
			alert, _ = a["message"].(string)
		}
	}
	if !strings.Contains(alert, "still uses the new one") || !strings.Contains(alert, "fs2.lab.example.test") {
		t.Fatalf("alert %q", alert)
	}
	_, err := w.app.DB.SQL().ExecContext(w.ctx, "UPDATE worker_hosts SET mode='deliver' WHERE hostname='fs2.lab.example.test'")
	backupOK(t, err)
	c.must(202, "POST", "/api/v1/jobs/"+d.RollbackJobID+"/retry", nil)
	w.run(func() bool { return deployment().State == "rolled_back" })
}

// A host that is always too slow is asked a limited number of times. It then
// needs attention, and nothing was written.
func TestWindowsWorkerTargetsSlowServiceStops(t *testing.T) {
	binding := adapters.Binding{Kind: workerchan.FederationBinding, Params: map[string]string{"nodes": "agent.lab.example.test,fs2.lab.example.test"}}
	w := workerSetup(t, false)
	other, body := w.serviceConsumer(binding, "1.1.43")
	w.worker.PayloadVersion = "1.1.43"
	_, status, err := w.worker.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	w.pairService(other, binding, body)
	const plenty = 100
	w.worker.SlowBinds = plenty
	w.issue()
	w.run(func() bool {
		return w.consumerJob(other).State == engine.JobNeedsAttention && w.consumerJob(w.consumer).State == engine.JobSucceeded
	})
	if asked := plenty - w.worker.SlowBinds; asked < 2 || asked > 8 || w.worker.Writes[workerchan.Bind] != 1 {
		t.Fatalf("asked %d times, writes %v", asked, w.worker.Writes)
	}
	if code := w.consumerJob(other).CauseCode; code != "lease_expired" {
		t.Fatalf("cause %s", code)
	}
}

func TestWindowsWorkerTargetsOverlap(t *testing.T) {
	type place struct {
		name string
		adapters.Binding
	}
	wildcards := []place{
		{"iis", adapters.Binding{Kind: "iis", Params: map[string]string{"site": "Default Web Site", "ip": "*", "port": "443", "hostname": ""}}},
		{"rdweb", adapters.Binding{Kind: workerchan.RDSRoleBinding, Params: map[string]string{"role": "RDWebAccess"}}},
		{"sstp_shared", adapters.Binding{Kind: workerchan.SSTPBinding, Params: map[string]string{workerchan.SSTPOwnerOption: workerchan.SSTPOwnerShared}}},
		{"sstp_only", adapters.Binding{Kind: workerchan.SSTPBinding, Params: map[string]string{}}},
		{"rdgw", adapters.Binding{Kind: "rdgw", Params: map[string]string{}}},
	}
	sni := place{"iis_sni", adapters.Binding{Kind: "iis", Params: map[string]string{
		"site": "Default Web Site", "ip": "*", "port": "443", "hostname": "agent.lab.example.test",
		workerchan.IISSSLModeOption: workerchan.IISSSLModeSNI,
	}}}
	ipAndHost := place{"iis_ip_with_host", adapters.Binding{Kind: "iis", Params: map[string]string{
		"site": "Default Web Site", "ip": "*", "port": "443", "hostname": "agent.lab.example.test",
		workerchan.IISSSLModeOption: workerchan.IISSSLModeIP,
	}}}
	rdRedirector := place{"rdredirector", adapters.Binding{Kind: workerchan.RDSRoleBinding, Params: map[string]string{"role": "RDRedirector"}}}
	rdp := place{"rdp", adapters.Binding{Kind: "rdp_listener", Params: map[string]string{}}}
	check := func(first, second place, want int) {
		t.Run(first.name+"_then_"+second.name, func(t *testing.T) {
			w := workerSetupBinding(t, false, first.Binding)
			c := w.admin()
			other := id(w.world, c.must(201, "POST", "/api/v1/consumers", map[string]string{
				"name": "other consumer", "adapter": hostagent.Type, "connectionProfileId": w.connection, "environment": "lab",
			}))
			path := "/api/v1/consumers/" + other + "/bindings"
			body := map[string]any{
				"certificateId": w.certID, "kind": second.Kind, "params": second.Params,
				"endpoints": []map[string]any{{"host": w.worker.Source, "port": 443, "sni": "agent.lab.example.test"}},
			}
			if want == 201 {
				c.must(403, "POST", path, body)
				p := approval.PairRef(second.Kind, second.Params)
				w.singleUse(c, approval.ActionPair, [2]string{"certificate", w.certID}, [2]string{"consumer", other},
					[2]string{p.Type, p.ID}, [2]string{"worker_host", w.worker.ID})
			}
			c.must(want, "POST", path, body)
		})
	}
	for i, first := range wildcards {
		for _, second := range wildcards[i+1:] {
			check(first, second, 409)
			check(second, first, 409)
		}
	}
	check(wildcards[2], sni, 201)
	check(sni, wildcards[2], 201)
	check(wildcards[2], ipAndHost, 409)
	check(ipAndHost, wildcards[2], 409)
	check(rdRedirector, rdp, 409)
	check(rdp, rdRedirector, 409)
}

func TestWindowsWorkerTargetsInspectAndReconcile(t *testing.T) {
	for _, binding := range []adapters.Binding{
		{Kind: workerchan.LDAPSBinding, Params: map[string]string{"dc_fqdn": "agent.lab.example.test"}},
		{Kind: workerchan.WinRMHTTPSBinding, Params: map[string]string{"address": "*"}},
		{Kind: workerchan.SSTPBinding, Params: map[string]string{workerchan.SSTPOwnerOption: workerchan.SSTPOwnerShared}},
		{Kind: workerchan.RDSRoleBinding, Params: map[string]string{"role": "RDWebAccess"}},
	} {
		t.Run(binding.Kind, func(t *testing.T) {
			w := workerSetupBinding(t, false, binding)
			var dc *unavailableDC
			if binding.Kind == workerchan.LDAPSBinding {
				// Check fixed routing and the bound/verified distinction without
				// needing a privileged port or external DNS on the test runner.
				dc = &unavailableDC{}
				w.app.Deployer.Guard = &netguard.Guard{Resolver: dc}
			}
			path := "/api/v1/hosts/" + w.worker.ID
			jobID := w.admin().must(202, "POST", path+"/inspect", nil)["jobId"].(string)
			w.run(func() bool {
				j, err := w.app.Engine.Job(w.ctx, jobID)
				backupOK(t, err)
				return j.State == engine.JobSucceeded
			})
			observed := objects(w.admin().must(200, "GET", path+"/inventory", nil)["bindings"])
			if len(observed) != 1 || observed[0]["binding"].(map[string]any)["kind"] != binding.Kind {
				t.Fatalf("wrong inspection place: %v", observed)
			}
			prior := observed[0]["result"].(map[string]any)["fingerprint"]
			if w.worker.Writes[workerchan.Bind] != 0 || w.worker.Writes[workerchan.ImportPFX] != 0 {
				t.Fatal("inspection wrote to the worker")
			}
			w.worker.Faults.DropReport = workerchan.Bind
			w.issue()
			w.run(func() bool { return w.worker.Writes[workerchan.Bind] == 1 })
			w.worker.Faults = workerdouble.Faults{}
			if dc != nil {
				w.run(func() bool { return dc.calls.Load() > 0 })
			} else {
				w.run(w.ended)
			}
			d := w.dep()
			if w.worker.Writes[workerchan.Bind] != 1 || w.worker.Writes[workerchan.ImportPFX] != 1 {
				t.Fatalf("a lease was replayed as a new write: %v", w.worker.Writes)
			}
			lines, err := w.app.Engine.Journal(w.ctx, d.JobID)
			backupOK(t, err)
			journal, err := json.Marshal(lines)
			backupOK(t, err)
			if !strings.Contains(string(journal), engine.OutcomeUnknown) {
				t.Fatal("the lost bind report was not journalled as unknown")
			}
			places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), d.ID)
			backupOK(t, err)
			if len(places) != 1 || places[0].ReplacesFingerprint != prior {
				t.Fatalf("wrong previous selection: %v", places)
			}
			if binding.Kind == workerchan.LDAPSBinding {
				want := store.Endpoint{Host: "agent.lab.example.test", Port: 636, SNI: "agent.lab.example.test"}
				if len(places[0].Endpoints) != 1 || places[0].Endpoints[0] != want || d.Stage == "verified" || !d.Verified.IsZero() ||
					places[0].State != store.BindBound || places[0].ConfiguredFP != d.ObjectName {
					t.Fatalf("LDAPS was not independently probed on 636: place=%+v stage=%s", places[0], d.Stage)
				}
				return
			}
			if d.State != "succeeded" || d.Stage != "verified" {
				t.Fatalf("delivery: %s (%s), %s", d.State, d.Stage, d.FailureCode)
			}
			w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumer+"/rollback", map[string]any{"bindingId": w.binding})
			w.run(w.restoreEnded)
			if d := w.dep(); d.State != "rolled_back" || w.worker.Writes[workerchan.Bind] != 2 || w.worker.Writes[workerchan.ImportPFX] != 1 {
				t.Fatalf("rollback: %s, %s, writes=%v", d.State, d.FailureCode, w.worker.Writes)
			}
		})
	}
}
