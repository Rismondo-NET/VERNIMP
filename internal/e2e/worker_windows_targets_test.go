package e2e_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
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
	if got, _ := c.must(409, "POST", path, body)["error"].(string); !strings.Contains(got, "service role is not allowed") {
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
