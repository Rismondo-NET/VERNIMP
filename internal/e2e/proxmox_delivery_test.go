package e2e_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/proxmox"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/proxmoxdouble"
)

func pairProxmox(w *world, double *proxmoxdouble.Double, a adapters.Adapter, environment string) {
	w.t.Helper()
	registry := adapters.NewRegistry(fortios.New(), a)
	w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
	c := w.admin()
	m := a.Manifest()
	w.connID = proxmoxConnection(w, c, "Proxmox double", m.Type, environment, double)
	w.consumerID = id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{
		"name": "Proxmox node", "adapter": m.Type, "connectionProfileId": w.connID, "environment": environment,
	}))
	kind := m.BindingKinds[0].Kind
	params := map[string]string{proxmox.ParamNode: double.Node}
	w.approvePair(c, w.certID, w.consumerID, kind, params)
	w.bindingID = id(w, c.must(201, "POST", "/api/v1/consumers/"+w.consumerID+"/bindings", map[string]any{
		"certificateId": w.certID, "kind": kind, "params": params,
	}))
}

func proxmoxConnection(w *world, c *client, name, adapter, environment string, d *proxmoxdouble.Double) string {
	w.t.Helper()
	return id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{
		"name": name, "adapter": adapter, "environment": environment, "host": d.Host, "port": d.Port,
		"pins": []string{d.CurrentPin()}, "token": d.Credential, "allowLoopback": environment == store.EnvLab,
	}))
}

func approveProxmoxPlan(w *world, c *client, version int) map[string]any {
	w.t.Helper()
	body := map[string]any{"bindingId": w.bindingID, "versionNumber": version}
	plan := c.must(200, "POST", "/api/v1/consumers/"+w.consumerID+"/preview", body)
	if acks, ok := plan["lossyRollbackAcknowledgements"]; ok {
		body["lossyRollbackAcknowledgements"] = acks
	}
	return body
}

func TestProxmoxDelivery(t *testing.T) {
	for _, tt := range []struct {
		p proxmoxdouble.Product
		a adapters.Adapter
		f proxmoxdouble.Faults
	}{
		{proxmoxdouble.VE, proxmox.NewVE(), proxmoxdouble.Faults{ResetUpload: true, Outage: 6 * time.Second}},
		{proxmoxdouble.Backup, proxmox.NewBackup(), proxmoxdouble.Faults{Outage: 6 * time.Second}},
		{proxmoxdouble.Mail, proxmox.NewMail(), proxmoxdouble.Faults{Outage: 6 * time.Second}},
	} {
		t.Run(string(tt.p), func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{noBinding: true})
			w.issue()
			w.drive()
			d := proxmoxdouble.Start(t, w.clk, tt.p)
			pairProxmox(w, d, tt.a, store.EnvLab)
			c := w.admin()
			body := approveProxmoxPlan(w, c, 1)
			if body["lossyRollbackAcknowledgements"] == nil {
				t.Fatal("first delivery requires a rollback acknowledgement")
			}
			d.SetFaults(tt.f)
			c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", body)
			w.drive()
			dep := w.deploymentFor(w.consumerID)
			fp := w.fingerprint()
			if dep.Stage != "verified" || dep.State != deploy.StateSucceeded || d.CurrentFingerprint() != fp {
				t.Fatalf("delivery ended %s/%s\n%s", dep.Stage, dep.State, w.jobs())
			}
			if counts := d.Counts(); counts.Uploads != 1 || counts.Outages == 0 || counts.Deletes != 0 {
				t.Fatalf("incorrect reload/reconciliation counts: %+v", counts)
			}
			obs, err := store.ListObservations(w.ctx, w.app.DB.SQL(), dep.ID)
			if err != nil || !slices.ContainsFunc(obs, func(o store.Observation) bool {
				return o.Purpose == "deploy" && o.FingerprintMatch && o.Port == d.Port && o.ServedLeafFP == fp
			}) {
				t.Fatalf("verified without a successful probe of the management port: %v", err)
			}
			if conn := w.connection(); !slices.Equal(conn.Pins, []string{d.CurrentPin()}) {
				t.Fatal("management pin did not follow the observed certificate")
			}
			if strings.Contains(w.answers.String(), d.Credential) || strings.Contains(w.logs.String(), d.Credential) {
				t.Fatal("Proxmox credential appeared in API or logs")
			}
		})
	}
}

func TestProxmoxWriteFailures(t *testing.T) {
	for _, tt := range []struct {
		name string
		f    proxmoxdouble.Faults
		want string
	}{
		{"missing privilege", proxmoxdouble.Faults{RejectWrite: true}, "credential_rejected"},
		{"server error", proxmoxdouble.Faults{WriteStatus: http.StatusInternalServerError}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{noBinding: true})
			w.setPolicy(false)
			w.issue()
			w.drive()
			d := proxmoxdouble.Start(t, w.clk, proxmoxdouble.VE)
			pairProxmox(w, d, proxmox.NewVE(), store.EnvLab)
			c := w.admin()
			body := approveProxmoxPlan(w, c, 1)
			d.SetFaults(tt.f)
			c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", body)
			w.drive()
			dep := w.deploymentFor(w.consumerID)
			if dep.State != deploy.StateNeedsAttention || dep.Stage != "issued" || d.Counts().Uploads != 0 ||
				d.CurrentFingerprint() != d.FactoryFingerprint() {
				t.Fatalf("write failure reached delivery: %s/%s\n%s", dep.Stage, dep.State, w.jobs())
			}
			if tt.want != "" && w.connection().Status != tt.want {
				t.Fatal("a refused certificate privilege was not shown on the connection")
			}
			if tt.f.WriteStatus == http.StatusInternalServerError && !strings.Contains(dep.LastError, "still uses the previous certificate") {
				t.Fatalf("want the final observed selection, got %q", dep.LastError)
			}
		})
	}
}

func TestProxmoxFactoryFallbackAfterProbeMismatch(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.setPolicy(true)
	w.issue()
	w.drive()
	d := proxmoxdouble.Start(t, w.clk, proxmoxdouble.VE)
	d.SetForeign(t)
	pairProxmox(w, d, proxmox.NewVE(), store.EnvLab)
	c := w.admin()
	body := approveProxmoxPlan(w, c, 1)
	d.SetFaults(proxmoxdouble.Faults{ServePrevious: true, ResetDelete: true, Outage: 2 * time.Second})
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", body)
	w.drive()
	dep := w.deploymentFor(w.consumerID)
	if dep.State != deploy.StateRolledBack || d.CurrentFingerprint() != d.FactoryFingerprint() {
		t.Fatalf("factory fallback was not observed, state=%s\n%s", dep.State, w.jobs())
	}
	if counts := d.Counts(); counts.Uploads != 1 || counts.Deletes != 1 || !slices.Contains(w.connection().Pins, d.FactoryPin()) {
		t.Fatalf("factory fallback was not reconciled: %+v", counts)
	}
	obs, err := store.ListObservations(w.ctx, w.app.DB.SQL(), dep.ID)
	if err != nil || !slices.ContainsFunc(obs, func(o store.Observation) bool {
		return o.Purpose == "rollback" && o.FingerprintMatch && o.ServedLeafFP == d.FactoryFingerprint()
	}) {
		t.Fatal("factory rollback was not verified on the wire")
	}
	// Urgency also depends on whether another delivery is possible.
	var title string
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT json_extract(payload,'$.title') FROM notification_alert_state
		WHERE object_type='consumer' AND object_id=? AND condition=?`, w.consumerID, "deploy_failed:"+w.certID).Scan(&title); err != nil || !strings.Contains(title, "was rolled back") {
		t.Fatalf("factory restoration notification: %q, %v", title, err)
	}
}

func TestProxmoxRetainedVersionRestoresAfterProbeMismatch(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.setPolicy(true)
	w.issue()
	w.drive()
	first := w.fingerprint()
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	d := proxmoxdouble.Start(t, w.clk, proxmoxdouble.Backup)
	pairProxmox(w, d, proxmox.NewBackup(), store.EnvLab)
	c := w.admin()
	path := "/api/v1/consumers/" + w.consumerID + "/redeploy"
	c.must(202, "POST", path, approveProxmoxPlan(w, c, 1))
	driveEntraJobs(w)
	if dep := w.deploymentFor(w.consumerID); dep.Stage != "verified" || d.CurrentFingerprint() != first {
		t.Fatalf("initial version was not verified\n%s", w.jobs())
	}
	body := approveProxmoxPlan(w, c, 2)
	if body["lossyRollbackAcknowledgements"] != nil {
		t.Fatal("the vault-held previous selection was not recognised")
	}
	d.SetFaults(proxmoxdouble.Faults{ServePrevious: true})
	c.must(202, "POST", path, body)
	driveEntraJobs(w)
	if dep := w.deploymentFor(w.consumerID); dep.State != deploy.StateRolledBack || d.CurrentFingerprint() != first {
		t.Fatalf("retained version was not restored\n%s", w.jobs())
	}
	if counts := d.Counts(); counts.Uploads != 3 || counts.Deletes != 0 {
		t.Fatalf("expected two deliveries and one restoration upload: %+v", counts)
	}
}

func TestProxmoxProductionGateRefusesWithoutContact(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	w.singleUse(w.admin(), "issue", [2]string{"certificate", w.certID})
	w.issue()
	w.drive()
	d := proxmoxdouble.Start(t, w.clk, proxmoxdouble.VE)
	pairProxmox(w, d, proxmox.NewVE(), store.EnvLab)
	w.refusedFor(w.admin(), "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", map[string]any{"bindingId": w.bindingID}, "deliver")
	if got := d.Counts(); got != (proxmoxdouble.Counts{}) {
		t.Fatalf("production target was contacted before approval: %+v", got)
	}
}

func TestProxmoxConnectionInventory(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	d := proxmoxdouble.Start(t, w.clk, proxmoxdouble.VE)
	d.SetForeign(t)
	pairProxmox(w, d, proxmox.NewVE(), store.EnvLab)
	c := w.admin()
	out := c.must(200, "POST", "/api/v1/connection-profiles/"+w.connID+"/inventory", nil)
	if out["partial"] != false {
		t.Fatal("reading Proxmox inventory was incomplete")
	}
	inv := out["inventory"].(map[string]any)
	places, certificates := objects(inv["places"]), objects(inv["objects"])
	if len(places) != 2 || len(certificates) != 2 {
		t.Fatalf("inventory did not show both cluster nodes and the local custom certificate: %d places, %d certificates", len(places), len(certificates))
	}
	if !slices.ContainsFunc(certificates, func(row map[string]any) bool {
		return row["name"] == d.CurrentFingerprint() && row["fingerprint"] == d.CurrentFingerprint() && row["not_after"] != nil && row["source"] == "custom"
	}) || !slices.ContainsFunc(certificates, func(row map[string]any) bool {
		return row["name"] == d.FactoryFingerprint() && row["fingerprint"] == d.FactoryFingerprint() && row["source"] == "default"
	}) {
		t.Fatal("inventory did not distinguish the factory certificate from the selected custom certificate")
	}
	previewPath := "/api/v1/consumers/" + w.consumerID + "/preview"
	body := map[string]any{"bindingId": w.bindingID, "versionNumber": 1}
	preview := c.must(200, "POST", previewPath, body)
	change := preview["change"].(map[string]any)
	selected := inv["bindings"].(map[string]any)[change["what"].(string)].([]any)
	if len(selected) != 1 || selected[0] != change["from"] {
		t.Fatal("inventory selection did not match the preview")
	}
	d.SetNodeConfig(map[string]any{"acmedomain0": "domain=local.example.test"})
	refused := c.must(502, "POST", previewPath, body)
	if msg, _ := refused["error"].(string); !strings.Contains(msg, "Remove its ACME domains") || strings.Contains(msg, "local.example.test") {
		t.Fatalf("preview did not explain how to resolve native ACME renewal: %q", msg)
	}
	if counts := d.Counts(); counts.Reads == 0 || counts.Uploads != 0 || counts.Deletes != 0 {
		t.Fatalf("inventory did not stay read-only: %+v", counts)
	}
}

func TestProxmoxStandaloneIdentityConflictAndClusterJoin(t *testing.T) {
	w := newWorld(t)
	registry := adapters.NewRegistry(proxmox.NewVE())
	w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
	c := w.admin()
	first := proxmoxdouble.Start(t, w.clk, proxmoxdouble.VE)
	second := proxmoxdouble.Start(t, w.clk, proxmoxdouble.VE)
	first.SetCluster("")
	second.SetCluster("")
	firstID := proxmoxConnection(w, c, "Standalone one", proxmox.TypeVE, store.EnvLab, first)
	secondID := proxmoxConnection(w, c, "Standalone two", proxmox.TypeVE, store.EnvLab, second)
	firstPath := "/api/v1/connection-profiles/" + firstID + "/inventory"
	c.must(200, "POST", firstPath, nil)
	duplicate := c.must(502, "POST", "/api/v1/connection-profiles/"+secondID+"/inventory", nil)
	if ev := w.expectCause(duplicate["cause"], cause.DeviceSharedByProfiles, "warning"); ev["otherProfile"] != "Standalone one" {
		t.Fatalf("duplicate identity cause did not name the existing profile: %v", ev)
	}
	first.SetCluster("joined")
	for range 2 {
		joined := c.must(502, "POST", firstPath, nil)
		ev := w.expectCause(joined["cause"], cause.DeviceIdentityChanged, "warning")
		if ev["recordedDevice"] != "pve/standalone/"+first.Node+"/0" || ev["device"] != "pve/cluster/joined/"+first.Node+"/1" {
			t.Fatalf("cluster join cause did not give both identities: %v", ev)
		}
	}
	alerts := objects(w.get("/api/v1/alerts")["alerts"])
	count := 0
	for _, alert := range alerts {
		if alert["objectId"] == firstID && alert["condition"] == deploy.ConditionDeviceIdentity && alert["state"] == "open" {
			count++
		}
	}
	if count != 1 || first.Counts().Uploads != 0 || first.Counts().Deletes != 0 ||
		second.Counts().Uploads != 0 || second.Counts().Deletes != 0 {
		t.Fatalf("expected one open identity alert and no certificate writes after the join: %d alerts", count)
	}
}

func TestProxmoxProbeReportsForeignCertificateWithoutChangingPins(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	d := proxmoxdouble.Start(t, w.clk, proxmoxdouble.VE)
	pairProxmox(w, d, proxmox.NewVE(), store.EnvLab)
	c := w.admin()
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", approveProxmoxPlan(w, c, 1))
	w.drive()
	if dep := w.deploymentFor(w.consumerID); dep.Stage != "verified" {
		t.Fatalf("initial version was not verified\n%s", w.jobs())
	}
	pins, jobs := w.connection().Pins, w.jobCount()
	d.SetForeign(t)
	result := w.probeBinding(w.bindingID)
	w.expect(result, "verified", false)
	ev := w.expectCause(result["cause"], cause.ServedOtherCertificate, "warning")
	if ev["expectedFingerprint"] != w.fingerprint() || ev["servedFingerprint"] != d.CurrentFingerprint() {
		t.Fatalf("operator probe did not record the foreign public fingerprint: %v", ev)
	}
	if !slices.Equal(w.connection().Pins, pins) || w.jobCount() != jobs || d.Counts().Uploads != 1 || d.Counts().Deletes != 0 {
		t.Fatal("observing the foreign certificate changed the pins or started a write")
	}
}

func TestProxmoxMailWithoutRetainedKeyRequiresManualRecovery(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.setPolicy(true)
	w.issue()
	w.drive()
	d := proxmoxdouble.Start(t, w.clk, proxmoxdouble.Mail)
	d.SetForeign(t)
	pairProxmox(w, d, proxmox.NewMail(), store.EnvLab)
	c := w.admin()
	body := approveProxmoxPlan(w, c, 1)
	d.SetFaults(proxmoxdouble.Faults{ServePrevious: true})
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", body)
	w.drive()
	dep := w.deploymentFor(w.consumerID)
	if dep.State != deploy.StateNeedsAttention || dep.FailureCode != "rollback_previous_not_retained" ||
		dep.RollbackJobID != "" || d.Counts().Uploads != 1 || d.Counts().Deletes != 0 {
		t.Fatalf("unrecoverable selection did not park for manual recovery\n%s", w.jobs())
	}
}
