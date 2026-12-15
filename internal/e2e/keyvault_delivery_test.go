package e2e_test

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/azurekeyvault"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/keyvaultdouble"
)

func TestKeyVaultDeliveryWithProbeVerifiesOnTheWire(t *testing.T) {
	w := cloudWorld(t)
	c := w.admin()
	d, conn := configureKeyVault(w, c, keyvaultdouble.Options{}, false)
	host := "vpn.lab.example.test"
	w.app.Service.Guard.Resolver = fixedResolver{host: {netip.MustParseAddr("203.0.113.7")}}
	w.app.Deployer.FixedTests.Endpoints = map[string]string{host: d.Listener(t, "wildcard")}
	consumer := cloudPair(w, c, azurekeyvault.Type, conn, azurekeyvault.Kind, map[string]string{azurekeyvault.ParamName: "wildcard"},
		[]map[string]any{{"host": host, "port": 443, "sni": host}})
	w.standing(c, 180, "deliver")
	c.must(202, "POST", "/api/v1/consumers/"+consumer+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	driveEntraJobs(w)
	dep := w.deploymentFor(consumer)
	probes, err := store.ListObservations(w.ctx, w.app.DB.SQL(), dep.ID)
	if err != nil || len(probes) != 1 || probes[0].Host != host || !probes[0].FingerprintMatch ||
		probes[0].ServedLeafFP != dep.ObjectName || dep.Stage != "verified" || dep.Verified.IsZero() {
		t.Fatalf("the observed live leaf did not verify: %s (%v)\n%s", dep.Stage, err, w.jobs())
	}
}

func cloudWorld(t *testing.T) *world {
	t.Helper()
	w := newWorldWith(t, worldOptions{loopback: true, productionDevices: []string{"203.0.113.0/24"}, noDev: true})
	w.configureCA(options{noBinding: true})
	w.issue()
	w.drive()
	return w
}

func cloudConnection(w *world, c *client, a adapters.Adapter, nw *deploy.FixedTestNetwork, config map[string]string, token string) string {
	w.t.Helper()
	registry := adapters.NewRegistry(fortios.New(), a)
	w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
	w.app.Deployer.FixedTests = nw
	in := map[string]any{"name": a.Manifest().DisplayName + " double", "adapter": a.Manifest().Type, "config": config}
	if token != "" {
		in["token"] = token
	}
	c.must(200, "GET", "/api/v1/adapters", nil)
	return id(w, c.must(201, "POST", "/api/v1/connection-profiles", in))
}

func cloudPair(w *world, c *client, adapter, conn, kind string, params map[string]string, endpoints []map[string]any) string {
	w.t.Helper()
	consumer := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{
		"name": "Cloud certificate", "adapter": adapter, "connectionProfileId": conn,
	}))
	pair := map[string]any{"certificateId": w.certID, "kind": kind, "params": params}
	if len(endpoints) > 0 {
		pair["endpoints"] = endpoints
	}
	path := "/api/v1/consumers/" + consumer + "/bindings"
	w.refusedFor(c, "POST", path, pair, "pair")
	w.approvePair(c, w.certID, consumer, kind, params)
	w.bindingID = id(w, c.must(201, "POST", path, pair))
	return consumer
}

func cloudRollback(w *world, c *client, consumer string) {
	w.t.Helper()
	out := c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{
		"action": "rollback", "consumerId": consumer, "bindingId": w.bindingID,
	})
	w.singleUse(c, "rollback", refsOf(out["named"])...)
	c.must(202, "POST", "/api/v1/consumers/"+consumer+"/rollback", map[string]any{"bindingId": w.bindingID})
}

func assertCloudReadBack(w *world, dep store.Deployment) {
	w.t.Helper()
	if dep.State != deploy.StateSucceeded || dep.Stage != "bound" || !dep.Verified.IsZero() {
		w.t.Fatalf("delivery without a probe did not stop at confirmed bound: %s/%s (%s)\n%s", dep.State, dep.Stage, dep.FailureCode, w.jobs())
	}
	places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), dep.ID)
	if err != nil || len(places) != 1 || places[0].State != store.BindBound || places[0].ConfiguredFP != dep.ObjectName {
		w.t.Fatalf("missing configured selection: %v", err)
	}
	probes, err := store.ListObservations(w.ctx, w.app.DB.SQL(), dep.ID)
	if err != nil || len(probes) != 0 {
		w.t.Fatalf("a delivery without a probe had observations: %v", err)
	}
}

func configureKeyVault(w *world, c *client, options keyvaultdouble.Options, assertion bool) (*keyvaultdouble.Double, string) {
	w.t.Helper()
	d := keyvaultdouble.Start(w.t, w.clk, options)
	cfg := map[string]string{"vault_name": keyvaultdouble.Vault, "tenant_id": keyvaultdouble.Tenant, "client_id": keyvaultdouble.Client}
	token := ""
	if !assertion {
		cfg["credential_kind"], token = adapters.SuppliedSecret, keyvaultdouble.Secret
	}
	conn := cloudConnection(w, c, azurekeyvault.New(), &deploy.FixedTestNetwork{Origins: d.Origins, Roots: d.Roots}, cfg, token)
	if assertion {
		d.Register(downloadConnectionCertificate(w, c, "/api/v1/connection-profiles/"+conn+"/credential-certificate"))
	}
	return d, conn
}

func TestKeyVaultBindingChoosesPFXEncryptionWithoutChangingPlace(t *testing.T) {
	w := cloudWorld(t)
	c := w.admin()
	d, conn := configureKeyVault(w, c, keyvaultdouble.Options{}, false)
	name := "wildcard"
	consumer := cloudPair(w, c, azurekeyvault.Type, conn, azurekeyvault.Kind,
		map[string]string{azurekeyvault.ParamName: name, "option.pfx_encryption": "compatible"}, nil)
	w.standing(c, 180, "deliver")
	c.must(202, "POST", "/api/v1/consumers/"+consumer+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	driveEntraJobs(w)
	assertCloudReadBack(w, w.deploymentFor(consumer))
	if !d.UsesCompatiblePFX(name) {
		t.Fatal("the Key Vault import did not use TripleDES-SHA1")
	}

	other := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{
		"name": "Same Key Vault place", "adapter": azurekeyvault.Type, "connectionProfileId": conn,
	}))
	pair := "/api/v1/consumers/" + other + "/bindings"
	in := func(params map[string]string) map[string]any {
		return map[string]any{"certificateId": w.certID, "kind": azurekeyvault.Kind, "params": params}
	}
	c.must(400, "POST", pair, in(map[string]string{azurekeyvault.ParamName: name, "option.pfx_encryption": "unknown"}))
	for _, params := range []map[string]string{
		{azurekeyvault.ParamName: name},
		{azurekeyvault.ParamName: name, "option.pfx_encryption": "modern"},
	} {
		w.approvePair(c, w.certID, other, azurekeyvault.Kind, params)
		c.must(409, "POST", pair, in(params))
	}
}

func TestKeyVaultDeliveryReconcilesAndRollbackImportsPreviousVersion(t *testing.T) {
	w := cloudWorld(t)
	c := w.admin()
	d, conn := configureKeyVault(w, c, keyvaultdouble.Options{LoseAnswer: true, StaleReads: 1}, true)
	consumer := cloudPair(w, c, azurekeyvault.Type, conn, azurekeyvault.Kind, map[string]string{azurekeyvault.ParamName: "wildcard"}, nil)
	base := "/api/v1/consumers/" + consumer
	input := map[string]any{"bindingId": w.bindingID, "versionNumber": 1}
	w.refusedFor(c, "POST", base+"/redeploy", input, "deliver")
	if attempts, _, signIns := d.Counts(); attempts != 0 || signIns != 0 {
		t.Fatal("Key Vault was contacted before the production delivery approval")
	}
	w.standing(c, 180, "deliver", "retry")
	c.must(202, "POST", base+"/redeploy", input)
	driveEntraJobs(w)
	first := w.deploymentFor(consumer)
	assertCloudReadBack(w, first)
	if d.UsesCompatiblePFX("wildcard") {
		t.Fatal("the default Key Vault import used the compatibility encoder")
	}
	if attempts, imports, _ := d.Counts(); attempts != 1 || imports != 1 {
		t.Fatalf("the lost answer or delayed read repeated the import: %d attempts, %d versions", attempts, imports)
	}
	c = w.admin()
	c.must(202, "POST", base+"/redeploy", input)
	driveEntraJobs(w)
	assertCloudReadBack(w, w.deploymentFor(consumer))
	if attempts, _, _ := d.Counts(); attempts != 1 {
		t.Fatal("redeploy of the selected certificate created a new version")
	}
	c = w.admin()
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	driveEntraJobs(w)
	input["versionNumber"] = 2
	d.Configure(keyvaultdouble.Options{})
	c.must(202, "POST", base+"/redeploy", input)
	driveEntraJobs(w)
	last := w.deploymentFor(consumer)
	assertCloudReadBack(w, last)
	if last.ObjectName == first.ObjectName {
		t.Fatal("second delivery did not select a different leaf")
	}
	d.Configure(keyvaultdouble.Options{LoseAnswer: true, StaleReads: 3})
	cloudRollback(w, w.admin(), consumer)
	driveEntraJobs(w)
	if got := w.deploymentFor(consumer); got.State != deploy.StateRolledBack {
		t.Fatalf("rollback did not settle: %s\n%s", got.State, w.jobs())
	}
	if n, imports, _ := d.Counts(); n != 3 || imports != 3 || pki.Fingerprint(d.Latest("wildcard")) != first.ObjectName {
		t.Fatalf("rollback did not append one version containing the previous leaf: %d attempts, %d versions", n, imports)
	}
	checkCloudSecrets(w, keyvaultdouble.Bearer)
}

func TestKeyVaultDeliveryParkedWithoutRepeatedImport(t *testing.T) {
	for _, tt := range []struct {
		name              string
		options           keyvaultdouble.Options
		code              string
		attempts, imports int
	}{
		{"unconfirmed", keyvaultdouble.Options{LoseAnswer: true, NeverVisible: true}, "binding_upload_read_back_pending", 1, 1},
		{"throttled", keyvaultdouble.Options{Throttled: true}, "device_rate_limited", 3, 0},
		{"authentication", keyvaultdouble.Options{DenyAuth: true}, "keyvault_authentication_failed", 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := cloudWorld(t)
			c := w.admin()
			d, conn := configureKeyVault(w, c, tt.options, false)
			consumer := cloudPair(w, c, azurekeyvault.Type, conn, azurekeyvault.Kind, map[string]string{azurekeyvault.ParamName: "wildcard"}, nil)
			w.standing(c, 180, "deliver")
			w.app.Engine.Policy = engine.Policy{MaxAttempts: 3, BaseDelay: 5 * time.Second, MaxDelay: 20 * time.Second, Jitter: 0.2}
			w.app.Engine.Random = func() float64 { return 0.75 }
			start := w.clk.Now()
			c.must(202, "POST", "/api/v1/consumers/"+consumer+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
			driveEntraJobs(w)
			dep := w.deploymentFor(consumer)
			if attempts, imports, _ := d.Counts(); attempts != tt.attempts || imports != tt.imports {
				t.Fatalf("attempts/imports = %d/%d, expected %d/%d", attempts, imports, tt.attempts, tt.imports)
			}
			if dep.State != deploy.StateNeedsAttention || dep.FailureCode != tt.code {
				t.Fatalf("unexpected parked delivery state: %s %s\n%s", dep.State, dep.FailureCode, w.jobs())
			}
			if tt.name == "throttled" && w.clk.Now().Sub(start) != 16500*time.Millisecond {
				t.Fatalf("throttling did not use the bounded jittered waits: %v", w.clk.Now().Sub(start))
			}
			w.admin().must(200, "GET", "/api/v1/deployments/"+dep.ID, nil)
			checkCloudSecrets(w, keyvaultdouble.Secret, keyvaultdouble.Bearer)
		})
	}
}

func TestKeyVaultUnresolvedImportBlocksQueuedAndFreshDeliveryUntilReadBack(t *testing.T) {
	w := cloudWorld(t)
	c := w.admin()
	d, conn := configureKeyVault(w, c, keyvaultdouble.Options{LoseAnswer: true, NeverVisible: true}, false)
	consumer := cloudPair(w, c, azurekeyvault.Type, conn, azurekeyvault.Kind, map[string]string{azurekeyvault.ParamName: "wildcard"}, nil)
	w.standing(c, 180, "deliver", "retry")
	w.app.Engine.Policy = engine.Policy{MaxAttempts: 3, BaseDelay: time.Second, MaxDelay: 4 * time.Second, Jitter: 0.2}
	path := "/api/v1/consumers/" + consumer + "/redeploy"
	input := map[string]any{"bindingId": w.bindingID, "versionNumber": 1}
	first := c.must(202, "POST", path, input)
	second := c.must(202, "POST", path, input)
	driveEntraJobs(w)
	job := first["jobId"].(string)
	pending := w.deploymentFor(consumer)
	if pending.ID != second["deploymentId"] || pending.FailureCode != "binding_prior_upload_unresolved" ||
		!strings.Contains(pending.LastError, job) {
		t.Fatalf("the already queued delivery was not held by its predecessor: %s %s\n%s", pending.ID, pending.FailureCode, w.jobs())
	}
	c = w.admin()
	out := c.must(409, "POST", path, input)
	if !strings.Contains(out["error"].(string), job) {
		t.Fatal("the admission refusal did not identify the job to read back")
	}
	consumerPath := "/api/v1/consumers/" + consumer
	c.must(204, "PUT", consumerPath+"/paused", map[string]any{"paused": true})
	paused := c.must(200, "GET", consumerPath, nil)
	importCause := objects(paused["bindings"])[0]["unresolvedImport"].(map[string]any)
	if paused["paused"] != true || importCause["evidence"].(map[string]any)["job"] != job ||
		!strings.Contains(importCause["summary"].(string), "Unresolved upload") {
		t.Fatal("the paused binding did not show the unresolved import and original job")
	}
	another := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "Another cloud consumer", "adapter": azurekeyvault.Type, "connectionProfileId": conn}))
	pair := map[string]any{"certificateId": w.certID, "kind": azurekeyvault.Kind, "params": map[string]string{
		azurekeyvault.ParamName: "wildcard", "option.pfx_encryption": "compatible",
	}}
	refused := c.must(409, "POST", "/api/v1/consumers/"+another+"/bindings", pair)
	if !strings.Contains(refused["error"].(string), job) {
		t.Fatal("the same-place pairing refusal did not identify the original job")
	}
	distinct := map[string]string{azurekeyvault.ParamName: "another-certificate"}
	w.approvePair(c, w.certID, another, azurekeyvault.Kind, distinct)
	pair["params"] = distinct
	c.must(201, "POST", "/api/v1/consumers/"+another+"/bindings", pair)
	c.must(204, "PUT", consumerPath+"/paused", map[string]any{"paused": false})
	if n, _, _ := d.Counts(); n != 1 {
		t.Fatalf("the unresolved import was followed by another write: %d attempts", n)
	}
	d.Configure(keyvaultdouble.Options{})
	original := first["deploymentId"].(string)
	retry := "/api/v1/deployments/" + original + "/retry"
	// Pairing the other consumer did not change this consumer's delivery or retry authority.
	c.must(202, "POST", retry, nil)
	driveEntraJobs(w)
	settled, err := store.GetDeployment(w.ctx, w.app.DB.SQL(), original)
	if err != nil {
		t.Fatal(err)
	}
	assertCloudReadBack(w, settled)
	c.must(202, "POST", path, input)
	driveEntraJobs(w)
	assertCloudReadBack(w, w.deploymentFor(consumer))
	if n, _, _ := d.Counts(); n != 1 {
		t.Fatalf("read-back or repeat delivery sent an extra write: %d attempts", n)
	}
}

func checkCloudSecrets(w *world, canaries ...string) {
	w.t.Helper()
	rows, err := w.app.Audit.Rows(w.ctx, 0, 1000)
	if err != nil {
		w.t.Fatal(err)
	}
	audit, err := json.Marshal(rows)
	if err != nil {
		w.t.Fatal(err)
	}
	for channel, text := range map[string]string{"API": w.answers.String(), "audit": string(audit), "logs": w.logs.String()} {
		for _, secret := range append(canaries, "PRIVATE KEY") {
			if strings.Contains(text, secret) {
				w.t.Errorf("credential material escaped into %s", channel)
			}
		}
	}
}
