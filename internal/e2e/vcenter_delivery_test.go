package e2e_test

import (
	"encoding/base64"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/vcenter"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/vcenterdouble"
)

func installM21Adapter(w *world, a adapters.Adapter, host string) {
	registry := w.app.Service.Adapters.With(a)
	w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
	w.app.Service.Guard.Resolver = fixedResolver{host: {netip.MustParseAddr("127.0.0.1")}}
	w.app.Deployer.Guard.Resolver = w.app.Service.Guard.Resolver
}

func pairM21CertificateDevice(w *world, a adapters.Adapter, host string, port int, pin, token string, b adapters.Binding) {
	w.t.Helper()
	installM21Adapter(w, a, host)
	c := w.admin()
	m := a.Manifest()
	w.connID = id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{
		"name": m.DisplayName, "adapter": m.Type, "environment": "lab", "host": host, "port": port,
		"pins": []string{pin}, "token": token, "allowLoopback": true,
	}))
	w.consumerID = id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{
		"name": m.DisplayName, "adapter": m.Type, "connectionProfileId": w.connID, "environment": "lab",
	}))
	w.bindingID = w.bindKind(b.Kind, b.Params, nil)
}

func m21Deliver(w *world, version int, requireAck bool) {
	w.t.Helper()
	c := w.admin()
	base := "/api/v1/consumers/" + w.consumerID
	body := map[string]any{"bindingId": w.bindingID, "versionNumber": version}
	preview := c.must(200, "POST", base+"/preview", body)
	receipt := preview["lossyRollbackAcknowledgements"]
	if (receipt != nil) != requireAck {
		w.t.Fatalf("unexpected rollback acknowledgement for version %d", version)
	}
	if requireAck {
		c.must(202, "POST", base+"/redeploy", body)
		w.drive()
		if dep := w.deploymentFor(w.consumerID); dep.State != "needs_attention" || dep.FailureCode != "lossy_rollback_acknowledgement_required" {
			w.t.Fatalf("delivery without rollback acknowledgement did not park\n%s", w.jobs())
		}
		body["lossyRollbackAcknowledgements"] = receipt
	}
	c.must(202, "POST", base+"/redeploy", body)
}

func m21AssertVerified(w *world, expected string) {
	w.t.Helper()
	dep := w.deploymentFor(w.consumerID)
	obs, err := store.ListObservations(w.ctx, w.app.DB.SQL(), dep.ID)
	if dep.Stage != "verified" || dep.State != "succeeded" || err != nil || !slices.ContainsFunc(obs, func(o store.Observation) bool {
		return o.Purpose == "deploy" && o.FingerprintMatch && o.NameMatch && o.ServedLeafFP == expected
	}) {
		w.t.Fatalf("delivery %s/%s was not verified against %s: observations=%+v (%v)\n%s",
			dep.State, dep.Stage, expected, obs, err, w.jobs())
	}
}

func m21AssertNoSecrets(w *world, credential string, keyMarkers []string) {
	w.t.Helper()
	if len(keyMarkers) == 0 {
		w.t.Fatal("the device did not receive a private key")
	}
	output := w.answers.String() + w.logs.String()
	_, password, _ := strings.Cut(credential, ":")
	secretValues := []string{credential, password, base64.StdEncoding.EncodeToString([]byte(credential)), "PRIVATE KEY-----"}
	for _, secret := range append(secretValues, keyMarkers...) {
		if secret != "" && strings.Contains(output, secret) {
			w.t.Fatal("device credential or key material appeared in API or logs")
		}
	}
}

func issueVCenterCert(w *world, keyPolicy string, names ...string) {
	w.t.Helper()
	w.ensureCA()
	c := w.admin()
	w.caID = id(w, c.must(201, "POST", "/api/v1/ca-profiles", w.caBody("lab ca", nil)))
	w.dnsID = w.labDNS("lab dns", "example.test")
	w.certID = id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{
		"name": "vCenter Machine SSL", "names": names, "caProfileId": w.caID, "dnsProfileId": w.dnsID,
		"environment": "lab", "keyPolicy": keyPolicy,
	}))
	w.issue()
	w.drive()
	if w.versionCount() != 1 {
		w.t.Fatalf("test certificate did not issue\n%s", w.jobs())
	}
}

func TestVCenterDeliveryResumeAndRollback(t *testing.T) {
	w := newWorldWith(t, worldOptions{caRSA: true})
	issueVCenterCert(w, "rsa-3072", vcenterdouble.PNID)
	d := vcenterdouble.Start(t, w.clk)
	d.AddTrust(t, w.ca.IssuerRootPEM)
	a := vcenter.New()
	const host = "vc.lab.example.test"
	pairM21CertificateDevice(w, a, host, d.Port, d.FactoryPin(), d.Credential, adapters.Binding{Kind: vcenter.KindMachineSSL})
	d.SetFaults(vcenterdouble.Faults{LoseReply: true, Downtime: 25 * time.Second})
	m21Deliver(w, 1, true)
	w.app.Engine.Crash = func(kind, step string, point engine.CrashPoint) bool {
		return kind == "deploy" && step == "bind" && point == engine.BeforeOutcome
	}
	if err := w.driveUntil(nil); !errors.Is(err, engine.ErrCrashed) {
		t.Fatalf("the delivery did not stop after the write: %v\n%s", err, w.jobs())
	}
	w.restart()
	installM21Adapter(w, a, host)
	w.drive()
	first := w.fingerprint()
	m21AssertVerified(w, first)
	if d.Outages() == 0 {
		t.Fatal("delivery did not read back during the simulated restart")
	}
	if _, writes, _ := d.Counts(); writes != 1 {
		t.Fatalf("vCenter PUT was repeated: %d writes", writes)
	}
	d.SetFaults(vcenterdouble.Faults{})
	// Model an additional name on the next retained version.
	const addedDNSName = "vc-alias.lab.example.test"
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE certificates SET names=? WHERE id=?`,
		store.JSONString([]string{vcenterdouble.PNID, addedDNSName}), w.certID); err != nil {
		t.Fatal(err)
	}
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	m21Deliver(w, 2, false)
	w.drive()
	m21AssertVerified(w, w.fingerprint())
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": w.bindingID})
	w.app.Engine.Crash = func(kind, step string, point engine.CrashPoint) bool {
		return kind == deploy.KindRollback && step == "restore" && point == engine.BeforeOutcome
	}
	if err := w.driveUntil(nil); !errors.Is(err, engine.ErrCrashed) {
		t.Fatalf("the rollback did not stop after the write: %v\n%s", err, w.jobs())
	}
	if w.auditActions()["deployment.rollback_certificate_names"] != 0 {
		t.Fatal("SAN loss was audited before the job confirmed the restore")
	}
	w.restart()
	installM21Adapter(w, a, host)
	w.drive()
	if _, writes, _ := d.Counts(); d.Served() != first || writes != 3 {
		t.Fatalf("vCenter rollback did not restore the vault-held keypair, writes=%d\n%s", writes, w.jobs())
	}
	rows, err := w.app.Audit.Rows(w.ctx, 0, 1000)
	if err != nil || w.auditActions()["deployment.rollback_certificate_names"] != 1 || !slices.ContainsFunc(rows, func(row audit.Row) bool {
		names, _ := row.Detail["removedDnsNames"].([]any)
		return row.Action == "deployment.rollback_certificate_names" && slices.Contains(names, any(addedDNSName))
	}) {
		t.Fatalf("the lost SAN was not recorded in rollback evidence: %v", err)
	}
	m21AssertNoSecrets(w, d.Credential, d.KeyMarkers())
}

func TestVCenterProductionGateAndIdentityChange(t *testing.T) {
	w := productionWorld(t, options{noBinding: true, keyPolicy: "rsa-3072"})
	w.singleUse(w.admin(), "issue", [2]string{"certificate", w.certID})
	w.issue()
	w.drive()
	d := vcenterdouble.Start(t, w.clk)
	d.AddTrust(t, w.ca.IssuerRootPEM)
	pairM21CertificateDevice(w, vcenter.New(), "vc.lab.example.test", d.Port, d.FactoryPin(), d.Credential,
		adapters.Binding{Kind: vcenter.KindMachineSSL})
	before, _, _ := d.Counts()
	w.refusedFor(w.admin(), "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", map[string]any{"bindingId": w.bindingID}, "deliver")
	if after, writes, _ := d.Counts(); after != before || writes != 0 {
		t.Fatal("the vCenter device was contacted before delivery approval")
	}
	path := "/api/v1/connection-profiles/" + w.connID + "/inventory"
	w.admin().must(200, "POST", path, nil)
	d.SetFaults(vcenterdouble.Faults{WrongIdentity: true})
	bad := w.admin().must(502, "POST", path, nil)
	w.expectCause(bad["cause"], "device_identity_changed", "warning")
}

func TestVCenterPartialApplyParksWithoutRepeating(t *testing.T) {
	w := newWorldWith(t, worldOptions{caRSA: true})
	issueVCenterCert(w, "rsa-3072", vcenterdouble.PNID)
	d := vcenterdouble.Start(t, w.clk)
	d.AddTrust(t, w.ca.IssuerRootPEM)
	pairM21CertificateDevice(w, vcenter.New(), "vc.lab.example.test", d.Port, d.FactoryPin(), d.Credential,
		adapters.Binding{Kind: vcenter.KindMachineSSL})
	original := d.Served()
	d.SetFaults(vcenterdouble.Faults{KeepServingOld: true, LoseReply: true})
	m21Deliver(w, 1, true)
	var job engine.Job
	if err := w.driveUntil(func() bool {
		dep := w.deploymentFor(w.consumerID)
		job, _ = w.app.Engine.Job(w.ctx, dep.JobID)
		return job.State == engine.JobQueued && job.CauseEvidence["observeOnly"] == true
	}); err != nil {
		t.Fatal(err)
	}
	if _, writes, _ := d.Counts(); writes != 1 || d.Served() != original {
		t.Fatalf("vCenter changed the served certificate before activation, writes=%d\n%s", writes, w.jobs())
	}
	intent := job.CauseEvidence["applyIntent"]
	path := "/api/v1/jobs/" + job.ID + "/retry"
	c := w.admin()
	c.must(409, "POST", path, map[string]any{"applyIntent": intent, "applyResolution": "restart_again"})
	d.Activate()
	w.drive()
	m21AssertVerified(w, w.fingerprint())
	if _, writes, _ := d.Counts(); writes != 1 {
		t.Fatalf("read-only retries wrote the device: %d writes", writes)
	}
}

// A certificate with another kind of key is refused when the place is added.
func TestVCenterRefusesAnotherKeyWhenThePlaceIsAdded(t *testing.T) {
	w := newWorldWith(t, worldOptions{caRSA: true})
	issueVCenterCert(w, "ecdsa-p256", vcenterdouble.PNID)
	d := vcenterdouble.Start(t, w.clk)
	a := vcenter.New()
	installM21Adapter(w, a, vcenterdouble.PNID)
	kind := a.Manifest().Type
	c := w.admin()
	conn := id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{
		"name": "vCenter", "adapter": kind, "environment": "lab", "host": vcenterdouble.PNID, "port": d.Port,
		"pins": []string{d.FactoryPin()}, "token": d.Credential, "allowLoopback": true,
	}))
	consumer := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{
		"name": "vCenter", "adapter": kind, "connectionProfileId": conn, "environment": "lab",
	}))
	refusal := c.must(400, "POST", "/api/v1/consumers/"+consumer+"/bindings", map[string]any{"certificateId": w.certID, "kind": vcenter.KindMachineSSL})
	if message, _ := refusal["error"].(string); !strings.Contains(message, "need RSA keys of 2048 to 8192 bits") || strings.Contains(message, "terminal") {
		t.Fatalf("the refusal does not say what helps: %v", refusal)
	}
	if _, writes, _ := d.Counts(); writes != 0 {
		t.Fatalf("the refusal wrote the device: %d writes", writes)
	}
}

func TestVCenterInvalidCertificateRefusedAtPreview(t *testing.T) {
	for _, tc := range []struct {
		name, keyPolicy, dnsName, message string
		rsaCA                             bool
	}{
		{"ECDSA issuer", "rsa-3072", vcenterdouble.PNID, "must use RSA keys from 2048 to 8192 bits", false},
		{"wildcard without the explicit PNID SAN", "rsa-3072", "*.lab.example.test", "omits a DNS SAN from the served Machine SSL certificate", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorldWith(t, worldOptions{caRSA: tc.rsaCA})
			issueVCenterCert(w, tc.keyPolicy, tc.dnsName)
			d := vcenterdouble.Start(t, w.clk)
			d.AddTrust(t, w.ca.IssuerRootPEM)
			pairM21CertificateDevice(w, vcenter.New(), vcenterdouble.PNID, d.Port, d.FactoryPin(), d.Credential,
				adapters.Binding{Kind: vcenter.KindMachineSSL})
			refusal := w.admin().must(502, "POST", "/api/v1/consumers/"+w.consumerID+"/preview",
				map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
			if message, _ := refusal["error"].(string); !strings.Contains(message, tc.message) {
				t.Fatalf("preview did not explain the refusal: %v", refusal)
			}
			if _, writes, _ := d.Counts(); writes != 0 {
				t.Fatalf("preview wrote the device: %d writes", writes)
			}
		})
	}
}
