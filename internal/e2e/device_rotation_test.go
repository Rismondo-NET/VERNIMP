package e2e_test

import (
	"crypto/x509"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/tlsprobe"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/graphdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/truenasdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// Check the CA separately from the deployment. Replaying a delivery or
// restoring a selection must never order another certificate.
func rotationVersion(w *world, number int, previous store.Version) store.Version {
	w.t.Helper()
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(w.t, err)
	if w.versionCount() != number || w.ca.Requests(pebbletest.PathNewOrder) != number || w.ca.Requests(pebbletest.PathFinalize) != number ||
		v.ID == previous.ID || v.Fingerprint == previous.Fingerprint || v.OrderID == previous.OrderID {
		w.t.Fatalf("expected %d independent issuances, got versions=%d orders=%d finalizations=%d\n%s",
			number, w.versionCount(), w.ca.Requests(pebbletest.PathNewOrder), w.ca.Requests(pebbletest.PathFinalize), w.jobs())
	}
	return v
}

// Match observations from this deployment and this operation. A previous
// successful deploy probe is never evidence of a successful rollback.
// Only the TrueNAS double uses its loopback IP as SNI. The wildcard
// certificate intentionally covers DNS names only.
func rotationProbe(w *world, dep store.Deployment, purpose, expected, served string, ports ...int) {
	w.t.Helper()
	obs, err := store.ListObservations(w.ctx, w.app.DB.SQL(), dep.ID)
	backupOK(w.t, err)
	places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), dep.ID)
	backupOK(w.t, err)
	for _, port := range ports {
		found := false
		for _, place := range places {
			for _, ep := range place.Endpoints {
				if ep.Port != port {
					continue
				}
				found = true
				var latest *store.Observation
				for i := range obs {
					o := &obs[i]
					if o.Purpose == purpose && o.BindingID == place.BindingID && o.Host == ep.Host && o.Port == ep.Port && o.SNI == ep.SNI {
						latest = o
					}
				}
				if latest == nil || latest.Error != "" || latest.Expected != expected || latest.ServedLeafFP != served ||
					latest.FingerprintMatch != (expected == served) || latest.ChainResult != tlsprobe.ChainOK ||
					latest.NameMatch != (ep.SNI != "127.0.0.1") {
					w.t.Fatalf("wrong latest %s TLS observation on port %d (match=%t, observations=%d)\n%s", purpose, port, expected == served, len(obs), w.jobs())
				}
			}
		}
		if !found {
			w.t.Fatalf("no deployment endpoint for port %d", port)
		}
	}
}

func rotationPlace(w *world, dep store.Deployment) store.DeploymentBinding {
	w.t.Helper()
	places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), dep.ID)
	backupOK(w.t, err)
	if len(places) != 1 {
		w.t.Fatalf("got %d places, want one\n%s", len(places), w.jobs())
	}
	return places[0]
}

func rotationVerified(w *world, dep store.Deployment, v store.Version, ports ...int) {
	w.t.Helper()
	if dep.VersionID != v.ID || dep.State != deploy.StateSucceeded || dep.Stage != "verified" || dep.Verified.IsZero() {
		w.t.Fatalf("wrong delivery or missing verification: %s/%s %s\n%s", dep.State, dep.Stage, dep.FailureCode, w.jobs())
	}
	rotationProbe(w, dep, "deploy", v.Fingerprint, v.Fingerprint, ports...)
}

func rotationRestored(w *world, dep store.Deployment, failed, old store.Version, ports ...int) {
	w.t.Helper()
	place := rotationPlace(w, dep)
	if dep.VersionID != failed.ID || dep.State != deploy.StateRolledBack || dep.RollbackJobID == "" || !dep.Verified.IsZero() ||
		place.State != store.BindRestored || place.ReplacesFingerprint != old.Fingerprint || place.ConfiguredFP != old.Fingerprint {
		w.t.Fatalf("previous selection was not restored: %s/%s %s, place=%s\n%s", dep.State, dep.Stage, dep.FailureCode, place.State, w.jobs())
	}
	rotationProbe(w, dep, "deploy", failed.Fingerprint, old.Fingerprint, ports...)
	rotationProbe(w, dep, "rollback", old.Fingerprint, old.Fingerprint, ports...)
	if rotationVersion(w, 3, old).ID != failed.ID {
		w.t.Fatal("rollback changed the issued version")
	}
}

func renewForRotation(w *world) {
	w.t.Helper()
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
}

func rotatedSCALE(t *testing.T) (*world, *truenasdouble.Double, store.Version, store.Version) {
	t.Helper()
	w, d := trueNASWorld(t, "truenas", true)
	c := w.admin()
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", approveProxmoxPlan(w, c, 1))
	w.drive()
	first := rotationVersion(w, 1, store.Version{})
	rotationVerified(w, w.deploymentFor(w.consumerID), first, d.Port)
	firstID := d.SelectedID()
	if firstID == 1 || d.CurrentFingerprint() != first.Fingerprint || !slices.Equal(w.connection().Pins, []string{d.CurrentPin()}) {
		t.Fatal("web UI did not leave its factory selection and pin")
	}

	d.SetFaults(truenasdouble.Faults{Outage: 6 * time.Second})
	renewForRotation(w)
	w.drive()
	second := rotationVersion(w, 2, first)
	dep := w.deploymentFor(w.consumerID)
	rotationVerified(w, dep, second, d.Port)
	secondID, secondPin := d.SelectedID(), d.CurrentPin()
	place := rotationPlace(w, dep)
	if place.ReplacesFingerprint != first.Fingerprint || place.ConfiguredFP != second.Fingerprint || secondID == firstID ||
		d.CurrentFingerprint() != second.Fingerprint || !slices.Equal(w.connection().Pins, []string{secondPin}) || d.Counts().Outages == 0 {
		t.Fatalf("renewal did not switch the selection and pin across the outage: %+v", d.Counts())
	}

	return w, d, first, second
}

func TestTrueNASSCALEManagedRotation(t *testing.T) {
	w, d, _, second := rotatedSCALE(t)
	secondID, secondPin := d.SelectedID(), d.CurrentPin()
	// The restart accepted the new selection but kept serving version two.
	d.SetFaults(truenasdouble.Faults{KeepServing: true})
	renewForRotation(w)
	w.drive()
	third := rotationVersion(w, 3, second)
	rotationRestored(w, w.deploymentFor(w.consumerID), third, second, d.Port)
	if n := d.Counts(); n.Imports != 3 || n.Selects != 4 || n.Restarts != 3 || d.CertificateCount() != 4 ||
		d.SelectedID() != secondID || d.CurrentFingerprint() != second.Fingerprint || !slices.Contains(w.connection().Pins, secondPin) {
		t.Fatalf("expected re-selection of version two without another import or restart: %+v", n)
	}
}

func TestTrueNASSCALEManualReturnToVerifiedVersion(t *testing.T) {
	w, d, first, second := rotatedSCALE(t)
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": w.bindingID})
	w.drive()
	dep := w.deploymentFor(w.consumerID)
	if n := d.Counts(); dep.VersionID != second.ID || dep.State != deploy.StateRolledBack || d.CurrentFingerprint() != first.Fingerprint ||
		rotationPlace(w, dep).ConfiguredFP != first.Fingerprint || !slices.Contains(w.connection().Pins, d.CurrentPin()) ||
		n.Imports != 2 || n.Selects != 3 || n.Restarts != 3 || rotationVersion(w, 2, first).ID != second.ID {
		t.Fatalf("manual rollback did not reactivate the first web UI certificate: %+v\n%s", n, w.jobs())
	}
	rotationProbe(w, dep, "rollback", first.Fingerprint, first.Fingerprint, d.Port)
}

func TestFortiOSManagedRotation(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.setPolicy(true)
	w.issue()
	w.drive()
	first := rotationVersion(w, 1, store.Version{})
	rotationVerified(w, w.deploymentFor(w.consumerID), first, w.dev.Port, w.dev.ServicePort)
	if w.dev.Bound() != fortios.ObjectName(first.Fingerprint) {
		t.Fatal("first management object was not selected")
	}
	renewForRotation(w)
	w.drive()
	second := rotationVersion(w, 2, first)
	dep := w.deploymentFor(w.consumerID)
	rotationVerified(w, dep, second, w.dev.Port, w.dev.ServicePort)
	pins := w.connection().Pins
	if w.dev.Bound() != fortios.ObjectName(second.Fingerprint) || rotationPlace(w, dep).ReplacesFingerprint != first.Fingerprint || len(pins) != 1 {
		t.Fatal("renewal did not replace the first management object")
	}

	w.dev.SetFaults(fortiosdouble.Faults{StaleListeners: true})
	renewForRotation(w)
	w.drive()
	third := rotationVersion(w, 3, second)
	rotationRestored(w, w.deploymentFor(w.consumerID), third, second, w.dev.Port, w.dev.ServicePort)
	if w.dev.Bound() != fortios.ObjectName(second.Fingerprint) || !slices.Contains(w.connection().Pins, pins[0]) ||
		w.dev.Calls(fortiosdouble.CallImport) != 3 || w.dev.Calls(fortiosdouble.CallBind) != 4 || w.dev.Calls(fortiosdouble.CallDelete) != 0 {
		t.Fatal("rollback must select the retained management object and keep its pin")
	}
}

func rotatedWorker(t *testing.T, w *workerDelivery, existingNTDS string) (store.Version, store.Version) {
	t.Helper()
	w.issue()
	w.run(w.ended)
	first := rotationVersion(w.world, 1, store.Version{})
	initial := w.dep()
	rotationVerified(w.world, initial, first, w.probePort)
	place := rotationPlace(w.world, initial)
	if place.ConfiguredFP != first.Fingerprint || place.ReplacesFingerprint == "" ||
		(existingNTDS != "" && place.ReplacesFingerprint != existingNTDS) {
		t.Fatal("first delivery did not replace the existing selection")
	}

	renewForRotation(w.world)
	w.run(func() bool { return w.dep().ID != initial.ID && w.ended() })
	second := rotationVersion(w.world, 2, first)
	current := w.dep()
	rotationVerified(w.world, current, second, w.probePort)
	place = rotationPlace(w.world, current)
	if place.ReplacesFingerprint != first.Fingerprint || place.ConfiguredFP != second.Fingerprint || !w.worker.Stored(second.Fingerprint) {
		t.Fatal("second delivery did not select the new managed leaf")
	}

	return first, second
}

func staleWorkerRenewal(w *workerDelivery, second store.Version) store.Version {
	w.t.Helper()
	current := w.dep()
	w.worker.Faults.StaleTLS = true
	renewForRotation(w.world)
	w.run(func() bool { return w.dep().ID != current.ID && w.ended() })
	return rotationVersion(w.world, 3, second)
}

func checkWorkerReturn(w *workerDelivery, third, second store.Version) {
	w.t.Helper()
	rotationRestored(w.world, w.dep(), third, second, w.probePort)
	if w.worker.Writes[workerchan.ImportPFX] != 3 || w.worker.Writes[workerchan.Bind] != 4 {
		w.t.Fatalf("expected rollback to rebind the retained version, writes=%v", w.worker.Writes)
	}
}

// Seeding the NTDS selection alone does not establish that the old leaf
// was live. Observe it before the first order, without using system roots.
func servingLDAPS(t *testing.T) *rotation {
	t.Helper()
	r := rotSetup(t, false)
	probe := tlsprobe.Prober{Now: r.clk.Now}
	dial := r.app.Deployer.Guard.Dialer(netguard.Policy{
		AllowLoopback: true, PrivateOnly: true, ExactIP: r.resolver.addr, Hosts: []string{rotDC},
	})
	old := probe.Probe(r.ctx, dial, tlsprobe.Request{
		Host: rotDC, Port: r.probePort, SNI: rotDC, Expected: r.x, Roots: x509.NewCertPool(),
	})
	if !old.FingerprintMatch || !old.NameMatch || old.ServedLeafFingerprint != r.x || old.ChainResult != tlsprobe.ChainUntrusted {
		t.Fatalf("expected the existing controller leaf from a separate test issuer: match=%t name=%t trust=%s", old.FingerprintMatch, old.NameMatch, old.ChainResult)
	}
	return r
}

func TestLDAPSManagedRotation(t *testing.T) {
	r := servingLDAPS(t)
	before := r.resolver.asked.Load()
	r.setPolicy(true)
	_, second := rotatedWorker(t, r.workerDelivery, r.x)
	third := staleWorkerRenewal(r.workerDelivery, second)
	checkWorkerReturn(r.workerDelivery, third, second)
	r.noFirstSetup()
	if r.resolver.asked.Load() <= before || r.resolver.other.Load() != 0 {
		t.Fatal("expected probes only through the enrolled controller name")
	}
}

func TestLDAPSManualReturnToVerifiedVersion(t *testing.T) {
	r := servingLDAPS(t)
	first, second := rotatedWorker(t, r.workerDelivery, r.x)
	r.admin().must(202, "POST", "/api/v1/consumers/"+r.consumer+"/rollback", map[string]any{"bindingId": r.binding})
	r.run(func() bool { return r.dep().State == deploy.StateRolledBack })
	d := r.dep()
	if d.VersionID != second.ID || rotationPlace(r.world, d).ConfiguredFP != first.Fingerprint ||
		r.worker.Writes[workerchan.ImportPFX] != 2 || r.worker.Writes[workerchan.Bind] != 3 || rotationVersion(r.world, 2, first).ID != second.ID {
		t.Fatalf("expected a rebind to the first managed NTDS leaf: writes=%v\n%s", r.worker.Writes, r.jobs())
	}
	rotationProbe(r.world, d, "rollback", first.Fingerprint, first.Fingerprint, r.probePort)
	r.noFirstSetup()
}

func TestRDGatewayManagedRotation(t *testing.T) {
	w := workerSetup(t, false)
	w.setPolicy(true)
	_, second := rotatedWorker(t, w, "")
	third := staleWorkerRenewal(w, second)
	// RD Gateway deliberately waits for an operator when TLS still
	// presents the previous leaf despite a confirmed binding change.
	d := w.dep()
	if d.State != engine.JobNeedsAttention || d.Stage != "bound" || d.FailureCode != cause.GatewayRestartNeeded ||
		d.RollbackJobID != "" || rotationPlace(w.world, d).ConfiguredFP != third.Fingerprint || w.worker.Writes[workerchan.Bind] != 3 {
		t.Fatalf("unexpected gateway state %s/%s %s\n%s", d.State, d.Stage, d.FailureCode, w.jobs())
	}
	rotationProbe(w.world, d, "deploy", third.Fingerprint, second.Fingerprint, w.probePort)
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumer+"/rollback", map[string]any{"bindingId": w.binding})
	w.run(func() bool { return w.dep().State == deploy.StateRolledBack })

	checkWorkerReturn(w, third, second)
}

func TestEntraAppProxyManagedRotation(t *testing.T) {
	w, c, d, _, consumer := entraDeliveryFixture(t, graphdouble.Options{Delay: 30 * time.Second}, 0)
	app := d.Apps[0]
	submitEntraDelivery(w, c, consumer)
	driveEntraJobs(w)
	first := rotationVersion(w, 1, store.Version{})
	initial := w.deploymentFor(consumer)
	rotationVerified(w, initial, first, 443)
	if d.Thumbprint(app.ID) != initial.ObjectName {
		t.Fatal("first Graph selection is missing")
	}

	renewForRotation(w)
	driveEntraJobs(w)
	second := rotationVersion(w, 2, first)
	d.FailPatchFor(app.ID, true)
	c.must(202, "POST", "/api/v1/consumers/"+consumer+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 2})
	driveEntraJobs(w)
	denied := w.deploymentFor(consumer)
	if attempts, uploads, _, _ := d.Counts(); denied.VersionID != second.ID || denied.FailureCode != "application_certificate_permission_denied" ||
		denied.RollbackJobID != "" || !denied.Verified.IsZero() || attempts != 2 || uploads != 1 || d.Thumbprint(app.ID) != initial.ObjectName {
		t.Fatalf("denied upload changed the selection or was replayed: %d attempts, %d uploads\n%s", attempts, uploads, w.jobs())
	}

	d.FailPatchFor("", true)
	c.must(202, "POST", "/api/v1/deployments/"+denied.ID+"/retry", nil)
	driveEntraJobs(w)
	current := w.deploymentFor(consumer)
	rotationVerified(w, current, second, 443)
	if current.ObjectName == initial.ObjectName || d.Thumbprint(app.ID) != current.ObjectName {
		t.Fatal("Graph did not select the renewed certificate")
	}
	// The initial propagation mismatch must precede the verified reading.
	history, err := store.ListObservations(w.ctx, w.app.DB.SQL(), current.ID)
	backupOK(w.t, err)
	place := rotationPlace(w, current)
	if !slices.ContainsFunc(history, func(o store.Observation) bool {
		return o.BindingID == place.BindingID && o.Purpose == "deploy" && o.Port == 443 &&
			slices.Contains(place.Endpoints, store.Endpoint{Host: o.Host, Port: o.Port, SNI: o.SNI}) &&
			o.Error == "" && o.Expected == second.Fingerprint && o.ServedLeafFP == first.Fingerprint &&
			!o.FingerprintMatch && o.ChainResult == tlsprobe.ChainOK && o.NameMatch
	}) {
		t.Fatal("no record of the previous certificate during propagation")
	}

	cloudRollback(w, c, consumer)
	driveEntraJobs(w)
	dep := w.deploymentFor(consumer)
	if attempts, uploads, _, _ := d.Counts(); dep.ID != current.ID || dep.State != deploy.StateRolledBack || d.Thumbprint(app.ID) != initial.ObjectName ||
		attempts != 4 || uploads != 3 || rotationVersion(w, 2, first).ID != second.ID {
		t.Fatalf("expected one upload of the retained version: attempts=%d uploads=%d\n%s", attempts, uploads, w.jobs())
	}
	rotationProbe(w, dep, "rollback", first.Fingerprint, first.Fingerprint, 443)
}
