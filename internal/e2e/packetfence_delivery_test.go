package e2e_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/packetfence"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/packetfencedouble"
)

func packetFenceFixture(t *testing.T, environment string) (*world, *client, *packetfencedouble.Double) {
	t.Helper()
	w := newWorldWith(t, worldOptions{loopback: true})
	w.configure(options{noBinding: true})
	c := w.admin()
	w.certID = id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{
		"name": "PacketFence RSA", "names": []string{packetfencedouble.DNSName}, "environment": "lab",
		"caProfileId": w.caID, "dnsProfileId": w.dnsID, "keyPolicy": "rsa-3072",
	}))
	w.issue()
	w.drive()
	d := packetfencedouble.Start(t, w.clk, w.ca.IssuerRootPEM)
	networkTarget(w, packetfence.New(), d.Port, d.Credential, d.Pin, environment)
	return w, c, d
}

func TestPacketFenceAuthenticationAndProductionGate(t *testing.T) {
	w, c, d := packetFenceFixture(t, "production")
	base := "/api/v1/consumers/" + w.consumerID
	binding := w.bindKind(packetfence.KindRADIUS, nil, nil)
	w.refusedFor(c, "POST", base+"/redeploy", map[string]any{"bindingId": binding, "versionNumber": 1}, "deliver")
	if len(d.Writes()) != 0 {
		t.Fatal("PacketFence received a write before production approval")
	}
	d.SetFaults(packetfencedouble.Faults{RefuseAuth: true})
	status, _ := c.do("POST", "/api/v1/connection-profiles/"+w.connID+"/test-connection", nil, nil)
	if status == 204 || len(d.Writes()) != 0 {
		t.Fatalf("rejected PacketFence login was accepted: %d", status)
	}
}

func TestPacketFenceHTTPServesTheUploadedCertificate(t *testing.T) {
	w, c, d := packetFenceFixture(t, "lab")
	d.SetFaults(packetfencedouble.Faults{LoseUpload: true, RestartDrops: true})
	binding := w.bindKind(packetfence.KindHTTP, nil, []endpoint{{d.PortalPort, packetfencedouble.DNSName}})
	submitPacketFence(w, c, binding, 1)
	wakePacketFencePolls(t, w)
	w.drive()
	dep := w.deployment()
	w.expect(dep, "state", "succeeded")
	w.expect(w.places(dep)[packetfence.KindHTTP], "state", "verified")
	fp := w.fingerprint()
	if wire := w.probe(d.PortalPort); wire.ServedLeafFingerprint != fp || wire.PresentedCerts != 2 {
		t.Fatalf("portal did not present the uploaded bundle: %+v", wire)
	}
	if wire := w.probe(d.Port); wire.ServedLeafFingerprint != fp {
		t.Fatalf("API frontend did not reload its certificate: %+v", wire)
	}
	want := []string{"PUT /api/v1/config/certificate/http", "POST /api/v1/service/haproxy-portal/restart",
		"POST /api/v1/service/haproxy-admin/restart", "POST /api/v1/service/api-frontend/restart"}
	if got := d.Writes(); !slices.Equal(got, want) {
		t.Errorf("upload was repeated or service order changed: %v", got)
	}
}

func TestPacketFenceRADIUSStaysReadBackOnly(t *testing.T) {
	w, c, d := packetFenceFixture(t, "lab")
	w.approvePair(c, w.certID, w.consumerID, packetfence.KindRADIUS, nil)
	c.must(400, "POST", "/api/v1/consumers/"+w.consumerID+"/bindings", map[string]any{
		"certificateId": w.certID, "kind": packetfence.KindRADIUS,
		"endpoints": []map[string]any{{"host": packetfencedouble.Host, "port": d.PortalPort}},
	})
	binding := w.bindKind(packetfence.KindRADIUS, nil, nil)
	submitPacketFence(w, c, binding, 1)
	w.drive()
	dep := w.deployment()
	w.expect(dep, "state", "succeeded")
	w.expect(w.places(dep)[packetfence.KindRADIUS], "state", "bound")
	w.expect(w.places(dep)[packetfence.KindRADIUS], "verifiable", false)
	w.expect(w.places(dep)[packetfence.KindRADIUS], "readBackOnly", true)
	w.expect(w.places(dep)[packetfence.KindRADIUS], "configuredFingerprint", w.fingerprint())
	if d.Fingerprint(packetfence.KindRADIUS) != w.fingerprint() {
		t.Fatal("RADIUS did not select the delivered fingerprint")
	}
	want := []string{"PUT /api/v1/config/certificate/radius", "POST /api/v1/service/radiusd-auth/restart"}
	if got := d.Writes(); !slices.Equal(got, want) {
		t.Errorf("unexpected RADIUS writes: %v", got)
	}
}

func TestPacketFenceRedeployAppliesAlreadySelectedCertificate(t *testing.T) {
	w, c, d := packetFenceFixture(t, "lab")
	binding := w.bindKind(packetfence.KindRADIUS, nil, nil)
	submitPacketFence(w, c, binding, 1)
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
	d.ServeFactory("radiusd-auth")
	path := "/api/v1/consumers/" + w.consumerID
	body := map[string]any{"bindingId": binding, "versionNumber": 1}
	preview := c.must(200, "POST", path+"/preview", body)
	if preview["change"] != nil {
		t.Fatal("preview reported a replacement for the existing selection")
	}
	c.must(202, "POST", path+"/redeploy", body)
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
	want := []string{"PUT /api/v1/config/certificate/radius", "POST /api/v1/service/radiusd-auth/restart", "POST /api/v1/service/radiusd-auth/restart"}
	if d.ServingFingerprint("radiusd-auth") != w.fingerprint() || !slices.Equal(d.Writes(), want) {
		t.Fatal("redeploy did not restart with the existing RADIUS selection")
	}
}

func TestPacketFenceRequiresAcknowledgementWhenPreviousKeyIsUnavailable(t *testing.T) {
	w, c, d := packetFenceFixture(t, "lab")
	binding := w.bindKind(packetfence.KindRADIUS, nil, nil)
	base := "/api/v1/consumers/" + w.consumerID
	body := map[string]any{"bindingId": binding, "versionNumber": 1}
	c.must(202, "POST", base+"/redeploy", body)
	w.drive()
	failed := w.deploymentFor(w.consumerID)
	if failed.State != "needs_attention" || failed.FailureCode != "lossy_rollback_acknowledgement_required" || len(d.Writes()) != 0 {
		t.Fatalf("delivery without the acknowledgement reached the device or did not park\n%s", w.jobs())
	}
	submitPacketFence(w, c, binding, 1)
	w.drive()
	if dep := w.deploymentFor(w.consumerID); dep.State != "succeeded" || d.Fingerprint(packetfence.KindRADIUS) != w.fingerprint() {
		t.Fatalf("acknowledged delivery did not finish\n%s", w.jobs())
	}
}

func TestPacketFenceRefusesClusterDeliveryBeforeUpload(t *testing.T) {
	w, c, d := packetFenceFixture(t, "lab")
	binding := w.bindKind(packetfence.KindRADIUS, nil, nil)
	d.SetFaults(packetfencedouble.Faults{Cluster: true})
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": binding, "versionNumber": 1})
	w.drive()
	dep := w.deploymentFor(w.consumerID)
	if dep.State != "failed" || !strings.Contains(dep.LastError, "clustered delivery") || len(d.Writes()) != 0 {
		t.Fatalf("cluster write was not refused at planning\n%s", w.jobs())
	}
}

func TestPacketFenceUploadRefusesClusterAfterPlanning(t *testing.T) {
	for name, faults := range map[string]packetfencedouble.Faults{
		"cluster_config": {Cluster: true}, "server_list": {ClusterServers: true},
	} {
		t.Run(name, func(t *testing.T) {
			w, c, d := packetFenceFixture(t, "lab")
			binding := w.bindKind(packetfence.KindRADIUS, nil, nil)
			submitPacketFence(w, c, binding, 1)
			w.app.Engine.Crash = func(kind, step string, point engine.CrashPoint) bool {
				if kind == "deploy" && step == "plan" && point == engine.BeforeOutcome {
					d.SetFaults(faults)
				}
				return false
			}
			w.drive()
			dep := w.deploymentFor(w.consumerID)
			if dep.State != "failed" || !strings.Contains(dep.LastError, "clustered delivery") || len(d.Writes()) != 0 {
				t.Fatalf("cluster discovered after planning was allowed to write: %v\n%s", d.Writes(), w.jobs())
			}
		})
	}
}

func TestPacketFenceReconcilesDelayedRestartWithinWindow(t *testing.T) {
	for _, tt := range []struct {
		name  string
		polls int
	}{{"delayed", 8}, {"expired", 60}} {
		t.Run(tt.name, func(t *testing.T) {
			w, c, d := packetFenceFixture(t, "lab")
			binding := w.bindKind(packetfence.KindRADIUS, nil, nil)
			d.SetFaults(packetfencedouble.Faults{RestartDelay: tt.polls})
			submitPacketFence(w, c, binding, 1)
			wakePacketFencePolls(t, w)
			w.drive()
			dep := w.deploymentFor(w.consumerID)
			switch tt.name {
			case "delayed":
				if dep.State != "succeeded" || d.ServingFingerprint("radiusd-auth") != w.fingerprint() {
					t.Fatalf("delivery did not wait for the service to load the leaf\n%s", w.jobs())
				}
			case "expired":
				if dep.State != "needs_attention" || dep.FailureCode != "service_apply_unknown" || d.ServingFingerprint("radiusd-auth") != d.FactoryFP {
					t.Fatalf("expired restart did not park without claiming the leaf\n%s", w.jobs())
				}
			}
			want := []string{"PUT /api/v1/config/certificate/radius", "POST /api/v1/service/radiusd-auth/restart"}
			if !slices.Equal(d.Writes(), want) {
				t.Fatalf("restart was repeated: %v", d.Writes())
			}
		})
	}
}

func TestPacketFenceHTTPProbeMismatchRestoresRetainedCertificate(t *testing.T) {
	w, c, d := packetFenceFixture(t, "lab")
	binding := w.bindKind(packetfence.KindHTTP, nil, []endpoint{{d.PortalPort, packetfencedouble.DNSName}})
	submitPacketFence(w, c, binding, 1)
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
	old := w.fingerprint()
	d.SetFaults(packetfencedouble.Faults{StalePortal: true})
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	w.expect(w.deployment(), "state", "rolled_back")
	if got := d.Fingerprint(packetfence.KindHTTP); got != old {
		t.Errorf("configured fingerprint after rollback is %s, expected %s", got, old)
	}
	if wire := w.probe(d.Port); wire.ServedLeafFingerprint != old {
		t.Fatalf("restored API frontend did not reload the retained certificate: %+v", wire)
	}
	var uploads int
	for _, write := range d.Writes() {
		if write == "PUT /api/v1/config/certificate/http" {
			uploads++
		}
	}
	if uploads != 3 {
		t.Fatalf("initial delivery, renewed delivery and restore require three uploads, got %d", uploads)
	}
}

func wakePacketFencePolls(t *testing.T, w *world) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for t.Context().Err() == nil {
			if w.clk.Waiters() > 0 {
				w.clk.Advance(10 * time.Second)
			}
			_ = clock.Real().Sleep(t.Context(), 5*time.Millisecond)
		}
	}()
	t.Cleanup(func() { <-done })
}

func submitPacketFence(w *world, c *client, binding string, version int) {
	w.t.Helper()
	base := "/api/v1/consumers/" + w.consumerID
	body := map[string]any{"bindingId": binding, "versionNumber": version}
	preview := c.must(200, "POST", base+"/preview", body)
	if ack := preview["lossyRollbackAcknowledgements"]; ack != nil {
		body["lossyRollbackAcknowledgements"] = ack
	}
	c.must(202, "POST", base+"/redeploy", body)
}
