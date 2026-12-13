package redfish

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/redfishdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestRedfishReplacementGuards(t *testing.T) {
	tests := []struct {
		name    string
		fault   redfishdouble.Faults
		alter   func(*adapters.Binding, *adapters.Request, *adapters.Change)
		kind    remote.Kind
		message string
	}{
		{name: "unauthorized", fault: redfishdouble.Faults{RejectAuth: true}, kind: remote.Unauthorized},
		{name: "rate limited", fault: redfishdouble.Faults{WriteStatus: http.StatusTooManyRequests}, kind: remote.RateLimited},
		{name: "algorithm rejected", fault: redfishdouble.Faults{RSAOnly: true}, kind: remote.Terminal},
		{name: "missing slot", fault: redfishdouble.Faults{Missing: true}, kind: remote.Conflict},
		{name: "unexpected action", fault: redfishdouble.Faults{ForeignAction: true}, kind: remote.Terminal},
		{name: "unsafe reset", fault: redfishdouble.Faults{UnsafeReset: true}, kind: remote.Terminal},
		{name: "several managers", fault: redfishdouble.Faults{SeveralManagers: true}, kind: remote.Conflict},
		{name: "several HTTPS certificates", fault: redfishdouble.Faults{SeveralCertificates: true}, kind: remote.Conflict},
		{name: "foreign certificate ID", fault: redfishdouble.Faults{ForeignCertificateID: true}, kind: remote.Conflict},
		{name: "enclosure manager", fault: redfishdouble.Faults{Enclosure: true}, kind: remote.Conflict},
		{name: "wrong manager", alter: func(b *adapters.Binding, _ *adapters.Request, _ *adapters.Change) { b.Params[ParamManager] = "other" }, kind: remote.Conflict},
		{name: "unsupported firmware", alter: func(b *adapters.Binding, _ *adapters.Request, _ *adapters.Change) {
			b.Params[OptionDevice] = "xclarity"
		}, kind: remote.Terminal},
		{name: "wrong endpoint", alter: func(_ *adapters.Binding, r *adapters.Request, _ *adapters.Change) { r.Endpoint.Port++ }, kind: remote.Conflict},
		{name: "wrong selection", alter: func(_ *adapters.Binding, r *adapters.Request, c *adapters.Change) { c.From = r.Fingerprint }, kind: remote.Conflict},
		{name: "wrong baseline fingerprint", alter: func(_ *adapters.Binding, r *adapters.Request, c *adapters.Change) { c.FromFingerprint = r.Fingerprint }, kind: remote.Conflict},
		{name: "wrong destination", alter: func(_ *adapters.Binding, _ *adapters.Request, c *adapters.Change) { c.To = c.From }, kind: remote.Terminal},
		{name: "wrong key", alter: func(_ *adapters.Binding, r *adapters.Request, _ *adapters.Change) {
			r.Key = vault.SecretString("invalid")
		}, kind: remote.Terminal},
		{name: "mismatched key", alter: func(_ *adapters.Binding, r *adapters.Request, _ *adapters.Change) {
			_, _, other := redfishDelivery(t, false)
			r.Key = other.Key
		}, kind: remote.Terminal, message: "private key does not match"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, target, req := redfishDelivery(t, true)
			b := testBinding("dmtf-reset")
			c := adapters.Change{From: d.Served(), To: req.Fingerprint}
			if tt.alter != nil {
				tt.alter(&b, &req, &c)
			}
			d.SetFaults(tt.fault)
			err := New().Upload(t.Context(), target, b, c, req)
			if err == nil || remote.KindOf(err) != tt.kind || !strings.Contains(err.Error(), tt.message) {
				t.Fatalf("want %s, got %v", tt.kind, err)
			}
			if _, writes, resets := d.Counts(); writes != 0 || resets != 0 {
				t.Fatalf("refusal changed the BMC, writes=%d resets=%d", writes, resets)
			}
		})
	}
}

func TestRedfishOEMImportAndDrift(t *testing.T) {
	d, target, req := redfishDelivery(t, false)
	b := testBinding("ilo")
	a := New()
	change := adapters.Change{From: d.Served(), To: req.Fingerprint}
	if err := a.Upload(t.Context(), target, b, change, req); err != nil {
		t.Fatal(err)
	}
	if done, err := a.Applied(t.Context(), target, b, change); !done || err != nil {
		t.Fatalf("OEM import did not activate: done=%t, %v", done, err)
	}
	if err := a.Upload(t.Context(), target, b, change, req); err != nil {
		t.Fatalf("reconciling the selected certificate: %v", err)
	}
	d.SetFaults(redfishdouble.Faults{Missing: true})
	st, err := a.ReadBack(t.Context(), target, req.Fingerprint, []adapters.Binding{b})
	if err != nil || st.Selects(b.Key(), change.To) || st.Fingerprints[b.Key()] != "" {
		t.Fatalf("missing certificate was not reported as drift: %+v %v", st, err)
	}
	if _, writes, resets := d.Counts(); writes != 1 || resets != 0 {
		t.Fatalf("unexpected OEM writes=%d resets=%d", writes, resets)
	}
}

func TestRedfishResetRequiresExpectedSelectionAndPeer(t *testing.T) {
	d, target, req := redfishDelivery(t, true)
	a, b := New(), testBinding("dmtf-reset")
	change := adapters.Change{From: d.Served(), To: req.Fingerprint}
	if err := a.Apply(t.Context(), target, b, change); err == nil {
		t.Fatal("reset allowed before the expected certificate was selected")
	}
	d.SetFaults(redfishdouble.Faults{LoseReplaceReply: true, KeepServingOld: true})
	if err := a.Upload(t.Context(), target, b, change, req); err == nil || remote.KindOf(err) != remote.Unknown {
		t.Fatalf("lost replacement should be unknown, got %v", err)
	}
	wrong := change
	wrong.From = wrong.To
	if err := a.Apply(t.Context(), target, b, wrong); err == nil {
		t.Fatal("reset allowed when the peer did not serve the expected previous leaf")
	}
	if err := a.Apply(t.Context(), target, testBinding("dmtf"), change); err == nil {
		t.Fatal("auto-activation profile did not wait for the firmware")
	}
	_, _, next := redfishDelivery(t, true)
	next.Endpoint = req.Endpoint
	if err := a.Upload(t.Context(), target, b, adapters.Change{From: req.Fingerprint, To: next.Fingerprint}, next); remote.KindOf(err) != remote.Conflict {
		t.Fatalf("BMC replaced a certificate while an unexpected peer was served: %v", err)
	}
	if _, writes, resets := d.Counts(); writes != 1 || resets != 0 {
		t.Fatalf("unexpected writes=%d resets=%d", writes, resets)
	}
	d.SetFaults(redfishdouble.Faults{NoResetAction: true})
	if err := a.Apply(t.Context(), target, b, change); err == nil || remote.KindOf(err) != remote.Conflict {
		t.Fatalf("vanished reset action was accepted: %v", err)
	}
	if _, _, resets := d.Counts(); resets != 0 {
		t.Fatal("sent a reset after the BMC stopped advertising that action")
	}
	d.SetFaults(redfishdouble.Faults{LoseResetReply: true, KeepServingOld: true})
	if err := a.Apply(t.Context(), target, b, change); err == nil || remote.KindOf(err) != remote.Unknown {
		t.Fatalf("lost reset should be unknown, got %v", err)
	}
	if done, err := a.Applied(t.Context(), target, b, change); done || err != nil {
		t.Fatalf("an unchanged HTTPS peer should leave apply unresolved: done=%t, %v", done, err)
	}
}

func TestRedfishRejectsInvalidIdentity(t *testing.T) {
	d, target, _ := redfishDelivery(t, false)
	for _, fault := range []redfishdouble.Faults{{InvalidIdentity: true}, {MissingManagersLink: true}} {
		d.SetFaults(fault)
		if id, err := New().Identity(t.Context(), target); id != "" || err == nil {
			t.Fatalf("accepted malformed service identity %q (%v)", id, err)
		}
	}
}

func TestRedfishTransportRefusesUnexpectedPOST(t *testing.T) {
	d, target, _ := redfishDelivery(t, true)
	c, err := connect(target)
	if err != nil {
		t.Fatal(err)
	}
	before, _, _ := d.Counts()
	c.profile, c.managerID = profiles["dmtf-reset"], redfishdouble.Manager
	if _, err := c.call(t.Context(), http.MethodPost,
		"/redfish/v1/Systems/1/Actions/ComputerSystem.Reset", nil, nil); err == nil {
		t.Fatal("sent a POST to an unapproved path")
	}
	if after, _, _ := d.Counts(); before != after {
		t.Fatal("refusal contacted the device")
	}
}

func TestRedfishCertificateTypeUsesAdvertisedFormats(t *testing.T) {
	for _, test := range []struct {
		chain bool
		want  string
		certs int
	}{{false, "PEM", 1}, {true, "PEMchain", 2}} {
		t.Run(test.want, func(t *testing.T) {
			d, target, req := redfishDelivery(t, false)
			_, _, issuer := redfishDelivery(t, false)
			req.Bundle.Chain = []*x509.Certificate{issuer.Bundle.Leaf}
			d.SetFaults(redfishdouble.Faults{PEMChain: test.chain})
			if err := New().Upload(t.Context(), target, testBinding("dmtf"), adapters.Change{From: d.Served(), To: req.Fingerprint}, req); err != nil {
				t.Fatal(err)
			}
			if kind, certs, keyFirst := d.ReplacementShape(); kind != test.want || certs != test.certs || keyFirst != test.chain {
				t.Fatalf("type=%s certificates=%d key-first=%t", kind, certs, keyFirst)
			}
		})
	}
}

func testBinding(profile string) adapters.Binding {
	return adapters.Binding{Kind: KindHTTPS, Params: map[string]string{ParamManager: redfishdouble.Manager, OptionDevice: profile}}
}

func TestRedfishEmptyResetTypeIsNeverAllowed(t *testing.T) {
	id := "BMC"
	m := manager{id: id, actions: map[string]action{"#Manager.Reset": {Target: managerPath(id) + resetSuffix}}}
	if m.allowsReset("") || !m.allowsReset("GracefulRestart") {
		t.Fatal("an advertised reset must have a nonempty configured type")
	}
}

func redfishDelivery(t *testing.T, explicitReset bool) (*redfishdouble.Double, adapters.Target, adapters.Request) {
	t.Helper()
	clk := clock.NewFake(clock.Real().Now())
	d := redfishdouble.Start(t, clk, explicitReset)
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := pki.RandomSerial()
	if err != nil {
		t.Fatal(err)
	}
	now := clk.Now()
	leaf := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Redfish test"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pemKey, err := pki.MarshalPKCS8(key)
	if err != nil {
		t.Fatal(err)
	}
	const host = "127.0.0.1"
	tlsCfg, err := netguard.DeviceTLS(host, []string{d.FactoryPin(), pki.SPKIFingerprint(leaf)}, "", clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	guard := &netguard.Guard{}
	target := adapters.Target{BaseURL: fmt.Sprintf("https://%s:%d", host, d.Port), Token: vault.SecretString(d.Credential), Now: clk.Now,
		HTTP: guard.Client(netguard.Policy{AllowLoopback: true, Hosts: []string{host}}, netguard.Options{TLS: tlsCfg, DisableKeepAlives: true})}
	request := adapters.Request{Fingerprint: pki.Fingerprint(leaf), Bundle: pki.Bundle{Leaf: leaf}, Key: pemKey,
		Endpoint: &adapters.Endpoint{Host: host, Port: d.Port, SNI: host}}
	return d, target, request
}
