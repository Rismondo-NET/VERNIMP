package vcenter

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
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/vcenterdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestVCenterReplacementGuards(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		fault   vcenterdouble.Faults
		alter   func(*adapters.Request, *adapters.Change)
		kind    remote.Kind
		message string
	}{
		{name: "unauthorized", fault: vcenterdouble.Faults{RejectAuth: true}, kind: remote.Unauthorized},
		{name: "rate limited", fault: vcenterdouble.Faults{WriteStatus: http.StatusTooManyRequests}, kind: remote.RateLimited},
		{name: "key type refused by vCenter", fault: vcenterdouble.Faults{WriteStatus: http.StatusBadRequest}, kind: remote.Terminal},
		{name: "disappeared", fault: vcenterdouble.Faults{Missing: true}, kind: remote.Conflict},
		{name: "wrong endpoint", alter: func(r *adapters.Request, _ *adapters.Change) { r.Endpoint.Port++ }, kind: remote.Conflict},
		{name: "wrong baseline", alter: func(r *adapters.Request, c *adapters.Change) { c.From = r.Fingerprint }, kind: remote.Conflict},
		{name: "wrong baseline fingerprint", alter: func(r *adapters.Request, c *adapters.Change) { c.FromFingerprint = r.Fingerprint }, kind: remote.Conflict},
		{name: "wrong destination", alter: func(_ *adapters.Request, c *adapters.Change) { c.To = c.From }, kind: remote.Terminal},
		{name: "wrong key", alter: func(r *adapters.Request, _ *adapters.Change) { r.Key = vault.NewSecret([]byte("invalid")) }, kind: remote.Terminal},
		{name: "mismatched key", alter: func(r *adapters.Request, _ *adapters.Change) {
			_, _, other := vcenterDelivery(t)
			r.Key = other.Key
		}, kind: remote.Terminal, message: "private key does not match"},
		{name: "new issuer with no root", alter: func(r *adapters.Request, _ *adapters.Change) { r.Bundle.Chain = nil }, kind: remote.Terminal},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, target, req := vcenterDelivery(t)
			change := adapters.Change{From: d.Served(), To: req.Fingerprint}
			if tt.alter != nil {
				tt.alter(&req, &change)
			}
			d.SetFaults(tt.fault)
			err := New().Upload(t.Context(), target, adapters.Binding{Kind: KindMachineSSL}, change, req)
			if err == nil || remote.KindOf(err) != tt.kind || !strings.Contains(err.Error(), tt.message) {
				t.Fatalf("want %s, got %v", tt.kind, err)
			}
			if _, writes, roots := d.Counts(); writes != 0 || roots != 0 {
				t.Fatalf("refusal changed the device, writes=%d roots=%d", writes, roots)
			}
		})
	}
}

func TestVCenterRootInstallationAndActivationReadBack(t *testing.T) {
	t.Parallel()
	d, target, req := vcenterDelivery(t)
	change := adapters.Change{From: d.Served(), To: req.Fingerprint}
	a, b := New(), adapters.Binding{Kind: KindMachineSSL}
	if plan, err := a.Plan(t.Context(), target, req, []adapters.Binding{b}); err != nil || len(plan.Changes) != 2 {
		t.Fatalf("preview did not show the root addition: %v, %v", plan.Changes, err)
	}
	d.SetFaults(vcenterdouble.Faults{KeepServingOld: true, LoseReply: true})
	if err := a.Upload(t.Context(), target, b, change, req); err == nil || remote.KindOf(err) != remote.Unknown {
		t.Fatalf("lost response should be unknown, got %v", err)
	}
	st, err := a.ReadBack(t.Context(), target, req.Fingerprint, []adapters.Binding{b})
	if err != nil || !st.Selects(b.Key(), change.To) || st.Fingerprints[b.Key()] != change.To {
		t.Fatalf("configured certificate was not reconciled: %+v %v", st, err)
	}
	if done, err := a.Applied(t.Context(), target, b, change); err != nil || done {
		t.Fatalf("old served leaf must leave apply unresolved: done=%t, %v", done, err)
	}
	if err := a.Apply(t.Context(), target, b, change); remote.KindOf(err) != remote.Unknown || err == nil {
		t.Fatalf("unobserved activation should be unknown: %v", err)
	}
	if err := a.Upload(t.Context(), target, b, change, req); err != nil {
		t.Fatalf("reconciling the selected certificate: %v", err)
	}
	_, _, next := vcenterDelivery(t)
	next.Endpoint = req.Endpoint
	if err := a.Upload(t.Context(), target, b, adapters.Change{From: req.Fingerprint, To: next.Fingerprint}, next); remote.KindOf(err) != remote.Conflict {
		t.Fatalf("vCenter replaced a certificate while an unexpected peer was served: %v", err)
	}
	if _, writes, roots := d.Counts(); writes != 1 || roots != 1 || d.Served() != change.From {
		t.Fatalf("expected one replacement, one root and an unchanged peer, writes=%d roots=%d", writes, roots)
	}
	d.SetFaults(vcenterdouble.Faults{Missing: true})
	st, err = a.ReadBack(t.Context(), target, req.Fingerprint, []adapters.Binding{b})
	if err != nil || st.Selects(b.Key(), change.To) || st.Fingerprints[b.Key()] != "" {
		t.Fatalf("disappeared certificate was not reported as drift: %+v %v", st, err)
	}
}

func TestVCenterRejectsInvalidIdentity(t *testing.T) {
	t.Parallel()
	d, target, _ := vcenterDelivery(t)
	for _, fault := range []vcenterdouble.Faults{{InvalidIdentity: true}, {HostAgent: true}} {
		d.SetFaults(fault)
		if id, err := New().Identity(t.Context(), target); id != "" || err == nil {
			t.Fatalf("accepted malformed instance identity %q (%v)", id, err)
		}
	}
}

func TestVCenterPreviewRefusesWrongManagementHostname(t *testing.T) {
	t.Parallel()
	d, target, req := vcenterDelivery(t)
	req.Bundle.Leaf.IPAddresses = nil
	if _, err := New().Plan(t.Context(), target, req, []adapters.Binding{{Kind: KindMachineSSL}}); cause.Of(err).Code != cause.VCenterNamesMissing {
		t.Fatalf("wrong management address was accepted: %v", err)
	}
	if _, writes, _ := d.Counts(); writes != 0 {
		t.Fatal("preview changed the appliance")
	}
}

func TestVCenterApplyRefusesChangedVECS(t *testing.T) {
	t.Parallel()
	d, target, req := vcenterDelivery(t)
	a, b := New(), adapters.Binding{Kind: KindMachineSSL}
	change := adapters.Change{From: d.Served(), To: req.Fingerprint}
	if err := a.Upload(t.Context(), target, b, change, req); err != nil {
		t.Fatal(err)
	}
	// HTTPS still has the expected leaf, but the configured selection changed.
	d.SetFaults(vcenterdouble.Faults{ChangedVECS: true})
	if done, err := a.Applied(t.Context(), target, b, change); done || err == nil || remote.KindOf(err) != remote.Conflict {
		t.Fatalf("changed VECS selection was accepted: %t %v", done, err)
	}
}

func TestVCenterAcceptsBothTrustedRootEncodings(t *testing.T) {
	t.Parallel()
	for _, pem := range []bool{false, true} {
		t.Run(fmt.Sprint(pem), func(t *testing.T) {
			d, target, req := vcenterDelivery(t)
			d.AddTrust(t, string(pki.EncodeCertificatesPEM(req.Bundle.Chain...)))
			req.Bundle.Chain = nil
			d.SetFaults(vcenterdouble.Faults{PEMRoots: pem})
			if plan, err := New().Plan(t.Context(), target, req, []adapters.Binding{{Kind: KindMachineSSL}}); err != nil || len(plan.Changes) != 1 {
				t.Fatalf("preview failed to recognize the existing trusted root: %v, %v", plan.Changes, err)
			}
		})
	}
}

func TestVCenterTransportRefusesUnexpectedPUT(t *testing.T) {
	t.Parallel()
	d, target, _ := vcenterDelivery(t)
	c, err := connect(target)
	if err != nil {
		t.Fatal(err)
	}
	before, _, _ := d.Counts()
	if _, err := c.call(t.Context(), http.MethodPut, tlsPath+"/other", nil, nil); err == nil {
		t.Fatal("sent a PUT to an unapproved path")
	}
	if after, _, _ := d.Counts(); before != after {
		t.Fatal("refusal contacted the device")
	}
}

func TestVCenterMissingBindingPlan(t *testing.T) {
	t.Parallel()
	d, target, req := vcenterDelivery(t)
	d.SetFaults(vcenterdouble.Faults{Missing: true})
	_, err := New().Plan(t.Context(), target, req, []adapters.Binding{{Kind: KindMachineSSL}})
	if e, _ := remote.As(err); cause.Of(err).Code != cause.VCenterMachineSSLMissing || !e.Missing {
		t.Fatalf("missing Machine SSL certificate: %v", err)
	}
}

func vcenterDelivery(t *testing.T) (*vcenterdouble.Double, adapters.Target, adapters.Request) {
	t.Helper()
	clk := clock.NewFake(clock.Real().Now())
	d := vcenterdouble.Start(t, clk)
	rootKey, err := pki.GenerateKey(pki.RSA3072)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := pki.GenerateKey(pki.RSA3072)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := pki.RandomSerial()
	if err != nil {
		t.Fatal(err)
	}
	now := clk.Now()
	root := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "test issuer"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, rootKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err = x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	serial, err = pki.RandomSerial()
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: serial, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, DNSNames: []string{vcenterdouble.PNID},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, root, leafKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err = x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := pki.MarshalPKCS8(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	const host = "127.0.0.1"
	tlsCfg, err := netguard.DeviceTLS(host, []string{d.FactoryPin(), pki.SPKIFingerprint(leaf)}, "", clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	guard := &netguard.Guard{}
	target := adapters.Target{BaseURL: fmt.Sprintf("https://%s:%d", host, d.Port), Token: vault.NewSecret([]byte(d.Credential)), Now: clk.Now,
		HTTP: guard.Client(netguard.Policy{AllowLoopback: true, Hosts: []string{host}}, netguard.Options{TLS: tlsCfg, DisableKeepAlives: true})}
	request := adapters.Request{Fingerprint: pki.Fingerprint(leaf), Bundle: pki.Bundle{Leaf: leaf, Chain: []*x509.Certificate{root}}, Key: key,
		Endpoint: &adapters.Endpoint{Host: host, Port: d.Port, SNI: host}}
	return d, target, request
}
