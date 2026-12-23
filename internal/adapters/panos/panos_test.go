package panos

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/panosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestBindingPathsAreFixed(t *testing.T) {
	a := New()
	for _, kind := range []string{KindTLSProfile, KindManagementProfile, KindInboundInspection} {
		params := map[string]string{"name": "office", "vsys": "vsys1"}
		if kind != KindInboundInspection {
			delete(params, "vsys")
		}
		if err := a.CheckBinding(binding(kind, params)); err != nil {
			t.Fatal(err)
		}
		params["name"] = "office']/../../config"
		if err := a.CheckBinding(binding(kind, params)); err == nil {
			t.Fatal("an unsafe XPath parameter was accepted")
		}
	}
}

func TestPANOSCandidateSubtreeScope(t *testing.T) {
	tests := []struct{ label, path, owner, history string }{
		{"field", "/certificate", "alice", "alice"},
		{"mixed history", "/certificate", "vernimp", "vernimp,alice"},
		{"profile entry", "", "alice", "alice"},
		{"profile child", "/protocol-settings", "alice", "alice"},
		{"profile container", profilesPath, "alice", "alice"},
		{"certificate private key", "key", "alice", "alice"},
	}
	for _, tt := range tests {
		t.Run(tt.label, func(t *testing.T) {
			d, target, req := testFirewall(t)
			ctx, a := t.Context(), New()
			b := binding(KindTLSProfile, map[string]string{"name": panosdouble.Portal})
			l, _ := locate(b)
			name, _ := objectName(req)
			path := l.entry + tt.path
			switch tt.path {
			case profilesPath:
				path = tt.path
			case "key":
				path = certPath(name) + "/private-key"
			}
			d.SetJournalEntry(path, tt.owner, tt.history)
			_, err := a.Plan(ctx, target, req, []adapters.Binding{b})
			expectScopeRefusal(t, d, err, 0, 0)
			d.SetJournalEntry(path, "", "")
			if err := a.Import(ctx, target, req, name); err != nil {
				t.Fatal(err)
			}
			change := adapters.Change{From: panosdouble.Factory, To: name}
			if err := a.Bind(ctx, target, b, change); err != nil {
				t.Fatal(err)
			}
			if _, err := a.ReadBack(ctx, target, name, []adapters.Binding{b}); err != nil {
				t.Fatal(err)
			}
			d.SetJournalEntry(path, tt.owner, tt.history)
			_, err = a.ReadBack(ctx, target, name, []adapters.Binding{b})
			expectScopeRefusal(t, d, err, 1, 1)
			_, err = a.CaptureApply(ctx, target, b, change)
			expectScopeRefusal(t, d, err, 1, 1)
		})
	}
}

func expectScopeRefusal(t *testing.T, d *panosdouble.Double, err error, imports, edits int) {
	t.Helper()
	if why := cause.Of(err); why.Code != cause.PANOSCandidateScope ||
		d.Count("import") != imports || d.Count("edit") != edits || d.Count("commit") != 0 {
		t.Fatalf("scope refusal = %v, import/edit/commit = %d/%d/%d", err, d.Count("import"), d.Count("edit"), d.Count("commit"))
	}
}

func testFirewall(t *testing.T) (*panosdouble.Double, adapters.Target, adapters.Request) {
	t.Helper()
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	d := panosdouble.Start(t, clk)
	cfg, err := netguard.DeviceTLS("127.0.0.1", []string{d.Pin}, "", clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	var guard netguard.Guard
	target := adapters.Target{
		BaseURL: fmt.Sprintf("https://127.0.0.1:%d", d.Port),
		HTTP:    guard.Client(netguard.Policy{AllowLoopback: true, PrivateOnly: true}, netguard.Options{TLS: cfg}),
		Token:   vault.SecretString(d.Credential), Now: clk.Now,
		Sleep: func(ctx context.Context, d time.Duration) error { clk.Advance(d); return ctx.Err() },
	}
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"lab.example.test"},
		NotBefore: clk.Now().Add(-time.Hour), NotAfter: clk.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := pki.MarshalPKCS8(key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keyPEM.Zero)
	return d, target, adapters.Request{Key: keyPEM, Fingerprint: pki.Fingerprint(leaf), Bundle: pki.Bundle{Leaf: leaf}}
}

func TestPANOSImportRefusesForeignNameAndBadKey(t *testing.T) {
	d, target, r := testFirewall(t)
	a := New()
	name, err := a.Stage(t.Context(), target, r)
	if err != nil {
		t.Fatal(err)
	}
	badName := "vernimp-00000000000000000000"
	if err := a.Import(t.Context(), target, r, badName); remote.KindOf(err) != remote.Terminal {
		t.Fatal("foreign name accepted")
	}
	r.Key = vault.SecretString("invalid")
	if err := a.Import(t.Context(), target, r, name); err == nil || err.Error() != "terminal: invalid PAN-OS import key" || d.Count("import") != 0 {
		t.Fatal("invalid key reached the import")
	}
}

func TestPANOSImportRefusesOccupiedNameWithDifferentLeaf(t *testing.T) {
	d, target, r := testFirewall(t)
	a := New()
	name, err := objectName(r)
	if err != nil {
		t.Fatal(err)
	}
	d.OccupyCertificateName(name)
	if err := a.Import(t.Context(), target, r, name); err == nil || err.Error() != "conflict: PAN-OS versioned name already holds a different leaf" || d.Count("import") != 0 {
		t.Fatal("PAN-OS import did not reject a name collision", err)
	}
}

func TestPANOSCandidateWriteIsIdempotentAndApplyPolls(t *testing.T) {
	d, target, r := testFirewall(t)
	a := New()
	ctx := t.Context()
	b := binding(KindInboundInspection, map[string]string{"name": panosdouble.Inbound, "vsys": "vsys1"})
	if _, err := a.CaptureApply(ctx, target, b, adapters.Change{To: panosdouble.Factory}); remote.KindOf(err) != remote.Conflict {
		t.Fatal("apply evidence was recorded without a candidate change")
	}
	plan, err := a.Plan(ctx, target, r, []adapters.Binding{b})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Import(ctx, target, r, plan.ObjectName); err != nil {
		t.Fatal(err)
	}
	if err := a.Import(ctx, target, r, plan.ObjectName); err != nil || d.Count("import") != 1 {
		t.Fatal("existing version was imported twice", err)
	}
	c := adapters.Change{From: plan.Places[0].Replaces, To: plan.ObjectName}
	bad := c
	bad.From = "unexpected"
	if err := a.Bind(ctx, target, b, bad); remote.KindOf(err) != remote.Conflict || d.Count("edit") != 0 {
		t.Fatal("binding CAS failed")
	}
	if err := a.Bind(ctx, target, b, c); err != nil {
		t.Fatal(err)
	}
	if err := a.Bind(ctx, target, b, c); err != nil || d.Count("edit") != 1 {
		t.Fatal("existing selection was written twice", err)
	}
	if err := a.Apply(ctx, target, b, c); remote.KindOf(err) != remote.Conflict || d.Count("commit") != 0 {
		t.Fatal("commit was sent without journal evidence")
	}
	c.ApplyEvidence, err = a.CaptureApply(ctx, target, b, c)
	if err != nil {
		t.Fatal(err)
	}
	d.SetFaults(panosdouble.Faults{AsyncPoll: true})
	if err := a.Apply(ctx, target, b, c); err != nil {
		t.Fatal(err)
	}
	if active, err := a.Applied(ctx, target, b, c); err != nil || !active || d.Count("commit") != 1 {
		t.Fatalf("commit read-back = %v, %v, commits = %d", active, err, d.Count("commit"))
	}
	if err := a.Apply(ctx, target, b, c); err != nil || d.Count("commit") != 1 {
		t.Fatal("the already active selection caused a second commit", err)
	}
	d.SetFaults(panosdouble.Faults{ForeignJob: true})
	if active, err := a.Applied(ctx, target, b, c); err == nil || active {
		t.Fatal("another administrator's commit job confirmed the apply")
	}
}

func TestPANOSSaysThatARuleIsMissing(t *testing.T) {
	_, target, r := testFirewall(t)
	b := binding(KindInboundInspection, map[string]string{"name": "gone", "vsys": "vsys1"})
	_, err := New().Plan(t.Context(), target, r, []adapters.Binding{b})
	if e, ok := remote.As(err); !ok || !e.Missing {
		t.Fatalf("a place the device does not have: %v", err)
	}
}
