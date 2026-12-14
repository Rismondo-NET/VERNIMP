package vernimpconsole_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/vernimpconsole"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

type host struct {
	serves   map[string]bool
	held     map[string]bool
	selected map[string]string
	selects  int
}

func (h *host) Serves(n string) bool { return h.serves[n] }
func (h *host) Held(_ context.Context, fp string) (bool, error) {
	return h.held[fp], nil
}
func (h *host) Selected(_ context.Context, n string) (string, time.Time, error) {
	return h.selected[n], time.Time{}, nil
}
func (h *host) Select(_ context.Context, n, fp string) error {
	h.selects++
	if fp == "" {
		delete(h.selected, n)
	} else {
		h.selected[n] = fp
	}
	return nil
}

// epoch is the time the test certificates are valid around; nothing here reads a clock.
var epoch = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func leaf(t *testing.T, names ...string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: epoch.Add(-time.Hour), NotAfter: epoch.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func binding(name string) adapters.Binding {
	return adapters.Binding{Kind: vernimpconsole.KindName, Params: map[string]string{vernimpconsole.ParamName: name}}
}

func TestOnlyPlainLowerCaseNamesAreBindings(t *testing.T) {
	a := vernimpconsole.New()
	for name, ok := range map[string]bool{"console.example.org": true, "a.b.c": true, "Console.Example.org": false, "*.example.org": false,
		"192.168.203.28": false, "": false, "a b": false, "console.example.org.": false} {
		if err := a.CheckBinding(binding(name)); (err == nil) != ok {
			t.Errorf("%q: %v", name, err)
		}
	}
	if a.CheckBinding(adapters.Binding{Kind: "other", Params: map[string]string{"name": "a.example.org"}}) == nil {
		t.Error("another kind was accepted")
	}
	m := a.Manifest()
	if !m.Capabilities.InProcess || !m.Capabilities.ReceivesPrivateKey || !m.Capabilities.CanRollback {
		t.Errorf("capabilities: %+v", m.Capabilities)
	}
}

func TestAPlanRefusesANameTheConsoleDoesNotServeOrTheCertificateDoesNotCover(t *testing.T) {
	l := leaf(t, "console.example.org")
	fp := pki.Fingerprint(l)
	h := &host{serves: map[string]bool{"console.example.org": true, "other.example.org": true}, held: map[string]bool{fp: true}, selected: map[string]string{}}
	tgt := adapters.Target{External: h}
	req := adapters.Request{Fingerprint: fp, Bundle: pki.Bundle{Leaf: l}}
	a := vernimpconsole.New()

	plan, err := a.Plan(context.Background(), tgt, req, []adapters.Binding{binding("console.example.org")})
	if err != nil || len(plan.Places) != 1 || plan.Places[0].Replaces != vernimpconsole.InternalCA || !plan.ObjectExists {
		t.Fatalf("plan %+v %v", plan, err)
	}
	for name, code := range map[string]string{"unknown.example.org": vernimpconsole.CodeNameNotServed, "other.example.org": vernimpconsole.CodeNameMismatch} {
		h.serves["unknown.example.org"] = false
		_, err := a.Plan(context.Background(), tgt, req, []adapters.Binding{binding(name)})
		if err == nil || cause.Of(err).Code != code || remote.KindOf(err) != remote.Terminal {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := a.Plan(context.Background(), adapters.Target{}, req, nil); err == nil {
		t.Error("a plan without the console handle")
	}
}

func TestBindingAndRollbackOnlyChangeWhatThePlanReplaced(t *testing.T) {
	l := leaf(t, "console.example.org")
	fp := pki.Fingerprint(l)
	h := &host{serves: map[string]bool{"console.example.org": true}, held: map[string]bool{fp: true}, selected: map[string]string{}}
	tgt := adapters.Target{External: h}
	a := vernimpconsole.New()
	b := binding("console.example.org")
	ctx := context.Background()

	if err := a.Bind(ctx, tgt, b, adapters.Change{From: vernimpconsole.InternalCA, To: fp}); err != nil || h.selected["console.example.org"] != fp {
		t.Fatalf("bind: %v %v", err, h.selected)
	}
	st, err := a.ReadBack(ctx, tgt, fp, []adapters.Binding{b})
	if err != nil || st.Bindings[b.Key()][0] != fp || st.Fingerprints[b.Key()] != fp || !st.ObjectExists {
		t.Fatalf("read back %+v %v", st, err)
	}
	// Repeating is a no-op, not a second write.
	before := h.selects
	if err := a.Bind(ctx, tgt, b, adapters.Change{From: vernimpconsole.InternalCA, To: fp}); err != nil || h.selects != before {
		t.Errorf("a repeat wrote again: %v", err)
	}
	// Somebody selected another version since the plan: left as it is.
	h.selected["console.example.org"] = "someone-else"
	err = a.Bind(ctx, tgt, b, adapters.Change{From: vernimpconsole.InternalCA, To: fp})
	if remote.KindOf(err) != remote.Conflict || h.selected["console.example.org"] != "someone-else" {
		t.Errorf("a changed selection was overwritten: %v %v", err, h.selected)
	}
	// A version the server does not hold is not selected.
	h.selected["console.example.org"] = fp
	h.held[fp] = false
	if err := a.Bind(ctx, tgt, b, adapters.Change{From: fp, To: "ff"}); err == nil {
		t.Error("an unheld version was selected")
	}
	// Rollback puts the internal CA back, and a name the plan did not touch alone.
	h.held[fp] = true
	if err := a.Rollback(ctx, tgt, []adapters.Binding{b}, map[string]adapters.Change{b.Key(): {From: fp, To: vernimpconsole.InternalCA}}); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.selected["console.example.org"]; ok {
		t.Errorf("still selected: %v", h.selected)
	}
}
