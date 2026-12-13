package truenas

import (
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/truenasdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func target(t *testing.T) (*truenasdouble.Double, adapters.Target, adapters.Request) {
	t.Helper()
	clk := clock.Real()
	d := truenasdouble.Start(t, clk)
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"truenas.example.test"}, NotBefore: clk.Now().Add(-time.Hour), NotAfter: clk.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pem, err := pki.MarshalPKCS8(key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pem.Zero)
	cfg, err := netguard.DeviceTLS(d.Host, []string{d.FactoryPin(), pki.SPKIFingerprint(leaf)}, "", clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	var guard netguard.Guard
	http := guard.Client(netguard.Policy{AllowLoopback: true, PrivateOnly: true}, netguard.Options{TLS: cfg, DisableKeepAlives: true})
	return d, adapters.Target{BaseURL: "https://" + d.Address(), HTTP: http, Token: vault.SecretString(d.Credential), Now: clk.Now}, adapters.Request{Bundle: pki.Bundle{Leaf: leaf}, Key: pem, Fingerprint: pki.Fingerprint(leaf)}
}

func TestWebUIRequiresAnExactApprovedPlaceAndIdentity(t *testing.T) {
	for _, a := range []*Adapter{New(), NewCore()} {
		t.Run(a.Manifest().Type, func(t *testing.T) {
			d, device, r := target(t)
			ctx := t.Context()
			for _, b := range []adapters.Binding{{Kind: "other"}, {Kind: WebUI, Params: map[string]string{"url": "other"}}} {
				if _, err := a.Plan(ctx, device, r, []adapters.Binding{b}); remote.KindOf(err) != remote.Terminal {
					t.Fatal("unexpected binding accepted")
				}
			}
			for _, suffix := range []string{"/", "?other", "#other", "/api/current"} {
				v := device
				v.BaseURL += suffix
				if _, err := a.Identity(ctx, v); remote.KindOf(err) != remote.Terminal {
					t.Fatal("accepted non-origin")
				}
			}
			if d.Counts().Reads != 0 {
				t.Fatal("read an invalid target")
			}
			bad := device
			bad.Token = vault.SecretString("incorrect-test-credential")
			if _, err := a.Identity(ctx, bad); remote.KindOf(err) != remote.Unauthorized || strings.Contains(err.Error(), "incorrect-test-credential") {
				t.Fatal("credential refusal was not safe")
			}
			if got, err := a.Identity(ctx, device); err != nil || got != "truenas-"+d.HostID {
				t.Fatalf("host identity: %v", err)
			}
			name := "vernimp_" + r.Fingerprint
			d.SetFaults(truenasdouble.Faults{OccupiedName: name})
			if _, err := a.Stage(ctx, device, r); remote.KindOf(err) != remote.Conflict {
				t.Fatal("accepted a collision")
			}
			if err := a.Import(ctx, device, r, name); remote.KindOf(err) != remote.Conflict {
				t.Fatal("import over collision")
			}
			d.SetFaults(truenasdouble.Faults{ImportPending: true})
			if err := a.Import(ctx, device, r, name); remote.KindOf(err) != remote.Retryable {
				t.Fatal("repeated an unsettled import")
			}
			if n := d.Counts(); n.Imports+n.Selects+n.Restarts != 0 {
				t.Fatal("unexpected write")
			}
		})
	}
}

func TestWebUIPlanAndRetainedRollback(t *testing.T) {
	for _, a := range []*Adapter{New(), NewCore()} {
		t.Run(a.Manifest().Type, func(t *testing.T) {
			d, device, r := target(t)
			ctx := t.Context()
			b := adapters.Binding{Kind: WebUI}
			bs := []adapters.Binding{b}
			p, err := a.Plan(ctx, device, r, bs)
			if err != nil || p.ObjectExists || len(p.Places) != 1 || p.Places[0].ReplacesFingerprint != d.FactoryFingerprint() || p.Places[0].Endpoint.Port != d.Port {
				t.Fatalf("bad preview: %v", err)
			}
			for range 2 {
				if err := a.Import(ctx, device, r, p.ObjectName); err != nil {
					t.Fatal(err)
				}
			}
			missing := r
			missing.Bundle.Chain = []*x509.Certificate{r.Bundle.Leaf}
			if ok, err := a.ChainPresent(ctx, device, missing); err != nil || ok {
				t.Fatal("did not detect missing chain")
			}
			forward := adapters.Change{From: p.Places[0].Replaces, To: p.ObjectName}
			stale := forward
			stale.FromFingerprint = r.Fingerprint
			if err := a.Bind(ctx, device, b, stale); remote.KindOf(err) != remote.Conflict {
				t.Fatal("superseded baseline accepted")
			}
			if err := a.Bind(ctx, device, b, forward); err != nil {
				t.Fatal(err)
			}
			if ok, err := a.Applied(ctx, device, b, forward); err != nil || ok {
				t.Fatal("saved setting mistaken for active certificate")
			}
			if err := a.Apply(ctx, device, b, forward); err != nil {
				t.Fatal(err)
			}
			if d.CurrentFingerprint() != r.Fingerprint {
				t.Fatal("UI did not switch")
			}
			if err := a.Apply(ctx, device, b, forward); err != nil {
				t.Fatal(err)
			}
			back := adapters.Change{From: forward.To, To: forward.From}
			if err := a.Rollback(ctx, device, bs, map[string]adapters.Change{WebUI: back}); err != nil {
				t.Fatal(err)
			}
			if err := a.Apply(ctx, device, b, back); err != nil {
				t.Fatal(err)
			}
			if n := d.Counts(); n.Imports != 1 || n.Selects != 2 || n.Restarts != 2 || d.CurrentFingerprint() != d.FactoryFingerprint() {
				t.Fatalf("unsafe repeat or rollback: %+v", n)
			}
		})
	}
}
