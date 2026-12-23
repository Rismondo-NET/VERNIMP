package proxmox_test

import (
	"crypto/x509"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/proxmox"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/proxmoxdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func target(t *testing.T, d *proxmoxdouble.Double, clk clock.Clock, timeout time.Duration) adapters.Target {
	t.Helper()
	tlsCfg, err := netguard.DeviceTLS(d.Host, []string{d.CurrentPin()}, "", clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	g := &netguard.Guard{}
	return adapters.Target{BaseURL: "https://" + d.Address(), Token: vault.SecretString(d.Credential), Now: clk.Now, Sleep: clk.Sleep,
		HTTP: g.Client(netguard.Policy{AllowLoopback: true, PrivateOnly: true}, netguard.Options{TLS: tlsCfg, Timeout: timeout})}
}

func TestInventoryAndIdentity(t *testing.T) {
	for _, tt := range []struct {
		a               adapters.AtomicBindingAdapter
		p               proxmoxdouble.Product
		identity        string
		objects, places int
	}{
		{proxmox.NewVE(), proxmoxdouble.VE, "pve/cluster/cluster-a/node-01/1", 2, 2},
		{proxmox.NewBackup(), proxmoxdouble.Backup, "proxmox-backup/node-01", 1, 1},
		{proxmox.NewMail(), proxmoxdouble.Mail, "proxmox-mail/node-01", 2, 2},
	} {
		t.Run(string(tt.p), func(t *testing.T) {
			clk := clock.Real()
			d := proxmoxdouble.Start(t, clk, tt.p)
			d.SetForeign(t)
			tg := target(t, d, clk, time.Second)
			id, err := tt.a.Identity(t.Context(), tg)
			if err != nil || id != tt.identity {
				t.Fatalf("device identity = %q, err = %v", id, err)
			}
			inv, err := tt.a.Inventory(t.Context(), tg)
			if err != nil || len(inv.Objects) != tt.objects || len(inv.Places) != tt.places {
				t.Fatalf("inventory rows = %d, places = %d, err = %v", len(inv.Objects), len(inv.Places), err)
			}
			if !inv.Places[0].Managed || inv.Places[0].Thumbprint != d.CurrentFingerprint() || inv.Places[0].NotAfter.IsZero() {
				t.Fatal("local certificate metadata missing")
			}
			for _, object := range inv.Objects {
				if object.Name != object.Fingerprint {
					t.Fatal("inventory did not name the certificate by its fingerprint")
				}
			}
			b := adapters.Binding{Kind: tt.a.Manifest().BindingKinds[0].Kind, Params: map[string]string{"node": d.Node}}
			req := d.NewDelivery(t)
			gone := adapters.Binding{Kind: b.Kind, Params: map[string]string{"node": "gone"}}
			_, err = tt.a.Plan(t.Context(), tg, req, []adapters.Binding{gone})
			if e, ok := remote.As(err); !ok || !e.Missing {
				t.Fatalf("a node this device is not: %v", err)
			}
			plan, err := tt.a.Plan(t.Context(), tg, req, []adapters.Binding{b})
			if err != nil {
				t.Fatal(err)
			}
			state, err := tt.a.ReadBack(t.Context(), tg, req.Fingerprint, []adapters.Binding{b})
			if err != nil {
				t.Fatal(err)
			}
			current := []string{d.CurrentFingerprint()}
			if !slices.Equal(inv.Bindings[b.Key()], current) || !slices.Equal(plan.Places[0].Current, current) ||
				!slices.Equal(state.Bindings[b.Key()], current) {
				t.Fatal("inventory, plan and read-back disagree on the canonical selection name")
			}
			if tt.places > 1 {
				b := adapters.Binding{Kind: tt.a.Manifest().BindingKinds[0].Kind, Params: map[string]string{"node": "node-peer"}}
				if _, err := tt.a.ReadBack(t.Context(), tg, "", []adapters.Binding{b}); remote.KindOf(err) != remote.Conflict {
					t.Fatalf("cluster peer passed the local binding check: %v", err)
				}
			}
		})
	}
}

func TestStandaloneVEIdentity(t *testing.T) {
	clk := clock.Real()
	d := proxmoxdouble.Start(t, clk, proxmoxdouble.VE)
	d.SetCluster("")
	a := proxmox.NewVE()
	tg := target(t, d, clk, time.Second)
	got, err := a.Identity(t.Context(), tg)
	if want := "pve/standalone/" + d.Node + "/0"; err != nil || got != want {
		t.Fatalf("standalone identity = %q, want %q: %v", got, want, err)
	}
	inv, err := a.Inventory(t.Context(), tg)
	if err != nil || len(inv.Places) != 1 || inv.Places[0].Name != d.Node || !inv.Places[0].Managed {
		t.Fatalf("inventory did not identify one local standalone node: %+v, %v", inv.Places, err)
	}
}

func TestVEPlanRefusesNativeACMERenewal(t *testing.T) {
	for _, tt := range []struct {
		name        string
		config      map[string]any
		status      int
		want        remote.Kind
		wantMessage string
	}{
		{name: "indexed domain", config: map[string]any{"acmedomain4": "domain=local.example.test,plugin=example"}, want: remote.Conflict, wantMessage: "Remove its ACME domains"},
		{name: "legacy domains", config: map[string]any{"acme": "account=example,domains=local.example.test;other.example.test"}, want: remote.Conflict, wantMessage: "Remove its ACME domains"},
		{name: "account only", config: map[string]any{"acme": "account=example", "description": "ACME domains are managed externally"}},
		{name: "config privilege refused", status: http.StatusForbidden, want: remote.Unauthorized, wantMessage: "HTTP 403"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			clk := clock.Real()
			d := proxmoxdouble.Start(t, clk, proxmoxdouble.VE)
			d.SetNodeConfig(tt.config)
			d.SetFaults(proxmoxdouble.Faults{ConfigStatus: tt.status})
			a := proxmox.NewVE()
			tg := target(t, d, clk, time.Second)
			b := adapters.Binding{Kind: proxmox.KindVE, Params: map[string]string{"node": d.Node}}
			plan, err := a.Plan(t.Context(), tg, d.NewDelivery(t), []adapters.Binding{b})
			if tt.wantMessage == "" {
				if err != nil || len(plan.Places) != 1 {
					t.Fatalf("planning with only an account should succeed: %v", err)
				}
			} else if err == nil || remote.KindOf(err) != tt.want || !strings.Contains(err.Error(), tt.wantMessage) ||
				strings.Contains(err.Error(), "local.example.test") || len(plan.Places) != 0 {
				t.Fatalf("expected a refusal to plan with a safe cause: %v", err)
			}
			if d.Counts().Uploads != 0 || d.Counts().Deletes != 0 {
				t.Fatal("reading ACME configuration wrote to the node")
			}
		})
	}
}

func TestVEUploadRefusesACMEEnabledAfterPlanning(t *testing.T) {
	clk := clock.Real()
	d := proxmoxdouble.Start(t, clk, proxmoxdouble.VE)
	a := proxmox.NewVE()
	tg := target(t, d, clk, time.Second)
	b := adapters.Binding{Kind: proxmox.KindVE, Params: map[string]string{"node": d.Node}}
	req := d.NewDelivery(t)
	plan, err := a.Plan(t.Context(), tg, req, []adapters.Binding{b})
	if err != nil {
		t.Fatal(err)
	}
	d.SetNodeConfig(map[string]any{"acmedomain0": "domain=local.example.test"})
	err = a.Upload(t.Context(), tg, b, adapters.Change{From: plan.Places[0].Replaces, To: req.Fingerprint}, req)
	if remote.KindOf(err) != remote.Conflict || d.Counts().Uploads != 0 {
		t.Fatalf("ACME enabled after planning did not prevent upload: uploads=%d, err=%v", d.Counts().Uploads, err)
	}
}

func TestReadBackAndInventoryExplainAnUntrustedManagementCertificate(t *testing.T) {
	clk := clock.Real()
	d := proxmoxdouble.Start(t, clk, proxmoxdouble.VE)
	a := proxmox.NewVE()
	tg := target(t, d, clk, time.Second)
	b := adapters.Binding{Kind: proxmox.KindVE, Params: map[string]string{"node": d.Node}}
	expected := d.FactoryFingerprint()
	d.SetForeign(t)
	_, readErr := a.ReadBack(t.Context(), tg, expected, []adapters.Binding{b})
	_, inventoryErr := a.Inventory(t.Context(), tg)
	for _, err := range []error{readErr, inventoryErr} {
		if err == nil || !strings.Contains(err.Error(), "re-pin under approval") ||
			cause.Of(err).Code != cause.DeviceUnreachable {
			t.Fatalf("untrusted management certificate did not produce safe recovery guidance: %v", err)
		}
	}
	if d.Counts().Reads != 0 || d.Counts().Uploads != 0 || d.Counts().Deletes != 0 {
		t.Fatal("the untrusted certificate passed management TLS verification")
	}
}

func TestInventoryReportsUnexpectedServedFingerprint(t *testing.T) {
	clk := clock.Real()
	d := proxmoxdouble.Start(t, clk, proxmoxdouble.VE)
	d.SetForeign(t)
	served := d.CurrentFingerprint()
	d.SetFaults(proxmoxdouble.Faults{ServePrevious: true})
	a := proxmox.NewVE()
	tg := target(t, d, clk, time.Second)
	b := adapters.Binding{Kind: proxmox.KindVE, Params: map[string]string{"node": d.Node}}
	req := d.NewDelivery(t)
	if err := a.Upload(t.Context(), tg, b, adapters.Change{From: served, To: req.Fingerprint}, req); err != nil {
		t.Fatal(err)
	}
	inv, err := a.Inventory(t.Context(), tg)
	if err != nil {
		t.Fatal(err)
	}
	found := inv.Places[0].Cause
	if found == nil || found.Code != cause.ServedOtherCertificate || found.Evidence["servedFingerprint"] != served ||
		found.Evidence["configuredFingerprint"] != req.Fingerprint || found.Evidence["factoryFingerprint"] != d.FactoryFingerprint() {
		t.Fatalf("inventory did not report the served, configured and factory fingerprints: %+v", found)
	}
}

func TestFactoryRestoreRefusesChangedFactory(t *testing.T) {
	clk := clock.Real()
	d := proxmoxdouble.Start(t, clk, proxmoxdouble.VE)
	d.SetForeign(t)
	a := proxmox.NewVE()
	tg := target(t, d, clk, time.Second)
	b := adapters.Binding{Kind: proxmox.KindVE, Params: map[string]string{"node": d.Node}}
	plan, err := a.Plan(t.Context(), tg, d.NewDelivery(t), []adapters.Binding{b})
	if err != nil {
		t.Fatal(err)
	}
	place := plan.Places[0]
	factory := *place.Factory
	leaf, err := x509.ParseCertificate(factory.DER)
	if err != nil {
		t.Fatal(err)
	}
	factory.NotAfter = leaf.NotAfter
	d.RotateFactory(t)
	err = a.RestoreFactory(t.Context(), tg, b, adapters.Change{From: place.Replaces, To: factory.Selection}, factory)
	if remote.KindOf(err) != remote.Conflict || d.Counts().Deletes != 0 || d.CurrentFingerprint() != place.Replaces {
		t.Fatalf("changed factory certificate did not prevent deleting the active certificate: deletes=%d, err=%v", d.Counts().Deletes, err)
	}
}

func TestUploadRefusesChangedSelectionWithRetainedPrevious(t *testing.T) {
	clk := clock.Real()
	d := proxmoxdouble.Start(t, clk, proxmoxdouble.VE)
	a := proxmox.NewVE()
	b := adapters.Binding{Kind: proxmox.KindVE, Params: map[string]string{"node": d.Node}}
	old := d.NewDelivery(t)
	start := adapters.Change{From: d.FactoryFingerprint(), To: old.Fingerprint}
	if err := a.Upload(t.Context(), target(t, d, clk, time.Second), b, start, old); err != nil {
		t.Fatal(err)
	}
	req := d.NewDelivery(t)
	change := adapters.Change{From: old.Fingerprint, To: req.Fingerprint}
	d.SetForeign(t)
	concurrent := d.CurrentFingerprint()
	err := a.Upload(t.Context(), target(t, d, clk, time.Second), b, change, req)
	if remote.KindOf(err) != remote.Conflict || d.Counts().Uploads != 1 || d.CurrentFingerprint() != concurrent {
		t.Fatalf("outside change was overwritten: uploads=%d, err=%v", d.Counts().Uploads, err)
	}
}

func TestUploadAlreadySelectedIsASuccessfulNoOp(t *testing.T) {
	clk := clock.Real()
	d := proxmoxdouble.Start(t, clk, proxmoxdouble.VE)
	a := proxmox.NewVE()
	b := adapters.Binding{Kind: proxmox.KindVE, Params: map[string]string{"node": d.Node}}
	req := d.NewDelivery(t)
	change := adapters.Change{From: d.FactoryFingerprint(), To: req.Fingerprint}
	if err := a.Upload(t.Context(), target(t, d, clk, time.Second), b, change, req); err != nil {
		t.Fatal(err)
	}
	err := a.Upload(t.Context(), target(t, d, clk, time.Second), b, change, req)
	if err != nil || d.Counts().Uploads != 1 {
		t.Fatalf("already-selected upload did not succeed without rewriting: uploads=%d, err=%v", d.Counts().Uploads, err)
	}
}

func TestRefusedCredentialsAndSlowReads(t *testing.T) {
	clk := clock.Real()
	d := proxmoxdouble.Start(t, clk, proxmoxdouble.Mail)
	a := proxmox.NewMail()
	tg := target(t, d, clk, time.Second)
	d.SetFaults(proxmoxdouble.Faults{RejectAuth: true})
	_, err := a.Identity(t.Context(), tg)
	if remote.KindOf(err) != remote.Unauthorized || strings.Contains(err.Error(), d.Credential) {
		t.Fatal("credential refusal leaked authentication data or was misclassified")
	}
	d.SetFaults(proxmoxdouble.Faults{Slow: time.Hour})
	ctx, cancel := clock.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if _, err := a.Identity(ctx, tg); remote.KindOf(err) != remote.Retryable {
		t.Fatalf("cancelled slow read was misclassified: %v", err)
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTransportErrorsAndRedirectsNeverExposeCredentials(t *testing.T) {
	a := proxmox.NewVE()
	credential := "operator@pve!api=echo-fixture"
	calls := 0
	tg := adapters.Target{BaseURL: "https://node.test:8006", Token: vault.SecretString(credential), Now: clock.Real().Now,
		HTTP: &http.Client{Transport: roundTripper(func(req *http.Request) (*http.Response, error) {
			calls++
			if calls == 1 {
				return &http.Response{StatusCode: 307, Header: http.Header{"Location": {"https://foreign.test/?credential=" + credential}}}, nil
			}
			return nil, errors.New("transport contained " + credential)
		})}}
	if _, err := a.Identity(t.Context(), tg); err == nil || calls != 1 || strings.Contains(err.Error(), credential) {
		t.Fatal("redirect was followed or reflected")
	}
	if _, err := a.Identity(t.Context(), tg); err == nil || calls != 2 || strings.Contains(err.Error(), credential) {
		t.Fatal("transport error exposed a credential")
	}
}

func TestInvalidBundleDoesNotWrite(t *testing.T) {
	clk := clock.Real()
	d := proxmoxdouble.Start(t, clk, proxmoxdouble.VE)
	a := proxmox.NewVE()
	tg := target(t, d, clk, time.Second)
	b := adapters.Binding{Kind: proxmox.KindVE, Params: map[string]string{"node": d.Node}}
	req := adapters.Request{Fingerprint: d.FactoryFingerprint(), Bundle: pki.Bundle{}}
	if err := a.Upload(t.Context(), tg, b, adapters.Change{From: d.FactoryFingerprint(), To: req.Fingerprint}, req); remote.KindOf(err) != remote.Terminal {
		t.Fatal("an incomplete certificate bundle reached a write")
	}
	if d.Counts().Uploads != 0 {
		t.Fatal("an incomplete certificate was written")
	}
}
