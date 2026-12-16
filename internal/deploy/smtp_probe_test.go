package deploy

import (
	"net/netip"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/tlsprobe"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
)

func TestSMTPBindingAdmissionAndProbePolicy(t *testing.T) {
	t.Parallel()
	a := hostagent.New()
	c := store.ConnectionProfile{Adapter: a.Manifest().Type, Environment: store.EnvLab}
	d := Deployer{Guard: &netguard.Guard{}}
	b := adapters.Binding{Kind: "generic_unit", Params: map[string]string{
		"unit": "postfix.service", "option.probe_protocol": "smtp_starttls",
		"fullchain_path": "/tls/mail.pem", "key_path": "/tls/mail.key",
	}}
	ep := store.Endpoint{Host: "127.0.0.1", Port: 25, SNI: "mail.example.test"}
	policy, protocol, err := d.bindingProbe(c, a, b, ep)
	if err != nil || protocol != "smtp_starttls" || policy.Check(ep.Host, netip.MustParseAddr(ep.Host)) == nil {
		t.Fatal("SMTP should retain the original address restrictions")
	}
	ep.Port = 465
	if _, err := d.BindingProbePolicy(c, a, b, ep); err == nil {
		t.Fatal("endpoint update to implicit TLS allowed")
	}
	k, _ := a.Manifest().BindingKind(b.Kind)
	if got := d.probe(t.Context(), subject{conn: c, adapter: a}, ep, "", k, b.Params); got.Error == "" || got.ChainResult != tlsprobe.ChainUnreachable {
		t.Fatal("invalid stored port reached the prober")
	}
}

// Use the OS-selected ephemeral port of the loopback double. The production
// adapter's port restriction is covered independently above.
type smtpTestAdapter struct{ adapters.Adapter }

func (smtpTestAdapter) ProbeProtocol(b adapters.Binding, port int) (string, error) {
	return b.Params["option.probe_protocol"], nil
}

func TestSMTPDeploymentProbeUsesSelectedProtocol(t *testing.T) {
	t.Parallel()
	clk := clock.Real()
	server := notifydouble.StartSMTP(t, clk.Now(), notifydouble.SMTPOptions{Mode: "starttls"})
	d := Deployer{Guard: &netguard.Guard{}, Prober: &tlsprobe.Prober{Now: clk.Now}}
	devices, err := netguard.ParseAddressList([]string{server.Host})
	if err != nil {
		t.Fatal(err)
	}
	d.Environments.LabDevices = devices
	s := subject{conn: store.ConnectionProfile{Environment: store.EnvLab, AllowLoopback: true},
		adapter: smtpTestAdapter{hostagent.New()}, ca: store.CAProfile{IssuerRootsPEM: server.Roots}}
	ep := store.Endpoint{Host: server.Host, Port: server.Port, SNI: "other.example.test"}
	k := adapters.BindingKind{Kind: "generic_unit"}
	certs, err := pki.ParseCertificatesPEM([]byte(server.Roots))
	if err != nil {
		t.Fatal(err)
	}
	fp := pki.Fingerprint(certs[0])
	if got := d.probe(t.Context(), s, ep, fp, k, nil); got.Error == "" || got.FingerprintMatch {
		t.Fatal("implicit SMTP detection")
	}
	got := d.probe(t.Context(), s, ep, fp, k, map[string]string{"option.probe_protocol": "smtp_starttls"})
	if got.Error != "" || !got.FingerprintMatch || got.ChainResult != tlsprobe.ChainOK || got.NameMatch {
		t.Fatalf("check TLS identity, chain and fingerprint separately: %+v", got)
	}
}
