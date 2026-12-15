package hostagent

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func ldaps(dc string) adapters.Binding {
	return adapters.Binding{Kind: workerchan.LDAPSBinding, Params: map[string]string{"dc_fqdn": dc}}
}

func parkedCode(t *testing.T, err error) (string, map[string]any) {
	t.Helper()
	var parked *engine.Parked
	if !errors.As(err, &parked) {
		t.Fatalf("want a parked refusal, got %v", err)
	}
	return parked.Code, parked.Evidence
}

func TestLDAPSNamesOnlyTheEnrolledDomainController(t *testing.T) {
	t.Parallel()
	a := New()
	for _, tc := range []struct {
		name, target, want string
	}{
		{"same host", "dc01.corp.example", ""},
		{"case and root dot", "DC01.Corp.Example.", ""},
		{"unknown host proves nothing", "", ""},
		{"another controller", "dc02.corp.example", cause.LDAPSHostMismatch},
		{"short enrolled name", "dc01", cause.LDAPSHostNameUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := a.CheckPlaceNames(ldaps("dc01.corp.example"), tc.target, nil)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			code, ev := parkedCode(t, err)
			if code != tc.want || ev["dcFqdn"] != "dc01.corp.example" || ev["enrolledHost"] != tc.target {
				t.Fatalf("code %q evidence %v", code, ev)
			}
		})
	}
}

func TestLDAPSCertificateNeedsTheExactControllerName(t *testing.T) {
	t.Parallel()
	a := New()
	for _, tc := range []struct {
		name     string
		names    []string
		want     string
		wildcard bool
	}{
		{"exact, other case", []string{"DC01.corp.example"}, "", false},
		{"wildcard and exact", []string{"*.corp.example", "dc01.corp.example"}, "", false},
		{"names unknown", nil, "", false},
		{"wildcard only", []string{"*.corp.example"}, cause.LDAPSCertificateName, true},
		{"another host", []string{"dc02.corp.example"}, cause.LDAPSCertificateName, false},
		{"wildcard of another zone", []string{"*.example"}, cause.LDAPSCertificateName, false},
		{"no names at all", []string{}, cause.LDAPSCertificateName, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := a.CheckPlaceNames(ldaps("dc01.corp.example"), "", tc.names)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			code, ev := parkedCode(t, err)
			if code != tc.want || ev["wildcardOnly"] != tc.wildcard || !reflect.DeepEqual(ev["certificateNames"], tc.names) {
				t.Fatalf("code %q evidence %v", code, ev)
			}
		})
	}
}

func TestPlaceNamesLeaveOtherKindsAlone(t *testing.T) {
	t.Parallel()
	a := New()
	for _, b := range []adapters.Binding{
		{Kind: "iis", Params: map[string]string{"site": "Default Web Site", "ip": "*", "port": "443", "hostname": "other.example"}},
		{Kind: "rdgw", Params: map[string]string{}},
		{Kind: workerchan.WindowsStoreBinding, Params: map[string]string{}},
		{Kind: workerchan.WinRMHTTPSBinding, Params: map[string]string{"address": "*"}},
	} {
		if err := a.CheckPlaceNames(b, "host.example", []string{"*.unrelated.example"}); err != nil {
			t.Fatalf("%s: %v", b.Kind, err)
		}
	}
}

func TestLeafNamesFollowsWindowsNameSelection(t *testing.T) {
	t.Parallel()
	withSAN := &x509.Certificate{Subject: pkix.Name{CommonName: "cn.corp.example"}, DNSNames: []string{"*.corp.example", "dc01.corp.example"}}
	if got := adapters.LeafNames(withSAN); !reflect.DeepEqual(got, withSAN.DNSNames) {
		t.Fatalf("with DNS names: %v", got)
	}
	cnOnly := &x509.Certificate{Subject: pkix.Name{CommonName: "dc01.corp.example"}}
	if got := adapters.LeafNames(cnOnly); !reflect.DeepEqual(got, []string{"dc01.corp.example"}) {
		t.Fatalf("common name only: %v", got)
	}
	if got := adapters.LeafNames(nil); got != nil {
		t.Fatalf("no leaf: %v", got)
	}
}

// countingHost answers as an enrolled Windows host and counts every worker
// operation the adapter sends.
type countingHost struct {
	hostname string
	calls    []string
}

func (h *countingHost) Call(_ context.Context, _ string, op workerchan.Operation) (json.RawMessage, error) {
	h.calls = append(h.calls, op.Kind)
	return json.RawMessage(`{}`), nil
}

func (h *countingHost) OutboundHost(context.Context, string) (workerchan.Host, error) {
	return workerchan.Host{ID: "wh", Hostname: h.hostname, State: "active", AgentVersion: "1.4.0"}, nil
}

// A refused LDAPS pairing stops before the inventory: the host is not asked
// anything, and no import that carries the private key can follow.
func TestPlanRefusesAMismatchedLDAPSPairingBeforeAskingTheHost(t *testing.T) {
	t.Parallel()
	leaf := func(names ...string) adapters.Request {
		return adapters.Request{Fingerprint: "ab", Bundle: pki.Bundle{Leaf: &x509.Certificate{DNSNames: names}}}
	}
	for _, tc := range []struct {
		name, host, dc string
		req            adapters.Request
		want           string
	}{
		{"other controller", "dc01.corp.example", "dc02.corp.example", leaf("dc02.corp.example"), cause.LDAPSHostMismatch},
		{"wildcard leaf", "dc01.corp.example", "dc01.corp.example", leaf("*.corp.example"), cause.LDAPSCertificateName},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &countingHost{hostname: tc.host}
			target := adapters.Target{ConnectionID: "con", External: h}
			checked := New().CheckTargetBinding(t.Context(), target, ldaps(tc.dc))
			if tc.want == cause.LDAPSHostMismatch {
				if code, _ := parkedCode(t, checked); code != tc.want {
					t.Fatalf("check: %s", code)
				}
			} else if checked != nil {
				t.Fatalf("the host check refused a pairing on its own host: %v", checked)
			}
			_, err := New().Plan(t.Context(), target, tc.req, []adapters.Binding{ldaps(tc.dc)})
			if code, _ := parkedCode(t, err); code != tc.want {
				t.Fatalf("plan: %s", code)
			}
			if len(h.calls) != 0 {
				t.Fatalf("the host was asked %v", h.calls)
			}
		})
	}
}
