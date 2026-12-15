package workerchan

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestWindowsInventoryDiscovery(t *testing.T) {
	t.Parallel()
	discovery := func() *Discovery {
		return &Discovery{Coverage: map[string]string{
			"personal_store": "truncated", "iis": "read", "http_sys": "partial", "rdgw": "absent",
			"rdp_listener": "read", "winrm_https": "read", "ldaps": "unavailable", "sstp": "unavailable", "rds_role": "unsupported",
		}, Uses: []CertificateUse{
			{Provider: "iis", Place: "Main Site *:443:example.test", Fingerprint: strings.Repeat("a", 64), Shared: true},
			{Provider: "http_sys", Place: "ip [::]:9443"},
		}}
	}
	report := func(d *Discovery) Report {
		raw, err := json.Marshal(InventoryResult{Certificates: []Installed{}, Bindings: []Selection{}, Discovery: d})
		if err != nil {
			t.Fatal(err)
		}
		return Report{Status: "ok", Result: raw}
	}
	inspection := Operation{Kind: Inventory}
	for _, d := range []*Discovery{nil, discovery()} {
		got, err := resultFor(inspection, report(d))
		if err != nil {
			t.Fatal(err)
		}
		var saved InventoryResult
		if err := json.Unmarshal([]byte(got), &saved); err != nil || len(saved.Bindings) != 0 ||
			(d == nil) != (saved.Discovery == nil) ||
			(d != nil && (len(saved.Discovery.Uses) != 2 || !saved.Discovery.Uses[0].Shared || saved.Discovery.Coverage["personal_store"] != "truncated")) {
			t.Fatalf("unexpected stored inventory: %s", got)
		}
	}
	targeted := Operation{Kind: Inventory, Fingerprint: strings.Repeat("a", 64)}
	if _, err := resultFor(targeted, report(discovery())); !errors.Is(err, ErrInvalid) {
		t.Fatal("delivery accepted discovery observations")
	}
	for name, modify := range map[string]func(*Discovery){
		"missing provider":        func(d *Discovery) { delete(d.Coverage, "rdgw") },
		"unknown provider":        func(d *Discovery) { d.Coverage["extra"] = "read" },
		"fabricated completeness": func(d *Discovery) { d.Coverage["rdgw"] = "verified" },
		"unknown use":             func(d *Discovery) { d.Uses[0].Provider = "other" },
		"contradiction":           func(d *Discovery) { d.Uses[0].Provider = "rdgw" },
		"unsafe label":            func(d *Discovery) { d.Uses[0].Place = "Main\nSite" },
		"large label":             func(d *Discovery) { d.Uses[0].Place = strings.Repeat("a", 321) },
		"invalid fingerprint":     func(d *Discovery) { d.Uses[0].Fingerprint = strings.Repeat("f", 40) },
		"missing uses":            func(d *Discovery) { d.Uses = nil },
		"over limit": func(d *Discovery) {
			for len(d.Uses) <= 160 {
				d.Uses = append(d.Uses, d.Uses[0])
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := discovery()
			modify(d)
			if _, err := resultFor(inspection, report(d)); !errors.Is(err, ErrInvalid) {
				t.Fatal("accepted invalid discovery")
			}
		})
	}
}

func TestExtendedDiscoveryAndStandaloneTomcat(t *testing.T) {
	t.Parallel()
	d := Discovery{
		Coverage: map[string]string{"tomcat": "partial"},
		Uses:     []CertificateUse{{Provider: "tomcat", Place: "Tomcat 8443 host example.test alias server", Fingerprint: strings.Repeat("a", 64)}},
	}
	op := Operation{Kind: Inventory}
	if !d.valid(op) {
		t.Fatal("standalone JVM observation refused")
	}
	d.Uses[0].Place = "IIS *:443:"
	if d.valid(op) {
		t.Fatal("accepted non-Tomcat label")
	}
	d.Uses[0].Place = "Tomcat 8443"
	d.Coverage["exchange"] = "partial"
	if d.valid(op) {
		t.Fatal("accepted incomplete Windows coverage")
	}
	for _, k := range []string{"personal_store", "iis", "http_sys", "rdgw", "rdp_listener", "winrm_https", "ldaps", "sstp", "rds_role"} {
		d.Coverage[k] = "read"
	}
	d.Coverage["adfs"] = "partial"
	d.Uses = append(d.Uses, CertificateUse{Provider: "adfs", Place: "TLS sts.example.test:443"}, CertificateUse{Provider: "exchange", Place: "IIS Front End *:443:"})
	if !d.valid(op) {
		t.Fatal("extended Windows report refused")
	}
	for range 64 {
		d.Uses = append(d.Uses, d.Uses[0])
	}
	if d.valid(op) {
		t.Fatal("oversized Tomcat inventory accepted")
	}
}
