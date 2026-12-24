package workerchan

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	worker "github.com/Rismondo-NET/VERNIMP/worker/windows"
)

func catalogueReport(t *testing.T, services []ServiceCertificates) Report {
	t.Helper()
	d := &Discovery{Coverage: map[string]string{}, Uses: []CertificateUse{}, Services: services}
	for _, k := range windowsCoverage {
		d.Coverage[k] = "read"
	}
	raw, err := json.Marshal(InventoryResult{Certificates: []Installed{}, Bindings: []Selection{}, Discovery: d})
	if err != nil {
		t.Fatal(err)
	}
	return Report{Status: "ok", Result: raw}
}

func TestServiceCatalogueReport(t *testing.T) {
	t.Parallel()
	at := time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)
	fp := strings.Repeat("a", 64)
	valid := func() []ServiceCertificates {
		return []ServiceCertificates{
			{Service: "sql_server", State: "partial", Uses: []ServiceUseSeen{
				{Place: "Instance MSSQLSERVER", Fingerprint: fp, NotAfter: &at}, {Place: "Instance REPORTS", Note: "missing"}}},
			{Service: "veeam", State: "present", Uses: []ServiceUseSeen{}},
		}
	}
	inspection := Operation{Kind: Inventory}
	got, err := resultForLease(inspection, catalogueReport(t, valid()), true)
	if err != nil {
		t.Fatal(err)
	}
	var saved InventoryResult
	if json.Unmarshal([]byte(got), &saved) != nil || len(saved.Discovery.Services) != 2 ||
		!saved.Discovery.Services[0].Uses[0].NotAfter.Equal(at) || saved.Discovery.Services[0].Uses[1].Note != "missing" {
		t.Fatalf("stored %s", got)
	}
	// An empty catalogue says the host has none of the services. It is not the
	// same as an agent that did not report one.
	if got, err := resultForLease(inspection, catalogueReport(t, []ServiceCertificates{}), true); err != nil || !strings.Contains(got, `"services":[]`) {
		t.Fatalf("empty catalogue: %s (%v)", got, err)
	}
	if got, err := resultForLease(inspection, catalogueReport(t, nil), true); err != nil || strings.Contains(got, "services") {
		t.Fatalf("older agent: %s (%v)", got, err)
	}
	if _, err := resultForLease(inspection, catalogueReport(t, valid()), false); !errors.Is(err, ErrInvalid) {
		t.Fatal("accepted a catalogue the lease did not ask for")
	}
	early := time.Date(1800, 1, 1, 0, 0, 0, 0, time.UTC)
	for name, modify := range map[string]func([]ServiceCertificates) []ServiceCertificates{
		"unknown service": func(s []ServiceCertificates) []ServiceCertificates { s[0].Service = "other"; return s },
		"twice":           func(s []ServiceCertificates) []ServiceCertificates { return append(s, s[0]) },
		"unknown state":   func(s []ServiceCertificates) []ServiceCertificates { s[0].State = "verified"; return s },
		"present with use": func(s []ServiceCertificates) []ServiceCertificates {
			s[0].State = "present"
			return s
		},
		"no uses":         func(s []ServiceCertificates) []ServiceCertificates { s[1].Uses = nil; return s },
		"unsafe label":    func(s []ServiceCertificates) []ServiceCertificates { s[0].Uses[0].Place = "<b>"; return s },
		"blank label":     func(s []ServiceCertificates) []ServiceCertificates { s[0].Uses[0].Place = "  "; return s },
		"thumbprint":      func(s []ServiceCertificates) []ServiceCertificates { s[0].Uses[0].Fingerprint = fp[:40]; return s },
		"expiry only":     func(s []ServiceCertificates) []ServiceCertificates { s[0].Uses[1].NotAfter = &at; return s },
		"impossible date": func(s []ServiceCertificates) []ServiceCertificates { s[0].Uses[0].NotAfter = &early; return s },
		"free text note":  func(s []ServiceCertificates) []ServiceCertificates { s[0].Uses[1].Note = "see log"; return s },
		"note and leaf":   func(s []ServiceCertificates) []ServiceCertificates { s[0].Uses[0].Note = "missing"; return s },
		"too many in one service": func(s []ServiceCertificates) []ServiceCertificates {
			for len(s[0].Uses) <= maxServiceUses {
				s[0].Uses = append(s[0].Uses, s[0].Uses[0])
			}
			return s
		},
	} {
		if _, err := resultForLease(inspection, catalogueReport(t, modify(valid())), true); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The exact name of a policy is kept as the agent sent it. A name that cannot be
// used costs neither the report nor the policy: the row stays with its reason.
func TestPolicyNamesInTheReport(t *testing.T) {
	t.Parallel()
	report := func(service string, u ServiceUseSeen) (ServiceUseSeen, error) {
		got, err := resultForLease(Operation{Kind: Inventory}, catalogueReport(t, []ServiceCertificates{{Service: service, State: "read", Uses: []ServiceUseSeen{u}}}), true)
		if err != nil {
			return u, err
		}
		var saved InventoryResult
		if err := json.Unmarshal([]byte(got), &saved); err != nil {
			t.Fatal(err)
		}
		return saved.Discovery.Services[0].Uses[0], nil
	}
	const label = "Network policy B_ro _ Gast"
	for name, c := range map[string]struct{ sent, want ServiceUseSeen }{
		"exact name":       {ServiceUseSeen{Place: label, Policy: "Büro & Gast"}, ServiceUseSeen{Place: label, Policy: "Büro & Gast"}},
		"another form":     {ServiceUseSeen{Place: label, Policy: "Büro & Gast", Manual: "form"}, ServiceUseSeen{Place: label, Policy: "Büro & Gast", Manual: "form"}},
		"unusable name":    {ServiceUseSeen{Place: label, Manual: "name"}, ServiceUseSeen{Place: label, Manual: "name"}},
		"hidden character": {ServiceUseSeen{Place: label, Policy: "B\u200bro"}, ServiceUseSeen{Place: label, Manual: "name"}},
		"older agent":      {ServiceUseSeen{Place: label}, ServiceUseSeen{Place: label}},
	} {
		if got, err := report(NPSBinding, c.sent); err != nil || got != c.want {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	for name, u := range map[string]ServiceUseSeen{
		"free text reason": {Place: label, Manual: "see log"},
		"another service":  {Place: label, Policy: "Büro"},
	} {
		service := NPSBinding
		if name == "another service" {
			service = SQLServerBinding
		}
		if _, err := report(service, u); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: accepted", name)
		}
	}
	// An agent before this field, and a server before it, use the same report.
	if raw := string(catalogueReport(t, []ServiceCertificates{{Service: NPSBinding, State: "read", Uses: []ServiceUseSeen{{Place: label}}}}).Result); strings.Contains(raw, "policy\"") || strings.Contains(raw, "manual") {
		t.Errorf("report without the exact name: %s", raw)
	}
	if !strings.Contains(Lease{CertificateDetails: true}.Features(), PolicyNamesFeature) || strings.Contains(Lease{}.Features(), PolicyNamesFeature) {
		t.Error("only an inspection asks for the names")
	}
}

// The agent and the server hold the catalogue separately. An entry known to one
// side only would refuse the whole inspection of a host that has the service.
func TestServiceCatalogueMatchesTheAgent(t *testing.T) {
	t.Parallel()
	script, err := worker.Files.ReadFile("Services.ps1")
	if err != nil {
		t.Fatal(err)
	}
	list := regexp.MustCompile(`(?s)\$script:WorkerServiceCatalogue = @\((.*?)\n\)`).FindSubmatch(script)
	if list == nil {
		t.Fatal("no catalogue in Services.ps1")
	}
	names := regexp.MustCompile(`'([a-z0-9_]+)'`).FindAllSubmatch(list[1], -1)
	if len(names) != 26 || len(names) > maxCatalogueServices {
		t.Fatalf("agent catalogue has %d services", len(names))
	}
	for _, n := range names {
		if !KnownService(string(n[1])) {
			t.Errorf("the server refuses %s", n[1])
		}
	}
}
