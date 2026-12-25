package workerchan

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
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
	const guid = "00000000-0000-0000-0000-000000000001"
	connector := ServiceUseSeen{Place: "Receive connector on port 25: B_ro", Policy: "Büro", Connector: guid}
	if got, err := report("exchange", connector); err != nil || got != connector {
		t.Errorf("connector: %+v, %v", got, err)
	}
	relay := ServiceUseSeen{Place: "Send connector: Relay", Policy: "Relay", Names: "<I>CN=Example CA<S>CN=Müller"}
	if got, err := report(ExchangeBinding, relay); err != nil || got != relay {
		t.Errorf("names: %+v, %v", got, err)
	}
	// The agent sends the ID of a send connector too. Without this the whole
	// inspection of such a computer was refused.
	relay.Connector = guid
	if got, err := report(ExchangeBinding, relay); err != nil || got != relay || got.connectorPort() != "" {
		t.Errorf("send connector with its ID: %+v, %v", got, err)
	}
	for name, names := range map[string]string{"too long": strings.Repeat("ü", maxNames+1), "control character": "a\nb"} {
		if _, err := report(ExchangeBinding, ServiceUseSeen{Place: "IMAP", Names: names}); !errors.Is(err, ErrInvalid) {
			t.Errorf("names, %s: accepted", name)
		}
	}
	if _, err := report(ExchangeBinding, ServiceUseSeen{Place: "IMAP", Names: "x", Fingerprint: strings.Repeat("a", 64)}); !errors.Is(err, ErrInvalid) {
		t.Error("names beside a certificate: accepted")
	}
	for name, u := range map[string]ServiceUseSeen{"not an ID": {Place: connector.Place, Connector: "Büro"}, "missing": {Place: connector.Place}, "no connector": {Place: "IMAP", Connector: guid}} {
		if _, err := report(ExchangeBinding, u); !errors.Is(err, ErrInvalid) {
			t.Errorf("ID, %s: accepted", name)
		}
	}
	if _, err := report(NPSBinding, ServiceUseSeen{Place: connector.Place, Connector: guid}); !errors.Is(err, ErrInvalid) {
		t.Error("ID of a connector at another service: accepted")
	}
	for service, ok := range map[string]bool{ExchangeBinding: true, SQLServerBinding: false} {
		_, err := resultForLease(Operation{Kind: Inventory}, catalogueReport(t, []ServiceCertificates{{Service: service, State: "absent", Uses: []ServiceUseSeen{}}}), true)
		if (err == nil) != ok {
			t.Errorf("%s absent: %v", service, err)
		}
	}
	for name, u := range map[string]ServiceUseSeen{
		"names elsewhere":  {Place: label, Names: "x"},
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

// The plan of Exchange is complete or not there, so one wrong row refuses it all.
func TestExchangePlanIsChecked(t *testing.T) {
	t.Parallel()
	const guid = "00000000-0000-0000-0000-000000000001"
	good := PlannedService{ID: guid, Kind: "send", Name: "Büro", Ports: []int{}, Named: true, Certificates: []string{fpA}}
	valid := func(service string, plan ...PlannedService) bool {
		return (&Discovery{Services: []ServiceCertificates{{Service: service, State: "read", Uses: []ServiceUseSeen{}, Plan: plan}}}).validServices(true)
	}
	with := func(change func(*PlannedService)) PlannedService { p := good; change(&p); return p }
	if !valid(ExchangeBinding, good) || !valid(ExchangeBinding) {
		t.Fatal("a right plan is refused")
	}
	many := []PlannedService{}
	for i := range maxPlannedServices + 1 {
		many = append(many, with(func(p *PlannedService) { p.ID = fmt.Sprintf("00000000-0000-0000-0000-%012d", i) }))
	}
	if !valid(ExchangeBinding, many[1:]...) || valid(ExchangeBinding, many...) || valid(ExchangeBinding, good, good) || valid(NPSBinding, good) {
		t.Error("the number of rows, their IDs or the service are not checked")
	}
	for name, change := range map[string]func(*PlannedService){
		"no ID": func(p *PlannedService) { p.ID = "Büro" }, "another kind": func(p *PlannedService) { p.Kind = "relay" }, "IMAP as a connector": func(p *PlannedService) { p.ID = "IMAP" },
		"hidden name": func(p *PlannedService) { p.Name = "a\u200bb" }, "port of a send connector": func(p *PlannedService) { p.Ports = []int{25} }, "receive connector without a port": func(p *PlannedService) { p.Kind = "front" },
		"no list": func(p *PlannedService) { p.Certificates = nil }, "no fingerprint": func(p *PlannedService) { p.Certificates = []string{"x"} },
	} {
		if valid(ExchangeBinding, with(change)) {
			t.Errorf("%s: accepted", name)
		}
	}
}

// VERNIMP only shows the certificates of Exchange, so none of its places has a
// kind. Its website is a place of IIS.
func TestExchangePlacesInUse(t *testing.T) {
	t.Parallel()
	fp, end := strings.Repeat("a", 64), time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)
	at := func(place, connector string) ServiceUseSeen {
		return ServiceUseSeen{Place: place, Fingerprint: fp, NotAfter: &end, Policy: connector}
	}
	list := certificatesInUse(nil, InventoryResult{Discovery: &Discovery{Uses: []CertificateUse{{Provider: "iis", Place: "Default Web Site *:443:", Fingerprint: fp}, {Provider: "exchange", Place: "IIS Default Web Site *:443:", Fingerprint: fp}},
		Services: []ServiceCertificates{{Service: "exchange", State: "read", Uses: []ServiceUseSeen{
			at("Receive connector on port 25: B_ro", "Büro"), at("Receive connector between servers on port 2525: Default EX1", "Default EX1"), at("Send connector: B_ro", "Büro"), at("IMAP", ""),
		}}}}}, end)
	var got []string
	for _, p := range list[0].Places {
		got = append(got, p.Place+"="+p.Kind)
	}
	want := "Default Web Site *:443:=iis\nIIS Default Web Site *:443:=\nReceive connector on port 25: Büro=exchange\nReceive connector between servers on port 2525: Default EX1=exchange\nSend connector: Büro=exchange\nIMAP=exchange"
	if strings.Join(got, "\n") != want {
		t.Errorf("places:\n%s", strings.Join(got, "\n"))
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
	if len(names) != 27 || len(names) > maxCatalogueServices {
		t.Fatalf("agent catalogue has %d services", len(names))
	}
	for _, n := range names {
		if !KnownService(string(n[1])) {
			t.Errorf("the server refuses %s", n[1])
		}
	}
}

// The server takes every report about Exchange that the test of the agent makes.
func TestExchangeReportsOfTheAgent(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../worker/windows/tests/fixtures/exchange-reports.json")
	if err != nil {
		t.Fatal(err)
	}
	var reports map[string]ServiceCertificates
	if err := json.Unmarshal(raw, &reports); err != nil || len(reports) < 10 {
		t.Fatal(len(reports), err)
	}
	for name, entry := range reports {
		if _, err := resultForLease(Operation{Kind: Inventory}, catalogueReport(t, []ServiceCertificates{entry}), true); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestLastInUseTieBreak(t *testing.T) {
	t.Parallel()
	end := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	a := CertificateInUse{Fingerprint: strings.Repeat("a", 64), NotAfter: end, Places: []PlaceInUse{{Service: connector, Place: connectorUnsure}}}
	b := CertificateInUse{Fingerprint: strings.Repeat("b", 64), NotAfter: end, Places: []PlaceInUse{{Service: connector, Place: connectorUnsure}}}
	for name, uses := range map[string][]CertificateInUse{
		"a then b": {a, b},
		"b then a": {b, a},
	} {
		got, _, ok := LastInUse(uses, connector)
		if !ok || got.Fingerprint != a.Fingerprint {
			t.Errorf("%s: got %q (ok=%v), want %q", name, got.Fingerprint, ok, a.Fingerprint)
		}
	}
	// Confirmed in-use always beats store-only regardless of order or earlier expiry.
	inUse := CertificateInUse{Fingerprint: strings.Repeat("c", 64), NotAfter: end.Add(-time.Hour), Places: []PlaceInUse{{Service: connector, Place: connectorInUse}}}
	for name, uses := range map[string][]CertificateInUse{
		"in use first": {inUse, a},
		"in use last":  {a, inUse},
	} {
		got, p, ok := LastInUse(uses, connector)
		if !ok || got.Fingerprint != inUse.Fingerprint || p.Unsure() {
			t.Errorf("%s: got %q (unsure=%v, ok=%v)", name, got.Fingerprint, p.Unsure(), ok)
		}
	}
}
