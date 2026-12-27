package hostagent

import (
	"crypto/x509"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func TestVisibleImportPreview(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	h, target := newStoreHost(t)
	target.Now = func() time.Time { return now }
	h.host.Hostname, h.host.WindowsRoles = "Mail.example.test", "iis"
	iis := adapters.Binding{Kind: "iis", Params: map[string]string{"site": "Web", "ip": "*", "port": "443", "hostname": ""}}
	old := strings.Repeat("a", 64)
	read, _ := json.Marshal(workerchan.ReadResult{Fingerprint: &old})
	selected := selection(iis)
	h.views.Bindings = []workerchan.Observation{{JobID: "inspect", Binding: &selected, Result: read}}
	mail := workerchan.ServiceCertificates{Service: "exchange", State: "read", Plan: []workerchan.PlannedService{
		{Kind: "front", Name: "Other label", Ports: []int{717, 25, 587}},
		{Kind: "hub", Ports: []int{2525, 25}},
		{Kind: "front", Named: true, Ports: []int{4000}},
		{Kind: "mail", ID: "POP"}, {Kind: "mail", ID: "IMAP"},
	}}
	preview := func(name string, age time.Duration, services ...workerchan.ServiceCertificates) string {
		t.Helper()
		raw, _ := json.Marshal(workerchan.InventoryResult{Certificates: []workerchan.Installed{}, Discovery: &workerchan.Discovery{Services: services}})
		h.views.Inventory = &workerchan.Observation{JobID: "inspect", ObservedAt: now.Add(-age), Result: raw}
		req := adapters.Request{Fingerprint: strings.Repeat("b", 64), Bundle: pki.Bundle{Leaf: &x509.Certificate{DNSNames: []string{name}}}}
		p, _, _, err := New().PreviewFromInspection(t.Context(), target, req, []adapters.Binding{iis})
		if err != nil || len(h.ops) != 0 || len(p.Changes) == 0 || p.Changes[0] != iis.Key() {
			t.Fatalf("read-only preview: %v, %v, %v", err, h.ops, p.Changes)
		}
		return strings.Join(p.Changes[1:], " ")
	}
	const exact = "mail.example.test"
	got := preview(exact, 0, mail)
	for _, want := range []string{"Exchange", "SMTP", "25, 587, 717, 2525", "IMAP", "POP", "renewal", "Mail services of Exchange", "continue"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
	if strings.Contains(got, "4000") || strings.Contains(got, "Other label") {
		t.Errorf("a named connector or a label became a name match: %s", got)
	}
	for _, result := range []string{preview("web.example.test", 0, mail), preview("*.test", 0, mail),
		preview(exact, 0, workerchan.ServiceCertificates{Service: "exchange", State: "absent"})} {
		if result != "" {
			t.Errorf("unexpected warning: %q", result)
		}
	}
	if wild := preview("*.example.test", 0, mail); !strings.Contains(wild, "IMAP") || !strings.Contains(wild, "POP") || strings.Contains(wild, "SMTP") || strings.Contains(wild, "587") {
		t.Errorf("wildcard: %q", wild)
	}
	if weekly := preview(exact, 7*24*time.Hour+time.Hour, mail); strings.Contains(weekly, "out of date") {
		t.Errorf("weekly inspection: %q", weekly)
	}
	if old := preview(exact, 8*24*time.Hour, mail); !strings.Contains(old, "out of date") || !strings.Contains(old, "717") {
		t.Errorf("old inspection: %q", old)
	}
	if unknown := preview(exact, 0); !strings.HasPrefix(unknown, "If Exchange runs") || !strings.Contains(unknown, "update the agent") || !strings.Contains(unknown, "Inspect now") {
		t.Errorf("inspection without a catalogue: %q", unknown)
	}
	if late := preview(exact, 0, workerchan.ServiceCertificates{Service: "exchange", State: "unavailable"}); !strings.HasPrefix(late, "If Exchange runs") || !strings.Contains(late, "not known") {
		t.Errorf("the agent had no time to look: %q", late)
	}
	if old := preview(exact, 90*24*time.Hour, workerchan.ServiceCertificates{Service: "exchange", State: "absent"}); old != "" {
		t.Errorf("a computer without Exchange was warned about it: %q", old)
	}
	mail.Plan = mail.Plan[:3]
	if wild := preview("*.example.test", 0, mail); wild != "" {
		t.Errorf("wildcard with SMTP alone: %q", wild)
	}
	mail.Plan = nil
	mail.Uses = []workerchan.ServiceUseSeen{{Place: "Receive connector on port 25: Private label"}, {Place: "IMAP"}}
	if partial := preview(exact, 0, mail); !strings.Contains(partial, "SMTP on port 25 and IMAP") || !strings.Contains(partial, "not known") || strings.Contains(partial, "Private label") {
		t.Errorf("older inspection: %q", partial)
	}
	seen := workerchan.ServiceInspection{Hostname: exact, Services: []workerchan.ServiceCertificates{mail}, ObservedAt: now}
	if got := New().DeliveryNotice(workerchan.ExchangeBinding, []string{exact}, nil, nil, seen, now, true); got != "" {
		t.Errorf("changed the review of a delivery to Exchange itself: %q", got)
	}
	if got := New().DeliveryNotice(workerchan.WindowsStoreBinding, []string{exact}, nil, nil, seen, now, true); !strings.Contains(got, "IMAP") {
		t.Errorf("installing in the store alone was silent: %q", got)
	}
	if got := New().DeliveryNotice("iis", []string{exact}, nil, nil, seen, now, false); !strings.HasPrefix(got, "If Exchange runs") || strings.Contains(got, "IMAP") || strings.Contains(got, "SMTP") || strings.Contains(got, "Inspect") {
		t.Errorf("text for a team: %q", got)
	}
}

// F216: the computer is ex01, and the mail services answer as mail.example.test
// or name their certificate. A mail service that reports an earlier version of
// the certificate takes the new one too, so the review warns although the
// computer name is not among the names.
func TestVisibleImportPreviewEarlierVersion(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	h, target := newStoreHost(t)
	target.Now = func() time.Time { return now }
	h.host.Hostname, h.host.WindowsRoles = "ex01.corp.example.test", "iis"
	iis := adapters.Binding{Kind: "iis", Params: map[string]string{"site": "Web", "ip": "*", "port": "443", "hostname": ""}}
	old := strings.Repeat("a", 64)
	read, _ := json.Marshal(workerchan.ReadResult{Fingerprint: &old})
	selected := selection(iis)
	h.views.Bindings = []workerchan.Observation{{JobID: "inspect", Binding: &selected, Result: read}}
	earlier, other := strings.Repeat("c", 64), strings.Repeat("d", 64)
	preview := func(supersedes []string, mail workerchan.ServiceCertificates) string {
		t.Helper()
		raw, _ := json.Marshal(workerchan.InventoryResult{Certificates: []workerchan.Installed{}, Discovery: &workerchan.Discovery{Services: []workerchan.ServiceCertificates{mail}}})
		h.views.Inventory = &workerchan.Observation{JobID: "inspect", ObservedAt: now, Result: raw}
		req := adapters.Request{Fingerprint: strings.Repeat("b", 64), Supersedes: supersedes, Bundle: pki.Bundle{Leaf: &x509.Certificate{DNSNames: []string{"mail.example.test"}}}}
		p, _, _, err := New().PreviewFromInspection(t.Context(), target, req, []adapters.Binding{iis})
		if err != nil || len(p.Changes) == 0 || p.Changes[0] != iis.Key() {
			t.Fatalf("preview: %v, %v", err, p.Changes)
		}
		return strings.Join(p.Changes[1:], " ")
	}
	plan := workerchan.ServiceCertificates{Service: "exchange", State: "read", Plan: []workerchan.PlannedService{
		{Kind: "front", Name: "Client", Ports: []int{587}, Certificates: []string{earlier}},
		{Kind: "front", Named: true, Ports: []int{25}, Certificates: []string{earlier}},
		{Kind: "mail", ID: "IMAP", Certificates: []string{other}},
	}}
	got := preview([]string{earlier}, plan)
	for _, want := range []string{"earlier version", "SMTP on ports 25, 587", "Mail services of Exchange"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
	if strings.Contains(got, "IMAP") || strings.Contains(got, "wildcard") {
		t.Errorf("a service with another certificate was named: %q", got)
	}
	// L2: the certificate already does not cover the computer's name.
	if strings.Contains(got, "cover the server") || !strings.Contains(got, "another certificate") {
		t.Errorf("advice that does not fit: %q", got)
	}
	// L3: Mail services of Exchange of this certificate on this computer manage the change already.
	seen := workerchan.ServiceInspection{Hostname: "ex01.corp.example.test", ObservedAt: now, Services: []workerchan.ServiceCertificates{plan}}
	if got := New().DeliveryNotice("iis", []string{"mail.example.test"}, []string{earlier}, nil, seen, now, true); got == "" {
		t.Error("no warning without Mail services of Exchange")
	}
	for _, names := range [][]string{{"mail.example.test"}, {"ex01.corp.example.test"}} {
		if got := New().DeliveryNotice("iis", names, []string{earlier}, []string{workerchan.ExchangeBinding}, seen, now, true); got != "" {
			t.Errorf("warned although Exchange is managed: %q", got)
		}
	}
	// An older inspection has only what was seen on the ports.
	seenOnly := workerchan.ServiceCertificates{Service: "exchange", State: "read", Uses: []workerchan.ServiceUseSeen{
		{Place: "Receive connector on port 25: Internet", Fingerprint: earlier}, {Place: "POP", Fingerprint: other}}}
	if got := preview([]string{earlier}, seenOnly); !strings.Contains(got, "SMTP on port 25") || strings.Contains(got, "POP") {
		t.Errorf("older inspection: %q", got)
	}
	// No earlier version in use, and the computer name is not covered: quiet.
	for _, quiet := range []string{preview(nil, plan), preview([]string{other}, workerchan.ServiceCertificates{Service: "exchange", State: "read", Plan: plan.Plan[:2]})} {
		if quiet != "" {
			t.Errorf("unexpected warning: %q", quiet)
		}
	}
}
