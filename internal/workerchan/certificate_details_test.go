package workerchan

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
)

func detailsReport(t *testing.T, certs ...Installed) Report {
	t.Helper()
	raw, err := json.Marshal(InventoryResult{Certificates: certs, Bindings: []Selection{}})
	if err != nil {
		t.Fatal(err)
	}
	return Report{Status: "ok", Result: raw}
}

func detailedLeaf(n int, d *CertificateDetails) Installed {
	return Installed{Fingerprint: fmt.Sprintf("%064x", n), NotAfter: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC), Details: d}
}

func TestCertificateDetailsAreAcceptedOnlyForTheInspectionLease(t *testing.T) {
	t.Parallel()
	inspection := Operation{Kind: Inventory}
	d := &CertificateDetails{Name: "*.Example Österreich (2026)", Issuer: "Example Issuing CA 01",
		DNSNames: []string{"*.example.test", "example.test", "a.example.test", "b"}, MoreDNSNames: true}
	got, err := resultForLease(inspection, detailsReport(t, detailedLeaf(1, d)), true)
	if err != nil {
		t.Fatal(err)
	}
	var saved InventoryResult
	if err := json.Unmarshal([]byte(got), &saved); err != nil || len(saved.Certificates) != 1 || saved.Certificates[0].Details == nil ||
		saved.Certificates[0].Fingerprint != detailedLeaf(1, nil).Fingerprint || saved.Certificates[0].Details.Name != d.Name ||
		len(saved.Certificates[0].Details.DNSNames) != 4 || !saved.Certificates[0].Details.MoreDNSNames {
		t.Fatalf("stored inspection lost details or fingerprint: %s (%v)", got, err)
	}
	// An empty object is "looked, nothing to show"; it is kept as such.
	if got, err := resultForLease(inspection, detailsReport(t, detailedLeaf(1, &CertificateDetails{})), true); err != nil || !strings.Contains(got, `"details":{}`) {
		t.Fatalf("empty details: %s (%v)", got, err)
	}
	// The same report outside an inspection lease: a delivery read-back,
	// a targeted inventory, or the pre-negotiation decoder.
	targeted := Operation{Kind: Inventory, Fingerprint: detailedLeaf(1, nil).Fingerprint}
	for name, call := range map[string]func() (string, error){
		"legacy decoder":    func() (string, error) { return resultFor(inspection, detailsReport(t, detailedLeaf(1, d))) },
		"not offered":       func() (string, error) { return resultForLease(inspection, detailsReport(t, detailedLeaf(1, d)), false) },
		"targeted readback": func() (string, error) { return resultForLease(targeted, detailsReport(t, detailedLeaf(1, d)), false) },
	} {
		if _, err := call(); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s accepted certificate details: %v", name, err)
		}
	}
}

func TestReportsWithoutCertificateDetailsKeepTheirShape(t *testing.T) {
	t.Parallel()
	// An older agent's report, byte for byte as 0.1.26 stored it, whether or
	// not this lease offered the feature.
	old := `{"certificates":[{"fingerprint":"` + strings.Repeat("a", 64) + `","not_after":"2030-01-02T03:04:05Z"}],"bindings":[]}`
	for _, offered := range []bool{false, true} {
		got, err := resultForLease(Operation{Kind: Inventory}, Report{Status: "ok", Result: json.RawMessage(old)}, offered)
		if err != nil || got != old {
			t.Fatalf("offered=%v: stored %s, want %s (%v)", offered, got, old, err)
		}
	}
	if (Lease{}).Features() != WorkerFeatures || strings.Contains(WorkerFeatures, CertificateDetailsFeature) {
		t.Fatal("a poll without an inspection inventory must keep the 0.1.26 feature list")
	}
	if f := (Lease{CertificateDetails: true}).Features(); f != WorkerFeatures+", certificate-labels, service-catalogue, service-policy-names, service-exchange, exchange-plan, certificate-details" {
		t.Fatalf("inspection lease features %q", f)
	}
	if !certificateDetails(record{}, Operation{Kind: Inventory}) {
		t.Fatal("inspection inventory not offered details")
	}
	fp := strings.Repeat("a", 64)
	for name, c := range map[string]struct {
		r record
		o Operation
	}{
		"delivery inventory": {record{delivery: "dep_test"}, Operation{Kind: Inventory}},
		"targeted":           {record{}, Operation{Kind: Inventory, Fingerprint: fp}},
		"selectors":          {record{}, Operation{Kind: Inventory, Bindings: []Binding{{Kind: "rdgw", Params: map[string]string{}}}}},
		"read binding":       {record{}, Operation{Kind: ReadBinding, Binding: &Binding{Kind: "rdgw", Params: map[string]string{}}}},
	} {
		if certificateDetails(c.r, c.o) {
			t.Fatalf("%s offered certificate details", name)
		}
	}
}

func TestCertificateDetailsBounds(t *testing.T) {
	t.Parallel()
	inspection := Operation{Kind: Inventory}
	four := []string{"a.test", "b.test", "c.test", "d.test"}
	for name, d := range map[string]*CertificateDetails{
		"friendly markup":   {FriendlyName: "<img>"},
		"common email":      {CommonName: "person@example.test"},
		"long name":         {Name: strings.Repeat("a", 65)},
		"e-mail name":       {Name: "someone@example.test"},
		"distinguished":     {Name: "CN=host,O=Org"},
		"control":           {Name: "host\nname"},
		"bidi":              {Name: "host‮name"},
		"markup":            {Issuer: "<b>CA</b>"},
		"quote":             {Issuer: `CA "x"`},
		"trailing space":    {Name: "host "},
		"leading space":     {Name: " host"},
		"non-latin":         {Name: "сервер"},
		"five names":        {DNSNames: append(append([]string{}, four...), "e.test")},
		"more without four": {DNSNames: four[:3], MoreDNSNames: true},
		"duplicate":         {DNSNames: []string{"a.test", "a.test"}},
		"upper case":        {DNSNames: []string{"A.test"}},
		"upn":               {DNSNames: []string{"user@example.test"}},
		"ip":                {DNSNames: []string{"192.0.2.1:443"}},
		"inner wildcard":    {DNSNames: []string{"a.*.test"}},
		"double wildcard":   {DNSNames: []string{"*.*.test"}},
		"bare wildcard":     {DNSNames: []string{"*"}},
		"empty dns":         {DNSNames: []string{""}},
		"long dns":          {DNSNames: []string{strings.Repeat(strings.Repeat("a", 63)+".", 4) + "test"}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := resultForLease(inspection, detailsReport(t, detailedLeaf(1, d)), true); !errors.Is(err, ErrInvalid) {
				t.Fatalf("accepted %+v: %v", d, err)
			}
		})
	}
	fp := strings.Repeat("a", 64)
	for name, raw := range map[string]string{
		"unknown field":     `{"name":"host","upn":"user@example.test"}`,
		"subject field":     `{"subject":"CN=host"}`,
		"raw certificate":   `{"der":"MIIB"}`,
		"wrong type":        `{"dns_names":"a.test"}`,
		"names not strings": `{"dns_names":[1]}`,
		"case variant":      `{"Name":"host"}`,
		"duplicate key":     `{"name":"a","name":"b"}`,
		"null array entry":  `{"dns_names":[null]}`,
	} {
		t.Run(name, func(t *testing.T) {
			body := `{"certificates":[{"fingerprint":"` + fp + `","not_after":"2030-01-02T03:04:05Z","details":` + raw + `}],"bindings":[]}`
			// The HTTP layer runs ValidReportJSON first; the typed decode must refuse what it lets through.
			if ValidReportJSON([]byte(body)) {
				if _, err := resultForLease(inspection, Report{Status: "ok", Result: json.RawMessage(body)}, true); !errors.Is(err, ErrInvalid) {
					t.Fatalf("accepted %s: %v", raw, err)
				}
			}
		})
	}
	// Every certificate at its largest fits in the report but not in the details budget.
	long := strings.Repeat(strings.Repeat("a", 62)+".", 3) + "test"
	big := &CertificateDetails{Name: strings.Repeat("Ö", 64), Issuer: strings.Repeat("Ö", 64),
		DNSNames: []string{"*." + long[2:], "b" + long[1:], "c" + long[1:], "d" + long[1:]}, MoreDNSNames: true}
	if !big.valid() {
		t.Fatal("largest valid details refused")
	}
	var certs []Installed
	for i := 0; i < 256; i++ {
		certs = append(certs, detailedLeaf(i, big))
	}
	if _, err := resultForLease(inspection, detailsReport(t, certs...), true); !errors.Is(err, ErrInvalid) {
		t.Fatalf("details over budget accepted: %v", err)
	}
	if _, err := resultForLease(inspection, detailsReport(t, certs[:40]...), true); err != nil {
		t.Fatalf("details inside budget refused: %v", err)
	}
}

func TestInspectionLeaseOffersAndStoresCertificateDetails(t *testing.T) {
	t.Parallel()
	c, clk, p := newTestChannel(t)
	ctx := t.Context()
	eng := engine.New(c.DB, clk, c.Audit, slog.New(slog.NewTextHandler(io.Discard, nil)))
	eng.Concurrency = 1
	eng.Register(InspectionKind, c.InspectionHandler())
	if _, _, err := c.SubmitInspection(ctx, eng, p.id, "admin", "details"); err != nil {
		t.Fatal(err)
	}
	if err := eng.RunDue(ctx); err != nil {
		t.Fatal(err)
	}
	lease, err := c.Poll(ctx, p, "1")
	if err != nil || lease.ID == "" || lease.Operation.Kind != Inventory || !lease.CertificateDetails ||
		!strings.HasSuffix(lease.Features(), ", certificate-details") {
		t.Fatalf("inspection lease %+v: %v", lease, err)
	}
	// The operation sent to the agent is unchanged: an older agent's strict lease check still accepts it.
	if wire, _ := json.Marshal(lease.Operation); string(wire) != `{"kind":"inventory"}` {
		t.Fatalf("inspection operation changed on the wire: %s", wire)
	}
	fp := strings.Repeat("c", 64)
	body := `{"certificates":[{"fingerprint":"` + fp + `","not_after":"2030-01-02T03:04:05Z","details":{"name":"host.example.test","issuer":"Example CA","dns_names":["host.example.test"]}}],"bindings":[]}`
	if err := c.Report(ctx, p, Report{ID: lease.ID, Lease: lease.Lease, Status: "ok", Result: json.RawMessage(body)}); err != nil {
		t.Fatal(err)
	}
	view, err := c.Observations(ctx, p.id)
	if err != nil || view.Inventory == nil {
		t.Fatalf("observation: %+v %v", view, err)
	}
	var stored InventoryResult
	if err := json.Unmarshal(view.Inventory.Result, &stored); err != nil || len(stored.Certificates) != 1 ||
		stored.Certificates[0].Fingerprint != fp || stored.Certificates[0].Details == nil || stored.Certificates[0].Details.Issuer != "Example CA" {
		t.Fatalf("stored observation %s: %v", view.Inventory.Result, err)
	}
	var audited string
	if err := c.DB.SQL().QueryRow(`SELECT group_concat(detail) FROM audit_log WHERE action LIKE 'worker.%'`).Scan(&audited); err != nil ||
		strings.Contains(audited, "host.example.test") || strings.Contains(audited, "Example CA") {
		t.Fatalf("names reached the audit trail: %s (%v)", audited, err)
	}
}

func TestDeliveryInventoryRefusesCertificateDetails(t *testing.T) {
	t.Parallel()
	c, clk, p := newTestChannel(t)
	token, _ := seedLease(t, c, Operation{Kind: Inventory}, clk.Now().Add(LeaseDuration))
	defer token.Zero()
	fp := strings.Repeat("c", 64)
	with := `{"certificates":[{"fingerprint":"` + fp + `","not_after":"2030-01-02T03:04:05Z","details":{"name":"host"}}],"bindings":[]}`
	if err := c.Report(t.Context(), p, Report{ID: "op_test", Lease: "lease_test", Status: "ok", Result: json.RawMessage(with)}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("delivery read-back accepted certificate details: %v", err)
	}
}
