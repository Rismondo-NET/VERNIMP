package lifecycle

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

const (
	firstLeaf   = "c111111111111111111111111111111111111111111111111111111111111111"
	renewedLeaf = "c222222222222222222222222222222222222222222222222222222222222222"
	day         = 24 * time.Hour
	// replacedPlace is what the agent calls a certificate that the connector had.
	replacedPlace = "Replaced certificate"
)

func connectorUse(place, leaf string, end time.Time) workerchan.ServiceUseSeen {
	if leaf == "" {
		return workerchan.ServiceUseSeen{Place: place, Note: "missing"}
	}
	return workerchan.ServiceUseSeen{Place: place, Fingerprint: leaf, NotAfter: &end}
}

func connectorInventory(state string, uses ...workerchan.ServiceUseSeen) workerchan.InventoryResult {
	return workerchan.InventoryResult{Certificates: []workerchan.Installed{}, Discovery: &workerchan.Discovery{
		Coverage: map[string]string{}, Uses: []workerchan.CertificateUse{},
		Services: []workerchan.ServiceCertificates{{Service: "entra_connector", State: state, Uses: uses}},
	}}
}

// The connector renews its certificate into another store. The first one stays
// where it is, ends, and is nobody's concern.
func TestReplacedConnectorCertificateIsQuiet(t *testing.T) {
	f := newInitFixture(t)
	now := f.clk.Now()
	seenAt(f, "one", connectorInventory("read",
		connectorUse("Connector certificate", renewedLeaf, now.Add(150*day)),
		connectorUse(replacedPlace, firstLeaf, now.Add(-300*day))))
	f.watch()
	expiryAlert(f, unmanagedExpiring+firstLeaf, false)
	expiryAlert(f, unmanagedExpiring+renewedLeaf, false)
}

func (f *initFixture) quiet(c store.HostCertificateChoice, elsewhere bool) {
	f.t.Helper()
	f.must(f.s.As(Actor{ID: "admin", Role: authz.Admin}).SetCertificateWarnings(f.t.Context(), c, elsewhere))
}

// watchConnector is the choice to be warned about the connector on all computers.
func (f *initFixture) watchConnector() {
	f.t.Helper()
	f.quiet(store.HostCertificateChoice{Covers: store.CoversService, Value: "entra_connector"}, false)
}

// Where somebody watches it, the certificate in use warns before its end like any other.
func TestConnectorCertificateInUseWarns(t *testing.T) {
	f := newInitFixture(t)
	f.watchConnector()
	end := f.clk.Now().Add(20 * day)
	seenAt(f, "one", connectorInventory("read", connectorUse("Connector certificate", firstLeaf, end)))
	f.watch()
	expiryAlert(f, unmanagedExpiring+firstLeaf, false)
	f.clk.Set(end.Add(-10 * day))
	f.watch()
	a := expiryAlert(f, unmanagedExpiring+firstLeaf, true)
	if want := "Microsoft Entra private network connector on dc01.lab.example.test uses a certificate that ends on " + end.UTC().Format(time.RFC3339) + ". VERNIMP does not manage it."; a.Message != want {
		t.Fatalf("got %q, want %q", a.Message, want)
	}
	words, err := f.s.Notifications.Explain(t.Context(), f.db.SQL(), a)
	if err != nil || words.Title != "Certificate outside VERNIMP expires soon" || !strings.Contains(words.NextStep, "Handled elsewhere") {
		t.Fatalf("what to do: %+v %v", words, err)
	}
	service := store.HostCertificateChoice{Covers: store.CoversService, Value: "entra_connector"}
	f.quiet(service, true)
	expiryAlert(f, unmanagedExpiring+firstLeaf, false)
	f.quiet(service, false)
	f.clk.Set(end.Add(day))
	f.watch()
	a = expiryAlert(f, unmanagedExpiring+firstLeaf, true)
	if title, _ := notify.Words(a); title != "Certificate outside VERNIMP has ended" || !strings.Contains(a.Message, "that ended on ") {
		t.Fatalf("a certificate that has ended: %q, %q", title, a.Message)
	}
	// Renewed after all.
	seenAt(f, "renewed", connectorInventory("read", connectorUse("Connector certificate", renewedLeaf, end.Add(170*day)), connectorUse(replacedPlace, firstLeaf, end)))
	f.watch()
	expiryAlert(f, unmanagedExpiring+firstLeaf, false)
}

// Without knowing which certificate is in use there is no alarm, and an alarm
// of a watched connector that is open stays.
func TestUnknownConnectorCertificate(t *testing.T) {
	const condition = unmanagedExpiring + firstLeaf
	states := func(f *initFixture) string {
		list, err := f.s.HostCertificateStates(t.Context(), "host")
		f.must(err)
		var out []string
		for _, s := range list {
			out = append(out, s.Fingerprint[:4]+" "+s.State)
		}
		return strings.Join(out, ", ")
	}
	for name, state := range map[string]string{"agent before 1.1.44": "read", "settings unreadable": "partial"} {
		t.Run(name, func(t *testing.T) {
			f := newInitFixture(t)
			end := f.clk.Now().Add(-300 * day)
			seenAt(f, "one", connectorInventory(state, connectorUse("Connector identity", firstLeaf, end)))
			f.watch()
			expiryAlert(f, condition, false)
			if got := states(f); got != "c111 unsure" {
				t.Fatalf("the console cannot say that it is unknown: %q", got)
			}
			// The agent now names the one in use, but cannot read it.
			seenAt(f, "two", connectorInventory("partial", connectorUse("Connector certificate", "", end), connectorUse(replacedPlace, firstLeaf, end)))
			f.watch()
			expiryAlert(f, condition, false)
			if got := states(f); got != "" {
				t.Fatalf("the certificate that is left over: %q", got)
			}
		})
	}
	t.Run("an open alarm stays", func(t *testing.T) {
		f := newInitFixture(t)
		f.watchConnector()
		end := f.clk.Now().Add(5 * day)
		seenAt(f, "one", connectorInventory("read", connectorUse("Connector certificate", firstLeaf, end)))
		f.watch()
		expiryAlert(f, condition, true)
		seenAt(f, "settings", connectorInventory("partial", connectorUse("Connector identity", firstLeaf, end)))
		f.watch()
		expiryAlert(f, condition, true)
		seenAt(f, "certificate", connectorInventory("partial", connectorUse("Connector certificate", "", end)))
		f.watch()
		expiryAlert(f, condition, true)
		seenAt(f, "agent before 1.1.44", connectorInventory("read", connectorUse("Connector identity", firstLeaf, end)))
		f.watch()
		expiryAlert(f, condition, true)
		// Seen as replaced: this counts although its successor cannot be read.
		seenAt(f, "replaced", connectorInventory("partial", connectorUse("Connector certificate", "", end), connectorUse(replacedPlace, firstLeaf, end)))
		f.watch()
		expiryAlert(f, condition, false)
	})
}

// A choice outlives the certificate, and covers what the person saw.
func TestServiceAndIssuerChoices(t *testing.T) {
	f := newInitFixture(t)
	end := f.clk.Now().Add(5 * day)
	inventory := func(leaf string) workerchan.InventoryResult {
		i := npsInventory(end, leaf)
		i.Certificates[0].Details.Issuer = "Example Issuing CA"
		i.Discovery.Services = append(i.Discovery.Services, workerchan.ServiceCertificates{Service: "hyperv_replica", State: "read",
			Uses: []workerchan.ServiceUseSeen{{Place: "Replica server", Fingerprint: leaf, NotAfter: &end}}})
		return i
	}
	seenAt(f, "one", inventory(npsLeaf))
	f.watch()
	expiryAlert(f, unmanagedExpiring+npsLeaf, true)
	offered := func(want ...string) {
		t.Helper()
		options, err := f.s.WarningOptions(t.Context(), "host", npsLeaf)
		f.must(err)
		var got []string
		for _, o := range options {
			got = append(got, fmt.Sprintf("%s %s ends %d and %d, remains %v, quiet %v", o.Covers, o.Name, o.Here.Ends, o.Everywhere.Ends, o.Here.Remains, o.Everywhere.Services))
		}
		if !slices.Equal(got, want) {
			t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
	// One service alone ends nothing: the other one keeps the warning.
	offered("service Network Policy Server ends 0 and 0, remains [Hyper-V Replica], quiet []",
		"service Hyper-V Replica ends 0 and 0, remains [Network Policy Server], quiet []",
		"issuer Example Issuing CA ends 1 and 1, remains [], quiet [Hyper-V Replica Network Policy Server]",
		"certificate wifi.example.test ends 1 and 1, remains [], quiet []")
	nps := store.HostCertificateChoice{HostID: "host", Covers: store.CoversService, Value: "nps"}
	f.quiet(nps, true)
	if a := expiryAlert(f, unmanagedExpiring+npsLeaf, true); !strings.HasPrefix(a.Message, "Hyper-V Replica on ") {
		t.Fatalf("the other service is not named alone: %s", a.Message)
	}
	// What is in force is not offered again.
	offered("service Hyper-V Replica ends 1 and 1, remains [], quiet []",
		"issuer Example Issuing CA ends 1 and 1, remains [], quiet [Hyper-V Replica]",
		"certificate wifi.example.test ends 1 and 1, remains [], quiet []")
	issuer := store.HostCertificateChoice{Covers: store.CoversIssuer, Value: "Example Issuing CA"}
	f.quiet(issuer, true)
	expiryAlert(f, unmanagedExpiring+npsLeaf, false)
	offered()
	// The next certificate of the same issuer is quiet as well.
	seenAt(f, "two", inventory(otherLeaf))
	f.watch()
	expiryAlert(f, unmanagedExpiring+otherLeaf, false)
	entries, err := f.s.CertificateWarnings(t.Context())
	if err != nil || len(entries) != 2 || entries[0].Count != 1 || entries[1].Count != 1 {
		t.Fatalf("the list: %+v %v", entries, err)
	}
	f.quiet(issuer, false)
	expiryAlert(f, unmanagedExpiring+otherLeaf, true)
	f.quiet(nps, false)
	if a := expiryAlert(f, unmanagedExpiring+otherLeaf, true); !strings.HasPrefix(a.Message, "Network Policy Server, Hyper-V Replica on ") {
		t.Fatalf("both services are meant again: %s", a.Message)
	}
	// An identifier is not a name.
	named := inventory(npsLeaf)
	named.Certificates[0].Details.CommonName = "11111111-2222-3333-4444-555555555555"
	seenAt(f, "three", named)
	f.watch()
	if a := expiryAlert(f, unmanagedExpiring+npsLeaf, true); strings.Contains(a.Message, "11111111-") {
		t.Fatalf("an identifier is not a name: %s", a.Message)
	}
}

func TestCertificateWarningsRefuse(t *testing.T) {
	f := newInitFixture(t)
	admin := f.s.As(Actor{ID: "admin", Role: authz.Admin})
	for _, c := range []store.HostCertificateChoice{
		{}, {Covers: "place", Value: "x"}, {Covers: store.CoversCertificate, Value: "x"}, {Covers: store.CoversComputer},
		{Covers: store.CoversComputer, HostID: "host", Value: "x"}, {Covers: store.CoversService}, {Covers: store.CoversIssuer, Value: "a\nb"},
		{Covers: "built_in", Value: "entra_connector"},
	} {
		if err := admin.SetCertificateWarnings(t.Context(), c, true); err == nil {
			t.Errorf("%+v was accepted", c)
		}
	}
	nps := store.HostCertificateChoice{Covers: store.CoversService, Value: "nps"}
	for _, role := range []authz.Role{authz.Viewer, authz.Operator} {
		if err := f.s.As(Actor{ID: "other", Role: role}).SetCertificateWarnings(t.Context(), nps, true); err == nil {
			t.Errorf("%s changed what everybody is warned about", role)
		}
	}
	expiryCount(f, "host_certificate_choices", 0)
}
