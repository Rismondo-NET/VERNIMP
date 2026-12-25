package lifecycle

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

const (
	npsLeaf   = "aa11111111111111111111111111111111111111111111111111111111111111"
	otherLeaf = "bb22222222222222222222222222222222222222222222222222222222222222"
)

func seenAt(f *initFixture, id string, inventory workerchan.InventoryResult) {
	f.t.Helper()
	at := store.Ms(f.clk.Now())
	f.exec(`INSERT INTO jobs(id,kind,subject_type,subject_id,state,idempotency_key,next_run_ms,created_ms,updated_ms) VALUES(?,?,'worker_host','host','succeeded',?,0,?,?)`,
		id, workerchan.InspectionKind, id, at, at)
	f.exec(`INSERT INTO worker_operations(id,call_key,host_id,job_id,operation,state,offered_ms) VALUES(?,?,'host',?,'{}','reported',?)`, "op"+id, id, id, at)
	f.exec(`INSERT INTO worker_observations(operation_id,host_id,job_id,observed_ms,kind,result) VALUES(?,'host',?,?,'inventory',?)`, "op"+id, id, at, store.JSONString(inventory))
	f.must(f.db.Tx(f.t.Context(), func(tx *sql.Tx) error {
		return workerchan.KeepCertificatesInUse(f.t.Context(), tx, "host")
	}))
}

func npsInventory(end time.Time, leaf string, uses ...workerchan.CertificateUse) workerchan.InventoryResult {
	return workerchan.InventoryResult{
		Certificates: []workerchan.Installed{{Fingerprint: leaf, NotAfter: end, Details: &workerchan.CertificateDetails{CommonName: "wifi.example.test"}}},
		Discovery: &workerchan.Discovery{Coverage: map[string]string{"iis": "read"}, Uses: uses,
			Services: []workerchan.ServiceCertificates{{Service: "nps", State: "read", Uses: []workerchan.ServiceUseSeen{{Place: "EAP certificate", Fingerprint: leaf, NotAfter: &end}}}}},
	}
}

func (f *initFixture) watch() {
	f.t.Helper()
	f.clk.Advance(2 * time.Minute)
	policy, err := f.s.Policy(f.t.Context())
	f.must(err)
	f.must(f.s.watchHostCertificates(f.t.Context(), policy))
}

func TestUnmanagedCertificateWarning(t *testing.T) {
	f := newInitFixture(t)
	condition := unmanagedExpiring + npsLeaf
	expiryNotifications(f)
	end := f.clk.Now().Add(30 * 24 * time.Hour)
	seenAt(f, "one", npsInventory(end, npsLeaf))
	f.watch()
	expiryAlert(f, condition, false)
	f.clk.Set(end.Add(-13 * 24 * time.Hour))
	f.watch()
	a := expiryAlert(f, condition, true)
	for _, want := range []string{"Network Policy Server", "wifi.example.test", end.UTC().Format(time.RFC3339)} {
		if !strings.Contains(a.Message, want) {
			t.Fatalf("the alert does not name %q: %s", want, a.Message)
		}
	}
	expiryCount(f, "notification_outbox", 1)
	var mail string
	f.must(f.db.SQL().QueryRowContext(t.Context(), `SELECT payload FROM notification_outbox`).Scan(&mail))
	for _, want := range []string{"Network Policy Server on ", "wifi.example.test", end.UTC().Format("2 January 2006, 15:04 UTC")} {
		if !strings.Contains(mail, want) {
			t.Fatalf("the message does not name %q: %s", want, mail)
		}
	}
	f.watch() // the same warning is one alert and one message
	expiryCount(f, "notification_outbox", 1)

	c, err := f.s.UnmanagedHostCertificate(t.Context(), "host", npsLeaf)
	if err != nil || c.CanManage || len(c.Places) != 1 || c.Places[0].Service != "nps" {
		t.Fatalf("what the console shows: %+v %v", c, err)
	}

	admin := f.s.As(Actor{ID: "admin", Role: authz.Admin})
	only := store.HostCertificateChoice{HostID: "host", Covers: store.CoversCertificate, Value: npsLeaf}
	f.must(admin.SetCertificateWarnings(t.Context(), only, true))
	expiryAlert(f, condition, false)
	// The person is named as people know them, not by the account of a directory.
	_, err = f.db.SQL().ExecContext(t.Context(), "UPDATE users SET display_name='Kim Example' WHERE id='admin'")
	f.must(err)
	choices, err := store.HostCertificateChoices(t.Context(), f.db.SQL())
	if err != nil || len(choices) != 1 || choices[0].ActorName != "Kim Example" || !choices[0].Created.Equal(f.clk.Now()) {
		t.Fatalf("who and when: %+v %v", choices, err)
	}
	// Its replacement is another certificate, so it is watched again.
	seenAt(f, "two", npsInventory(end, otherLeaf))
	f.watch()
	expiryAlert(f, unmanagedExpiring+otherLeaf, true)
	all := store.HostCertificateChoice{HostID: "host", Covers: store.CoversComputer}
	f.must(admin.SetCertificateWarnings(t.Context(), all, true))
	expiryAlert(f, unmanagedExpiring+otherLeaf, false)
	f.must(admin.SetCertificateWarnings(t.Context(), all, false))
	expiryAlert(f, unmanagedExpiring+otherLeaf, true)
	expiryCount(f, "audit_log WHERE action='worker.certificate_warnings_changed'", 3)

	// Replaced on the host: the warning ends with the next inspection.
	seenAt(f, "three", npsInventory(end.AddDate(1, 0, 0), npsLeaf))
	f.watch()
	expiryAlert(f, unmanagedExpiring+otherLeaf, false)
	expiryAlert(f, condition, false)
}

// An agent that cannot tell which certificate a watched connector uses leads to one
// alert for the computer, and it closes when an inspection can tell.
func TestConnectorWhoseRenewalCannotBeSeen(t *testing.T) {
	f := newInitFixture(t)
	f.watchConnector()
	end := f.clk.Now().Add(30 * 24 * time.Hour)
	inventory := func(place string, ends map[string]time.Time) workerchan.InventoryResult {
		r := workerchan.InventoryResult{Discovery: &workerchan.Discovery{Coverage: map[string]string{"iis": "read"}}}
		s := workerchan.ServiceCertificates{Service: "entra_connector", State: "read"}
		for leaf, end := range ends {
			r.Certificates = append(r.Certificates, workerchan.Installed{Fingerprint: leaf, NotAfter: end})
			s.Uses = append(s.Uses, workerchan.ServiceUseSeen{Place: place, Fingerprint: leaf, NotAfter: &end})
		}
		r.Discovery.Services = []workerchan.ServiceCertificates{s}
		return r
	}
	const unsure, inUse = "Connector identity", "Connector certificate"
	// The earlier of two says nothing: the later one can be in use.
	seenAt(f, "one", inventory(unsure, map[string]time.Time{npsLeaf: end, otherLeaf: end.AddDate(0, 0, -29)}))
	f.watch()
	expiryAlert(f, cause.RenewalUnseen, false)
	f.clk.Set(end.Add(-13 * 24 * time.Hour))
	f.watch()
	a := expiryAlert(f, cause.RenewalUnseen, true)
	if !strings.Contains(a.Message, "cannot see whether the Microsoft Entra private network connector on ") || !strings.Contains(a.Message, end.UTC().Format(time.RFC3339)) {
		t.Fatal(a.Message)
	}
	f.watch()
	expiryCount(f, "alerts WHERE state='open'", 1)
	expiryCount(f, "audit_log WHERE action LIKE 'alert%' AND object_id='host'", 1)

	// The service is handled elsewhere.
	admin := f.s.As(Actor{ID: "admin", Role: authz.Admin})
	service := store.HostCertificateChoice{HostID: "host", Covers: store.CoversService, Value: "entra_connector"}
	f.must(admin.SetCertificateWarnings(t.Context(), service, true))
	expiryAlert(f, cause.RenewalUnseen, false)
	f.must(admin.SetCertificateWarnings(t.Context(), service, false))
	expiryAlert(f, cause.RenewalUnseen, true)

	// The agent reads the settings now. A renewed certificate ends the alert, and
	// one that was not renewed has the warning that names it.
	seenAt(f, "two", inventory(inUse, map[string]time.Time{npsLeaf: end}))
	f.watch()
	expiryAlert(f, cause.RenewalUnseen, false)
	expiryAlert(f, unmanagedExpiring+npsLeaf, true)
	seenAt(f, "three", inventory(inUse, map[string]time.Time{otherLeaf: end.AddDate(0, 6, 0)}))
	f.watch()
	expiryCount(f, "alerts WHERE state='open'", 0)
}

func TestUnmanagedWarningOnlyOnce(t *testing.T) {
	soon := func(f *initFixture) time.Time { return f.clk.Now().Add(5 * 24 * time.Hour) }
	for name, c := range map[string]struct {
		leaf  string
		setup func(*initFixture)
		want  bool
	}{
		"nobody warns":      {npsLeaf, func(*initFixture) {}, true},
		"newest version":    {initTarget, func(*initFixture) {}, false},
		"replaced version":  {initServed, func(*initFixture) {}, true},
		"archived":          {initTarget, func(f *initFixture) { f.exec(`UPDATE certificates SET paused=1,archived=1`) }, true},
		"monitored":         {npsLeaf, func(f *initFixture) { monitored(f, 0) }, false},
		"monitoring paused": {npsLeaf, func(f *initFixture) { monitored(f, 1) }, true},
		"host revoked":      {npsLeaf, func(f *initFixture) { f.exec(`UPDATE worker_hosts SET state='revoked'`) }, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newInitFixture(t)
			seenAt(f, "one", npsInventory(soon(f), c.leaf))
			c.setup(f)
			f.watch()
			expiryAlert(f, unmanagedExpiring+c.leaf, c.want)
		})
	}
}

func monitored(f *initFixture, paused int) {
	f.exec(`INSERT INTO monitored_endpoints(id,name,host,port,protocol,sni,interval_seconds,thresholds,paused,next_probe_ms) VALUES('ep','Wi-Fi','10.10.0.9',443,'tls','',3600,'[14]',?,0)`, paused)
	f.exec(`INSERT INTO jobs(id,kind,subject_type,subject_id,state,idempotency_key,next_run_ms,created_ms,updated_ms) VALUES('probe','monitor','x','x','succeeded','probe',0,0,0)`)
	f.exec(`INSERT INTO monitor_observations(endpoint_id,job_id,revision,checked_ms,status,fingerprint) VALUES('ep','probe',1,0,'observed',?)`, npsLeaf)
}

// A service with a binding is left to the delivery. One that shares its old
// certificate with it is not.
func TestUnmanagedPlacesBesideBindings(t *testing.T) {
	f := newInitFixture(t)
	end := f.clk.Now().Add(5 * 24 * time.Hour)
	ldaps := workerchan.CertificateUse{Provider: "ldaps", Place: "Local TLS dc01.example.test:636", Fingerprint: initServed}
	inventory := npsInventory(end, initServed, ldaps)
	inventory.Discovery.Services = []workerchan.ServiceCertificates{}
	seenAt(f, "one", inventory)
	f.watch()
	expiryAlert(f, unmanagedExpiring+initServed, false)
	seenAt(f, "two", npsInventory(end, initServed, ldaps))
	f.watch()
	a := expiryAlert(f, unmanagedExpiring+initServed, true)
	if !strings.HasPrefix(a.Message, "Network Policy Server on ") {
		t.Fatalf("only the service without a binding is meant: %s", a.Message)
	}
	// A listener of its own is a place of its own, whatever else has the same
	// certificate.
	inventory.Discovery.Coverage["http_sys"] = "read"
	inventory.Discovery.Uses = append(inventory.Discovery.Uses, workerchan.CertificateUse{Provider: "http_sys", Place: "ip 0.0.0.0:8443", Fingerprint: initServed})
	seenAt(f, "three", inventory)
	f.watch()
	a = expiryAlert(f, unmanagedExpiring+initServed, true)
	if !strings.HasPrefix(a.Message, "HTTP.sys application on ") {
		t.Fatalf("the listener is not named: %s", a.Message)
	}
}

// An inspection that could not read a service says nothing about it.
func TestUnreadServiceKeepsItsWarning(t *testing.T) {
	f := newInitFixture(t)
	condition := unmanagedExpiring + npsLeaf
	end := f.clk.Now().Add(24 * time.Hour)
	unread := func(state string) workerchan.InventoryResult { return unreadNPS(end, state) }
	seenAt(f, "one", npsInventory(end, npsLeaf))
	f.watch()
	expiryAlert(f, condition, true)
	read := f.clk.Now().Add(-2 * time.Minute)

	noServices := unread("unavailable")
	noServices.Discovery.Services = nil
	for id, inventory := range map[string]workerchan.InventoryResult{
		"unavailable": unread("unavailable"), "present": unread("present"), "no catalogue": noServices, "delivery": {Bindings: []workerchan.Selection{}},
	} {
		seenAt(f, id, inventory)
		f.watch()
		expiryAlert(f, condition, true)
	}
	// The same after the server has started again, and past the end.
	f.s = &Service{DB: f.db, Clock: f.clk, Audit: f.s.Audit, Engine: f.s.Engine, Workers: f.s.Workers}
	f.clk.Set(end.Add(time.Hour))
	f.watch()
	if a := expiryAlert(f, condition, true); !strings.Contains(a.Message, "ended on "+end.UTC().Format(time.RFC3339)) {
		t.Fatalf("the known end is lost: %s", a.Message)
	}
	c, err := f.s.UnmanagedHostCertificate(t.Context(), "host", npsLeaf)
	if err != nil || !c.ObservedAt.Equal(read.Truncate(time.Millisecond)) {
		t.Fatalf("when it was read: %+v %v, want %v", c, err, read)
	}
	seenAt(f, "gone", unread("read"))
	f.watch()
	expiryAlert(f, condition, false)
}

// Two inspections of Exchange, as the agent reports them, and whether the
// warning about the first certificate is open after the second. The test of
// the agent (Exchange.Tests.ps1) makes the same reports from its settings.
func TestExchangeWarningOverTwoInspections(t *testing.T) {
	raw, err := os.ReadFile("../../worker/windows/tests/fixtures/exchange-reports.json")
	if err != nil {
		t.Fatal(err)
	}
	var reports map[string]*workerchan.ServiceCertificates
	if err := json.Unmarshal(raw, &reports); err != nil {
		t.Fatal(err)
	}
	leaf := fmt.Sprintf("%x", sha256.Sum256([]byte{0x80}))
	for _, c := range []struct {
		first, second string
		open          bool
		why           string
	}{
		{"Relay", "Relay", true, "nothing changed"},
		{"Relay", "a lower port", true, "the port still presents it, whatever other ports the connector has"},
		{"Relay", "a lower port, no answer", true, "nobody saw what the port presents now"},
		{"a lower port", "Relay", true, "the port still presents it"},
		{"Relay", "a higher port", true, "the port still presents it"},
		{"Relay", "another port", false, "the connector does not listen there any more"},
		{"Relay", "renamed", true, "the port presents it under the new name"},
		{"Relay", "renamed, no answer", true, "it is the same connector, and nobody saw what the port presents now"},
		{"Relay", "between servers, no answer", true, "the same with another role"},
		{"Relay", "another takes its name", true, "the connector has a new name and gave no answer; the certificate seen is that of the other one"},
		{"Relay", "removed, another on its port", false, "the list is complete and the connector is not in it, whatever another one on this port says"},
		{"Relay", "another connector on its port", true, "the port cannot be asked for this connector now"},
		{"Relay", "removed, another port fails", false, "the list is complete and the connector is not in it"},
		{"Relay", "removed, list cut", true, "the connector can be behind the end of the list"},
		{"Relay", "refused", true, "a refusal does not say what the port has"},
		{"Relay", "no STARTTLS", false, "the port says that it has no TLS"},
		{"Relay", "replaced", false, "the port presents another one"},
		{"IMAP", "IMAP stopped", false, "a stopped service presents nothing"},
		{"Relay", "unavailable", true, "the agent could not read Exchange"},
		{"Relay", "no Exchange", false, "Exchange is gone"},
		{"Relay", "", true, "an agent that does not look at Exchange says nothing about it"},
	} {
		t.Run(c.first+", then "+c.second, func(t *testing.T) {
			f := newInitFixture(t)
			inspect := func(name string) {
				d := &workerchan.Discovery{Coverage: map[string]string{"exchange": "read"}, Services: []workerchan.ServiceCertificates{}}
				if name != "" {
					d.Services = append(d.Services, *reports[name])
				}
				seenAt(f, name+f.clk.Now().String(), workerchan.InventoryResult{Certificates: []workerchan.Installed{}, Discovery: d})
				f.watch()
			}
			f.clk.Set(reports["Relay"].Uses[0].NotAfter.AddDate(0, 0, -5))
			inspect(c.first)
			expiryAlert(f, unmanagedExpiring+leaf, true)
			inspect(c.second)
			t.Log(c.why)
			expiryAlert(f, unmanagedExpiring+leaf, c.open)
		})
	}
}

// A host with many certificates does not fill the list of alerts.
func TestOneHostHasFewWarnings(t *testing.T) {
	f := newInitFixture(t)
	inventory := npsInventory(f.clk.Now(), npsLeaf)
	inventory.Certificates, inventory.Discovery.Services[0].Uses = nil, nil
	leaf := func(i int) string { return fmt.Sprintf("%064x", 1000-i) }
	for i := range warningsPerHost + 5 {
		end := f.clk.Now().Add(time.Duration(i+1) * time.Hour)
		inventory.Discovery.Services[0].Uses = append(inventory.Discovery.Services[0].Uses, workerchan.ServiceUseSeen{Place: fmt.Sprint(i), Fingerprint: leaf(i), NotAfter: &end})
	}
	seenAt(f, "many", inventory)
	f.watch()
	for i := range warningsPerHost + 5 {
		expiryAlert(f, unmanagedExpiring+leaf(i), i < warningsPerHost)
	}
	// The next one takes the place of the one that ends. That one ends all the same.
	options, err := f.s.WarningOptions(t.Context(), "host", leaf(0))
	f.must(err)
	for _, o := range options {
		if want := map[string]int{store.CoversService: warningsPerHost, store.CoversCertificate: 1}[o.Covers]; o.Here.Ends != want || o.Everywhere.Ends != want {
			t.Fatalf("%s ends %d here and %d everywhere, want %d", o.Covers, o.Here.Ends, o.Everywhere.Ends, want)
		}
	}
	// Whoever settles one sees the next.
	f.exec(`INSERT INTO host_certificate_choices(id,host_id,covers,value,actor,created_ms) VALUES('x','host','certificate',?,'admin',1)`, leaf(0))
	f.watch()
	expiryAlert(f, unmanagedExpiring+leaf(0), false)
	expiryAlert(f, unmanagedExpiring+leaf(warningsPerHost), true)
	// A certificate that ends before all of them takes no open warning away.
	end, early := f.clk.Now().Add(time.Minute), strings.Repeat("e", 64)
	inventory.Discovery.Services[0].Uses = append([]workerchan.ServiceUseSeen{{Place: "early", Fingerprint: early, NotAfter: &end}}, inventory.Discovery.Services[0].Uses...)
	seenAt(f, "more", inventory)
	f.watch()
	for i := 1; i <= warningsPerHost; i++ {
		expiryAlert(f, unmanagedExpiring+leaf(i), true)
	}
	expiryAlert(f, unmanagedExpiring+early, false)
}

// What a server inspected before this rule existed counts from the start.
func TestEarlierInspectionCounts(t *testing.T) {
	f := newInitFixture(t)
	seenAt(f, "one", npsInventory(f.clk.Now().Add(24*time.Hour), npsLeaf))
	f.exec(`UPDATE worker_hosts SET certificates_in_use=''`)
	f.watch()
	expiryAlert(f, unmanagedExpiring+npsLeaf, true)
}

// All inspections that are still kept count, in their order, and not only the
// last one. What a complete one no longer has stays away.
func TestEarlierInspectionsCountInOrder(t *testing.T) {
	const retired = "cc33333333333333333333333333333333333333333333333333333333333333"
	for name, first := range map[string]func(*initFixture){
		"the server looks first": func(*initFixture) {},
		"a report comes first": func(f *initFixture) {
			seenAt(f, "report", unreadNPS(f.clk.Now(), "unavailable"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newInitFixture(t)
			end := f.clk.Now().Add(24 * time.Hour)
			seenAt(f, "one", npsInventory(end, retired))
			seenAt(f, "two", npsInventory(end, npsLeaf))
			seenAt(f, "three", unreadNPS(end, "unavailable"))
			f.exec(`UPDATE worker_hosts SET certificates_in_use=''`)
			first(f)
			f.watch()
			expiryAlert(f, unmanagedExpiring+npsLeaf, true)
			expiryAlert(f, unmanagedExpiring+retired, false)
		})
	}
}

// unreadNPS is an inspection that says of the service only its state.
func unreadNPS(end time.Time, state string) workerchan.InventoryResult {
	i := npsInventory(end, npsLeaf)
	i.Discovery.Services[0] = workerchan.ServiceCertificates{Service: "nps", State: state, Uses: []workerchan.ServiceUseSeen{}}
	return i
}

func TestHostsAreInspectedAgain(t *testing.T) {
	f := newInitFixture(t)
	f.s.Engine.Register(workerchan.InspectionKind, f.s.Workers.InspectionHandler())
	jobs := func(want int) {
		t.Helper()
		f.exec(`UPDATE worker_hosts SET last_seen_ms=?`, store.Ms(f.clk.Now()))
		f.watch()
		expiryCount(f, "jobs WHERE kind='inspect_host' AND id<>'one'", want)
	}
	seenAt(f, "one", npsInventory(f.clk.Now().AddDate(1, 0, 0), npsLeaf))
	jobs(0)
	f.clk.Advance(6 * 24 * time.Hour)
	jobs(0)
	f.clk.Advance(24 * time.Hour)
	jobs(1)
	jobs(1) // the host has not answered yet, and it is not asked twice
	f.exec(`UPDATE policy SET inspect_days=0`)
	f.clk.Advance(30 * 24 * time.Hour)
	jobs(1)
	f.exec(`UPDATE policy SET inspect_days=7`)
	f.clk.Advance(time.Hour)
	f.watch() // a silent host has its own alert
	expiryCount(f, "jobs WHERE kind='inspect_host' AND id<>'one'", 1)
	jobs(2)
}
