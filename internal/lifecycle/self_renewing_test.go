package lifecycle

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// closedBecause is the reason in the history of the last alert that was closed.
func closedBecause(f *initFixture, condition string) string {
	f.t.Helper()
	var detail string
	f.must(f.db.SQL().QueryRowContext(f.t.Context(), `SELECT detail FROM audit_log WHERE action='alert.closed' AND detail->>'condition'=? ORDER BY seq DESC LIMIT 1`, condition).Scan(&detail))
	var d struct{ Reason string }
	f.must(json.Unmarshal([]byte(detail), &d))
	return d.Reason
}

func connectorChoice(host string) store.HostCertificateChoice {
	return store.HostCertificateChoice{HostID: host, Covers: store.CoversService, Value: "entra_connector"}
}

// The connector renews its certificate by itself, so nothing about it warns
// before somebody chooses to watch it: not a certificate in use that has ended,
// and not one of which nobody can say whether it is still in use.
func TestSelfRenewingServiceIsQuietUntilWatched(t *testing.T) {
	for name, c := range map[string]struct{ place, condition string }{
		"in use":         {"Connector certificate", unmanagedExpiring + firstLeaf},
		"cannot be seen": {"Connector identity", cause.RenewalUnseen},
	} {
		t.Run(name, func(t *testing.T) {
			f := newInitFixture(t)
			seenAt(f, "one", connectorInventory("read", connectorUse(c.place, firstLeaf, f.clk.Now().Add(-300*day))))
			f.watch()
			expiryCount(f, "alerts", 0)

			for _, host := range []string{"host", ""} {
				f.quiet(connectorChoice(host), false)
				expiryAlert(f, c.condition, true)
				f.watch()
				expiryCount(f, "alerts WHERE state='open'", 1)
				f.quiet(connectorChoice(host), true)
				expiryAlert(f, c.condition, false)
				if got := closedBecause(f, c.condition); got != audit.NotWatched {
					t.Fatalf("the history says %q, but nothing was renewed", got)
				}
				expiryCount(f, "host_certificate_choices", 0)
			}
		})
	}
}

// An alert from before the update closes with the next look, and nothing says
// that the certificate was renewed. The person hears the same.
func TestOldWarningOfSelfRenewingServiceCloses(t *testing.T) {
	for condition, place := range map[string]string{unmanagedExpiring + firstLeaf: "Connector certificate", cause.RenewalUnseen: "Connector identity"} {
		t.Run(place, func(t *testing.T) {
			f := newInitFixture(t)
			expiryNotifications(f)
			seenAt(f, "one", connectorInventory("read", connectorUse(place, firstLeaf, f.clk.Now().Add(-day))))
			f.watchConnector()
			expiryAlert(f, condition, true)
			f.exec(`DELETE FROM host_certificate_choices`) // as the older version left it
			f.watch()
			expiryAlert(f, condition, false)
			if got := closedBecause(f, condition); got != audit.NotWatched {
				t.Fatalf("the history says %q", got)
			}
			var mail string
			f.must(f.db.SQL().QueryRowContext(t.Context(), `SELECT payload FROM notification_outbox ORDER BY rowid DESC LIMIT 1`).Scan(&mail))
			if !strings.Contains(mail, "does not warn about this any more") || !strings.Contains(mail, "does not know whether the certificate was renewed") {
				t.Fatalf("the message: %s", mail)
			}
		})
	}
	// One that was renewed has no such reason.
	f := newInitFixture(t)
	f.watchConnector()
	seenAt(f, "one", connectorInventory("read", connectorUse("Connector certificate", firstLeaf, f.clk.Now().Add(day))))
	f.watch()
	seenAt(f, "two", connectorInventory("read", connectorUse("Connector certificate", renewedLeaf, f.clk.Now().Add(170*day))))
	f.watch()
	if got := closedBecause(f, unmanagedExpiring+firstLeaf); got != "" {
		t.Fatalf("a renewed certificate closed with %q", got)
	}
}

// The choice for one computer comes before the one for all. What somebody chose
// before the update still means quiet.
func TestWatchChoices(t *testing.T) {
	f := newInitFixture(t)
	const condition = unmanagedExpiring + firstLeaf
	seenAt(f, "one", connectorInventory("read", connectorUse("Connector certificate", firstLeaf, f.clk.Now().Add(-day))))
	here, all := connectorChoice("host"), connectorChoice("")
	open := func(want bool, rows int) {
		t.Helper()
		f.watch()
		expiryAlert(f, condition, want)
		expiryCount(f, "host_certificate_choices", rows)
	}
	f.exec(`INSERT INTO host_certificate_choices(id,host_id,covers,value,actor,created_ms) VALUES('old','host','service','entra_connector','admin',1)`)
	open(false, 1)
	f.quiet(all, false)
	open(false, 2) // the older choice for this computer stays
	f.quiet(here, false)
	open(true, 1) // the choice for all says it already
	f.quiet(here, true)
	open(false, 2) // not here, but everywhere else
	f.quiet(here, false)
	open(true, 1)
	f.quiet(all, true)
	open(false, 0)
	f.quiet(here, false)
	open(true, 1)
	f.quiet(all, true) // off for all already; this computer has a choice of its own
	open(true, 1)
	f.quiet(here, true)
	open(false, 0)
	expiryCount(f, "audit_log WHERE action='worker.certificate_warnings_changed'", 7)
	f.quiet(all, true)
	expiryCount(f, "audit_log WHERE action='worker.certificate_warnings_changed'", 7)
	// Everything on the computer is quiet, whatever is watched.
	f.quiet(all, false)
	f.quiet(store.HostCertificateChoice{HostID: "host", Covers: store.CoversComputer}, true)
	open(false, 2)
	// The way from the warning itself ends it too, and says so before.
	f.quiet(store.HostCertificateChoice{HostID: "host", Covers: store.CoversComputer}, false)
	f.quiet(here, false)
	options, err := f.s.WarningOptions(t.Context(), "host", firstLeaf)
	if f.must(err); len(options) != 2 || options[0].Covers != store.CoversService || options[0].Here.Ends != 1 || options[0].Everywhere.Ends != 1 {
		t.Fatalf("what the dialog offers: %+v", options)
	}
}

// A certificate that another service uses too warns for that one alone. An
// inspection that could not read everything neither removes the old entry of the
// connector nor says that it was seen again.
func TestSelfRenewingServiceSharesItsCertificate(t *testing.T) {
	f := newInitFixture(t)
	const condition = unmanagedExpiring + firstLeaf
	end := f.clk.Now().Add(5 * day)
	sql := func(state string, connector ...workerchan.ServiceUseSeen) workerchan.InventoryResult {
		i := connectorInventory(state, connector...)
		i.Discovery.Services = append(i.Discovery.Services, workerchan.ServiceCertificates{Service: "sql_server", State: "read",
			Uses: []workerchan.ServiceUseSeen{{Place: "Instance MSSQLSERVER", Fingerprint: firstLeaf, NotAfter: &end}}})
		return i
	}
	services := func(i workerchan.InventoryResult) []SelfRenewingService {
		t.Helper()
		out, err := f.s.SelfRenewingServices(t.Context(), "host", i)
		f.must(err)
		return out
	}
	complete := sql("read", connectorUse("Connector certificate", firstLeaf, end))
	seenAt(f, "complete", complete)
	read := f.clk.Now()
	f.watch()
	a := expiryAlert(f, condition, true)
	if !strings.HasPrefix(a.Message, "SQL Server on ") {
		t.Fatalf("only the service that nobody renews is meant: %s", a.Message)
	}
	if got := services(complete); len(got) != 1 || got[0].State != "read" || got[0].Watched || got[0].Last == nil || got[0].Last.SeenAt == nil || !got[0].Last.SeenAt.Equal(read) {
		t.Fatalf("a complete inspection: %+v", got)
	}
	f.clk.Advance(day)
	partial := sql("partial", connectorUse("Connector certificate", "", end))
	seenAt(f, "partial", partial)
	// SQL Server was read again, which says nothing about the connector.
	if got := services(partial); len(got) != 1 || got[0].State != "unread" || got[0].Last == nil || got[0].Last.Fingerprint != firstLeaf || got[0].Last.SeenAt == nil || !got[0].Last.SeenAt.Equal(read) {
		t.Fatalf("a partial inspection confirms or removes the old entry: %+v", got)
	}
	f.watchConnector()
	if a = expiryAlert(f, condition, true); !strings.HasPrefix(a.Message, "SQL Server, Microsoft Entra private network connector on ") && !strings.HasPrefix(a.Message, "Microsoft Entra private network connector, SQL Server on ") {
		t.Fatalf("watched, both are meant: %s", a.Message)
	}
	f.quiet(connectorChoice(""), true)
	if a = expiryAlert(f, condition, true); !strings.HasPrefix(a.Message, "SQL Server on ") {
		t.Fatalf("not watched any more: %s", a.Message)
	}
	// The service is gone.
	gone := sql("read")
	gone.Discovery.Services = gone.Discovery.Services[1:]
	seenAt(f, "gone", gone)
	if got := services(gone); len(got) != 0 {
		t.Fatalf("the service is not there any more: %+v", got)
	}
	f.quiet(store.HostCertificateChoice{HostID: "host", Covers: store.CoversService, Value: "sql_server"}, true)
	expiryAlert(f, condition, false)
}

// When the last entry of the connector goes, and when it stays.
func TestSelfRenewingEntryLeavesOnlyWithProof(t *testing.T) {
	end := time.Date(2025, 12, 13, 9, 0, 0, 0, time.UTC)
	unsure, inUse := connectorUse("Connector identity", firstLeaf, end), connectorUse("Connector certificate", firstLeaf, end)
	unread := connectorInventory("partial", connectorUse("Connector certificate", "", end))
	noServices := connectorInventory("read")
	noServices.Discovery.Services = nil
	absent := connectorInventory("read")
	absent.Discovery.Services = []workerchan.ServiceCertificates{}
	for name, c := range map[string]struct {
		first workerchan.ServiceUseSeen
		then  workerchan.InventoryResult
		stays bool
	}{
		"unsure, settings unreadable":           {unsure, connectorInventory("partial"), true},
		"unsure, the one in use cannot be read": {unsure, unread, true},
		"unsure, not read at all":               {unsure, connectorInventory("unavailable"), true},
		"unsure, no services in the report":     {unsure, noServices, true},
		"unsure, read and gone":                 {unsure, connectorInventory("read"), false},
		"unsure, another one is in use":         {unsure, connectorInventory("read", connectorUse("Connector certificate", renewedLeaf, end.Add(400*day))), false},
		"unsure, replaced":                      {unsure, connectorInventory("partial", connectorUse("Connector certificate", "", end), connectorUse(replacedPlace, firstLeaf, end)), false},
		"unsure, no connector":                  {unsure, absent, false},
		"in use, cannot be read now":            {inUse, unread, true},
		"in use, settings unreadable":           {inUse, connectorInventory("partial"), true},
		"in use, another one is in use":         {inUse, connectorInventory("read", connectorUse("Connector certificate", renewedLeaf, end.Add(400*day))), false},
		"in use, no connector":                  {inUse, absent, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newInitFixture(t)
			seenAt(f, "one", connectorInventory("read", c.first))
			read := f.clk.Now()
			f.clk.Advance(day)
			seenAt(f, "two", c.then)
			hosts, err := inspectedHosts(t.Context(), f.db.SQL(), "host")
			f.must(err)
			var kept *workerchan.CertificateInUse
			for i, u := range hosts[0].uses {
				if u.Fingerprint == firstLeaf {
					kept = &hosts[0].uses[i]
				}
			}
			if (kept != nil) != c.stays {
				t.Fatalf("the entry stays: %v, want %v", kept != nil, c.stays)
			}
			if kept != nil && kept.Seen.After(read) {
				t.Fatalf("an incomplete inspection confirmed it: %v, read %v", kept.Seen, read)
			}
			// The page shows it for as long.
			got, err := f.s.SelfRenewingServices(t.Context(), "host", c.then)
			f.must(err)
			shown := slices.ContainsFunc(got, func(x SelfRenewingService) bool {
				return x.State != "read" && x.Last != nil && x.Last.Fingerprint == firstLeaf && x.Last.SeenAt != nil && x.Last.SeenAt.Equal(read)
			})
			if shown != c.stays {
				t.Fatalf("the page shows it: %v, want %v: %+v", shown, c.stays, got)
			}
		})
	}
}

// Whoever turned the warnings on has to see whether they come. An older choice that
// keeps the certificate quiet still counts, for both alerts, and is named.
func TestWarningsComeOrTheirBlockIsNamed(t *testing.T) {
	const issuer = "Example Connector CA"
	for alert, c := range map[string]struct{ place, condition string }{
		"in use":         {"Connector certificate", unmanagedExpiring + firstLeaf},
		"cannot be seen": {"Connector identity", cause.RenewalUnseen},
	} {
		for name, block := range map[string]store.HostCertificateChoice{
			"this certificate":            {HostID: "host", Covers: store.CoversCertificate, Value: firstLeaf},
			"this certificate everywhere": {Covers: store.CoversCertificate, Value: firstLeaf},
			"the issuer":                  {HostID: "host", Covers: store.CoversIssuer, Value: issuer},
			"the issuer everywhere":       {Covers: store.CoversIssuer, Value: issuer},
			"the computer":                {HostID: "host", Covers: store.CoversComputer},
			"the service here":            connectorChoice("host"),
		} {
			t.Run(alert+", "+name, func(t *testing.T) {
				f := newInitFixture(t)
				end := f.clk.Now().Add(-day)
				i := connectorInventory("read", connectorUse(c.place, firstLeaf, end))
				i.Certificates = []workerchan.Installed{{Fingerprint: firstLeaf, NotAfter: end, Details: &workerchan.CertificateDetails{Issuer: issuer}}}
				seenAt(f, "one", i)
				f.watchConnector()
				check := func(warns bool) {
					t.Helper()
					f.watch()
					expiryAlert(f, c.condition, warns)
					got, err := f.s.SelfRenewingServices(t.Context(), "host", i)
					f.must(err)
					quiet, err := f.s.QuietComputers(t.Context(), "entra_connector")
					f.must(err)
					if len(got) != 1 || got[0].Warns != warns || warns != (len(got[0].Blocks) == 0) || warns != (len(quiet) == 0) {
						t.Fatalf("warnings come: %v, the page says %+v, all computers but %+v", warns, got, quiet)
					}
					if !warns && (len(got[0].Blocks) != 1 || got[0].Blocks[0].Covers != block.Covers || got[0].Blocks[0].Value != block.Value || len(quiet) != 1 || quiet[0].HostID != "host" || quiet[0].Hostname == "" || len(quiet[0].Blocks) != 1 || quiet[0].Blocks[0].Covers != block.Covers) {
						t.Fatalf("the block is not named: %+v, %+v", got[0].Blocks, quiet)
					}
				}
				check(true)
				f.quiet(block, true)
				check(false)
				f.quiet(block, false)
				check(true)
				// The same is known before anybody turns the warnings on.
				f.quiet(connectorChoice(""), true)
				if quiet, err := f.s.QuietComputers(t.Context(), "entra_connector"); err != nil || len(quiet) != 0 {
					t.Fatalf("nothing keeps it quiet: %+v, %v", quiet, err)
				}
				if block.Covers != store.CoversService {
					f.quiet(block, true)
					if quiet, err := f.s.QuietComputers(t.Context(), "entra_connector"); err != nil || len(quiet) != 1 {
						t.Fatalf("the block is not known before: %+v, %v", quiet, err)
					}
				}
			})
		}
	}
}

// The store of the computer keeps certificates that the connector has replaced. To
// find one there says neither that it is in use nor when it was.
func TestALeftoverIsNotTheCertificateInUse(t *testing.T) {
	f := newInitFixture(t)
	end := f.clk.Now().Add(-day)
	leftover := connectorUse("Connector identity", renewedLeaf, end.Add(100*day))
	last := func(i workerchan.InventoryResult) workerchan.LastSeen {
		t.Helper()
		got, err := f.s.SelfRenewingServices(t.Context(), "host", i)
		if f.must(err); len(got) != 1 || got[0].Last == nil {
			t.Fatalf("the page shows %+v", got)
		}
		return *got[0].Last
	}
	read := f.clk.Now()
	seenAt(f, "one", connectorInventory("read", connectorUse("Connector certificate", firstLeaf, end)))
	for n, i := range []workerchan.InventoryResult{
		connectorInventory("partial", leftover),
		connectorInventory("partial", leftover, connectorUse("Connector identity", firstLeaf, end)),
	} {
		id := []string{"two", "three"}[n]
		f.clk.Advance(day)
		seenAt(f, id, i)
		if got := last(i); got.Fingerprint != firstLeaf || got.Leftover || got.SeenAt == nil || !got.SeenAt.Equal(read) {
			t.Fatalf("inspection %s: %+v, it was read %v", id, got, read)
		}
	}
	// The warning is about the same one.
	f.watchConnector()
	expiryAlert(f, unmanagedExpiring+firstLeaf, true)
	expiryAlert(f, cause.RenewalUnseen, false)

	// Without one that was in use, the leftover is all there is, and is called that.
	f = newInitFixture(t)
	i := connectorInventory("partial", leftover)
	seenAt(f, "one", i)
	f.clk.Advance(day)
	seenAt(f, "two", i)
	if got := last(i); got.Fingerprint != renewedLeaf || !got.Leftover || got.SeenAt == nil || !got.SeenAt.Equal(f.clk.Now()) {
		t.Fatalf("only in the store: %+v", got)
	}
}

func addWorkerHost(f *initFixture, id, hostname, fp string) {
	f.t.Helper()
	f.exec(`INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,mode,expires_ms,windows_payload_version)
		VALUES(?,?,'10.10.0.20','lab',?,'active',?,x'01','inspect',?,'1.1.44')`,
		id, hostname, fp, store.Ms(f.clk.Now()), store.Ms(f.clk.Now().Add(365*day)))
}

func seenOn(f *initFixture, hostID, id string, inventory workerchan.InventoryResult) {
	f.t.Helper()
	at := store.Ms(f.clk.Now())
	f.exec(`INSERT INTO jobs(id,kind,subject_type,subject_id,state,idempotency_key,next_run_ms,created_ms,updated_ms) VALUES(?,?,'worker_host',?,'succeeded',?,0,?,?)`,
		id, workerchan.InspectionKind, hostID, id, at, at)
	f.exec(`INSERT INTO worker_operations(id,call_key,host_id,job_id,operation,state,offered_ms) VALUES(?,?,'`+hostID+`',?,'{}','reported',?)`, "op"+id, id, id, at)
	f.exec(`INSERT INTO worker_observations(operation_id,host_id,job_id,observed_ms,kind,result) VALUES(?,?,'`+id+`',?,'inventory',?)`, "op"+id, hostID, at, store.JSONString(inventory))
	f.must(f.db.Tx(f.t.Context(), func(tx *sql.Tx) error {
		return workerchan.KeepCertificatesInUse(f.t.Context(), tx, hostID)
	}))
}

func openAlertsOn(f *initFixture, hostID string) []string {
	f.t.Helper()
	rows, err := f.db.SQL().QueryContext(f.t.Context(), `SELECT condition FROM alerts WHERE object_type='worker_host' AND object_id=? AND state='open' ORDER BY condition`, hostID)
	f.must(err)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var cond string
		f.must(rows.Scan(&cond))
		out = append(out, cond)
	}
	f.must(rows.Err())
	return out
}

// Each choice counts for itself: one for all computers leaves those that
// somebody made for a single one, and the dialog says so before.
func TestAChoiceForAllLeavesTheSingleOnes(t *testing.T) {
	for _, scope := range []string{"host", ""} {
		t.Run("scope "+scope, func(t *testing.T) {
			f := newInitFixture(t)
			addWorkerHost(f, "hostB", "app02.lab.example.test", strings.Repeat("ef", 32))
			addWorkerHost(f, "hostC", "app03.lab.example.test", strings.Repeat("cd", 32))
			ending := connectorInventory("read", connectorUse("Connector certificate", renewedLeaf, f.clk.Now().Add(day)))
			seenOn(f, "host", "a1", ending)
			seenOn(f, "hostB", "b1", connectorInventory("partial", connectorUse("Connector identity", firstLeaf, f.clk.Now().Add(-20*day))))
			seenOn(f, "hostC", "c1", ending)
			for _, id := range []string{"host", "hostB", ""} {
				f.quiet(connectorChoice(id), false)
			}
			// The one for all came last, so the single ones say something of their own.
			expiryCount(f, "host_certificate_choices WHERE watch=1", 3)
			f.watch()
			open := func() [3]int {
				return [3]int{len(openAlertsOn(f, "host")), len(openAlertsOn(f, "hostB")), len(openAlertsOn(f, "hostC"))}
			}
			if got := open(); got != [3]int{1, 1, 1} {
				t.Fatalf("open before: %v", got)
			}
			options, err := f.s.WarningOptions(t.Context(), "host", renewedLeaf)
			f.must(err)
			offered, want, remains := options[0].Here, [3]int{0, 1, 1}, 0
			if scope == "" {
				offered, want, remains = options[0].Everywhere, [3]int{1, 1, 0}, 1
			}
			if options[0].Covers != store.CoversService || offered.Ends != 1 || len(offered.Remains) != remains {
				t.Fatalf("offered: %+v", options[0])
			}
			f.quiet(connectorChoice(scope), true)
			if got := open(); got != want {
				t.Fatalf("open after: %v, want %v", got, want)
			}
		})
	}
}

// The warning that a renewal cannot be seen takes no place of the 20 about
// certificates that end, whichever of them came first.
func TestARenewalUnseenDoesNotCountAsOneOfTwenty(t *testing.T) {
	for _, first := range []string{"unseen", "ending"} {
		t.Run(first+" first", func(t *testing.T) {
			f := newInitFixture(t)
			f.watchConnector()
			unseen := connectorInventory("partial", connectorUse("Connector identity", firstLeaf, f.clk.Now().Add(-day))).Discovery.Services[0]
			nps := workerchan.ServiceCertificates{Service: "nps", State: "read"}
			for i := range warningsPerHost + 2 {
				end := f.clk.Now().Add(time.Duration(i+1) * time.Hour)
				nps.Uses = append(nps.Uses, workerchan.ServiceUseSeen{Place: string(rune('A' + i)), Fingerprint: fmt.Sprintf("%064x", 0xa00+i), NotAfter: &end})
			}
			inv := connectorInventory("read")
			inv.Discovery.Services = []workerchan.ServiceCertificates{unseen}
			if first == "ending" {
				inv.Discovery.Services[0] = nps
			}
			seenAt(f, "one", inv)
			f.watch()
			inv.Discovery.Services = []workerchan.ServiceCertificates{unseen, nps}
			seenAt(f, "two", inv)
			f.watch()
			open := openAlertsOn(f, "host")
			if len(open) != warningsPerHost+1 || !slices.Contains(open, cause.RenewalUnseen) {
				t.Fatalf("%d open: %v", len(open), open)
			}
		})
	}
}

// M2: Two store-only identities with equal expiry must pick the same
// certificate in LastInUse, SelfRenewingServices, QuietComputers and alerts,
// regardless of input order.
func TestEqualExpiryTieBreakMatchesInBothOrders(t *testing.T) {
	for name, order := range map[string][]string{
		"smaller first": {firstLeaf, renewedLeaf},
		"larger first":  {renewedLeaf, firstLeaf},
	} {
		t.Run(name, func(t *testing.T) {
			f := newInitFixture(t)
			end := f.clk.Now().Add(-day)
			inv := connectorInventory("partial",
				connectorUse("Connector identity", order[0], end),
				connectorUse("Connector identity", order[1], end),
			)
			seenAt(f, "one", inv)
			f.watchConnector()
			// Mute only the smaller fingerprint (firstLeaf). Both orders must pick
			// firstLeaf, so API, QuietComputers and alerts all see it as muted.
			f.quiet(store.HostCertificateChoice{HostID: "host", Covers: store.CoversCertificate, Value: firstLeaf}, true)
			f.watch()
			expiryAlert(f, cause.RenewalUnseen, false)
			got, err := f.s.SelfRenewingServices(t.Context(), "host", inv)
			f.must(err)
			if len(got) != 1 || got[0].Last == nil || got[0].Last.Fingerprint != firstLeaf || got[0].Warns || len(got[0].Blocks) != 1 {
				t.Fatalf("order %s: SelfRenewingServices = %+v", name, got)
			}
			quiet, err := f.s.QuietComputers(t.Context(), "entra_connector")
			f.must(err)
			if len(quiet) != 1 || quiet[0].HostID != "host" || len(quiet[0].Blocks) != 1 || quiet[0].Blocks[0].Value != firstLeaf {
				t.Fatalf("order %s: QuietComputers = %+v", name, quiet)
			}
		})
	}
}

// A restore suspends every computer. Their certificates still end, so the
// warnings stay, and the page says the same as the alerts.
func TestASuspendedComputerKeepsItsWarnings(t *testing.T) {
	f := newInitFixture(t)
	end := f.clk.Now().Add(-day)
	inv := connectorInventory("read", connectorUse("Connector certificate", firstLeaf, end))
	seenAt(f, "one", inv)
	f.watchConnector()
	f.watch()
	for _, reason := range []string{"", "host_suspended_after_restore", ""} {
		f.exec(`UPDATE worker_hosts SET suspension_reason=? WHERE id='host'`, reason)
		f.watch()
		expiryAlert(f, unmanagedExpiring+firstLeaf, true)
		got, err := f.s.SelfRenewingServices(t.Context(), "host", inv)
		f.must(err)
		if len(got) != 1 || !got[0].Warns || got[0].Last == nil || got[0].Last.Fingerprint != firstLeaf {
			t.Fatalf("suspended for %q: %+v", reason, got)
		}
	}
}

// The preview of a choice works with the rules that saving it leaves behind.
func TestThePreviewUsesTheRulesThatSavingLeaves(t *testing.T) {
	f := newInitFixture(t)
	addWorkerHost(f, "other", "other.example.test", "ff")
	key := func(rules []store.HostCertificateChoice) (out []string) {
		for _, c := range rules {
			out = append(out, fmt.Sprintf("%s|%s|%s|%t", c.HostID, c.Covers, c.Value, c.Watch))
		}
		slices.Sort(out)
		return out
	}
	set := func(host, service string, elsewhere bool) store.HostCertificateChoice {
		t.Helper()
		c := store.HostCertificateChoice{HostID: host, Covers: store.CoversService, Value: service}
		f.quiet(c, elsewhere)
		return c
	}
	read := func() []store.HostCertificateChoice {
		t.Helper()
		rules, err := store.HostCertificateChoices(t.Context(), f.db.SQL())
		f.must(err)
		return rules
	}
	// Every order of two earlier choices, then every choice that somebody else renews it.
	type step struct {
		host      string
		elsewhere bool
	}
	steps := []step{{"", true}, {"", false}, {"host", true}, {"host", false}, {"other", true}, {"other", false}}
	for _, service := range []string{"entra_connector", "nps"} {
		for _, one := range steps {
			for _, two := range steps {
				for _, last := range []string{"", "host", "other"} {
					f.exec(`DELETE FROM host_certificate_choices`)
					set(one.host, service, one.elsewhere)
					set(two.host, service, two.elsewhere)
					want := certificateRules(read()).with(store.HostCertificateChoice{HostID: last, Covers: store.CoversService, Value: service})
					set(last, service, true)
					if got := read(); !slices.Equal(key(got), key(want)) {
						t.Fatalf("%s, %+v, %+v, then %q: saved %v, preview %v", service, one, two, last, key(got), key(want))
					}
				}
			}
		}
	}
}
