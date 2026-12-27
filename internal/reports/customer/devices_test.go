package customer

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// device is a client certificate through a profile whose name is nobody's
// business but the provider's.
func (f *fixture) device(id, team, report string, issued, expires time.Time) (version string) {
	f.t.Helper()
	name := id + ".harbor.example.test"
	f.certificate(id, team, name)
	f.exec(`UPDATE certificates SET paused=1 WHERE id=?`, id)
	version = f.version(id, "scep:", issued, expires, name)
	f.exec(`UPDATE versions SET purpose='client' WHERE id=?`, version)
	f.exec(`INSERT OR IGNORE INTO scep_profiles(id,name,ca_id,environment,policy,created_by,created_ms,updated_ms) VALUES('scp_secret','internal phones','ca','production','{"authorization":"intune"}','',0,0)`)
	f.exec(`INSERT INTO scep_requests(id,profile_id,transaction_id,message_type,request_hash,key_hash,identity,key_type,state,certificate_id,version_id,report_state,created_ms,updated_ms)
		VALUES('r-'||?1,'scp_secret',?1,'19',?1,?1,'{}','ecdsa-p256','issued',?1,?2,?3,0,0)`, id, version, report)
	return version
}

func (r *Report) rowsOf(t *testing.T, kind string) (out [][]string) {
	t.Helper()
	var table bytes.Buffer
	if err := r.WriteCSV(&table); err != nil {
		t.Fatal(err)
	}
	in := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(table.Bytes(), []byte("\ufeff"))))
	if r.Language == "de" {
		in.Comma = ';'
	}
	rows, err := in.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row[0] == r.T("csv.kind."+kind) {
			out = append(out, row)
		}
	}
	return out
}

func TestDevicesHaveTheirOwnSection(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.alert("certificate", "other", "deploy_failed", day(9, 1, 8), day(9, 1, 9), "") // The records begin here.
	f.certificate("shop", "team_a", "shop.harbor.example.test")
	f.version("shop", "ord_", day(9, 2, 8), day(12, 30, 8), "shop.harbor.example.test")
	first := f.device("d-none", "team_a", "", day(9, 2, 8), day(12, 30, 8))
	f.device("d-pending", "team_a", "pending", day(11, 5, 8), day(12, 31, 8))
	f.device("d-sent", "team_a", "sent", day(9, 3, 8), day(11, 20, 8))
	f.exec(`UPDATE versions SET purpose='client' WHERE id=?`, f.version("d-sent", "scep:", day(11, 10, 8), day(12, 31, 8), "d-sent.harbor.example.test"))
	f.device("d-failed", "team_a", "failed", day(9, 2, 8), day(12, 6, 8))
	f.device("d-ended", "team_a", "", day(9, 2, 8), day(11, 20, 8))
	f.device("d-waits", "team_a", "", day(9, 2, 8), day(12, 30, 8))
	f.alert("certificate", "d-waits", "scep_acme_withheld", day(11, 20, 8), time.Time{}, "")
	f.alert("certificate", "d-ended", cause.Expiring, day(11, 10, 8), time.Time{}, "")
	f.device("rival", "team_b", "sent", day(9, 2, 8), day(12, 30, 8))
	f.clk.Set(day(12, 1, 7))

	for _, language := range []string{"en", "de"} {
		d := f.definition(ScopeTeam)
		d.Language, d.Annex = language, true
		r := f.build(d, "2026-11")
		c := r.Devices
		if r.Total != 1 || c.Total != 6 || c.Issued != 2 || c.Renewed != 1 || len(r.Lapsed)+len(r.Unknown)+len(r.Rows) != 0 || r.New != 0 {
			t.Fatalf("%d servers, devices %+v, %d lapsed, %d new", r.Total, c, len(r.Lapsed), r.New)
		}
		for state, want := range map[string]int{deviceInOrder: 3, deviceEnding: 1, deviceEnded: 1, deviceWaiting: 1} {
			if c.States[state] != want {
				t.Errorf("%d are %s, not %d", c.States[state], state, want)
			}
		}
		for report, want := range map[string]int{"": 3, "pending": 1, "sent": 1, "failed": 1} {
			if c.Reports[report] != want {
				t.Errorf("%d reports are %q, not %d", c.Reports[report], report, want)
			}
		}
		if len(r.Asks) != 1 || len(r.Open) != 1 {
			t.Errorf("asks %+v, open %+v", r.Asks, r.Open)
		}
		page, _ := render(t, r)
		mail, err := r.Mail(false)
		if err != nil {
			t.Fatal(err)
		}
		words := map[string][]string{
			"en": {"With the server certificate, this report covers 7.", "In November, 2 got a new certificate, 1 of them as a renewal.", "Reports to Intune: 1 accepted, 1 still to be sent, 1 failed.",
				"not whether the device installed it", "Check 2 clients and devices that did not renew.", "1 has ended and 1 ends soon", "The server certificate</h2>"},
			"de": {"Mit dem Serverzertifikat umfasst dieser Bericht 7.", "Im November erhielten 2 ein neues Zertifikat, davon 1 als Erneuerung.", "Meldungen an Intune: 1 angenommen, 1 noch zu senden, 1 fehlgeschlagen.",
				"nicht, ob das Gerät es installiert hat", "Prüfen Sie 2 Clients und Geräte ohne Erneuerung.", "1 ist abgelaufen und 1 läuft bald ab", "Das Serverzertifikat</h2>"},
		}[language]
		for _, want := range words {
			if !strings.Contains(page, want) {
				t.Errorf("%s: the page lacks %q", language, want)
			}
		}
		if line := map[string]string{"en": "Clients and devices: 3 in order, 1 ending soon, 1 ended, 1 waiting for us.", "de": "Clients und Geräte: 3 in Ordnung, 1 bald ablaufend, 1 abgelaufen, 1 wartend auf uns."}[language]; !strings.Contains(mail.Text, line) || !strings.Contains(mail.HTML, line) {
			t.Errorf("%s: the mail says %s", language, mail.Text)
		}
		rows := r.rowsOf(t, "device")
		if len(rows) != 6 || len(r.rowsOf(t, "certificate")) != 1 {
			t.Errorf("%d devices in the CSV file", len(rows))
		}
		for _, row := range rows {
			said := map[string]string{"d-pending": r.T("intune.pending"), "d-sent": r.T("intune.sent"), "d-failed": r.T("intune.failed")}[strings.Split(row[1], ".")[0]]
			if row[3] != said || row[5] == "" || !slices.Contains(row, r.T("device.unseen")) {
				t.Errorf("a device in the CSV file: %q", row)
			}
		}
		everything := page + mail.Text + mail.HTML + fmt.Sprint(rows)
		for _, hidden := range []string{"scp_secret", "internal phones", "rival"} {
			if strings.Contains(everything, hidden) {
				t.Errorf("%s: the report names %q", language, hidden)
			}
		}
		for _, row := range rows {
			if strings.Contains(page+mail.Text+mail.HTML, row[1]) {
				t.Errorf("%s: the document names %s", language, row[1])
			}
		}
	}

	f.exec(`UPDATE certificates SET owner_team_id='team_b' WHERE id<>'d-none'`)
	r := f.build(f.definition(ScopeTeam), "2026-11")
	if head, _ := r.Headline(); r.Total != 0 || r.Devices.Total != 1 || head != "All certificates in this report belong to clients and devices." {
		t.Errorf("only devices: %d and %d, %q", r.Total, r.Devices.Total, head)
	}
	if page, _ := render(t, r); !strings.Contains(page, "One certificate belongs to a client or device") || strings.Contains(page, "server certificate") {
		t.Error("only devices: the section is wrong")
	}
	// A leaked key is said for itself, not only as one more that waits.
	facts{fixture: f}.leak("d-none", first, day(11, 25, 8))
	r = f.build(f.definition(ScopeTeam), "2026-11")
	if page, _ := render(t, r); r.Devices.Leaked != 1 || !strings.Contains(page, "The private key was reported as leaked, and the certificate is still valid.") {
		t.Errorf("a leaked key of a device: %+v, open %+v", r.Devices, r.Open)
	}
	// Once it is over, the report still speaks of devices only, and says what was.
	r.Marks, r.Open, r.Asks = []Mark{{Kind: "leaked", Name: "d-none.harbor.example.test", At: day(11, 25, 8)}}, nil, nil
	head, _ := r.Headline()
	if page, _ := render(t, r); head != "All certificates in this report belong to clients and devices." || !strings.Contains(page, "The private key of the certificate for <strong>d-none.harbor.example.test</strong> was reported as leaked") &&
		!strings.Contains(page, "The private key of the certificate for d-none.harbor.example.test was reported as leaked") || strings.Contains(page, "server certificate") {
		t.Errorf("a leaked key that is over: %q\n%s", head, page)
	}
}

// What a certificate did at a service stays in the report after the service is
// gone and the certificate counts as one of a device.
func TestDeviceKeepsWhatItsServiceShowed(t *testing.T) {
	t.Parallel()
	f := facts{newFixture(t), map[string]string{}}
	f.consumer("dev", "team_a")
	f.cert("one", "team_a")
	old := f.issue("one", at(1, 8, 0).AddDate(0, -1, 0), at(10, 8, 0))
	d := f.put("place", "one", old, at(1, 9, 0).AddDate(0, -1, 0), "one.harbor.example.test")
	f.saw(d, old, at(9, 8, 0), at(10, 10, 0), at(10, 12, 0))
	before := f.november(ScopeTeam, "en")
	if len(before.Down) != 1 || before.Total != 1 {
		t.Fatalf("%d interruptions, %d certificates", len(before.Down), before.Total)
	}
	f.exec(`UPDATE versions SET purpose='client'`)
	f.exec(`INSERT INTO scep_profiles(id,name,ca_id,environment,policy,created_by,created_ms,updated_ms) VALUES('p','p','ca','production','{}','',0,0)`)
	f.exec(`INSERT INTO scep_requests(id,profile_id,transaction_id,message_type,request_hash,key_hash,identity,key_type,state,certificate_id,version_id,created_ms,updated_ms)
		VALUES('r','p','t','19','h','k','{}','ecdsa-p256','issued','one',?,0,0)`, old)
	f.exec(`DELETE FROM bindings`)
	after := f.november(ScopeTeam, "en")
	if after.Devices.Total != 1 || after.Total != 0 || len(after.Down) != 1 {
		t.Errorf("devices %+v, %d others, %d interruptions", after.Devices, after.Total, len(after.Down))
	}
	if all, err := store.Categories(t.Context(), f.db.SQL(), nil); err != nil || all["one"].Category != store.Devices {
		t.Errorf("%+v, %v", all, err)
	}
}

// A certificate that the enrollment withheld was never issued to its device.
func TestAWithheldDeviceCertificateIsNoIssue(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.alert("certificate", "other", "deploy_failed", day(9, 1, 8), day(9, 1, 9), "") // The records begin here.
	f.device("first", "team_a", "", day(11, 5, 8), day(12, 31, 8))
	f.device("later", "team_a", "", day(9, 2, 8), day(12, 30, 8))
	held := f.version("later", "scep:", day(11, 6, 8), day(12, 31, 8), "later.harbor.example.test")
	f.exec(`UPDATE scep_requests SET state='refused',version_id=NULL WHERE id='r-first'`)
	f.exec(`UPDATE versions SET order_id='scep:r-first' WHERE certificate_id='first'`)
	f.exec(`INSERT INTO scep_requests(id,profile_id,transaction_id,message_type,request_hash,key_hash,identity,key_type,state,certificate_id,created_ms,updated_ms)
		VALUES('r-held','scp_secret','held','19','held','held','{}','ecdsa-p256','refused','later',0,0)`)
	f.exec(`UPDATE versions SET order_id='scep:r-held' WHERE id=?`, held)
	f.clk.Set(day(12, 1, 7))
	r := f.build(f.definition(ScopeTeam), "2026-11")
	// Like any entry without a certificate, "first" is not in the total.
	if r.Devices.Total != 1 || r.Devices.Issued != 0 || r.Devices.Renewed != 0 || len(r.Issues) != 0 {
		t.Errorf("devices %+v, %d issues", r.Devices, len(r.Issues))
	}
}

func TestPDFWithDevices(t *testing.T) {
	t.Parallel()
	style, fonts := consoleFiles(t)
	for _, language := range []string{"en", "de"} {
		t.Run(language, func(t *testing.T) {
			t.Parallel()
			r := sample(t, language, "a4", 14).broken("portal.example.test", "The agent had stopped.")
			r.Devices = DeviceCounts{Total: 3000, Issued: 240, Renewed: 200, States: map[string]int{deviceInOrder: 2550, deviceEnding: 180, deviceEnded: 180, deviceWaiting: 80, deviceRevoked: 10},
				Reports: map[string]int{"": 2000, "sent": 950, "pending": 30, "failed": 20}}
			file, err := r.WritePDF(t.Context(), style, fonts)
			if err != nil {
				t.Fatal(err)
			}
			if count := pageCount.FindSubmatch(file); count == nil || string(count[1]) != "1" {
				t.Errorf("page count %q", count)
			}
		})
	}
}

// Of a device that used to have a name of somebody else only the present is said.
func TestDeviceWithAFormerNameElsewhere(t *testing.T) {
	t.Parallel()
	f := facts{newFixture(t), map[string]string{}}
	f.device("moved", "", "failed", day(11, 5, 8), day(12, 3, 8))
	f.device("stays", "", "sent", day(11, 5, 8), day(12, 30, 8))
	f.did("certificate.change_ordered", "moved", day(9, 2, 8), map[string]any{"names_before": []string{"rival.example.test"}})
	f.alert("certificate", "moved", "scep_acme_withheld", day(11, 20, 8), time.Time{}, "")
	f.clk.Set(day(12, 1, 7))
	r := f.build(f.definition(ScopeNames), "2026-11")
	if d := r.Devices; d.Total != 2 || d.States[deviceCurrent] != 1 || d.States[deviceInOrder] != 1 || d.Issued != 1 || d.Reports["failed"] != 0 || d.Reports["sent"] != 1 || len(r.current) != 0 || len(r.Open)+len(r.Asks) != 0 {
		t.Errorf("devices %+v, %d with a line, open %+v, asks %+v", d, len(r.current), r.Open, r.Asks)
	}
	for _, row := range r.rowsOf(t, "device") {
		if strings.HasPrefix(row[1], "moved.") && (row[3] != "" || row[5] != "" || row[4] != r.T("domains.current")) {
			t.Errorf("its row says more than the present: %q", row)
		}
	}
}
