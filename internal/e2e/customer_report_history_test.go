package e2e_test

import (
	"encoding/csv"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
)

const reportList = "/api/v1/customer-reports"

type reportText struct {
	html string
	rows []map[string]string
}

// section returns one column of every row of a kind.
func (r reportText) section(name, column string) (out []string) {
	for _, row := range r.rows {
		if row["Record"] == name {
			out = append(out, row[column])
		}
	}
	return out
}

func (w *world) customerReport(path string, from, to time.Time) (out reportText) {
	w.t.Helper()
	c, query := w.admin(), "/document?from="+from.UTC().Format(time.DateOnly)+"&to="+to.UTC().Format(time.DateOnly)
	out.html = string(m14Download(w.t, c, path+query+"&format=html", "text/html"))
	table := string(m14Download(w.t, c, path+query+"&format=csv", "text/csv"))
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(table, "\ufeff"))).ReadAll()
	backupOK(w.t, err)
	for _, cells := range rows[1:] {
		row := map[string]string{}
		for i, name := range rows[0] {
			row[name] = cells[i]
		}
		out.rows = append(out.rows, row)
	}
	return out
}

// A certificate that changes its team leaves its history behind, and the old
// team keeps it.
func TestCustomerReportFollowsTheOwnerTeam(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	admin := w.admin()
	teams, reports := map[string]string{}, map[string]string{}
	for _, name := range []string{"Old", "New"} {
		teams[name] = id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": name + " team"}))
		reports[name] = reportList + "/" + id(w, admin.must(201, "POST", reportList, map[string]any{"customer": name + " customer", "scope": "team", "teamId": teams[name],
			"language": "en", "timeZone": "UTC", "showTargets": true}))
	}
	move := func(kind, object, team string) {
		t.Helper()
		w.admin().must(204, "PUT", "/api/v1/"+kind+"/"+object+"/owner-team", map[string]any{"teamId": teams[team]})
	}
	incident := func(condition string) {
		t.Helper()
		backupOK(t, w.app.Service.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "certificate", w.certID, condition, "test"))
		w.clk.Advance(time.Minute)
		backupOK(t, w.app.Service.Audit.CloseAlert(w.ctx, w.app.DB.SQL(), "certificate", w.certID, condition))
	}
	const device = "device-of-the-old-team"
	w.exec(`UPDATE consumers SET name=? WHERE id=?`, device, w.consumerID)
	start := w.clk.Now()
	move("certificates", w.certID, "Old")
	move("consumers", w.consumerID, "Old")
	w.issue()
	w.drive()
	incident("issuance_failed")
	check := func(name string, issues, incidents int, devices bool, about string) {
		t.Helper()
		r := w.customerReport(reports[name], start, w.clk.Now())
		if a, b, c := len(r.section("Issue", "Certificate")), len(r.section("Incident", "Certificate")), len(r.section("Installation", "Certificate")); a != issues || b != incidents || c != issues {
			t.Fatalf("%s: %d issues, %d incidents, %d installations; want %d and %d\n%v", name, a, b, c, issues, incidents, r.rows)
		}
		if strings.Contains(r.html, device) != devices || strings.Contains(strings.Join(r.section("Installation", "Service"), " "), device) != devices {
			t.Fatalf("%s: device name shown: %t", name, !devices)
		}
		if !strings.Contains(r.html, about) {
			t.Fatalf("%s: the document does not say %q", name, about)
		}
	}
	check("Old", 1, 1, true, "")
	check("New", 0, 0, false, "")

	w.clk.Advance(time.Hour)
	move("certificates", w.certID, "New")
	check("Old", 1, 1, true, "1 certificate left this team after the start of the period.")
	check("New", 0, 0, false, "1 certificate joined this team after the start of the period.")

	// What happens now belongs to the new team only, on a device it must not see.
	w.clk.Advance(time.Hour)
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	incident("issuance_failed")
	check("Old", 1, 1, true, "1 certificate left this team")
	check("New", 1, 1, false, "1 certificate joined this team")

	// And back again: both teams keep their own part.
	w.clk.Advance(time.Hour)
	move("certificates", w.certID, "Old")
	check("Old", 1, 1, true, "1 certificate joined this team")
	check("New", 1, 1, false, "1 certificate left this team")
}

// Retention deletes the versions a renewal replaced. It was still a renewal.
func TestCustomerReportAfterRetention(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	start := w.clk.Now()
	first, _, _ := renewedTwice(t, w)
	end := w.clk.Now()
	path := reportList + "/" + id(w, w.admin().must(201, "POST", reportList, map[string]any{"customer": "Customer Ltd", "scope": "all", "language": "en", "timeZone": "UTC"}))
	const gone = "Records of expired versions of 1 certificate and their installations were deleted."
	before := w.customerReport(path, start, end)
	if got := before.section("Issue", "Event"); !slices.Equal(got, []string{"First issued", "Renewed", "Renewed"}) || strings.Contains(before.html, gone) {
		t.Fatalf("before retention: %q", got)
	}
	w.retain(periods(90, 180), periods(nil, nil), periods(nil, nil))
	w.longAfter()
	// The copy on the target is gone, so nothing holds the first version.
	now := store.Ms(w.clk.Now())
	w.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
		SELECT 'removed','retire_import','retire_import:'||id,'deployment',id,'succeeded',0,?,? FROM deployments WHERE version_id=?`, now, now, first)
	w.passes()
	w.clk.Advance(91 * 24 * time.Hour)
	backupOK(t, w.app.Service.CleanupExpired(w.ctx)) // overdue, plans only
	w.passes()
	if w.hasVersion(first) {
		t.Fatalf("fixture: retention kept the first version: %v", expiredItem(t, w.admin(), first))
	}
	after := w.customerReport(path, start, end)
	if got := after.section("Issue", "Event"); len(got) == 0 || slices.Contains(got, "First issued") {
		t.Errorf("after retention: %q", got)
	}
	if !strings.Contains(after.html, "so these numbers can be too low") || strings.Contains(before.html, "too low") {
		t.Error("the summary gives totals without the reservation")
	}
	if !strings.Contains(after.html, gone) {
		t.Error("the document does not say that records were deleted")
	}
	day := start.AddDate(0, 0, 20)
	if empty := w.customerReport(path, day, day); !strings.Contains(empty.html, "so this can be incomplete") {
		t.Error("an empty period is stated without the reservation")
	}
}

// An incident belongs to the address that was monitored then.
func TestCustomerReportAfterMonitorEdit(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	admin := setScanAllowlist(w, "127.0.0.1/32")
	listener := listenForDiscovery(t, discoveryCertificate(t, w.clk.Now()), nil, nil)
	path := reportList + "/" + id(w, admin.must(201, "POST", reportList, map[string]any{"customer": "Harbor", "scope": "names", "domains": []string{"harbor.example.test", "new.harbor.example.test"},
		"language": "en", "timeZone": "UTC"}))
	monitored := map[string]any{"address": net.JoinHostPort("127.0.0.1", strconv.Itoa(listener.port)), "sni": "old.rival.example.test", "name": "Portal"}
	endpoint := id(w, admin.must(201, "POST", discoveryAPI+"/monitored-endpoints", monitored))
	start := w.clk.Now()
	incident := func() {
		t.Helper()
		w.clk.Advance(time.Minute)
		backupOK(t, w.app.Service.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "monitored_endpoint", endpoint, "device_unreachable", "test"))
		w.clk.Advance(time.Minute)
		backupOK(t, w.app.Service.Audit.CloseAlert(w.ctx, w.app.DB.SQL(), "monitored_endpoint", endpoint, "device_unreachable"))
		w.clk.Advance(time.Minute)
	}
	incident()
	monitored["sni"] = "new.harbor.example.test"
	admin.must(200, "PUT", discoveryAPI+"/monitored-endpoints/"+endpoint, monitored)
	r := w.customerReport(path, start, w.clk.Now())
	if services, incidents := r.section("Service", "Service"), r.section("Incident", "Certificate"); len(services) != 1 || len(incidents) != 0 || strings.Contains(r.html, "rival") {
		t.Fatalf("services %q, incidents %q after the address changed", services, incidents)
	}
	// Another label is no other address.
	incident()
	monitored["name"] = "Portal of the harbor"
	admin.must(200, "PUT", discoveryAPI+"/monitored-endpoints/"+endpoint, monitored)
	if got := w.customerReport(path, start, w.clk.Now()).section("Incident", "Certificate"); !slices.Equal(got, []string{"new.harbor.example.test"}) {
		t.Fatalf("incidents %q after a new label", got)
	}
}

// A customer gets a report twice only if an operator decides so.
func TestCustomerReportEmailIsNotRepeatedOnItsOwn(t *testing.T) {
	exerciseReportEmailRepeat(t)
}

func exerciseReportEmailRepeat(t *testing.T) *world {
	t.Helper()
	w := newWorldWith(t, worldOptions{loopback: true})
	w.configure(options{noBinding: true})
	admin := w.admin()
	smtp := notifydouble.StartSMTP(t, w.clk.Now(), notifydouble.SMTPOptions{Mode: "starttls", DropFirst: true})
	second := notifydouble.StartSMTP(t, w.clk.Now(), notifydouble.SMTPOptions{Mode: "starttls"})
	sent := func(s *notifydouble.SMTP) (out []string) {
		_, _, all := s.Snapshot()
		for _, m := range all {
			if strings.Contains(m, "multipart/mixed") {
				out = append(out, m)
			}
		}
		return out
	}
	channel := id(w, admin.must(201, "POST", channelPath, smtpInput("Mail", smtp, "starttls", "", "")))
	for _, rule := range objects(admin.must(200, "GET", rulePath, nil)["rules"]) {
		admin.must(204, "DELETE", rulePath+"/"+rule["id"].(string), nil)
	}
	other := id(w, admin.must(201, "POST", channelPath, smtpInput("Other mail", second, "starttls", "", "")))
	admin.must(200, "PUT", reportList+"/provider", map[string]any{"revision": 0, "name": "Example Services"})
	delivery := map[string]any{"frequency": "monthly", "day": 1, "channelId": channel, "recipients": []string{"it@customer.example.test"}}
	body := map[string]any{"customer": "Customer Ltd", "scope": "all", "language": "en", "timeZone": "UTC", "delivery": delivery}
	report := admin.must(201, "POST", reportList, body)
	path := reportList + "/" + report["id"].(string)
	last := func(state string, emails int) map[string]any {
		t.Helper()
		row := objects(w.admin().must(200, "GET", reportList, nil)["reports"])[0]["lastEmail"].(map[string]any)
		if row["state"] != state || len(sent(smtp)) != emails {
			t.Fatalf("last email %v and %d emails; want %s and %d", row, len(sent(smtp)), state, emails)
		}
		return row
	}
	// later runs the scheduler for long enough to repeat an ordinary alert.
	later := func() {
		t.Helper()
		for range 4 {
			w.clk.Advance(6 * time.Hour)
			notifyTick(w)
		}
	}
	admin.must(409, "POST", path+"/send-again", nil)
	next, err := time.Parse(time.RFC3339, report["nextAt"].(string))
	backupOK(t, err)
	w.clk.Set(next)
	notifyTick(w)
	later()
	if row := last("unknown", 1); row["nextAt"] != nil {
		t.Fatalf("a repeat is planned: %v", row)
	}

	// The operator decides, and the repeat stays recognizable.
	w.user("viewer").must(403, "POST", path+"/send-again", nil)
	w.admin().must(404, "POST", reportList+"/crp_missing/send-again", nil)
	w.admin().must(204, "POST", path+"/send-again", nil)
	if last("unknown", 1)["nextAt"] == nil {
		t.Fatal("the repeat is not queued")
	}
	w.admin().must(409, "POST", path+"/send-again", nil)
	notifyTick(w)
	last("sent", 2)
	a, b := readReportMail(t, sent(smtp)[0]), readReportMail(t, sent(smtp)[1])
	if a.header.Get("Message-ID") != b.header.Get("Message-ID") || w.auditActions()["customer_report.send_again"] != 1 {
		t.Fatal("the repeat has another message ID or is not audited")
	}
	w.admin().must(409, "POST", path+"/send-again", nil)

	// The service stopped while it was sending.
	w.exec(`UPDATE notification_outbox SET state='sending' WHERE event='customer_report'`)
	w.restart()
	notifyTick(w)
	later()
	last("unknown", 2)

	// Another channel and day in the same month do not repeat the period.
	delivery["channelId"], delivery["day"], body["revision"] = other, 15, 1
	saved := w.admin().must(200, "PUT", path, body)
	w.admin().must(409, "POST", path+"/send-again", nil)
	next, err = time.Parse(time.RFC3339, saved["nextAt"].(string))
	backupOK(t, err)
	if next.Day() != 15 || next.Month() != w.clk.Now().Month() {
		t.Fatalf("fixture: next email at %v", next)
	}
	w.clk.Set(next)
	notifyTick(w)
	if n := len(sent(second)); n != 0 {
		t.Fatalf("the period was sent again on another channel: %d", n)
	}
	w.clk.Set(next.AddDate(0, 1, 0))
	notifyTick(w)
	if n := len(sent(second)); n != 1 {
		t.Fatalf("%d emails for the following month", n)
	}

	// An email that still waits on the previous channel does not count as sent.
	delivery["channelId"], delivery["day"], body["revision"] = channel, 20, 2
	saved = w.admin().must(200, "PUT", path, body)
	w.exec(`UPDATE notification_outbox SET state='retrying',next_ms=? WHERE channel_id=? AND event='customer_report' AND state='sent'`,
		store.Ms(w.clk.Now().AddDate(1, 0, 0)), other)
	next, err = time.Parse(time.RFC3339, saved["nextAt"].(string))
	backupOK(t, err)
	w.clk.Set(next)
	before := len(sent(smtp))
	notifyTick(w)
	if n := len(sent(smtp)) - before; n != 1 || len(sent(second)) != 1 {
		t.Fatalf("%d emails on the new channel after a period that waited on the old one", n)
	}
	return w
}
