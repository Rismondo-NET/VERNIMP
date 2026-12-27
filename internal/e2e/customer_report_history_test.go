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
	check := func(name string, issues, incidents int, devices bool) {
		t.Helper()
		r := w.customerReport(reports[name], start, w.clk.Now())
		if a, b, c := len(r.section("Issue", "Certificate")), len(r.section("Incident", "Certificate")), len(r.section("Installation", "Certificate")); a != issues || b != incidents || c != issues {
			t.Fatalf("%s: %d issues, %d incidents, %d installations; want %d and %d\n%v", name, a, b, c, issues, incidents, r.rows)
		}
		if strings.Contains(r.html, device) || strings.Contains(strings.Join(r.section("Installation", "Service"), " "), device) != devices {
			t.Fatalf("%s: device name shown: %t", name, !devices)
		}
	}
	check("Old", 1, 1, true)
	check("New", 0, 0, false)

	w.clk.Advance(time.Hour)
	move("certificates", w.certID, "New")
	check("Old", 1, 1, true)
	check("New", 0, 0, false)

	// What happens now belongs to the new team only, on a device it must not see.
	w.clk.Advance(time.Hour)
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	incident("issuance_failed")
	check("Old", 1, 1, true)
	check("New", 1, 1, false)

	// And back again: both teams keep their own part.
	w.clk.Advance(time.Hour)
	move("certificates", w.certID, "Old")
	check("Old", 1, 1, true)
	check("New", 1, 1, false)
}

// An ordinary handover keeps "Confirmed live" and each delivery's own live
// check time.
func TestCustomerReportKeepsConfirmedLiveAfterHandover(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	admin := w.admin()
	oldTeam := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": "Old team"}))
	newTeam := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": "New team"}))
	report := reportList + "/" + id(w, admin.must(201, "POST", reportList, map[string]any{
		"customer": "Old customer", "scope": "team", "teamId": oldTeam,
		"language": "en", "timeZone": "UTC", "showTargets": true,
	}))
	admin.must(204, "PUT", "/api/v1/certificates/"+w.certID+"/owner-team", map[string]any{"teamId": oldTeam})
	admin.must(204, "PUT", "/api/v1/consumers/"+w.consumerID+"/owner-team", map[string]any{"teamId": oldTeam})

	start := w.clk.Now()
	w.issue()
	w.drive()

	w.clk.Advance(24 * time.Hour)
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()

	w.clk.Advance(time.Hour)
	before := w.customerReport(report, start, w.clk.Now())
	wantResults := []string{"Confirmed live", "Confirmed live"}
	beforeResults := before.section("Installation", "Result")
	beforeChecked := before.section("Installation", "Live check")
	if !slices.Equal(beforeResults, wantResults) || len(beforeChecked) != 2 || beforeChecked[0] == "" || beforeChecked[1] == "" || beforeChecked[0] == beforeChecked[1] {
		t.Fatalf("before handover: results=%q checked=%q\n%v", beforeResults, beforeChecked, before.rows)
	}
	if !strings.Contains(before.html, "saw the new certificate") || strings.Contains(before.html, "could not see") {
		t.Fatalf("before handover: unexpected page wording")
	}

	w.admin().must(204, "PUT", "/api/v1/certificates/"+w.certID+"/owner-team", map[string]any{"teamId": newTeam})
	w.clk.Advance(time.Minute)
	after := w.customerReport(report, start, w.clk.Now())
	afterResults := after.section("Installation", "Result")
	afterChecked := after.section("Installation", "Live check")
	if !slices.Equal(afterResults, beforeResults) || !slices.Equal(afterChecked, beforeChecked) {
		t.Fatalf("after handover: results=%q checked=%q; want %q and %q", afterResults, afterChecked, beforeResults, beforeChecked)
	}
	if !strings.Contains(after.html, "saw the new certificate") || strings.Contains(after.html, "could not see") {
		t.Fatalf("after handover: unexpected page wording")
	}
}

// Retention deletes the versions a renewal replaced. It was still a renewal.
func TestCustomerReportAfterRetention(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	start := w.clk.Now()
	first, _, _ := renewedTwice(t, w)
	end := w.clk.Now()
	path := reportList + "/" + id(w, w.admin().must(201, "POST", reportList, map[string]any{"customer": "Customer Ltd", "scope": "all", "language": "en", "timeZone": "UTC"}))
	const gone = "Some records of this time are missing."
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
	if !strings.Contains(after.html, gone) {
		t.Error("the document does not say that records were deleted")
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
