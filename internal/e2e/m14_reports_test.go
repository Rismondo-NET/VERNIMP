package e2e_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/reports"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestM14CertificateReports(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	sample := []string{"=2+2", "+2+2", "-2+2", "@example", "\t=1", "\r=1", "Comma, with \"quotes\""}
	for i, name := range sample {
		m14AddCertificate(w, name, fmt.Sprintf("report%d.lab.example.test", i))
	}
	cert := m14AddCertificate(w, strings.Repeat("É", 42)+", équipe; IT\\Ops", "wide.lab.example.test")
	now := w.clk.Now().Truncate(time.Millisecond)
	expiry := now.AddDate(0, 0, 50)
	v := m14Version(w, cert, expiry)
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE versions SET received_ms=? WHERE id=?`, store.Ms(now), v); err != nil {
		t.Fatal(err)
	}
	viewer := w.user("viewer")
	_, inventory := viewer.do("GET", "/api/v1/reports/certificates?format=json", nil, nil)
	if len(objects(inventory["certificates"])) != 9 {
		t.Fatal("inventory omitted a certificate")
	}
	csvData := m14Download(t, viewer, "/api/v1/reports/certificates?format=csv", "text/csv")
	if !bytes.Contains(csvData, []byte("\r\n")) {
		t.Fatal("CSV records are missing CRLF")
	}
	records, err := csv.NewReader(bytes.NewReader(csvData)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	captured := map[string][]string{}
	for _, row := range records[1:] {
		captured[row[1]] = row
	}
	for i, name := range sample {
		if i < 6 {
			name = "'" + name
		}
		if len(captured[name]) == 0 {
			t.Fatalf("CSV cell was not safe or did not round-trip: %q", name)
		}
	}
	draft := captured["lab wildcard"]
	if draft[8] != "not_issued" || draft[9] != "0" || draft[10] != "1" {
		t.Fatalf("inventory binding count or state is wrong: %v", draft)
	}
	ics := m14Download(t, viewer, "/api/v1/reports/expiry.ics", "text/calendar")
	lines := strings.Split(string(ics), "\r\n")
	for _, line := range lines {
		if len(line) > 75 || !utf8.ValidString(line) {
			t.Fatalf("invalid calendar folding: %d bytes", len(line))
		}
	}
	unfolded := strings.ReplaceAll(string(ics), "\r\n ", "")
	// With the CA-dated version already 40 days old on receipt, unattended
	// ordering is held until 30 days after receipt, beyond the CA's nominal date.
	adjusted := now.AddDate(0, 0, 30)
	detail := viewer.must(200, "GET", "/api/v1/certificates/"+cert, nil)
	if detail["renewalStartsAt"] != adjusted.UTC().Format(time.RFC3339Nano) || captured[strings.Repeat("É", 42)+", équipe; IT\\Ops"][7] != detail["renewalStartsAt"] {
		t.Fatalf("certificate view and CSV missed clock-adjusted start %s: %v", adjusted, detail["renewalStartsAt"])
	}
	if !strings.HasPrefix(unfolded, "BEGIN:VCALENDAR\r\n") || strings.Count(unfolded, "BEGIN:VEVENT") != 2 ||
		!strings.Contains(unfolded, "DTSTART:"+expiry.UTC().Format("20060102T150405Z")) ||
		!strings.Contains(unfolded, "DTSTART:"+adjusted.UTC().Format("20060102T150405Z")) ||
		!strings.Contains(unfolded, "Expiry: "+strings.Repeat("É", 42)+"\\, équipe\\; IT\\\\Ops") {
		t.Fatal("calendar misses renewal, expiry or escaped display text")
	}
	var skew bool
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT clock_disagreement_ms IS NOT NULL FROM versions WHERE id=?`, v).Scan(&skew); err != nil || skew {
		t.Fatal("report persisted renewal clock evidence")
	}
}

func TestM14AuditExportRecomputesChain(t *testing.T) {
	w := newWorld(t)
	viewer := w.user("viewer")
	at := w.clk.Now().Truncate(time.Millisecond)
	appendRow := func(out string) {
		t.Helper()
		err := w.app.Audit.Append(w.ctx, audit.Event{Actor: "system", Action: "test.export", ObjectType: "test", ObjectID: out,
			Detail: map[string]any{"quote": "\" \r\n < & é", "n": int64(9007199254740993)}})
		if err != nil {
			t.Fatal(err)
		}
	}
	appendRow("=first")
	w.clk.Advance(time.Hour)
	appendRow("after")
	w.clk.StepBack(50 * time.Minute)
	appendRow("clock-corrected")
	viewer = w.user("viewer")

	// Time filtering can produce a sequence gap when the clock is set back.
	path := "/api/v1/reports/audit?from=" + url.QueryEscape(at.Format(time.RFC3339Nano)) +
		"&to=" + url.QueryEscape(at.Add(time.Hour).Format(time.RFC3339Nano))
	data := m14Download(t, viewer, path+"&format=jsonl", "application/x-ndjson")
	dec := json.NewDecoder(bytes.NewReader(data))
	var prev string
	var previousSeq int64
	var checked, gaps int
	for dec.More() {
		var row struct {
			Seq        int64  `json:"seq"`
			TimeMS     int64  `json:"time_ms"`
			Actor      string `json:"actor"`
			Action     string `json:"action"`
			ObjectType string `json:"object_type"`
			ObjectID   string `json:"object_id"`
			Outcome    string `json:"outcome"`
			Detail     string `json:"detail_json"`
			PrevHash   string `json:"prev_hash"`
			Hash       string `json:"hash"`
		}
		if err := dec.Decode(&row); err != nil {
			t.Fatal(err)
		}
		h := sha256.New()
		for _, field := range []string{row.PrevHash, strconv.FormatInt(row.TimeMS, 10), row.Actor, row.Action, row.ObjectType, row.ObjectID, row.Outcome, row.Detail} {
			fmt.Fprintf(h, "%d:%s", len(field), field)
		}
		if hex.EncodeToString(h.Sum(nil)) != row.Hash || (previousSeq+1 == row.Seq && previousSeq != 0 && prev != row.PrevHash) {
			t.Fatalf("audit row %d does not verify", row.Seq)
		}
		if previousSeq != 0 && previousSeq+1 != row.Seq {
			gaps++
		}
		previousSeq, prev = row.Seq, row.Hash
		if row.Action == "test.export" {
			if row.ObjectID == "after" || !strings.Contains(row.Detail, "9007199254740993") {
				t.Fatal("audit row escaped its range or lost precision")
			}
			checked++
		}
	}
	if checked != 2 || gaps != 1 {
		t.Fatalf("verified %d fixture rows and %d gaps", checked, gaps)
	}
	csvData := m14Download(t, viewer, path+"&format=csv", "text/csv")
	if !bytes.Contains(csvData, []byte("'=first")) || !bytes.Contains(csvData, []byte("object_id\r\n")) {
		t.Fatal("audit CSV did not mark and neutralize its formula cell")
	}
	viewer.must(400, "GET", "/api/v1/reports/audit?from=2020-01-01&to=2025-01-01", nil)
	viewer.must(400, "GET", "/api/v1/reports/audit?from=2026-03-03&to=2026-03-02", nil)
	viewer.must(400, "GET", "/api/v1/reports/audit?format=xlsx", nil)
	rows, _, err := w.app.Audit.Recent(w.ctx, 1000)
	if err != nil {
		t.Fatal(err)
	}
	exports := 0
	for _, row := range rows {
		if row.Action == "report.export.requested" && row.ObjectID == "audit" {
			exports++
		}
	}
	if exports != 2 {
		t.Fatalf("audit recorded %d successful export requests, want 2", exports)
	}
}

func TestM14InventoryCountsLiveVerifiedBindings(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	viewer := w.user("viewer")
	out := viewer.must(200, "GET", "/api/v1/reports/certificates?format=json", nil)
	rows := objects(out["certificates"])
	if len(rows) != 1 || rows[0]["id"] != w.certID || rows[0]["state"] != "valid" ||
		rows[0]["bindings_total"] != float64(1) || rows[0]["bindings_verified"] != float64(1) {
		t.Fatalf("inventory did not count the live-verified binding: %v", rows)
	}
}

func TestM14BindingEvidenceAcrossDisjointDeliveries(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	now, q := w.clk.Now(), w.app.DB.SQL()
	version := m14Version(w, w.certID, now.AddDate(0, 0, 80))
	places := []struct {
		key, delivery, state string
		endpoints            []store.Endpoint
	}{
		{"probed", "done", store.BindVerified, []store.Endpoint{{Host: "probed.lab.example.test", Port: 443}}},
		{"unprobed", "done", store.BindBound, nil},
		{"failed", "error", store.BindBound, []store.Endpoint{{Host: "failed.lab.example.test", Port: 443}}},
		{"ambiguous", "error", store.BindPlanned, nil},
		{"active", "running", store.BindWriting, nil},
		{"verified-active", "running", store.BindVerified, []store.Endpoint{{Host: "verified-active.lab.example.test", Port: 443}}},
		{"pending", "", "", nil},
	}
	for i, d := range []struct{ id, state string }{
		{"done", deploy.StateSucceeded}, {"error", deploy.StateNeedsAttention}, {"running", deploy.StateRunning},
	} {
		at := now.Add(time.Duration(i) * time.Second)
		if err := store.CreateDeployment(w.ctx, q, store.Deployment{
			ID: d.id, VersionID: version, CertificateID: w.certID, ConsumerID: w.consumerID,
			State: d.state, Created: at, Updated: at,
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range places {
		if err := store.CreateBinding(w.ctx, q, store.Binding{
			ID: p.key, CertificateID: w.certID, ConsumerID: w.consumerID, ConnectionProfileID: w.connID,
			Kind: p.key, Endpoints: p.endpoints, Created: now,
		}); err != nil {
			t.Fatal(err)
		}
		if p.delivery == "" {
			continue
		}
		if err := store.CreateDeploymentBinding(w.ctx, q, store.DeploymentBinding{
			DeploymentID: p.delivery, Key: p.key, BindingID: p.key, Kind: p.key, State: p.state, Endpoints: p.endpoints,
		}); err != nil {
			t.Fatal(err)
		}
		for _, ep := range p.endpoints {
			if err := store.CreateObservation(w.ctx, q, store.Observation{
				ID: p.key + "-probe", DeploymentID: p.delivery, BindingID: p.key, Checked: now,
				Host: ep.Host, Port: ep.Port, SNI: ep.Host, FingerprintMatch: p.state == store.BindVerified, ChainResult: "trusted",
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	viewer := w.user("viewer")
	cert := viewer.must(200, "GET", "/api/v1/certificates/"+w.certID, nil)
	inventory := objects(viewer.must(200, "GET", "/api/v1/reports/certificates", nil)["certificates"])[0]
	for _, count := range []struct {
		api, report string
		want        float64
	}{
		{"totalBindings", "bindings_total", 7},
		{"verifiedBindings", "bindings_verified", 2},
		{"unprobedBindings", "bindings_unprobed", 1},
		{"failedBindings", "bindings_failed", 1},
		{"inProgressBindings", "bindings_in_progress", 1},
		{"notVerifiedBindings", "bindings_not_verified", 2},
	} {
		if cert[count.api] != count.want || inventory[count.report] != count.want {
			t.Errorf("%s = %v, %s = %v; want %v", count.api, cert[count.api], count.report, inventory[count.report], count.want)
		}
	}
}

func TestM14LifecycleAgreesAcrossCertificateViewsAndExports(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	now := w.clk.Now()
	manualCA := store.NewID("ca")
	if err := store.CreateCAProfile(w.ctx, w.app.DB.SQL(), store.CAProfile{
		ID: manualCA, Name: "Offline signer", Source: store.CASourceManual, Environment: "lab", Created: now,
	}); err != nil {
		t.Fatal(err)
	}
	type example struct {
		name, state, source string
		days                int
		expiry, renewal     bool
	}
	examples := []example{
		{"valid", reports.StateValid, "override", 50, true, true},
		{"due", reports.StateRenewalDue, "override", 15, true, false},
		{"expired", reports.StateExpired, "override", -1, false, false},
		{"draft", reports.StateNotIssued, "", 0, false, false},
		{"paused-production", reports.StatePaused, "override", 15, true, false},
		{"manual-due", reports.StateRenewalDue, store.CASourceManual, 15, true, false},
		{"manual-scheduled", reports.StateValid, store.CASourceManual, 50, true, true},
	}
	byID := map[string]example{}
	for _, tt := range examples {
		id := m14AddCertificate(w, tt.name, tt.name+".lab.example.test")
		byID[id] = tt
		ca, env := w.caID, "lab"
		if tt.source == store.CASourceManual {
			ca = manualCA
		}
		if tt.state == reports.StatePaused {
			env = "production"
		}
		if _, err := w.app.DB.SQL().ExecContext(w.ctx,
			`UPDATE certificates SET ca_profile_id=?, environment=?, paused=?, renew_before_days=30 WHERE id=?`,
			ca, env, tt.state == reports.StatePaused, id); err != nil {
			t.Fatal(err)
		}
		if tt.state != reports.StateNotIssued {
			m14Version(w, id, now.AddDate(0, 0, tt.days))
		}
		if tt.name == "valid" {
			if err := w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "certificate", id, "test.report", "Open work"); err != nil {
				t.Fatal(err)
			}
		}
	}
	viewer := w.user("viewer")
	list := objects(viewer.must(200, "GET", "/api/v1/certificates", nil)["certificates"])
	report := objects(viewer.must(200, "GET", "/api/v1/reports/certificates", nil)["certificates"])
	csvData := m14Download(t, viewer, "/api/v1/reports/certificates?format=csv", "text/csv")
	records, err := csv.NewReader(bytes.NewReader(csvData)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	wire := m14Download(t, viewer, "/api/v1/reports/expiry.ics", "text/calendar")
	events := map[string]string{}
	for _, event := range strings.Split(strings.ReplaceAll(string(wire), "\r\n ", ""), "BEGIN:VEVENT\r\n")[1:] {
		for _, line := range strings.Split(event, "\r\n") {
			if uid, ok := strings.CutPrefix(line, "UID:"); ok {
				events[uid] = event
			}
		}
	}
	find := func(rows []map[string]any, id string) map[string]any {
		for _, row := range rows {
			if row["id"] == id {
				return row
			}
		}
		t.Fatalf("missing %s", id)
		return nil
	}
	for id, tt := range byID {
		t.Run(tt.name, func(t *testing.T) {
			cert := find(list, id)
			detail := viewer.must(200, "GET", "/api/v1/certificates/"+id, nil)
			row := find(report, id)
			if cert["state"] != tt.state || detail["state"] != tt.state || row["state"] != tt.state ||
				cert["renewalSource"] != tt.source || detail["renewalSource"] != tt.source || row["renewal_source"] != tt.source {
				t.Fatalf("state or source mismatch: list %v/%v, detail %v/%v, export %v/%v", cert["state"], cert["renewalSource"],
					detail["state"], detail["renewalSource"], row["state"], row["renewal_source"])
			}
			if cert["renewalStartsAt"] != detail["renewalStartsAt"] || cert["renewalStartsAt"] != row["renewal_start"] {
				t.Fatalf("renewal start mismatch: list %v, detail %v, export %v", cert["renewalStartsAt"], detail["renewalStartsAt"], row["renewal_start"])
			}
			var fields []string
			for _, row := range records[1:] {
				if row[0] == id {
					fields = row
					break
				}
			}
			start, _ := cert["renewalStartsAt"].(string)
			if len(fields) == 0 || fields[8] != tt.state || fields[7] != start || fields[11] != tt.source {
				t.Fatalf("CSV state, start or source mismatch: %v", fields)
			}
			for _, want := range []struct {
				kind, field string
				present     bool
			}{{"expiry", "notAfter", tt.expiry}, {"renewal", "renewalStartsAt", tt.renewal}} {
				event := events[id+"-"+want.kind+"@vernimp"]
				if !want.present {
					if event != "" {
						t.Fatalf("unexpected %s event: %s", want.kind, event)
					}
					continue
				}
				at, err := time.Parse(time.RFC3339, cert[want.field].(string))
				if err != nil || !strings.Contains(event, "DTSTART:"+at.UTC().Format("20060102T150405Z")) ||
					!strings.Contains(event, "X-VERNIMP-CERTIFICATE-STATE:"+tt.state) {
					t.Fatalf("calendar %s date or state mismatch: %s", want.kind, event)
				}
				if want.kind == "renewal" && tt.source == store.CASourceManual && !strings.Contains(event, "SUMMARY:CSR preparation: ") {
					t.Fatalf("missing manual calendar label: %s", event)
				}
			}
		})
	}
}

func m14Download(t *testing.T, c *client, path, contentType string) []byte {
	t.Helper()
	res, err := c.http.Get(c.w.srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), contentType) ||
		!strings.HasPrefix(res.Header.Get("Content-Disposition"), "attachment;") || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("download %s: %d, headers %v", path, res.StatusCode, res.Header)
	}
	data, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
