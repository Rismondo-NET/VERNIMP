package e2e_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	spotter "github.com/Rismondo-NET/VERNIMP/internal/testutil/certspotterdouble"
)

func TestCTConditionalAcknowledgement(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	item := spotter.Leaf("one", discoveryCertificate(t, w.clk.Now()).Leaf)
	broken := spotter.Issuance{ID: "broken", Fingerprint: strings.Repeat("b", 64)}
	first, _, watch, _ := setupSpotterWatch(w, func(out http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("after") {
			spotter.Respond(out, 200)
			return
		}
		spotter.Respond(out, 200, item, broken)
	}, 60)
	if job := startSpotterPoll(w, first, watch); job.State != engine.JobSucceeded {
		t.Fatal("local CT poll failed")
	}
	second := w.user("admin")
	rows := watchIssuances(second, watch)
	if len(rows) != 2 {
		t.Fatalf("got %d issuances", len(rows))
	}
	if rows[0]["problem"] != nil {
		rows[0], rows[1] = rows[1], rows[0]
	}
	path := func(id string) string {
		return discoveryAPI + "/ct-watches/" + watch + "/issuances/" + id + "/acknowledgement"
	}
	row := rows[0]
	if row["class"] != "unknown" || row["fingerprint"] != item.Fingerprint || rows[1]["problem"] != "unparseable" {
		t.Fatal("expected an unknown certificate and an unreadable entry")
	}
	url := path(row["sighting"].(string))
	input := func(fp any) map[string]any {
		return map[string]any{"note": "Second review", "expectedFingerprint": fp}
	}
	for _, invalid := range []any{nil, "", false, 42, strings.Repeat("1", 63), strings.Repeat("A", 64), strings.Repeat("g", 64), item.Fingerprint + " "} {
		first.must(400, "PUT", url, input(invalid))
	}
	first.must(400, "PUT", url, json.RawMessage(`{"note":"review","expectedFingerprint":"`+item.Fingerprint+`","expectedFingerprint":"`+item.Fingerprint+`"}`))
	second.must(409, "PUT", path(rows[1]["sighting"].(string)), input(broken.Fingerprint))
	second.must(404, "PUT", path("gone"), input(item.Fingerprint))
	second.must(409, "PUT", url, input(broken.Fingerprint))
	w.user("operator").must(403, "PUT", url, input(item.Fingerprint))

	// Both admins saw the same unknown issuance. The first PUT commits between
	// the second admin's last read and PUT, including when both notes agree.
	var reviewed bool
	for _, current := range watchIssuances(first, watch) {
		if current["sighting"] == row["sighting"] && current["fingerprint"] == row["fingerprint"] && current["class"] == "unknown" {
			reviewed = true
		}
	}
	if !reviewed {
		t.Fatal("the administrators did not see the same unknown issuance")
	}
	accepted := map[string]string{"note": "First review", "expectedFingerprint": item.Fingerprint}
	first.must(204, "PUT", url, accepted)
	second.must(409, "PUT", url, input(row["fingerprint"]))
	second.must(409, "PUT", url, accepted)
	count := 0
	for _, saved := range watchIssuances(second, watch) {
		if saved["sighting"] == row["sighting"] {
			count++
			if saved["class"] != "acknowledged" || saved["acknowledgement"] != accepted["note"] {
				t.Fatal("the first administrator's review was overwritten")
			}
		} else if saved["class"] != "unknown" {
			t.Fatal("the unreadable entry was acknowledged")
		}
	}
	var events int
	backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT count(*) FROM audit_log
		WHERE action='discovery.ct_issuance.acknowledged' AND object_id=?`, watch).Scan(&events))
	if count != 1 || events != 1 {
		t.Fatalf("got %d matching issuances and %d acknowledgement events", count, events)
	}
	// Existing clients may still edit a note and undo their review.
	second.must(204, "PUT", url, map[string]string{"note": "Explicit edit"})
	for _, saved := range watchIssuances(first, watch) {
		if saved["sighting"] == row["sighting"] && saved["acknowledgement"] != "Explicit edit" {
			t.Fatal("an unconditional edit did not replace the note")
		}
	}
	second.must(204, "DELETE", url, nil)
	second.must(204, "PUT", url, input(item.Fingerprint))
}
