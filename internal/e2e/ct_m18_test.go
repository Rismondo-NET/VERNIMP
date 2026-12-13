package e2e_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	spotter "github.com/Rismondo-NET/VERNIMP/internal/testutil/certspotterdouble"
)

func TestCTCertSpotterWatch(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	version, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(t, err)
	owned, err := pki.ParseCertificatesPEM([]byte(version.LeafPEM))
	backupOK(t, err)
	one, two := discoveryCertificate(t, w.clk.Now()).Leaf, discoveryCertificate(t, w.clk.Now()).Leaf
	var first, second, empty atomic.Int32
	var limited, newScope atomic.Bool
	const token = "CANARY-m18-cert-spotter-token"
	base, roots := discoveryCTServer(w, func(out http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		domain := "example.test"
		if newScope.Load() {
			domain = "scan.example.test"
		}
		if r.URL.Path != "/v1/issuances" || q.Get("domain") != domain ||
			q.Get("include_subdomains") != "true" || q.Get("expand") != "cert_der" ||
			r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("Cert Spotter did not receive the documented query and authorization")
		}
		switch q.Get("after") {
		case "":
			first.Add(1)
			spotter.Respond(out, 200, spotter.Leaf("held", owned[0]), spotter.Leaf("one", one))
		case "one":
			second.Add(1)
			spotter.Respond(out, 200, spotter.Leaf("two", two))
		case "two":
			empty.Add(1)
			if limited.Swap(false) {
				out.Header().Set("Retry-After", "90")
				out.WriteHeader(429)
				_ = json.NewEncoder(out).Encode(map[string]string{"message": token})
				return
			}
			spotter.Respond(out, 200)
		default:
			t.Error("unknown paging cursor")
			out.WriteHeader(400)
		}
	})
	c := w.admin()
	in := ctProfile(base+"/v1/issuances", roots)
	in["provider"], in["token"] = "cert_spotter", token
	added := c.must(201, "POST", discoveryAPI+"/ct-sources", in)
	if added["tokenConfigured"] != true {
		t.Fatal("configured token is missing")
	}
	sourceID := added["id"].(string)
	changed := ctProfile(base+"/different-endpoint", roots)
	changed["provider"] = "cert_spotter"
	c.must(400, "PUT", discoveryAPI+"/ct-sources/"+sourceID, changed)
	in["provider"] = "crtsh"
	c.must(400, "PUT", discoveryAPI+"/ct-sources/"+sourceID, in)
	watchID := c.must(201, "POST", discoveryAPI+"/ct-watches", ctWatch(sourceID, "example.test"))["id"].(string)
	watch := discoveryAPI + "/ct-watches/" + watchID
	poll := func() engine.Job {
		id := c.must(202, "POST", watch+"/poll", nil)["id"].(string)
		return driveCT(w, id)
	}
	if job := poll(); job.State != engine.JobSucceeded {
		t.Fatalf("poll stopped: %s (%s)", job.State, job.CauseCode)
	}
	alert := func() map[string]any {
		t.Helper()
		var found []map[string]any
		for _, row := range objects(c.must(200, "GET", "/api/v1/alerts?state=open", nil)["alerts"]) {
			if row["objectId"] == watchID && row["condition"] == "discovery_ct_external_certificate" {
				found = append(found, row)
			}
		}
		if len(found) > 1 {
			t.Fatal("watch has multiple unexpected issuance alerts")
		}
		if len(found) == 1 {
			return found[0]
		}
		return nil
	}
	initial := alert()
	if initial == nil || !strings.Contains(initial["message"].(string), "2 unknown") {
		t.Fatal("expected one watch alert for two unknown issuances")
	}
	var notification string
	backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT payload FROM notification_alert_state
		WHERE object_type='discovery_ct_watch' AND object_id=? AND condition='discovery_ct_external_certificate'`, watchID).Scan(&notification))
	if !strings.Contains(notification, `"event":"failure"`) || !strings.Contains(notification, "/#discovery/ct-watches/"+watchID) {
		t.Fatal("the alert did not provide a failure notification linking to the watch")
	}
	items := objects(c.must(200, "GET", watch+"/issuances", nil)["items"])
	if len(items) != 3 {
		t.Fatalf("expected three issuances across the two pages, got %d", len(items))
	}
	var paths []string
	for _, row := range items {
		path := watch + "/issuances/" + row["sighting"].(string) + "/acknowledgement"
		if row["fingerprint"] == version.Fingerprint {
			if row["class"] != "ours" {
				t.Fatal("held leaf classified as unknown")
			}
			c.must(409, "PUT", path, map[string]string{"note": "The certificate is ours"})
		} else {
			paths = append(paths, path)
		}
	}
	if len(paths) != 2 {
		t.Fatal("unexpected issuance paths")
	}
	otherWatch := c.must(201, "POST", discoveryAPI+"/ct-watches", ctWatch(sourceID, "scan.example.test"))["id"].(string)
	outside := strings.Replace(paths[0], watchID, otherWatch, 1)
	c.must(404, "PUT", outside, map[string]string{"note": "The issuance belongs to a different watch"})
	operator := w.user("operator")
	note := map[string]string{"note": "Issued by the network team"}
	for _, invalid := range []string{"", strings.Repeat("é", 251), "first\nsecond"} {
		c.must(400, "PUT", paths[0], map[string]string{"note": invalid})
	}
	operator.must(403, "PUT", paths[0], map[string]any{"note": []int{1}})
	operator.must(403, "PUT", paths[0], note)
	operator.must(403, "DELETE", paths[0], nil)
	firstSighting := strings.TrimSuffix(strings.TrimPrefix(paths[0], watch+"/issuances/"), "/acknowledgement")
	if err := w.app.Service.As(lifecycle.Actor{ID: "test-operator", Role: authz.Operator}).
		AcknowledgeCT(w.ctx, watchID, firstSighting, "Issued by the network team", false); !errors.Is(err, authz.ErrRole) {
		t.Fatal("the lifecycle entry accepted a non-admin acknowledgement")
	}
	c.must(204, "PUT", paths[0], map[string]string{"note": note["note"] + "\n"})
	if a := alert(); a == nil || a["id"] != initial["id"] || !strings.Contains(a["message"].(string), "1 unknown") {
		t.Fatal("first acknowledgement did not update the existing watch alert")
	}
	c.must(204, "PUT", paths[1], note)
	if alert() != nil {
		t.Fatal("the last acknowledgement did not close the watch alert")
	}
	c.must(204, "DELETE", paths[0], nil)
	if a := alert(); a == nil || a["id"] != initial["id"] {
		t.Fatal("undo did not reopen the same watch alert")
	}
	for action, want := range map[string]int{"discovery.ct_issuance.acknowledged": 2, "discovery.ct_issuance.acknowledgement_undone": 1} {
		var n int
		backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT count(*) FROM audit_log WHERE action=? AND object_id=?`, action, watchID).Scan(&n))
		if n != want {
			t.Fatalf("audit %s: got %d, want %d", action, n, want)
		}
	}
	var auditNote, previous, fingerprint string
	backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT json_extract(detail,'$.note'),
		json_extract(detail,'$.previousNote'),json_extract(detail,'$.fingerprint')
		FROM audit_log WHERE action='discovery.ct_issuance.acknowledgement_undone' AND object_id=?`, watchID).
		Scan(&auditNote, &previous, &fingerprint))
	if auditNote != "" || previous != note["note"] || (fingerprint != pki.Fingerprint(one) && fingerprint != pki.Fingerprint(two)) {
		t.Fatal("undo audit lacks the notes or fingerprint")
	}
	backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT json_extract(detail,'$.note'),json_extract(detail,'$.previousNote')
		FROM audit_log WHERE action='discovery.ct_issuance.acknowledged' AND object_id=? ORDER BY seq LIMIT 1`, watchID).
		Scan(&auditNote, &previous))
	if auditNote != note["note"] || previous != "" {
		t.Fatal("acknowledgement audit lacks the notes")
	}
	limited.Store(true)
	job := poll()
	if job.State != engine.JobQueued || job.NextRun.Before(w.clk.Now().Add(89*time.Second)) {
		t.Fatal("429 did not defer the watch poll")
	}
	w.clk.Advance(2 * time.Minute)
	if job = driveCT(w, job.ID); job.State != engine.JobSucceeded {
		t.Fatal("rate-limited poll did not recover")
	}
	if first.Load() != 1 || second.Load() != 1 || empty.Load() != 3 {
		t.Fatalf("cursor was not persisted across polls: %d %d %d", first.Load(), second.Load(), empty.Load())
	}
	if a := alert(); a == nil || a["id"] != initial["id"] || !strings.Contains(a["message"].(string), "1 unknown") {
		t.Fatal("an empty incremental page discarded unacknowledged findings")
	}
	c.must(200, "PUT", discoveryAPI+"/ct-watches/"+otherWatch, ctWatch(sourceID, "other.example.test"))
	c.must(200, "PUT", watch, ctWatch(sourceID, "scan.example.test"))
	if alert() != nil {
		t.Fatal("changing the watched domain did not close its alert")
	}
	newScope.Store(true)
	if job := poll(); job.State != engine.JobSucceeded || first.Load() != 2 {
		t.Fatal("changing the watched domain reused its former cursor")
	}
	if strings.Contains(w.logs.String()+w.answers.String(), token) {
		t.Fatal("a CT credential appeared in logs or answers")
	}
}

func TestCTCertSpotterRefusesCredentialEchoesAndRedirect(t *testing.T) {
	for _, mode := range []string{"raw", "escaped", "redirect", "repeated cursor"} {
		t.Run(mode, func(t *testing.T) {
			w := newWorldWith(t, worldOptions{loopback: true})
			leaf := discoveryCertificate(t, w.clk.Now()).Leaf
			const token = "CANARY-m18-token-echo"
			var addressedElsewhere atomic.Bool
			base, roots := discoveryCTServer(w, func(out http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/issuances" {
					addressedElsewhere.Store(true)
					out.WriteHeader(404)
					return
				}
				row := spotter.Leaf("one", leaf)
				switch mode {
				case "redirect":
					http.Redirect(out, r, "/other", http.StatusFound)
				case "raw", "escaped":
					row.ID = token
					b, err := json.Marshal([]spotter.Issuance{row})
					if err != nil {
						t.Error("encoding the CT page failed")
					}
					if mode == "escaped" {
						b = bytes.Replace(b, []byte(token), []byte(`\u0043ANARY-m18-token-echo`), 1)
					}
					_, _ = out.Write(b)
				case "repeated cursor":
					if r.URL.Query().Get("after") == "one" {
						row.ID = "two"
					}
					spotter.Respond(out, 200, row)
				}
			})
			c := w.admin()
			in := ctProfile(base+"/v1/issuances", roots)
			in["provider"], in["token"] = "cert_spotter", token
			src := c.must(201, "POST", discoveryAPI+"/ct-sources", in)["id"].(string)
			watchID := c.must(201, "POST", discoveryAPI+"/ct-watches", ctWatch(src, "example.test"))["id"].(string)
			watch := discoveryAPI + "/ct-watches/" + watchID
			id := c.must(202, "POST", watch+"/poll", nil)["id"].(string)
			job := driveCT(w, id)
			if job.State != engine.JobFailed {
				t.Fatalf("the %s guard did not fail the poll: %s (%s)", mode, job.State, job.CauseCode)
			}
			if addressedElsewhere.Load() || strings.Contains(w.logs.String()+w.answers.String(), token) {
				t.Fatal("the poll forwarded or disclosed a credential")
			}
			var checkpoint int
			backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT count(*) FROM discovery_ct_cursors WHERE watch_id=?`, watchID).Scan(&checkpoint))
			if checkpoint != 0 {
				t.Fatal("a failed response advanced the cursor")
			}
			var leakage int
			backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT count(*) FROM discovery_ct_calls
				WHERE instr(result,?)>0 OR instr(request_key,?)>0`, token, token).Scan(&leakage))
			if leakage != 0 {
				t.Fatal("the CT request journal contains the token")
			}
		})
	}
}
