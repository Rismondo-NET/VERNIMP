package e2e_test

import (
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/cloudflaredouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// between runs request and lets change commit after everything the request
// reads before its own transaction, and before that transaction starts: change
// holds the write lock until the request waits for it.
func (w *world) between(change func(*sql.Tx), request func()) {
	w.t.Helper()
	db, done := w.app.DB.SQL(), make(chan struct{})
	if err := w.app.DB.Tx(w.ctx, func(tx *sql.Tx) error {
		change(tx)
		go func() { defer close(done); request() }()
		for waiting := 0; waiting < 60; {
			select {
			case <-done:
				return nil // the request ended before it wrote anything
			default:
			}
			if waiting++; db.Stats().InUse != 2 { // this one, and the one that waits
				waiting = 0
			}
			if err := clock.Real().Sleep(w.ctx, 5*time.Millisecond); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		w.t.Fatal(err)
	}
	<-done
}

// An agent can take the request, or answer it, while an administrator closes
// the order. Then what the administrator confirmed is no longer true.
func TestAgentTakesTheRequestWhileItsOrderIsClosed(t *testing.T) {
	take := func(tx *sql.Tx, a *adcsAgents, job string) error {
		_, err := tx.Exec(`UPDATE worker_operations SET state='leased',lease='wls_taken',expires_ms=? WHERE job_id=? AND state='offered'`,
			store.Ms(a.clk.Now().Add(workerchan.LeaseDuration)), job)
		return err
	}
	for _, tt := range []struct {
		name, outcome string
		fixture       func(*adcsAgents, string)
		change        func(*sql.Tx, *adcsAgents, string) error
	}{
		{"leased", "none", func(a *adcsAgents, _ string) { adcsTick(a.world) }, take},
		{"answered", "unknown", func(a *adcsAgents, _ string) {
			adcsTick(a.world)
			a.first.poll(a.world, workerchan.SubmitCSR)
		}, func(tx *sql.Tx, _ *adcsAgents, job string) error {
			_, err := tx.Exec(`UPDATE worker_operations SET state='reported',reported_status='ok',result='{"state":"issued","requestId":7}' WHERE job_id=?`, job)
			return err
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := newADCSAgents(t, "lab")
			_, job := a.issue("race.svc.lab.test")
			tt.fixture(a, job)
			path := "/api/v1/jobs/" + job
			a.expect(a.c.must(200, "POST", path+"/close/review", nil), "outcome", tt.outcome)
			var status int
			a.between(func(tx *sql.Tx) {
				if err := tt.change(tx, a, job); err != nil {
					t.Error(err)
				}
			}, func() {
				status, _ = a.c.do("POST", path+"/close", map[string]any{"outcome": tt.outcome}, nil)
			})
			if status != 409 || a.jobState(job) == "cancelled" {
				t.Fatalf("the order was closed as %q with %d although the agent had moved on:\n%s", tt.outcome, status, a.jobs())
			}
			a.wantRequest(job, "submitting")
		})
	}
}

// The certificate is in the inventory, only its DNS records could not be
// removed. Closing that order must not deny the certificate.
func TestCollectedOrderIsClosedAsIssued(t *testing.T) { exerciseOrderClose(t) }

func exerciseOrderClose(t *testing.T) *world {
	t.Helper()
	w := dnsWorld(t)
	w.mirror()
	p := w.cfDNS("lab", "cf.example.test")
	w.serveZones("cf.example.test")
	w.mustCert("shop", []string{"shop.cf.example.test"}, p)
	admin := w.admin()
	w.cf.SetFaults(cloudflaredouble.Faults{DeleteStatus: 500})
	job, path := w.stoppedOrder(admin)
	if w.versionCount() != 1 || w.cf.Records() == 0 {
		t.Fatalf("fixture: %d versions, %d records\n%s", w.versionCount(), w.cf.Records(), w.jobs())
	}
	review := admin.must(200, "POST", path+"/close/review", nil)
	w.expect(review, "outcome", "collected")
	w.expect(review, "renewal", false)
	if text := review["message"].(string); !strings.Contains(text, "in the inventory") || strings.Contains(text, "No certificate") {
		t.Fatalf("the certificate is denied: %s", text)
	}
	closed := admin.must(200, "POST", path+"/close", map[string]any{"outcome": "collected"})
	if len(objects(closed["dnsRecords"])) != 1 {
		t.Fatalf("the record that stays is not named: %v", closed)
	}
	after := admin.must(200, "GET", path, nil)
	if text, _ := after["error"].(string); w.jobState(job) != "succeeded" || strings.Contains(text, "No certificate") || after["cause"] != nil {
		t.Fatalf("the job hides the certificate: %v\n%s", after, w.jobs())
	}
	if a := w.openAlerts(); slices.ContainsFunc(a, func(s string) bool { return strings.Contains(s, "issuance") }) {
		t.Fatalf("an issued certificate still reports a failed issuance: %v", a)
	}
	w.expect(admin.must(200, "POST", path+"/close/review", nil), "outcome", "collected")
	w.cf.SetFaults(cloudflaredouble.Faults{})
	if closed = admin.must(200, "POST", path+"/close", map[string]any{"outcome": "collected"}); len(objects(closed["dnsRecords"])) != 0 || w.cf.Records() != 0 {
		t.Fatalf("the record stays: %v", closed)
	}
	w.drive()
	if w.versionCount() != 1 || w.ca.Requests(pebbletest.PathNewOrder) != 1 {
		t.Fatalf("ordered again:\n%s", w.jobs())
	}
	w.requireSound()
	return w
}

// A closed order leaves no step that a tenant waits for before it is suspended.
func TestClosedOrderLeavesNoOpenStep(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin := w.admin()
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathCertificate, Mode: pebbletest.RespondUnavailable, Times: 500})
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathOrder, Mode: pebbletest.RespondUnavailable, Times: 500})
	job, path := w.stoppedOrder(admin)
	outcome := admin.must(200, "POST", path+"/close/review", nil)["outcome"]
	admin.must(200, "POST", path+"/close", map[string]any{"outcome": outcome, "pauseRenewal": true})
	if left := w.ids(`SELECT name||' '||state FROM steps WHERE job_id=? AND state IN ('intended','unknown','waiting','retry')`, job); len(left) != 0 {
		t.Fatalf("closed as %v, and still open: %v", outcome, left)
	}
	w.requireSound()
}

func revocationWorld(t *testing.T) (w *world, c *client, path, revoke string, body map[string]any) {
	w = dnsWorld(t)
	c = w.admin()
	w.mustCert("web", []string{"web.example.test"}, w.labDNS("dns", "example.test"))
	w.issued()
	w.archive(c, 204)
	revoke, body = acmeRevokeRequest(w)
	return w, c, "/api/v1/ca-profiles/" + w.caID, revoke, body
}

// A CA keeps its account while a revocation with it is under way.
func TestRetirementWaitsForARevocation(t *testing.T) {
	name := map[string]any{"confirmName": "lab ca"}

	t.Run("under way", func(t *testing.T) {
		w, c, path, revoke, body := revocationWorld(t)
		w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathDirectory, Mode: pebbletest.ServeLate, Delay: 1500 * time.Millisecond, Times: 1})
		other := w.admin()
		done := make(chan struct{})
		go func() { defer close(done); c.do("POST", revoke, body, nil) }()
		for w.count(`SELECT count(*) FROM acme_revocations`) == 0 {
			_ = clock.Real().Sleep(w.ctx, 5*time.Millisecond)
		}
		out := w.retirement(other, path, "work")
		if !strings.Contains(out["reason"].(string), "revocation") {
			t.Errorf("the revocation is not named: %v", out)
		}
		other.must(409, "POST", path+"/retire", name)
		<-done
		if w.count(`SELECT count(*) FROM secrets WHERE object_id=?`, w.caID) == 0 {
			t.Fatal("the account went while it was in use")
		}
		w.retirement(c, path, "")
	})

	t.Run("interrupted", func(t *testing.T) { exerciseCARetirement(t) })
}

// The server stopped during the call: nobody records its outcome any more.
func exerciseCARetirement(t *testing.T) *world {
	t.Helper()
	w, c, path, revoke, body := revocationWorld(t)
	w.exec(`CREATE TRIGGER no_outcome BEFORE UPDATE ON acme_revocations BEGIN SELECT RAISE(ABORT,'stopped'); END`)
	c.must(409, "POST", revoke, body)
	w.exec(`DROP TRIGGER no_outcome`)
	w.retirement(c, path, "work")
	w.clk.Advance(10 * time.Minute)
	w.retirement(c, path, "")
	c.must(204, "POST", path+"/retire", map[string]any{"confirmName": "lab ca"})
	w.requireSound()
	return w
}

// Route 53 keeps its destination inside the credential. If that cannot be
// opened, neither a new credential nor the cleanup of a record is possible. A
// person removes the record at the provider and confirms it.
func TestUnreadableFixedCredentialWithALeftRecordHasAWayOut(t *testing.T) {
	l := newRouteLab(t)
	c := l.admin()
	next := l.labDNS("next", "example.test")
	cert := l.mustCert("route", []string{"route.example.test"}, next)
	l.issued()
	l.exec(`UPDATE certificates SET dns_profile_ids=json_array(?) WHERE id=?`, l.profile, cert)
	l.exec(`UPDATE dns_records SET dns_profile_id=?,state='created'`, l.profile)
	// A wildcard next to its base name leaves two records of the same name.
	l.exec(`INSERT INTO dns_records SELECT id||'x',order_id,dns_profile_id,name,'second-value',state,created_ms,updated_ms FROM dns_records LIMIT 1`)
	first := l.ids(`SELECT value FROM dns_records WHERE value<>'second-value'`)[0]
	record := strings.TrimSuffix(l.ids(`SELECT name FROM dns_records`)[0], ".")
	l.spoilCredentials(l.profile)
	path := "/api/v1/dns-profiles/" + l.profile

	refusal := c.must(409, "PUT", path+"/credential", map[string]any{
		"credential": map[string]string{"hosted_zone_id": "Z123", "access_key_id": "SYNTHETICKEY0002", "secret_access_key": "rotated-fixture"}})["error"].(string)
	if !strings.Contains(refusal, "Retire profile") {
		t.Fatalf("no way out: %s", refusal)
	}
	m := &dnsMove{world: l.world, c: c, old: l.profile, path: path}
	m.expect(m.move(200, next), "moved", float64(1))
	held := l.retirement(c, path, "dns_record")
	left := []map[string]string{{"name": record, "value": first}, {"name": record, "value": "second-value"}}
	slices.SortFunc(left, func(x, y map[string]string) int { return strings.Compare(x["value"], y["value"]) })
	if got, want := fmt.Sprint(held["records"]), fmt.Sprint(left); got != want {
		t.Fatalf("the records to remove are %s, want %s", got, want)
	}
	c.must(409, "POST", path+"/retire", map[string]any{"confirmName": "Route lab"})
	c.must(409, "POST", path+"/retire", map[string]any{"confirmName": "Route lab", "removedRecords": left[:1]})
	c.must(204, "POST", path+"/retire", map[string]any{"confirmName": "Route lab", "removedRecords": left})
	if l.count(`SELECT count(*) FROM secrets WHERE object_id=?`, l.profile) != 0 || l.count(`SELECT count(*) FROM dns_records WHERE state<>'removed'`) != 0 {
		t.Fatal("the credential or the record still blocks a conversion")
	}
	if l.count(`SELECT count(*) FROM audit_log WHERE action='dns_profile.retired' AND detail LIKE '%'||?||'%second-value%'`, record) != 1 {
		t.Fatal("History does not say who confirmed the removal")
	}
	l.archive(c, 204)
	l.requireSound()
}

// A record is only confirmed by hand if VERNIMP cannot remove it itself.
func TestReadableCredentialRemovesItsRecordItself(t *testing.T) {
	w := dnsWorld(t)
	c := w.admin()
	dns := w.labDNS("dns", "example.test")
	w.mustCert("web", []string{"web.example.test"}, dns)
	w.issued()
	w.archive(c, 204)
	w.exec(`UPDATE dns_records SET state='created'`)
	path := "/api/v1/dns-profiles/" + dns
	if held := w.retirement(c, path, "dns_record"); held["records"] != nil {
		t.Fatalf("offers a confirmation: %v", held)
	}
	c.must(409, "POST", path+"/retire", map[string]any{"confirmName": "dns", "removedRecords": []map[string]string{{"name": "_acme-challenge.web.example.test", "value": "x"}}})
}
