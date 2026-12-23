package e2e_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

func TestFullLifecycle(t *testing.T) {
	w := newWorld(t)
	w.configure(options{keyPolicy: "rsa-3072"})
	factory := w.dev.ServedFingerprint()
	w.issue()
	w.drive()

	fp := w.fingerprint()
	if fp == factory || w.dev.ServedFingerprint() != fp {
		t.Fatalf("the double serves %s, issued %s\n%s", w.dev.ServedFingerprint(), fp, w.jobs())
	}
	if got := w.dev.Bound(); got != fortios.ObjectName(fp) {
		t.Errorf("bound object %q", got)
	}
	for what, got := range map[string]int{
		"finalise at the CA":  w.ca.Requests(pebbletest.PathFinalize),
		"new orders":          w.ca.Requests(pebbletest.PathNewOrder),
		"imports":             w.dev.Calls(fortiosdouble.CallImport),
		"binding changes":     w.dev.Calls(fortiosdouble.CallBind),
		"device certificates": len(w.dev.ObjectNames()) - 1,
	} {
		if got != 1 {
			t.Errorf("%s: %d, want 1", what, got)
		}
	}
	if n := w.dev.Calls(fortiosdouble.CallDelete); n != 0 {
		t.Errorf("%d delete calls", n)
	}
	if left := w.ca.TXT("_acme-challenge.lab.example.test."); len(left) != 0 {
		t.Errorf("challenge records left behind: %v", left)
	}
	if log := w.ca.TXTLog(); !slices.Contains(log, "set _acme-challenge.lab.example.test.") {
		t.Errorf("no DNS-01 record was created: %v", log)
	}

	// The same state through the API.
	dep := w.deployment()
	w.expect(dep, "stage", "verified")
	w.expect(dep, "state", "succeeded")
	w.expect(dep, "versionFingerprint", fp)
	for _, field := range []string{"issuedAt", "stagedAt", "importedAt", "boundAt", "verifiedAt"} {
		if dep[field] == nil {
			t.Errorf("%s is not recorded", field)
		}
	}
	for _, port := range []int{w.dev.Port, w.dev.ServicePort} {
		e := w.endpointOn(dep, port)
		w.expect(e, "servedFingerprint", fp)
		w.expect(e, "fingerprintMatch", true)
		w.expect(e, "chainResult", "trusted")
		w.expect(e, "nameMatch", true)
	}
	cert := w.get("/api/v1/certificates/" + w.certID)
	w.expect(cert, "verifiedBindings", float64(1))
	w.expect(cert, "totalBindings", float64(1))
	w.expect(cert, "currentVersion", float64(1))
	consumer := w.get("/api/v1/consumers/" + w.consumerID)
	w.expect(consumer, "attention", nil)
	bound, _ := objects(consumer["bindings"])[0]["deployment"].(map[string]any)
	w.expect(bound, "stage", "verified")
	if got := w.openAlerts(); !slices.Equal(got, []string{"backup_stale"}) {
		t.Errorf("open alerts: %v", got)
	}
	verification := w.get("/api/v1/audit/verify")
	w.expect(verification, "ok", true)

	// The management listener now serves the new key, so only that pin is left.
	conn, err := store.GetConnectionProfile(w.ctx, w.app.DB.SQL(), w.connID)
	if err != nil {
		t.Fatal(err)
	}
	if len(conn.Pins) != 1 || conn.Pins[0] == w.dev.FactoryPin() {
		t.Errorf("pins after the handover: %v", conn.Pins)
	}
	detail := w.get("/api/v1/deployments/" + dep["id"].(string))
	observations := objects(detail["observations"])
	if len(observations) < 2 {
		t.Errorf("observations: %d", len(observations))
	}
	for _, o := range observations {
		// The full chain was imported, not only the leaf.
		if o["presentedCerts"].(float64) < 2 {
			t.Errorf("the listener presents %v certificate(s)", o["presentedCerts"])
		}
	}
}

func TestRedeployNeverContactsTheCA(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	before := w.ca.Requests("")

	c := w.admin()
	body := map[string]any{"bindingId": w.bindingID, "versionNumber": 1}
	headers := map[string]string{"Idempotency-Key": "redeploy-once"}
	_, first := c.do("POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", body, headers)
	_, second := c.do("POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", body, headers)
	if first["jobId"] != second["jobId"] || first["created"] != true || second["created"] != false {
		t.Fatalf("the same key must create one job: %v then %v", first, second)
	}
	w.drive()
	// Retrying and deploying the newest version do not order anything either.
	c = w.admin()
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", map[string]any{"bindingId": w.bindingID})
	w.drive()

	if after := w.ca.Requests(""); after != before {
		t.Errorf("redeploy sent %d requests to the CA", after-before)
	}
	all := objects(w.get("/api/v1/deployments")["deployments"])
	if len(all) != 3 {
		t.Fatalf("deployments: %d, want 3", len(all))
	}
	for _, d := range all {
		w.expect(d, "stage", "verified")
	}
	if n := w.dev.Calls(fortiosdouble.CallImport); n != 1 {
		t.Errorf("the object was already there; imports: %d", n)
	}
}

func TestForceRenewIsItsOwnAction(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	first := w.fingerprint()

	c := w.admin()
	c.must(409, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	if w.fingerprint() == first || w.dev.ServedFingerprint() != w.fingerprint() {
		t.Fatalf("the new version is not served\n%s", w.jobs())
	}
	if n := w.ca.Requests(pebbletest.PathFinalize); n != 2 {
		t.Errorf("finalise requests: %d, want 2", n)
	}
	w.expect(w.get("/api/v1/certificates/"+w.certID), "currentVersion", float64(2))
}

func TestRenewalInsideTheWindowIsUnattended(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	first := w.fingerprint()
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	if err != nil {
		t.Fatal(err)
	}
	// Ten days before expiry: inside the 30 day window. The device serves its
	// certificate against the real time, which the probe does not judge by.
	w.clk.Set(v.NotAfter.AddDate(0, 0, -10))
	if err := w.driveUntil(func() bool {
		var n int
		if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT COUNT(*) FROM versions`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 2
	}); err != nil {
		t.Fatal(err)
	}
	if w.fingerprint() == first {
		t.Fatal("no new version")
	}
	if n := w.ca.Requests(pebbletest.PathFinalize); n != 2 {
		t.Errorf("finalise requests: %d, want 2", n)
	}
}

func (w *world) setRenewalPolicy(attempts, spacingMinutes int) {
	w.t.Helper()
	w.admin().must(204, "PUT", "/api/v1/policy", map[string]any{"autoRollback": true, "renewalAttempts": attempts, "renewalSpacingMinutes": spacingMinutes})
}

// A renewal that the CA refuses is tried again, spaced by the policy. After the
// policy's number of attempts one alert asks for a person, and further attempts
// follow at longer waits until the certificate expires. The old version stays
// in service the whole time.
func TestRenewalFailuresAreRetriedBoundedAndSpaced(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.setRenewalPolicy(3, 120)
	w.issue()
	w.drive()
	first := w.fingerprint()
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	if err != nil {
		t.Fatal(err)
	}
	orders := w.ca.Requests(pebbletest.PathNewOrder)
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.RespondRejected, Times: 100})
	w.clk.Set(v.NotAfter.AddDate(0, 0, -10))
	attempted := func() int { return w.ca.Requests(pebbletest.PathNewOrder) - orders }

	w.drive()
	if attempted() != 1 {
		t.Fatalf("attempts after the first pass: %d\n%s", attempted(), w.jobs())
	}
	// Inside the spacing nothing happens, however often the scheduler looks.
	w.clk.Advance(119 * time.Minute)
	w.drive()
	if attempted() != 1 {
		t.Errorf("an attempt was made inside the spacing: %d", attempted())
	}
	// The spacing is a minimum: up to a quarter more is added as jitter.
	w.clk.Advance(32 * time.Minute)
	w.drive()
	if attempted() != 2 {
		t.Errorf("the second attempt: %d", attempted())
	}
	w.clk.Advance(151 * time.Minute)
	w.drive()
	if attempted() != 3 {
		t.Errorf("the third attempt: %d", attempted())
	}
	// The attempts are used up. A person is asked, and the next attempt waits
	// for a day and its jitter.
	alert := renewalAlert(w, "issuance_failed")
	if alert == nil || objects(w.get("/api/v1/jobs")["jobs"])[0]["state"] != "needs_attention" {
		t.Fatalf("the operator is not asked after the last attempt: %v\n%s", alert, w.jobs())
	}
	if message, _ := alert["message"].(string); !strings.Contains(message, "Attempts so far: 3.") || !strings.Contains(message, "keeps trying") {
		t.Errorf("message: %q", message)
	}
	w.clk.Advance(23 * time.Hour)
	w.drive()
	if attempted() != 3 {
		t.Errorf("attempts a day after the bound: %d, want 3", attempted())
	}
	w.clk.Advance(8 * time.Hour)
	w.drive()
	if attempted() != 4 {
		t.Errorf("attempts after the longer wait: %d, want 4", attempted())
	}
	for now := w.clk.Now(); now.Before(v.NotAfter); now = w.clk.Now() {
		w.clk.Advance(30 * time.Minute)
		w.drive()
	}
	made := attempted()
	if made < 12 || made > 30 {
		t.Errorf("%d attempts until the certificate expired, want one a day and more towards the end", made)
	}
	w.clk.Advance(20 * 24 * time.Hour)
	w.drive()
	if attempted() != made {
		t.Errorf("attempts after the certificate expired: %d, want %d", attempted(), made)
	}
	if again := renewalAlert(w, "issuance_failed"); again == nil || again["id"] != alert["id"] {
		t.Errorf("the alert was replaced: %v", again)
	}
	jobs := objects(w.get("/api/v1/jobs")["jobs"])
	if jobs[0]["state"] != "needs_attention" {
		t.Errorf("the last renewal job is %v, want needs_attention\n%s", jobs[0]["state"], w.jobs())
	}
	for _, j := range jobs[1:] {
		if j["state"] == "queued" || j["state"] == "running" {
			t.Errorf("a job is still active: %v", j)
		}
	}
	// The old leaf is now expired. Its scheduled live observation independently
	// warns about expiry and chain validation while issuance remains parked.
	if got := w.openAlerts(); !slices.Equal(got, []string{"backup_stale", "chain_problem", "expiring", "issuance_failed", "live_expiring"}) {
		t.Errorf("open alerts: %v", got)
	}
	if w.fingerprint() != first {
		t.Error("a new version appeared")
	}
	// A person retries it once the CA accepts again.
	w.ca.ClearFaults()
	retried := jobs[0]["id"].(string)
	w.admin().must(202, "POST", "/api/v1/jobs/"+retried+"/retry", nil)
	// The new certificate is still inside the renewal window of the shifted
	// clock, so the scheduler goes on renewing: stop when the retried job is done.
	if err := w.driveUntil(func() bool {
		j, err := w.app.Engine.Job(w.ctx, retried)
		return err == nil && j.State == "succeeded"
	}); err != nil {
		t.Fatal(err)
	}
	if w.fingerprint() == first {
		t.Fatalf("the retry did not produce a version\n%s", w.jobs())
	}
	if got := w.openAlerts(); slices.Contains(got, "issuance_failed") {
		t.Errorf("open alerts after the recovery: %v", got)
	}
}

// A CA that is out of service for longer than the policy's attempts does not
// cost the certificate: the renewal goes through by itself afterwards, and the
// alert closes with it.
func TestRenewalRecoversByItselfAfterTheAttemptLimit(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.setRenewalPolicy(1, 60)
	w.issue()
	w.drive()
	v := renewalVersion(w)
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.RespondRejected, Times: 100})
	w.clk.Set(v.NotAfter.AddDate(0, 0, -10))
	w.drive()
	if renewalAlert(w, "issuance_failed") == nil {
		t.Fatalf("no alert after the last attempt\n%s", w.jobs())
	}
	w.ca.ClearFaults()
	w.clk.Advance(31 * time.Hour)
	if err := w.driveUntil(func() bool { return w.versionCount() == 2 }); err != nil {
		t.Fatal(err)
	}
	if alert := renewalAlert(w, "issuance_failed"); alert != nil {
		t.Fatalf("the alert stayed open after the renewal: %v", alert)
	}
}

// A server that was off past the expiry still renews: it makes the policy's
// attempts at the policy's spacing and then stops.
func TestRenewalAfterExpiryKeepsThePolicysAttemptsAndSpacing(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.setRenewalPolicy(3, 720)
	w.issue()
	w.drive()
	v := renewalVersion(w)
	orders := w.ca.Requests(pebbletest.PathNewOrder)
	attempted := func() int { return w.ca.Requests(pebbletest.PathNewOrder) - orders }
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.RespondRejected, Times: 100})
	w.clk.Set(v.NotAfter.Add(time.Hour))
	w.drive()
	for want := 1; want <= 3; want++ {
		if attempted() != want {
			t.Fatalf("%d attempts, want %d\n%s", attempted(), want, w.jobs())
		}
		w.clk.Advance(11 * time.Hour)
		w.drive()
		if attempted() != want {
			t.Fatalf("attempt %d was made inside the spacing", want+1)
		}
		w.clk.Advance(5 * time.Hour)
		w.drive()
	}
	for range 10 {
		w.clk.Advance(31 * time.Hour)
		w.drive()
	}
	if attempted() != 3 {
		t.Fatalf("%d attempts after the policy's three", attempted())
	}
	alert := renewalAlert(w, "issuance_failed")
	if message, _ := alert["message"].(string); !strings.Contains(message, "has expired. Attempts: 3. Nothing more is tried automatically") {
		t.Fatalf("alert %v", alert)
	}
}
