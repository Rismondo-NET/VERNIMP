package e2e_test

// External Account Binding and the CA catalogue (M8-P), against Pebble with EAB
// required, where it verifies the binding for real.

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cacatalogue"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

const eabKid = "kid-lab-1"

// newEABKey is a fresh HMAC key as a CA shows it.
func newEABKey(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func eabWorld(t *testing.T, key string) *world {
	t.Helper()
	return newWorldWith(t, worldOptions{caEAB: map[string]string{eabKid: key}})
}

func eab(kid, key string) map[string]any { return map[string]any{"eabKid": kid, "eabHmacKey": key} }

// neverLeaves scans everything the server said and stored for HMAC keys, in the
// form they were typed in and decoded. It closes the world: call it last.
func (w *world) neverLeaves(keys ...string) {
	w.t.Helper()
	rows, err := w.app.Audit.Rows(w.ctx, 0, 1000)
	if err != nil {
		w.t.Fatal(err)
	}
	auditJSON, err := json.Marshal(rows)
	if err != nil {
		w.t.Fatal(err)
	}
	places := map[string]string{"logs": w.logs.String(), "API answers": w.answers.String(), "audit rows": string(auditJSON)}
	for what, text := range places {
		if text == "" || (what == "audit rows" && len(rows) == 0) {
			w.t.Fatalf("nothing to scan in the %s", what)
		}
	}
	// The scan has to be able to find something that is there.
	if !strings.Contains(places["API answers"], "lab ca") || !strings.Contains(places["audit rows"], "ca_profile.created") {
		w.t.Fatal("the scan cannot see what was said")
	}
	w.close()
	for _, suffix := range []string{"", "-wal"} {
		data, err := os.ReadFile(w.cfg.Database + suffix)
		if err != nil && suffix == "" {
			w.t.Fatal(err)
		}
		places["database file"+suffix] = string(data)
	}
	holdsNoKey(w.t, places, keys...)
}

// holdsNoKey fails for every place that holds one of the keys in clear.
func holdsNoKey(t *testing.T, places map[string]string, keys ...string) {
	t.Helper()
	for _, key := range keys {
		raw, err := base64.RawURLEncoding.DecodeString(key)
		if err != nil {
			t.Fatal(err)
		}
		for place, text := range places {
			for form, canary := range map[string]string{"as typed": key, "decoded": string(raw), "standard base64": base64.StdEncoding.EncodeToString(raw)} {
				if strings.Contains(text, canary) {
					t.Errorf("the HMAC key (%s) is in the %s", form, place)
				}
			}
		}
	}
}

// storedEABKeys counts the sealed HMAC keys in the vault.
func (w *world) storedEABKeys() int {
	w.t.Helper()
	var n int
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT COUNT(*) FROM secrets WHERE purpose=?`, acme.PurposeEABKey).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

func (w *world) caProfile(id string) map[string]any {
	w.t.Helper()
	for _, p := range objects(w.get("/api/v1/ca-profiles")["caProfiles"]) {
		if p["id"] == id {
			return p
		}
	}
	w.t.Fatalf("no CA profile %s", id)
	return nil
}

// newestJob is the issue job submitted last.
func (w *world) newestJob() engine.Job {
	w.t.Helper()
	jobs, err := w.app.Engine.Jobs(w.ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	for _, j := range jobs {
		if j.Kind == "issue" {
			return j
		}
	}
	w.t.Fatal("no issue job")
	return engine.Job{}
}

func (w *world) jobCauseOf(jobID, code string) {
	w.t.Helper()
	w.expectCause(w.get("/api/v1/jobs/" + jobID)["cause"], code, "error")
}

// retry is the operator's retry of a job that needs attention, run to its end.
func (w *world) retry(jobID string) {
	w.t.Helper()
	w.admin().must(202, "POST", "/api/v1/jobs/"+jobID+"/retry", nil)
	w.drive()
}

func TestEABIssuesAndRenews(t *testing.T) {
	key := newEABKey(t)
	w := eabWorld(t, key)
	// Spaces a paste brings along are not part of either value.
	w.configure(options{caExtra: eab("  "+eabKid+" ", key+"\n")})
	before := w.caProfile(w.caID)
	if before["eabConfigured"] != true || before["eabKid"] != eabKid || before["accountRegistered"] != false {
		t.Errorf("profile before the account: %v", before)
	}
	w.issue()
	w.drive()
	if n := w.versionCount(); n != 1 {
		t.Fatalf("versions: %d\n%s", n, w.jobs())
	}
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	if n := w.versionCount(); n != 2 {
		t.Fatalf("versions after renewal: %d\n%s", n, w.jobs())
	}
	if n := w.ca.Requests(pebbletest.PathAccount); n != 1 {
		t.Errorf("the account was registered %d times", n)
	}
	after := w.caProfile(w.caID)
	if after["status"] != store.StatusOK || after["accountRegistered"] != true {
		t.Errorf("profile after issuing: %v", after)
	}
	// With an account there is nothing left for another credential to do.
	w.admin().must(409, "PUT", "/api/v1/ca-profiles/"+w.caID+"/eab", eab(eabKid, newEABKey(t)))
	w.neverLeaves(key)
}

// A wrong HMAC key or key ID is refused once, with its cause, and nothing sends
// it again: not time, not another issuance, not a retry, not a reset.
func TestWrongEABKeyStopsUntilTheCredentialChanges(t *testing.T) {
	right, wrong, wrongAgain := newEABKey(t), newEABKey(t), newEABKey(t)
	w := eabWorld(t, right)
	w.configure(options{caExtra: eab(eabKid, wrong)})
	w.issue()
	w.drive()

	calls := func(registrations, orders int, when string) {
		t.Helper()
		if a, o := w.ca.Registrations(), w.ca.Requests(pebbletest.PathNewOrder); a != registrations || o != orders {
			t.Fatalf("%s: %d registrations and %d orders, want %d and %d\n%s", when, a, o, registrations, orders, w.jobs())
		}
	}
	calls(1, 0, "after the refusal")
	first := w.newestJob()
	if first.State != engine.JobNeedsAttention {
		t.Errorf("job state %q", first.State)
	}
	w.jobCauseOf(first.ID, "ca_eab_rejected")
	profile := w.caProfile(w.caID)
	if profile["status"] != store.StatusCredentialRejected || profile["accountRegistered"] != false || profile["eabRejected"] != true {
		t.Errorf("profile: %v", profile)
	}
	alert := w.alertFor(store.StatusCredentialRejected)
	if alert["state"] != "open" {
		t.Errorf("alert: %v", alert)
	}
	w.expectCause(alert["cause"], "ca_eab_rejected", "error")

	total := w.ca.Requests("")
	w.clk.Advance(48 * time.Hour)
	w.drive()
	// The job waits for a person: a new issuance is refused in its favour, and a
	// retry of it stops before the CA.
	w.admin().must(409, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.retry(first.ID)
	w.jobCauseOf(first.ID, "ca_eab_rejected")
	refusal := w.admin().must(409, "POST", "/api/v1/ca-profiles/"+w.caID+"/reset", nil)
	if msg, _ := refusal["error"].(string); !strings.Contains(msg, "replace the EAB") {
		t.Errorf("a refused reset says what to do instead: %q", msg)
	}
	if n := w.ca.Requests(""); n != total {
		t.Fatalf("the CA was called %d more times with a refused credential", n-total)
	}

	// Another wrong credential is one more attempt, not a loop.
	w.admin().must(204, "PUT", "/api/v1/ca-profiles/"+w.caID+"/eab", eab("kid-not-known", wrongAgain))
	if p := w.caProfile(w.caID); p["status"] != store.StatusOK || p["eabKid"] != "kid-not-known" {
		t.Errorf("after the replacement: %v", p)
	}
	// The key that was replaced is gone from the vault.
	if n := w.storedEABKeys(); n != 1 {
		t.Fatalf("stored EAB keys after a replacement: %d", n)
	}
	w.retry(first.ID)
	calls(2, 0, "after the second wrong credential")
	w.jobCauseOf(first.ID, "ca_eab_rejected")
	// The account key was there before this attempt, so the CA was asked first.
	if n := w.ca.Lookups(); n != 1 {
		t.Errorf("lookups of an existing account: %d", n)
	}

	w.admin().must(204, "PUT", "/api/v1/ca-profiles/"+w.caID+"/eab", eab(eabKid, right))
	for _, a := range objects(w.get("/api/v1/alerts")["alerts"]) {
		if a["condition"] == store.StatusCredentialRejected && a["state"] != "closed" {
			t.Errorf("the alert stayed open: %v", a)
		}
	}
	// A refusal of the credential that was replaced, arriving late, says nothing
	// about the new one.
	err := w.app.Service.Issuer.Rejected(w.ctx, w.newestJob(), "account",
		&remote.Error{Kind: remote.Unauthorized, Host: strings.Split(strings.TrimPrefix(w.ca.DirectoryURL, "https://"), "/")[0], Subject: "sec_replaced", Msg: "late"})
	if err != nil {
		t.Fatal(err)
	}
	if p := w.caProfile(w.caID); p["status"] != store.StatusOK {
		t.Errorf("a late refusal of the old credential rejected the new one: %v", p)
	}
	w.retry(first.ID)
	if n := w.versionCount(); n != 1 {
		t.Fatalf("versions after the right credential: %d\n%s", n, w.jobs())
	}
	// The credential that registered the account is kept, and nothing before it.
	if n := w.storedEABKeys(); n != 1 {
		t.Errorf("stored EAB keys: %d", n)
	}
	w.neverLeaves(right, wrong, wrongAgain)
}

// A CA that is not in the catalogue and requires EAB: the answer names what is
// missing, and the profile takes the credential afterwards.
func TestCARequiresEABThatTheProfileLacks(t *testing.T) {
	key := newEABKey(t)
	w := eabWorld(t, key)
	w.configure(options{})
	w.issue()
	w.drive()
	if n := w.ca.Requests(pebbletest.PathAccount); n != 1 {
		t.Fatalf("registrations: %d\n%s", n, w.jobs())
	}
	job := w.newestJob()
	w.jobCauseOf(job.ID, "ca_eab_required")
	if p := w.caProfile(w.caID); p["status"] != store.StatusCredentialRejected || p["eabConfigured"] != false {
		t.Errorf("profile: %v", p)
	}
	w.clk.Advance(48 * time.Hour)
	w.drive()
	if n := w.ca.Requests(pebbletest.PathAccount); n != 1 {
		t.Fatalf("registrations after two days: %d", n)
	}
	w.admin().must(204, "PUT", "/api/v1/ca-profiles/"+w.caID+"/eab", eab(eabKid, key))
	w.retry(job.ID)
	if n := w.versionCount(); n != 1 {
		t.Fatalf("versions: %d\n%s", n, w.jobs())
	}
	w.neverLeaves(key)
}

func (w *world) requireEABFor(directory string) {
	w.app.Service.Issuer.Catalogue = append(cacatalogue.Default(), cacatalogue.Entry{
		ID: "lab-eab", Name: "Lab CA with EAB", DirectoryURL: directory, EAB: cacatalogue.EABRequired,
		DocsURL: "https://docs.example.test/eab", EABHelp: "Ask the lab.",
	})
}

func TestACAKnownToRequireEABIsRefusedBeforeAnyCall(t *testing.T) {
	w := newWorld(t)
	w.requireEABFor(w.ca.DirectoryURL)
	c := w.admin()
	refused := func(extra map[string]any) {
		t.Helper()
		out := c.must(400, "POST", "/api/v1/ca-profiles", w.caBody("lab ca", extra))
		w.expectCause(out["cause"], "ca_eab_required", "warning")
		if msg, _ := out["error"].(string); !strings.Contains(msg, "enter the EAB key ID and HMAC key") {
			t.Errorf("the refusal names no next step: %q", msg)
		}
	}
	refused(map[string]any{"catalogueId": "lab-eab"})
	// Naming another entry, or none, does not switch the requirement off.
	refused(map[string]any{"catalogueId": "other"})
	refused(nil)
	// A built-in entry: nothing about it is resolved or called.
	out := c.must(400, "POST", "/api/v1/ca-profiles", map[string]any{"name": "public", "catalogueId": "zerossl"})
	w.expectCause(out["cause"], "ca_eab_required", "warning")
	if n := w.ca.Requests(""); n != 0 {
		t.Fatalf("the CA was called %d times", n)
	}
	if n := len(objects(c.must(200, "GET", "/api/v1/ca-profiles", nil)["caProfiles"])); n != 0 {
		t.Fatalf("%d profiles were stored", n)
	}

	// With the credential it is created, and the catalogue entry is read back.
	key := newEABKey(t)
	extra := eab(eabKid, key)
	extra["catalogueId"] = "lab-eab"
	body := w.caBody("lab ca", extra)
	delete(body, "directoryUrl") // the entry supplies it
	p := w.caProfile(id(w, c.must(201, "POST", "/api/v1/ca-profiles", body)))
	if p["catalogueId"] != "lab-eab" || p["directoryUrl"] != w.ca.DirectoryURL || p["eabConfigured"] != true {
		t.Errorf("profile: %v", p)
	}
}

// A profile that was made before its CA was known to require EAB is stopped at
// the account step, before a key is made or the CA is called.
func TestAProfileWithoutRequiredEABMakesNoCall(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.requireEABFor(w.ca.DirectoryURL)
	w.issue()
	w.drive()
	if n := w.ca.Requests(""); n != 0 {
		t.Fatalf("the CA was called %d times\n%s", n, w.jobs())
	}
	job := w.newestJob()
	if job.State != engine.JobFailed {
		t.Errorf("job state %q", job.State)
	}
	w.jobCauseOf(job.ID, "ca_eab_required")
	ca, err := store.GetCAProfile(w.ctx, w.app.DB.SQL(), w.caID)
	if err != nil || ca.AccountKeySecretID != "" || ca.AccountURL != "" {
		t.Errorf("an account was started: %+v %v", ca, err)
	}
}

func TestEABInputIsChecked(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	key := newEABKey(t)
	for what, extra := range map[string]map[string]any{
		"a key ID alone":                 {"eabKid": eabKid},
		"a key alone":                    {"eabHmacKey": key},
		"a key that is not base64url":    eab(eabKid, "not+base64/url!"+key),
		"the key in both fields":         eab(key, key),
		"a key ID with a space":          eab("two words", key),
		"an unknown catalogue entry":     {"catalogueId": "nobody"},
		"another address for an entry":   {"catalogueId": "letsencrypt-staging"},
		"a key that is not a string":     {"eabKid": eabKid, "eabHmacKey": 12345},
		"EAB for a CA that has none":     {"catalogueId": "letsencrypt-staging", "directoryUrl": "", "eabKid": eabKid, "eabHmacKey": key, "environment": "staging", "allowLoopback": false},
		"EAB for it, given by its URL":   {"directoryUrl": "https://acme-staging-v02.api.letsencrypt.org/directory", "eabKid": eabKid, "eabHmacKey": key, "environment": "staging", "allowLoopback": false},
		"no address and no entry for it": {"directoryUrl": ""},
	} {
		status, out := c.do("POST", "/api/v1/ca-profiles", w.caBody("lab ca", extra), nil)
		if status != 400 {
			t.Errorf("%s: %d %v", what, status, out)
		}
	}
	if n := w.ca.Requests(""); n != 0 {
		t.Errorf("the CA was called %d times", n)
	}
	if strings.Contains(w.answers.String(), key) || strings.Contains(w.logs.String(), key) {
		t.Error("a refused input was quoted back")
	}
	entries := objects(c.must(200, "GET", "/api/v1/ca-catalogue", nil)["entries"])
	if len(entries) != len(cacatalogue.Default()) || entries[0]["id"] != "letsencrypt" {
		t.Errorf("catalogue: %v", entries)
	}
}

// The HMAC key is a sealed secret like any other: a restore brings it back and
// the account can be registered with it.
func TestEABKeySurvivesBackupAndRestore(t *testing.T) {
	key := newEABKey(t)
	w := eabWorld(t, key)
	w.close()
	cfg := w.cfg
	cfg.Listen = "127.0.0.1:0"
	backupOK(t, app.Init(w.ctx, cfg, app.InitOptions{Stdout: io.Discard, Log: logging.New(w.logs, slog.LevelDebug), Clock: w.clk, Version: "test", Euid: func() int { return 1000 }}))
	w.open()
	w.configure(options{caExtra: eab(eabKid, key)})
	_, archive := w.copyBackup()
	// The archive is an uncompressed copy of the database: what is in clear there
	// would be in clear here.
	data, err := os.ReadFile(archive)
	backupOK(t, err)
	if !strings.Contains(string(data), "lab ca") || !strings.Contains(string(data), eabKid) {
		t.Fatal("the scan cannot see what is in the archive")
	}
	holdsNoKey(t, map[string]string{"backup archive": string(data)}, key)

	w.close()
	backupOK(t, os.Remove(w.cfg.Database))
	kek, err := os.ReadFile(w.cfg.KEKFile)
	backupOK(t, err)
	dir := t.TempDir()
	w.cfg.Database = filepath.Join(dir, "restored.sqlite")
	w.cfg.KEKFile = filepath.Join(dir, "key")
	backupOK(t, os.WriteFile(w.cfg.KEKFile, kek, 0o600))
	_, err = (&lifecycle.Service{}).As(lifecycle.Actor{ID: "cli", Role: authz.Admin}).Restore(w.ctx, backup.RestoreOptions{Database: w.cfg.Database, KEKFile: w.cfg.KEKFile, From: archive, Clock: w.clk})
	backupOK(t, err)
	w.open()
	if p := w.caProfile(w.caID); p["eabConfigured"] != true || p["accountRegistered"] != false {
		t.Fatalf("restored profile: %v", p)
	}
	w.admin().must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true})
	w.issue()
	w.drive()
	if n := w.versionCount(); n != 1 {
		t.Fatalf("versions after the restore: %d\n%s", n, w.jobs())
	}
	if n := w.ca.Requests(pebbletest.PathAccount); n != 1 {
		t.Errorf("registrations: %d", n)
	}
}

// Only the CA refusing the credential parks the profile as EAB-rejected. What a
// gateway or a limit answers fails or delays the job and leaves the profile.
func TestOtherRefusalsOfARegistrationAreNotAboutEAB(t *testing.T) {
	key := newEABKey(t)
	w := eabWorld(t, key)
	w.configure(options{caExtra: eab(eabKid, key)})
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathAccount, Mode: pebbletest.RespondWith, Status: 403, Body: `{"message":"Forbidden"}`})
	w.issue()
	w.drive()
	job := w.newestJob()
	if job.State != engine.JobFailed || job.CauseCode == "ca_eab_rejected" {
		t.Errorf("job after a gateway's 403: %s %s\n%s", job.State, job.CauseCode, w.jobs())
	}
	if p := w.caProfile(w.caID); p["status"] != store.StatusOK || p["eabRejected"] != false {
		t.Fatalf("a gateway's 403 parked the profile: %v", p)
	}

	// A 401 rejects the profile, as it did before EAB, but says nothing about the
	// EAB credential: a reset is the operator's to give.
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathAccount, Mode: pebbletest.RespondWith, Status: 401, Body: `{"message":"Unauthorized"}`})
	w.issue()
	w.drive()
	job = w.newestJob()
	w.jobCauseOf(job.ID, "credential_rejected")
	w.expectCause(w.alertFor(store.StatusCredentialRejected)["cause"], "credential_rejected", "error")
	if p := w.caProfile(w.caID); p["status"] != store.StatusCredentialRejected || p["eabRejected"] != false {
		t.Fatalf("profile after a 401: %v", p)
	}
	w.admin().must(204, "POST", "/api/v1/ca-profiles/"+w.caID+"/reset", nil)
	w.retry(job.ID)
	if n := w.versionCount(); n != 1 {
		t.Fatalf("versions after the reset: %d\n%s", n, w.jobs())
	}
}

// The CA registers the account and the answer is lost: the next attempt asks for
// the account instead of sending the credential, which may work only once, again.
func TestALostRegistrationAnswerIsReadBackNotRepeated(t *testing.T) {
	key := newEABKey(t)
	w := eabWorld(t, key)
	w.configure(options{caExtra: eab(eabKid, key)})
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathAccount, Mode: pebbletest.DropAfterServing})
	// And the first asking fails too: without an answer nothing is sent again.
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathAccount, Mode: pebbletest.RespondUnavailable})
	w.issue()
	w.drive()
	if n := w.versionCount(); n != 1 {
		t.Fatalf("versions: %d\n%s", n, w.jobs())
	}
	if r, l := w.ca.Registrations(), w.ca.Lookups(); r != 1 || l != 2 {
		t.Errorf("%d registrations and %d lookups, want 1 and 2", r, l)
	}
	if p := w.caProfile(w.caID); p["accountRegistered"] != true || p["status"] != store.StatusOK {
		t.Errorf("profile: %v", p)
	}
}

// Review R2-1: a CA that wants a binding before it looks up a key refuses the
// look-up. That is not a rejected credential: the registration is sent and the
// profile carries on.
func TestALookUpRefusedForWantOfABindingStillRegisters(t *testing.T) {
	key := newEABKey(t)
	w := eabWorld(t, key)
	w.configure(options{caExtra: eab(eabKid, key)})
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathAccount, Mode: pebbletest.DropAfterServing})
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathAccount, Mode: pebbletest.RespondWith, Status: 403,
		Body: `{"type":"urn:ietf:params:acme:error:externalAccountRequired","detail":"external account binding required","status":403}`})
	w.issue()
	w.drive()
	if n := w.versionCount(); n != 1 {
		t.Fatalf("versions: %d\n%s", n, w.jobs())
	}
	if p := w.caProfile(w.caID); p["accountRegistered"] != true || p["status"] != store.StatusOK || p["eabRejected"] != false {
		t.Errorf("profile: %v", p)
	}
}

// The CA answers and storing the account fails: it is read back, not registered
// a second time.
func TestAnAccountThatCouldNotBeStoredIsReadBack(t *testing.T) {
	key := newEABKey(t)
	w := eabWorld(t, key)
	w.configure(options{caExtra: eab(eabKid, key)})
	sql := func(statement string) {
		t.Helper()
		if _, err := w.app.DB.SQL().ExecContext(w.ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	sql(`CREATE TRIGGER lose_account BEFORE UPDATE OF account_url ON ca_profiles BEGIN SELECT RAISE(ABORT, 'the disk is full'); END`)
	w.issue()
	if err := w.driveUntil(func() bool { return w.ca.Registrations() == 1 && w.newestJob().LastError != "" }); err != nil {
		t.Fatal(err)
	}
	sql(`DROP TRIGGER lose_account`)
	w.drive()
	if n := w.versionCount(); n != 1 {
		t.Fatalf("versions: %d\n%s", n, w.jobs())
	}
	if r, l := w.ca.Registrations(), w.ca.Lookups(); r != 1 || l < 1 {
		t.Errorf("%d registrations and %d lookups, want 1 and at least 1", r, l)
	}
}

// Two certificates issued at once at a new CA profile register one account.
func TestCertificatesIssuedTogetherRegisterOnce(t *testing.T) {
	key := newEABKey(t)
	w := eabWorld(t, key)
	w.configure(options{caExtra: eab(eabKid, key)})
	second := id(w, w.admin().must(201, "POST", "/api/v1/certificates", map[string]any{"name": "lab other",
		"names": []string{"other.example.test"}, "caProfileId": w.caID, "dnsProfileId": w.dnsID, "environment": "lab", "keyPolicy": "ecdsa-p256"}))
	w.app.Engine.Concurrency = 4
	// The first registration is still on its way when the second job gets there.
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathAccount, Mode: pebbletest.ServeLate, Delay: time.Second})
	w.issue()
	w.admin().must(202, "POST", "/api/v1/certificates/"+second+"/issue", nil)
	w.drive()
	if n := w.ca.Registrations(); n != 1 {
		t.Errorf("registrations: %d\n%s", n, w.jobs())
	}
	jobs, err := w.app.Engine.Jobs(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	issued := 0
	for _, j := range jobs {
		if j.Kind == "issue" && j.State == engine.JobSucceeded {
			issued++
		}
	}
	if issued != 2 {
		t.Errorf("issued %d certificates, want 2\n%s", issued, w.jobs())
	}
}
