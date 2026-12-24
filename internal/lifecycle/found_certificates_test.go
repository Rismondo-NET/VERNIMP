package lifecycle

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/discovery"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/retention"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

const (
	noAnswer = "no_answer"
	placeA   = "192.0.2.1"
	placeB   = "192.0.2.2"
)

// foundFixture has one scan of two addresses.
type foundFixture struct {
	*initFixture
	end  time.Time
	life time.Duration
	runs int
}

func newFoundFixture(t *testing.T) *foundFixture {
	t.Helper()
	f := &foundFixture{initFixture: newInitFixture(t), life: 365 * day}
	f.s.Discovery = &discovery.Service{DB: f.db, Clock: f.clk, Audit: f.s.Audit}
	f.end = f.clk.Now().Add(5 * day)
	expiryNotifications(f.initFixture)
	f.scan("scan", placeA, placeB)
	return f
}

func (f *foundFixture) scan(id string, hosts ...string) {
	f.t.Helper()
	in := discovery.ScanInput{Name: id, Targets: hosts, Ports: []discovery.ScanPort{{Port: 443, Protocol: "tls"}}, Concurrency: 1, RatePerSecond: 1}
	f.exec(`INSERT INTO discovery_scan_jobs(id,name,settings,paused,revision) VALUES(?1,?1,?2,0,1) ON CONFLICT(id) DO UPDATE SET settings=excluded.settings`, id, store.JSONString(in))
}

// sees records a run. Each pair is an address and the certificate it served, or the outcome.
func (f *foundFixture) sees(scan, state string, pairs ...string) {
	f.t.Helper()
	f.runs++
	run, at := fmt.Sprintf("run%d", f.runs), store.Ms(f.clk.Now())
	f.exec(`INSERT INTO jobs(id,kind,subject_type,subject_id,state,idempotency_key,next_run_ms,created_ms,updated_ms) VALUES(?1,?2,'discovery_scan_job',?3,?4,?1,0,?5,?5)`, run, discovery.ScanKind, scan, state, at)
	for i := 0; i < len(pairs); i += 2 {
		host, outcome := pairs[i], pairs[i+1]
		var sighting any
		if len(outcome) == 64 {
			sighting, outcome = f.answers(host, "", outcome), "observed"
		} else if outcome == noAnswer || outcome == "unavailable" {
			f.must(f.s.Discovery.RecordNoAnswer(f.t.Context(), f.db.SQL(), host, 443, "tls", ""))
		}
		f.exec(`INSERT INTO discovery_scan_attempts(job_id,host,port,protocol,intent_ms,outcome_ms,outcome,sighting_id) VALUES(?,?,443,'tls',?,?,?,?)`, run, host, at, at, outcome, sighting)
	}
}

// answers records the certificate that a place served.
func (f *foundFixture) answers(host, sni, fingerprint string) string {
	f.t.Helper()
	x := discovery.Sighting{ID: "sight_" + host + sni + fingerprint[:8], Host: host, Port: 443, Protocol: "tls", Fingerprint: fingerprint, SPKIFingerprint: fingerprint,
		ChainPEM: exampleLeaf, FirstSeen: f.clk.Now(), LastSeen: f.clk.Now(),
		Facts: discovery.Facts{Names: []string{"wiki.example.test"}, Issuer: "CN=Example Issuing CA", NotBefore: f.end.Add(-f.life), NotAfter: f.end}}
	f.must(f.s.Discovery.RecordProbe(f.t.Context(), f.db.SQL(), x, sni))
	return x.ID
}

var exampleLeaf = func() string {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1)},
		&x509.Certificate{Subject: pkix.Name{CommonName: "Example Issuing CA"}}, key.Public(), key)
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}()

// watches records what a watched service of this address saw.
func (f *foundFixture) watches(host, sni, status, code, fingerprint string) {
	f.t.Helper()
	f.runs++
	probe := fmt.Sprintf("probe%d", f.runs)
	f.exec(`INSERT OR IGNORE INTO monitored_endpoints(id,name,host,port,protocol,sni,interval_seconds,thresholds,paused,next_probe_ms) VALUES('ep','Wiki',?,443,'tls',?,3600,'[14]',0,0)`, host, sni)
	f.exec(`INSERT INTO jobs(id,kind,subject_type,subject_id,state,idempotency_key,next_run_ms,created_ms,updated_ms) VALUES(?1,'monitor_probe','x','x','succeeded',?1,0,0,0)`, probe)
	f.exec(`INSERT INTO monitor_observations(endpoint_id,job_id,revision,checked_ms,status,cause_code,fingerprint) VALUES('ep',?,1,?,?,?,?)`, probe, store.Ms(f.clk.Now()), status, code, fingerprint)
	if status == "observed" {
		f.answers(host, sni, fingerprint)
	} else if code != cause.MonitorAddressRefused {
		f.must(f.s.Discovery.RecordNoAnswer(f.t.Context(), f.db.SQL(), host, 443, "tls", sni))
	}
}

// looks lets the next pass of the scheduler come that looks at found certificates.
func (f *foundFixture) looks() {
	f.t.Helper()
	f.clk.Advance(foundEvery)
	f.pass()
}

func (f *foundFixture) pass() {
	f.t.Helper()
	policy, err := f.s.Policy(f.t.Context())
	f.must(err)
	f.must(f.s.watchFoundCertificates(f.t.Context(), policy))
}

func (f *foundFixture) open() (out []store.Alert) {
	f.t.Helper()
	all, err := store.ListAlertsByState(f.t.Context(), f.db.SQL(), "open")
	f.must(err)
	for _, a := range all {
		if a.ObjectType == foundCertificate {
			out = append(out, a)
		}
	}
	return out
}

func (f *foundFixture) warns(want bool) {
	f.t.Helper()
	if got := f.open(); len(got) > 0 != want {
		f.t.Fatalf("a warning: got %v, want %v", got, want)
	}
}

// What a place serves is known only from its last real check.
func TestFoundCertificateAtTheLastCheck(t *testing.T) {
	seen := func(f *foundFixture) { f.sees("scan", "succeeded", placeA, npsLeaf); f.clk.Advance(time.Hour) }
	watched := func(f *foundFixture, status, code, fingerprint string) {
		f.watches(placeA, "", status, code, fingerprint)
	}
	pause := func(f *foundFixture) { f.exec(`UPDATE monitored_endpoints SET paused=1`) }
	forget := func(f *foundFixture) { f.exec(`DELETE FROM discovery_scan_attempts WHERE outcome<>'refused'`) }
	delivered := func(f *foundFixture, at time.Time) {
		endpoints := store.JSONString([]store.Endpoint{{Host: placeA, Port: 443}})
		f.exec(`UPDATE bindings SET endpoints=? WHERE id='bind'`, endpoints)
		f.exec(`INSERT INTO deployments(id,version_id,consumer_id,certificate_id,state,bound_ms,created_ms,updated_ms) VALUES('dep','ver_new','cons','cert','succeeded',?1,?1,?1)`, store.Ms(at))
		f.exec(`INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,endpoints,state) VALUES('dep','k','bind','ldaps',?,'bound')`, endpoints)
	}
	for _, c := range []struct {
		name string
		then func(*foundFixture)
		want bool
	}{
		{"seen", func(*foundFixture) {}, true},
		{"then another certificate", func(f *foundFixture) { f.end = f.end.Add(300 * day); f.sees("scan", "succeeded", placeA, otherLeaf) }, false},
		{"then no answer", func(f *foundFixture) { f.sees("scan", "succeeded", placeA, noAnswer) }, false},
		{"then no certificate", func(f *foundFixture) { f.sees("scan", "succeeded", placeA, "unavailable") }, false},
		{"then refused, so not asked", func(f *foundFixture) { f.sees("scan", "succeeded", placeA, "refused") }, true},
		{"then an unknown outcome", func(f *foundFixture) { f.sees("scan", "failed", placeA, "unknown") }, true},
		{"no answer, then refused", func(f *foundFixture) {
			f.sees("scan", "succeeded", placeA, noAnswer)
			f.clk.Advance(time.Hour)
			f.sees("scan", "succeeded", placeA, "refused")
		}, false},
		{"a run in progress", func(f *foundFixture) { f.sees("scan", "running", placeB, noAnswer, placeA, "intended") }, true},
		{"stopped runs since", func(f *foundFixture) {
			f.sees("scan", "succeeded", placeA, npsLeaf)
			f.sees("scan", "failed", placeB, noAnswer)
			f.sees("scan", "cancelled")
		}, true},
		{"a check of 31 days ago", func(f *foundFixture) { f.end = f.clk.Now(); f.clk.Advance(32 * day) }, false},
		{"another scan asked later without an answer", func(f *foundFixture) { f.scan("two", placeA); f.sees("two", "succeeded", placeA, noAnswer) }, false},
		{"a watched service without an answer", func(f *foundFixture) { watched(f, "unreachable", "device_unreachable", "") }, false},
		{"a watched service that sees another one", func(f *foundFixture) { f.end = f.end.Add(300 * day); watched(f, "observed", "", otherLeaf) }, false},
		{"a watched service that sees it and has no alert yet", func(f *foundFixture) { watched(f, "observed", "", npsLeaf) }, true},
		{"a watched service that sees it and warns", func(f *foundFixture) {
			watched(f, "observed", "", npsLeaf)
			f.must(f.s.Audit.RaiseAlert(f.t.Context(), f.db.SQL(), "monitored_endpoint", "ep", cause.DiscoveryExpiring, "The certificate expires soon."))
		}, false},
		// Its next check can be a month away.
		{"a watched service saw another one before the scan saw this one", func(f *foundFixture) {
			watched(f, "observed", "", otherLeaf)
			f.sees("scan", "succeeded", placeA, npsLeaf, placeB, npsLeaf)
		}, true},
		{"a watched service without an answer, now paused", func(f *foundFixture) { watched(f, "unreachable", "device_unreachable", ""); pause(f) }, false},
		{"the same, and the scan saw it again", func(f *foundFixture) {
			watched(f, "unreachable", "device_unreachable", "")
			pause(f)
			f.sees("scan", "succeeded", placeA, npsLeaf)
		}, true},
		{"a paused watched service that saw it", func(f *foundFixture) { watched(f, "observed", "", npsLeaf); pause(f) }, true},
		{"only a paused watched service saw it", func(f *foundFixture) {
			f.exec(`DELETE FROM discovery_scan_jobs`)
			watched(f, "observed", "", npsLeaf)
			pause(f)
		}, false},
		{"a watched service with its own TLS name sees another one", func(f *foundFixture) { f.watches(placeA, "b.example.test", "observed", "", otherLeaf) }, true},
		{"a watched service with its own TLS name has no answer", func(f *foundFixture) { f.watches(placeA, "b.example.test", "unreachable", "device_unreachable", "") }, true},
		{"a watched service with its own TLS name sees it", func(f *foundFixture) { f.watches(placeA, "b.example.test", "observed", "", npsLeaf) }, true},
		{"no answer, and then it is back", func(f *foundFixture) {
			f.sees("scan", "succeeded", placeA, noAnswer)
			f.sees("scan", "succeeded", placeA, npsLeaf)
		}, true},
		{"another certificate, and then it is back", func(f *foundFixture) {
			f.sees("scan", "succeeded", placeA, otherLeaf)
			f.sees("scan", "succeeded", placeA, npsLeaf)
		}, true},
		{"another scan had no answer, and then this one saw it", func(f *foundFixture) {
			f.scan("two", placeA)
			f.sees("two", "succeeded", placeA, noAnswer)
			f.sees("scan", "succeeded", placeA, npsLeaf)
		}, true},
		{"the scan is paused", func(f *foundFixture) { f.exec(`UPDATE discovery_scan_jobs SET paused=1`) }, false},
		{"the scan is deleted", func(f *foundFixture) { f.exec(`DELETE FROM discovery_scan_jobs`) }, false},
		{"the address is taken out", func(f *foundFixture) { f.scan("scan", placeB) }, false},
		{"VERNIMP delivered another one there since", func(f *foundFixture) { delivered(f, f.clk.Now()) }, false},
		{"VERNIMP delivered another one before the check", func(f *foundFixture) { delivered(f, f.clk.Now().Add(-2*time.Hour)) }, true},
		{"VERNIMP holds it", func(f *foundFixture) { f.exec(`UPDATE versions SET fingerprint=? WHERE id='ver_served'`, npsLeaf) }, false},
		{"only the archive has it", func(f *foundFixture) {
			f.exec(`UPDATE versions SET fingerprint=? WHERE id='ver_served'`, npsLeaf)
			f.exec(`UPDATE certificates SET archived=1,paused=1`)
		}, true},
		{"an agent warns about it", func(f *foundFixture) { seenAt(f.initFixture, "one", npsInventory(f.end, npsLeaf)) }, false},
		{"refused again and again", func(f *foundFixture) {
			for range 3 {
				f.sees("scan", "succeeded", placeA, "refused")
			}
		}, true},
		{"no answer in a run that stopped", func(f *foundFixture) { f.sees("scan", "failed", placeA, noAnswer) }, false},
		{"no answer, refused twice, and another scan saw it before", func(f *foundFixture) {
			f.scan("two", placeA)
			f.sees("two", "succeeded", placeA, npsLeaf)
			for _, saw := range []string{noAnswer, "refused", "refused"} {
				f.sees("scan", "succeeded", placeA, saw)
			}
		}, false},
		{"no answer after the clock was set back", func(f *foundFixture) {
			f.clk.Advance(-3 * time.Hour)
			f.sees("scan", "succeeded", placeA, noAnswer)
		}, false},
		{"a watched service without an answer, then refused", func(f *foundFixture) {
			watched(f, "unreachable", "device_unreachable", "")
			f.watches(placeA, "", "needs_attention", cause.MonitorAddressRefused, "")
		}, false},
		{"a watched service that VERNIMP refuses to ask", func(f *foundFixture) { watched(f, "needs_attention", cause.MonitorAddressRefused, "") }, true},
		{"its last answer is deleted", func(f *foundFixture) { f.sees("scan", "succeeded", placeA, "refused"); forget(f) }, true},
		{"its last answer is deleted, and the scan is paused", func(f *foundFixture) { forget(f); f.exec(`UPDATE discovery_scan_jobs SET paused=1`) }, false},
		{"its last answer is deleted, and the address is taken out", func(f *foundFixture) { forget(f); f.scan("scan", placeB) }, false},
		{"its last answer is deleted and older than 31 days", func(f *foundFixture) { forget(f); f.clk.Advance(32 * day) }, false},
		{"its last answer is deleted, and somebody handles it", func(f *foundFixture) {
			forget(f)
			f.quiet(store.HostCertificateChoice{Covers: store.CoversIssuer, Value: "Example Issuing CA"}, true)
		}, false},
		{"another scan has the address and did not ask yet", func(f *foundFixture) { f.scan("scan", placeB); f.scan("two", placeA) }, true},
		{"a watched service saw it and lost it, and another place serves it", func(f *foundFixture) {
			watched(f, "observed", "", npsLeaf)
			f.clk.Advance(time.Minute)
			watched(f, "unreachable", "device_unreachable", "")
			f.sees("scan", "succeeded", placeB, npsLeaf)
		}, true},
		{"the same, with an open alert of the watched service", func(f *foundFixture) {
			watched(f, "observed", "", npsLeaf)
			f.must(f.s.Audit.RaiseAlert(f.t.Context(), f.db.SQL(), "monitored_endpoint", "ep", cause.DiscoveryExpiring, "The certificate expires soon."))
			f.clk.Advance(time.Minute)
			watched(f, "unreachable", "device_unreachable", "")
			f.sees("scan", "succeeded", placeB, npsLeaf)
		}, false},
		{"a watched service saw it 32 days ago and was refused since", func(f *foundFixture) {
			watched(f, "observed", "", npsLeaf)
			f.clk.Advance(32 * day)
			watched(f, "needs_attention", cause.MonitorAddressRefused, "")
			f.sees("scan", "succeeded", placeB, npsLeaf)
		}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFoundFixture(t)
			seen(f)
			f.looks()
			f.warns(true)
			c.then(f)
			f.looks()
			f.warns(c.want)
		})
	}
}

// The history of the scans is not needed for what a place serves. Its cleanup
// can take a newer answer and leave an older one of another scan.
func TestFoundCertificateAfterTheCleanup(t *testing.T) {
	for _, c := range []struct {
		name          string
		first, second string
		all           bool
		want          bool
	}{
		{"an older answer without a certificate stays", noAnswer, npsLeaf, false, true},
		{"an older sighting stays", npsLeaf, noAnswer, false, false},
		{"no answer stays, and it was seen", noAnswer, npsLeaf, true, true},
		{"no answer stays, and it was gone", npsLeaf, noAnswer, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFoundFixture(t)
			f.end = f.clk.Now().Add(12 * day)
			f.scan("two", placeA)
			f.sees("two", "succeeded", placeA, c.first)
			f.clk.Advance(5 * time.Minute)
			f.sees("scan", "succeeded", placeA, c.second)
			f.looks()
			f.warns(c.want)
			f.sees("scan", "succeeded", placeA, "refused")
			f.clk.Advance(8 * day)
			f.looks()
			f.warns(c.want)
			if c.all {
				f.exec(`DELETE FROM discovery_scan_attempts`)
			} else {
				f.must(f.db.Tx(t.Context(), func(tx *sql.Tx) error {
					n, _, err := retention.DeleteHistory(t.Context(), tx, f.clk.Now(), 7, 100)
					if n != 1 {
						t.Errorf("the cleanup deleted %d runs, want the newer answer", n)
					}
					return err
				}))
			}
			f.looks()
			f.warns(c.want)
			f.exec(`UPDATE alerts SET state='closed'`)
			f.looks()
			f.warns(c.want)
		})
	}
}

// An open alert goes on with what it knows after the last answer is deleted.
func TestFoundCertificateEndsUnseen(t *testing.T) {
	f := newFoundFixture(t)
	f.sees("scan", "succeeded", placeA, npsLeaf, placeB, npsLeaf)
	f.looks()
	before := expiryAlert(f.initFixture, cause.FoundExpiring, true).Message
	f.exec(`DELETE FROM discovery_scan_attempts`)
	f.looks()
	if got := expiryAlert(f.initFixture, cause.FoundExpiring, true).Message; got != before {
		t.Fatalf("got %s, want %s", got, before)
	}
	f.clk.Set(f.end.Add(time.Hour))
	f.looks()
	if got, want := expiryAlert(f.initFixture, cause.FoundExpiring, true).Message, strings.Replace(before, " ends on ", " ended on ", 1); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	f.alertWords(cause.FoundExpiring, "Found certificate has ended")
}

// The alert about a computer and the one about the network never open both.
func TestFoundCertificateOnAComputer(t *testing.T) {
	f := newFoundFixture(t)
	f.pass()
	seenAt(f.initFixture, "one", npsInventory(f.end, npsLeaf))
	f.sees("scan", "succeeded", placeA, npsLeaf)
	f.must(f.s.Discovery.Finished(t.Context(), engine.Job{SubjectID: "scan"}, "", nil))
	f.pass()
	f.warns(false)
	expiryAlert(f.initFixture, unmanagedExpiring+npsLeaf, true)
	expiryCount(f.initFixture, "notification_outbox", 1)
	// Somebody handles it on that computer. That says nothing about the network.
	here := store.HostCertificateChoice{HostID: "host", Covers: store.CoversCertificate, Value: npsLeaf}
	f.quiet(here, true)
	expiryAlert(f.initFixture, unmanagedExpiring+npsLeaf, false)
	f.warns(true)
	f.quiet(here, false)
	f.warns(false)
	// The computer has more certificates than alerts.
	inventory := npsInventory(f.end, npsLeaf)
	uses := &inventory.Discovery.Services[0].Uses
	for i := range warningsPerHost {
		leaf, end := fmt.Sprintf("%064x", i+1), f.end.Add(-time.Hour)
		*uses = append(*uses, workerchan.ServiceUseSeen{Place: "EAP certificate", Fingerprint: leaf, NotAfter: &end})
		inventory.Certificates = append(inventory.Certificates, workerchan.Installed{Fingerprint: leaf, NotAfter: end})
	}
	f.exec(`UPDATE alerts SET state='closed'`)
	seenAt(f.initFixture, "two", inventory)
	f.looks()
	expiryAlert(f.initFixture, unmanagedExpiring+npsLeaf, false)
	f.warns(true)
}

func TestFoundCertificateAlert(t *testing.T) {
	f := newFoundFixture(t)
	f.end = f.clk.Now().Add(30 * day)
	f.sees("scan", "succeeded", placeA, npsLeaf, placeB, npsLeaf)
	f.looks()
	f.warns(false)
	// It begins with the notice of the policy.
	f.clk.Set(f.end.Add(-13 * day))
	checked := f.clk.Now()
	f.sees("scan", "succeeded", placeA, npsLeaf, placeB, npsLeaf)
	f.looks()
	a := expiryAlert(f.initFixture, cause.FoundExpiring, true)
	want := "The certificate wiki.example.test ends on " + f.end.Format(time.RFC3339) + ". At the last checks, up to " + checked.Format(time.RFC3339) +
		", it was served at 192.0.2.1:443 and 192.0.2.2:443. VERNIMP does not manage it."
	if a.Message != want || a.ObjectID != npsLeaf || a.RenewalEvidence["sighting"] != "sight_"+placeA+npsLeaf[:8] {
		t.Fatalf("got %s\nwant %s\n%+v", a.Message, want, a.RenewalEvidence)
	}
	f.alertWords(cause.FoundExpiring, "Found certificate expires soon")
	expiryCount(f.initFixture, "notification_outbox", 1)
	// Nothing is written while nothing changes, also after a restart.
	var before, after int64
	count := func(into *int64) {
		f.must(f.db.SQL().QueryRowContext(t.Context(), `SELECT updated_ms+(SELECT count(*) FROM audit_log) FROM alerts WHERE object_type='found_certificate'`).Scan(into))
	}
	count(&before)
	f.looks()
	f.s.nextFoundWatch = time.Time{}
	f.looks()
	if count(&after); before != after {
		t.Fatal("an idle server wrote")
	}
	// One place is retired. The alert follows in place, without another message.
	f.sees("scan", "succeeded", placeA, npsLeaf, placeB, noAnswer)
	f.looks()
	if a := expiryAlert(f.initFixture, cause.FoundExpiring, true); !strings.Contains(a.Message, "At the last check on ") || strings.Contains(a.Message, placeB) {
		t.Fatalf("the retired place is still named: %s", a.Message)
	}
	expiryCount(f.initFixture, "notification_outbox", 1)
	f.clk.Set(f.end.Add(time.Hour))
	f.looks()
	f.alertWords(cause.FoundExpiring, "Found certificate has ended")
	f.sees("scan", "succeeded", placeA, noAnswer)
	f.looks()
	f.warns(false)
	expiryCount(f.initFixture, "alerts WHERE object_type='found_certificate'", 1)
}

// A certificate of six days does not warn all its life.
func TestFoundShortCertificate(t *testing.T) {
	f := newFoundFixture(t)
	f.life = 6 * day
	f.sees("scan", "succeeded", placeA, npsLeaf)
	f.looks()
	f.warns(false)
	f.clk.Set(f.end.Add(-day))
	f.looks()
	f.warns(true)
}

// The end of a run is noticed in the next pass, everything else after minutes.
func TestFoundCertificatesAfterARun(t *testing.T) {
	f := newFoundFixture(t)
	f.pass()
	f.sees("scan", "succeeded", placeA, npsLeaf)
	f.pass()
	f.warns(false)
	var id string
	f.must(f.db.SQL().QueryRowContext(t.Context(), `SELECT id FROM jobs WHERE kind=?`, discovery.ScanKind).Scan(&id))
	job, err := f.s.Engine.Job(t.Context(), id)
	f.must(err)
	f.must(f.s.Discovery.Finished(t.Context(), job, "", nil))
	f.pass()
	f.warns(true)
}

// Fifty certificates after an update of the server open few alerts, in one step.
// notify sends them as one message.
func TestManyFoundCertificates(t *testing.T) {
	f := newFoundFixture(t)
	fingerprint := func(i int) string { return fmt.Sprintf("%08x", i+1) + strings.Repeat("e", 56) }
	var hosts []string
	for i := range 55 {
		hosts = append(hosts, fmt.Sprintf("192.0.2.%d", i+1))
	}
	f.scan("scan", hosts...)
	first := f.end
	for i, h := range hosts { // 30 end soon, the first one first, 20 have ended lately and 5 long ago
		if f.end = first.Add(time.Duration(i) * time.Hour); i >= 50 {
			f.end = f.clk.Now().Add(-time.Duration(i) * day)
		} else if i >= 30 {
			f.end = f.clk.Now().Add(-time.Duration(i-29) * day)
		}
		f.sees("scan", "running", h, fingerprint(i))
	}
	f.looks()
	open := f.open()
	if len(open) != 2*foundWarnings {
		t.Fatalf("%d alerts, want %d", len(open), 2*foundWarnings)
	}
	more := 0
	for i := 50; i < 55; i++ {
		if slices.ContainsFunc(open, func(a store.Alert) bool { return a.ObjectID == fingerprint(i) }) {
			t.Errorf("a certificate that ended %d days ago opened an alert", i)
		}
	}
	for _, a := range open {
		if strings.Contains(a.Message, "More like it without an alert of their own: 10.") {
			more++
			if a.ObjectID != fingerprint(0) {
				t.Errorf("the alert of the next one to end does not count the others: %s", a.Message)
			}
		}
	}
	if more != 1 || slices.ContainsFunc(open, func(a store.Alert) bool { return a.ObjectID == fingerprint(25) }) {
		t.Fatalf("the others are counted %d times", more)
	}
	// An open alert stays for as long as a place serves the certificate.
	f.clk.Advance(20 * day)
	for i := 30; i < 50; i++ {
		f.sees("scan", "running", hosts[i], fingerprint(i))
	}
	f.looks()
	if got := f.open(); !slices.ContainsFunc(got, func(a store.Alert) bool { return a.ObjectID == fingerprint(49) }) {
		t.Fatal("the alert went although the certificate is still served")
	}
	f.clk.Advance(-20 * day)
	// It also stays when a certificate comes that ends earlier.
	f.scan("two", "198.51.100.1")
	f.end = f.clk.Now().Add(day)
	f.sees("two", "succeeded", "198.51.100.1", npsLeaf)
	f.looks()
	if got := f.open(); len(got) != 2*foundWarnings || slices.ContainsFunc(got, func(a store.Alert) bool { return a.ObjectID == npsLeaf }) {
		t.Fatalf("%d alerts, the open ones did not stay", len(got))
	}
}

// The limit is one for opening. Alerts go from one kind to the other.
func TestFoundCertificatesThatEndMakeRoom(t *testing.T) {
	f := newFoundFixture(t)
	fingerprint := func(i int) string { return fmt.Sprintf("%08x", i+1) + strings.Repeat("e", 56) }
	var hosts []string
	for i := range 65 {
		hosts = append(hosts, fmt.Sprintf("192.0.2.%d", i+1))
	}
	f.scan("scan", hosts...)
	start := f.clk.Now()
	for i, h := range hosts { // 20 have ended, 20 end tomorrow, 25 next week
		f.end = start.Add([]time.Duration{-day, day, 7 * day, 7 * day}[i/20])
		f.sees("scan", "running", h, fingerprint(i))
	}
	count := func(ended bool) (n int) {
		for _, a := range f.open() {
			if (a.RenewalEvidence["ended"] == true) == ended {
				n++
			}
		}
		return n
	}
	f.looks()
	if count(false) != 20 || count(true) != 20 {
		t.Fatalf("%d end soon, %d have ended", count(false), count(true))
	}
	f.clk.Advance(2 * day)
	f.looks()
	if count(false) != 20 || count(true) != 40 {
		t.Fatalf("a day later %d end soon, %d have ended", count(false), count(true))
	}
	// Nothing else that has ended opens an alert until fewer than 20 are open.
	f.scan("two", "198.51.100.1")
	f.end = f.clk.Now().Add(-time.Hour)
	f.sees("two", "succeeded", "198.51.100.1", npsLeaf)
	for i, h := range hosts[:21] {
		opened := slices.ContainsFunc(f.open(), func(a store.Alert) bool { return a.ObjectID == npsLeaf })
		if opened {
			t.Fatalf("it opened after %d of 21 were gone", i)
		}
		f.sees("scan", "running", h, noAnswer)
		f.looks()
	}
	if !slices.ContainsFunc(f.open(), func(a store.Alert) bool { return a.ObjectID == npsLeaf }) {
		t.Fatal("it did not open with free room")
	}
}

// An old certificate opens no alert, even with free room.
func TestFoundCertificateThatEndedLongAgo(t *testing.T) {
	for age, want := range map[time.Duration]bool{31*day - time.Second: true, 31 * day: true, 31*day + time.Second: false} {
		f := newFoundFixture(t)
		f.end = f.clk.Now().Add(foundEvery - age)
		f.sees("scan", "succeeded", placeA, npsLeaf)
		f.looks()
		if got := len(f.open()) == 1; got != want {
			t.Errorf("ended %s ago: an alert %v, want %v", age, got, want)
		}
	}
}

// The name of an issuer is text from a certificate.
func TestIssuerChoice(t *testing.T) {
	f := newFoundFixture(t)
	for value, want := range map[string]bool{"Example & Co": true, "Örnek CA №1 <test>; O'Brien": true, strings.Repeat("x", 256): true, strings.Repeat("x", 257): false,
		"": false, "two\nlines": false, "turned \u202e round": false, "broken \xff": false} {
		for _, host := range []string{"", "host"} {
			err := f.s.As(Actor{ID: "admin", Role: authz.Admin}).SetCertificateWarnings(t.Context(), store.HostCertificateChoice{HostID: host, Covers: store.CoversIssuer, Value: value}, true)
			if (err == nil) != want {
				t.Errorf("%q on %q: %v", value, host, err)
			}
		}
	}
}

func TestFoundCertificateHandledElsewhere(t *testing.T) {
	f := newFoundFixture(t)
	f.sees("scan", "succeeded", placeA, npsLeaf)
	f.looks()
	for _, c := range []store.HostCertificateChoice{{Covers: store.CoversCertificate, Value: npsLeaf}, {Covers: store.CoversIssuer, Value: "Example Issuing CA"}} {
		f.warns(true)
		f.quiet(c, true)
		f.warns(false)
		entries, err := f.s.CertificateWarnings(t.Context())
		if err != nil || len(entries) != 1 || entries[0].Count != 1 || entries[0].Name == "" {
			t.Fatalf("the list: %+v %v", entries, err)
		}
		f.looks()
		f.warns(false)
		f.quiet(c, false)
	}
	f.warns(true)
	// The list counts what a scan saw lately, also if the place is silent now.
	listed := func(want int) {
		t.Helper()
		if entries, err := f.s.CertificateWarnings(t.Context()); err != nil || entries[0].Count != want {
			t.Fatalf("the list: %+v %v, want %d", entries, err, want)
		}
	}
	certificate := store.HostCertificateChoice{Covers: store.CoversCertificate, Value: npsLeaf}
	f.quiet(certificate, true)
	f.sees("scan", "succeeded", placeA, noAnswer)
	listed(1)
	f.exec(`UPDATE versions SET fingerprint=? WHERE id='ver_served'`, npsLeaf)
	listed(0)
	f.exec(`UPDATE versions SET fingerprint=? WHERE id='ver_served'`, initServed)
	f.clk.Advance(32 * day)
	listed(0)
	f.clk.Advance(-32 * day)
	f.sees("scan", "succeeded", placeA, npsLeaf)
	f.quiet(certificate, false)
	f.warns(true)
	// A choice about a computer or a service says nothing about the network.
	f.quiet(store.HostCertificateChoice{HostID: "host", Covers: store.CoversCertificate, Value: npsLeaf}, true)
	f.quiet(store.HostCertificateChoice{Covers: store.CoversService, Value: "nps"}, true)
	f.warns(true)
}

// A saved choice is no error, also if the alerts can't follow at once.
func TestFoundCertificateChoiceIsSaved(t *testing.T) {
	f := newFoundFixture(t)
	f.sees("scan", "succeeded", placeA, npsLeaf)
	f.looks()
	f.warns(true)
	f.exec(`CREATE TRIGGER stuck BEFORE UPDATE ON alerts WHEN OLD.object_type='found_certificate' BEGIN SELECT RAISE(ABORT,'stuck'); END`)
	f.quiet(store.HostCertificateChoice{Covers: store.CoversCertificate, Value: npsLeaf}, true)
	f.warns(true)
	if entries, err := f.s.CertificateWarnings(t.Context()); err != nil || len(entries) != 1 {
		t.Fatalf("the list: %+v %v", entries, err)
	}
	f.exec(`DROP TRIGGER stuck`)
	f.looks()
	f.warns(false)
}

// A choice counts a certificate once, whoever saw it: an agent, a scan or both.
func TestFoundCertificateCountsOnce(t *testing.T) {
	f := newFoundFixture(t)
	f.sees("scan", "succeeded", placeA, npsLeaf)
	f.watches(placeB, "", "observed", "", npsLeaf)
	f.watches(placeB, "", "unreachable", "device_unreachable", "")
	f.looks()
	f.warns(true)
	seenAt(f.initFixture, "one", npsInventory(f.end, npsLeaf))
	f.quiet(store.HostCertificateChoice{Covers: store.CoversCertificate, Value: npsLeaf}, true)
	f.warns(false)
	counts := func(want ...int) {
		t.Helper()
		entries, err := f.s.CertificateWarnings(t.Context())
		f.must(err)
		var got []int
		for _, e := range entries {
			got = append(got, e.Count)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("the choices cover %v certificates, want %v", got, want)
		}
	}
	counts(1) // the service has it, but the watched service speaks for the computer
	f.exec(`UPDATE monitor_observations SET fingerprint=?`, otherLeaf)
	counts(1) // the agent's own report counts too, and it is the same certificate
	f.quiet(store.HostCertificateChoice{Covers: store.CoversIssuer, Value: "Example Issuing CA"}, true)
	counts(1, 1)
	f.exec(`UPDATE discovery_sightings SET last_seen_ms=0`)
	counts(1, 0)
}

// Only a choice about an issuer needs the chain of a certificate.
func TestFoundCertificateIsNotParsed(t *testing.T) {
	f := newFoundFixture(t)
	f.sees("scan", "succeeded", placeA, npsLeaf)
	f.exec(`UPDATE discovery_sightings SET chain_pem='broken',facts=json_set(facts,'$.serial','')`)
	reads := func() error {
		policy, err := f.s.Policy(t.Context())
		f.must(err)
		_, listed := f.s.CertificateWarnings(t.Context())
		return errors.Join(listed, f.s.foundExpiry(t.Context(), policy, f.clk.Now()))
	}
	exec := func(covers, value string) {
		f.exec(`INSERT INTO host_certificate_choices(id,covers,value,actor,created_ms) VALUES(?1,?1,?2,'x',1)`, covers, value)
	}
	exec(store.CoversCertificate, npsLeaf)
	if err := reads(); err != nil {
		t.Fatalf("it read the chain: %v", err)
	}
	exec(store.CoversIssuer, "Example Issuing CA")
	if reads() == nil {
		t.Fatal("the chain was not read for the issuer")
	}
}

// The agent cannot tell whether its computer still uses the certificate, but the scan saw it.
func TestFoundCertificateAnAgentIsUnsureAbout(t *testing.T) {
	f := newFoundFixture(t)
	f.sees("scan", "succeeded", placeA, npsLeaf)
	seenAt(f.initFixture, "one", connectorInventory("read", connectorUse("Connector identity", npsLeaf, f.end)))
	f.looks()
	f.warns(true)
}

// BenchmarkCertificateWarnings lists the choices with 50,000 found certificates.
func BenchmarkCertificateWarnings(b *testing.B) {
	path := filepath.Join(b.TempDir(), "list.db")
	dbfixture.Seed(b, path)
	db, err := store.Open(b.Context(), path)
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	clk := clock.NewFake(time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC))
	s := &Service{DB: db, Clock: clk, Discovery: &discovery.Service{DB: db, Clock: clk}}
	now := store.Ms(clk.Now())
	exec := func(query string, args ...any) {
		if _, err := db.SQL().ExecContext(b.Context(), query, args...); err != nil {
			b.Fatal(err)
		}
	}
	exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<50000)
		INSERT INTO discovery_sightings(id,source_id,place,host,port,protocol,fingerprint,spki_fingerprint,facts,chain_pem,first_seen_ms,last_seen_ms)
		SELECT 'sight'||i,?1,'tls://'||i,'192.0.2.1',443,'tls',printf('%064x',i),printf('%064x',i),json_object('names',json_array('a.example.test'),'issuer','CN=Example CA '||(i%50)),?2,?3,?3 FROM n`,
		discovery.NetworkSource, exampleLeaf, now)
	for _, c := range []struct{ covers, value string }{{store.CoversCertificate, fmt.Sprintf("%064x", 1)}, {store.CoversIssuer, "Example Issuing CA"}} {
		exec(`INSERT INTO host_certificate_choices(id,covers,value,actor,created_ms) VALUES(?1,?1,?2,'x',1)`, c.covers, c.value)
		b.Run("with a choice about one "+c.covers, func(b *testing.B) {
			for b.Loop() {
				if _, err := s.CertificateWarnings(b.Context()); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
