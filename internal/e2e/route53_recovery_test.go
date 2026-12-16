package e2e_test

import (
	"crypto/sha256"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/route53"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
)

const routeOwner = "_acme-challenge.example.test."

func rotateZone(w *world, id, zone string, status int) {
	w.t.Helper()
	out := w.admin().must(status, "PUT", "/api/v1/dns-profiles/"+id+"/credential", map[string]any{
		"credential": map[string]string{"hosted_zone_id": zone, "access_key_id": "SYNTHETICKEY0002", "secret_access_key": "rotated-fixture"},
	})
	if status == 409 && (strings.Contains(fmt.Sprint(out), zone) || strings.Contains(fmt.Sprint(out), "rotated-fixture")) {
		w.t.Fatal("credential data in rejection")
	}
}

// The second public zone has the same apex but is empty. Only the first
// mirrors changes to Pebble. Hooks model changes between read and commit.
type routeLab struct {
	*world
	profile    string
	writes     int
	beforeRead func()
	afterRead  func()
	onWrite    func([]string) int
}

func newRouteLab(t *testing.T) *routeLab {
	l := &routeLab{}
	l.world = dnsWorldWith(t, worldOptions{dnsProviders: []dnsprovider.Definition{route53.DefinitionForTest(route53Double(l.reply))}})
	l.serveZones("example.test")
	l.set([]string{"foreign"})
	l.profile = id(l.world, l.admin().must(201, "POST", "/api/v1/dns-profiles", map[string]any{
		"name": "Route lab", "provider": route53.ID, "zones": []string{"example.test"}, "environment": "lab",
		"credential": map[string]string{"hosted_zone_id": "Z123", "access_key_id": "SYNTHETICKEY0001", "secret_access_key": "synthetic"},
	}))
	return l
}

func (l *routeLab) set(values []string) {
	l.ca.ClearTXT(routeOwner)
	for _, v := range values {
		l.ca.SetTXT(routeOwner, v)
	}
}

func (l *routeLab) reply(r *http.Request) *http.Response {
	reply := func(status int, body string) *http.Response {
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header), Request: r}
	}
	zone, suffix, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/2013-04-01/hostedzone/"), "/")
	if zone != "Z123" {
		l.t.Error("request escaped the original hosted zone")
	}
	if suffix == "" {
		return reply(200, "<GetHostedZoneResponse><HostedZone><Id>/hostedzone/"+zone+"</Id><Name>example.test.</Name><Config><PrivateZone>false</PrivateZone></Config></HostedZone></GetHostedZoneResponse>")
	}
	if r.Method == "GET" {
		if l.beforeRead != nil {
			l.beforeRead()
		}
		set := ""
		if zone == "Z123" {
			for _, v := range l.ca.TXT(routeOwner) {
				set += "<ResourceRecord><Value>\"" + v + "\"</Value></ResourceRecord>"
			}
			set = "<ResourceRecordSet><Name>" + routeOwner + "</Name><Type>TXT</Type><TTL>317</TTL><ResourceRecords>" + set + "</ResourceRecords></ResourceRecordSet>"
		}
		if l.afterRead != nil {
			l.afterRead()
		}
		return reply(200, "<ListResourceRecordSetsResponse><ResourceRecordSets>"+set+"</ResourceRecordSets><IsTruncated>false</IsTruncated></ListResourceRecordSetsResponse>")
	}
	var b struct {
		Changes []struct {
			Values []string `xml:"ResourceRecordSet>ResourceRecords>ResourceRecord>Value"`
		} `xml:"ChangeBatch>Changes>Change"`
	}
	if xml.NewDecoder(r.Body).Decode(&b) != nil || len(b.Changes) != 2 || l.onWrite == nil {
		l.t.Error("unexpected write")
		return reply(400, "")
	}
	next := b.Changes[1].Values
	for i, v := range next {
		next[i] = strings.Trim(v, `"`)
	}
	l.writes++
	if status := l.onWrite(next); status != 200 {
		return reply(status, "")
	}
	return reply(200, "<ChangeResourceRecordSetsResponse><ChangeInfo><Id>/change/C123</Id><Status>PENDING</Status></ChangeInfo></ChangeResourceRecordSetsResponse>")
}

func TestRoute53LateCommitNeedsBothValuesAfterRestart(t *testing.T) {
	l := newRouteLab(t)
	var delayed []string
	l.onWrite = func(next []string) int {
		delayed = next
		return 503 // no Retry-After
	}
	l.afterRead = func() {
		// Commit only after the empty reconciliation snapshot has been taken.
		if len(delayed) > 0 {
			l.set(delayed)
		}
	}
	path := "/api/v1/dns-profiles/" + l.profile
	result := l.admin().must(200, "POST", path+"/test", map[string]any{})
	l.expect(result, "ok", false)
	l.expect(result, "cleanupPending", true)
	l.restart()
	rotateZone(l.world, l.profile, "Z456", 409)
	rotateZone(l.world, l.profile, "Z123", 204)
	pending := l.dnsProfile(l.profile)["testCleanup"].(map[string]any)
	value := pending["value"].(string)
	marker := fmt.Sprintf("vernimp-dns01=%x", sha256.Sum256([]byte(routeOwner+"\x00"+value)))
	l.expect(pending, "marker", marker)
	if l.writes != 1 || !slices.Equal(l.ca.TXT(routeOwner), []string{"foreign", value, marker}) || !strings.Contains(fmt.Sprint(result["steps"]), marker) {
		t.Fatal("late commit or its exact recovery instructions lost")
	}
	c := l.admin()
	ack := path + "/test-cleanup"
	body := map[string]any{"record": pending["record"], "value": value, "confirmedAbsent": true}
	c.must(409, "POST", ack, body)
	body["marker"] = marker + "x"
	c.must(409, "POST", ack, body)
	l.set([]string{"foreign"})
	body["marker"] = marker
	c.must(204, "POST", ack, body)
	if l.dnsProfile(l.profile)["testCleanup"] != nil || l.auditActions()["dns_profile.test.cleanup_acknowledged"] != 1 {
		t.Fatal("matching acknowledgement did not clear the hold")
	}
}

func TestRoute53OverlappingTestsAndRotation(t *testing.T) {
	l := newRouteLab(t)
	started, resume := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	defer release()
	l.onWrite = func(next []string) int {
		if len(next) < len(l.ca.TXT(routeOwner)) {
			return 400 // both cleanups fail
		}
		l.set(next)
		if len(next) == 3 {
			close(started)
			<-resume
		}
		return 200
	}
	admin := l.app.Service.As(lifecycle.Actor{ID: l.userID("admin"), Role: authz.Admin})
	first := make(chan bool, 1)
	go func() {
		res, err := admin.TestDNSProfile(l.ctx, l.profile, "")
		first <- err == nil && !res.OK && res.CleanupPending
	}()
	select {
	case <-started:
	case <-first:
		t.Fatal("first test stopped before publish")
	}
	// The first POST is still in flight. A second test uses new credentials
	// while the old provider must clean up at the original destination.
	rotateZone(l.world, l.profile, "Z456", 409)
	rotateZone(l.world, l.profile, "Z123", 204)
	path := "/api/v1/dns-profiles/" + l.profile
	c := l.admin()
	l.expect(c.must(200, "POST", path+"/test", map[string]any{}), "cleanupPending", true)
	release()
	if !<-first || l.writes != 4 {
		t.Fatal("missing failed cleanup")
	}
	l.restart()
	c = l.admin()
	values := l.ca.TXT(routeOwner)
	if len(values) != 5 {
		t.Fatal("expected original TXT and two test pairs")
	}
	for _, i := range []int{3, 1} {
		pending := l.dnsProfile(l.profile)["testCleanup"].(map[string]any)
		l.expect(pending, "value", values[i])
		l.expect(pending, "marker", values[i+1])
		l.set(values[:i])
		pending["confirmedAbsent"] = true
		c.must(204, "POST", path+"/test-cleanup", pending)
		c.must(409, "POST", path+"/test-cleanup", pending)
	}
	if !slices.Equal(l.ca.TXT(routeOwner), []string{"foreign"}) || l.dnsProfile(l.profile)["testCleanup"] != nil {
		t.Fatal("cleanup removed a foreign TXT or lost a hold")
	}
}

func TestRoute53JournalDoesNotClaimForeignOrUnmarkedTXT(t *testing.T) {
	for _, scenario := range []string{"preexisting", "marker removed"} {
		t.Run(scenario, func(t *testing.T) {
			l := newRouteLab(t)
			state, created := "planned", 0
			if scenario == "preexisting" {
				l.beforeRead = func() {
					var token string
					if err := l.app.DB.SQL().QueryRowContext(l.ctx, "SELECT value FROM dns_records").Scan(&token); err != nil {
						t.Error(err)
						return
					}
					l.set([]string{"foreign", token})
				}
			} else {
				state, created = "created", 1
				l.onWrite = func(next []string) int {
					if len(next) != 3 {
						t.Error("unexpected cleanup")
						return 400
					}
					l.set(next[:2]) // a concurrent writer removed only the marker
					return 200
				}
			}
			l.mustCert("Route conflict", []string{"*.example.test"}, l.profile)
			l.admin().must(202, "POST", "/api/v1/certificates/"+l.certID+"/issue", nil)
			l.drive()
			rows, audit := l.records(), l.auditActions()
			if len(rows) != 1 || rows[0].State != state || audit["dns.record.created"] != created || audit["dns.record.removed"] != 0 || l.writes != created || len(l.ca.TXT(routeOwner)) != 2 {
				t.Fatalf("mismatched journal, writes or audit: %v, %d, %v", rows, l.writes, audit)
			}
			var code string
			if err := l.app.DB.SQL().QueryRowContext(l.ctx, "SELECT cause_code FROM jobs WHERE kind='issue'").Scan(&code); err != nil || code != cause.DNSOwnershipConflict {
				t.Fatalf("missing conflict: %v %q %s", err, code, l.jobs())
			}
		})
	}
}

func TestRoute53ProfileTestDistinguishesForeignAndLostMarker(t *testing.T) {
	for _, scenario := range []string{"preexisting", "marker removed"} {
		t.Run(scenario, func(t *testing.T) {
			l := newRouteLab(t)
			rotateZone(l.world, l.profile, "Z456", 409) // even an idle profile is bound
			lost := scenario == "marker removed"
			if lost {
				l.onWrite = func(next []string) int {
					if len(next) != 3 {
						t.Error("attempted to delete an unmarked value")
						return 400
					}
					l.set(next[:2])
					return 200
				}
			} else {
				l.beforeRead = func() {
					var token string
					if err := l.app.DB.SQL().QueryRowContext(l.ctx, `SELECT json_extract(detail,'$.value') FROM audit_log WHERE action='dns_profile.test.started'`).Scan(&token); err != nil {
						t.Error(err)
						return
					}
					l.set([]string{"foreign", token})
				}
			}
			result := l.admin().must(200, "POST", "/api/v1/dns-profiles/"+l.profile+"/test", map[string]any{})
			l.expect(result, "ok", false)
			l.expect(result, "cleanupPending", lost)
			steps := objects(result["steps"])
			last := steps[len(steps)-1]
			l.expect(last, "ok", false)
			if !strings.Contains(fmt.Sprint(last["detail"]), "conflict") || len(l.ca.TXT(routeOwner)) != 2 {
				t.Fatal("foreign value lost or conflict hidden")
			}
			if lost {
				l.expect(last, "name", "remove record")
				pending := l.dnsProfile(l.profile)["testCleanup"].(map[string]any)
				if l.writes != 1 || !strings.Contains(fmt.Sprint(last["detail"]), pending["marker"].(string)) {
					t.Fatal("lost marker did not require a check of both values")
				}
			} else {
				l.expect(last, "name", "create record")
				var conflict string
				err := l.app.DB.SQL().QueryRowContext(l.ctx, `SELECT json_extract(detail,'$.writeConflict') FROM audit_log WHERE action='dns_profile.test.finished' AND outcome='failed'`).Scan(&conflict)
				if err != nil || conflict != cause.DNSOwnershipConflict || l.writes != 0 || l.dnsProfile(l.profile)["testCleanup"] != nil {
					t.Fatalf("pre-existing value incorrectly claimed: %v", err)
				}
			}
		})
	}
}

func TestRoute53PlanChecksCNAMEBeforeWriting(t *testing.T) {
	l := newRouteLab(t)
	l.ca.AddCNAME("_acme-challenge.bad.example.test", "validation.example.test")
	l.ca.AddCNAME("_acme-challenge.good.example.test", "_acme-challenge.validation.example.test")
	l.cfg.DNSResolvers = []string{l.ca.DNSAddress}
	l.restart()
	plan := func(name string) map[string]any {
		return l.admin().must(200, "POST", "/api/v1/dns-plan", map[string]any{"names": []string{name + ".example.test"}, "dnsProfileIds": []string{l.profile}, "caProfileId": l.caID})
	}
	if bad := plan("bad"); len(objects(bad["domains"])) != 0 || !strings.Contains(fmt.Sprint(bad["problem"]), "_acme-challenge") {
		t.Fatalf("unsafe plan: %v", bad)
	}
	good := objects(plan("good")["domains"])
	if len(good) != 1 || good[0]["record"] != "_acme-challenge.validation.example.test" || l.writes != 0 {
		t.Fatal("valid delegation failed")
	}
}

func TestRoute53PendingProfileWriteNeedsObservedCleanup(t *testing.T) {
	l := newRouteLab(t)
	var delayed []string
	l.onWrite = func(next []string) int { delayed = next; return 200 }
	l.afterRead = func() {
		if len(delayed) > 0 {
			l.set(delayed)
		}
	}
	result := l.admin().must(200, "POST", "/api/v1/dns-profiles/"+l.profile+"/test", map[string]any{})
	l.expect(result, "ok", false)
	l.expect(result, "cleanupPending", true)
	l.restart()
	if l.writes != 1 || len(l.ca.TXT(routeOwner)) != 3 || l.dnsProfile(l.profile)["testCleanup"] == nil {
		t.Fatal("pending publication needs a cleanup review after restart")
	}
}

func TestRoute53SweepWaitsForAbandonedPublication(t *testing.T) {
	l := newRouteLab(t)
	var delayed []string
	l.onWrite = func(next []string) int { delayed = next; return 503 }
	l.mustCert("Delayed route", []string{"*.example.test"}, l.profile)
	path := "/api/v1/certificates/" + l.certID
	l.admin().must(202, "POST", path+"/issue", nil)
	l.drive()
	if len(delayed) != 3 || len(l.records()) != 1 || l.records()[0].State != "planned" {
		t.Fatal("expected a journaled publication with no reply")
	}
	l.admin().must(202, "POST", path+"/force-renew", nil)
	if err := l.app.Issuer.Sweep(l.ctx); err != nil {
		t.Fatal(err)
	}
	if l.records()[0].State != "planned" || l.auditActions()["dns.record.removed"] != 0 {
		t.Fatal("a stale read was recorded as a successful cleanup")
	}
	l.set(delayed)
	l.onWrite = func(next []string) int {
		if len(next) != 1 || next[0] != "foreign" {
			t.Error("unexpected cleanup of a shared record set")
			return 400
		}
		l.set(next)
		return 200
	}
	l.restart()
	for range 2 {
		if err := l.app.Issuer.Sweep(l.ctx); err != nil {
			t.Fatal(err)
		}
	}
	if l.records()[0].State != "removed" || l.auditActions()["dns.record.removed"] != 1 || len(l.ca.TXT(routeOwner)) != 1 {
		t.Fatal("a late publication was not cleaned exactly once")
	}
}

func TestRoute53LostCleanupDoesNotStrandAnotherChallenge(t *testing.T) {
	l := newRouteLab(t)
	var delayed []string
	l.onWrite = func(next []string) int {
		if len(next) == 3 {
			l.set(next)
			return 200
		}
		if len(next) != 5 {
			t.Errorf("unexpected publication size=%d", len(next))
			return 400
		}
		delayed = next
		return 503
	}
	l.mustCert("Delayed route", []string{"example.test", "*.example.test"}, l.profile)
	path := "/api/v1/certificates/" + l.certID
	l.admin().must(202, "POST", path+"/issue", nil)
	l.drive()
	if len(delayed) != 5 || len(l.records()) != 2 {
		t.Fatal("setup failed")
	}
	l.admin().must(202, "POST", path+"/force-renew", nil)
	l.set(delayed)
	deletes := 0
	l.onWrite = func(next []string) int {
		deletes++
		l.set(next)
		if deletes == 1 {
			return 503
		}
		return 200
	}
	for i := range 4 {
		if i == 1 {
			l.restart()
		}
		if err := l.app.Issuer.Sweep(l.ctx); err != nil {
			t.Fatal(err)
		}
	}
	if deletes != 2 || !slices.Equal(l.ca.TXT(routeOwner), []string{"foreign"}) {
		t.Fatal("one lost cleanup blocked a different challenge")
	}
	if l.auditActions()["dns.record.removed"] != 1 {
		t.Fatal("only the confirmed removal belongs in the audit log")
	}
}
