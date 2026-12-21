package e2e_test

import (
	"bytes"
	"encoding/xml"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/route53"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

type route53Double func(*http.Request) *http.Response

func (d route53Double) RoundTrip(r *http.Request) (*http.Response, error) {
	defer r.Body.Close()
	return d(r), nil
}

func TestRoute53JournaledIssueLostResponseAndScheduledRenewal(t *testing.T) {
	const zone = "example.test"
	const owner = "_acme-challenge." + zone + "."
	const path = "/2013-04-01/hostedzone/Z123"
	const foreign = "other-service"
	type set struct {
		Name, Type string
		TTL        int
		Values     []string `xml:"ResourceRecords>ResourceRecord>Value"`
	}
	var (
		mu                 sync.Mutex
		w                  *world
		retryAt            time.Time
		writes, reconciled int
		profileTest        bool
	)
	values := []string{`"` + foreign + `"`}
	double := route53Double(func(r *http.Request) *http.Response {
		mu.Lock()
		defer mu.Unlock()
		reply := func(status int, body string) *http.Response {
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header), Request: r}
		}
		if r.URL.Host != "route53.amazonaws.com" || r.URL.Scheme != "https" || !strings.Contains(r.Header.Get("Authorization"), "/us-east-1/route53/aws4_request") || r.Header.Get("X-Amz-Date") != w.clk.Now().UTC().Format("20060102T150405Z") {
			t.Error("unexpected Route 53 destination, scope or clock")
			return reply(400, "")
		}
		switch r.Method + " " + r.URL.Path {
		case "GET " + path:
			return reply(200, `<GetHostedZoneResponse><HostedZone><Id>/hostedzone/Z123</Id><Name>example.test.</Name><Config><PrivateZone>false</PrivateZone></Config></HostedZone></GetHostedZoneResponse>`)
		case "GET " + path + "/rrset":
			if r.URL.RawQuery != "maxitems=1&name="+owner+"&type=TXT" {
				t.Error("wrong list range")
			}
			if !retryAt.IsZero() {
				// Journal deadlines have millisecond resolution.
				if w.clk.Now().UnixMilli() < retryAt.UnixMilli() {
					t.Errorf("retry delay ignored by %v", retryAt.Sub(w.clk.Now()))
				}
				retryAt = time.Time{}
				reconciled++
			}
			var xmlValues string
			for _, v := range values {
				xmlValues += "<ResourceRecord><Value>" + v + "</Value></ResourceRecord>"
			}
			return reply(200, `<ListResourceRecordSetsResponse><ResourceRecordSets><ResourceRecordSet><Name>`+owner+`</Name><Type>TXT</Type><TTL>317</TTL><ResourceRecords>`+xmlValues+`</ResourceRecords></ResourceRecordSet></ResourceRecordSets><IsTruncated>true</IsTruncated><NextRecordName>z.example.test.</NextRecordName><NextRecordType>A</NextRecordType></ListResourceRecordSetsResponse>`)
		case "POST " + path + "/rrset/":
			var request struct {
				XMLName xml.Name `xml:"https://route53.amazonaws.com/doc/2013-04-01/ ChangeResourceRecordSetsRequest"`
				Changes []struct {
					Action string
					Set    set `xml:"ResourceRecordSet"`
				} `xml:"ChangeBatch>Changes>Change"`
			}
			raw, err := io.ReadAll(r.Body)
			if err != nil || bytes.Count(raw, []byte("<ResourceRecord>")) != bytes.Count(raw, []byte("<Value>")) {
				t.Error("Route 53 expects one Value per ResourceRecord")
				return reply(400, "")
			}
			if xml.Unmarshal(raw, &request) != nil || len(request.Changes) != 2 || request.Changes[0].Action != "DELETE" || request.Changes[1].Action != "CREATE" || !slices.Equal(request.Changes[0].Set.Values, values) {
				t.Error("stale or unconditional change")
				return reply(400, "")
			}
			for _, c := range request.Changes {
				if c.Set.Name != owner || c.Set.TTL != 317 || c.Set.Type != "TXT" || !slices.Contains(c.Set.Values, `"`+foreign+`"`) {
					t.Error("wrong owner or changed foreign record")
					return reply(400, "")
				}
			}
			var token string
			var state string
			if profileTest {
				err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT json_extract(detail,'$.value') FROM audit_log WHERE action='dns_profile.test.started' ORDER BY seq DESC LIMIT 1`).Scan(&token)
				if err != nil || !strings.HasPrefix(token, "vernimp-dns-test-") {
					t.Error("profile test had no prior audit intent")
					return reply(400, "")
				}
				state = "planned"
				if len(values) > 1 {
					state = "created"
				}
			} else if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT value,state FROM dns_records WHERE name=? AND state <> 'removed'`, owner).Scan(&token, &state); err != nil {
				t.Error("no matching DNS intent before write")
				return reply(400, "")
			}
			next := request.Changes[1].Set.Values
			if state == "planned" && (!slices.Contains(next, `"`+token+`"`) || len(next) != 3) || state == "created" && len(next) != 1 {
				t.Error("change does not match the journal")
				return reply(400, "")
			}
			writes++
			values = next
			w.ca.ClearTXT(owner)
			for _, v := range values {
				w.ca.SetTXT(owner, strings.Trim(v, `"`))
			}
			if !profileTest && writes == 1 {
				// Apply the transaction but lose the success response.
				retryAt = w.clk.Now().Add(13 * time.Second)
				res := reply(503, "untrusted")
				res.Header.Set("Retry-After", "13")
				return res
			}
			return reply(200, `<ChangeResourceRecordSetsResponse><ChangeInfo><Id>/change/C123</Id><Status>PENDING</Status></ChangeInfo></ChangeResourceRecordSetsResponse>`)
		default:
			t.Error("unexpected Route 53 operation")
			return reply(400, "")
		}
	})
	world := dnsWorldWith(t, worldOptions{
		dnsProviders:        []dnsprovider.Definition{route53.DefinitionForTest(double)},
		reuseAuthorizations: true,
	})
	mu.Lock()
	w = world
	mu.Unlock()
	w.serveZones(zone)
	fields := dnsProviderFields(w, route53.ID)
	if len(fields) != 4 || fields["hosted_zone_id"]["required"] != true || fields["access_key_id"]["secret"] != true || fields["secret_access_key"]["secret"] != true || fields["session_token"]["secret"] != true {
		t.Fatal("wrong credential field metadata")
	}
	p := id(w, w.admin().must(201, "POST", "/api/v1/dns-profiles", map[string]any{
		"name": "Test Route 53", "provider": route53.ID, "zones": []string{zone}, "environment": "lab", "allowLoopback": true,
		"credential": map[string]string{"hosted_zone_id": "Z123", "access_key_id": "SYNTHETICKEY0001", "secret_access_key": "synthetic"},
	}))
	mu.Lock()
	profileTest = true
	mu.Unlock()
	result := w.admin().must(200, "POST", "/api/v1/dns-profiles/"+p+"/test", map[string]any{})
	w.expect(result, "ok", true)
	mu.Lock()
	if writes != 2 || !slices.Equal(w.ca.TXT(owner), []string{foreign}) {
		t.Error("inline test did not preserve the original set")
	}
	profileTest, writes = false, 0
	mu.Unlock()
	w.mustCert("Route 53 wildcard", []string{"*." + zone}, p)
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	for _, state := range []string{"planned", "created"} {
		reached := func() bool {
			rows := w.records()
			return len(rows) == 1 && rows[0].State == state
		}
		if err := w.driveUntil(reached); err != nil || !reached() {
			t.Fatalf("missed %s before rotation: %v, %v", state, err, w.records())
		}
		rotateZone(w, p, "Z456", 409)
		rotateZone(w, p, "Z123", 204)
		w.restart()
	}
	w.drive()
	if w.versionCount() != 1 || w.auditActions()["dns_profile.credential_replaced"] != 2 {
		t.Fatal("rotation did not resume the original order")
	}
	first := w.fingerprint()
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	if err != nil {
		t.Fatal(err)
	}
	w.restart()
	w.clk.Set(v.NotAfter.AddDate(0, 0, -10))
	// Advancing the scheduler does not advance Pebble's clock. Require a
	// second DNS validation even with a CA that reuses every valid grant.
	w.ca.ExpireAuthorizations(t, v.Serial)
	w.drive()
	if w.versionCount() != 2 || w.fingerprint() == first || w.ca.Requests(pebbletest.PathFinalize) != 2 {
		t.Fatalf("unexpected renewal\n%s", w.jobs())
	}
	mu.Lock()
	defer mu.Unlock()
	rows := w.records()
	if writes != 4 || reconciled != 1 || len(rows) != 2 || rows[0].State != "removed" || rows[1].State != "removed" || !slices.Equal(w.ca.TXT(owner), []string{foreign}) {
		t.Fatalf("writes=%d reconciled=%d journal=%v", writes, reconciled, rows)
	}
}
