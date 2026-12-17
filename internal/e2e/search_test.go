package e2e_test

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// found is what a search returned, by kind.
type found map[string][]map[string]any

func (c *client) search(query string, more ...string) found {
	c.w.t.Helper()
	out := c.must(200, "GET", "/api/v1/search?q="+url.QueryEscape(query)+strings.Join(more, ""), nil)
	groups := found{}
	for _, g := range objects(out["groups"]) {
		groups[g["kind"].(string)] = objects(g["results"])
	}
	return groups
}

func (f found) ids(kind string) []string {
	var out []string
	for _, r := range f[kind] {
		out = append(out, r["id"].(string))
	}
	return out
}

func (c *client) searched(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, kind := range c.must(200, "GET", "/api/v1/search?q=anything", nil)["searched"].([]any) {
		out = append(out, kind.(string))
	}
	return out
}

func TestSearchFindsAVersionByFingerprintOrSerial(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	c := w.admin()
	first, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	if err != nil {
		t.Fatal(err)
	}
	// The index of an earlier search takes up a version issued later.
	if hits := c.search(first.Fingerprint)["certificate"]; len(hits) != 1 {
		t.Fatalf("first version: %v", hits)
	}
	w.renew()
	second, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	if err != nil || second.ID == first.ID {
		t.Fatalf("renewal: %v", err)
	}
	pairs := func(hex, by string) string {
		var parts []string
		for ; len(hex) > 1; hex = hex[2:] {
			parts = append(parts, hex[:2])
		}
		return strings.Join(append(parts, hex), by)
	}
	even := func(hex string) string { return strings.Repeat("0", len(hex)%2) + hex }
	fingerprint := strings.ToLower(first.Fingerprint)
	for _, tt := range []struct {
		query, matched string
		version        store.Version
		number         float64
	}{
		{fingerprint, "fingerprint", first, 1},
		{strings.ToUpper(fingerprint), "fingerprint", first, 1},
		{strings.TrimSuffix(pairs(strings.ToUpper(fingerprint), ":"), ":"), "fingerprint", first, 1},
		{"  " + strings.TrimSpace(pairs(fingerprint, " ")) + " ", "fingerprint", first, 1},
		{"sha256 Fingerprint=" + strings.ToUpper(fingerprint), "fingerprint", first, 1},
		{"serial=" + strings.ToUpper(even(first.Serial)), "serial", first, 1},
		{"SHA256:" + fingerprint[:12], "fingerprint", first, 1},
		{fingerprint[:8], "fingerprint", first, 1},
		{second.Fingerprint, "fingerprint", second, 2},
		{first.Serial, "serial", first, 1},
		{"0x" + strings.ToUpper(second.Serial), "serial", second, 2},
		{"00:" + strings.TrimSuffix(pairs(even(second.Serial), ":"), ":"), "serial", second, 2},
		{second.Serial[:8], "serial", second, 2},
	} {
		hits := c.search(tt.query)["certificate"]
		if len(hits) != 1 || hits[0]["id"] != w.certID {
			t.Fatalf("%q: %v", tt.query, hits)
		}
		version, _ := hits[0]["version"].(map[string]any)
		if version["id"] != tt.version.ID || version["number"] != tt.number || version["matched"] != tt.matched {
			t.Errorf("%q found version %v, want %s number %v by %s", tt.query, version, tt.version.ID, tt.number, tt.matched)
		}
	}
	for _, query := range []string{fingerprint[:7], fingerprint[:9] + "zz", fingerprint + "00", fingerprint[1:]} {
		if hits := c.search(query)["certificate"]; len(hits) != 0 {
			t.Errorf("%q found %v", query, hits)
		}
	}
}

func TestSearchFindsServices(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	c := w.admin()
	watched := "/api/v1/discovery/monitored-endpoints"
	w.exec(`INSERT INTO monitored_endpoints(id,name,host,port,protocol,sni,interval_seconds,thresholds,paused,next_probe_ms) VALUES('mon','Customer portal','portal.example.test',8443,'tls','www.example.test',3600,'[]',1,0)`)
	for _, query := range []string{w.dev.Host, fmt.Sprintf("%s:%d", w.dev.Host, w.dev.ServicePort), "VPN.lab.example.test", "vpn.lab lab fw"} {
		groups := c.search(query)
		if len(groups["service"]) != 1 {
			t.Fatalf("%q: %v", query, groups)
		}
		hit := groups["service"][0]
		if hit["id"] != w.bindingID || hit["consumerId"] != w.consumerID || hit["certificateId"] != w.certID || hit["detail"] != "lab fw · lab wildcard" {
			t.Errorf("%q: %v", query, hit)
		}
	}
	hit := c.search(fmt.Sprintf("%s:%d", w.dev.Host, w.dev.ServicePort))["service"][0]
	if hit["name"] != fmt.Sprintf("%s:%d", w.dev.Host, w.dev.ServicePort) {
		t.Errorf("the endpoint that matched is not the one named: %v", hit)
	}
	if got := c.search(fmt.Sprintf("%s:%d", w.dev.Host, w.dev.Port)).ids("consumer"); !slices.Contains(got, w.consumerID) {
		t.Errorf("the consumer at its address: %v", got)
	}
	for _, query := range []string{"portal.example.test:8443", "www.example", "customer"} {
		if got := c.search(query).ids("monitored_endpoint"); !slices.Equal(got, []string{"mon"}) {
			t.Errorf("%q: %v", query, got)
		}
	}
	if got := objects(c.must(200, "GET", watched, nil)["endpoints"]); len(got) != 1 {
		t.Errorf("the list shows %v", got)
	}
	// An environment or a kind alone names nothing.
	for _, query := range []string{"service", "certificate", "approval"} {
		for kind, hits := range c.search(query) {
			t.Errorf("%q found %s %v", query, kind, hits)
		}
	}
}

// Nobody finds what their lists leave out, and nobody learns that there was
// something to find.
func TestSearchShowsWhatTheListsShow(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	admin := w.admin()
	member := []map[string]any{{"source": "local", "principal": teamMember(w), "access": "manage"}}
	ours := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": "lab operations", "memberSources": member}))
	theirs := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": "lab finance"}))
	own := id(w, admin.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "lab own", "names": []string{"own.lab.example.test"},
		"caProfileId": w.caID, "dnsProfileId": w.dnsID, "environment": "lab"}))
	old := id(w, admin.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "lab old", "names": []string{"old.lab.example.test"},
		"caProfileId": w.caID, "dnsProfileId": w.dnsID, "environment": "lab"}))
	admin.must(204, "PUT", "/api/v1/certificates/"+own+"/owner-team", map[string]any{"teamId": ours})
	admin.must(204, "PUT", "/api/v1/certificates/"+old+"/archived", map[string]any{"archived": true, "confirmName": "lab old"})
	hidden, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	if err != nil {
		t.Fatal(err)
	}
	// The missing backup is no object of the lab.
	w.exec(`UPDATE alerts SET state='closed';
		INSERT INTO monitored_endpoints(id,name,host,port,protocol,sni,interval_seconds,thresholds,paused,next_probe_ms) VALUES('mon','lab portal','portal.example.test',8443,'tls','',3600,'[]',1,0);
		INSERT INTO notification_channels(id,name,kind,settings) VALUES('chn','lab mail','smtp','{}');
		INSERT INTO alerts(id,object_type,object_id,condition,state,message,opened_ms,updated_ms) VALUES
			('alt_own','certificate','` + own + `','needs_attention','open','lab own failed',0,0),
			('alt_other','certificate','` + w.certID + `','needs_attention','open','lab wildcard failed',0,0),
			('alt_closed','certificate','` + w.certID + `','expiring','closed','lab wildcard expires',0,0);
		INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,params,next_run_ms,created_ms,updated_ms) VALUES('job_own','issue','own','certificate','` + own + `','succeeded','{}',0,0,0);`)
	requester := w.user("requester")
	for _, r := range [][3]string{{"req_own", w.userID("requester-user"), ours}, {"req_other", w.userID("admin"), theirs}} {
		w.exec(`INSERT INTO certificate_requests(id,requester_id,team_id,kind,state,environment,production,input,created_ms,updated_ms)
			VALUES(?,?,?,'new_certificate','rejected','lab',0,json_object('certificateName','lab request','names',json('[]')),0,0)`, r[0], r[1], r[2])
	}

	manage := []string{"ca_profile", "dns_profile", "team", "notification_channel"}
	lists := map[string][2]string{
		"certificate": {"/api/v1/certificates", "certificates"}, "consumer": {"/api/v1/consumers", "consumers"}, "host": {"/api/v1/hosts", "hosts"},
		"connection": {"/api/v1/connection-profiles", "connectionProfiles"}, "request": {"/api/v1/requests", "requests"}, "job": {"/api/v1/jobs", "jobs"},
		"alert": {"/api/v1/alerts?state=open", "alerts"}, "approval": {"/api/v1/approvals", "approvals"}, "ca_profile": {"/api/v1/ca-profiles", "caProfiles"},
		"dns_profile": {"/api/v1/dns-profiles", "dnsProfiles"}, "team": {"/api/v1/teams", "teams"},
		"monitored_endpoint": {"/api/v1/discovery/monitored-endpoints", "endpoints"}, "notification_channel": {"/api/v1/notification-channels", "channels"},
	}
	for _, tt := range []struct {
		role string
		as   *client
	}{{"admin", admin}, {"operator", w.user("operator")}, {"viewer", w.user("viewer")}, {"scoped", w.user("scoped")}, {"requester", requester}} {
		kinds, groups := tt.as.searched(t), tt.as.search("lab", "&limit=50")
		for kind, list := range lists {
			status, out := tt.as.do("GET", list[0], nil, nil)
			wanted := status == 200 && (tt.role == "admin" || !slices.Contains(manage, kind))
			if slices.Contains(kinds, kind) != wanted {
				t.Errorf("%s searches %s: %v, its list answers %d", tt.role, kind, !wanted, status)
			}
			var listed []string
			if wanted {
				if _, has := out[list[1]]; !has {
					t.Fatalf("%s has no %s", list[0], list[1])
				}
				for _, entry := range objects(out[list[1]]) {
					listed = append(listed, entry["id"].(string))
				}
				if tt.role == "admin" && kind == "certificate" {
					listed = append(listed, old)
				}
			}
			got := groups.ids(kind)
			slices.Sort(listed)
			slices.Sort(got)
			// Everything in this fixture is called lab or belongs to something
			// called lab, except approvals and finished jobs of other objects.
			if kind != "approval" && kind != "job" && !slices.Equal(got, listed) {
				t.Errorf("%s finds %s %v, the list shows %v", tt.role, kind, got, listed)
			}
			for _, one := range got {
				if !slices.Contains(listed, one) {
					t.Errorf("%s finds %s %s, which is not in the list", tt.role, kind, one)
				}
			}
			// A kind of another role and one that does not exist read the same.
			if !wanted {
				refused := tt.as.must(400, "GET", "/api/v1/search?q=lab&kind="+kind, nil)
				unknown := tt.as.must(400, "GET", "/api/v1/search?q=lab&kind=nonsense", nil)
				if refused["error"] != unknown["error"] {
					t.Errorf("%s learns that %s exists: %v", tt.role, kind, refused)
				}
			}
		}
	}

	scoped := w.user("scoped")
	if got := scoped.search("lab").ids("certificate"); !slices.Equal(got, []string{own}) {
		t.Errorf("the team finds certificates %v", got)
	}
	if got := scoped.search("lab").ids("job"); !slices.Equal(got, []string{"job_own"}) {
		t.Errorf("the team finds jobs %v", got)
	}
	// What is hidden answers exactly like what does not exist.
	for _, query := range []string{"wildcard", hidden.Fingerprint, hidden.Serial, "vpn.lab.example.test", "old.lab", "finance", w.dev.Host, w.bindingID} {
		if groups := scoped.search(query); len(groups) != 0 {
			t.Errorf("the team finds %q: %v", query, groups)
		}
	}
	for _, query := range []string{"wildcard", hidden.Fingerprint, "own.lab.example.test"} {
		if groups := requester.search(query); len(groups) != 0 {
			t.Errorf("the requester finds %q: %v", query, groups)
		}
	}
	if hits := admin.search("old.lab")["certificate"]; len(hits) != 1 || hits[0]["archived"] != true {
		t.Errorf("archived certificate: %v", hits)
	}
	if hits := admin.search("archived old")["certificate"]; len(hits) != 1 {
		t.Errorf("by its state: %v", hits)
	}
	w.newClient().must(401, "GET", "/api/v1/search?q=lab", nil)
}

// The certificate is gone, its history stays findable to who can list it.
func TestSearchDoesNotFindADeletedCertificate(t *testing.T) {
	w, c, path := deliveredThenArchived(t)
	version, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	if err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{"lab wildcard", version.Fingerprint, version.Serial} {
		if hits := c.search(query)["certificate"]; len(hits) != 1 || hits[0]["archived"] != true {
			t.Fatalf("%q before: %v", query, hits)
		}
	}
	c.must(204, "POST", path+"/deletion", deletionBody(c, path))
	for _, query := range []string{"lab wildcard", w.certID, version.Fingerprint, version.Serial, "deleted"} {
		if hits := c.search(query)["certificate"]; len(hits) != 0 {
			t.Errorf("%q after: %v", query, hits)
		}
	}
}

func TestSearchBounds(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	c := w.admin()
	for n := range 12 {
		w.exec(`INSERT INTO monitored_endpoints(id,name,host,port,protocol,sni,interval_seconds,thresholds,paused,next_probe_ms) VALUES(?,?,'bulk.example.test',?,'tls','',3600,'[]',1,0)`,
			fmt.Sprintf("mon%02d", n), fmt.Sprintf("bulk %02d", n), 9000+n)
	}
	path := "/api/v1/search?q="
	for _, query := range []string{"", "a", "%20a%20", strings.Repeat("a", 257), "lab&limit=0", "lab&limit=51", "lab&limit=x", "lab&kind=", "lab&offset=5", "lab&kind=certificate&offset=-1", "lab&kind=nonsense"} {
		if out := c.must(400, "GET", path+query, nil); strings.Contains(fmt.Sprint(out["error"]), "aaa") {
			t.Errorf("%q is repeated in the answer", query)
		}
	}
	c.must(200, "GET", path+strings.Repeat("a", 256), nil)
	// Characters with a meaning elsewhere are ordinary ones here.
	for _, query := range []string{"%%", "__", `';--`, `"*"`} {
		if groups := c.search(query); len(groups) != 0 {
			t.Errorf("%q found %v", query, groups)
		}
	}
	groups := objects(c.must(200, "GET", path+"bulk", nil)["groups"])
	if len(groups) != 1 || groups[0]["total"] != 12.0 || len(objects(groups[0]["results"])) != 5 {
		t.Fatalf("first page: %v", groups)
	}
	var all []string
	for _, offset := range []string{"0", "5", "10", "15"} {
		all = append(all, c.search("bulk", "&kind=monitored_endpoint&limit=5&offset="+offset).ids("monitored_endpoint")...)
	}
	if len(all) != 12 || !slices.IsSorted(all) || len(slices.Compact(all)) != 12 {
		t.Errorf("pages: %v", all)
	}
	before := w.count(`SELECT count(*) FROM audit_log`)
	c.search("bulk")
	if after := w.count(`SELECT count(*) FROM audit_log`); after != before {
		t.Errorf("a search wrote %d events", after-before)
	}
}
