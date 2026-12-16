package e2e_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/azuredns"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/windowsdns"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

func TestAzureDNSIssuesThroughARMAndAuthoritativeDNS(t *testing.T) {
	const zone = "example.test"
	const name = "_acme-challenge." + zone + "."
	const foreign = "kept from another service"
	type record struct {
		Value []string `json:"value"`
	}
	type recordSet struct {
		ETag       string `json:"etag,omitempty"`
		Properties struct {
			TTL int      `json:"TTL"`
			TXT []record `json:"TXTRecords"`
		} `json:"properties"`
	}
	var (
		w       *world
		mu      sync.Mutex
		methods []string
		putOnce time.Time
	)
	set := recordSet{ETag: "original"}
	set.Properties.TTL = 60
	set.Properties.TXT = []record{{Value: []string{foreign}}}
	s := httptest.NewServer(http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") {
			_, _ = out.Write([]byte(`{"access_token":"lab-only","token_type":"Bearer","expires_in":3600}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer lab-only" || !strings.HasSuffix(r.URL.Path, "/dnsZones/"+zone+"/TXT/_acme-challenge") {
			t.Error("unexpected ARM request")
			out.WriteHeader(400)
			return
		}
		methods = append(methods, r.Method)
		switch r.Method {
		case http.MethodGet:
			if set.ETag == "created" && w.clk.Now().UnixMilli() < putOnce.Add(13*time.Second).UnixMilli() {
				t.Error("engine retried before ARM's Retry-After elapsed")
			}
			_ = json.NewEncoder(out).Encode(set)
		case http.MethodPut:
			var planned int
			err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT COUNT(*) FROM dns_records WHERE name=? AND state IN ('planned','created')`, name).Scan(&planned)
			if r.Header.Get("If-Match") != set.ETag || err != nil || planned != 1 || json.NewDecoder(r.Body).Decode(&set) != nil {
				t.Error("ARM write lacked its exact precondition or journal record")
				out.WriteHeader(400)
				return
			}
			if !slices.Equal(set.Properties.TXT[0].Value, []string{foreign}) {
				t.Error("ARM write discarded the existing TXT record")
			}
			w.ca.ClearTXT(name)
			for _, txt := range set.Properties.TXT {
				w.ca.SetTXT(name, strings.Join(txt.Value, ""))
			}
			if len(set.Properties.TXT) > 1 {
				set.ETag, putOnce = "created", w.clk.Now()
				out.Header().Set("Retry-After", "13")
				out.WriteHeader(503)
				return
			}
			set.ETag = "cleaned"
			out.WriteHeader(200)
		default:
			t.Error("unexpected unconditional deletion")
			out.WriteHeader(400)
		}
	}))
	t.Cleanup(s.Close)
	def := azuredns.DefinitionForTest(s.URL, s.URL)
	def.LabOnly = true
	world := dnsWorldWith(t, worldOptions{dnsProviders: []dnsprovider.Definition{def}})
	mu.Lock()
	w = world
	mu.Unlock()
	w.serveZones(zone)
	fields := dnsProviderFields(w, azuredns.ID)
	for name, want := range map[string][]string{
		"cloud":          {"public", "us-government", "china"},
		"authentication": {"certificate", "client-secret", "managed-identity"},
	} {
		var values []string
		for _, option := range objects(fields[name]["choices"]) {
			values = append(values, option["value"].(string))
		}
		if !slices.Equal(values, want) || fields[name]["default"] != want[0] {
			t.Errorf("%s choices or default did not match %v", name, want)
		}
	}
	for name, mode := range map[string]string{
		"certificate_pem": "certificate", "private_key_pkcs8": "certificate", "client_secret": "client-secret",
	} {
		condition, _ := fields[name]["showWhen"].(map[string]any)
		if condition["field"] != "authentication" || condition["value"] != mode {
			t.Errorf("%s does not depend on authentication mode %s", name, mode)
		}
	}
	if fields["private_key_pkcs8"]["multiline"] != true || fields["private_key_pkcs8"]["secret"] != true {
		t.Error("the PKCS#8 key field must allow multiline secret entry")
	}
	p := id(w, w.admin().must(201, "POST", "/api/v1/dns-profiles", map[string]any{
		"name": "ARM DNS double", "provider": azuredns.ID, "zones": []string{zone}, "allowLoopback": true,
		"credential": map[string]string{
			"subscription_id": "11111111-1111-1111-1111-111111111111", "resource_group": "test",
			"tenant_id": "22222222-2222-2222-2222-222222222222", "client_id": "33333333-3333-3333-3333-333333333333",
			"authentication": "client-secret", "client_secret": "synthetic-secret",
		},
	}))
	w.mustCert("ARM issued", []string{"*." + zone}, p)
	w.issued()
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(methods, []string{"GET", "PUT", "GET", "GET", "PUT"}) || set.ETag != "cleaned" ||
		!slices.Equal(w.ca.TXT(name), []string{foreign}) || w.records()[0].State != "removed" {
		t.Fatalf("unexpected Azure DNS trace %v or cleanup state", methods)
	}
}

func TestAzureDNSSharedOwnerCleanupUsesWriteJournal(t *testing.T) {
	const zone = "example.test"
	const owner = "_acme-challenge." + zone + "."
	type recordSet struct {
		ETag       string `json:"etag,omitempty"`
		Properties struct {
			TTL      uint32            `json:"TTL"`
			Metadata map[string]string `json:"metadata"`
			TXT      []struct {
				Value []string `json:"value"`
			} `json:"TXTRecords"`
		} `json:"properties"`
	}
	var (
		w       *world
		mu      sync.Mutex
		set     *recordSet
		writes  int
		markers []string
	)
	arm := httptest.NewServer(http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") {
			_, _ = out.Write([]byte(`{"access_token":"lab-only","token_type":"Bearer","expires_in":3600}`))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/dnsZones/"+zone) && r.Method == http.MethodGet {
			out.WriteHeader(200)
			return
		}
		if !strings.HasSuffix(r.URL.Path, "/TXT/_acme-challenge") {
			t.Error("unexpected ARM record owner")
			out.WriteHeader(400)
			return
		}
		if r.Method == http.MethodGet {
			if set == nil {
				out.WriteHeader(404)
			} else {
				_ = json.NewEncoder(out).Encode(set)
			}
			return
		}
		if set == nil && (r.Method != http.MethodPut || r.Header.Get("If-None-Match") != "*") ||
			set != nil && r.Header.Get("If-Match") != set.ETag {
			t.Errorf("%s lacked its record-set precondition", r.Method)
			out.WriteHeader(412)
			return
		}
		switch r.Method {
		case http.MethodPut:
			var next recordSet
			if err := json.NewDecoder(r.Body).Decode(&next); err != nil {
				t.Error("could not read record-set intent")
				out.WriteHeader(400)
				return
			}
			writes++
			next.ETag = strconv.Itoa(writes)
			set = &next
			markers = append(markers, next.Properties.Metadata["vernimp-challenge-creator"])
			w.ca.ClearTXT(owner)
			for _, txt := range next.Properties.TXT {
				w.ca.SetTXT(owner, strings.Join(txt.Value, ""))
			}
		case http.MethodDelete:
			set = nil
			w.ca.ClearTXT(owner)
		default:
			t.Error("unexpected ARM method")
			out.WriteHeader(400)
		}
	}))
	t.Cleanup(arm.Close)
	def := azuredns.DefinitionForTest(arm.URL, arm.URL)
	def.LabOnly = true
	world := dnsWorldWith(t, worldOptions{dnsProviders: []dnsprovider.Definition{def}})
	mu.Lock()
	w = world
	mu.Unlock()
	w.serveZones(zone)
	profile := id(w, w.admin().must(201, "POST", "/api/v1/dns-profiles", map[string]any{
		"name": "Azure shared owner", "provider": azuredns.ID, "zones": []string{zone}, "allowLoopback": true,
		"credential": map[string]string{
			"subscription_id": "11111111-1111-1111-1111-111111111111", "resource_group": "test",
			"tenant_id": "22222222-2222-2222-2222-222222222222", "client_id": "33333333-3333-3333-3333-333333333333",
			"authentication": "client-secret", "client_secret": "synthetic-secret",
		},
	}))
	w.mustCert("apex and wildcard", []string{zone, "*." + zone}, profile)
	w.issued()
	mu.Lock()
	defer mu.Unlock()
	if set != nil || len(markers) != 3 || markers[0] == "" || markers[0] != markers[1] ||
		markers[2] == "" || markers[2] == markers[0] {
		t.Fatal("expected creation, a second challenge, transfer of ownership, and deletion")
	}
}

func TestWindowsDNSAgentSelection(t *testing.T) {
	w := dnsWorldWith(t, worldOptions{workerDNS: func(c *workerchan.Channel, jobs *engine.Engine) dnsprovider.Definition {
		def := windowsdns.ForChannel(c, jobs)
		def.LabOnly = true
		return def
	}})
	enableWorkers(w)
	s := workerServer(t, w)
	c := w.admin()
	credential := func(host string) map[string]string { return map[string]string{"worker_host_id": host} }
	input := func(host string) map[string]any {
		return map[string]any{"name": "Windows DNS", "provider": windowsdns.ID, "zones": []string{"example.test"}, "credential": credential(host)}
	}
	linux := pendingWorker(t, w, s, "linux.lab.test", "lab")
	activateWorker(t, w, linux)
	c.must(200, "POST", "/api/v1/hosts/"+linux.ID+"/mode", map[string]string{"mode": "deliver"})
	c.must(400, "POST", "/api/v1/dns-profiles", input(linux.ID))
	linux.Linux = &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/etc/certificates"}, Units: []string{}}
	_, status, err := linux.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	c.must(400, "POST", "/api/v1/dns-profiles", input(linux.ID))
	win := pendingWorker(t, w, s, "windows.lab.test", "lab")
	activateWorker(t, w, win)
	_, status, err = win.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	c.must(400, "POST", "/api/v1/dns-profiles", input(win.ID))
	c.must(200, "POST", "/api/v1/hosts/"+win.ID+"/mode", map[string]string{"mode": "deliver"})
	choices := objects(dnsProviderFields(w, windowsdns.ID)["worker_host_id"]["choices"])
	if len(choices) != 1 || choices[0]["value"] != win.ID {
		t.Fatalf("wrong Windows DNS choices: %v", choices)
	}
	profile := id(w, c.must(201, "POST", "/api/v1/dns-profiles", input(win.ID)))
	c.must(400, "PUT", "/api/v1/dns-profiles/"+profile+"/credential", map[string]any{"credential": credential(linux.ID)})
	if w.auditActions()["dns_profile.credential_replaced"] != 0 {
		t.Fatal("a refused edit replaced the working DNS configuration")
	}
}

func TestWindowsDNSIssuesThroughAuthenticatedWorkerLease(t *testing.T) {
	t.Run("order cleanup", func(t *testing.T) { issueThroughWindowsDNS(t, false) })
	t.Run("cleanup job after refusal", func(t *testing.T) { issueThroughWindowsDNS(t, true) })
}

func windowsDNSAgent(t *testing.T, w *world, s *httptest.Server, name string) *workerdouble.Double {
	t.Helper()
	d := pendingWorker(t, w, s, name, "lab")
	activateWorker(t, w, d)
	_, status, err := d.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	w.admin().must(200, "POST", "/api/v1/hosts/"+d.ID+"/mode", map[string]string{"mode": "deliver"})
	return d
}

func issueThroughWindowsDNS(t *testing.T, refuseCleanup bool) {
	t.Helper()
	const zone = "example.test"
	const name = "_acme-challenge." + zone + "."
	const foreign = "kept on the DNS server"
	const replicate = 95 * time.Second
	w := dnsWorldWith(t, worldOptions{workerDNS: func(c *workerchan.Channel, jobs *engine.Engine) dnsprovider.Definition {
		def := windowsdns.ForChannel(c, jobs)
		def.LabOnly = true
		return def
	}})
	w.serveZones(zone)
	enableWorkers(w)
	s := workerServer(t, w)
	d := windowsDNSAgent(t, w, s, "dns.lab.test")
	other := windowsDNSAgent(t, w, s, "backup.lab.test")
	fields := dnsProviderFields(w, windowsdns.ID)
	delay := fields["replication_wait_seconds"]
	if number, _ := delay["number"].(map[string]any); number["min"] != float64(0) || number["max"] != float64(1800) || delay["default"] != "60" {
		t.Error("the worker replication wait must be a number from 0 to 1800 with a default of 60")
	}
	p := id(w, w.admin().must(201, "POST", "/api/v1/dns-profiles", map[string]any{
		"name": "Windows DNS double", "provider": windowsdns.ID, "zones": []string{zone},
		"credential": map[string]any{"worker_host_id": d.ID, "replication_wait_seconds": 95},
	}))
	w.admin().must(409, "POST", "/api/v1/dns-profiles/"+p+"/test", map[string]string{"zone": zone})
	changeAgent := func(host string, want int) {
		t.Helper()
		w.admin().must(want, "PUT", "/api/v1/dns-profiles/"+p+"/credential", map[string]any{
			"credential": map[string]any{"worker_host_id": host, "replication_wait_seconds": 96},
		})
	}
	checked := false
	checkPinned := func(state string) {
		t.Helper()
		if rows := w.records(); len(rows) != 1 || rows[0].State != state {
			t.Fatalf("expected one %s challenge, got %v", state, rows)
		}
		before, err := store.GetDNSProfile(w.ctx, w.app.DB.SQL(), p)
		if err != nil {
			t.Fatal(err)
		}
		changeAgent(other.ID, http.StatusConflict)
		after, err := store.GetDNSProfile(w.ctx, w.app.DB.SQL(), p)
		if err != nil || after.CredentialSecretID != before.CredentialSecretID || w.auditActions()["dns_profile.credential_replaced"] != 0 {
			t.Fatal("a refused agent change replaced the DNS credential")
		}
		// The same agent can still be repaired while its operation is pending.
		changeAgent(d.ID, http.StatusNoContent)
		checked = true
	}
	cert := w.mustCert("worker issued", []string{"*." + zone}, p)
	out := w.admin().must(202, "POST", "/api/v1/certificates/"+cert+"/issue", nil)
	jobID := out["jobId"].(string)
	w.ca.SetTXT(name, foreign)
	var presentAt time.Time
	writes, reconciled, refused := 0, false, false
	err := w.driveUntil(func() bool {
		job, err := w.app.Engine.Job(w.ctx, jobID)
		if err != nil {
			t.Fatal(err)
		}
		if !d.DNSChallenge {
			var offered bool
			if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT EXISTS(SELECT 1 FROM worker_operations WHERE job_id=? AND state='offered')`, jobID).Scan(&offered); err != nil {
				t.Fatal(err)
			}
			_, status, err := d.Poll(w.ctx)
			wantWorkerStatus(t, 204, status, err)
			d.DNSChallenge = offered
			return false
		}
		if refuseCleanup && job.State == engine.JobFailed {
			if err := w.app.Issuer.Sweep(w.ctx); err != nil {
				t.Fatal(err)
			}
			// A separate cleanup job pins the original worker in its parameters.
			if !checked && len(w.jobsOfKind(workerchan.DNSCleanupKind)) == 1 {
				checkPinned("created")
			}
		}
		lease, status, err := d.Poll(w.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if status == http.StatusOK {
			txt := lease.Operation.DNS
			if lease.Operation.Kind != workerchan.DNSChallenge || txt == nil || txt.Zone != zone || txt.Name != "_acme-challenge" {
				t.Fatal("worker received a different operation")
			}
			switch txt.Action {
			case workerchan.DNSPresent:
				if !slices.Contains(w.ca.TXT(name), txt.Value) {
					w.ca.SetTXT(name, txt.Value)
					presentAt = w.clk.Now()
					writes++
					if !refuseCleanup {
						checkPinned("planned")
					}
					// The first lease applies the mutation and loses its report.
					w.clk.Advance(workerchan.LeaseDuration + time.Second)
					return false
				}
				reconciled = true
				presentAt = w.clk.Now()
			case workerchan.DNSRemove:
				if w.clk.Now().Before(presentAt.Add(replicate)) {
					t.Fatal("worker removed the challenge before the replication wait")
				}
				if refuseCleanup && !refused {
					refused = true
					status, err := d.Report(w.ctx, lease, workerchan.FailureReason{Reason: "dns_worker_zone_refused"}, "failed")
					wantWorkerStatus(t, 204, status, err)
					return false
				}
				w.ca.ClearTXT(name)
				w.ca.SetTXT(name, foreign)
			default:
				t.Fatal("worker received an invalid DNS action")
			}
			status, err = d.Report(w.ctx, lease, struct{}{}, "ok")
			wantWorkerStatus(t, 204, status, err)
		} else {
			wantWorkerStatus(t, 204, status, nil)
		}
		if refuseCleanup {
			recs := w.records()
			return refused && job.State == engine.JobFailed && len(recs) == 1 && recs[0].State == "removed"
		}
		return job.State == engine.JobSucceeded
	})
	if err != nil || w.versionCount() != 1 || !reconciled || writes != 1 ||
		!slices.Equal(w.ca.TXT(name), []string{foreign}) || w.records()[0].State != "removed" {
		t.Fatalf("Windows DNS issuance or cleanup did not settle: %v\n%s", err, w.jobs())
	}
	if !checked {
		t.Fatal("did not exercise a pending DNS operation")
	}
	changeAgent(other.ID, http.StatusNoContent)
}

func dnsProviderFields(w *world, id string) map[string]map[string]any {
	w.t.Helper()
	for _, provider := range objects(w.get("/api/v1/dns-providers")["providers"]) {
		if provider["id"] == id {
			if (id == windowsdns.ID || id == azuredns.ID) && provider["singleZone"] != true {
				w.t.Fatalf("missing single-zone declaration for %s", id)
			}
			fields := map[string]map[string]any{}
			for _, field := range objects(provider["fields"]) {
				fields[field["name"].(string)] = field
			}
			return fields
		}
	}
	w.t.Fatalf("no DNS provider %s", id)
	return nil
}
