package azuredns

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	testZone       = "example.test"
	challenge      = "_acme-challenge.example.test."
	testCredential = `{"subscription_id":"11111111-1111-1111-1111-111111111111","resource_group":"dns-test","tenant_id":"22222222-2222-2222-2222-222222222222","client_id":"33333333-3333-3333-3333-333333333333","authentication":"client-secret","client_secret":"synthetic-secret"}`
)

func testProvider(t *testing.T, run http.HandlerFunc) dnsprovider.Provider {
	t.Helper()
	return testProviderFactory(t, run)()
}

func testProviderFactory(t *testing.T, run http.HandlerFunc) func() dnsprovider.Provider {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") {
			if r.Method != http.MethodPost || r.FormValue("client_secret") != "synthetic-secret" ||
				r.FormValue("scope") != "https://management.azure.com/.default" {
				t.Error("unexpected token exchange")
				w.WriteHeader(400)
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"synthetic-bearer","token_type":"Bearer","expires_in":3600}`))
			return
		}
		if !(strings.HasSuffix(r.URL.Path, "/dnsZones/example.test/TXT/_acme-challenge") ||
			strings.HasSuffix(r.URL.Path, "/dnsZones/example.test")) ||
			r.URL.Query().Get("api-version") != "2018-05-01" || r.Header.Get("Authorization") != "Bearer synthetic-bearer" {
			t.Error("unexpected ARM request")
			w.WriteHeader(400)
			return
		}
		run(w, r)
	}))
	t.Cleanup(srv.Close)
	return func() dnsprovider.Provider {
		t.Helper()
		p, err := DefinitionForTest(srv.URL, srv.URL).New(vault.SecretString(testCredential), dnsprovider.Env{
			Guard: &netguard.Guard{}, Policy: netguard.Policy{AllowLoopback: true},
			Zones: []string{testZone}, Now: func() time.Time { return time.Unix(1_800_000_000, 0) },
		})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
}

func TestETagConflictAndCleanupPreserveOtherValues(t *testing.T) {
	other := []string{"foreign ", "multi-part"}
	set := recordSet{ETag: `"old"`, Properties: properties{TTL: 600, Metadata: map[string]string{"owner": "someone else"}, TXTRecords: []txtRecord{{Value: other}}}}
	var trace []string
	var mu sync.Mutex
	p := testProvider(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		trace = append(trace, r.Method)
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(set)
		case http.MethodPut:
			if got := r.Header.Get("If-Match"); got != set.ETag {
				t.Errorf("If-Match = %q, want %q", got, set.ETag)
				w.WriteHeader(400)
				return
			}
			if set.ETag == `"old"` {
				set.ETag = `"new"`
				set.Properties.TXTRecords = append(set.Properties.TXTRecords, txtRecord{Value: []string{"concurrent"}})
				w.WriteHeader(412)
				return
			}
			if err := json.NewDecoder(r.Body).Decode(&set); err != nil {
				t.Error("cannot decode record update")
				w.WriteHeader(400)
				return
			}
			set.ETag = `"next"`
			w.WriteHeader(200)
		default:
			t.Errorf("unexpected method %s", r.Method)
			w.WriteHeader(400)
		}
	})
	ctx := context.Background()
	if err := p.Present(ctx, challenge, "ours"); err != nil {
		t.Fatal(err)
	}
	if err := p.CleanUp(ctx, challenge, "ours"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(trace, []string{"GET", "PUT", "GET", "PUT", "GET", "PUT"}) ||
		set.Properties.TTL != 600 || set.Properties.Metadata["owner"] != "someone else" ||
		len(set.Properties.TXTRecords) != 2 || !slices.Equal(set.Properties.TXTRecords[0].Value, other) ||
		!slices.Equal(set.Properties.TXTRecords[1].Value, []string{"concurrent"}) {
		t.Fatalf("unexpected operations %v or preserved set %+v", trace, set)
	}
}

func TestCreateIfAbsentUnknownAndThenReadBack(t *testing.T) {
	var exists bool
	var set recordSet
	var trace []string
	var mu sync.Mutex
	build := testProviderFactory(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		trace = append(trace, r.Method)
		if strings.HasSuffix(r.URL.Path, "/dnsZones/example.test") {
			trace[len(trace)-1] = "zone GET"
			w.WriteHeader(200)
			return
		}
		switch r.Method {
		case http.MethodGet:
			if !exists {
				w.WriteHeader(404)
				return
			}
			_ = json.NewEncoder(w).Encode(set)
		case http.MethodPut:
			if r.Header.Get("If-None-Match") != "*" {
				t.Error("new record set has no creation precondition")
			}
			if err := json.NewDecoder(r.Body).Decode(&set); err != nil {
				t.Error("could not read create intent")
			}
			set.ETag = `"created"`
			exists = true
			w.Header().Set("Retry-After", "8")
			w.WriteHeader(503)
		case http.MethodDelete:
			if r.Header.Get("If-Match") != `"created"` {
				t.Error("delete has no matching ETag")
			}
			exists = false
			w.WriteHeader(200)
		}
	})
	ctx := context.Background()
	p := build()
	err := p.Present(ctx, challenge, "ours")
	if re, ok := remote.As(err); !ok || re.Kind != remote.Unknown || re.RetryAfter != 8*time.Second {
		t.Fatalf("expected unknown write with Retry-After, got %v", err)
	}
	if err := p.Present(ctx, challenge, "ours"); err != nil {
		t.Fatal(err)
	}
	p = build()
	if err := p.CleanUp(ctx, challenge, "ours"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(trace, []string{"GET", "zone GET", "PUT", "GET", "GET", "DELETE"}) {
		t.Fatalf("operations = %v", trace)
	}
}

func TestAzureDNSScopeRefusalBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(503)
	}))
	defer s.Close()
	p, err := DefinitionForTest(s.URL, s.URL).New(vault.SecretString(testCredential), azureTestEnv(time.Unix(1_800_000_000, 0)))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"www.example.test.", "_acme-challenge.example.org.", "_acme-challengex.example.test.",
		"x._acme-challenge.example.test.", "_acme-challenge.example.test.evil.", "_acme-challenge..example.test.",
		"_acme-challenge." + strings.Repeat("a.", 120) + "example.test.",
	} {
		if err := p.Present(t.Context(), name, "ours"); remote.KindOf(err) != remote.Terminal {
			t.Errorf("scope refused %q with %v", name, err)
		}
	}
	if n := calls.Load(); n != 0 {
		t.Errorf("made %d requests for refused names", n)
	}
}

func TestAzureDNSRefusesWildcardETag(t *testing.T) {
	p := testProvider(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("attempted %s with a wildcard ETag", r.Method)
			w.WriteHeader(400)
			return
		}
		w.Header().Set("ETag", "*")
		_, _ = w.Write([]byte(`{"etag":"valid-body-etag","properties":{"TTL":60,"TXTRecords":[]}}`))
	})
	if err := p.Present(t.Context(), challenge, "ours"); remote.KindOf(err) != remote.Retryable {
		t.Fatalf("wildcard ETag: %v", err)
	}
}

func TestAzureDNSKeepsEmptyPreexistingSetAndMultiStringValue(t *testing.T) {
	for _, records := range [][]txtRecord{{}, {{Value: []string{"ours", "foreign"}}}} {
		var mu sync.Mutex
		set := recordSet{ETag: "initial", Properties: properties{TTL: 3600, Metadata: map[string]string{"owner": "terraform"}, TXTRecords: slices.Clone(records)}}
		build := testProviderFactory(t, func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			switch r.Method {
			case http.MethodGet:
				_ = json.NewEncoder(w).Encode(set)
			case http.MethodPut:
				if err := json.NewDecoder(r.Body).Decode(&set); err != nil {
					t.Error("could not read TXT record set")
				}
				set.ETag = "updated"
			default:
				t.Errorf("attempted %s on a preexisting set", r.Method)
				w.WriteHeader(400)
			}
		})
		if err := build().Present(t.Context(), challenge, "ours"); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		if len(set.Properties.TXTRecords) != len(records)+1 {
			t.Error("single-string challenge was not added")
		}
		mu.Unlock()
		// Rebuild the provider to exercise persistence of the ownership decision.
		if err := build().CleanUp(t.Context(), challenge, "ours"); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		if set.Properties.TTL != 3600 || len(set.Properties.Metadata) != 1 || set.Properties.Metadata["owner"] != "terraform" ||
			set.Properties.TXTRecords == nil || !slices.EqualFunc(set.Properties.TXTRecords, records, func(a, b txtRecord) bool { return slices.Equal(a.Value, b.Value) }) {
			t.Errorf("preexisting TXT set was not preserved: %+v", set)
		}
		mu.Unlock()
	}
}

func TestAzureDNSDistinguishesMissingRecordAndMissingParent(t *testing.T) {
	for _, tt := range []struct {
		code   string
		parent int
		probes int
		failed bool
	}{
		{"ParentResourceNotFound", 404, 0, true},
		{"ResourceGroupNotFound", 404, 0, true},
		{"ResourceNotFound", 404, 1, true},
		{"ResourceNotFound", 200, 1, false},
		{"", 403, 1, true},
	} {
		t.Run(tt.code+http.StatusText(tt.parent), func(t *testing.T) {
			var probes atomic.Int32
			p := testProvider(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Errorf("unexpected mutation %s", r.Method)
				}
				if strings.HasSuffix(r.URL.Path, "/dnsZones/example.test") {
					probes.Add(1)
					w.WriteHeader(tt.parent)
					return
				}
				w.WriteHeader(404)
				if tt.code != "" {
					_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": tt.code}})
				}
			})
			if err := p.CleanUp(t.Context(), challenge, "ours"); (err != nil) != tt.failed || int(probes.Load()) != tt.probes {
				t.Fatalf("cleanup: %v, zone checks: %d", err, probes.Load())
			}
		})
	}
}

func TestThrottleAndMissingETag(t *testing.T) {
	calls := 0
	var mu sync.Mutex
	p := testProvider(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if r.Method != http.MethodGet {
			t.Error("sent an unconditional write")
		}
		if calls == 1 {
			w.Header().Set("Retry-After", "24")
			w.WriteHeader(429)
			return
		}
		_, _ = w.Write([]byte(`{"properties":{"TTL":60,"TXTRecords":[{"value":["foreign"]}]}}`))
	})
	ctx := context.Background()
	err := p.Present(ctx, challenge, "ours")
	if re, ok := remote.As(err); !ok || re.Kind != remote.RateLimited || re.RetryAfter != 24*time.Second {
		t.Fatalf("expected rate limit with Retry-After, got %v", err)
	}
	err = p.Present(ctx, challenge, "ours")
	mu.Lock()
	defer mu.Unlock()
	if err == nil || calls != 2 {
		t.Fatalf("missing ETag did not prevent update: %v, %d calls", err, calls)
	}
}
