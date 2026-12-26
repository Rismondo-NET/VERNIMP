package httpapi

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func TestWindowsKeyRulesNegotiation(t *testing.T) {
	t.Parallel()
	if !strings.Contains((workerchan.Lease{}).Features(), workerchan.WindowsKeyRules) {
		t.Fatal("idle poll does not advertise Windows service rules")
	}
	for _, tt := range []struct {
		header      string
		linux, want bool
	}{
		{"1", true, true}, {"1", false, false},
		{"windows-1", false, true}, {"windows-1", true, false},
		{"windows-2", false, false}, {"", false, false},
	} {
		r := httptest.NewRequest(http.MethodPost, "/worker/v1/poll", nil)
		r.Header.Set(workerchan.LocalKeysHeader, tt.header)
		p, err := workerAgentPoll(r, tt.linux)
		if err != nil || p.LocalKeys != tt.want {
			t.Errorf("offer %q, Linux %t: got %t, %v", tt.header, tt.linux, p.LocalKeys, err)
		}
		// A server from before Windows service rules recognized only "1".
		if !tt.linux && p.LocalKeys && r.Header.Get(workerchan.LocalKeysHeader) == "1" {
			t.Fatal("rollback would enable an unguarded Windows offer")
		}
	}
}

func TestWorkerProtocolDocumentMatchesServer(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("../../docs/WORKER-PROTOCOL.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	rows := regexp.MustCompile("(?m)^\\| `(/worker/v1/[^`]+)` \\| (\\d+) \\|").FindAllStringSubmatch(doc, -1)
	if len(rows) != len(workerRoutes) {
		t.Fatalf("document has %d routes, want %d", len(rows), len(workerRoutes))
	}
	for i, route := range workerRoutes {
		if rows[i][1] != workerPrefix+route.action || rows[i][2] != strconv.FormatInt(route.max, 10) {
			t.Errorf("documented %s %s, want %s %d", rows[i][1], rows[i][2], workerPrefix+route.action, route.max)
		}
	}
	order := regexp.MustCompile(`(?m)^\| (?:Route|Method|Listener host|Protocol version|Source rate limit|Body size|Media type|Client identity|Restore quarantine|Body form|Request) \| ([0-9 /]+) \|`).FindAllStringSubmatch(doc, -1)
	wantOrder := []string{
		strconv.Itoa(http.StatusNotFound), strconv.Itoa(http.StatusMethodNotAllowed), strconv.Itoa(http.StatusMisdirectedRequest), strconv.Itoa(http.StatusUpgradeRequired),
		strconv.Itoa(http.StatusTooManyRequests), strconv.Itoa(http.StatusRequestEntityTooLarge), strconv.Itoa(http.StatusUnsupportedMediaType), strconv.Itoa(http.StatusUnauthorized),
		strconv.Itoa(http.StatusConflict), strconv.Itoa(http.StatusBadRequest), fmt.Sprintf("%d / %d", http.StatusForbidden, http.StatusConflict),
	}
	if len(order) != len(wantOrder) {
		t.Fatalf("document has %d checks, want %d", len(order), len(wantOrder))
	}
	for i, row := range order {
		if row[1] != wantOrder[i] {
			t.Errorf("check %d: documented %s, want %s", i, row[1], wantOrder[i])
		}
	}
	for _, value := range []string{
		fmt.Sprintf("Vernimp-Worker-Version: %s", workerchan.Version),
		fmt.Sprintf("nesting beyond %d", workerJSONDepth),
		fmt.Sprintf("CSR DER is at most %d bytes", internalca.MaxWorkerCSR),
		fmt.Sprintf("at most %d bytes |", workerchan.MaxArtifact),
		fmt.Sprintf(`"lease_seconds":%d`, workerchan.LeaseDuration/time.Second),
		fmt.Sprintf("at most %d bytes. At most one lease", maxWorkerLease),
		fmt.Sprintf("Bootstrap source bucket | %d requests initially, one token every %d seconds", workerBootstrapBurst, workerBootstrapEvery/time.Second),
		fmt.Sprintf("Authenticated-route source bucket | %d requests initially, one token every %d milliseconds", workerRequestsBurst, workerRequestsEvery/time.Millisecond),
		fmt.Sprintf("One-use code lifetime | %d seconds", workerchan.CodeValidity/time.Second),
		fmt.Sprintf("Claim/confirmation window | %d seconds", workerchan.ClaimValidity/time.Second),
		fmt.Sprintf("Leaf validity | %d seconds", internalca.WorkerValidity/time.Second),
		fmt.Sprintf("Issuance backdating | %d seconds", internalca.WorkerBackdate/time.Second),
		fmt.Sprintf("Renewal window | Strictly less than %d seconds", workerchan.RenewWindow/time.Second),
		fmt.Sprintf("Silent alert | %d minutes", workerchan.SilentAfter/time.Minute),
	} {
		if !strings.Contains(doc, value) {
			t.Errorf("protocol document is missing %q", value)
		}
	}
}

func TestWorkerCSRRequiresCanonicalStandardBase64(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		encoded string
		valid   bool
	}{
		{"++8=", true}, {"--8", false}, {"++8", false}, {"++9=", false}, {`++\n8=`, false},
	} {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"csr":"`+tc.encoded+`"}`))
		_, err := decodeWorker(&call{w: httptest.NewRecorder(), r: r}, "enrol")
		if (err == nil) != tc.valid {
			t.Errorf("CSR encoding %q accepted=%t, want %t", tc.encoded, err == nil, tc.valid)
		}
	}
}

func TestWorkerHandlerChecksRouteMethodHostVersionLimitSizeAndMediaInOrder(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(clock.Real().Now())
	dbPath := filepath.Join(t.TempDir(), "state.sqlite")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(t.Context(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	s := &Server{AllowedHosts: []string{"worker.test"}, Clock: clk, Audit: audit.New(db, clk)}
	h := s.WorkerHandler()
	request := func(method, host, path, version, source, body string, want int) {
		t.Helper()
		r := httptest.NewRequest(method, "https://"+host+path, strings.NewReader(body))
		r.TLS = &tls.ConnectionState{}
		r.RemoteAddr = source
		r.Header.Set("Vernimp-Worker-Version", version)
		out := httptest.NewRecorder()
		h.ServeHTTP(out, r)
		if out.Code != want {
			t.Fatalf("%s %s%s: status %d, want %d", method, host, path, out.Code, want)
		}
	}
	large := strings.Repeat("X", 2000)
	const bad = "192.0.2.1:1000"
	const good = "192.0.2.2:1000"
	request("GET", "wrong.test", "/not-a-route", "", good, large, 404)
	request("GET", "wrong.test", workerPrefix+"claim", "", good, large, 405)
	request("POST", "wrong.test", workerPrefix+"claim", "", good, large, 421)
	request("POST", "worker.test", workerPrefix+"claim", "", good, large, 426)
	for range workerBootstrapBurst {
		request("POST", "worker.test", workerPrefix+"claim", workerchan.Version, bad, "{}", 415)
	}
	request("POST", "worker.test", workerPrefix+"claim", workerchan.Version, bad, large, 429)
	request("POST", "worker.test", workerPrefix+"poll", workerchan.Version, good, strings.Repeat("X", 4097), 413)
	request("POST", "worker.test", workerPrefix+"poll", workerchan.Version, good, strings.Repeat("X", 4096), 415)
	request("POST", "worker.test", workerPrefix+"poll", workerchan.Version, good, "?", 415)
}
