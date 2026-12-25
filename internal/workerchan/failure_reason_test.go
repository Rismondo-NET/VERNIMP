package workerchan

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

func failedReport(o Operation, result string) (string, error) {
	return resultFor(o, Report{Status: "failed", Result: json.RawMessage(result)})
}

func bindOperation(kind string) Operation {
	previous := strings.Repeat("a", 64)
	return Operation{Kind: Bind, Binding: &Binding{Kind: kind, Params: map[string]string{}}, Fingerprint: previous, Previous: &previous}
}

// A failed report is the empty object or a bounded set of codes with the detail
// the agent's log carries for them.
func TestFailedReportAcceptsOnlyReasonCodes(t *testing.T) {
	t.Parallel()
	for _, ok := range []string{
		`{}`,
		`{"reason":"binding_failed"}`,
		`{"reason":"binding_failed","detail":"System.UnauthorizedAccessException"}`,
		`{"reason":"binding_previous_mismatch"}`,
		`{"reason":"binding_http_sys_other_changed","detail":"0.0.0.0:443+[::]:443","also":["binding_iis_other_changed"],"held":true}`,
		`{"reason":"binding_http_sys_foreign_owner","detail":"portal.example.net:443"}`,
		`{"reason":"binding_iis_write_held","detail":"*:443"}`,
		`{"reason":"binding_iis_write_held","detail":"[fe80::1]:8443"}`,
		`{"reason":"binding_iis_write_held","detail":"10.0.0.5:443"}`,
		`{"reason":"binding_iis_tls_flags_unsupported","detail":"disable_http2+disable_legacy_tls"}`,
		`{"reason":"binding_service_changed","detail":"ExampleReport+MSSQL$PROD01"}`,
		`{"reason":"binding_adfs_mode_unclear","detail":"certauth.sts.example.test:443+sts.example.test:49443"}`,
		`{"reason":"binding_adfs_mode_unclear","detail":"certauth.sts.example.test:443=abababababababababababababababababababab=20270321+sts.example.test:49443=abababababababababababababababababababab+clientport=443"}`,
		`{"reason":"binding_adfs_node_unchanged","detail":"fs2.example.test+fs3.example.test"}`,
		`{"reason":"binding_nps_held","detail":"Büro \u0026 Gast + 日本: \"a\""}`,
		`{"reason":"unknown"}`,
	} {
		got, err := failedReport(bindOperation("iis"), ok)
		// "unknown" is not in the list itself, and stays what it is.
		if err != nil || got != ok {
			t.Errorf("%s: %q %v", ok, got, err)
		}
	}
	for _, bad := range []string{
		`{"also":["binding_failed"]}`,
		`{"detail":"*:443"}`,
		`{"held":true}`,
		`{"reason":"binding_failed","also":["a","b","c","d"]}`,
		`{"reason":7}`,
		`{"reason":"binding_failed","detail":["x"]}`,
		`{"reason":"binding_failed","message":"y"}`,
	} {
		if _, err := failedReport(bindOperation("iis"), bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	// Only an IIS bind can be held.
	if _, err := failedReport(bindOperation("rdgw"), `{"reason":"binding_failed","held":true}`); err == nil {
		t.Error("accepted a hold on a gateway bind")
	}
	if _, err := failedReport(Operation{Kind: Inventory}, `{"reason":"operation_failed","held":true}`); err == nil {
		t.Error("accepted a hold on an inventory")
	}
}

// What is not in the list is kept as "unknown", and a detail that is not what
// its code allows is dropped. Neither is ever stored as sent.
func TestFailedReportNeverKeepsWhatItDoesNotKnow(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", 300)
	for sent, stored := range map[string]string{
		`{"reason":"Free text SECRET"}`:                                                  `{"reason":"unknown"}`,
		`{"reason":"binding_new_code","detail":"SECRET:443"}`:                            `{"reason":"unknown"}`,
		`{"reason":"` + long + `"}`:                                                      `{"reason":"unknown"}`,
		`{"reason":"binding_failed","detail":"C:\\SECRET"}`:                              `{"reason":"binding_failed"}`,
		`{"reason":"pfx_failed","detail":"System.IO.''Exception"}`:                       `{"reason":"pfx_failed"}`,
		`{"reason":"operation_failed","detail":"System.` + long + `Exception"}`:          `{"reason":"operation_failed"}`,
		`{"reason":"binding_previous_mismatch","detail":"System.Exception"}`:             `{"reason":"binding_previous_mismatch"}`,
		`{"reason":"binding_service_unreadable","detail":"MSSQL$PROD01 SECRET"}`:         `{"reason":"binding_service_unreadable"}`,
		`{"reason":"binding_service_restored","detail":"MSSQL$PROD01"}`:                  `{"reason":"binding_service_restored"}`,
		`{"reason":"binding_service_down","detail":"` + strings.Repeat(long, 7) + `"}`:   `{"reason":"binding_service_down"}`,
		`{"reason":"binding_iis_write_held","detail":"*:443 SECRET"}`:                    `{"reason":"binding_iis_write_held"}`,
		`{"reason":"binding_adfs_mode_unclear","detail":"sts.example.test SECRET"}`:      `{"reason":"binding_adfs_mode_unclear"}`,
		`{"reason":"binding_adfs_mode_unclear","detail":"sts.example.test:443=SECRET"}`:  `{"reason":"binding_adfs_mode_unclear"}`,
		`{"reason":"binding_iis_write_held","detail":"*:443\nSECRET"}`:                   `{"reason":"binding_iis_write_held"}`,
		`{"reason":"binding_nps_held","detail":"Wi-Fi\nSECRET"}`:                         `{"reason":"binding_nps_held"}`,
		`{"reason":"binding_nps_held","detail":"` + long + `"}`:                          `{"reason":"binding_nps_held"}`,
		`{"reason":"binding_http_sys_absent_sni","detail":"HOST.example:443"}`:           `{"reason":"binding_http_sys_absent_sni"}`,
		`{"reason":"binding_http_sys_other_changed","detail":"10.0.0.1:443"}`:            `{"reason":"binding_http_sys_other_changed"}`,
		`{"reason":"binding_iis_tls_flags_unsupported","detail":"disable_` + long + `"}`: `{"reason":"binding_iis_tls_flags_unsupported"}`,
		`{"reason":"binding_iis_other_changed","also":["SECRET","binding_failed"]}`:      `{"reason":"binding_iis_other_changed","also":["unknown","binding_failed"]}`,
	} {
		got, err := failedReport(bindOperation("iis"), sent)
		if err != nil || got != stored {
			t.Errorf("%.80s: stored %q %v", sent, got, err)
		}
	}
}

func TestReportedReadFailureRetainsItsCause(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ report, code, words string }{
		{`{"reason":"binding_site_missing"}`, "binding_site_missing", "IIS site"},
		{`{"reason":"operation_failed","detail":"System.UnauthorizedAccessException"}`, "operation_failed", "System.UnauthorizedAccessException"},
		{`{"reason":"binding_site_missing","detail":"C:\\SECRET"}`, "binding_site_missing", "IIS site"},
	} {
		err := reportedOperationFailure(ReadBinding, tc.report)
		got := cause.Of(err)
		sentence := cause.Sentence(got, false)
		if got.Code != tc.code || !strings.Contains(sentence, tc.words) || strings.Contains(sentence, "SECRET") || remote.KindOf(err) != remote.Unknown {
			t.Errorf("%s: got %+v (%s), %v", tc.report, got, sentence, err)
		}
	}
}

// The server's list is the agent's: every code the agent can send, and no other.
func TestReasonListIsTheAgents(t *testing.T) {
	t.Parallel()
	script, err := os.ReadFile("../../worker/windows/State.ps1")
	if err != nil {
		t.Fatal(err)
	}
	table := regexp.MustCompile(`(?m)\$script:WorkerFailureCodes = @\(([\s\S]*?)^\)`).FindStringSubmatch(string(script))
	if len(table) != 2 {
		t.Fatal("worker failure code list is missing")
	}
	var agent []string
	for _, m := range regexp.MustCompile(`'([a-z0-9_]+)'`).FindAllStringSubmatch(table[1], -1) {
		agent = append(agent, m[1])
	}
	var server []string
	for code := range reasonDetails {
		server = append(server, code)
	}
	slices.Sort(agent)
	slices.Sort(server)
	if len(agent) < 20 || !slices.Equal(agent, server) {
		t.Fatalf("agent: %v\nserver: %v", agent, server)
	}
}

// Only the agent's statement that the lease of a service change ran out before
// the write lets the server order that change again.
func TestFailedWritesLeavesOutAServiceChangeThatRanOutOfTime(t *testing.T) {
	f := newGateFixture(t, *ldaps())
	for i, tc := range []struct {
		target, result string
		count          int
	}{
		{FederationBinding, `{"reason":"lease_expired"}`, 0},
		{SQLServerBinding, `{"reason":"lease_expired"}`, 0},
		{FederationBinding, `{"reason":"binding_adfs_out_of_time"}`, 1}, // changed and taken back
		{FederationBinding, `{}`, 1},
		{"iis", `{"reason":"lease_expired"}`, 1},
	} {
		raw, err := json.Marshal(bindOperation(tc.target))
		if err != nil {
			t.Fatal(err)
		}
		f.exec(`INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,offered_ms,lease,expires_ms,reported_status,result)
			VALUES(?,?,'wrk_test','job_test','dep_test','reported',?,0,'',0,'failed',?)`, fmt.Sprintf("wop_%d", i), fmt.Sprintf("job_test/%d/bind/1", i), string(raw), tc.result)
		if n, err := f.c.FailedWrites(t.Context(), "job_test", i, "bind", Bind); err != nil || n != tc.count {
			t.Errorf("%s %s: %d %v", tc.target, tc.result, n, err)
		}
	}
}
